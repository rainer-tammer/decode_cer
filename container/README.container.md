# decode_cer in a container (Podman)

> Quick reference. The full guide — build, config editing, trust files, the
> download schedule, systemd unit installation, ports — is `CONTAINER.install.md` /
> `CONTAINER.install.html` in the package root.

An **optional, additive** way to run decode_cer. The tool still installs and runs
unmodified under AIX/Linux with Apache/mod_perl or plain CGI; nothing here changes
that. This directory builds an OCI image that runs the tool as a plain CGI (no
mod_perl) behind httpd+TLS, with the OpenSSL 3.5.9 CLI and its legacy provider
baked in.

The image is UBI9-based and runs under Podman on any modern host — the host
distro only decides which Podman runs it, not the image base.

**Verified-compatible hosts:** RHEL 9, Rocky 10, SLES 15 SP7 (and anything with a
comparable Podman + kernel). The build itself runs `dnf`/`cpanm` *inside* the
UBI9 container, so the build host's distro doesn't matter. One host difference is
handled for you: Rocky/RHEL use **SELinux** (bind mounts get a `:Z` relabel),
SLES uses **AppArmor** (no `:Z`, no `chcon`). `decode_cer-ctl.sh` detects which
and adjusts; on SLES, skip the `chcon` lines shown below.

## Build

```
make container                 # from the package root; builds decode_cer:<version>
# or directly:
cd container && ./build.sh
WITH_JAVA=1 ./build.sh         # add a JRE so JKS keystores can be read
OPENSSL_SHA256=<hex> ./build.sh   # verify the OpenSSL source checksum
```

Everything generated (staged app files, the OpenSSL source, cpanm, the build
context) lands under `./container/build`, which is safe to delete.

### Where the build gets its packages

The build pulls from four places over the network (on the build host):

| What | From | Fetched by |
|------|------|-----------|
| Base image `ubi9/ubi` | registry.access.redhat.com (public, no subscription) | podman |
| OS packages — gcc, make, perl, perl-devel, httpd, mod_ssl, openssl-devel, zlib-devel, … | the UBI repos baked into the base image (public Red Hat CDN) | `dnf` inside the build |
| Perl modules — Crypt::X509, Crypt::OpenSSL::X509/PKCS12, Crypt::PKCS10, CryptX, CGI, IO::Socket::SSL, LWP, … | CPAN | `cpanm` inside the build |
| OpenSSL 3.5.9 source + cpanm | github.com / cpanmin.us | `build.sh` (or drop them in locally) |

No Red Hat subscription is needed — UBI repositories are public.

**Behind a proxy (your case):** export the proxy before building and Podman
forwards it into the build automatically, where `dnf`, `curl` and `cpanm` all
honor it:

```
export HTTPS_PROXY=http://proxy.acme.com:3128 HTTP_PROXY=http://proxy.acme.com:3128
export NO_PROXY=localhost,127.0.0.1,.acme.com
make container
```

**Air-gapped build:** drop `openssl-3.5.9.tar.gz` and `cpanm` into `./container`
(used as-is, no download), and point `dnf`/`cpanm` at your internal RPM mirror
and CPAN mirror. The two downloads `build.sh` would otherwise do are then skipped.

## Provision (host side, read-only to the container)

```
mkdir -p /etc/decode_cer/tls /etc/decode_cer/customer-trusted-ca.d
cp decode_cer.cfg.container        /etc/decode_cer/decode_cer.cfg   # edit it
cp server.crt server.key           /etc/decode_cer/tls/             # your internal CA
cp acme-root-ca1.pem               /etc/decode_cer/customer-trusted-ca.d/
# RHEL/SLES with SELinux:
chcon -Rt container_file_t /etc/decode_cer
```

Three stores, three different homes — this matters (see below):

| Store | Where | Writable by app? |
|-------|-------|------------------|
| CA completion cache + downloaded public bundles | persistent **volume** `/www/certcache` | yes |
| Internal CA **trust anchors** | read-only mount `/etc/decode_cer/customer-trusted-ca.d` | no (admin only) |
| Config, TLS cert/key | read-only mounts | no |

## Run

httpd listens on 8443; front it with 443 at your reverse proxy or firewall.

### A. systemd

Two interchangeable ways — pick one:

**Quadlet** (Podman >= 4.4, declarative):
```
cp decode_cer.container decode_cer-cache.volume ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user start decode_cer
```

**Classic service** (any Podman; same on SLES 15 SP7 and Rocky 10):
```
install -m 0755 decode_cer-ctl.sh /usr/local/bin/decode_cer-ctl.sh
install -m 0644 decode_cer.service /etc/systemd/system/decode_cer.service
systemctl daemon-reload
systemctl enable --now decode_cer
systemctl status decode_cer         # start | stop | restart | reload likewise
```
Settings (image tag, `SERVER_NAME`, port, mount paths, `PRIME_SCHEDULE`) come from
`/etc/decode_cer/decode_cer.env`; see `decode_cer-ctl.sh` for the variable names.

### B. podman kube play

```
podman kube play decode_cer-kube.yaml      # edit cfg + schedule inline first
podman kube down decode_cer-kube.yaml
```

### C. Control script, no systemd

```
./decode_cer-ctl.sh start      # detached, auto-restart
./decode_cer-ctl.sh status
./decode_cer-ctl.sh logs
./decode_cer-ctl.sh stop
./decode_cer-ctl.sh prime       # refresh the trust stores now
```
It creates the cache volume if missing and applies `:Z` only on SELinux hosts.

## Periodic trust-store download

The public trust stores (Mozilla/Chrome/Microsoft/Apple) are refreshed by
`prime_trust.pl`. Two ways to schedule it, both with a **configurable time**:

- **In-container:** set `PRIME_SCHEDULE=HH:MM` (container `TZ`) in the kube YAML,
  the Quadlet unit, or the run command. `PRIME_ON_START=1` also runs it at start.
- **Host-scheduled:** use `decode_cer-prime.container` + `decode_cer-prime.timer`
  (the time is `OnCalendar` in the `.timer`), and leave `PRIME_SCHEDULE` unset.

Either way the downloader runs as the web user and reads `CA_CACHE` and the proxy
straight from the mounted `decode_cer.cfg` (via `prime_trust.pl --config`), so the
downloader and the web app can never drift onto a different cache dir or proxy.
It writes only into the persistent cache volume and never touches your internal
trust anchors.

## Adding files to the trust stores

**To TRUST an internal CA root** (so your internal certs validate as trusted):
drop its PEM into the internal-CA trust directory —

```
cp acme-root-ca1.pem /etc/decode_cer/customer-trusted-ca.d/     # one root per file
chcon -t container_file_t /etc/decode_cer/customer-trusted-ca.d/acme-root-ca1.pem
```

This is the admin-owned, **read-only** store (`CUSTOMER_TRUSTED_CA_DIR`). Keeping
it read-only to the web user is a security requirement: anyone who could write
here could have their own root trusted. To untrust a root, remove its file. No
rebuild or restart needed.

**To help chain completion with an internal intermediate** (fill a "dashed"
node): this is usually automatic — decode any cert that carries the intermediate
and it is harvested into the cache. To seed one manually into the writable cache
volume:

```
podman cp intermediate.pem decode_cer:/www/certcache/     # any name but *_trust.pem
```

The completion cache grants **no trust** — it only lets a chain be drawn;
trust is always decided against the trust-anchor stores above.

## Notes

- **No app auth by design** — nothing is stored server-side beyond the cached
  public intermediates/roots. Put the container behind your network ACL / reverse
  proxy; do not expose it to untrusted networks.
- **JKS** support needs `WITH_JAVA=1` at build time (pulls a headless JRE).
  Everything else works without Java.
- **Two OpenSSLs on purpose:** httpd TLS and the Perl modules use the system
  OpenSSL; the app's CLI operations (PFX/PKCS12, s_client, CSR) use the 3.5.9
  build at `/usr/local/openssl` with the legacy provider. Mirrors the AIX layout.
- **Slimming:** the image is single-stage and keeps its build toolchain. A
  multi-stage split (compile OpenSSL + CPAN in a builder, copy into a runtime
  base) roughly halves the size; left out of v1 for build reliability.
