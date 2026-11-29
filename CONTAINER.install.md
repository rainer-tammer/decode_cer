# decode_cer in a container

A complete guide to building, installing, configuring and operating decode_cer as
a Podman container on RHEL 9 / Rocky 10 / SLES 15 SP7.

This is an **optional, additive** deployment. The tool still installs and runs
unmodified under AIX/Linux with Apache/mod_perl or plain CGI — nothing in the
container path changes that. Everything here lives under `container/` and the
optional `make container` target.

---

## 1. What you get

A self-contained image that runs decode_cer as a plain CGI (no mod_perl) behind
httpd with TLS, carrying:

- the OpenSSL **3.5.9** CLI with the **legacy provider** (for old PFX/PKCS12),
  installed at `/usr/local/openssl`, separate from the system OpenSSL that httpd
  and the Perl modules use — the same two-OpenSSL split you run on AIX;
- all required Perl modules;
- the trust-store downloader (`prime_trust.pl`) on an optional schedule.

The image is **UBI9-based**, so it runs on any host with Podman and a modern
kernel. RHEL 9, Rocky 10 and SLES 15 SP7 are all fine. The build runs
`dnf`/`cpanm` *inside* the UBI9 container, so the build host's distro is
irrelevant.

**SELinux vs AppArmor:** Rocky/RHEL enforce SELinux — bind mounts need a `:Z`
relabel and host files need `chcon`. SLES uses AppArmor — no `:Z`, no `chcon`.
`decode_cer-ctl.sh` detects which and adjusts automatically; on SLES just skip
the `chcon` commands shown below.

---

## 2. Prerequisites

- Podman on the host (rootless recommended). Quadlet needs Podman >= 4.4; the
  classic systemd unit works with any version.
- Network access from the **build** host to pull packages (see 3.2). Your runtime
  host needs only outbound access to your proxy for the trust-store download and
  online certificate checks.

---

## 3. Build

### 3.1 Command

```
make container                 # from the package root; builds decode_cer:<version>
# or:
cd container && ./build.sh
WITH_JAVA=1 ./build.sh          # include a JRE so JKS keystores can be read
OPENSSL_SHA256=<hex> ./build.sh # verify the OpenSSL source checksum
```

Everything generated (staged app files, the OpenSSL source, cpanm, the build
context) lands under `container/build`, which is safe to delete.

### 3.2 Where the build gets its packages

| What | From | Fetched by |
|------|------|-----------|
| Base image `ubi9/ubi` | registry.access.redhat.com (public, no subscription) | podman |
| OS packages — gcc, perl-devel, httpd, mod_ssl, openssl-devel, … | public UBI repos in the base image | `dnf` |
| Perl modules — Crypt::X509, Crypt::OpenSSL::X509/PKCS12, Crypt::PKCS10, CryptX, CGI, IO::Socket::SSL, LWP, … | CPAN | `cpanm` |
| OpenSSL 3.5.9 source + cpanm | github.com / cpanmin.us | `build.sh` |

No Red Hat subscription is needed — UBI repositories are public.

**Behind a proxy:** if the build host has its proxy set in the shell, rootless
`podman build` forwards it into the build automatically. One gotcha: `cpanm`
fetches via HTTP::Tiny, which reads the **lowercase** `https_proxy`, so export
both cases:

```
export https_proxy=$HTTPS_PROXY http_proxy=$HTTP_PROXY no_proxy=$NO_PROXY
export NO_PROXY=localhost,127.0.0.1,.acme.com
make container
```

If you build rootful via `sudo`, use `sudo -E` so the proxy vars survive.

**Air-gapped:** drop `openssl-3.5.9.tar.gz` and `cpanm` into `container/`, and
point `dnf`/`cpanm` at your internal mirrors. The two downloads are then skipped.

### 3.3 Image size

The image is single-stage and keeps its build toolchain, so it is on the larger
side. A multi-stage split (compile OpenSSL + install the CPAN modules in a
builder stage, copy the results into a clean runtime base) roughly halves the
size; it is left out of v1 for build reliability.

---

## 4. Two configuration surfaces

Keep these straight — they are different things:

1. **`decode_cer.cfg`** — the application's own config (OpenSSL paths, cache,
   proxy, trust dir, branding). Mounted read-only at `/etc/decode_cer.cfg`.
2. **Environment** — container/runtime settings: `SERVER_NAME`, `TZ`, and the
   download schedule (`PRIME_SCHEDULE`). Set in `decode_cer.env`, the kube YAML,
   or the Quadlet unit — **not** in `decode_cer.cfg`.

### 4.1 Editing `decode_cer.cfg`

Start from the shipped template and edit:

```
mkdir -p /etc/decode_cer
cp container/decode_cer.cfg.container /etc/decode_cer/decode_cer.cfg
```

| Key | Edit? | Notes |
|-----|-------|-------|
| `OPENSSL_BIN`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `OPENSSL_VER` | **leave as-is** | in-image paths for the 3.5.9 CLI |
| `PFX_EXPORT_LEGACY` | optional | `1` allows legacy-encrypted PFX export |
| `ASSET_DIR` | **leave as-is** | asset dir for per-file CSS/JS cache-busting (`/opt/decode_cer/htdocs`) |
| `CA_CACHE`, `CRL_CACHE`, `CONV_TMP`, `TRUSTED_CA_DIR` | **leave as-is** | subdirs of the persistent volume; the entrypoint lays them out (web-writable caches vs root-owned anchors) |
| `CUSTOMER_TRUSTED_CA_DIR` | **leave as-is** | where internal CA roots are mounted (section 6) |
| `ENABLE_PROXY`, `PROXY` | **edit** | your egress proxy, or `ENABLE_PROXY = 0` for a direct route |
| `PROXY_USER`, `PROXY_PASSWD` | if needed | uncomment for an authenticating proxy |
| `CONTACT_EMAIL` | optional | reserved — not shown as of 1.0.1 (the footer contact line was removed; see README) |
| `HSTS` | optional | leave default unless you have a reason to change it |

See `decode_cer.cfg.sample` in the package root for every available key.

### 4.2 The runtime environment file

For the systemd/ctl.sh path, put runtime settings in
`/etc/decode_cer/decode_cer.env`:

```
SERVER_NAME=cert.acme.com
TZ=Europe/Berlin
PRIME_SCHEDULE=03:30
HOST_PORT=8443
```

(For `podman kube play`, these are the Pod `env:` entries instead; for Quadlet,
the `Environment=` lines.)

### 4.3 TLS certificate

Provide a certificate from your internal CA (no self-signed — the tool is for an
internal CA):

```
mkdir -p /etc/decode_cer/tls
cp server.crt server.key /etc/decode_cer/tls/
# if the chain isn't bundled in server.crt, also copy chain.crt and uncomment
# SSLCertificateChainFile in httpd-decode_cer.conf
chcon -Rt container_file_t /etc/decode_cer        # SELinux hosts only
```

For throwaway local testing only, `ALLOW_SELFSIGNED=1` makes the container mint a
30-day self-signed cert.

---

## 5. The three trust stores

| Store | Where | Writable by the app? | Grants trust? |
|-------|-------|----------------------|---------------|
| CA completion cache + downloaded public bundles | persistent **volume** `/www/certcache` | yes | no — completion only |
| **Internal CA trust anchors** | read-only mount `/etc/decode_cer/customer-trusted-ca.d` | no (admin only) | **yes** |
| Config, TLS cert/key | read-only mounts | no | n/a |

---

## 6. Adding your internal CA files

### 6.1 To TRUST an internal root (the usual case)

Drop one PEM per root into the internal-CA trust directory. A chain that reaches
one of these roots then validates as **trusted**.

```
mkdir -p /etc/decode_cer/customer-trusted-ca.d
cp acme-root-ca1.pem /etc/decode_cer/customer-trusted-ca.d/     # one root per file
cp acme-root-ca2.pem /etc/decode_cer/customer-trusted-ca.d/
chmod 0644 /etc/decode_cer/customer-trusted-ca.d/*.pem          # dir 0755
chcon -Rt container_file_t /etc/decode_cer/customer-trusted-ca.d  # SELinux hosts only
```

Rules:
- **Admin-owned, read-only to the web user.** This is a security requirement:
  anyone who could write here could have their own root trusted. That's why it is
  a separate read-only mount, never the writable cache volume.
- To **untrust** a root, remove its file.
- No rebuild or container restart is needed — the directory is read each request.

### 6.2 To help chain completion with an internal intermediate

Usually automatic: decode any certificate that carries the intermediate and it is
harvested into the cache. To seed one manually into the writable cache volume:

```
podman cp intermediate.pem decode_cer:/www/certcache/     # any name but *_trust.pem
```

This grants **no trust** — it only lets the chain be drawn. Trust is always
decided against the trust-anchor stores in section 5.

---

## 7. The trust-store downloader / cache primer

`prime_trust.pl` refreshes the public trust stores (Mozilla, Chrome, Microsoft,
Apple) into the cache volume. It runs **as root** inside the container (so it can
write the root-owned `trusted-ca.d/` bundle dir) and reads `CA_CACHE`,
`TRUSTED_CA_DIR` and the proxy straight from the mounted `decode_cer.cfg` (via
`prime_trust.pl --config`), so the downloader and the web app can never drift
onto different paths or proxy. The primed **bundles** land in the root-owned
`/www/certcache/trusted-ca.d` (read-only to the web user); the per-cert
**completion cache** lands in the web-writable `/www/certcache/cache` (the
entrypoint chowns it to the web user afterwards). It **never** touches your
internal (customer) trust anchors.

### 7.1 Enabling / changing the schedule

Two mechanisms — use one:

**In-container schedule** (simplest; the time lives wherever you set the env):
- `PRIME_SCHEDULE=HH:MM` — run daily at that time, in the container's `TZ`.
  Set it in `decode_cer.env`, the kube YAML, or the Quadlet unit.
- `PRIME_SCHEDULE=` (empty) — disabled.
- `PRIME_ON_START=1` — also run once at container start.
- `PRIME_ARGS=...` — extra `prime_trust.pl` flags, kept space-free, e.g.
  `PRIME_ARGS=--email from=certcache@acme.com,to=rz@acme.com,smtp=mail.acme.com`

Example in `decode_cer.env`:
```
PRIME_SCHEDULE=03:30
PRIME_ON_START=0
```
Change the time, then `systemctl restart decode_cer` (or recreate the container).

**Host-scheduled** (systemd timer; the time is `OnCalendar`): use
`decode_cer-prime.container` + `decode_cer-prime.timer`, and leave
`PRIME_SCHEDULE` unset. Edit `OnCalendar=*-*-* 03:30:00` in the `.timer`, then:
```
systemctl --user daemon-reload
systemctl --user enable --now decode_cer-prime.timer
```

### 7.2 Running it on demand

```
./container/decode_cer-ctl.sh prime            # refresh now, in the running container
```

---

## 8. Running the service

httpd listens on **8443**; front it with 443 at your reverse proxy or firewall
(see section 9).

### 8.1 systemd — classic unit (any Podman; identical on SLES and Rocky)

```
install -m 0755 container/decode_cer-ctl.sh /usr/local/bin/decode_cer-ctl.sh
install -m 0644 container/decode_cer.service /etc/systemd/system/decode_cer.service
systemctl daemon-reload
systemctl enable --now decode_cer
systemctl status decode_cer         # start | stop | restart | reload likewise
```

`systemctl reload decode_cer` does a graceful httpd reload (re-reads config
without dropping the container).

### 8.2 systemd — Quadlet (Podman >= 4.4)

```
cp container/decode_cer.container container/decode_cer-cache.volume \
   ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user start decode_cer
```

### 8.3 podman kube play

```
podman kube play container/decode_cer-kube.yaml     # edit cfg + schedule inline first
podman kube down container/decode_cer-kube.yaml
```

### 8.4 Control script, no systemd

```
container/decode_cer-ctl.sh start      # detached, auto-restart
container/decode_cer-ctl.sh status
container/decode_cer-ctl.sh logs
container/decode_cer-ctl.sh stop
```

### 8.5 Installing the systemd units

Where each unit file goes depends on whether you run **rootful** (system-wide) or
**rootless** (per-user):

| Unit | Rootful (system-wide) | Rootless (per-user) |
|------|-----------------------|---------------------|
| `decode_cer.service` (classic) | `/etc/systemd/system/` | `~/.config/systemd/user/` |
| `decode_cer.container`, `decode_cer-cache.volume` (Quadlet) | `/etc/containers/systemd/` | `~/.config/containers/systemd/` |
| `decode_cer-prime.container` (Quadlet, oneshot) | `/etc/containers/systemd/` | `~/.config/containers/systemd/` |
| `decode_cer-prime.timer` | `/etc/systemd/system/` | `~/.config/systemd/user/` |

**Classic service (rootful):**
```
install -m 0755 container/decode_cer-ctl.sh /usr/local/bin/decode_cer-ctl.sh
install -m 0644 container/decode_cer.service /etc/systemd/system/decode_cer.service
systemctl daemon-reload
systemctl enable --now decode_cer
systemctl status decode_cer
```

**Classic service (rootless):** install `decode_cer-ctl.sh` on your `PATH`, put
the unit in `~/.config/systemd/user/`, change its `WantedBy` from
`multi-user.target` to `default.target`, then:
```
systemctl --user daemon-reload
systemctl --user enable --now decode_cer
systemctl --user status decode_cer
loginctl enable-linger "$USER"     # so it starts at boot without you logged in
```

**Quadlet:** copy the `.container` / `.volume` files into the Quadlet dir for your
scope (table above), then `systemctl [--user] daemon-reload` and
`systemctl [--user] start decode_cer`. Quadlet generates the service name from the
file name, so `decode_cer.container` becomes `decode_cer.service`. You don't
`enable` a Quadlet service — its `[Install] WantedBy=` handles boot start (plus
`loginctl enable-linger` for rootless).

**Download timer:** install `decode_cer-prime.container` into the Quadlet dir and
`decode_cer-prime.timer` into the systemd unit dir (table above), then:
```
systemctl [--user] daemon-reload
systemctl [--user] enable --now decode_cer-prime.timer
systemctl [--user] list-timers decode_cer-prime*     # verify the next run
```

After editing any unit, re-run `systemctl [--user] daemon-reload`. Logs for all of
these: `journalctl [--user] -u decode_cer` (or `-u decode_cer-prime`).

---

## 9. Ports and exposure

The container listens on **8443** so httpd runs unprivileged. You do **not** need
a port > 1024 — that choice is about how you publish on the host:

- **Rootful Podman:** publish `-p 443:8443` (or `443:443`) directly; no extra
  config.
- **Rootless Podman (recommended):** host ports < 1024 are blocked by default. To
  serve 443 you either lower `net.ipv4.ip_unprivileged_port_start=443` (sysctl),
  grant `CAP_NET_BIND_SERVICE`, or — cleanest — keep 8443 and redirect 443→8443 at
  your reverse proxy or firewall.

To change the internal port, edit `Listen 8443` and the `<VirtualHost>` line in
`httpd-decode_cer.conf`, the `EXPOSE`/healthcheck in the `Containerfile`, and the
published port in your run method.

Because the app has **no authentication by design** (nothing is stored
server-side beyond cached public intermediates/roots), keep it behind your
network ACL / reverse proxy and off untrusted networks.

---

## 10. Updating

Rebuild after pulling a new package version:

```
make container
systemctl restart decode_cer          # or: podman kube down/up, or ctl.sh restart
```

The persistent cache volume and your mounted config / TLS / trust files are
untouched by a rebuild.

---

## 11. Troubleshooting

| Symptom | Check |
|---------|-------|
| Container exits immediately | `podman logs decode_cer` — most often the TLS cert/key are missing (section 4.3) |
| "could not chown cache" warning | the cache volume is fine; only matters if downloads fail to write |
| Internal certs not trusted | root PEM present in `customer-trusted-ca.d`, readable, and (SELinux) relabelled |
| Download never runs | `PRIME_SCHEDULE` set? timezone? check `podman logs` for the schedule line |
| Legacy PFX won't open | confirm `OPENSSL_VER=3` and the 3.5.9 CLI: `podman exec decode_cer /usr/local/openssl/bin/openssl version` |
| JKS won't open | rebuild with `WITH_JAVA=1` |
