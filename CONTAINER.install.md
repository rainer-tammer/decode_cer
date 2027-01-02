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

- the OpenSSL **3.5.10** CLI with the **legacy provider** (for old PFX/PKCS12),
  installed at `/usr/local/openssl`, separate from the system OpenSSL that httpd
  uses, the same two-OpenSSL split you run on AIX. The Perl modules are built
  against it too. It has the quantum-safe algorithms and the hybrid key exchange;
- all required Perl modules (including `PDF::API2`, so the optional PDF report
  export works in the container);
- the trust-store downloader (`prime_trust.pl`) on an optional schedule.

The image is **UBI9-based**, so it runs on any host with Podman and a modern
kernel. RHEL 9, Rocky 10 and SLES 15 SP7 are all fine. The build runs
`dnf`/`cpanm` *inside* the UBI9 container, so the build host's distro is
irrelevant.

**SELinux vs AppArmor:** Rocky/RHEL enforce SELinux: the mounts need a label
(`z` or `Z`) and host files need `chcon`. SLES uses AppArmor: no label, no
`chcon`. The Quadlet units carry the labels (they have no effect on SLES), and
`decode_cer-ctl.sh` detects which host it is on; on SLES just skip the `chcon`
commands shown below. If you write a mount of your own: lower-case `z` (shared)
for the cache volume, `decode_cer.cfg` and `customer-trusted-ca.d`, because the
prime and ssh-audit units mount them too. An upper-case `Z` gives them to the
container that started last and locks the others out. Only `tls` is private to
the web container (`Z`).

---

## 2. Prerequisites

- Podman on the host (rootless recommended). Quadlet needs Podman >= 4.4; the
  classic systemd unit works with any version.
- Network access from the **build** host to pull packages (see 3.2). Your runtime
  host needs only outbound access to your proxy for the trust-store download and
  online certificate checks.

### 2.1 Installing a container runtime

If Podman is not already on the host, install it from the OS vendor repositories.
`podman-docker` adds the `docker` compatibility alias, so every `podman ...`
command in this guide also works spelled `docker ...`; `buildah` and `skopeo`
are optional image build/inspect helpers.

**SUSE Linux Enterprise Server 15 SP7** - the container tools live in a separate
Containers Module, so register it first:

```
sudo SUSEConnect -p sle-module-containers/15.7/$(uname -m)
sudo zypper install -y podman buildah skopeo podman-docker
podman --version          # e.g. podman version 4.9.5
```

**Rocky Linux / RHEL 10** - Podman is in the default AppStream repo, no extra
module subscription needed (RHEL: a base subscription; Rocky: open repos):

```
sudo dnf install -y podman buildah skopeo podman-docker
podman --version          # podman 5.x on EL10
```

Rootless is recommended on both. Quadlet (section 8.2) needs Podman >= 4.4,
which both of the above satisfy.

---

## 3. Build

### 3.1 Command

Get the package with git or as the release tarball; `README.md`, *How-To install
from git*, has the commands. Then, in the package directory:

```
make container                      # from the package root; builds decode_cer:<version>
make container OPENSSL_SHA256=<hex>  # verify the OpenSSL source checksum
make container BUILD_FORMAT=oci      # OCI image (drops the HEALTHCHECK)
make container PIN_BASE=0            # do NOT pin the base image (build from :latest)
make container BASE_IMAGE=registry.access.redhat.com/ubi9/ubi@sha256:<hex>
                                     # pin to an exact base digest you chose

# or call build.sh directly (same knobs, as environment variables):
cd container && ./build.sh
OPENSSL_SHA256=<hex> ./build.sh
```

`make container` forwards `OPENSSL_SHA256`, `BUILD_FORMAT`,
`BASE_IMAGE` and `PIN_BASE` to `build.sh`, so the two forms are equivalent (and
the environment form, `BUILD_FORMAT=oci make container`, works too). **The
image contains no JRE.** The tool reads and writes Java keystores (JKS /
JCEKS) itself, so the keystore tab works without one. The build argument
`WITH_JAVA` of releases up to 1.4.9 is gone; drop it from your build command.

**The base image is digest-pinned automatically.** Every `make container` run
pulls the ubi9 base tag, resolves its current registry digest and builds all
layers against that immutable snapshot - so the build is reproducible and a moved
`:latest` tag can never change it mid-stream. The log shows the resolved pin:

```
>> resolving base image digest for registry.access.redhat.com/ubi9/ubi:latest
   pinned: registry.access.redhat.com/ubi9/ubi@sha256:0101e9ee…
```

To rebuild against an exact digest of your choosing (e.g. one you vetted earlier),
pass it as `BASE_IMAGE=…/ubi9/ubi@sha256:<hex>` - a `BASE_IMAGE` that already
carries a digest is used verbatim with no lookup. On an air-gapped host, or one
whose base image is a local tag with no registry digest, use `PIN_BASE=0` to build
straight from the tag. The pinned digest is folded into the OpenSSL base-image
cache key, so a changed base digest also forces the OpenSSL layer to recompile on
the new base rather than silently reusing the old one.

**OpenSSL is compiled once, not every build.** `build.sh` builds OpenSSL into a
separate base image, `localhost/decode_cer-openssl:<version>` (from
`Containerfile.openssl`), and the main image copies the finished tree from it.
That base image is built only when it is missing - the first build, or after an
`OPENSSL_VERSION` bump - so subsequent `make container` runs reuse it and skip
the multi-minute compile. Force a recompile with `REBUILD_OPENSSL=1 make container`
(e.g. to pick up a new OpenSSL patch release), or drop it with
`podman rmi localhost/decode_cer-openssl:3.5.10`.

Everything generated (staged app files, the OpenSSL source, cpanm, the build
context) lands under `container/build`, which is safe to delete. Deleting it does
**not** trigger an OpenSSL recompile - that is keyed off the base image, not the
build context.

### 3.2 Where the build gets its packages

| What | From | Fetched by |
|------|------|-----------|
| Base image `ubi9/ubi` | registry.access.redhat.com (public, no subscription) | podman |
| OS packages, gcc, perl-devel, httpd, mod_ssl, openssl-devel, … | public UBI repos in the base image | `dnf` |
| Perl modules, Crypt::X509, Crypt::OpenSSL::X509/PKCS12, Crypt::PKCS10, CryptX, Crypt::Argon2 (SSH PPK v3), CGI, IO::Socket::SSL, LWP, … | CPAN | `cpanm` |
| OpenSSL 3.5.10 source + cpanm | github.com / cpanmin.us | `build.sh` |

No Red Hat subscription is needed, UBI repositories are public.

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

**Air-gapped:** drop `openssl-3.5.10.tar.gz` and `cpanm` into `container/`, and
point `dnf`/`cpanm` at your internal mirrors. The two downloads are then skipped.

### 3.3 Image size

The image is single-stage and keeps its build toolchain, so it is on the larger
side. A multi-stage split (compile OpenSSL + install the CPAN modules in a
builder stage, copy the results into a clean runtime base) roughly halves the
size; it is left out of v1 for build reliability.

---

## 4. Two configuration surfaces

Keep these straight: they are different things:

1. **`decode_cer.cfg`**, the application's own config. In the container this is
   split in two:
   - an **image base config** baked into the image at
     `/opt/decode_cer/etc/decode_cer.base.cfg` (read-only), holding the settings
     fixed by the image — the OpenSSL paths, the docroot and the cache/trust
     layout. It is loaded **first**, via the `DECODE_CER_BASE_CFG` environment
     variable set in the httpd config. You do not edit it and it is **not** the
     mounted file.
   - the **admin config** you mount read-only at `/etc/decode_cer.cfg`, loaded
     **after** the base config and overriding it. It contains **only the keys an
     operator tunes** (proxy, features, policy, branding, mail), each shown at its
     default. Image-fixed keys are deliberately absent — you never need them here.
2. **Environment**, container/runtime settings: `SERVER_NAME`, `TZ`, and the
   download schedule (`PRIME_SCHEDULE`). Set in `decode_cer.env` (used by both
   ctl and the Quadlet units) or, for `podman kube play`, inline in the kube
   YAML - **not** in `decode_cer.cfg`.

### 4.1 Editing `decode_cer.cfg`

Start from the shipped template and edit:

```
mkdir -p /etc/decode_cer
cp container/decode_cer.cfg.container /etc/decode_cer/decode_cer.cfg
```

Every key in the template is a setting you may tune; it is shown at its built-in
default. The image-fixed paths (`OPENSSL_*`, `ASSET_DIR`, `CA_CACHE`, `CRL_CACHE`,
`CONV_TMP`, `TRUSTED_CA_DIR`, `TLS_ENUM_OPENSSL_CONF`, `CUSTOMER_TRUSTED_CA_DIR`)
are **not** in this file — they come from the baked base config above and must not
be set here.

| Key | Edit? | Notes |
|-----|-------|-------|
| `PFX_EXPORT_LEGACY` | optional | `1` allows legacy-encrypted PFX export |
| `ENABLE_ONLINE_CHECK` | optional | `1` shows the **"Check a live server"** tab (live TLS inspector). Off by default - it makes the container open outbound TLS connections; egress uses the proxy above |
| `ENABLE_SSH_KEY` | optional | The **"SSH Key-tools"** tab (generate/convert SSH keys, OpenSSH + PuTTY `.ppk`) and the **"SSH Cert-tools"** tab (decode an OpenSSH `*-cert-v01@openssh.com` certificate). **On by default**; set `0` to hide both. Entirely local (no outbound), HTTPS-only. Encrypted PPK v3 files need `Crypt::Argon2`, to write and to read them (installed in the image) |
| `ENABLE_OPENPGP` | optional | The **"OpenPGP Key-tools"** tab (inspect an OpenPGP / GnuPG public key, verify its self-signatures, rate algorithms and preferences, verify detached and cleartext signatures). **On by default**; set `0` to hide it. Public keys only, entirely local (no key-server lookups) |
| `PGP_MAX_KEY_COUNT` | optional | Number of OpenPGP keys read from one request, `1` to `250` (**default 50**). The keys beyond it are counted in a note and not shown. A value below 1 is treated as 1, a value above 250 as 250. The packets read from one input (400 times the value) and the self-signatures checked in one request (20 times the value) grow with it. `make container_configure` asks for it and refuses anything that is not a number from 1 to 250 |
| `ENABLE_JWT` | optional | The **"JWT / JWS"** tab (decode a JSON Web Token and verify its signature with a JWK / JWKS, public key, certificate or, over HTTPS, an HMAC secret). **On by default**; set `0` to hide it. Fetches nothing, stores nothing |
| `ENABLE_AIA_FETCH` | optional | `1` offers AIA caIssuers fetch of a missing issuer. Off by default (outbound) |
| `AIA_MAX_URLS`, `AIA_MAX_FETCHES`, `REQ_BUDGET` | optional | bounds on AIA chasing and on one request's total outbound wall-clock time (defaults 3 / 10 / 90 s) |
| `ENABLE_PROXY`, `PROXY` | **edit** | your egress proxy, or `ENABLE_PROXY = 0` for a direct route |
| `PROXY_USER`, `PROXY_PASSWD` | if needed | uncomment for an authenticating proxy |
| `LOCAL_NETWORK` | optional | Empty: internal hosts are not limited; behind a proxy they are asked through it first, then directly. Set: these internal hosts/subnets are reached **directly** (no proxy) by the online check *and* the revocation (CRL/OCSP) lookups, and any other private target is refused. **Set it when the tool is open to the Internet.** E.g. `*.example.com, 10.0.0.0/8` |
| `PRIVATE_NETWORK` | optional | Empty: no limit. Set it only to limit access: the ranges listed here are reached only when `LOCAL_NETWORK` covers the target, also while `LOCAL_NETWORK` is empty. For public address space used inside; IPs or CIDRs. `make container_configure` asks for it |
| `TRUST_FORWARDED_PROTO` | if behind a proxy | trust `X-Forwarded-Proto: https` from a front proxy |
| `ALLOW_HEADERLESS_POST` | optional | `1` lets a form POST without `Sec-Fetch-Site`, `Origin` and `Referer` (a script) start lookups, the live server check, the SSH cipher test and the CSR e-mail (**default 0**: such a POST is decoded without them). A script should rather send `Origin: https://<host>` |
| `EXEC_TIMEOUT` | optional | Longest run of one `openssl` process in seconds, `5` to `300` (**default 30**). A CRL gets 180 s, key generation and the DH parameter check 60 s |
| `VALIDITY_PERIODE`, `INTERCEPT_CA` | optional | validity-step warning schedule; intercept-CA issuer match |
| `CONTACT_EMAIL` | optional | reserved, not shown as of 1.0.1 (the footer contact line was removed; see README) |
| `HSTS` | optional | leave default unless you have a reason to change it |
| tuning knobs | optional | `ONLINE_TIMEOUT`, `CRL_TIMEOUT`, `CRL_MAX`, `CRL_TOOBIG_TTL`, `OCSP_RETRY_DELAY`, `CA_CACHE_MAX`, `CONV_TMP_TTL`, `CONV_BUNDLE_TTL`, `MAX_POST`, `MAX_BLOCKS` — shown at their defaults |
| `ALLOW_CSR_MAIL` + `CSR_MAIL_*` + `SMTP_*` | optional | the opt-in **"Email this request"** flow on a generated CSR (section 4.5). Off by default. `CSR_MAIL_SENDER_DOMAINS` / `CSR_MAIL_RECIPIENTS` / `CSR_MAIL_MAX_RCPT` constrain the composer |
| `PRIME_CRL`, `PRIME_CRL_URLS`, `CRL_URL_MANIFEST` | optional | nightly CRL priming (section 7.4). `PRIME_CRL = 1` turns it on; off by default |
| `ALLOW_CONFIG_DISPLAY` | optional | `1` enables the read-only config viewer at `?config` (lists every variable with its default, current and allowed values; secrets are redacted). Off by default |

See `decode_cer.cfg.sample` in the package root for every available key, and
`decode_cer.base.cfg` for the image-fixed ones.

After editing `decode_cer.cfg`, **restart the container** so the change is picked
up reliably (`systemctl --user restart decode_cer`, or the rootful/`ctl`
equivalent). The app re-reads the config per request, but `decode_cer.cfg` is a
single-file bind mount: an in-place edit is seen immediately, whereas an editor
that saves by writing a new file and renaming it leaves the mount pointing at the
old inode until the container restarts. Confirm with
`podman exec decode_cer grep ENABLE_ONLINE_CHECK /etc/decode_cer.cfg`.

### 4.2 The runtime environment file

Runtime settings live in `/etc/decode_cer/decode_cer.env` - the **single config
surface** for both the ctl/podman-run path *and* the systemd/Quadlet path. The
Quadlet units (`decode_cer.container`, `decode_cer-prime.container`) load it via
`EnvironmentFile=`, and `decode_cer-ctl.sh` sources it, so you edit container
settings in **one** place. Start from the shipped template, which lists every
variable (with its default) and flags the ones you **must** change:

```
cp container/decode_cer.env.container /etc/decode_cer/decode_cer.env
# edit what you need; chmod 0600 if you put an SMTP password in it
```

At minimum set `SERVER_NAME` (your real FQDN). The container-runtime keys are
`SERVER_NAME`, `TZ`, `PRIME_SCHEDULE` (daily refresh HH:MM, or empty to use
`decode_cer-prime.timer`), `PRIME_ARGS` + `CERTCACHE_SMTP_PASSWORD` (the
trust-store downloader's optional e-mail summary, `--email=from=,to=,smtp=[,user=]`).
The remaining keys - `HOST_PORT`, `IMAGE`, `NAME`, `CACHE_VOL`, and the mount
paths `CFG` / `TLS_DIR` / `TRUST_DIR` - apply only to the ctl/podman-run path;
the Quadlet unit sets those itself (`Image=`, `PublishPort=`, `Volume=`).

```
SERVER_NAME=cert.acme.com
TZ=Europe/Berlin
PRIME_SCHEDULE=03:30
PRIME_ARGS=--email=from=certcache@acme.com,to=rz@acme.com,smtp=mail.acme.com
```

> **Keep every value shell-safe** (no spaces, no quotes): the file is parsed both
> as `/bin/sh` (ctl) and as a podman env-file (Quadlet). The `--email=` form
> (equals, no space) exists for exactly this reason.
>
> `make container_configure` writes this file for you. `podman kube play` is the
> one exception: it carries these settings inline as the Pod `env:` entries in
> `decode_cer-kube.yaml`, not from this file.

### 4.3 TLS certificate

Provide a certificate from your internal CA (no self-signed: the tool is for an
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

### 4.4 Directories, mounts and permissions

Two trees on the host, with opposite roles: `/etc/decode_cer` is admin-owned
**configuration** that the container sees **read-only**, and the
`decode_cer-cache` volume is the **only writable** area.

**Host config tree — `/etc/decode_cer`** (created by `make container_install`;
owned by root; the container mounts it read-only):

| Host path | Owner / mode | In container (mode) | Holds |
|---|---|---|---|
| `/etc/decode_cer/` | `root:root 0755` | — | config root |
| `/etc/decode_cer/decode_cer.cfg` | `root:root 0644` | `/etc/decode_cer.cfg` (**ro**) | admin-tunable application config² |
| `/etc/decode_cer/decode_cer.env` | `root:root 0644`¹ | loaded via `EnvironmentFile=` (not mounted) | runtime env (SERVER_NAME, PRIME_ARGS, …) |
| `/etc/decode_cer/tls/` | `root:root 0700` | `/etc/decode_cer/tls` (**ro**) | `server.crt` + `server.key` |
| `/etc/decode_cer/customer-trusted-ca.d/` | `root:root 0755` | same path (**ro**) | your internal CA roots |

¹ `chmod 0600` if you put an SMTP password (`CERTCACHE_SMTP_PASSWORD`) in it.

² Only admin-tunable keys. The image-fixed settings (OpenSSL paths, docroot,
cache/trust layout) live in a baked, read-only base config at
`/opt/decode_cer/etc/decode_cer.base.cfg`, loaded before this file via
`DECODE_CER_BASE_CFG` (set in the httpd config) and overridden by it. It is not
mounted and needs no admin action.

**Cache volume — `decode_cer-cache`**, mounted **read-write** at `/www/certcache`
(host path `/var/lib/containers/storage/volumes/decode_cer-cache/_data` for a
rootful install; under `~/.local/share/containers/...` for rootless). The mount
root and `trusted-ca.d` stay **root**-owned so the web user cannot swap them; the
working dirs are owned by the in-container web user (`apache`):

| Path in volume | Owner / mode | Written by | Holds |
|---|---|---|---|
| `/www/certcache/` (root) | `root:root 0755` | entrypoint (setup) | mount root; root-owned on purpose |
| `cache/` | `apache 0700` | web app | harvested CA completion certs (sha256-named) |
| `crl/` | `apache 0700` | web app + primer (when `PRIME_CRL=1`) | downloaded/primed CRL indexes (`CRL_CACHE`) |
| `tmp/` | `apache 0700` | web app | conversion scratch |
| `trusted-ca.d/` | `root:root 0755` | the primer (as root) | primed public bundles (mozilla/chrome/microsoft/apple) |
| `ssh_rating/` | `root:root 0755`, file `0644` | entrypoint (seeds from the image) | SSH cipher-test ratings table (`SSH_AUDIT_DB`); refresh with `gen_ssh_audit_db.pl` |
| `spool/` | `apache 0700` | web app | CSR mail send log (`email.log`); a sibling of the caches, laid out by the entrypoint |

So every writable path lives inside the one `decode_cer-cache` volume; everything
under `/etc/decode_cer` is read-only to the container by design — the web user
can neither trust its own roots nor replace the TLS key. The entrypoint creates
and re-permissions the four volume sub-dirs on each start, so an empty volume is
populated automatically; `customer-trusted-ca.d` is **not** copied into the
volume (it is read directly from its read-only mount).

### 4.5 Email a request *(opt-in)*

The generated-CSR page can mail the request to your CA / IT team (compose →
preview → confirm → send; decoded summary in the body, the raw `.csr` attached).
It is **off by default** and, because the app has no auth of its own, should run
only behind your network ACL. See the README for the full flow and security
model; this is the container-specific wiring.

Set it up with the interactive configurator (it grew an e-mail section):

```
make container_configure        # answer "Enable the CSR e-mail composer" = 1
```

or edit `decode_cer.cfg` directly (keys live in the application config, **not**
`decode_cer.env`):

| Key | Example | Notes |
|---|---|---|
| `ALLOW_CSR_MAIL` | `1` | master switch (off by default) |
| `SMTP_ENVELOPE_FROM` | `noreply@acme.com` | envelope `MAIL FROM`; mandatory when on |
| `SMTP_SERVER` | `mail.acme.com` | host or `host:port` (default port 25) |
| `SMTP_PORT` | *(empty)* | explicit port > `:port` in server > TLS default (25 / 465) |
| `SMTP_TLS` | `off` | `off` \| `starttls` \| `ssl` (image ships `IO::Socket::SSL` + `Net::SSLeay`) |
| `SMTP_USER` / `SMTP_PASSWORD` | *(empty)* | `AUTH LOGIN`, only when a user is set |
| `SMTP_PASSWORD_FILE` | *(empty)* | read the password from a `0600` file instead (see below) |
| `SMTP_REPLY_TO` | `from` | `from` (requester) \| `envelope` |
| `SPOOL_DIR` | *(empty)* | mail spool dir; empty = `/www/certcache/spool` (sibling of the caches, laid out by the entrypoint, persisted) |
| `EMAIL_LOG` | *(empty)* | defaults to `<SPOOL_DIR>/email.log` |

**Where the password goes.** `decode_cer.cfg` is mounted **read-only** and is
parsed only by Perl (no shell/env-file double-parse), so an inline
`SMTP_PASSWORD` is safe to place there — the same as the existing `PROXY_PASSWD`.
It is, however, world-readable (`0644`). To keep the secret out of that file, use
`SMTP_PASSWORD_FILE`: write the password to a `0600` file, add a **read-only bind
mount** for it in `decode_cer.container` (the config dir is mounted file-by-file,
so the secret needs its own mount), and point `SMTP_PASSWORD_FILE` at the
in-container path. Do **not** put the SMTP password in `decode_cer.env` — that
file is parsed both as `/bin/sh` and as a podman `--env-file`, which disagree on
quoting.

**TLS modules** for `starttls`/`ssl` (`IO::Socket::SSL`, `Net::SSLeay`) and the
CSR decoder (`Crypt::PKCS10`) are already in the image; `Net::SMTP` is in
`perl-core`. If a TLS mode is set but its modules were somehow absent, the
pre-flight hides the mail section and says why — it never sends in clear.

**Egress.** Sending opens an outbound SMTP connection from the container to your
relay over the (configurable-subnet) container network; allow that egress.

---

## 5. The three trust stores

| Store | Where | Writable by the app? | Grants trust? |
|-------|-------|----------------------|---------------|
| CA completion cache + downloaded public bundles | persistent **volume** `/www/certcache` | yes | no, completion only |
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
- **Accepted file names and formats.** Files ending in `.pem`, `.crt`, `.cer`,
  `.cert` or `.der` are read; any other extension is ignored. PEM (one or more
  `-----BEGIN CERTIFICATE-----` blocks) and raw DER are both accepted, so a root
  exported as `acme-root.crt` or binary `acme-root.der` is picked up as well.
- **Admin-owned, read-only to the web user.** This is a security requirement:
  anyone who could write here could have their own root trusted. That's why it is
  a separate read-only mount, never the writable cache volume.
- **Not group- or world-writable.** The tool goes by the mode bits, also on a
  read-only mount: a directory or certificate file with group or world write
  permission (for example after `mkdir` under umask 002) makes the whole
  directory unusable as a trust store. It is then left out of trust
  verification and every page shows a red banner: *Trust store customer
  (`CUSTOMER_TRUSTED_CA_DIR`) is WEB server writable!* Fix: `chmod 0755` the
  directory and `chmod 0644` the files. The same rule holds for the primed
  bundles in `trusted-ca.d` (banner: *public (`TRUSTED_CA_DIR`)*), which the
  entrypoint and the primer keep at `root:root`, and for the reference files
  the primer writes next to them (CT log list, Chrome distrust list, TLS
  policy; banner: *Reference file ... is WEB server writable!*).
- To **untrust** a root, remove its file.
- No rebuild or container restart is needed: the directory is read each request.

### 6.2 To help chain completion with an internal intermediate

Usually automatic: decode any certificate that carries the intermediate and it is
harvested into the cache. To seed one manually into the writable cache volume:

```
podman cp intermediate.pem decode_cer:/www/certcache/     # any name but *_trust.pem
```

This grants **no trust**: it only lets the chain be drawn. Trust is always
decided against the trust-anchor stores in section 5.

---

## 7. The trust-store downloader / cache primer

`prime_trust.pl` refreshes the public trust stores (Mozilla, Chrome, Microsoft,
Apple) into the cache volume, and also fetches the **Certificate Transparency log
list** (`ct-logs.tsv`, for SCT signature verification — bootstrap-fetching and
pinning the Google signing key on first run; `--no-ct` / `--ct-refresh-key`
control it). The image ships `CryptX`, so SCT verification works. It runs **as
root** inside the container (so it can write the root-owned `trusted-ca.d/` bundle
dir) and reads `CA_CACHE`, `TRUSTED_CA_DIR`, the proxy and the `CT_LOG_*` settings
straight from the mounted `decode_cer.cfg` (via `prime_trust.pl --config`), so the
downloader and the web app can never drift onto different paths or proxy. The primed **bundles** land in the root-owned
`/www/certcache/trusted-ca.d` (read-only to the web user); the per-cert
**completion cache** lands in the web-writable `/www/certcache/cache` (the
entrypoint chowns it to the web user afterwards). It **never** touches your
internal (customer) trust anchors.

### 7.1 Enabling / changing the schedule

Two mechanisms: use one:

**In-container schedule** (simplest; the time lives wherever you set the env):
- `PRIME_SCHEDULE=HH:MM`: run daily at that time, in the container's `TZ`.
  Set it in `decode_cer.env` (Quadlet and ctl) or inline in the kube YAML.
- `PRIME_SCHEDULE=` (empty), disabled.
- `PRIME_ON_START=1`, also run the downloads once at container start: the
  trust stores and, while the SSH cipher test is enabled, the SSH ratings
  table (see 7.5). With `PRIME_ON_START=0`, the default, nothing is fetched at
  start and the cache volume is used.
- `PRIME_ARGS=...`, extra `prime_trust.pl` flags, kept space-free, e.g.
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

### 7.3 E-mailing a summary

The downloader e-mails a summary table after each trust-store run - both the
**scheduled** run and the **on-demand** `decode_cer-ctl.sh prime`. It is
configured with `prime_trust.pl`'s `--email` flag, passed through the
`PRIME_ARGS` environment variable - `from=`, `to=` and `smtp=` are required:

```
# Quadlet AND classic service / ctl.sh -> one place, decode_cer.env:
PRIME_ARGS=--email=from=certcache@example.com,to=ops@example.com,smtp=mail.example.com

# kube only (carries env inline in decode_cer-kube.yaml):
- name: PRIME_ARGS
  value: "--email=from=certcache@example.com,to=ops@example.com,smtp=mail.example.com"
```

The Quadlet units load `decode_cer.env` via `EnvironmentFile=`, so `PRIME_ARGS`
is set once there and reaches both the scheduled prime and the web container. The
`decode_cer-ctl.sh prime` command forwards it into the `podman exec` (which does
**not** inherit the container's start-up environment on its own), and the
container entrypoint also recovers it from PID 1 as a fallback - so the manual
prime mails exactly like the scheduled one.

**Write it as `--email=` (equals, no space).** The env file is parsed both as a
shell file and as a podman env-file, and systemd/shell split on whitespace, so
`--email from=...` would truncate `PRIME_ARGS` to just `--email` and no mail is
sent. The value itself must stay comma-separated and space-free.

> **Config-driven alternative.** The SMTP settings can instead live in the mounted
> `decode_cer.cfg` as `SMTP_ENVELOPE_FROM` (`from=`), `SMTP_SERVER[:SMTP_PORT]`
> (`smtp=`), `SMTP_TLS`, `SMTP_USER` / `SMTP_PASSWORD[_FILE]` and `PRIMER_EMAIL_TO`
> (`to=`). Then `PRIME_ARGS=--email` (bare, no value) is enough to mail the summary,
> and no address or server lands in `PRIME_ARGS`. Anything you do put on `--email=`
> still overrides the config.

- Authenticating relay: add `,user=you@example.com` and supply the password out
  of band - `CERTCACHE_SMTP_PASSWORD=...` (env) or `,passwordfile=/path` - never
  inline (where `ps` could read it).
- STARTTLS is used automatically when the server offers it; `,tls=require` forces
  it, `,tls=off` disables it. Use `smtp=host:port` for a non-25 port such as 587.
  Implicit-TLS port 465 is not supported (STARTTLS only).
- SMTP goes **direct** (not through the HTTP proxy), so an internal relay must be
  reachable from the container.

Test it without waiting for the schedule (prints the HTML instead of sending):

```
podman exec -u root decode_cer /usr/bin/perl /opt/decode_cer/bin/prime_trust.pl \
    --config /etc/decode_cer.cfg --dry-run \
    --email=from=certcache@example.com,to=ops@example.com,smtp=mail.example.com
```

Replace `--dry-run` with `--run` to actually fetch and send (one of the two is
required - a bare `prime_trust.pl` just prints help); any failure is printed as
`e-mail summary failed: ...`. The scheduled prime and `decode_cer-ctl.sh prime`
already pass `--run` for you via the entrypoint, so you only add it for a manual
direct invocation like the one above.

### 7.4 CRL priming (revocation lists)

The primer can also download CRLs during the nightly run, so interactive
revocation checks hit the warm cache instead of waiting on a live fetch. It is
**off by default** and gated by `PRIME_CRL` in the mounted `decode_cer.cfg`:

```
PRIME_CRL = 1
```

With that set, the scheduled prime (and `decode_cer-ctl.sh prime`) harvests CRL
distribution-point URLs from the cached intermediate CAs and from the web app's
URL manifest (`CRL_URL_MANIFEST`, appended to as certificates are decoded),
downloads each list, verifies its signature against the trust bundles and your
internal CAs (`customer-trusted-ca.d`), indexes the revoked serials, and stores a `.idx` under the CRL cache. Cache validity
follows each CRL's own `nextUpdate`, so a list is re-fetched only when it is due.
Add fixed URLs with `PRIME_CRL_URLS` (comma-separated) for CDPs that no cached
cert advertises. The base config sets `OPENSSL_BIN=/usr/local/openssl/bin/openssl`
and the primer uses it for signature verification; no extra flag is needed.

An address from the cached CAs or the manifest comes from an upload in the end,
so the primer puts it through an address guard. A loopback, link-local or
reserved address is never fetched, nor a redirect to one. Internal (private)
addresses are not limited while `LOCAL_NETWORK` in `decode_cer.cfg` is empty;
no list of internal networks is needed. With `LOCAL_NETWORK` set, an internal
host must be covered by it, or the address must come from a certificate of a
trusted CA (a CA in a trust store, the customer store included), which the
web app notes in the manifest. The ranges in `PRIVATE_NETWORK` are limited in
the same way, also while `LOCAL_NETWORK` is empty. A refused address shows in the job log
(`decode_cer-ctl.sh logs`, `crl-cache: not fetched (refused: ...)`) and in the
count of the summary line. An address in `PRIME_CRL_URLS` is your own and is
fetched as it is. Set `LOCAL_NETWORK` on an installation that is open to the
Internet.

Whether a stored index is still fresh is not decided by the root process: the
index is a file of the web user, so a child process that has given up root
reads it. The units keep `CAP_SETUID` and `CAP_SETGID` for that (the web
server needs them as well); if you tighten the capability set and remove them,
priming still works, but every list is fetched again on each run.

The CRL cache path comes from `CRL_CACHE` in the base config
(`/www/certcache/crl`). The **same** key is read by the web app, so both sides
stay on one path. The `entrypoint.sh` creates that directory and chowns it to the
web user, so the primer (running as root) and the web app can both write it. If
you point `CRL_CACHE` somewhere the entrypoint does not pre-create, the primer
prints a loud `crl-cache: CREATED ...` warning and, when it finds the dir
root-owned, a `crl-cache: ... is owned by root` warning, because the web app
would then be locked out of updating the indexes.

No schedule change is needed; CRL priming piggybacks on the existing
`PRIME_SCHEDULE` / timer. Force a full refresh past still-valid caches with
`PRIME_ARGS=--force-crl`.

**Internal CA CRLs behind the proxy.** Nothing has to be listed. When a proxy is
configured, the primer sends each request through it, and when the proxy does
not deliver the CRL of an internal host, e.g. `http://idmca01.internal/ca.crl`,
the primer asks that host once directly. A host in `LOCAL_NETWORK` (hostname
globs, single IPs or CIDRs) or in `PRIME_ARGS=--proxy-exclude=HOST,SUBNET` is
asked directly first, and through the proxy only if it cannot be reached. The CRL is
kept when it verifies: put the certificate of the issuing CA into
`/etc/decode_cer/customer-trusted-ca.d`, after a renewal with a new key both
certificates. With the systemd timer, use the `decode_cer-prime.container` of
1.4.11 or later: it mounts that directory; the earlier one did not.

### 7.5 Refreshing the SSH ratings table

The **SSH cipher test** (`SSH_AUDIT_ENABLE=1`) rates a server's algorithms
against a table seeded onto the cache volume at `/www/certcache/ssh_rating/`
(see §6). The image refreshes it from ssh-audit's upstream source in place,
writing as root (the dir is root-owned; the web app only reads it).

**At startup:** the table follows `PRIME_ON_START`, like the trust stores.
With `PRIME_ON_START=1` and `SSH_AUDIT_ENABLE=1` the entrypoint refreshes it
once as the container starts. That never blocks startup: a failed refresh
keeps the seeded (or previous) table. The log shows the run as
`gen_ssh_audit_db: start` / `done`, and it uses `SSH_AUDIT_ARGS` like the
scheduled one, so with `--email` in it that start mails the summary as well.
With `PRIME_ON_START=0`, the default, nothing is fetched at start: the table
of the cache volume is used, or the image seed on a new volume, and the log
says so in one line.

**On demand:**
```
./container/decode_cer-ctl.sh ssh-audit-db     # refresh now, in the running container
```

**Scheduled** (weekly by default): install the oneshot Quadlet unit + timer,
parallel to the prime units:
```
systemctl --user daemon-reload
systemctl --user enable --now decode_cer-ssh-audit.timer   # OnCalendar=Mon *-*-* 04:20:00
```

**E-mail + safety.** Set `SSH_AUDIT_ARGS=--email` in `decode_cer.env` (reusing
the same `SMTP_*` / `PRIMER_EMAIL_TO` keys and `CERTCACHE_SMTP_PASSWORD` as the
prime mailer) to mail a summary after each refresh: the counts, the diff against
the prior table, and the full table. If ssh-audit changes `ssh2_kexdb.py`'s
format so the parser no longer understands it, the refresh **keeps the existing
table**, mails a **warning** instead, and exits 2 (the Quadlet unit treats 2 as
success, so the timer does not flap) - a good table is never overwritten by a
half-parsed one.

---

## 8. Running the service

httpd listens on **8443**; front it with 443 at your reverse proxy or firewall
(see section 9).

**Quick path - `make container_install`.** Instead of the manual steps in 8.1-8.5,
one target does the whole deployment: it creates `/etc/decode_cer` (config + env,
**kept** if they already exist), installs the Quadlet units and the control
script, and runs `daemon-reload`.

```
make container                      # build the image first (if not already)
make container_install              # system-wide as root; add SCOPE=user for rootless
make container_configure            # interactively set env + cfg (optional; see below)
# -> then: put the TLS cert in /etc/decode_cer/tls/ and
#    systemctl [--user] start decode_cer   (the installer prints these steps)
make container_uninstall            # stop + remove units and the control script
make container_uninstall PURGE=1    # also delete /etc/decode_cer and the cache volume
```

`SCOPE=system` uses `/etc/containers/systemd` + `systemctl`; `SCOPE=user` uses
`~/.config/containers/systemd` + `systemctl --user` (default: system as root, user
otherwise). The installer never overwrites an existing config, env file or TLS
cert; it does refresh the Quadlet units and control script. It does not build the
image or start the service. The manual sections below document the same steps if
you prefer to run them yourself or need the classic (non-Quadlet) unit.

**`make container_configure`** is an optional interactive helper that sets the
values most deployments change — in `decode_cer.env` (`SERVER_NAME`, `HOST_PORT`,
`TZ`, `PRIME_SCHEDULE`, and the prime e-mail) and in `decode_cer.cfg`
(`ENABLE_ONLINE_CHECK`, `ENABLE_PROXY`, `PROXY`, `LOCAL_NETWORK`,
`CONTACT_EMAIL`). It seeds either file from its template if missing, shows the
current/default for each key (Enter keeps it), and writes the answers in place.
`decode_cer.cfg` is re-read per request so cfg changes take effect at once;
`decode_cer.env` changes apply only after `systemctl [--user] restart decode_cer`.
You can always edit the two files by hand instead.

> The `make container*` targets exist only on **Linux** (they need podman;
> Quadlet needs podman >= 4.4). `Makefile.PL` omits them on every other platform,
> so on AIX the Makefile has just the normal build/test/install targets and
> `make container` reports an unknown target — the native (non-container) install
> is unaffected. If you invoke the container scripts directly (`./build.sh`,
> `./install.sh`), they self-guard via `preflight.sh` and refuse to run off
> Linux/podman.

### 8.1 systemd: classic unit (any Podman; identical on SLES and Rocky)

```
install -m 0755 container/decode_cer-ctl.sh /usr/local/bin/decode_cer-ctl.sh
install -m 0644 container/decode_cer.service /etc/systemd/system/decode_cer.service
systemctl daemon-reload
systemctl enable --now decode_cer
systemctl status decode_cer         # start | stop | restart | reload likewise
```

`systemctl reload decode_cer` does a graceful httpd reload (re-reads config
without dropping the container).

### 8.2 systemd: Quadlet (Podman >= 4.4)

```
mkdir -p ~/.config/containers/systemd/      # the Quadlet dir doesn't exist by default
cp container/decode_cer.container container/decode_cer-cache.volume \
   container/decode_cer.network ~/.config/containers/systemd/
systemctl --user daemon-reload
systemctl --user start decode_cer
```

(Rootful instead of rootless: use `/etc/containers/systemd/` as the Quadlet dir
and drop `--user` from the `systemctl` commands - see the table in 8.5.)

### 8.3 podman kube play

```
podman kube play container/decode_cer-kube.yaml     # edit cfg + schedule inline first
podman kube down container/decode_cer-kube.yaml
```

The ConfigMap in the YAML carries the config inline. Its *tool gates* block
lists every tile switch (`ENABLE_ONLINE_CHECK`, `ENABLE_AIA_FETCH`,
`ENABLE_SSH_KEY`, `SSH_AUDIT_ENABLE`, `ENABLE_OPENPGP`, `ENABLE_JWT`,
`ALLOW_CSR_MAIL`) with the application default, and `PGP_MAX_KEY_COUNT`; set a
value there and re-run `podman kube play --replace`. With `SSH_AUDIT_ENABLE = 1`, also
uncomment the `SSH_AUDIT_SCHEDULE` env entry so the ratings table is refreshed
weekly.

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
| `decode_cer.container`, `decode_cer-cache.volume`, `decode_cer.network` (Quadlet) | `/etc/containers/systemd/` | `~/.config/containers/systemd/` |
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

**Quadlet:** copy the `.container`, `.volume` and `.network` files into the
Quadlet dir for your scope (table above), then `systemctl [--user] daemon-reload` and
`systemctl [--user] start decode_cer`. Quadlet generates the service name from the
file name, so `decode_cer.container` becomes `decode_cer.service`. You don't
`enable` a Quadlet service: its `[Install] WantedBy=` handles boot start (plus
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
a port > 1024; that choice is about how you publish on the host:

- **Rootful Podman:** publish `-p 443:8443` (or `443:443`) directly; no extra
  config.
- **Rootless Podman (recommended):** host ports < 1024 are blocked by default. To
  serve 443 you either lower `net.ipv4.ip_unprivileged_port_start=443` (sysctl),
  grant `CAP_NET_BIND_SERVICE`, or, cleanest, keep 8443 and redirect 443→8443 at
  your reverse proxy or firewall.

To change the internal port, edit `Listen 8443` and the `<VirtualHost>` line in
`httpd-decode_cer.conf`, the `EXPOSE`/healthcheck in the `Containerfile`, and the
published port in your run method.

Because the app has **no authentication by design** (nothing is stored
server-side beyond cached public intermediates/roots), keep it behind your
network ACL / reverse proxy and off untrusted networks.

### 9.1 Container subnet (avoiding a 10.88.0.0/16 clash)

By default Podman puts the container on its built-in bridge, subnet
**`10.88.0.0/16`**. If your site routes `10.88.0.0/16` (or any address in it),
the container's own address collides with a real route and the service is
unreachable. decode_cer ships a dedicated network so you can pick a free subnet:

- **Quadlet:** `decode_cer.network` (installed by `make container_install`)
  defines the network. Edit its `Subnet=` to a free RFC1918 range, then
  `systemctl [--user] daemon-reload && systemctl [--user] restart decode_cer`.
- **ctl / `podman run`:** set `SUBNET=` (and optionally `NETWORK=`, default
  `decode_cer`) in `decode_cer.env`; `decode_cer-ctl.sh` creates that network on
  first `start`. Leaving `SUBNET` empty keeps Podman's default bridge.
- **`podman kube play`:** Pod networking is set at `play` time
  (`--network`); it does not read these.

Confirm what the container actually got with `podman exec decode_cer ip -4 a`.
To remove a network you created, `podman network rm decode_cer` (the
`container_uninstall` residuals list reminds you of this).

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
| Container exits immediately | `podman logs decode_cer`, most often the TLS cert/key are missing (section 4.3) |
| "could not chown cache" warning | the cache volume is fine; only matters if downloads fail to write |
| Internal certs not trusted | root PEM present in `customer-trusted-ca.d`, readable, and (SELinux) relabelled; no red banner *Trust store ... is WEB server writable!* on the page (if there is: `chmod 0755` the directory, `chmod 0644` the files) |
| "Permission denied" in the cache or on `decode_cer.cfg` after a prime run (SELinux host) | a unit from before 1.4.11 with `:Z` on a shared mount; install the current units and restart |
| A page of the online check ends in the middle, `timeout specified has expired` in `podman logs` | an image before 1.4.12.1 stops a page after 60 s without output; rebuild it. A reverse proxy in front needs a read timeout above `REQ_BUDGET` (90 s) too |
| Download never runs | `PRIME_SCHEDULE` set? timezone? check `podman logs` for the schedule line |
| Legacy PFX won't open | confirm `OPENSSL_VER=3` and the 3.5.10 CLI: `podman exec decode_cer /usr/local/openssl/bin/openssl version` |
| JKS won't open | the page names the reason (wrong store password, not a JKS/JCEKS file). No JRE is needed; a `.p12` belongs in the PKCS#12 tab |

### 11.1 Read-only root filesystem and its probe

**The shipped Quadlet unit runs the container with a read-only root filesystem**
(`ReadOnly=true`). All persistent state is on the cache volume (`/www/certcache`)
and the read-only config mounts; the only root-FS paths that stay writable are
runtime scratch, provided as tmpfs by the unit:

```ini
ReadOnly=true
Tmpfs=/run              # Apache runtime dir (entrypoint recreates /run/httpd)
Tmpfs=/tmp              # generic scratch
Tmpfs=/var/log/httpd    # Apache logs (ephemeral; use `podman logs` for a record)
```

Apache's logs are therefore ephemeral — they live on the tmpfs and are lost on
restart. Use `podman logs decode_cer` (or the journal) for anything you need to
keep; the CA/CRL cache and the mail spool persist on the cache volume as before.
To opt out, set `ReadOnly=false` (or remove the `Tmpfs=` lines) in
`decode_cer.container`.

**The probe** is a built-in diagnostic that reports, per path, whether the web
user can write it — so you can confirm the mounts after a change. It is
**triple-gated** and therefore safe to leave in the image:

1. it is **enabled only when** either `DECODE_CER_RWPROBE=1` — the master switch in
   `decode_cer.env.container`, which **defaults to `0`** — or `ALLOW_RWPROBE=1` in
   the config, **and**
2. **only on** a `?rwprobe=1` request.

With both switches off a visitor's `?rwprobe=1` does nothing. It discloses only
directory writability and the configured paths — no secrets, no file contents.

The probe is **not container-only** — with `ALLOW_RWPROBE=1` in `decode_cer.cfg` it
also runs on a native AIX/Linux install, where it checks the same thing the useful
way: that the web user owns/can-write the caches (`CA_CACHE`, `CRL_CACHE`,
`CONV_TMP`, the spool) and that the root-seeded trust stores stay read-only to it.
In a container it additionally reports the fixed image paths (`/opt/decode_cer`,
`/run/httpd`, `/tmp`) and doubles as the read-only-root-FS check.

To use it: set `DECODE_CER_RWPROBE=1` in `/etc/decode_cer/decode_cer.env`,
`systemctl [--user] restart decode_cer`, then open the landing page with the
query parameter — `https://<host>:8443/cgi-bin/decode_cer.mpl?rwprobe=1` — and a
verdict table is printed below the tiles. Set it back to `0` when done. While the
switch is on, the **About** dialog (title-bar logo) also shows a *File-system
probe* link to it, alongside the *Configuration* link.

Each row is a path the container touches at runtime:

| Needs | Paths | Expected | If it differs |
|-------|-------|----------|---------------|
| **RW** (the web app writes it) | `/www/certcache/{tmp,cache,crl,spool}`, `/run/httpd`, `/tmp` | `WRITABLE` → **OK** | `READ-ONLY`/`MISSING` → add a tmpfs/volume for it |
| **RO** (web user only reads) | root FS `/opt/decode_cer`, docroot, and the admin-seeded `trusted-ca.d` / `customer-trusted-ca.d` trust stores | `READ-ONLY`/`MISSING` → **OK** | `WRITABLE` on the root FS means the root FS isn't read-only |

The two trust stores are **read-only to the web user by design** — the entrypoint
makes the anchors root-owned (`0755`) while the caches are web-owned (`0700`), and
`prime_trust.pl`/the admin seed the anchors at start-up. So `READ-ONLY` there is
the correct, healthy result, not a missing mount. In a correctly mounted
read-only container every **RW** row reads `WRITABLE` and every **RO** row reads
`READ-ONLY` (or `MISSING` for an unused optional path).

The probe lives in one marked block (`# >>> RWPROBE … # <<< RWPROBE`) in
`decode_cer.mpl`; leaving it in costs nothing because it is inert unless the
switch is on.
