# decode_cer — Feature Overview

**decode_cer** (the *Certificate Toolbox*) is a self-hosted, web-based X.509
toolbox written in Perl (CGI or mod_perl). It decodes and validates
certificates, keys, CSRs, CRLs, PKCS#12/PFX and Java keystores, inspects live
TLS servers, and converts between formats — all server-side, with no external
service calls and no client-side crypto. It runs natively on AIX and Linux, or
as a Podman container.

> This page lists what the tool can do. For installation, configuration keys and
> security internals, see the `README` and `CONTAINER.install` docs that ship
> with the package. Reflects **v1.0.7**.

---

## The tools

The home page is a grid of tool tiles; only the tools your deployment supports
are shown. Each tile is bookmarkable (`?tool=<id>`) and opens its own form.

| Tile | What it does |
|---|---|
| **Decode PEM/DER** | Decode one or many certificates, keys, CSRs, CRLs and PKCS#7 bundles |
| **Generate CSR** | Build a PKCS#10 CSR from a certificate's subject/SAN, with a new or existing key |
| **PKCS#12 / PFX** | Open a password-protected `.pfx`/`.p12`, decode its contents, export formats |
| **Java KeyStore** | Read `.jks` / `.jceks` keystores via a `keytool` bridge (included by default) |
| **Check a live server** | Open a TLS connection to `host:port` and inspect the chain the server actually serves |
| **Trust Store Viewer** | Browse the public root stores (incl. distrusted) and your enterprise CAs; view any cert, download PEM |
| **Cached CA Viewer** | Browse the harvested intermediates/roots used to complete chains; view any cert, download PEM |

An **About** dialog (click the title-bar logo) shows the tool version, OpenSSL
version, run mode (CGI or mod_perl) and deployment environment
(native vs. container), plus licence.

---

## Input & formats

- **Paste and/or upload**, combined into one decode: paste PEM text and/or select
  one or more files (`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.p7b`, `.p7c`,
  `.crl`, …).
- **PEM, binary DER and PKCS#7** are all accepted; binary DER and PKCS#7 bundles
  are converted to PEM automatically (binary must be uploaded as a file, not
  pasted).
- **Many blocks at once** — any number of PEM blocks pasted together; text
  outside the `BEGIN/END` markers is ignored.
- Encrypted PKCS#8 DER private keys are accepted (decoded with the passphrase
  field, over HTTPS).
- One request body, capped at a configurable size (default 4 MiB).

## What it decodes

- **Certificates** — full subject/issuer DN and components, version, serial
  (hex + decimal), validity window and status, public-key algorithm and size,
  signature algorithm, SAN, key usage / extended key usage (named, with the raw
  OID on hover), basic constraints, CRL distribution points, certificate
  policies, subject/authority key identifiers, and MD5/SHA-1/SHA-256
  fingerprints. Non-ASCII DN fields (UTF-8) render correctly.
- **Role markers** — *Root-CA* / *Intermediate-CA* pills (read from
  `basicConstraints`), plus a grey *Cached* pill for certs pulled from the CA
  cache to complete a chain.
- **CSRs (PKCS#10)** — subject, key algorithm/size, signature algorithm,
  requested extensions, and a self-signature check.
- **Private keys** — type, size/curve and **public parameters only** (the
  private scalar is never shown); processed over **HTTPS only**.
- **CRLs** — issuer, this/next-update, current-or-superseded status, revoked
  count and a sample of revoked serials.
- **SPKI pin** (`pin-sha256`) shown per certificate alongside the fingerprints,
  each with a copy-to-clipboard button.

---

## Validation & checks

- **Trust verification** — a pure-Perl chain-and-dates *membership* check (no
  `openssl verify`) against **every** available trust store, reporting
  *trusted / untrusted / distrusted / expired*. Controlled by a **Validate
  trust** checkbox.
- **Multi-store** — validated against Mozilla, **Chrome**, **Microsoft** and
  **Apple** root stores side by side, as a per-store table; a chain can read
  TRUSTED under some stores and DISTRUSTED under another.
- **Customer / Enterprise anchors** — a drop-in directory of your own internal
  roots (admin-owned, read-only) that appears as its own trust column and also
  helps complete chains. Accepts `.pem`, `.crt`, `.cer`, `.cert` and `.der`
  (PEM or binary).
- **Cross-signing aware** — anchors are matched by public key (SPKI), not just
  fingerprint, so cross-signed and brand-new cross-signed roots validate
  correctly (e.g. Let's Encrypt ISRG Root YR/YE via X1/X2).
- **Browser-distrust warning** — flags chains whose anchor is under a browser
  distrust constraint (e.g. Chrome `SCTNotAfter`, affected Sectigo legacy roots),
  compared against the leaf's earliest embedded SCT.
- **Embedded SCTs** (Certificate Transparency, RFC 6962) — each leaf SCT shown
  with millisecond precision.
- **Expiry countdown** and **hostname ↔ SAN/CN match** (RFC 6125; several
  comma-separated names, each reported).
- **Security warnings** — weak RSA (< 2048), SHA-1/MD5 signature, self-signed
  leaf, expired / not-yet-valid.
- **Validity-period warning by issue date** — the max leaf lifetime cap
  (825 → 398 → 200 → 100 → 47 days) is applied as a schedule keyed on the
  certificate's `notBefore`; internal (non-public) certs are exempt with a note.
- **Key / request matcher** — when a cert, key and/or CSR are pasted together,
  reports whether they share a public key (cert↔key, cert↔CSR, key↔CSR).
- **Intercepting-proxy detection** — flags certificates minted by a configured
  TLS-inspection proxy with a prominent banner, in every flow.

### Revocation

- **CRL check** (opt-in) — fetched server-side, parsed once and cached as a
  compact on-disk serial index until `nextUpdate`; result *good / REVOKED /
  unknown* per certificate, with large-CRL handling.
- **OCSP check** (opt-in) — each non-root certificate queried live from its
  responder; response verified with `openssl`.
- **Revocation timing** — a one-line summary reports how long the CRL/OCSP
  lookups took and how many certs were checked.

---

## Chain handling

- **Chain analysis** — links matched by *Issuer = Subject* and drawn as a
  diagram (leaf → … → root), with a plain-text fallback.
- **CA cache / auto-completion** — every decoded CA is cached (deduplicated by
  SHA-256) and used to fill chain gaps, but only when **cryptographically
  verified to have signed** the child. Completion is *not* trust. Cached certs
  are kept until they expire.
- **Incomplete-chain detection** — if an intermediate had to be backfilled, the
  result names the missing intermediate(s) and warns that the server is
  misconfigured (a missing root is not flagged — clients ship roots).

---

## Live server check (TLS inspector)

*(Opt-in; enabled with `ENABLE_ONLINE_CHECK`.)*

- Opens a TLS connection to `host:port` and decodes the **chain the server
  actually serves**, run through the same chain analysis, trust table and
  optional CRL/OCSP checks.
- **Server panel** — negotiated TLS version, cipher (with IANA code),
  key-exchange group, handshake signature, ALPN, compression,
  secure-renegotiation, extended-master-secret and OCSP-stapling status.
- Optional **offered groups & signature algorithms** (when the local openssl has
  `enable-ssl-trace`).
- **StartTLS** for `smtp` / `imap` / `pop3` / `ftp` (implicit TLS otherwise).
- **Proxy-aware** — non-local targets tunnelled via a built-in Perl `CONNECT`
  forwarder (works even on OpenSSL 1.0.2u); a **Disable proxy** toggle forces a
  direct connection.
- **SSRF-guarded** — loopback, link-local and multicast always refused; private
  ranges refused unless covered by `LOCAL_NETWORK`; the vetted IP is pinned
  against DNS rebinding.
- Read-only: no private keys are involved.

---

## Trust store & cache browsing

- **Trust Store Viewer** — a read-only browse of the anchors the tool validates
  against. Two tabs: the primed **public** root stores (Mozilla / Chrome /
  Microsoft / Apple) and your **enterprise** roots from `customer-trusted-ca.d`.
  Each public root shows which stores carry it (per-store badges), its status
  (Trusted / Expired / a browser distrust such as *Chrome SCTNotAfter*, with
  distrusted roots behind a toggle), key, expiry and SHA-256. Filter box; click a
  row for the full decode; per-cert **PEM download**.
- **Cached CA Viewer** — a read-only browse of the harvested intermediates and
  roots used to complete chains: role (Root / Intermediate), issuer, key, expiry,
  SHA-256, with the same filter / detail / PEM download. A clear reminder that
  **caching is not trust** — anchors come only from the trust stores.
- **Fast lists** — a summary index (a per-process memo plus an on-disk index
  under the cache volume, keyed on the source files' state) means the lists don't
  re-decode hundreds of certificates on every view; they rebuild only when a
  store is re-primed or the cache changes.

## Conversion & download

*(Opt-in "Allow conversion" checkbox, HTTPS only. Key material is streamed only
to the requester, never stored.)*

- **PEM / DER** — certificate, private key (traditional or PKCS#8), encrypted
  PKCS#8, and the full chain as PKCS#7 `.p7b`.
- **PKCS#12 / PFX** — build from pasted PEM (key + cert + chain) or re-export
  from an opened PFX, with or without the root; AES-256/PBKDF2 on OpenSSL 3.x
  (legacy scheme forceable for old consumers).
- **Java KeyStore** — build a `.jks` (or use the PKCS#12 directly on Java 8+),
  via `keytool`; passwords are passed only through `0600` files, never argv/env.
- A red warning is shown whenever no root is present.

---

## Deployment

- **Native** on **AIX** and **Linux** under Apache, as **plain CGI** or
  **mod_perl** (auto-detected).
- **Container** (Podman) with systemd **Quadlet** units, rootful or rootless:
  one-command `make container` / `container_install` / `container_configure` /
  `container_uninstall`, an interactive configurator, a dedicated **configurable
  network** (no default-bridge subnet clash), bind-mounted read-only config and a
  single writable cache volume.
- **Trust-store priming** (`prime_trust.pl`) refreshes the Mozilla/Chrome/
  Microsoft/Apple bundles and seeds the CA cache, on demand or on a schedule,
  with an optional **e-mail summary**.
- **Forward-proxy support** with a `LOCAL_NETWORK` exclude list for outbound
  CRL/OCSP/online checks.

---

## Security highlights

- Private keys handled **over HTTPS only**; the private scalar is never
  displayed, and PEM and PFX inputs are never mixed.
- Trust is decided **only** by the configured trust stores and your enterprise
  anchors — the completion cache is never a trust anchor.
- Pure-Perl trust validation (no shelling out to `openssl verify`).
- SSRF guard and IP-pinning on all outbound fetches.
- Enterprise trust-anchor directory is admin-owned and read-only to the web user.
- No authentication by design and nothing stored server-side beyond cached
  public intermediates/roots — intended to run behind your network ACL /
  reverse proxy.

---

## Helper scripts

- **`prime_trust.pl`** — download/refresh the vendor trust bundles, seed the CA
  cache, optionally e-mail a summary.
- **`imageconvert.pl`** — embed a logo/image into the UI.
- **`render-doc.pl`** — render the Markdown docs to HTML + plain text.
