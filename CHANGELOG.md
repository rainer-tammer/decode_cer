# Changelog

All notable changes to **decode_cer** (the Certificate Toolbox) are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/), and
the project aims to follow [Semantic Versioning](https://semver.org/).

The `$VERSION` string in `decode_cer.mpl` is the authoritative build number and
is stamped into the rendered documentation.

## [1.0.3] - 2026-11-29

Security release addressing an external audit. Delivered in stages. **Upgrading
from 1.0.1 requires a one-time directory/config migration — see "Upgrading from
1.0.1 to 1.0.3" in the README.**

### Security — trust-anchor directory model (L1)

- **Trust anchors are no longer web-writable.** Previously the primed trust
  bundles lived in the web-user-writable `CA_CACHE`, so a web-user write
  primitive could replace the trust anchors. They now live in a **root-owned**
  `TRUSTED_CA_DIR` (default `/www/certcache/trusted-ca.d`) under a **root-owned
  parent**, with only the caches (`cache/`, `crl/`, `tmp/`) web-writable.
- **New config keys** `TRUSTED_CA_DIR` and `MOZILLA_CA`. The five vendor keys
  (`MOZILLA_CA`/`CHROME_CA`/`MICROSOFT_CA`/`APPLE_CA`/`CHROME_DISTRUST`) now
  default to `$TRUSTED_CA_DIR/<name>`, so you normally set only `TRUSTED_CA_DIR`.
  `TRUST_CA` is now purely an optional *extra* admin bundle, not the Mozilla
  fallback. Defaults: `CA_CACHE=/www/certcache/cache`, `CONV_TMP=/www/certcache/tmp`.
- **`prime_trust.pl`** gains `--trust-dir` and runs as root: bundles go to the
  root-owned trust dir, the completion cache to the web-writable cache dir.
- The **container entrypoint** lays this out automatically and runs the primer
  as root; just pull the new image.

### Security — stage 1

- **Keystore alias injection (critical).** An alias read from an uploaded Java
  keystore was passed to `keytool` unchecked; an alias beginning with `-`
  (e.g. `-J-showversion`) was treated as a JVM option — code execution as the
  web user. Aliases are now validated (`_alias_safe`) before reaching `keytool`
  on every path, the PKCS#12 friendlyName can no longer start with `-`, and raw
  `keytool` stderr (temp paths, JVM internals) is no longer echoed to the page.
- **OCSP responses are now authenticated.** The responder's answer is accepted
  only when OpenSSL both exits 0 and reports `Response verify OK` within a valid
  time window, and the status is read from the per-certificate summary line
  rather than the first `Cert Status:` in the dump. An unsigned, wrongly-signed,
  stale or replayed response now reports **unknown** instead of a forgeable
  "good".
- **mod_perl trust-cache staleness.** The per-request trust-anchor cache is now
  cleared at the start of every request, so a replaced or removed anchor is seen
  immediately instead of after an Apache reload.
- **Crash on certificates without an Authority Key Identifier.** Reading the
  authority serial is now guarded, so such a certificate renders instead of
  truncating the page.
- **Temp-file reaper.** The stale-file reaper now covers every temp prefix
  (`cvcsr`/`cvcsrk`, `cvcnf`, `cvsc`, `ktout`, `kterr`), so a killed request can
  no longer strand an unencrypted key or password file.

### Security — stage 2

- **Issuer selection ignored non-CA certificates (false trust).** Chain building
  could pick a leaf or other non-CA as the "issuer" of the next certificate; a
  bundle could be arranged so a walk reached a trusted self-signed root through
  certificates that are not CAs. Candidate issuers must now be CAs
  (`cert_is_ca`) before a signature is even checked, the self-signed test
  additionally requires the certificate to sign itself, and a **leaf** counts as
  trusted only on an exact fingerprint match — never via a same-key shortcut.
- **CRLs are now authenticated before use.** A downloaded CRL is accepted only
  when OpenSSL verifies it against its issuer (`crl -CAfile … verify OK`);
  an unverified CRL is cached as `UNVERIFIED` and never used to assert revocation
  status, and the cached-validity window is capped so a verified CRL is
  re-checked at least weekly. Revocation can no longer be forged or suppressed
  with an unsigned CRL.

### Security — stage 3

- **PEM scanning is now linear (DoS).** The certificate/key/CRL block extractors
  used a lazy `.*?` regex that backtracks pathologically on crafted input; they
  now scan forward with `index()`. A multi-megabyte "BEGIN"-flood returns at
  once instead of pinning a CPU.
- **Signature-check results are memoised** and a definite CryptX answer skips the
  OpenSSL fork, bounding the work one request can trigger during chain building.
- **Response-size and distribution-point caps.** OCSP/CRL fetches cap the
  response body (`max_size`) and at most three CRL distribution points are tried,
  so a hostile responder cannot stream an unbounded body or fan the server out.
- **SSRF range coverage widened and failed closed.** The blocked-address set now
  also covers `192.0.0.0/24`, `198.18.0.0/15`, IPv6 `2002::/16`, `fec0::/10`,
  NAT64 `64:ff9b::/96` and IPv4-compatible `::a.b.c.d`; a trailing dot is
  stripped from the host; and when there is no outbound proxy to vet egress, a
  host that resolves to an address we cannot clear is refused rather than fetched.
  Both the direct and proxied paths vet the resolved address.

### Security — stage 4

- **CA-cache writes require a same-origin POST (CSRF / cache poisoning).** The
  shared CA-completion cache is written only when the request is a same-origin
  POST (`_same_origin_post`, via `Sec-Fetch-Site`/`Origin`); a cross-origin page
  or a GET link can no longer poison or flood it. Decoding and rendering are
  unaffected — only the persistent write is gated.
- **Conversion temp dir and bundle are used only when we own them.** The temp
  directory is rejected (and a private per-uid fallback used) if it is not
  owned by the web user or is group/world-writable, and an encrypted conversion
  bundle is read back only when the on-disk file is ours and not world-writable —
  so a file planted by another local user is never `Storable::thaw`-ed.
- **Keystores are HTTPS-only (L5).** The Java KeyStore tool is offered and its
  uploads processed only over HTTPS, matching the existing PKCS#12 rule, so a
  keystore and its store password are never accepted over plaintext HTTP.

### Security — configuration & hardening (L6–L8)

- **Legacy PKCS#12 export is off by default (L6).** The container config ships
  `PFX_EXPORT_LEGACY = 0`, so exported PFX files use modern AES-256 rather than
  RC2-40/3DES unless an operator deliberately opts in for an ancient consumer.
- **Apache resource limits (L7).** The bundled vhost sets `TimeOut`,
  `LimitRequestBody`, `RLimitCPU` and `RLimitMEM`, bounding a single request's
  body size, CPU and memory.
- **Helper-script hardening (L8).** `prime_trust.pl` now checks every
  write/rename for errors, takes the SMTP password from `$CERTCACHE_SMTP_PASSWORD`
  or `passwordfile=` instead of the command line (where `ps` would expose it),
  and uses STARTTLS before authenticating when the server offers it.
  `diag_cache.pl` no longer builds shell commands from `$ENV{OPENSSL}` or a PEM
  and uses a private `File::Temp` directory instead of a predictable `/tmp` name.

## [1.0.2] - 2026-11-29

### Changed
- `prime_trust.pl --help` now carries an example showing how to override every
  trust-store source URL (and the Chrome distrust feed) in a single run, with a
  note that the same per-list names work for `--file` offline priming.

## [1.0.1] - 2026-11-29

### Added
- **Tile-based landing screen.** The home page now opens on a responsive grid of
  tool tiles (Decode PEM/DER, Generate CSR, PKCS#12/PFX, Java KeyStore, Check a
  live server), each with a short description and a "Run tool" button, instead of
  one long stacked page. Picking a tile opens just that tool's form (server-side,
  via a `?tool=` selector - no new client-side script, and each tool is
  bookmarkable). Only the tools the deployment actually has are shown, and the
  grid reflows from several columns to one with the viewport width.
- A **Tools** button is shown alongside every **New query** button: *Tools*
  returns to the tile picker, *New query* reopens the current tool's blank form.
- **Live-server routing is now automatic.** Non-local targets are routed through
  the proxy without any checkbox. The former "Ignore local network (fetch via
  proxy)" option is replaced by a **Disable proxy** override that forces a direct
  connection for the target. Revocation (CRL/OCSP) lookups ignore this override
  and always follow the configured proxy and local-network excludes.
- The **Check a live server** intro now lists the revocation-proxy note and the
  configured proxy excludes (local network) verbatim as a bullet list, so the
  routing is visible before a query is run.

### Changed
- **Faster tooltips.** Info-icon tooltips now use a lightweight custom bubble
  that appears about 30% sooner than the browser's native `title` delay; the
  accessible name stays on `aria-label`.
- **Consistent panel text.** Inside a tool panel, all labels, field hints and
  notes now read in the default ink colour (like the checkbox labels) instead of
  a black/grey mix. Result and output areas keep their lighter hierarchy.
- **New CSR page layout.** The whole form now sits in one green tool box titled
  *New Certificate Request (CSR)* (the separate black heading is gone, and the
  intro moved inside the box). The **Subject**, **Subject alternative names** and
  **Key & signature** sections became inset light-blue sub-panels, matching the
  single-box look of the other tools while keeping their headings.

### Fixed
- **"Cancel" on the New CSR screen no longer dead-ends.** When the CSR form was
  primed from a decoded certificate, *Cancel* used the browser's history, but the
  decoded page is a `no-store` POST result, so Firefox showed "Document Expired".
  This affected every source whose decode is a POST - a live-server check, a
  PKCS#12/PFX or a Java keystore (both uploaded with a password), and a paste.
  *Cancel* now re-decodes the certificate it was primed from via a fresh request,
  returning to the decoded view. Only the certificate itself (public) is
  resubmitted - never the private key, the store password, the uploaded file, or
  a live re-fetch. The returned page carries a styled info banner noting that any
  private-key or password-protected material from the original source was not
  carried back.
- **Oversized requests now report an error.** A POST larger than `MAX_POST`
  (4 MiB) made CGI abort parsing and arrive with no parameters, silently dropping
  the user back to the landing page. It now shows a clear "Request too large"
  error page.
- **A failed live-server check keeps your input.** A bad `host:port` or a fetch
  error now re-renders the online form prefilled (host, StartTLS, Disable-proxy
  and trace options) so you can correct and resubmit instead of retyping.
- **Input length caps.** Every text and password field now carries a `maxlength`
  (host 255, keystore/PFX aliases 255, passwords 256, and the CSR subject fields
  at their RFC 5280 upper bounds), giving immediate feedback on over-long input.
- The **New CSR** page now shows the **Tools** top-nav like every other tool.

## [1.0.0] - 2026-11-28

First public release. A Perl CGI / mod_perl web tool to decode,
analyse, convert and request X.509 certificates, designed to run behind Apache
on AIX or Linux with optional OpenSSL 1.0.2–3.x support.

### Added

- **Decoding.** One or many certificates from pasted PEM and/or uploaded files,
  in PEM, binary DER or PKCS#7 (`.p7b`/`.p7c`); certificate requests (PKCS#10),
  CRLs, private keys, PKCS#12/PFX containers and Java keystores (`.jks`/`.jceks`).
- **Per-certificate detail.** Subject/issuer, validity with an expiry countdown,
  SANs, key algorithm and size, signature algorithm, serial, fingerprints, the
  `pin-sha256` SPKI pin, and embedded SCT timestamps (millisecond precision).
  The public-key size leads with the true RSA modulus (e.g. 2048 bits), keeping
  the raw SubjectPublicKeyInfo bit-string length as a parenthetical.
- **Duplicate-bag warning.** A stackable banner below the title bar when a
  PKCS#12/PFX (or any upload) carries the same certificate more than once; the
  chain graphic still shows every copy, while trust verification collapses the
  duplicate end-entity to a single verdict.
- **Chain analysis.** Cross-sign-aware chain building with a Mermaid diagram,
  gap completion from a local CA cache (clearly marked, never a trust anchor),
  and a note when a live server fails to serve a required intermediate.
- **Trust verification** (pure Perl, no `openssl verify`): membership against
  every available store — the configured/Mozilla, Chrome, Microsoft and Apple
  root stores plus a drop-in customer/enterprise directory — with a per-store
  TRUSTED / UNTRUSTED / DISTRUSTED verdict and browser-distrust metadata
  (e.g. Chrome `SCTNotAfter`).
- **CSR generator** ("New CSR" on each end-entity certificate): a separate
  screen primed from the certificate's Subject and SANs, editable, with select
  boxes for a new key (RSA 2048/3072/4096 or EC P-256/384/521) and signature
  digest, or an existing pasted key for a same-key renewal.
- **Online check** ("Check a live server"): fetches the chain a host actually
  serves via `openssl s_client`, and reports the negotiated TLS version, cipher,
  key-exchange group (ephemeral key / curve; `Peer Temp Key` and `Server Temp
  Key` labels both recognised), the handshake signature type, ALPN protocol, TLS
  compression (flagged if not NONE), secure-renegotiation support, and — on TLS
  1.2 — extended-master-secret status, plus the OCSP-stapling status. An optional
  "Show offered groups & signature algorithms" box (shown only when the local
  openssl was built with `enable-ssl-trace`) additionally lists, via `s_client
  -trace`, the groups, signature algorithms and TLS versions the client
  advertised, and the negotiated cipher suite's IANA name and wire code. For KEM
  / PQC-hybrid key exchange (e.g. `X25519MLKEM768`), which openssl prints no Temp
  Key line for, the key-exchange group is recovered from the ServerHello in that
  trace.
- **Revocation checks** via CRL (fetched and cached as a parsed serial index)
  and OCSP, routed through the forward proxy where configured.
- **Conversions / downloads.** PEM/DER, PKCS#8 (plain and encrypted), PKCS#12
  and JKS, plus full-chain and bundle exports, gated behind HTTPS and an
  explicit "Allow conversion" opt-in.
- **OpenSSL 3.x support** (`OPENSSL_BIN`/`OPENSSL_CONF`/`OPENSSL_MODULES`): an
  auto-detected capability model drives the legacy provider, `-legacy` export
  and provider-env injection, kept apart from the system 1.0.2 that Apache and
  the Perl XS modules link. The version and `-trace` probes are cached in
  `$CA_CACHE`, keyed on the binary's path, mtime and size, so under plain CGI a
  fresh process re-execs openssl only when the binary actually changes.
- **About dialog.** Clicking the title-bar logo opens an About box showing the
  tool version, the OpenSSL version, the server run mode (plain CGI, mod_perl or
  FastCGI, auto-detected), the copyright and the GPLv3+ licence. Closes on OK,
  the x, Esc/Enter or a backdrop click. The footer is now just
  `decode_cer vX.Y.Z | openssl vX.Y.Z` (contact details moved into the dialog).
- **Configuration.** Validity-period warning schedule (`VALIDITY_PERIODE`),
  intercepting-CA banner (`INTERCEPT_CA`), forward proxy with a `LOCAL_NETWORK`
  direct-route list, configurable footer contact (`CONTACT_EMAIL`), top-right
  menu (`MENU`) and CSR defaults (`CSR_DEFAULT_*`). All keys are documented in
  the README and `decode_cer.cfg.sample`.

### Security

- CRL, OCSP and online-check fetches are SSRF-guarded: loopback, link-local,
  multicast and reserved addresses are always refused, private ranges only when
  `LOCAL_NETWORK` covers them, and the direct path pins the vetted IP so DNS
  rebinding between the check and the connection cannot redirect it.
- Private-key material is held server-side only, delivered through an opaque,
  TTL-bound token bundle, and is never written into the page. The on-disk bundle
  is encrypted (SHA-256 counter-mode keystream keyed on the token) under a
  token-hashed filename, and stale bundles are reaped on every request.
- CSR Subject values go through `openssl -subj` (escaped) and SANs through a
  generated, validated `openssl.cnf`, so no field can inject a directive.
- Strict Content-Security-Policy with a per-request nonce, plus
  `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` and (over
  HTTPS) `Strict-Transport-Security`. Download tokens and the CSP nonce use a
  CSPRNG and fail closed if none is available.
- Request-size caps (`MAX_POST`, `MAX_BLOCKS`, `CRL_MAX`); passphrases are
  passed to OpenSSL via `-pass file:` and never on the command line or the
  environment.

### Notes

- No application-level authentication: the tool stores nothing per user (only a
  shared intermediate/root completion cache), so access control is left to the
  fronting Apache (network ACL or `mod_auth_pgsql`).
