# Changelog

All notable changes to **decode_cer** (the Certificate Toolbox) are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/), and
the project aims to follow [Semantic Versioning](https://semver.org/).

The `$VERSION` string in `decode_cer.mpl` is the authoritative build number and
is stamped into the rendered documentation.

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
