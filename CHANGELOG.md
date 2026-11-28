# Changelog

All notable changes to **decode_cer** (the Certificate Toolbox) are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/), and
the project aims to follow [Semantic Versioning](https://semver.org/).

The `$VERSION` string in `decode_cer.mpl` is the authoritative build number and
is stamped into the rendered documentation.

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
  serves via `openssl s_client`, and reports the negotiated TLS version and
  cipher and the OCSP-stapling status.
- **Revocation checks** via CRL (fetched and cached as a parsed serial index)
  and OCSP, routed through the forward proxy where configured.
- **Conversions / downloads.** PEM/DER, PKCS#8 (plain and encrypted), PKCS#12
  and JKS, plus full-chain and bundle exports, gated behind HTTPS and an
  explicit "Allow conversion" opt-in.
- **OpenSSL 3.x support** (`OPENSSL_BIN`/`OPENSSL_CONF`/`OPENSSL_MODULES`): an
  auto-detected capability model drives the legacy provider, `-legacy` export
  and provider-env injection, kept apart from the system 1.0.2 that Apache and
  the Perl XS modules link.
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
