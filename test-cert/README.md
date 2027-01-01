# test-cert – sample files for trying the tools

Throwaway test material for the Decode box, the **JWT / JWS** decoder and the
**OpenPGP Key-tools** tile. Every identity is a placeholder
(`acme.com`); nothing here is used anywhere. The few private keys and the HMAC
key are published test values: never use them for anything else.

## decode/ – Decode PEM / DER

Paste or upload a file into **Decode PEM / DER**.

| File | Shows |
|------|-------|
| `all-in-one.txt` | Everything below at once: the leaf, the CA as a TRUSTED CERTIFICATE, public keys, a private Ed25519 key, DH and EC parameters and an OCSP response; the **Key / request match** section links the leaf and its public key |
| `leaf.pem` | Leaf certificate `www.acme.com`, issued by the test CA, valid until 2028-01-29. Without trust stores (a fresh installation before the first primer run) it shows one expected warning: its 398 days (counted as the Baseline Requirements do, both ends included) exceed the CA/B Forum maximum for certificates issued after 2026-03-15. With trust stores the test CA is found in none of them, so the certificate counts as internal and the page says that the validity-period check was skipped |
| `ca.pem` | The test CA `Acme Test Root CA` (self-signed, valid until 2036) |
| `ca-trusted.pem` | The same CA as an OpenSSL **TRUSTED CERTIFICATE**: trusted for serverAuth and clientAuth, rejected for emailProtection, alias `Acme Test Root CA` |
| `pub-rsa2048-leaf.pem` | `PUBLIC KEY` (SPKI) of the leaf – **matches** `leaf.pem` |
| `pub-rsa1024-pkcs1.pem` | `RSA PUBLIC KEY` (PKCS#1), 1024-bit – weak-key warning |
| `pub-ec-p256.pem`, `pub-ed25519.pem`, `pub-x25519.pem`, `pub-dsa2048.pem` | Public keys of the other types (DSA with a deprecation warning, X25519 as key agreement only) |
| `test-only-ed25519.key`, `test-only-ed448.key` | PKCS#8 **private** Ed25519 / Ed448 test keys (decoded over HTTPS only); the Ed25519 one matches `pub-ed25519.pem` |
| `dh-ffdhe2048.pem` | DH parameters recognised as the RFC 7919 group **ffdhe2048** |
| `dh-1024.pem` | Locally generated 1024-bit DH parameters – safe prime (with OpenSSL), weak-group warning |
| `dhx-rfc5114-2048-256.pem` | X9.42 DH parameters, RFC 5114 group 24 – recognised, with the RFC 8247 warning |
| `ec-p256.pem`, `ec-p256-explicit.pem` | EC parameters: named curve P-256, and the same curve with explicit parameters (warning) |
| `ocsp-good.der` / `ocsp-good.pem` | OCSP response for the leaf: **good**, signed by the CA, valid until 2036. Upload it together with `leaf.pem` and `ca.pem` to see the certificate match and **VALID** |
| `ocsp-revoked.der` | The same responder saying **revoked** (keyCompromise, 2026-12-27) |
| `ocsp-bad-signature.der` | `ocsp-good.der` with one signature byte changed – **FAILED** when the CA is in the input |
| `ocsp-delegated.der` | **good**, signed by a delegated responder (`Acme Test OCSP Responder`, OCSP Signing EKU, issued by the test CA) whose certificate travels in the response – **VALID** with `leaf.pem` and `ca.pem`; without `ca.pem` the delegation is *not checked* |
| `ocsp-lookalike-ca.der` | **good** for the leaf's serial, but signed by another CA with the same name and a different key – **NOT AUTHORISED** with `leaf.pem`; on its own *not checked* (the CA certificate comes from the response itself) |

The `.der` files are binary: upload them as files rather than pasting them.

## jwt/ – JWT / JWS

| File | Paste into **Token** | Key field | Result |
|------|---------------------|-----------|--------|
| `valid-es256.jwt`, `valid-rs256.jwt`, `valid-eddsa.jwt` | the token | `jwks.json` | **VALID** (key picked by `kid`), expires 2036-12-28; a "Long-lived token" note as well (the tokens are valid for ten years, so that the samples stay usable) |
| `several.txt` | four tokens at once | `jwks.json` | three VALID, one EXPIRED |
| `expired-es256.jwt` | the token | `jwks.json` | **EXPIRED** – the signature verifies, the token expired on 2026-12-28 |
| `long-lived-es256.jwt` | the token | `jwks.json` | VALID with a "Long-lived token" note (90 days) |
| `hs256-no-exp.jwt` | the token | – | NOT CHECKED without a secret; **VALID** with the secret from `hmac-test-key.txt` in the HMAC secret field (HTTPS only); "No expiry" note either way |
| `x5c-rs256.jwt` | the token | – | VALID with the leaf certificate carried in `x5c`, noted as "Key taken from the token itself"; the chain (leaf + test CA) is decoded and trust-checked below |
| `jwe.jwt` | the token | – | Encrypted token: header only |
| `unsecured.jwt` | the token | – | **UNSECURED** (`alg: none`) |
| `none-variant.jwt` | the token | – | **UNSECURED** – `alg: None`, with a note on the non-standard spelling |
| `bad-times.jwt` | the token | – | NOT CHECKED (HS256, no secret; the signature is a dummy), with the note "Time claim is not a NumericDate (exp, iat)" |

## openpgp/ – OpenPGP Key-tools

**Keys** (`keys/`, paste or upload into the key field):

| File | Shows |
|------|-------|
| `alice.asc` | Ed25519 + Cv25519 + signing subkey with back-signature, certified by Bob – GOOD with the remark "legacy after 2027 (NIST)", LEGACY from 2028 on (256-bit elliptic curves) |
| `bob.asc` | RSA 3072, no expiry |
| `carol.asc` | ECDSA / ECDH NIST P-256, expires 2027-12-28 – GOOD with the same remark, EXPIRED after its date; signer of the signature samples |
| `legacy.asc` | A key as GnuPG 1.x made them around 2000: DSA 1024, SHA-1, CAST5 / 3DES / IDEA – WEAK, five security notes |
| `heidi.asc` | Expired (2020) |
| `ivan.asc` | Revoked key, plus a revoked second user ID |
| `v6-curve25519.asc`, `v6-curve448.asc` | Version 6 keys (RFC 9580) |
| `small-rsa1024.asc` | RSA 1024 – WEAK; signer of `small.txt.asc` |

**Signatures** (`signatures/`): key in the key field, signature in the signature
field, the signed file in "Signed file":

| Key | Signature | Signed file | Result |
|-----|-----------|-------------|--------|
| `keys/carol.asc` | `release.txt.carol.asc` (armoured) or `release.txt.carol.sig` (binary) | `release.txt` | **VALID** |
| `keys/carol.asc` | `release.txt.carol.asc` | `release-changed.txt` | **FAILED** – the file was changed |
| – | `release.txt.carol.asc` | `release.txt` | NOT CHECKED – the signer's key is not given |
| `keys/carol.asc` | `notes.txt.asc` (text mode) | `notes.txt` | **VALID** – line endings do not matter |
| `keys/carol.asc` | `SHA256SUMS.asc` (cleartext-signed) | – | **VALID**, with the signed text shown |
| `v6-signer.asc` | `release.txt.v6.asc` | `release.txt` | **VALID** – a v6 signature (OpenPGP.js) |
| `v6-signer.asc` | `SHA256SUMS-v6.asc` | – | **VALID** – a v6 cleartext-signed message |
| `weakhash.asc` | `sha1.txt.asc` | `release.txt` | **WEAK** – signed with SHA-1 |
| `keys/small-rsa1024.asc` | `small.txt.asc` | `small.txt` | **WEAK** – the signature matches, but the signing key is RSA 1024-bit |
| `keys/carol.asc` | `SHA256SUMS-extra-header.asc` (cleartext-signed, with a `Comment:` line added before the text) | – | **NOT VALID** – the message has an unsigned header line (RFC 9580, section 7.1) |

Tick **Generate PDF report** to get the report with the signature section.

## How the files were made

Made on 2026-12-28 with OpenSSL 3.0, GnuPG 2.4, OpenPGP.js 6 and the Node
`jose` library. Long validity periods keep most of the samples usable for
years; where a result depends on the date it says so.
