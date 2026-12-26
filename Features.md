# decode_cer — Feature Overview

**decode_cer** (the *Certificate Toolbox*) is a self-hosted, web-based X.509
toolbox written in Perl (CGI or mod_perl). It decodes and validates certificates,
keys, CSRs, CRLs, PKCS#12/PFX and Java keystores, inspects live TLS servers,
reads JSON Web Keys, and converts between formats — all server-side, with no
client-side crypto. Core decoding and trust checks run fully offline; the only
outbound traffic is the opt-in revocation (OCSP/CRL), AIA and live-server checks
and trust-store priming, each off by default and SSRF-guarded. It runs natively on
AIX and Linux, or as a Podman container.

> **Scope.** decode_cer is an *inspection* toolbox — not a certificate authority
> and not a browser. Its trust verdict is **store membership + a signature-verified
> chain + a defined subset of RFC 5280 path validation**; it deliberately does not
> implement browser-specific acceptance policy or full Certificate-Transparency
> enforcement. See the `README` *Scope and trust model* section for the exact
> boundary.

> This page lists what the tool can do. For installation, configuration keys and
> security internals, see the `README` and `CONTAINER.install` docs that ship with
> the package. Reflects **v1.4.8**.

---

## The tools

The home page is a grid of tool tiles; only the tools your deployment supports are
shown. Each tile is bookmarkable (`?tool=<id>`) and opens its own form.

| Tile | What it does |
|---|---|
| **Decode PEM / DER** | Decode one or many certificates, keys, CSRs, CRLs and PKCS#7 bundles |
| **Generate CSR** | Build a PKCS#10 CSR from a certificate's subject/SAN, with a new or existing key; optionally **email the request** (opt-in) |
| **PKCS#12 / PFX** | Open a password-protected `.pfx`/`.p12`, decode its contents, export formats |
| **Java KeyStore** | Read/build `.jks` / `.jceks` keystores &ndash; a built-in **pure-Perl engine** (CryptX, no Java) or a `keytool` bridge, selectable per request |
| **Check a live server** | Open a TLS connection to `host:port` and inspect the chain the server actually serves; optionally **enumerate supported protocols & ciphers** (opt-in) |
| **CMS / PKCS#7** | Inspect a CMS / PKCS#7 message — type, algorithms, signers, recipients and embedded certificates (structural view only) |
| **Cisco config** | Extract the certificates embedded as hex DER in a Cisco IOS / IOS-XE / ASA configuration (paste or upload) and decode them like any PEM, with per-certificate PEM/DER download |
| **SSH Key-tools** | Decode, generate or convert SSH keys (RSA / DSA / ECDSA / Ed25519 / Ed448) in OpenSSH and PuTTY `.ppk` (v2/v3) format with an optional passphrase — CryptX-only, no `ssh-keygen`/`puttygen`. **Decode** inspects a public or private key — OpenSSH, RFC 4716 / SSH2 public, `openssh-key-v1`, PEM or PuTTY `.ppk` — (type, size, comment, cipher/KDF, PuTTY Private-MAC, SHA256+MD5 fingerprints, `authorized_keys` line), with a *Convert this key* hand-off. **Decode also handles FIDO / security-key `sk-*` keys** (`sk-ssh-ed25519` / `sk-ecdsa-sha2-nistp256`) — an `sk-*` public line or an `id_*_sk` file: labelled `*-SK (FIDO)`, rated by the underlying curve with a hardware-backed note, the **FIDO application** string shown, and for a private file the touch / user-verification **flags** (holds a key handle, not a private scalar). Default generated type **RSA 4096** with a dated key-type advisory (Dec 2026 EC guidance; no type tagged "recommended"). Key-type-dependent options and deprecation warnings (DSA removed from OpenSSH 10; Ed448 is PuTTY/RFC 8709, not OpenSSH). Progress spinner during decode/keygen/convert. On by default (`ENABLE_SSH_KEY`; set `0` to hide), HTTPS-only; PPK v3 encryption uses `Crypt::Argon2` |
| **SSH cipher test** | Connect to an SSH server and rate the algorithms it offers — host-key, key-exchange, cipher and MAC for **SSHv2**, cipher set for **SSHv1** — as good / legacy / weak (an algorithm the table does not know is shown as *unrated*, never as good), reading only the cleartext handshake (banner, `KEXINIT`, or the SSHv1 public-key packet; no key exchange, encryption or login). Dual-stack `SSH-1.99` hosts are split by version. SSRF-safe targeting for an internal host (RFC1918/ULA allowed, special ranges blocked, resolve-then-pin), a port allow-list and timeouts. Ratings derived from **ssh-audit** (MIT); the table ships and is refreshed by `gen_ssh_audit_db.pl`. **Off by default** (`SSH_AUDIT_ENABLE`), HTTPS-only Plus **grouped security notes** (ssh-audit style) that cluster the offered algorithms by shared weakness (NIST P-curves, SHA-1, 3DES, CBC, RC4, MD5, encrypt-and-MAC, weak DH group) with remediation and references. Optional **PDF report** of the scan. |
| **SSH Cert-tools** | Decode an OpenSSH certificate (`*-cert-v01@openssh.com`) of any key family (RSA / DSA / ECDSA / Ed25519 / Ed448, incl. `sk-*`), user or host. Shows the certified subject key and the signing CA key (type, size, parameters, SHA256+MD5 fingerprints, `authorized_keys` form), serial, role, principals, validity window (with a current-time valid / not-yet / expired status), critical options and extensions (an unknown option/extension is shown as hex and flagged). Rates the subject key, the CA key and the **signature algorithm** (flagging the SHA-1 `ssh-rsa` CA signature) and **verifies the signature** against the embedded CA key. An **optional** trusted CA public-key box (paste/upload; `authorized_keys` / `TrustedUserCAKeys` / `@cert-authority` / RFC 4716) turns the integrity check into a **trust** check (*in your trusted set* / *unknown CA*) and shows the CA key in full (a *CA key decoded* section like the SSH Key-tools decoder, with a signs/does-not-sign note); a CA key can also be loaded on its own just to inspect it. Public keys only, a private key is refused. Pure wire-format parse (CryptX); nothing uploaded or stored. Shares `ENABLE_SSH_KEY`, HTTPS-only |
| **Trust Store Viewer** | Browse the public root stores (incl. distrusted) and your enterprise CAs; view any cert, download PEM |
| **Cached CA Viewer** | Browse the harvested intermediates/roots used to complete chains; view any cert, download PEM |
| **JWK / JWKS** | Inspect a JSON Web Key or key set — type, curve/RSA size, exponent, `use`/`alg`/`kid`/`key_ops`, **RFC 7638 thumbprint**, private/secret detection, and any embedded **`x5c`** chain decoded + trust-checked with an **exact-SPKI certificate binding** and `x5t`/`x5t#S256` verification (needs `JSON::PP`) |
| **Reference data** | Health of the reference data the refresh scripts download (CT log list, Mozilla TLS policy, trust and distrust stores, SSH algorithm ratings): what is present, its version, its age and the feature each one feeds |
| **Glossary** | In-app, letter-grouped definitions of the abbreviations the tool uses and the wider PKI/TLS terms |

An **About** dialog (click the title-bar logo) shows the tool version, OpenSSL
version, run mode (CGI or mod_perl) and deployment environment (native vs.
container), plus licence.

---

## Input & formats

- **Paste and/or upload**, combined into one decode: paste PEM text and/or select
  one or more files (`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.p7`, `.p7b`, `.p7c`,
  `.crl`, …).
- **PEM, binary DER and PKCS#7** are all accepted; binary DER and PKCS#7 bundles
  are converted to PEM automatically (binary must be uploaded as a file, not
  pasted).
- **Cisco configurations** — the *Cisco config* tile unpacks certificates stored
  as hex DER in a Cisco IOS / IOS-XE / ASA configuration (the blocks under
  `crypto pki/ca certificate chain`, ending at `quit`) and feeds them through the
  same decode pipeline; the file picker is unfiltered since Cisco TFTP dumps are
  often extensionless (`router-confg`).
- **Many blocks at once** — any number of PEM blocks pasted together; text outside
  the `BEGIN/END` markers is ignored.
- **Wrong-ecosystem hints** — pasting an **OpenSSH** key (an `OPENSSH PRIVATE KEY`
  block or an `authorized_keys` public line) or a **JWK/JWKS** into the main
  decoder returns a tailored pointer ("this is an SSH key, not X.509" / "use the
  JWK tile") instead of a bare "no PEM block" message.
- **Upload size shown and enforced** — every upload form states the maximum size
  (`MAX_POST`) and a client-side guard blocks an oversize file before it is sent,
  with an inline message instead of the web server's bare *413* page.
- Encrypted PKCS#8 DER private keys are accepted (decoded with the passphrase
  field, over HTTPS).
- One request body, capped at a configurable size (default 4 MiB).

## What it decodes

- **Certificates** — full subject/issuer DN and components, version, serial
  (hex + decimal), validity window and status, public-key algorithm and size,
  signature algorithm, SAN, key usage / extended key usage (named, with the raw
  OID on hover), basic constraints, CRL distribution points, certificate policies,
  subject/authority key identifiers, and MD5/SHA-1/SHA-256 fingerprints. Non-ASCII
  DN fields (UTF-8) render correctly.
- **Structure view** — a per-certificate **Structure** button opens a read-only
  field tree of the whole ASN.1 structure (TBSCertificate fields, extensions,
  the outer signatureAlgorithm and signatureValue). **Merkle Tree Certificates**
  (signatureAlgorithm `id-alg-mtcProof`) are detected and marked with an **MTC**
  pill, the serial split into log number / leaf index, and the TLS-encoded
  MTCProof expanded in the tree. Display-only; never a trust verdict.
- **More v3 extensions** (decoded straight from the DER, no external parsing):
  **Name Constraints** (permitted/excluded DNS, email, URI, IP-as-CIDR and
  directoryName subtrees), **Policy Constraints**, **inhibit-anyPolicy**,
  **Policy Mappings**, and **Qualified-Certificate Statements** (eIDAS QC types
  named). Critical extensions are flagged `(critical)`.
- **Authority information access** — the AIA block (OID `1.3.6.1.5.5.7.1.1`),
  listing the **OCSP** responder URL(s) and the **CA Issuers** URL(s), parsed from
  the DER. The OCSP check reuses this URL; CA Issuers drives the opt-in AIA fetch
  (below).
- **Role markers** — *Root-CA* / *Intermediate-CA* pills (read from
  `basicConstraints`), a grey *Cached* pill for certs pulled from the CA cache, and
  a violet *Fetched via AIA* pill for an issuer retrieved from its caIssuers URL to
  complete a chain.
- **CSRs (PKCS#10)** — subject, key algorithm/size, signature algorithm, requested
  extensions, and a self-signature check.
- **Private keys** — type, size/curve and **public parameters only** (the private
  scalar is never shown); processed over **HTTPS only**.
- **CRLs** — issuer, this/next-update, current-or-superseded status, revoked count,
  a sample of revoked serials and their reason codes. Binary DER and PEM CRLs are
  both accepted (upload a `.crl`/`.der` file; the picker lists `.crl`). The on-page
  table shows the first 50 revoked serials; a **Download CSV (N entries)** link
  exports the *full* list (`serial_hex, serial_dec, revocation_date_utc, reason`).
- **SPKI pin** (`pin-sha256`) shown per certificate alongside the fingerprints,
  each with a copy-to-clipboard button.

---

## Validation & checks

- **Trust verification** — a pure-Perl chain-and-dates *membership* check (no
  `openssl verify`) against **every** available trust store, reporting
  *trusted / untrusted / distrusted / expired / rejected*. Controlled by a
  **Validate trust** checkbox.
- **Combined verdict** (display-only) — each leaf opens with a single **Overall
  assessment** row (**VALID / VALID WITH CAUTIONS / NOT VALID**) that aggregates
  the checks actually run for that certificate: chain trust, service-identity
  match, purpose suitability, revocation, CT policy and validity. It summarises
  the panels below and is not itself a browser's decision. The same verdict is
  rendered **in the PDF report** (its own Overall assessment section), and the
  report's cover badge mirrors it. The **revocation** input folds the CRL and
  live-OCSP results together (a good OCSP answer counts even when the leaf
  publishes no CRL), and a certificate that publishes **no revocation endpoint**
  is treated as informational — *no revocation endpoint published* — not a
  caution; only an endpoint that exists but gives no answer (*could not be
  determined* — including an LDAP distribution point, which is not fetched), or
  RFC 7633 must-staple with no reachable status, is a caution. A handshake-stapled
  OCSP response is not a verified source (see *Live-server check*): it can lower
  the verdict, never raise it. A root distrusted by every store that knows it
  reads NOT VALID.
- **Certificate hygiene warnings** — display-only cautions in the **Security
  warnings** row (page and PDF). For a TLS-server leaf: a KeyUsage that cannot
  serve TLS, `dataEncipherment` without `keyEncipherment`, `nonRepudiation`, and
  internal / reserved SAN identifiers (single-label names, `.local`, `localhost`,
  loopback / RFC 1918 / CGNAT / link-local / ULA IPs). For a CA: no `keyCertSign`,
  a multi-purpose root (application EKUs on a self-signed root), and a SAN on a CA.
- **RFC 5280 path validation** — the trust walk runs a top-down validation pass
  over the built chain as the acceptance test inside its backtracking climb: a path
  that reaches an anchor but fails a *hard* check is **REJECTED** (vs **UNTRUSTED**
  = no anchor), and another path is tried (a leaf whose *alternate* path is valid
  still passes). A **"Path validation (RFC 5280)"** panel lists every check with a
  one-line reason:
  - **Name constraints** — permitted/excluded dNSName, iPAddress, rfc822Name, URI,
    directoryName, accumulated down the chain; a violation names the offending SAN,
    the subtree and the CA that imposed it. *(hard)*
  - **Path length** — `pathLenConstraint`. *(hard)*
  - **CA certificate** — every issuer asserts `basicConstraints cA:TRUE` (and
    `keyCertSign` where KeyUsage is present). *(hard)*
  - **Critical extensions** (§6.1.3(f)) — a leaf/intermediate carrying a *critical*
    extension the validator cannot process — an unknown OID, **or** a known one
    whose value will not parse (e.g. a malformed critical `nameConstraints` or
    `keyUsage`, never silently treated as "no constraint" / "KeyUsage absent") — is
    flagged. **Caution** by default; set `STRICT_CRITICAL_EXT = 1` to make it
    **REJECTED**.
  - **Extended Key Usage** — EKU *nesting* (the Microsoft / CA-Browser-Forum rule,
    not core RFC 5280), applied to the standard PKIX `id-kp` purposes
    (`1.3.6.1.5.5.7.3.*`). A leaf left with **no** usable standard purpose — every
    one forbidden by a CA above it — is **REJECTED** by default (`ENFORCE_EKU = 1`;
    set `0` for a caution). A leaf that keeps a usable purpose (e.g. `serverAuth`)
    while carrying an *extra* standard one its issuer omits stays valid for the
    survivors — a **CAUTION**, never a reject. **Vendor/application EKUs** outside
    the `id-kp` arc (Microsoft, Intel AMT, …) are validated by their own ecosystem,
    so they are **exempt** from nesting and shown as informational — e.g. an Intel
    AMT remote-configuration cert (`2.16.840.1.113741.1.2.3`) under a public
    serverAuth/clientAuth CA passes cleanly.
  - **Certificate policies** — *informational*: shows which policy OIDs run
    contiguously leaf→root (anyPolicy as a wildcard; well-known CA/B policies
    labelled DV/OV/EV/IV). The full policy tree, mappings and constraints are not
    processed, so this never rejects.
  - A finding that does not reject is shown as an amber **CAUTION**, so the defaults
    stay conservative — only a genuine hard-check failure (or an enabled
    EKU/strict-critical violation) changes a verdict to REJECTED.
- **Multi-store** — validated against Mozilla, **Chrome**, **Microsoft** and
  **Apple** root stores side by side, as a per-store table; a chain can read
  TRUSTED under some stores and DISTRUSTED under another.
- **Customer / Enterprise anchors** — a drop-in directory of your own internal
  roots (admin-owned, read-only) that appears as its own trust column and also
  helps complete chains. Accepts `.pem`, `.crt`, `.cer`, `.cert` and `.der` (PEM or
  binary).
- **Cross-signing aware** — anchors are matched by public key (SPKI), not just
  fingerprint, so cross-signed and brand-new cross-signed roots validate correctly
  (e.g. Let's Encrypt ISRG Root YR/YE via X1/X2).
- **Browser-distrust warning** — flags chains whose anchor is under a browser
  distrust constraint (e.g. Chrome `SCTNotAfter`, affected Sectigo legacy roots),
  compared against the leaf's earliest embedded SCT.
- **Embedded SCTs** (Certificate Transparency, RFC 6962) — each leaf SCT shown with
  millisecond precision, and (when a CT log list is primed) its **signature
  verified** against the log key and the issuing CA, with a per-SCT badge
  (✓ valid / ✗ invalid / ⚠ not verified) and the log's name. Needs `CryptX`;
  `prime_trust.pl` fetches and signature-checks the list.
- **CT policy verdict** (display-only) — a separate, leaf-level **compliant /
  not-compliant / indeterminate** verdict applying the browser CT policy: the
  signature-valid SCTs that come from a **currently-qualified** log
  (usable/qualified/readonly; retired/rejected excluded) must meet the Chrome
  **count-by-lifetime** threshold (2 for ≤180-day leaves, else 3) and span **≥2
  distinct log operators** (from the log list's operator column). It **never**
  changes the trust verdict, and degrades to **indeterminate** — never a false
  fail — when the list isn't primed, lacks the operator column, a qualifying log
  carries no operator metadata (so diversity cannot be proven), or the leaf carries
  no embedded SCTs (SCTs delivered via the TLS handshake or OCSP stapling, and
  inclusion-proof verification, remain out of scope). Re-run `prime_trust.pl` to
  populate the operator column. See Scope and the README.
- **Expiry countdown**.
- **Service-identity match (RFC 9525 / RFC 6125)** — check one or more
  comma-separated **DNS names *or* IP addresses** against the leaf's SAN. DNS names
  match `dNSName` SANs (single-label `*.` wildcard); **IP addresses match
  `iPAddress` SANs** (IPv4 and IPv6, compared by packed form so `::1` ==
  `0:0:…:1`); an IP is never matched against a DNS SAN or CN. Following current
  browser behaviour, the subject **Common Name is never a positive match**; when
  nothing in the SAN matches, the tool notes whether the CN *would* have matched,
  as a reference only, and the result reads *does NOT match*. Each successful
  result reports the **basis** (DNS SAN / IP SAN). A **Strict identity** option
  additionally suppresses the CN reference line. An
  **internationalised (IDN) hostname** entered in Unicode is converted to its
  A-label (`xn--…`) form (pure-Perl RFC 3492 punycode) before comparison, so it
  matches the A-label `dNSName` SANs that RFC 5280 mandates. Names are held to
  the DNS limits (253 characters, 63 per label); one outside them is reported as
  *not a valid host name*. The check is pure string/byte comparison — it performs
  **no DNS resolution**.
- **Purpose-aware validation** — optionally pick an application purpose
  (`serverAuth`, `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`,
  `OCSPSigning`) and get an explicit **"Suitable for *purpose*"** verdict for the
  leaf: the purpose must be asserted by the leaf EKU (or the leaf is EKU-
  unrestricted) **and** compatible with the leaf KeyUsage. This answers *"is this
  certificate valid for this specific use?"* — distinct from the EKU-nesting check
  above (does a purpose survive the chain) and from certificate-policy processing.
- **Security warnings** — weak RSA (< 2048), SHA-1/MD5 signature, self-signed leaf,
  expired / not-yet-valid.
- **Validity-period warning by issue date** — the max leaf lifetime cap
  (825 → 398 → 200 → 100 → 47 days) is applied as a schedule keyed on the
  certificate's `notBefore`; internal (non-public) certs are exempt with a note.
- **Key / request matcher** — when a cert, key and/or CSR are pasted together,
  reports whether they share a public key (cert↔key, cert↔CSR, key↔CSR).
- **Intercepting-proxy detection** — flags certificates minted by a configured
  TLS-inspection proxy with a prominent banner, in every flow.

### Revocation

- **CRL check** (opt-in) — fetched server-side, parsed once and cached as a compact
  on-disk serial index until `nextUpdate`; result *good / REVOKED / unknown* per
  certificate, with large-CRL handling.
- **CRL priming** (opt-in; `prime_trust.pl --crl` / `PRIME_CRL`) — the nightly
  priming job can pre-fetch, **signature-verify** and index CRLs into the same
  cache, so a request never pays the cold-fetch + first-parse cost of a large list.
  URLs are harvested from the **CDPs of the cached intermediates**, an optional
  **manifest** of URLs seen on submitted certs (`CRL_URL_MANIFEST`) and a static
  **`PRIME_CRL_URLS`** list; each index's lifetime is capped at the CRL's own
  `nextUpdate` (a still-fresh index is skipped next run; `--force-crl` overrides).
  Because the primer builds the serial index, it even warms CRLs the request path
  would otherwise skip as oversized.
- **OCSP check** (opt-in) — each non-root certificate queried live from its
  responder; the response signature is verified with `openssl` against the issuer's
  **full chain to a trusted root** (so a shared/delegated responder that chains
  above the immediate issuer still verifies), while the delegated-responder
  authorization stays enforced. An unreachable responder or a soft `tryLater` /
  `internalError` status is **retried once** and then shown as a warning — never a
  silent *good*.
- **Revocation timing** — a one-line summary reports how long the CRL/OCSP lookups
  took and how many certs were checked, shown inside the **OCSP revocation** box
  when OCSP ran (otherwise on its own).
- **Proxy↔direct fallback** — every revocation/issuer fetch (CRL, OCSP and AIA)
  that cannot connect on the route the config picked retries once via the other
  route, within the request budget, so a split-horizon distribution point or
  responder resolves without a manual proxy switch. Only connection-level failures
  fall back (an HTTP status is a real answer); the direct route keeps the full SSRF
  vetting.

---

## Chain handling

- **Chain analysis** — links matched by *Issuer = Subject* and drawn as a diagram
  (leaf → … → root), with a plain-text fallback.
- **CA cache / auto-completion** — every decoded CA is cached (deduplicated by
  SHA-256) and used to fill chain gaps, but only when **cryptographically verified
  to have signed** the child. Completion is *not* trust. Cached certs are kept until
  they expire.
- **AIA chasing** (opt-in; `ENABLE_AIA_FETCH`) — when an intermediate is still
  missing, the issuing CA certificate is fetched from the certificate's AIA
  **caIssuers** URL (a DER cert or a PKCS#7 `.p7c` bundle), harvested into the CA
  cache and used to complete the chain — what browsers do. Fetched certs are marked
  *Fetched via AIA*, distinct from server-delivered and cache-completed. The fetch
  reuses the CRL/OCSP network path (same SSRF vetting, proxy routing, timeout and
  size cap) with a hop cap against AIA loops. Off by default (outbound
  connections); completion is still *not* trust.
- **Incomplete-chain detection** — if an intermediate had to be backfilled, the
  result names the missing intermediate(s) and warns that the server is
  misconfigured (a missing root is not flagged — clients ship roots).

---

## JWK / JWKS viewer

*(Available when `JSON::PP` is present — core Perl since 5.14.)*

- Paste or upload a **JSON Web Key** or key set (RFC 7517). Per key it shows the
  type and **curve / RSA size**, the RSA **public exponent**, `use`, `alg`, `kid`
  and `key_ops`, and the **RFC 7638 thumbprint** (SHA-256).
- **Private/secret safety** — private members (`d`, `p`, `q`, …) and a symmetric
  `k` are **detected and never echoed**; the key is flagged private/secret instead.
- **`use` + `key_ops` advisory** — flags the RFC 7517 §4.3 recommendation when both
  are present.
- **Embedded `x5c` certificate chain** — each certificate is decoded and
  trust-checked through the normal certificate path (chain diagram + trust table).
  The JWK's public key is checked against the leaf as an **exact
  SubjectPublicKeyInfo match** (*certificate binding*), and `x5t` / `x5t#S256` are
  verified against it.
- **Precise `x5c` diagnostics** — a malformed `x5c` reports the exact reason
  (base64url characters where standard base64 is required, a non-base64 character,
  or a truncated DER structure) rather than a generic error. `x5u` is shown but not
  fetched.

---

## Live server check (TLS inspector)

*(Opt-in; enabled with `ENABLE_ONLINE_CHECK`.)*

- Opens a TLS connection to `host:port` and decodes the **chain the server actually
  serves**, run through the same chain analysis, trust table and optional CRL/OCSP
  checks.
- **Server panel** — negotiated TLS version, cipher (with IANA code), key-exchange
  group, handshake signature, ALPN, compression, secure-renegotiation,
  extended-master-secret and OCSP-stapling status, plus the **handshake + fetch**
  time. When the server **staples** an OCSP response, two consistency checks are
  shown: the stapled certID serial against the served leaf (**binding**) and its
  `thisUpdate`/`nextUpdate`/`producedAt` against the clock (**freshness**), so a
  stale staple or one for the wrong certificate is flagged. The responder
  signature is **not** verified (`s_client` only prints the response), so a
  stapled *good* is labelled as such and never counts as "not revoked".
- The chain is read from a dedicated first connection and only from the
  `Certificate chain` section of the handshake summary; stapling and the trace
  come from a second connection. Server-controlled text cannot add certificates
  or alter the reported session facts.
- Optional **offered groups & signature algorithms** (when the local openssl has
  `enable-ssl-trace`).
- Optional **protocol & cipher inventory** (opt-in checkbox) — offers every TLS
  version the local OpenSSL was *built* with (decided by a local `openssl ciphers
  -<proto>` check) and lists, per accepted version, the cipher suites the server
  will negotiate (in negotiation order — the server's own preference when it
  enforces one, otherwise the probe's offer order). Probes run under a **relaxed
  policy** (an `@SECLEVEL=0` cipher list, and optionally a permissive `OPENSSL_CONF`
  via `TLS_ENUM_OPENSSL_CONF`) applied to the enumeration children only, so a stock
  `MinProtocol`/`SECLEVEL` floor does not hide legacy versions the build supports. A
  version marked *not compiled into this build* was **not checked** (a
  build-capability note is shown), separate from one the server *declines*. It is an
  **inventory only** — nothing is graded or flagged — and reuses the same SSRF
  vetting and proxy routing for each probe, and reports its own **scan time** (and
  how many protocols/suites it found). The probe lists every accepted suite
  within the request time budget; a list that may be incomplete is marked as such,
  and a protocol the budget no longer covered is shown as *not checked*. SSLv3 needs
  a binary built with `enable-ssl3 enable-ssl3-method` (the container image is).
- Optional **cipher-suite rating** (opt-in checkbox, `RATE_CIPHERS`) — rates the
  enumerated suites against the **Mozilla Server-Side TLS** profiles
  (modern / intermediate / old): a per-suite verdict (recommended / acceptable /
  deprecated / forbidden) with the reason, plus the matched profile, verdict
  counts, a legacy-protocol warning, and the oldest compatible clients. Display
  only — never changes the trust verdict. The policy JSON is primed by
  `prime_trust.pl`; the checkbox is disabled with a warning until it is present.
- **Grouped TLS/SSL security notes** (ssh-audit style, shown with the
  enumeration) — cluster the weaknesses found by shared cause and explain each:
  cipher groups (no forward secrecy, CBC, SHA-1/MD5 MAC, 3DES, single-DES, RC4,
  export, NULL, anonymous), deprecated protocols (TLS 1.0/1.1 per RFC 8996,
  SSLv3/POODLE) and the leaf certificate's own signature/key (SHA-1 or MD5
  signature, sub-2048-bit RSA), each with the affected protocols/suites, a fix
  and a reference. Advisory only — never changes the trust verdict — and included
  in the online-check PDF report. Shares one renderer with the SSH cipher test.
- **StartTLS** for `smtp` / `imap` / `pop3` / `ftp` (implicit TLS otherwise).
- **Proxy-aware** — non-local targets tunnelled via a built-in Perl `CONNECT`
  forwarder (works even on OpenSSL 1.0.2u); a 3-way **Proxy** control
  (*Auto* / *Force direct* / *Force proxy*) overrides routing per check — *Force
  proxy* reaches a split-horizon `LOCAL_NETWORK` host via the proxy, *Force direct*
  is the old bypass (the legacy `p_no_proxy=1` still maps to it).
- **SSRF-guarded** — loopback, link-local and multicast always refused; private
  ranges refused unless covered by `LOCAL_NETWORK`; the vetted IP is pinned against
  DNS rebinding.
- Read-only: no private keys are involved.

---

## CMS / PKCS#7 decoder

*(Available whenever the `openssl` binary is present.)*

- Inspects a CMS / PKCS#7 message — a `.p7b`/`.p7c` certificate bundle, a signed
  `.p7s`/`.p7m`, or an enveloped message — supplied as **DER or PEM** (file upload
  or paste).
- **Message panel** — the content type (`SignedData`, `EnvelopedData`, …), the
  digest algorithms, and for a `SignedData` whether the content is **attached or
  detached**; for an `EnvelopedData`, the content-encryption algorithm.
- **Per signer** — issuer + serial (or subject-key-id), digest algorithm, signature
  algorithm and the **signing time**.
- **Per recipient** — issuer + serial (or subject-key-id) and key-encryption
  algorithm.
- **Embedded certificates** carried in a `SignedData` are extracted and decoded in
  full through the normal per-certificate view.
- **Signed content** — when a `SignedData` has **attached** content, the payload is
  extracted (straight from the DER, so it works even with no embedded signer cert)
  and inspected: detected type (HTML / XML / JSON / PEM / **.eml** / plain text, or
  a recognised binary — PDF / PNG / ZIP / ELF / … via magic bytes), size, charset
  and SHA-256. Textual content is shown as **escaped source** (never rendered) up to
  **128 KiB**; an `.eml` shows its From / To / Subject / Date headers and a body
  preview; binary shows a short hex preview.
- Structure is parsed directly from the DER; **nothing is verified and no content
  is decrypted** — a read-only structural view (the signed content is extracted
  without validating the signature against any trust store).
- **Open in decoder** — every embedded certificate (and every certificate shown by
  the live-server, PFX/JKS, cached-CA and AIA views) carries an *Open in decoder*
  button that re-posts it into the main decoder with trust validation on, for a full
  decode + trust/revocation check in one click.

---

## Trust store & cache browsing

- **Trust Store Viewer** — a read-only browse of the anchors the tool validates
  against. Two tabs: the primed **public** root stores (Mozilla / Chrome /
  Microsoft / Apple) and your **enterprise** roots from `customer-trusted-ca.d`.
  Each public root shows which stores carry it (per-store badges), its status
  (Trusted / Expired / a browser distrust such as *Chrome SCTNotAfter*, with
  distrusted roots behind a toggle), key, expiry and SHA-256. Filter box; click a
  row for the full decode; per-cert **PEM download**.
- **Cached CA Viewer** — a read-only browse of the harvested intermediates and roots
  used to complete chains: role (Root / Intermediate), issuer, key, expiry, SHA-256,
  with the same filter / detail / PEM download. A clear reminder that **caching is
  not trust** — anchors come only from the trust stores.
- **Fast lists** — a summary index (a per-process memo plus an on-disk index under
  the cache volume, keyed on the source files' state) means the lists don't
  re-decode hundreds of certificates on every view; they rebuild only when a store
  is re-primed or the cache changes.

## Conversion & download

*(Opt-in "Allow conversion" checkbox, HTTPS only. Key material is streamed only to
the requester, never stored.)*

- **PEM / DER** — certificate, private key (traditional or PKCS#8), encrypted
  PKCS#8, and the full chain as PKCS#7 `.p7b`.
- **PKCS#12 / PFX** — build from pasted PEM (key + cert + chain) or re-export from
  an opened PFX, with or without the root; AES-256/PBKDF2 on OpenSSL 3.x (legacy
  scheme forceable for old consumers).
- **Java KeyStore** — build a `.jks` (or use the PKCS#12 directly on Java 8+), via
  `keytool`; passwords are passed only through `0600` files, never argv/env.
- A red warning is shown whenever no root is present.
- **PDF report** *(opt-in "Generate PDF report"; needs `PDF::API2`)* — the whole
  result as one PDF, on the **decode**, **PFX**, **JKS** and **live-server** pages:
  every certificate in the chain in full, the certification path, the trust table,
  revocation, private keys and the key/request match (the PFX/JKS reports note the
  source container; the live-server report adds the Server box and the protocols &
  ciphers inventory with Mozilla ratings). Built from the same model the page
  renders (so it never disagrees), base-14 fonts (no font files), no private-key
  material.

---

## Email a request *(opt-in)*

*(Off by default — `ALLOW_CSR_MAIL`. The app has no auth of its own, so keep it
behind your network ACL.)*

- After generating a CSR, an **Email this request** section offers a
  **compose → preview → confirm → send** flow: fill in the From/To, review the
  rendered message, then press *Confirm send*. Nothing is sent before that.
- The e-mail uses the **same branded styling as the trust-store priming summary**
  (Certificate Toolbox logo card + a decoded-details table), with a plain-text
  alternative; the raw `.csr` is **attached**. The **To** field accepts several
  comma-separated recipients. It is a plain mail composer, **not** a
  ticketing/automation API.
- **Envelope** sender is `SMTP_ENVELOPE_FROM`; the **From:** header is the
  requester's address (mandatory, format-checked); the requester is always **Cc'd**;
  **Reply-To:** follows `SMTP_REPLY_TO`.
- Generic SMTP transport: host/`host:port`, explicit port, TLS `off | starttls |
  ssl` (no plaintext fallback), optional `AUTH LOGIN` with the password inline or
  from a `0600` file. Every send is logged.
- Header fields are stripped of CR/LF (header-injection defence) and the connection
  is per-request (never cached across mod_perl requests).
- The generated **private key is downloadable on every step** of the e-mail flow
  (compose, preview, send), and a **← Back to the generated CSR** button returns
  to the full result page (CSR, decoded summary, composer and key download). The
  key is never part of the message: only the `.csr` is attached. The key's
  download panel carries a live countdown of the key bundle's remaining lifetime.

---

## Deployment

- **Native** on **AIX** and **Linux** under Apache, as **plain CGI** or **mod_perl**
  (auto-detected).
- **Container** (Podman) with systemd **Quadlet** units, rootful or rootless:
  one-command `make container` / `container_install` / `container_configure` /
  `container_uninstall`, an interactive configurator, a dedicated **configurable
  network** (no default-bridge subnet clash), bind-mounted read-only config and a
  single writable cache volume. The image is built on a **digest-pinned** base, runs
  with a **read-only root filesystem**, `NoNewPrivileges` and a dropped capability
  set, and compiles OpenSSL with a mandatory checksum.
- **Trust-store priming** (`prime_trust.pl`) refreshes the Mozilla/Chrome/Microsoft/
  Apple bundles and seeds the CA cache, on demand or on a schedule, with an optional
  **e-mail summary**.
- **Forward-proxy support** with a `LOCAL_NETWORK` exclude list for outbound
  CRL/OCSP/online checks.
- **Read-only configuration viewer** (opt-in; `ALLOW_CONFIG_DISPLAY`) at `?config`,
  showing every setting with its current value, default and allowed values. Secrets
  are redacted (passwords as `***`, proxy credentials stripped), and nothing can be
  changed through it — a quick way to confirm what the running instance actually uses.

---

## Security highlights

- Private keys handled **over HTTPS only**; the private scalar is never displayed,
  and PEM and PFX inputs are never mixed.
- Trust is decided **only** by the configured trust stores and your enterprise
  anchors — the completion cache is never a trust anchor.
- Pure-Perl trust validation (no shelling out to `openssl verify`).
- SSRF guard and IP-pinning on all outbound fetches.
- **Standard length limits enforced** on every name accepted or read: DNS names
  253/63 (RFC 1035), e-mail 64/254 (RFC 5321), common name 64 (X.520), SSH
  identification 255 / packet 35000 (RFC 4253), SSH algorithm names 64
  (RFC 4251); certificates are linted for a serial over 20 octets.
- In the live-server check, nothing a remote server controls can add
  certificates to the decoded chain, and an unverified stapled OCSP *good* never
  counts as "not revoked".
- Enterprise trust-anchor directory is admin-owned and read-only to the web user.
- No authentication by design and nothing stored server-side beyond cached public
  intermediates/roots — intended to run behind your network ACL / reverse proxy.

---

## Helper scripts

- **`prime_trust.pl`** — download/refresh the vendor trust bundles, seed the CA
  cache, optionally e-mail a summary.
- **`imageconvert.pl`** — embed a logo/image into the UI.
- **`render-doc.pl`** — render the Markdown docs to HTML + plain text.
