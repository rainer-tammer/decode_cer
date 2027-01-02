# decode_cer — Feature Overview

**decode_cer** (the *Certificate Toolbox*) is a self-hosted, server-side
inspection toolbox for X.509 certificates, keystores (PKCS#12, JKS/JCEKS), JOSE
(JWK/JWT), OpenPGP public keys, SSH keys/certificates, and live TLS/SSH
handshakes. It works offline by default and needs no Java, no `gpg` and no
client-side crypto. The only outbound traffic is the opt-in revocation
(OCSP/CRL), AIA, live-server and SSH checks and the refresh of the reference
data, each off by default and SSRF-guarded. It is written in Perl (CGI or
mod_perl) and runs natively on AIX and Linux, or as a Podman container.

> **Scope.** decode_cer is an *inspection* toolbox — not a certificate authority
> and not a browser. Its trust verdict is **store membership + a signature-verified
> chain + a defined subset of RFC 5280 path validation**; it deliberately does not
> implement browser-specific acceptance policy or full Certificate-Transparency
> enforcement. See the `README` *Scope and trust model* section for the exact
> boundary.

> This page lists what the tool can do. For installation, configuration keys and
> security internals, see the `README` and `CONTAINER.install` docs that ship with
> the package. Reflects **v1.4.12.3**.

---

## The tools

The home page is a grid of tool tiles in three sections with a color each: tools that work
on your input (green), live tests (blue) and reference (gray). The pages of a tool have the
same color. Only the tools your deployment supports are shown. Each tile is bookmarkable (`?tool=<id>`) and opens its own form.

| Tile | What it does |
|---|---|
| **Decode PEM / DER** | Decode one or many certificates, keys, CSRs, CRLs and PKCS#7 bundles |
| **Generate CSR** | Build a PKCS#10 CSR from a certificate's subject/SAN, with a new or existing key; optionally **email the request** (opt-in) |
| **PKCS#12 / PFX** | Open a password-protected `.pfx`/`.p12`, decode its contents, export formats |
| **Java KeyStore** | Read/build `.jks` / `.jceks` keystores with the tool's own reader and writer (CryptX); **no Java needed** on the server. *List entries* shows the aliases, lets you pick a key from a select box and says which password opens it |
| **CMS / PKCS#7** | Inspect a CMS / PKCS#7 message — type, algorithms, signers, recipients and embedded certificates (structural view only) |
| **Cisco config** | Extract the certificates embedded as hex DER in a Cisco IOS / IOS-XE / ASA configuration (paste or upload) and decode them like any PEM, with per-certificate PEM/DER download |
| **JWK / JWKS** | Inspect a JSON Web Key or key set — type, curve/RSA size, exponent, `use`/`alg`/`kid`/`key_ops`, **RFC 7638 thumbprint**, private/secret detection, and any embedded **`x5c`** chain decoded + trust-checked with an **exact-SPKI certificate binding** and `x5t`/`x5t#S256` verification (needs `JSON::PP`) |
| **JWT / JWS** | Decode a JSON Web Token or JWS (compact or JSON): header with the algorithm rated, claims with their meaning and times against the clock, and **signature verification** (HS / RS / PS / ES / EdDSA / ML-DSA) with a JWK / JWKS, a PEM public key, a certificate, the token's own `x5c`, or an HMAC secret (HTTPS only); security notes. Nothing fetched or stored, no PDF; on by default (`ENABLE_JWT`), needs JSON::PP and CryptX |
| **OpenPGP Key-tools** | Inspect an OpenPGP (GnuPG / PGP) public key, v4 or v6: algorithm and size, fingerprint and key ID, user IDs, subkeys, expiry, usage and preferences; **verifies every self-signature**, rates the key, hashes and cipher preferences, explains weaknesses in security notes and shows the packet structure. **Verifies detached and cleartext signatures** made with the key. Optional PDF report. Public keys only; on by default (`ENABLE_OPENPGP`), needs CryptX |
| **SSH Key-tools** | Decode, generate or convert SSH keys (RSA / DSA / ECDSA / Ed25519 / Ed448, incl. FIDO `sk-*`) in OpenSSH and PuTTY `.ppk` (v2/v3) format, with a key-strength rating. CryptX only, HTTPS only; on by default (`ENABLE_SSH_KEY`) |
| **SSH Cert-tools** | Decode an OpenSSH certificate (`*-cert-v01@openssh.com`, user or host): subject key, signing CA key, principals, validity, options and extensions; verifies the signature and optionally checks the CA against your trusted CA keys. Shares `ENABLE_SSH_KEY`, HTTPS only |
| **Check a live server** | Open a TLS connection to `host:port` and inspect the chain the server actually serves; optionally **enumerate supported protocols & ciphers** and compare them with the **recommendations of BSI, NIST, NSA and NCSC** (opt-in) |
| **SSH cipher test** | Connect to an SSH server and rate the host-key, key-exchange, cipher and MAC algorithms it offers as good / legacy / weak, with grouped security notes, optional government ratings and an optional PDF report. Reads the cleartext handshake only; **off by default** (`SSH_AUDIT_ENABLE`), HTTPS only |
| **Trust Store Viewer** | Browse the public root stores (incl. distrusted) and your enterprise CAs; view any cert, download PEM |
| **Cached CA Viewer** | Browse the harvested intermediates/roots used to complete chains; view any cert, download PEM |
| **Reference data** | Health of the reference data the refresh scripts download (CT log list, Mozilla TLS policy, trust and distrust stores, SSH algorithm ratings): what is present, its version, its age and the feature each one feeds |
| **Glossary** | In-app, letter-grouped definitions of the abbreviations the tool uses and the wider PKI/TLS terms |

An **About** dialog (click the title-bar logo) shows the tool version, OpenSSL
version, run mode (CGI or mod_perl) and deployment environment (native vs.
container), a link to the source code on GitHub, plus licence.

---

## Input & formats

- **Paste and/or upload**, combined into one decode: paste PEM text and/or select
  one or more files (`.pem`, `.crt`, `.cer`, `.der`, `.key`, `.p7`, `.p7b`, `.p7c`,
  `.crl`, …).
- **PEM, binary DER and PKCS#7** are all accepted; binary DER and PKCS#7 bundles
  are converted to PEM automatically (binary must be uploaded as a file, not
  pasted). A binary OCSP response, public key or DH / EC parameter file is
  recognised too.
- **Cisco configurations** — the *Cisco config* tile unpacks certificates stored
  as hex DER in a Cisco IOS / IOS-XE / ASA configuration (the blocks under
  `crypto pki/ca certificate chain`, ending at `quit`) and feeds them through the
  same decode pipeline; the file picker is unfiltered since Cisco TFTP dumps are
  often extensionless (`router-confg`).
- **Many blocks at once** — any number of PEM blocks pasted together; text outside
  the `BEGIN/END` markers is ignored.
- **Wrong-ecosystem hints** — pasting an **OpenSSH** key (an `OPENSSH PRIVATE KEY`
  block or an `authorized_keys` public line), a **JWK/JWKS**, a **JWT** or an
  **OpenPGP** key into the main decoder returns a tailored pointer ("this is an
  SSH key, not X.509" / "use the JWK tile" / "use the JWT / JWS decoder" / "use
  OpenPGP Key-tools") instead of a bare "no PEM block" message.
- **Sample files** — the package's `test-cert/` directory holds throwaway public
  keys, parameters, OCSP responses, tokens and OpenPGP keys and signatures to try
  the tools with; `test-cert/README-test-cert.md` (also as HTML and plain text) lists the
  expected results.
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
  subject/authority key identifiers, and MD5/SHA-1/SHA-256 fingerprints. Names
  are shown as text in every string type (UTF8String, BMPString,
  UniversalString, TeletexString); control and direction characters in a name
  are made visible (`\xNN`, `\u{NNNN}`) and flagged. An extension without a row
  of its own is listed under **Other extensions** (issuer alternative name,
  freshest CRL, precertificate poison, vendor extensions); one that is critical
  and not known to the tool is flagged.
- **Structure view** — a per-certificate **Structure** button opens a read-only
  field tree of the whole ASN.1 structure (TBSCertificate fields, every extension
  in its order with its critical mark, unknown ones with OID and size, the outer
  signatureAlgorithm and signatureValue). **Merkle Tree Certificates**
  (signatureAlgorithm `id-alg-mtcProof`) are detected and marked with an **MTC**
  pill, the serial split into log number / leaf index, and the TLS-encoded
  MTCProof expanded in the tree. Display-only; never a trust verdict.
- **Quantum-safe algorithms** (ML-DSA, SLH-DSA, ML-KEM; OpenSSL 3.5 or later):
  certificates, requests, public and private keys by name, size and NIST security
  category; signatures of certificates, CRLs, OCSP responses, JWTs and OpenPGP keys
  verified; conversion to PKCS#8, PFX and JKS; new signing requests with such a key;
  ML-KEM recipients of a CMS message. Composite, HSS/LMS and XMSS algorithms are named.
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
- **CSRs (PKCS#10)** — subject, key algorithm/size (RSA, EC with its curve,
  Ed25519, Ed448, ML-DSA), signature algorithm, the requested extensions by
  name, the attributes of the request (a challenge password is named, never
  shown), and a self-signature check for every one of these key types.
- **Private keys** — RSA, EC, DSA and, in PKCS#8, Ed25519 / Ed448 / X25519 /
  X448: type, size/curve and **public parameters only** (the private scalar is
  never shown); processed over **HTTPS only**. RSA-PSS keys are read with
  OpenSSL (size, NIST status, SPKI pin, key match); explicit EC parameters
  are named.
- **Public keys** — `PUBLIC KEY` (SPKI) and `RSA PUBLIC KEY` (PKCS#1) blocks or
  DER files: RSA, RSA-PSS, EC (named or explicit curve), DSA, Ed25519, Ed448,
  X25519, X448 — type, size, public values, SPKI SHA-256 and pin, with warnings
  for weak sizes, DSA, explicit or small curves and a key of the wrong length.
- **TRUSTED CERTIFICATE** — OpenSSL's certificate-plus-trust-settings form is
  decoded like any certificate, with its **trusted / rejected uses**, alias and
  key ID shown (and marked as OpenSSL-only).
- **DH / X9.42 DH / EC parameters** — prime size and generator, the **known
  group** (RFC 7919 ffdhe, RFC 3526 / 2409 MODP, RFC 5114), a **safe-prime
  check** for an unknown prime, the X9.42 subgroup order, the generator, the
  named curve or explicit parameters; warnings for groups below 2048 bits
  (broken up to 768, Logjam up to 1024), unsafe primes, RFC 5114 groups and
  explicit curves. **DSA parameters**: sizes of p and q, q divides p−1, with
  the note that DSA is withdrawn.
- **OCSP responses** — a saved response (PEM `OCSP RESPONSE` or DER): status,
  responder, producedAt, each certificate's status (good / revoked with reason /
  unknown), this / next update with freshness, nonce; **matched** to the
  certificates in the input and **signature-verified** against the issuing CA or
  an authorised delegated responder (OCSP Signing EKU, valid at producedAt,
  issued by that CA; carried in the response or given in the input). A response
  from a CA of the same name with another key is *NOT AUTHORISED*, and a CA
  certificate supplied only by the response is no anchor.
- **CRLs** — issuer, version, signature algorithm (SHA-1 and MD5 flagged),
  authority key identifier, critical extensions and **scope** (complete, delta
  with the number of its base, or limited by an Issuing Distribution Point),
  this/next-update, current-or-superseded status, revoked count,
  a sample of revoked serials with their reason codes and invalidity dates. Binary DER and PEM CRLs are
  both accepted (upload a `.crl`/`.der` file; the picker lists `.crl`). The on-page
  table shows the first 50 revoked serials; a **Download CSV (N entries)** link
  exports the *full* list (`serial_hex, serial_dec, revocation_date_utc, reason`).
- **PKCS#12 / PFX** over HTTPS: the certificates, the public part of the key and
  the key-certificate match, and **how the file is protected**: the integrity
  check (hash and iterations, or PBMAC1; a missing MAC and a MAC that does not
  match are named), the encryption scheme of each bag (RC2-40, 3DES and no
  encryption are flagged), the key-derivation iterations and the friendly
  names.
- **Java keystores (JKS / JCEKS)** over HTTPS: every certificate, grouped by
  alias, and one private key by alias (RSA, EC, DSA; public parameters only).
  **List entries** shows the content before anything is decoded: a table of
  all entries (alias, type, subject, key, valid until), the alias field as a
  select box of the private keys, and for each key which password opens it;
  the key password field is greyed out when the store password is enough.
  The file stays selected. Works without JavaScript as well (the list then
  appears in a frame under the form).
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
  live-OCSP results together in a fixed order: a verified *revoked* from either
  source always wins, otherwise a verified *good* from either counts (a good
  OCSP answer counts even when the leaf publishes no CRL). The CA certificates
  between the leaf and each store's anchor are judged as well: a revoked issuing
  CA reads NOT VALID whatever the leaf's own status, or a caution when only some
  stores use a path through it. A certificate that publishes **no revocation
  endpoint** is treated as informational — *no revocation endpoint published* —
  not a caution; only an endpoint that exists but gives no answer (*could not be
  determined* — including an LDAP distribution point, which is not fetched), or
  RFC 7633 must-staple with no reachable status, is a caution. A handshake-stapled
  OCSP response is not a verified source (see *Live-server check*): it can lower
  the verdict, never raise it. A root distrusted by every store that knows it
  reads NOT VALID. The cautions of the panels count too, so the row is never
  greener than what stands below it: security warnings, a caution of the path
  validation, and for a publicly anchored leaf a validity period above the
  maximum of its issue date and more than `serverAuth` in a leaf issued on or
  after 2027-03-15 (Chrome Root Program Policy).
- **Outlook**: part of the Overall assessment of a publicly trusted leaf, page
  and PDF: how long it stays accepted and what will not be possible when it is
  renewed. Dates of the root (last SCT date Chrome accepts, full distrust), a CA
  key on ECDSA P-256, purposes besides `serverAuth`, and the validity period
  against the maximum of today and the next one. Information only.
- **CA key on ECDSA P-256**: from 2027-03-15 on, the day Chrome announced, a
  chain that Chrome trusts has a caution for it and reads VALID WITH CAUTIONS.
- **NIST status**: a neutral row for the key of a certificate, signing request,
  private or public key: until when NIST accepts the key type (P-256 and Ed25519
  through 2027, RSA, P-384 and P-521 until 2029 / 2033). The text is the one of
  the year the tool runs in.
- **Certificate hygiene warnings** — display-only cautions in the **Security
  warnings** row (page and PDF). For a TLS-server leaf: a KeyUsage that cannot
  serve TLS, `dataEncipherment` without `keyEncipherment`, `nonRepudiation`, and
  internal / reserved SAN identifiers (single-label names, `.local`, `localhost`,
  loopback / RFC 1918 / CGNAT / link-local / ULA IPs). For a CA: no `keyCertSign`,
  an Extended Key Usage on a self-signed root, and a SAN on a CA. For every
  certificate: a serial number that is not DER, a KeyUsage without any usage,
  a path length constraint that is negative or stands in a non-CA,
  `keyCertSign` without `cA`, an extension that is not its RFC 5280 structure,
  an unknown public key algorithm, the RSA exponent 3.
- **What makes a certificate NOT VALID beside trust and dates** — a public key
  that cannot work (RSA exponent 1 or even, even or negative modulus, an EC
  point that is not on its curve), validity dates in another form than RFC 5280
  requires (*not judged*, as OpenSSL and browsers refuse them), and a
  certificate block of the input that could not be read.
- **RFC 5280 path validation** — the trust walk runs a top-down validation pass
  over the built chain as the acceptance test inside its backtracking climb: a path
  that reaches an anchor but fails a *hard* check is **REJECTED** (vs **UNTRUSTED**
  = no anchor), and another path is tried (a leaf whose *alternate* path is valid
  still passes). A **"Path validation (RFC 5280)"** panel lists every check with a
  one-line reason:
  - **Name constraints** — permitted/excluded dNSName, iPAddress, rfc822Name, URI,
    directoryName, accumulated down the chain; a violation names the offending SAN,
    the subtree and the CA that imposed it. URI and rfc822Name constraints go by
    the host as RFC 5280 defines it (a base with a leading period is a domain,
    without it one host), and a URI without a host name is rejected where a URI
    constraint applies. *(hard)*
  - **Path length** — `pathLenConstraint`. *(hard)*
  - **CA certificate** — every issuer asserts `basicConstraints cA:TRUE` (and
    `keyCertSign` where KeyUsage is present). *(hard)*
  - **Critical extensions** (§6.1.3(f)) — a leaf/intermediate carrying a *critical*
    extension the validator cannot process — an unknown OID, **or** a known one
    whose value will not parse (e.g. a malformed critical `nameConstraints` or
    `keyUsage`, never silently treated as "no constraint" / "KeyUsage absent") — is
    flagged. **Caution** by default; set `STRICT_CRITICAL_EXT = 1` to make it
    **REJECTED**.
  - **Extended Key Usage** — EKU *nesting* (as Windows, NSS and OpenSSL check it,
    not part of RFC 5280), applied to the standard PKIX `id-kp` purposes
    (`1.3.6.1.5.5.7.3.*`). A leaf left with **no** usable standard purpose — every
    one forbidden by a CA above it — is **REJECTED** by default (`ENFORCE_EKU = 1`;
    set `0` for a caution). A leaf that keeps a usable purpose (e.g. `serverAuth`)
    while carrying an *extra* standard one its issuer omits stays valid for the
    survivors — a **CAUTION**, never a reject. **Vendor/application EKUs** outside
    the `id-kp` arc (Microsoft, Intel AMT, …) are validated by their own ecosystem,
    so they are **exempt** from nesting and shown as informational — e.g. an Intel
    AMT remote-configuration cert (`2.16.840.1.113741.1.2.3`) under a public
    serverAuth/clientAuth CA passes cleanly.
  - **Certificate policies**: RFC 5280 section 6.1 with policy mappings and
    constraints: shows which policy is valid for the path (well-known CA/B
    policies labelled DV/OV/EV/IV). A **CAUTION** when a CA requires a policy and
    none is valid; never a reject.
  - A finding that does not reject is shown as an amber **CAUTION**, so the defaults
    stay conservative — only a genuine hard-check failure (or an enabled
    EKU/strict-critical violation) changes a verdict to REJECTED.
- **Multi-store** — validated against Mozilla, **Chrome**, **Microsoft** and
  **Apple** root stores side by side, as a per-store table; a chain can read
  TRUSTED under some stores and DISTRUSTED under another.
- **Validity dates per store** — each store is judged on the path it builds,
  and a path within its dates is preferred. A row that is EXPIRED or NOT YET
  VALID names the certificate. A CA certificate of the input that is outside
  its dates and that no store uses is named in a note, with the advice to
  remove it from the bundle. A certificate whose dates cannot be read counts
  as outside them (DATES UNREADABLE).
- **Bounded path search** — the search for a path stops after a fixed number
  of steps, so a crafted input cannot tie up the server; a row whose search
  was stopped says that its result is incomplete.
- **Customer / Enterprise anchors** — a drop-in directory of your own internal
  roots (admin-owned, read-only) that appears as its own trust column and also
  helps complete chains. Accepts `.pem`, `.crt`, `.cer`, `.cert` and `.der` (PEM or
  binary).
- **Cross-signing aware** — anchors are matched by public key (SPKI), not just
  fingerprint, so cross-signed and brand-new cross-signed roots validate correctly
  (e.g. Let's Encrypt ISRG Root YR/YE via X1/X2). A **cross-certificate** is
  named as such on its card, in the chain diagram, in the government ratings
  and in the PDF report, which also gives the path browsers use.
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
  signature-valid SCTs must meet the Chrome **count-by-lifetime** threshold (2 for
  a lifetime of up to 180 days, else 3), include one from a log accepted today, and
  span **≥2 distinct log operators**. An SCT of a log that was retired later counts,
  as in Chrome. It **never**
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
  (1185 → 825 → 398 → 200 → 100 → 47 days, by issue date) is applied as a
  schedule keyed on the certificate's `notBefore`; internal (non-public) certs
  are exempt with a note.
- **Key / request matcher** — when a cert, private key, public key and/or CSR
  are pasted together, reports whether they share a public key (cert↔key,
  cert↔CSR, key↔CSR, and each public key against the others). A match shows
  the SPKI pin both have; every box shows its own pin, and the section prints
  the `openssl` commands to check it outside the tool.
- **Intercepting-proxy detection** — flags certificates minted by a configured
  TLS-inspection proxy with a prominent banner, in every flow.

### Revocation

- **CRL check** (opt-in) — fetched server-side, parsed once and cached as a compact
  on-disk serial index until `nextUpdate`; result *good / REVOKED / unknown* per
  certificate (*not applicable* for a self-signed root), with large-CRL handling.
  A CRL answers only for what it covers: a delta CRL, one that an Issuing
  Distribution Point limits to another kind of certificate or to some reasons,
  an indirect one and one with an unknown critical extension are passed over,
  with the reason. Up to three distribution points are
  tried in turn; an *unknown* names each one with the cause (name not
  resolved, connection refused, timed out, HTTP status, not an http(s)
  address, blocked by the SSRF guard, time budget).
- **CRL priming** (opt-in; `prime_trust.pl --crl` / `PRIME_CRL`) — the nightly
  priming job can pre-fetch, **signature-verify** and index CRLs into the same
  cache, so a request never pays the cold-fetch + first-parse cost of a large list.
  URLs are harvested from the **CDPs of the cached intermediates**, an optional
  **manifest** of URLs seen on submitted certs (`CRL_URL_MANIFEST`) and a static
  **`PRIME_CRL_URLS`** list; each index's lifetime is capped at the CRL's own
  `nextUpdate` (a still-fresh index is skipped next run; `--force-crl` overrides).
  Because the primer builds the serial index, it even warms CRLs the request path
  would otherwise skip as oversized. Addresses from the cache and the manifest
  are never fetched from a loopback, link-local or reserved address, redirects
  included. Internal addresses are not limited unless `LOCAL_NETWORK` is set;
  then the list counts, and the CRL of a CA in a trust store (an internal CA
  in the customer store) is fetched all the same. The proxy
  exclude list is evaluated first (direct, then the proxy); when a proxy does
  not deliver the CRL of an internal host, that host is asked directly. A CRL is
  verified with the CAs of the trust stores, the customer store included. A
  refused address is listed with its reason.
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
  connections); completion is still *not* trust. A fetch that gives nothing is
  said on the page with certificate, host and cause.
- **Incomplete-chain detection** — if an intermediate had to be backfilled, the
  result names the missing intermediate(s) and warns that the server is
  misconfigured (a missing root is not flagged — clients ship roots).

---

## JWK / JWKS viewer

*(Available when `JSON::PP` is present — core Perl since 5.14.)*

- Paste or upload a **JSON Web Key** or key set (RFC 7517). Per key it shows the
  type and **curve / RSA size**, the RSA **public exponent**, `use`, `alg`, `kid`
  and `key_ops`, the **RFC 7638 thumbprint** (SHA-256), the **NIST status**,
  the **SPKI pin** and security warnings (weak RSA size, a point that is not on
  its curve, a symmetric key that is too short).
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

## JWT / JWS decoder

*(On by default — `ENABLE_JWT`, set `0` to hide. Needs JSON::PP and CryptX.
Nothing is fetched or stored; no PDF report, since a valid token is a
credential.)*

- Paste one or more tokens: compact JWS / JWT (one per line, an
  `Authorization: Bearer` prefix is dropped) or the JSON serialization
  (flattened, or general with several signatures). A JWE shows its header only.
- **Header** — algorithm described and rated, `typ`, `cty`, `kid` (found or not
  in your keys), `jku` / `x5u` (shown, never fetched), `x5c`, `crit`, raw JSON.
- **Claims** — every claim with its meaning (registered, OpenID Connect, OAuth,
  Entra ID); `exp` / `nbf` / `iat` and other times as date and relative time,
  checked against the clock with 60 s of skew (the text says when a time lies
  inside that allowance); an `iat` in the future is noted; a time claim that is
  not a NumericDate is marked.
- **Signature verification** — HS256/384/512, RS256/384/512, PS256/384/512,
  ES256/384/512, ES256K, EdDSA (Ed25519, Ed448), ML-DSA-44/65/87 with a JWK / JWKS (picked by
  `kid`), a PEM public key, a certificate, or the token's own `x5c` / `jwk`
  (flagged: it proves nothing by itself). HMAC tokens with a secret entered
  **over HTTPS only**, never shown or stored. Private and symmetric JWKs are
  refused in the key field. A token with an unencoded payload (`"b64": false`,
  RFC 7797) is shown as *not checked*.
- **Assessment** — *VALID*, *EXPIRED*, *NOT YET VALID*, *FAILED*, *NOT
  CHECKED*, *UNSECURED*, with the signature, algorithm, time and lifetime.
- **Security notes** — `alg: none` (also as `None` / `NONE`), no `exp`, a time
  claim that is not a NumericDate, lifetime over 24 h, expired or not yet valid,
  HMAC secret shorter than the hash, RSA below 2048 bits, token `alg` differing
  from the key's `alg`, `jku` / `x5u` present, a `crit` list, key taken from the
  token.
- **Untrusted input** — header and claim values are shown as text whatever
  their JSON type; at most 20 tokens per request.
- An `x5c` chain is decoded and trust-checked like a pasted certificate.

---

## OpenPGP Key-tools

*(On by default — `ENABLE_OPENPGP`, set `0` to hide. Needs CryptX; no `gpg` on
the server. Not HTTPS-gated: public keys only, no key-server lookups. Up to 50
keys per request — `PGP_MAX_KEY_COUNT`, 1 to 250.)*

- Paste or upload one or more OpenPGP **public keys** &ndash; ASCII armour or
  binary (`.asc`, `.gpg`, `.pgp`, `.key`), as exported by GnuPG, Sequoia,
  OpenPGP.js or PGP. Key versions **4** (RFC 4880) and **6** (RFC 9580); v3 and
  v5 keys are shown too.
- **Primary key** — algorithm and size (RSA, DSA, ElGamal, ECDSA / ECDH on NIST
  and brainpool curves, EdDSA, Ed25519 / Ed448, X25519 / X448, and the quantum-safe
  ones of RFC 9980), **fingerprint**
  (v4 SHA-1, v6 SHA-256) with copy button, long key ID, creation, expiry, status
  and usage.
- **User IDs, subkeys and preferences** — each user ID with its self-signature
  and status (valid / revoked / invalid); each subkey with fingerprint, usage,
  expiry, binding signature and, for signing subkeys, the **back-signature**;
  preferred ciphers, hashes, compression, AEAD modes and features.
- **Self-signature verification** — every direct-key signature, user-ID
  certification, subkey binding, back-signature and revocation is verified with
  the primary key (RSA, DSA, ECDSA, EdDSA, Ed25519, Ed448). Unverified bindings
  do not count; revocations count only when they verify.
- **Certifications by other keys** are listed (signer, type, date, algorithm)
  but not verified; only the self-signatures of a key are.
- **Rating and security notes** — an overall assessment (*GOOD*, *LEGACY*,
  *WEAK*, *EXPIRED*, *REVOKED*, *NOT VALID*) and grouped notes with affected
  items, solution and references: small RSA / DSA keys, SHA-1 or MD5
  self-signatures, signatures that do not verify, a missing back-signature,
  cipher preferences without AES, legacy DSA / ElGamal, 256-bit curves (good with
  a remark, legacy after 2027, as in the SSH tools), obsolete v3 keys, a key
  with no expiry, key flags or features.
- **Packet structure** of the key, always shown: offset, tag, length and content
  of every packet.
- **Signature verification** — optionally verify a **detached** signature
  (`.asc` / `.sig`, with the signed file, which is hashed and never stored) or a
  **cleartext-signed** message (`SHA256SUMS.asc`, `InRelease`): v4 and v6,
  binary and text mode (line endings do not matter). The signer is found by
  issuer fingerprint or key ID among the keys given; the key must have been able
  to sign at that time (Sign flag, subkey binding and back-signature, not
  expired, not revoked). Verdicts *VALID*, *FAILED*, *NOT VALID*, *EXPIRED*,
  *WEAK* (SHA-1 / MD5 / RIPEMD-160, or a key below 112-bit security) or *NOT
  CHECKED*, with the signed data (name, size, SHA-256, or the signed text) and
  security notes. Inline-signed or encrypted messages are named and refused.
- **RFC 9580 verifier rules** — refused even when the signature value is
  correct: a cleartext message with a header line other than `Hash:` before the
  text (not covered by the signature), a signature version that does not fit
  the key version, a missing creation time, an unknown critical subpacket, and a
  hash shorter than the key requires. At most 20 signatures per request.
- **PDF report** of the whole decode, signatures included
  (`openpgp-report-<key-id>.pdf`).
- **Secret keys refused** &ndash; a `PRIVATE KEY BLOCK` or binary secret-key
  packet is not processed or stored; the page says how to export the public key.

---

## Live server check (TLS inspector)

*(Opt-in; enabled with `ENABLE_ONLINE_CHECK`.)*

- Opens a TLS connection to `host:port` and decodes the **chain the server actually
  serves**, run through the same chain analysis, trust table and optional CRL/OCSP
  checks.
- **Server panel** — negotiated TLS version, cipher (with the trace option also
  its wire code and IANA name), key-exchange group, handshake signature, ALPN,
  compression, secure-renegotiation, extended-master-secret and OCSP-stapling
  status, plus the **handshake + fetch** time. When the server **staples** an
  OCSP response, two consistency checks are
  shown: the stapled certID serial against the served leaf (**binding**) and its
  `thisUpdate`/`nextUpdate`/`producedAt` against the clock (**freshness**), so a
  stale staple or one for the wrong certificate is flagged. The responder
  signature is **not** verified (`s_client` only prints the response), so a
  stapled *good* is labelled as such and never counts as "not revoked".
- The chain is read from a dedicated first connection and only from the
  `Certificate chain` section of the handshake summary; stapling and the trace
  come from a second connection. The cipher code and IANA name of that second
  connection are joined to the Cipher row only when both connections negotiated
  the same suite; otherwise an amber **Second handshake** row names the other
  one. Server-controlled text cannot add certificates or alter the reported
  session facts.
- **Servers with weak parameters only** are assessed as well: when OpenSSL ends
  the handshake (TLS 1.0 or 1.1 only, a Diffie-Hellman prime below 2048 bits, a
  SHA-1 signature), one more handshake accepts them, and an amber **Handshake**
  row says so with the reason. Brainpool curves and ML-KEM alone are offered
  from the first connection on.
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
  and a protocol the budget no longer covered is shown as *not checked*. A failed
  connection is told apart from a refusal by a control handshake: when that fails
  too, the version reads *not checked*, never *not offered by the server*. SSLv3 needs
  a binary built with `enable-ssl3 enable-ssl3-method` (the container image is).
  For TLS 1.2 and older it also lists the **key exchange** the server accepts:
  the curves of its ECDHE suites and the size of its Diffie-Hellman prime, found
  by elimination (OpenSSL 3.5 or later), and says when that list may be
  incomplete.
- Optional **government ratings** (opt-in checkbox, for the page and the PDF
  report): protocol versions, key-exchange groups of TLS 1.3, curves and
  Diffie-Hellman primes of TLS 1.2 and older, cipher suites, certificate
  keys and signatures compared with **BSI TR-02102-2**, **NIST** (transition
  timelines, SP 800-52), **NSA CNSA 2.0** and the **NCSC** TLS guidance, side by
  side in one table, each value with its reason and the year a recommendation
  ends, for keys and signatures with the number of the certificate (a
  cross-certificate is marked). Names whether a **quantum-safe key exchange** is
  offered (hybrids and ML-KEM alone, found group by group). Information only, it never changes the
  verdict.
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
  SSLv3/POODLE), a Diffie-Hellman prime below 2048 bits (Logjam below 1024) and
  the leaf certificate's own signature/key (SHA-1 or MD5
  signature, sub-2048-bit RSA), each with the affected protocols/suites, a fix
  and a reference. Advisory only — never changes the trust verdict — and included
  in the online-check PDF report. Shares one renderer with the SSH cipher test.
- **StartTLS** for `smtp` / `imap` / `pop3` / `ftp` (implicit TLS otherwise).
- **Proxy-aware** — non-local targets tunnelled via a built-in Perl `CONNECT`
  forwarder (works even on OpenSSL 1.0.2u); a 3-way **Proxy** control
  (*Auto* / *Force direct* / *Force proxy*) overrides routing per check — *Force
  proxy* reaches a split-horizon `LOCAL_NETWORK` host via the proxy, *Force direct*
  is the old bypass (the legacy `p_no_proxy=1` still maps to it). With *Auto*, an
  internal server the proxy does not deliver is asked directly.
- **SSRF-guarded** — loopback, link-local, multicast and reserved addresses
  always refused. Internal hosts are reached unless `LOCAL_NETWORK` is set; then
  only those it covers. Ranges named in `PRIVATE_NETWORK` always need an entry
  there. The vetted IP is pinned against DNS rebinding.
- Read-only: no private keys are involved.

---

## CMS / PKCS#7 decoder

*(Available whenever the `openssl` binary is present.)*

- Inspects a CMS / PKCS#7 message — a `.p7b`/`.p7c` certificate bundle, a signed
  `.p7s`/`.p7m`, or an enveloped message — supplied as **DER or PEM** (file upload
  or paste).
- **Message panel** — the content type (`SignedData`, `EnvelopedData`, …), the
  digest algorithms, and for a `SignedData` whether the content is **attached or
  detached** (or that it is a certificate bundle) and how many CRLs it carries;
  for an `EnvelopedData` and an `AuthEnvelopedData`, the content-encryption
  algorithm. `DigestedData` and `CompressedData` are named with their
  algorithm; a message in its S/MIME wrapper is unpacked. SHA-1 and 3DES get a
  note.
- **Content and signer** — the hash of the attached content is compared with
  the `messageDigest` each signer signed, so a content that was exchanged
  after signing shows.
- **Per signer** — issuer + serial (or subject-key-id), digest algorithm, signature
  algorithm and the **signing time**.
- **Per recipient** — issuer + serial (or subject-key-id) and key-encryption
  algorithm.
- **Embedded certificates** carried in a `SignedData` are extracted and decoded in
  full through the normal per-certificate view. The set is read from the message
  structure, so it is listed for signers named by issuer and serial and for
  signers named by subject key identifier (`SignedData` version 3) alike. At most
  `MAX_BLOCKS` (64) are decoded; a warning names the rest.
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

## SSH Key-tools

*(On by default — `ENABLE_SSH_KEY`, set `0` to hide. HTTPS only. Needs CryptX; no
`ssh-keygen` or `puttygen` is called.)*

Three boxes: **Decode key**, **Generate a new key**, **Convert an existing key**.

- **Key types** — RSA (2048 / 3072 / 4096), DSA (`ssh-dss`, 1024 bit), ECDSA
  (nistp256 / nistp384 / nistp521), Ed25519 and Ed448.
- **Formats** — OpenSSH public lines, RFC 4716 / SSH2 public keys, public keys
  in PEM form (`PUBLIC KEY`, `RSA PUBLIC KEY`),
  `openssh-key-v1` (plain or passphrase-protected: bcrypt with AES in CTR or
  CBC mode), PEM (PKCS#8 / PKCS#1 / SEC1) and PuTTY `.ppk` version 2 and 3
  (version 3 with Argon2id, Argon2i or Argon2d).
- **Decode** — inspects a public or private key, uploaded or pasted: format, key
  type, size, comment, whether the private half is present, encryption cipher
  and key derivation, the PuTTY **Private-MAC** verdict, **SHA256 and MD5
  fingerprints** and the `authorized_keys` line (one click to copy). The public
  parameters come from the cleartext public part, so an encrypted key is
  inspected without its passphrase. With the passphrase an encrypted OpenSSH key
  is opened: the private half and the comment are read, and the page says
  whether the passphrase was missing or wrong. Several pasted public keys are
  each decoded into their own box.
- **Key-strength rating** — good / legacy / weak with the symmetric-equivalent
  security bits (NIST SP 800-57) and the NIST date of the key type; 256-bit curves
  (Ed25519, P-256) are good with a remark and turn legacy after 2027, RSA from
  3072 bits, P-384, P-521 and Ed448 after 2032, in the SSH
  Cert-tools too. An RSA key carries a note about the
  deprecated SHA-1 `ssh-rsa` signature algorithm.
- **FIDO / security keys** — `sk-ssh-ed25519@openssh.com` and
  `sk-ecdsa-sha2-nistp256@openssh.com` keys are labelled *-SK (FIDO)*, rated by
  the underlying curve, and show the **FIDO application** string; an unencrypted
  `id_*_sk` file also shows the touch / user-verification **flags** (it holds a
  key handle, not a private scalar).
- **Generate** — default type **RSA 4096**, with a dated key-type advisory and
  the options that depend on the type (RSA size, ECDSA curve, Ed25519 / Ed448).
  Output: OpenSSH private and public key and a PuTTY `.ppk` (v3 by default, v2
  selectable), with an optional passphrase. A passphrase-protected OpenSSH key
  is written in the format of `ssh-keygen` (`openssh-key-v1`, aes256-ctr,
  bcrypt). Legacy or OpenSSH-unsupported types (DSA, Ed448) carry a warning.
- **Convert** — a `.ppk` (v2 / v3) or an OpenSSH / PEM private key into the other
  format. The output passphrase may differ from the input, so the same flow sets,
  changes or removes a passphrase. A passphrase-protected OpenSSH key is read
  with its passphrase and keeps its comment. A decoded private key can be handed
  straight to the converter (*Convert this key*).
- **Key handling** — generated and converted keys are held server-side only as
  ciphertext in a token bundle, streamed with `Cache-Control: no-store` and
  discarded after `CONV_BUNDLE_TTL`; the page shows the remaining time, and
  **Discard now** deletes the server copy at once.
- **Encrypted PPK v3 files** need `Crypt::Argon2`, to write and to read them;
  without that module an encrypted v3 request is written as an encrypted v2
  file, and an encrypted v3 file is shown with its public half. Encrypted OpenSSH keys use the
  bcrypt key derivation of CryptX 0.088 or later.

---

## SSH cipher test (server audit)

*(Opt-in — `SSH_AUDIT_ENABLE`, off by default. HTTPS only. Pure Perl; no
`ssh-audit` or Python at run time.)*

- Connects to an SSH server and rates the algorithms it offers: **host-key,
  key-exchange, cipher and MAC** for SSHv2, the cipher set for SSHv1, each as
  **good / legacy / weak** with the reason. RSA host keys and the DH group exchange
  are rated by size as well (below 3072 bits legacy, below 2048 bits weak),
  256-bit curves turn legacy after 2027, when NIST disallows P-256 and Ed25519
  (Curve25519, which has no NIST date, is rated alike and says so), and MACs
  that no cipher of the server needs are shown as *not used*. An algorithm the table
  does not know is shown as *unrated*, never as good.
- **Handshake only** — reads the banner and `KEXINIT` (or the SSHv1 public-key
  packet). No key exchange is completed, nothing is encrypted and no login is
  attempted.
- **Overall assessment** at the top of the page and of the PDF report: good, legacy,
  weak or not rated, and the worst rating for host keys, key exchange, ciphers and MACs.
- **SSH versions and host keys** — a *Supported SSH versions* line names each
  version with its host-key type and size; a dual-stack `SSH-1.99` host is shown
  as separate SSHv2 and SSHv1 sections. SSHv1 is always rated weak.
- **Grouped security notes** — the offered algorithms grouped by the weakness
  they share (256-bit elliptic curves, SHA-1, Triple-DES, CBC mode, RC4, MD5 MACs,
  encrypt-and-MAC, the 1024-bit Diffie-Hellman group), each with a description,
  the affected algorithms, a fix and references. Advisory; the result stays
  driven by the per-algorithm ratings.
- Optional **government ratings** (opt-in checkbox, for the page and the PDF
  report): key exchange, host keys, ciphers and MACs compared with **BSI
  TR-02102-4**, **NIST** (transition timelines), **NSA CNSA 2.0** (RFC 9212 and
  its successor draft) and the Canadian **ITSP.40.062**, side by side in one
  table. Takes the size of the RSA host key and of the smallest prime of the DH
  group exchange into account. Information only, it never changes the result.
- **PDF report** *(with `PDF::API2`)* — target, banner, versions, host key, the
  rated algorithm tables and the security notes.
- **Rating list** — the complete ratings table, grouped by category, on its own
  page.
- **Targeting for internal hosts** — RFC 1918 and IPv6 ULA addresses are allowed;
  loopback, link-local (incl. cloud metadata), multicast, broadcast and reserved
  ranges are always blocked. A host name is resolved first and the connection is
  pinned to the validated address. Optional allow-list
  (`SSH_AUDIT_TARGET_CIDRS`) and extra block list (`SSH_AUDIT_BLOCK_EXTRA`).
- **Port allow-list** `SSH_AUDIT_PORTS` (ports and `N-M` ranges, default `22`)
  and connect / read timeouts.
- **Ratings data** — derived from **ssh-audit** (MIT). The table ships with the
  tool and is refreshed by `gen_ssh_audit_db.pl`; the **Reference data** page
  shows the age of the last refresh.

---

## SSH Cert-tools

*(Shares `ENABLE_SSH_KEY`. HTTPS only. Pure wire-format parse with CryptX;
nothing is stored.)*

- Decodes an **OpenSSH certificate** (`*-cert-v01@openssh.com`, e.g. an
  `id_*-cert.pub`) from a pasted line, an RFC 4716 block or a bare base64 blob.
  Every key family: RSA, DSA, ECDSA nistp256 / 384 / 521, Ed25519, Ed448 and the
  `sk-*` variants; user and host certificates.
- **Fields** — certificate type and role, serial (exact 64 bit), key id,
  principals, validity window with a current **valid / not yet valid / expired**
  status, critical options (with the `force-command` / `source-address` payload)
  and extensions. A name OpenSSH does not define is flagged *unknown* and shown as
  hex.
- **Subject key and CA key** — type and size, the key parameters, SHA256 and MD5
  fingerprints and the `authorized_keys` form (one click to copy, incl. the CA's
  `@cert-authority` line).
- **Rating** — the subject key, the CA key and the certificate's **signature
  algorithm** are rated good / legacy / weak; a SHA-1 `ssh-rsa` CA signature is
  flagged.
- **Overall assessment** at the top: not valid (signature, bytes after the
  signature, a certificate that is cut short, a type in front of the key that
  is not the type inside it, an unknown critical option), expired, not yet valid,
  untrusted, not checked, or the worst rating, with all reasons and every check.
- **Signature verification** against the embedded CA key (Ed25519, Ed448, RSA
  with `ssh-rsa` / `rsa-sha2-256` / `rsa-sha2-512`, ECDSA). The result states
  that this proves only that the CA key signed the certificate, not that the CA
  is trusted.
- **Optional trusted-CA check** — paste or upload trusted CA **public** keys
  (`authorized_keys`, `TrustedUserCAKeys`, a known_hosts `@cert-authority` line
  or an RFC 4716 block). The signing CA is matched on the exact key blob and
  reported as *in your trusted set* or *unknown CA*; the CA key is shown in a
  *CA key decoded* section. A CA key can be loaded on its own to inspect it. A
  private key is refused.

---

## Trust store & cache browsing

- **Trust Store Viewer** — a read-only browse of the anchors the tool validates
  against. Two tabs: the primed **public** root stores (Mozilla / Chrome /
  Microsoft / Apple) and your **enterprise** roots from `customer-trusted-ca.d`.
  Each public root shows which stores carry it (per-store badges), its status
  (Trusted / Expired / a browser distrust such as *Chrome SCTNotAfter*, with
  distrusted roots behind a toggle), key, expiry and SHA-256. The filter searches
  name, organization and SHA-256 and names matches among the hidden roots; click a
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
the requester; until then it waits on the server as an encrypted bundle that
expires after `CONV_BUNDLE_TTL`.)*

- **PEM / DER** — certificate, private key (traditional or PKCS#8), encrypted
  PKCS#8, and the full chain as PKCS#7 `.p7b`.
- **PKCS#12 / PFX** — build from pasted PEM (key + cert + chain) or re-export from
  an opened PFX, with or without the root; AES-256/PBKDF2 on OpenSSL 3.x (legacy
  scheme forceable for old consumers).
- **Java KeyStore** — build a `.jks` or `.jceks` (or use the PKCS#12 directly on
  Java 8+) for RSA, EC and DSA keys. Built in memory by the tool itself: no
  Java, no temp file. Non-ASCII passwords are supported for JKS.
- **EC private keys** are written with the named curve in every download, the
  form Java, Windows and OpenSSL all read.
- A red warning is shown whenever no root is present.
- **Discard now** on every panel that offers a private key (key conversion, the
  key of a generated CSR, SSH key files, a decoded SSH key that waits for
  *Convert*): deletes the server copy at once instead of waiting for it to
  expire. Works without JavaScript.
- **PDF report** *(opt-in "Generate PDF report"; needs `PDF::API2`)* — the whole
  result as one PDF, on the **decode**, **PFX**, **JKS** and **live-server** pages:
  every certificate in the chain in full, the certification path, the Overall
  assessment, the trust table with its notes, the RFC 5280 path checks, the CRL and
  OCSP results with their reasons, SCT and CT policy results, the other objects
  of the input with the rows of the page (signing requests, DH / DSA / EC
  parameters, CRLs, saved OCSP responses), private and public keys and the
  key/request match; cover, path and assessment for each
  server certificate in the input (the PFX/JKS reports start with the summary
  of the file: MAC, encryption, weak points, entries; the live-server report
  adds the Server box and the protocols &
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
  and PEM and PFX inputs are never mixed. The OpenPGP tool refuses secret keys
  outright; the JWT decoder refuses private and symmetric keys in its key field
  and takes an HMAC secret over HTTPS only, never echoing it.
- Trust is decided **only** by the configured trust stores and your enterprise
  anchors — the completion cache is never a trust anchor.
- Pure-Perl trust validation (no shelling out to `openssl verify`).
- Nothing secret in a URL: keys, passphrases and the tokens of downloads and PDF
  reports travel in the body of a POST, so they reach neither the access log
  nor the browser history. A token for key material is accepted from a POST
  only; in a GET it is ignored.
- Temp files of a request are removed when the request ends, also when it ends
  in an error; download data waits as encrypted JSON text, and reading it back
  yields plain strings only.
- SSRF guard and IP-pinning on all outbound fetches, `http` and `https`: on the
  direct route the connection goes to the address that was checked.
- Actions that connect out or write state (lookups, live server check, SSH cipher
  test, CSR e-mail, CA cache update) run only for a **same-origin form POST**.
- **Time limit** for every `openssl` process (`EXEC_TIMEOUT`, 30 s by
  default) and **cost limits** for password-protected key files: the iterations,
  rounds, memory and passes a file asks for are checked before a key is derived. A
  file above a limit gets a full explanation: what happened, what the number
  means, what common tools write, and the command that rewrites the file.
- **The primer trusts nothing in the directories of the web user:** it runs as
  root, opens only regular files there (no link, no pipe), never reads the
  Storable CRL index as root, and fetches a CRL address that came from an
  upload only through the address guard.
- **Failures are named:** a lookup that fails says which host and why (name
  not resolved, refused, timed out, HTTP status, proxy, time budget), and a
  check that could not run is shown as "not checked: reason", never as a
  negative result.
- **A keystore costs one key derivation:** the store password is checked
  first and only the key that is asked for is opened.
- **No Java, no second program for keystores:** JKS and JCEKS are read and
  written in the web process; a keystore and its passwords never touch the
  disk.
- **Standard length limits enforced** on every name accepted or read: DNS names
  253/63 (RFC 1035), e-mail 64/254 (RFC 5321), common name 64 (X.520), SSH
  identification 255 / packet 35000 (RFC 4253), SSH algorithm names 64
  (RFC 4251); certificates are linted for a serial over 20 octets.
- In the live-server check, nothing a remote server controls can add
  certificates to the decoded chain, and an unverified stapled OCSP *good* never
  counts as "not revoked".
- A trust store is used only when the web server user **cannot write** it
  (directory and files, public and enterprise). A writable store is left out of
  trust verification and every page shows a banner that names it. The same
  rule holds for the reference files: the CT log list, the Chrome distrust list
  and the Mozilla TLS policy.
- No authentication by design and nothing stored server-side beyond cached public
  intermediates/roots — intended to run behind your network ACL / reverse proxy.

---

## Helper scripts

- **`prime_trust.pl`** — download/refresh the vendor trust bundles, seed the CA
  cache, optionally e-mail a summary.
- **`gen_ssh_audit_db.pl`** — build/refresh the SSH algorithm ratings table from
  ssh-audit's database, optionally e-mail a summary.
- **`imageconvert.pl`** — embed a logo/image into the UI.
- **`render-doc.pl`** — render the Markdown docs to HTML + plain text.
