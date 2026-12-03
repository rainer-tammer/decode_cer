# decode_cer

A self-contained Apache/Perl **certificate toolbox**: decode, inspect, match,
convert and validate X.509 certificates, PKCS#10 CSRs, CRLs and RSA/EC/DSA keys
— open PKCS#12 and Java keystores, verify a chain's trust across every root
store, look up revocation via CRL and OCSP, and fetch a live server's chain —
all on one page.

Author: Rainer Tammer · License: GNU GPL v3 (see `LICENSE`)

---

## Features

- **Tile-based landing screen.** The home page opens on a responsive grid of
  tool tiles, Decode PEM/DER, Generate CSR, PKCS#12/PFX, Java KeyStore,
  Check a live server, Trust Store Viewer and Cached CA Viewer (only the ones the
  deployment supports are shown), each
  with a short description and a *Run tool* button. Picking a tile opens just
  that tool's form, selected server-side via `?tool=<id>` (no extra client-side
  script, and each tool is bookmarkable). A **Tools** button sits beside every
  **New query** button: *Tools* returns to the picker, *New query* reopens the
  current tool's blank form.
- **About dialog** (click the title-bar logo): shows the tool version, the
  OpenSSL version, the server **run mode** (plain CGI or mod_perl, the two
  supported modes, auto-detected), the copyright and the GPLv3+ licence.
- Decodes **one or many** PEM blocks pasted together; text outside the
  `-----BEGIN/END-----` markers is ignored.
- Input by **paste and/or file**, in **PEM, binary DER, or PKCS#7**: paste PEM
  text, and/or select one or more files (`.pem`, `.crt`, `.cer`, `.der`, `.key`,
  `.p7b`, `.p7c`, `.crl`, …). Binary DER certs / keys / CRLs and `.p7b`/`.p7c`
  bundles are converted to PEM (via `openssl`) and combined with any pasted
  text before decoding. Binary DER must be **uploaded as a file** (it cannot be
  pasted into the text box). A passphrase-encrypted PKCS#8 DER private key is
  accepted too: it is wrapped as an `ENCRYPTED PRIVATE KEY` block and decoded
  with the passphrase field, over HTTPS.
- The whole request (pasted text + uploaded files) is posted in one body,
  capped by `$MAX_POST` (default **4 MiB**) and decoded server-side in a single
  response: there is no client-side batching, so a very large certificate list
  is simply one large upload; raise `$MAX_POST` if you need more.
- **CSR generator** (`New CSR` button on each end-entity certificate): opens a
  separate screen primed with the certificate's Subject and SAN, editable, with
  select boxes for a new key (RSA 2048/3072/4096 or EC P-256/384/521) and the
  signature digest, or paste an existing private key for a same-key renewal. The
  CSR is public (shown and downloadable); a newly generated private key is HTTPS
  + "Allow conversion" gated and never shown on the page. See *Generating a CSR*.
- **Security warnings** per certificate: weak RSA key (< 2048), SHA-1 / MD5
  signature, over-long validity (configurable schedule, see below), self-signed
  end-entity, expired / not-yet-valid.
- **Validity-period warning by issue date** (`VALIDITY_PERIODE`): the maximum
  allowed leaf lifetime has changed over time (825 → 398 → 200 → 100 → 47 days),
  so the cap is a schedule keyed on the certificate's `notBefore` rather than a
  fixed 398. A longer-than-allowed leaf is flagged with the applicable cap and
  the window it falls in. The check applies only to **publicly-anchored** leaves;
  an **internal** certificate (one that does not chain to a public root) has no
  fixed maximum and is exempted with a note saying so (see *Internal
  certificates* below).
- **CRL decoder**: paste or upload an X.509 CRL (`-----BEGIN X509 CRL-----` or
  DER) to see its issuer, this/next-update, current-or-superseded status, the
  revoked count and a sample of revoked serials.
- **Expiry countdown** ("valid (expires in N days)", amber within 30 days, red
  with "N days ago" once expired) and an optional **hostname ↔ SAN/CN match**
  (RFC 6125 single-label wildcards). The hostname field accepts several
  comma-separated names, each checked and reported on its own line, and the
  match is shown only for end-entity (leaf) certificates.
- **SPKI pin** (`pin-sha256`, base64) shown per certificate, alongside the
  MD5/SHA-1/SHA-256 fingerprints.
- **Trust verification** (pure Perl, **no** `openssl verify`): when the
  **"Validate trust"** box is ticked, each end-entity leaf, and a self-signed
  root uploaded on its own, is checked for *membership* against **every**
  available trust store (full detail under **Multi-store trust verification**
  below), reporting *trusted / untrusted / distrusted / expired*. It validates
  the chain and validity dates, not names or policies, and is deliberately
  **distinct from cache completion**: the individual `$CA_CACHE` entries are a
  completion aid and are **never** used as trust anchors, only the trust stores
  and `$CUSTOMER_TRUSTED_CA_DIR` decide trust. The section is shown only when at
  least one store exists.
- **Cross-signing aware trust.** Trust anchors are matched by **public key
  (SPKI)**, not only by fingerprint, so a cross-signed CA that shares a trusted
  root's key (e.g. *USERTrust RSA*, cross-signed by *AAA Certificate Services*)
  is itself recognised as trusted and the chain stops there, instead of
  following a legacy cross-sign to an anchor that is not in the store. When
  several certificates sign a child, the trust walk picks the issuer that best
  reaches an anchor: a **trusted** candidate first (stop there), otherwise a
  **cross-signed** (non-self-signed) candidate that keeps climbing toward a
  trusted root in preference to a self-signed dead-end. This is what makes a
  **brand-new cross-signed root** validate before it lands in the trust stores,
  e.g. Let's Encrypt's *Generation Y* **ISRG Root YR** (RSA) / **Root YE**
  (ECDSA), cross-signed by the already-trusted ISRG Root X1 / X2: the chain must
  include the **cross-signed** Root YR (issuer *ISRG Root X1*), not the
  self-signed one, and X1 must be in the selected store.
- **Browser-distrust warning.** The trust section flags when a chain anchor is
  under a browser distrust constraint, Chrome's `SCTNotAfter` or a full TLS
  distrust, from a curated list of affected Sectigo legacy roots (USERTrust /
  COMODO / AAA). This is browser metadata, **not** part of the certificate; the
  verdict against the configured trust store is unchanged. When the leaf carries
  embedded SCTs, the **earliest SCT** is compared against the `SCTNotAfter`
  cutoff for a precise *before/after* verdict.
- **Embedded SCT timestamps** (RFC 6962 Certificate Transparency): leaf
  certificates show each embedded Signed Certificate Timestamp with
  **millisecond precision** (`YYYY-MM-DD HH:MM:SS.mmm UTC`), so several SCTs
  logged within the same second are distinguishable. SCTs are embedded in leaf
  certificates only, so roots and intermediates show none.
- **Multi-store trust verification.** Alongside the configured store (`$TRUST_CA`
  / Mozilla), the **Chrome**, **Microsoft** and **Apple** root stores can be
  primed (`prime_trust.pl`), and your own **Customer / Enterprise** roots can be
  trusted via a drop-in directory (`$CUSTOMER_TRUSTED_CA_DIR`, see below). A
  **"Validate trust"** checkbox
  (default on) controls the trust section; when ticked, each leaf, or, if only
  self-signed certificates were uploaded, each root on its own, is validated
  against **every** available store and the result is a per-store table:
  **TRUSTED** (the chain reaches an anchor in that store), **UNTRUSTED** (it does
  not), or **DISTRUSTED** (the anchor *is* in the store but that browser rejects
  this certificate via distrust metadata, e.g. Chrome's SCTNotAfter, labelled
  "Chrome 153+"). So a Sectigo chain can read TRUSTED under Mozilla/Microsoft/
  Apple yet DISTRUSTED under Chrome for a post-cutoff SCT, all in one view.
  Validation is a chain-and-dates *membership* check plus the curated distrust
  metadata; it does **not** enforce CT logging, so a membership pass is not by
  itself a browser's verdict. One validity note and one distrust note are shown
  under the table.
- **Customer / enterprise trust anchors (`$CUSTOMER_TRUSTED_CA_DIR`).** A drop-in
  **directory** of `*.pem` files, each a root your organisation trusts but that
  no public program ships (e.g. an internal `ACME Group Root CA 1`). Every
  `*.pem` in the directory is read (sorted, one or more PEM blocks per file) and
  used as a trust store: it appears as its own **Customer / Enterprise** column
  in the per-leaf trust table, and a chain that reaches one of these roots
  validates **TRUSTED**. The same roots are also offered to chain
  auto-completion, so uploading just a leaf + its intermediate (signed by one of
  these roots) completes to the root in the diagram. This is deliberately
  separate from the `$CA_CACHE` completion cache:

  | | `$CA_CACHE` (completion cache) | `$CUSTOMER_TRUSTED_CA_DIR` (trust anchors) |
  |---|---|---|
  | role | fill chain gaps only | **decide trust** (validate against) |
  | contents | every CA harvested from uploads + primed roots | only roots **you** place there |
  | populated by | the web app (auto-harvest) + `prime_trust.pl` | an **admin**, by hand |
  | ownership | web-user owned, **web-writable** | **admin-owned, read-only to the web user** |

  Because entries here are **trust anchors**, the directory must *not* be
  web-writable; otherwise anyone who could drop a file in it could have their
  own root trusted (a MITM foothold). Recommended permissions:

  ```
  install -d -m 0755 -o root -g root /etc/decode_cer/customer-trusted-ca.d
  install -m 0644 -o root -g root  ACME_Group_Root_CA_1.pem \
                                   /etc/decode_cer/customer-trusted-ca.d/
  ```

  The web user needs **read** on the directory and files, never **write**. To
  trust a root, copy its PEM in; to untrust it, remove the file. The directory is
  ignored when empty or unset (`''`).
- Certificates: full subject/issuer DN and components, version, serial
  (hex + decimal), validity window and status, public-key algorithm and
  size, signature algorithm, SAN, key usage / extended key usage, basic
  constraints, CRL distribution points, certificate policies, subject/
  authority key identifiers (hex), fingerprints (MD5/SHA1/SHA256), and more.
  DN fields containing non-ASCII characters (UTF8String, e.g. umlauts) are
  rendered correctly as UTF-8.
- **Role markers**: a cert is tagged with a *Root-CA* pill (CA and
  self-signed) or an *Intermediate-CA* pill (CA but not self-signed) next to
  its title; end-entity (leaf) certificates carry no pill. The CA property is
  read from the `basicConstraints` **cA** BOOLEAN in the DER (authoritative per
  RFC 5280, and present even on roots that carry no KeyUsage extension), falling
  back to KeyUsage `keyCertSign`. A certificate pulled from the CA
  cache to complete a chain additionally carries a grey *Cached* pill.
- **Extended key usage** OIDs are shown by their readable name and purpose
  (e.g. `serverAuth`, TLS Web Server Authentication), with the raw OID in a
  hover tooltip. Known standard and vendor OIDs (incl. Intel AMT) are mapped
  in `%EKU_NAME`; unknown OIDs fall back to the dotted OID.
- **PKCS#10 CSRs** (`-----BEGIN CERTIFICATE REQUEST-----`): subject, key
  algorithm/size, signature algorithm, requested extensions (SAN, key usage,
  …) and a self-signature check.
- **Private keys** (`PRIVATE KEY`, `RSA/EC/DSA PRIVATE KEY`,
  `ENCRYPTED PRIVATE KEY`): type, key size / curve, and **public parameters
  only** (RSA modulus + exponent, EC public point, DSA p/q/g/y) plus a
  public-key SHA-256. Encrypted keys are decoded with the passphrase field.
  **Private keys are processed over HTTPS only**, and the private scalar is
  never displayed. PEM and PFX inputs are never mixed. The passphrase fields
  are native masked `type=password` inputs; to stop the browser from offering
  to save them, a small script moves each value into a hidden field on submit
  and neutralises the password input. With JavaScript disabled the field still
  submits and masks - only the browser's save prompt reappears.
- **Key / request matcher.** When a certificate, a private key and/or a PKCS#10
  CSR are pasted together, a **Key / request match** section reports whether they
  share a public key (comparing the SubjectPublicKeyInfo SHA-256), answering
  "is this the right key/CSR for this certificate?". It covers cert↔key,
  cert↔CSR and key↔CSR; key rows appear over HTTPS only.
- **Copy-to-clipboard buttons** on the fingerprints (MD5/SHA-1/SHA-256) and the
  SPKI pin, with a plain-`execCommand` fallback and a brief "copied" flash;
  hidden when printing.
- **PKCS#12 / PFX upload** (HTTPS only): verifies the MAC/password, decodes the
  bundled certificate(s) (reusing the certificate view and chain analysis) and
  the private key's public parameters, and checks that the key matches the leaf
  certificate (standard SPKI SHA-256). The private key itself is never shown.
  The file is read with the **openssl binary** when available (a 3.x build reads
  both modern AES-256/PBKDF2 and legacy RC2-40/3DES containers), falling back to
  the in-process `Crypt::OpenSSL::PKCS12`. If only a 1.0.2 reader is present and
  the container is modern, a note points the admin at a 3.x `OPENSSL_BIN`.
- **Java KeyStore import** (`.jks` / `.jceks`): there is no OpenSSL/pure-Perl
  reader for these proprietary Java formats, so import is a `keytool` bridge in
  two tiers. **Tier A** lists **every certificate** in the keystore with the
  **store password alone** (`keytool -list -rfc`): in JKS a certificate carries
  no password of its own (only private keys do), so one password reads a whole
  truststore, and each cert flows into the normal certificate view, chain
  analysis and trust table. The certificates are **grouped by alias/slot**, each
  slot labelled with its alias and whether it is a private-key entry, so in a
  multi-key store you can see which alias (and key password) holds which
  certificate. **Tier B** extracts **one private key, by alias**
  (`keytool -importkeystore` → PKCS#12). The key is read back with the **openssl
  binary** (not `Crypt::OpenSSL::PKCS12`, which rejects keytool's IBM
  `1.3.18.0.2.28.24` bag attribute); its **public parameters are shown over HTTPS
  just like a PFX decode**, and the **"Allow conversion"** checkbox gates only the
  download buttons. Fields:
  *store password* (required), *key password* (optional; blank ⇒ store
  password), *key alias* (optional). `keytool` applies one key password per run,
  so a keystore holding several keys under **different** key passwords is handled
  one alias at a time: submit with no alias and the result lists the private-key
  aliases to choose from. Needs `keytool` at run time; the upload block is hidden
  when it is absent. Magic-sniffed (JKS `0xFEEDFEED`, JCEKS `0xCECECECE`); a
  PKCS#12 is redirected to the PFX upload, and BKS/UBER are not supported.
- **Chain analysis**: links are matched by *Issuer DN = Subject DN* and drawn
  as a Mermaid diagram (leaf → … → root), with a plain-text fallback. The
  "Analyze chain" button is active only when more than one certificate is
  decoded.
- **Optional CRL revocation check** (opt-in checkbox, offered on both the PEM
  and the PFX form): a CRL is fetched server-side, parsed once, and a compact
  **serial index** is cached on disk (`$CRL_CACHE`); subsequent checks reload
  the index (fast) until the CRL's `nextUpdate`, with no re-parse. Fetches follow
  the proxy configuration automatically (`PROXY` + `LOCAL_NETWORK`): local
  distribution points go direct, everything else via the proxy. Result
  per certificate: *good / REVOKED / unknown*; revoked certificates are
  highlighted red in the chain. No revocation of CSRs. A full-page spinner is
  shown while the form is processed. A CRL larger than `$CRL_MAX` (6 MB) is
  reported "not checked" and that decision is remembered for `$CRL_TOOBIG_TTL`
  so it is not re-downloaded every request; the first fetch of a large (but
  under-cap) CRL is slow in pure Perl, after which the cached index is fast,
  OCSP remains the quickest option for big-CRL CAs such as Sectigo.
- **Optional OCSP revocation check** (opt-in checkbox): each non-root certificate
  is queried live from its OCSP responder (routed per `PROXY` + `LOCAL_NETWORK`): the request is
  built and the signed response verified with `openssl`, the HTTP POST goes via
  `LWP`. Result per certificate: *good / revoked / unknown*.
- **Online certificate check** (opt-in, **off by default**: set
  `$ENABLE_ONLINE_CHECK = 1`). A **Check a live server** form opens a TLS
  connection to a `host:port` and decodes the certificate **chain the server
  actually serves**, running it through the same chain analysis, trust table and
  optional CRL/OCSP checks as pasted input. A **Server** panel reports the
  negotiated TLS version, cipher (with its IANA code), key-exchange group,
  handshake signature, ALPN protocol, TLS compression, secure-renegotiation and
  (TLS 1.2) extended-master-secret status, plus OCSP-stapling. An optional
  **"Show offered groups & signature algorithms"** box, shown only when the
  local openssl was built with `enable-ssl-trace`, adds, via `s_client -trace`,
  the groups, signature algorithms and TLS versions the client offered and the
  cipher's full IANA name. **StartTLS** is supported for
  `smtp` / `imap` / `pop3` / `ftp` (implicit TLS otherwise, e.g. 443/465/636/993).
  The fetch uses the system `openssl s_client`; when `PROXY` is set, non-local
  targets are tunnelled through it by a **built-in Perl `CONNECT` forwarder**
  (`_connect_tunnel_fork`, core modules only), so it works even on **OpenSSL
  1.0.2u**, which has no `s_client -proxy`. **Routing follows `PROXY` +
  `LOCAL_NETWORK`** (see *Forward proxy and the local network* below): targets in
  the local network are reached directly, everything else via the proxy. The
  only form toggle, **"Disable proxy"**, forces a **direct** connection for the
  target, bypassing the proxy even for a non-local host (for a host you can reach
  directly and do not want routed through the proxy); it is shown whenever a
  proxy is active. Revocation lookups ignore it and always follow `PROXY` +
  `LOCAL_NETWORK`. **SSRF-guarded:** on the direct path, loopback,
  link-local and multicast are **always** refused, and a private
  (RFC1918/CGNAT/ULA) target is refused unless `LOCAL_NETWORK` covers it. The
  direct path also **pins the vetted IP**: the connection is made to the address
  that passed the guard, not by re-resolving the name, so DNS rebinding between
  the check and the connection cannot redirect it (the CRL/OCSP `http` fetches
  pin the same way, carrying the original name in `Host:`). This
  flow is **read-only**: it only inspects what a server presents, so **no private
  keys are involved** and the conversion/download panel does not apply.
  `$ONLINE_TIMEOUT` (default 15 s) bounds the whole fetch. The *Server* panel also
  reports the **negotiated TLS version and cipher** and the **OCSP-stapling
  status** (`s_client -status`: *not stapled* / *stapled (status: good/REVOKED)*),
  parsed from the same handshake output.

- **Trust Store Viewer** (always available). A read-only browse of the anchors
  the tool validates against: the primed public root stores (Mozilla / Chrome /
  Microsoft / Apple) in one tab and the enterprise roots in
  `customer-trusted-ca.d` in another. Each public root shows which stores carry
  it (per-store badges), its status (**Trusted**, **Expired**, or a browser
  **distrust** such as *Chrome SCTNotAfter*, with the distrusted roots behind a
  *Show distrusted* toggle), key, expiry and SHA-256. A client-side filter box
  narrows the list; clicking a row shows the **full decode** of that certificate
  (the same renderer as the Decode tool), and every row and the detail offer a
  **PEM download** (`?vpem=<sha256>`).

- **Cached CA Viewer** (shown when the CA cache is enabled). A read-only browse
  of the intermediates and roots harvested to complete chains - role (**Root** /
  **Intermediate**), issuer, key, expiry and SHA-256 - with the same filter,
  full-decode detail and PEM download, and a prominent note that **caching is not
  trust** (anchors come only from the trust stores; each cache entry was verified
  to have signed its child before being kept).

- **Viewer summary index.** Both lists would otherwise re-decode every
  certificate (hundreds) on each view. Instead a compact per-row summary is
  cached: a per-process memo backed by an on-disk index under the cache volume
  (`.viewer_public.idx` / `.viewer_cache.idx` / `.viewer_custom.idx`), each keyed
  on a cheap signature of its sources - the trust-bundle mtimes (which change only
  on prime) for the public store, the cache / customer dir file-set for the
  others - so it rebuilds automatically **only** when the source changes. Browser
  distrust is recomputed per view (it depends on live `chrome_distrust.tsv` and
  the date) and needs no certificate parse, so a cached list stays correct.
  **Incomplete-chain detection.** Sending the full chain (leaf + every
  intermediate) is the server's job; only the root may be omitted. If an
  **intermediate** had to be backfilled from the local CA cache, the result
  shows a prominent **"the server is misconfigured"** warning that **names the
  missing intermediate(s)** and the served certificate each one is the issuer
  of, rather than silently presenting a chain the server never sent. The
  backfilled certificates are still shown (marked *Cached*) so the full picture
  is visible, but clearly flagged as **not** served by the server. A missing
  **root** is not flagged (clients ship roots).
- **Intercepting-proxy detection** (`INTERCEPT_CA`). On a network with a
  TLS-inspecting ("SSL inspection") proxy, an HTTPS fetch through the proxy
  returns a certificate the **proxy minted**, not the origin server's, easy to
  mistake for the real thing. List the inspecting proxy's CA name(s) in
  `INTERCEPT_CA` and any decoded certificate **issued by** (or that **is**) one
  of them raises a prominent red banner, *"⚠ WARNING: Certificate generated by
  intercepting proxy."*, plus a per-certificate warning. Matched
  case-insensitively against the Issuer CN (the intercepted leaf) or Subject CN
  (the proxy CA itself); it fires in every flow (online check, paste, PFX, JKS).
- **Revocation timing.** When a CRL or OCSP check runs, a one-line summary at the
  end of the page reports how long the CRL and OCSP lookups took and how many
  certificates were checked (wall-clock, via `Time::HiRes`), so a slow
  distribution point or responder is easy to spot.
- **CA-certificate cache / chain auto-completion.** Every decoded CA
  (intermediate or root) certificate is stored in a web-writable cache dir
  (`$CA_CACHE`, deduplicated by SHA-256). When a decoded chain is missing an
  issuer, it is filled from the cache, but a cached CA is only ever added when
  it is **cryptographically verified to have signed** the child (RSA/ECDSA via
  CryptX), matched by Authority/Subject Key Identifier or issuer/subject DN.
  Auto-completed certificates are drawn as dashed nodes in the chain diagram,
  shown as full decoded boxes marked with a grey *Cached* pill, and included in
  full-chain / PFX downloads. Signature-verified completion only fills gaps: it
  is **not** a trust validation. Cached certificates are kept **until they
  expire**: an entry past its `notAfter` is dropped from the cache the next time
  the cache is read. Because intermediates are cached too, a later upload of
  just a leaf + its private key can often be completed to a full chain (and so
  converted to PFX / full-chain formats) from the cache alone. Set `$CA_CACHE=''`
  to disable. The `$CA_CACHE_MAX` flood-cap counts only genuinely **harvested**
  entries: the trust-store roots that `prime_trust.pl --cache` seeds into the
  cache, and the `*_trust.pem` bundles, are exempt, so seeding all four stores
  (~200+ roots) never consumes the cap or starves the harvest of a real upload.
- **Conversion / download** (opt-in checkbox "Allow conversion", default off,
  HTTPS only). On the decoded page:
  The download buttons are grouped into **PEM**, **DER**, **PKCS#12 / PFX** and
  **Java KeyStore** blocks. The DER block offers the certificate, the private key
  as traditional or PKCS#8 DER, a passphrase-**encrypted** PKCS#8 DER key, and
  the full chain as a PKCS#7 `.p7b`.
  - *From a PFX:* download the leaf certificate; the private key as traditional
    (`RSA/EC/DSA PRIVATE KEY`), PKCS#8 (`PRIVATE KEY`) or passphrase-encrypted
    (`ENCRYPTED PRIVATE KEY`, AES-256); the intermediates with or without the
    root; the full chain (leaf + CA); or an everything bundle (key + chain).
  - *From pasted PEM* (private key + its matching certificate + optional chain):
    build a PKCS#12 with or without the root, prompting for the PFX password and
    naming the entry after the certificate CN.
  - *Java KeyStore:* build a legacy `.jks` (with or without the root), prompting
    for a keystore password (6-char minimum, as keytool requires) and an entry
    alias (pre-filled with the CN). The keystore is produced by building a
    PKCS#12 and converting it with `keytool -importkeystore`; every password is
    handed to openssl and keytool only through `0600` files (`-pass file:`,
    `-*pass:file`), never on the command line or the environment. Shown only when
    both `openssl` and `keytool` (`$KEYTOOL`) are available. `.jks` is the legacy
    format; on Java 8+ the `.p12` above also loads directly as a keystore of type
    `PKCS12`.
  - A **red warning** is shown whenever no root certificate is present (the chain
    cannot be verified, so a missing intermediate cannot be detected). Key
    material is produced on the server and streamed only to the requester with
    `Cache-Control: no-store`; `openssl` (and, for JKS, `keytool`) are driven via
    an argument list with pass phrases passed through `0600` files, never the
    environment or `argv`. The disk touches are short-lived `0600` temp files
    during PKCS#12 / keystore generation (the tools need seekable inputs),
    unlinked immediately and reaped on a TTL if a crash strands one. Generated
    PKCS#12 files use the host OpenSSL's default algorithms: OpenSSL 1.0.2 emits
    RC2/3DES + SHA-1 MAC (legacy but maximally compatible), while OpenSSL 3.x
    emits AES-256/PBKDF2 + SHA-256 MAC. Set `PFX_EXPORT_LEGACY = 1` to force the
    old scheme on a 3.x build for ancient consumers. The transient PKCS#12 that
    the JKS build feeds to `keytool` is always written with the legacy scheme on
    3.x, so IBM SDK Java 8 `keytool` can read it.

---

## Validation & check flows

The diagrams below summarise how input is processed and how the chain,
revocation and trust checks work. (They render in `README.html`; the plain-text
`README` keeps the surrounding prose.)

**Input pipeline.** Pasted text and uploaded files are normalised to PEM, split
into blocks, and each block is dispatched by type.

```mermaid
flowchart TD
  IN["Paste text and/or upload files"] --> NB["normalize_blob()"]
  NB -->|"PEM text"| SP["split into PEM blocks"]
  NB -->|"binary DER / PKCS#7"| OS["openssl -> PEM"]
  NB -->|"encrypted PKCS#8 DER"| EK["wrap as ENCRYPTED PRIVATE KEY"]
  OS --> SP
  EK --> SP
  SP --> TY{"block type?"}
  TY -->|"CERTIFICATE"| DC["decode_one()"]
  TY -->|"CERTIFICATE REQUEST"| CSR["decode_csr()"]
  TY -->|"PRIVATE KEY"| PK["decode_key() - HTTPS only"]
  TY -->|"X509 CRL"| CRLB["decode_crl()"]
```

**Chain building & cache completion.** Every decoded CA is harvested into the
cache; missing issuers are filled from the input and the cache, but only after
the signature is cryptographically verified.

```mermaid
flowchart TD
  S["decoded certificates"] --> H["harvest CA certs into the cache"]
  S --> R["for each cert: find its issuer<br/>(input + CA cache + trust-store &<br/>customer roots)"]
  R --> M{"candidate matches by<br/>AKI=SKI or issuer DN = subject DN?"}
  M -->|"no"| STOP["chain ends here"]
  M -->|"yes"| V["cert_signed_by():<br/>verify signature (CryptX, openssl fallback)"]
  V -->|"not verified"| STOP
  V -->|"verified"| ADD["add issuer<br/>(mark Cached if from the CA cache)"]
  ADD --> R
  R --> O["order leaf -> intermediate -> root,<br/>draw the chain diagram"]
```

**Revocation (CRL).** A CRL is parsed once into a cached serial index; later
checks reload the index. OCSP is the fast alternative for big-CRL CAs.

```mermaid
flowchart TD
  C["CRL check (opt-in)"] --> TB{"'too big' marker still fresh?"}
  TB -->|"yes"| NC["not checked"]
  TB -->|"no"| IX{"fresh serial index cached?"}
  IX -->|"yes"| LK["look up serial (fast)"]
  IX -->|"no"| FE["fetch via proxy (max_size = CRL_MAX)"]
  FE -->|"over CRL_MAX"| WM["write 'too big' marker -> not checked"]
  FE -->|"ok"| PA["parse once, cache serial index"]
  PA --> LK
  LK --> Q{"serial listed?"}
  Q -->|"yes"| REV["REVOKED"]
  Q -->|"no"| GD["good (not revoked)"]
```

**Trust verification (pure Perl).** When the **"Validate trust"** checkbox is
ticked (default), each end-entity leaf, or, when only self-signed certificates
were uploaded, each root on its own, is validated against **every** available
trust store (Mozilla, Chrome, Microsoft, Apple, a configured `$TRUST_CA` bundle,
and/or your `$CUSTOMER_TRUSTED_CA_DIR` enterprise roots). The chain is walked
upward with signature-verified issuer resolution,
preferring a trusted anchor, then a cross-sign that keeps climbing, over a
self-signed dead-end, and the result is a per-store table.

Each cell is one of three verdicts:

| Verdict | Meaning |
|---|---|
| **TRUSTED** | The built chain reaches a certificate that is **in that store** (matched by fingerprint *or* public key, so a cross-signed root counts), and every certificate in the chain is within its validity dates. |
| **UNTRUSTED** | The chain **does not reach any anchor in that store**: the root it ends at is not present (e.g. a brand-new root not yet shipped, or the wrong hierarchy). This is about *store membership*, nothing else. |
| **DISTRUSTED** | The anchor **is** in the store, so membership passes, **but that browser rejects this specific certificate via distrust metadata** that is not part of the certificate. Today that means Chrome's **SCTNotAfter**: a Sectigo legacy root (USERTrust/COMODO) whose SCTNotAfter date has passed for this leaf's earliest SCT. Labelled **"(Chrome 153+)"** because the constraint is version-gated; older Chrome still trusts it. It is applied **only to the affected store(s)** (SCTNotAfter → Chrome only; a reached full-distrust date → Chrome + Mozilla). |

A chain that is **expired** or **not yet valid** shows **EXPIRED** / **NOT YET
VALID** in every cell instead (validity is a property of the certificates, not
the anchors). One validity note and one browser-distrust note are shown once
under each leaf's table.

> **Membership is not a browser verdict.** TRUSTED here means "an anchor for this
> chain is in that store": it does **not** perform hostname/policy validation or
> CT-log enforcement. DISTRUSTED is the one case where the tool *does* fold in a
> known browser rejection, from its curated/primed distrust data. Treat the table
> as a strong indicator, and the DISTRUSTED note as the actionable one.

```mermaid
flowchart TD
  L["leaf certificate<br/>(or a self-signed root on its own)"] --> ST["for each available trust store:<br/>Mozilla / Chrome / Microsoft / Apple /<br/>configured / Customer-Enterprise"]
  ST --> FP{"chain reaches an anchor<br/>in THIS store?<br/>(fingerprint or SPKI)"}
  FP -->|"no issuer / self-signed<br/>root not in store"| UT["UNTRUSTED"]
  FP -->|"yes"| DV{"browser distrusts this<br/>cert in this store?<br/>(e.g. Chrome SCTNotAfter)"}
  DV -->|"yes"| DS["DISTRUSTED<br/>(Chrome 153+)"]
  DV -->|"no"| TR["TRUSTED"]
  L --> VD{"chain validity dates ok?"}
  VD -->|"expired / not yet valid"| EX["EXPIRED / NOT YET VALID<br/>(all cells)"]
```

---

## Requirements

Perl 5 with the following modules.

**Required (certificate decoding):**
- `CGI`
- `Crypt::X509`
- `Crypt::OpenSSL::X509`
- `MIME::Base64` (core)

**Optional – CSR decoding:**
- `Crypt::PKCS10`

**Optional – private-key decoding:**
- `CryptX` (`Crypt::PK::RSA`, `Crypt::PK::ECC`, `Crypt::PK::DSA`);
  `Digest::SHA` (core). Only used over HTTPS.

**Optional – PKCS#12 / PFX upload:**
- `Crypt::OpenSSL::PKCS12` (plus `CryptX`, as above, for the key). Only used
  over HTTPS.

**Optional – conversion / download:**
- the `openssl` command-line binary (for PKCS#8, encrypted-key and PKCS#12
  output); `CryptX` and `Crypt::OpenSSL::PKCS12` as above; `IPC::Open3`,
  `File::Temp`, `File::Spec` (all core). Traditional-PEM and plain certificate
  downloads work without `openssl`; the PKCS#8/encrypted/PFX buttons are hidden
  when it is not found.
- for the **Java KeyStore** features, both the `.jks` download *buttons* and the
  JKS/JCEKS **import** upload, additionally the `keytool` binary from a JDK/JRE.
  `$KEYTOOL` defaults to `''` = **auto-discover** (`$PATH`, then the usual JDK
  layouts: Linux `/usr/lib/jvm/*`, Oracle `/usr/java/*`, AIX `/usr/java*`); set an
  absolute path to pin one, an explicit config value always wins. Both are hidden
  when `keytool` is not found. Verified with IBM SDK Java 8 (AIX) and OpenJDK 17–21
  (Linux). JKS *import* reads the extracted key with the `openssl` binary, not
  `Crypt::OpenSSL::PKCS12`.

**Optional – CRL revocation check:**
- `LWP::UserAgent`
- `Crypt::X509::CRL` (pulls in `Convert::ASN1`, already required by
  `Crypt::X509`)
- `Digest::MD5`, `File::Path` (both core)

If an optional module is missing, the corresponding feature is disabled
gracefully and the rest of the tool keeps working.

### CPAN distributions

For provisioning, the complete set of CPAN distributions (the directly used
modules plus their dependency closure), as resolved on **Perl 5.28**, is:

```
CGI
Convert-ASN1
Crypt-OpenSSL-PKCS12
Crypt-OpenSSL-X509
Crypt-PKCS10
Crypt-X509
Crypt-X509-CRL
CryptX
HTML-Parser
HTTP-Date
HTTP-Message
JSON
libwww-perl
Try-Tiny
URI
```

Notes:
- `CGI` was removed from the Perl core in 5.22, so on 5.28 it must be installed
  from CPAN.
- `Convert-ASN1` is pulled in by `Crypt-X509` and `Crypt-PKCS10`.
- `HTML-Parser`, `HTTP-Date`, `HTTP-Message`, `JSON`, `libwww-perl`, `Try-Tiny`
  and `URI` make up the `LWP::UserAgent` stack used by the optional CRL
  revocation check; omit them if the CRL feature is not used.
- Core modules used but not listed above (on 5.28): `MIME::Base64`,
  `Digest::SHA`, `Digest::MD5`, `File::Path`, `Encode`, `JSON::PP`.

Install the optional modules, e.g.:

```sh
# server without a direct Internet route -> use the proxy for CPAN too
export http_proxy=http://proxy.acme.com:3128
export https_proxy=http://proxy.acme.com:3128
export PERL_MM_USE_DEFAULT=1
cpan Crypt::PKCS10 Crypt::X509::CRL
```

### Full loaded-module list (Perl 5.28)

For reference, every module loaded at runtime, whether it ships with the Perl
core or comes from a CPAN distribution (generated with `perlmods.pl`):

```
MODULE                  CORE     ADDED    DISTRIBUTION
----------------------  -------  -------  --------------------
CGI                     removed  v5.4.0   CGI
CGI::Util               removed  v5.6.1   CGI
Carp                    yes      v5.0.0   perl
Config                  yes      v5.3.70  perl
Convert::ASN1           no       -        Convert-ASN1
Convert::ASN1::IO       no       -        Convert-ASN1
Convert::ASN1::_decode  no       -        Convert-ASN1
Convert::ASN1::_encode  no       -        Convert-ASN1
Convert::ASN1::parser   no       -        Convert-ASN1
Crypt::Cipher           no       -        CryptX
Crypt::Digest           no       -        CryptX
Crypt::Misc             no       -        CryptX
Crypt::Mode::CBC        no       -        CryptX
Crypt::Mode::CFB        no       -        CryptX
Crypt::Mode::ECB        no       -        CryptX
Crypt::Mode::OFB        no       -        CryptX
Crypt::OpenSSL::PKCS12  no       -        Crypt-OpenSSL-PKCS12
Crypt::OpenSSL::X509    no       -        Crypt-OpenSSL-X509
Crypt::PK               no       -        CryptX
Crypt::PK::DSA          no       -        CryptX
Crypt::PK::ECC          no       -        CryptX
Crypt::PK::RSA          no       -        CryptX
Crypt::PKCS10           no       -        Crypt-PKCS10
Crypt::PRNG             no       -        CryptX
Crypt::X509             no       -        Crypt-X509
Crypt::X509::CRL        no       -        Crypt-X509-CRL
CryptX                  no       -        CryptX
Cwd                     yes      v5.0.0   perl
Data::Dumper            yes      v5.5.0   perl
Digest::MD5             yes      v5.7.3   perl
Digest::SHA             yes      v5.9.3   perl
Digest::base            yes      v5.8.3   perl
DynaLoader              yes      v5.0.0   perl
Encode                  yes      v5.7.3   perl
Encode::Alias           yes      v5.8.0   perl
Encode::Config          yes      v5.8.0   perl
Encode::Encoding        yes      v5.7.3   perl
Encode::MIME::Name      yes      v5.8.9   perl
Exporter                yes      v5.0.0   perl
Exporter::Heavy         yes      v5.6.0   perl
Fcntl                   yes      v5.0.0   perl
File::Basename          yes      v5.0.0   perl
File::Path              yes      v5.1.0   perl
File::Spec              yes      v5.4.50  perl
File::Spec::Unix        yes      v5.4.50  perl
HTML::Entities          no       -        HTML-Parser
HTML::Parser            no       -        HTML-Parser
HTTP::Date              no       -        HTTP-Date
HTTP::Headers           no       -        HTTP-Message
HTTP::Message           no       -        HTTP-Message
HTTP::Request           no       -        HTTP-Message
HTTP::Response          no       -        HTTP-Message
HTTP::Status            no       -        HTTP-Message
JSON                    no       -        JSON
JSON::PP                yes      v5.13.9  perl
JSON::PP::Boolean       yes      v5.13.9  perl
LWP                     no       -        libwww-perl
LWP::MemberMixin        no       -        libwww-perl
LWP::Protocol           no       -        libwww-perl
LWP::UserAgent          no       -        libwww-perl
List::Util              yes      v5.7.3   perl
MIME::Base64            yes      v5.7.3   perl
Scalar::Util            yes      v5.7.3   perl
Socket                  yes      v5.0.0   perl
Storable                yes      v5.7.3   perl
Storable::Limit         yes      v5.27.9  perl
Sub::Util               yes      v5.21.4  perl
Time::HiRes             yes      v5.7.3   perl
Time::Local             yes      v5.0.0   perl
URI                     no       -        URI
URI::Escape             no       -        URI
XSLoader                yes      v5.6.0   perl
base                    yes      v5.4.50  perl
bytes                   yes      v5.6.0   perl
constant                yes      v5.4.0   perl
integer                 yes      v5.0.0   perl
overload                yes      v5.2.0   perl
overloading             yes      v5.10.1  perl
parent                  yes      v5.10.1  perl
strict                  yes      v5.0.0   perl
utf8                    yes      v5.6.0   perl
vars                    yes      v5.2.0   perl
warnings                yes      v5.6.0   perl
warnings::register      yes      v5.6.0   perl
```

---

## Upgrading from 1.0.1 to 1.0.3

1.0.3 is a **security release** (external audit). Most fixes need no action, but
**the trust-store directory layout changed** and requires a one-time migration.
If you run a stock install with the trust bundles under `/www/certcache`, do the
following (the container image does all of this automatically; just pull the
new image).

**Why:** previously the primed trust bundles lived in the web-user-writable
`$CA_CACHE` dir, so a web-user write primitive could replace your trust anchors.
In 1.0.3 the anchors live in a **root-owned** dir whose **parent is also
root-owned**; only the caches stay web-writable.

**1. Create the new layout** (parent root-owned; caches web-user owned). With
the web user `nobody`:

```sh
cd /www/certcache
# web-writable caches
mkdir -p cache crl tmp
chown nobody:nobody cache crl tmp
chmod 700 cache crl tmp
# root-owned trust anchors
mkdir -p trusted-ca.d customer-trusted-ca.d
chown root:root . trusted-ca.d customer-trusted-ca.d
chmod 755 . trusted-ca.d customer-trusted-ca.d
```

**2. Move existing files into place:**

```sh
# primed bundles -> trusted-ca.d (now root-owned)
mv *_trust.pem chrome_distrust.tsv trusted-ca.d/ 2>/dev/null
chown root:root trusted-ca.d/*
# completion cache (<sha256>.pem) + CRL index -> the web-writable subdirs
mv [0-9a-f]*.pem cache/ 2>/dev/null; chown nobody:nobody cache/*
mv crl/*.idx crl/*.toobig . 2>/dev/null   # if your CRL files sat in the root
```

(Your `customer-trusted-ca.d` roots, if any, move under the new
`customer-trusted-ca.d/`; they were already root-owned.)

**3. Update `decode_cer.cfg`**, the keys that must change:

| Key | Old | New |
| --- | --- | --- |
| `CA_CACHE` | `/www/certcache` | `/www/certcache/cache` |
| `TRUSTED_CA_DIR` | *(did not exist)* | `/www/certcache/trusted-ca.d` |
| `CONV_TMP` | *(empty / /tmp)* | `/www/certcache/tmp` |
| `CUSTOMER_TRUSTED_CA_DIR` | your path | `/www/certcache/customer-trusted-ca.d` |

The vendor bundles (`MOZILLA_CA`/`CHROME_CA`/`MICROSOFT_CA`/`APPLE_CA`/`CHROME_DISTRUST`)
now default to `$TRUSTED_CA_DIR/<name>`, so you normally leave them blank; set
`TRUSTED_CA_DIR` and they all resolve. `TRUST_CA` is now **only** an optional
*extra* admin bundle (the "Configured store"); it is no longer the Mozilla
fallback, so leave it empty unless you point it at a separate bundle.

**4. Re-run the primer as root** (it now writes bundles to the root-owned
`trusted-ca.d` and the completion cache to `cache/`):

```sh
sudo perl prime_trust.pl --config /etc/decode_cer.cfg
# or override paths explicitly:
#   --trust-dir=/www/certcache/trusted-ca.d --dir=/www/certcache/cache
sudo chown -R nobody:nobody /www/certcache/cache
```

**Behavioural changes to be aware of (no config needed):**

- **OCSP** now reports **unknown** (not "good") when the responder's signature
  can't be verified or the response is stale/replayed.
- A Java keystore whose key **alias starts with `-`** is refused for extraction
  (it was an option-injection vector); normal aliases are unaffected.
- The per-request trust cache is cleared each request under mod_perl, so a
  replaced anchor takes effect immediately.

The remaining audit fixes (CRL authentication, trust-chain CA checks, SSRF, CSRF
and temp-file hardening) ship in the same 1.0.3 line and need no configuration.

## Upgrading from 1.0.3 / 1.0.4 to 1.0.5

1.0.5 is a follow-up **security release** (re-audit). The code fixes need no
action, but there is one optional one-time cleanup:

```sh
# Drop any CRL serial indexes written before 1.0.3 (they carry no signature
# verification). 1.0.5 ignores an unverified index, so this just reclaims space;
# fresh indexes are re-fetched and re-verified on demand.
rm -f /www/certcache/crl/*.idx
```

Everything else (the trust-chain backtracking fix, the primer symlink hardening,
the Apache config fix, the key-type fast-path, and the config-file corrections)
is in the code and the shipped container files, so just pull the new image or
replace the scripts. If you deploy the container, note that the 1.0.4 Apache
config would not start at all (a syntax error); 1.0.5 fixes it.

---

## Installation

This is a web tool, not a CPAN module, so there is nothing to compile. A
`Makefile.PL` is provided only for convenience:

```sh
perl Makefile.PL     # generate the Makefile
make                 # no-op build (present so the usual flow works)
make test            # perl -c on every source file + unit tests (t/*.t)
make doc             # render README.md -> README.html + README (plain text)
make install         # PRINT where to copy which files - copies nothing
```

`make test` runs `perl -c` on every source file and a small unit-test suite
under `t/` that exercises the pure helpers directly from `decode_cer.mpl`
(without a web server): DN normalisation for chain linking, hostname/SAN
matching with wildcards, the ASN.1 TLV / SPKI / signature-field parsing behind
SPKI pinning and signature verification, PEM↔DER round-trips, filename
sanitising, the revocation-timing formatter, and the OpenSSL password-argument
selector. A source file that fails to compile only because an optional module
is missing on the build host is skipped rather than failed.

A handful of tests shell out to a real `openssl` (and one to `keytool`) to
cross-check the pure-Perl parsers; they skip themselves when no binary is found.
By default the binary is resolved as `$DECODE_CER_OPENSSL` → `$OPENSSL` → the
usual locations (`/usr/bin`, `/usr/local/openssl/bin`, `/opt/freeware/bin`,
`/usr/local/bin`) → `$PATH`. To run them against a specific build, e.g. the
`/usr/local/openssl` 3.5.x build on AIX rather than a system `openssl`: pass
its path on the `make` command line or in the environment:

```sh
make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl
# or, equivalently, without regenerating the Makefile:
DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl prove -I. t/
```

(`DECODE_CER_KEYTOOL` does the same for the JKS-import test.)

`make install` deliberately installs nothing (the destinations depend on your
Apache layout); it prints the same file-placement guide shown below, which is
also in the `INSTALL` file. Copy the files by hand:

1. **CGI script**: copy `decode_cer.mpl` into your Apache `cgi-bin`
   directory and make it executable:

   ```sh
   cp decode_cer.mpl /path/to/cgi-bin/
   chmod 755 /path/to/cgi-bin/decode_cer.mpl
   ```

   Make sure the directory executes CGI, e.g.:

   ```apache
   ScriptAlias /cgi-bin/ "/path/to/cgi-bin/"
   <Directory "/path/to/cgi-bin">
       Options +ExecCGI
       Require all granted
   </Directory>
   ```

   By default `$URL_BASE` is `''`: the tool is assumed to own its vhost, so the
   asset directories below sit **directly at the docroot root** (`css/`, `js/`,
   `help/`, `fonts/`) and no `/decode_cer/` prefix is used. If the tool instead
   **shares** a docroot with other content, set `$URL_BASE = /decode_cer` (and
   `$FONTS_BASE = /decode_cer/fonts`) and nest the directories under
   `<docroot>/decode_cer/` so its assets stay namespaced. The commands below
   assume the default root layout.

2. **Mermaid**: copy `js/mermaid.min.js` to a location served by your web
   server, under `$URL_BASE/$JS_BASE` (default `/js/`):

   ```sh
   cp js/mermaid.min.js /path/to/docroot/js/
   ```

   Adjust `$URL_BASE` / `$JS_BASE` in the script to match your layout.

3. **Stylesheet + icon**: copy `decode_cer.css` and the logo `decode_cer.svg`
   to a location served by your web server, under `$URL_BASE/$CSS_BASE`
   (default `/css/`). `decode_cer.svg` is the browser favicon (the title-bar
   logo is inlined in the page, so it always renders):

   ```sh
   cp decode_cer.css decode_cer.svg /path/to/docroot/css/
   ```

   Adjust `$URL_BASE` / `$CSS_BASE` in the script to match your layout. The
   package also ships `decode_cer-50.png` / `decode_cer-100.png` (the same lock
   icon as PNG, 50 px and 100 px) for use in **email notifications**, where
   inline SVG is unreliable. `prime_trust.pl` already carries the 100 px PNG
   embedded as base64 for its mail header; `imageconvert.pl` (included) is the
   helper that re-encodes a PNG into that pasteable Perl block if the icon
   changes.

4. **Fonts** (optional): copy the IBM Plex web fonts to the directory named by
   `$FONTS_BASE` (default `/fonts/`), so the app's `@font-face` rules resolve:

   ```sh
   cp fonts/*.woff2 fonts/*.woff /path/to/docroot/fonts/
   ```

   The app emits the `@font-face` rules from `$FONTS_BASE`; the static
   stylesheet carries none. The font stacks fall back to system fonts, so this
   step is cosmetic — set `$FONTS_BASE =` (empty) to skip local fonts entirely
   (no `/fonts` requests, no 404s). The fonts are OFL-1.1 licensed; see
   `COPYING` and `fonts/OFL.txt`.

5. **Help page**: copy `README.html` under `$URL_BASE/$HELP_BASE` (default
   `/help/`) so the **Help** menu link resolves:

   ```sh
   cp README.html /path/to/docroot/help/
   ```

6. Open `http://<host>/cgi-bin/decode_cer.mpl` in a browser.

---

## Configuration

Every setting has a built-in default at the top of `decode_cer.mpl` and may be
overridden, **without editing the script**, from an external file at
`/etc/decode_cer.cfg` (the path is `$CONFIG_FILE`). The file is a simple
`KEY = VALUE` list:

```
# /etc/decode_cer.cfg
OPENSSL_BIN = /opt/freeware/bin/openssl
KEYTOOL     = /usr/java8_64/jre/bin/keytool   # optional; omit to auto-discover
PROXY       = http://proxy.acme.com:3128
CRL_MAX     = 6_000_000
```

Rules: blank lines and `#` comments are ignored; **key names are
case-insensitive** (`PROXY`, `proxy` and `Proxy` are the same key; the
canonical spelling is UPPERCASE); values may be bare or wrapped in matching
quotes; integers may use `_` separators. The file is parsed as plain **data**:
it is never `eval`'d or executed, and only the whitelisted keys below are
honoured (unknown keys and malformed integers are ignored). Keep it root-owned;
if it sets `PROXY_PASSWD`, restrict it to the web group
(`chmod 0640 /etc/decode_cer.cfg`). A fully commented template ships as
`decode_cer.cfg.sample`. When the file is absent, the built-in defaults apply.

> **Renamed in this release.** The proxy keys are now `PROXY`, `ENABLE_PROXY`,
> `PROXY_USER`, `PROXY_PASSWD` (previously `CRL_PROXY`, `enable_proxy`,
> `proxy_user`, `proxy_pass`), and the OpenSSL binary key is now `OPENSSL_BIN`
> (previously `OPENSSL`): it reads clearly beside the new `OPENSSL_CONF` /
> `OPENSSL_MODULES`. All old names are still accepted as deprecated aliases (a
> warning is logged); update your config when convenient.

The configurable variables (all settable via the file; `$CONFIG_FILE` itself is
not):

| Variable         | Default                         | Meaning                                              |
|------------------|---------------------------------|------------------------------------------------------|
| `$MAX_POST`      | `4194304` (4 MiB)               | Max request-body size (`$CGI::POST_MAX`): caps a PFX upload and the total size of a pasted/uploaded certificate list |
| `$MAX_BLOCKS`    | `64`                            | Max number of PEM blocks accepted per request (independent of the byte cap); a larger input is refused. `0` disables |
| `$TRUST_FORWARDED_PROTO` | `0`                     | `0` = detect HTTPS only via `$query->https` (this server terminates TLS). `1` = also trust `HTTPS=on` / `X-Forwarded-Proto: https`, **only** behind a trusted TLS-terminating reverse proxy |
| `$HSTS` | `max-age=63072000; includeSubDomains` | `Strict-Transport-Security` value, sent **only on HTTPS** responses (plain-HTTP intranet use unaffected). `''` disables it. Often set at the Apache vhost instead; the app also sends it as defense-in-depth |
| `$ENABLE_PROXY`  | `1`                             | Master switch. The proxy is used iff this is true **and** `$PROXY` is non-empty; set `0` to disable a configured proxy quickly |
| `$PROXY`         | `''`                            | Forward proxy URL (`''` = direct). Used by CRL, OCSP and the online check |
| `$PROXY_USER`    | `''`                            | Proxy username (empty = no authentication)           |
| `$PROXY_PASSWD`  | `''`                            | Proxy password                                       |
| `$LOCAL_NETWORK` | `''`                            | Internal hosts/subnets reached **directly** (never via the proxy) and the only private addresses reachable directly. Hostname globs (`*.acme.com`), single IPs, CIDRs (`192.168.0.0/16`, `fc00::/7`). See *Forward proxy and the local network* |
| `$VALIDITY_PERIODE` | `2015-04-01/1185;2018-03-01/825;2020-09-01/398;2026-03-15/200;2027-03-15/100;2029-03-15/47` | Maximum-leaf-validity warning schedule, `YYYY-MM-DD/maxdays` breakpoints keyed on `notBefore`. Empty/unparseable → a single 398-day cap. Applies to publicly-anchored leaves only |
| `$INTERCEPT_CA`  | `''`                            | Names of TLS-intercepting proxy CAs (semicolon-separated, quotes optional). A certificate issued by, or that is, one of these raises a red "intercepting proxy" banner. Matched case-insensitively against Issuer/Subject CN. `''` = off |
| `$CRL_CACHE`     | `/www/certcache/crl`            | CRL cache directory (must be writable by the web user). Holds the parsed **serial index** per CRL (`<md5>.idx`) and oversized markers (`<md5>.toobig`)|
| `$CRL_TIMEOUT`   | `30`                            | CRL fetch timeout in seconds (download of a large CRL)|
| `$CRL_MAX`       | `6000000` (6 MB)                | Max CRL size (bytes); a larger CRL is reported "not checked". The **first** fetch of a big CRL still parses it in pure Perl (slow), but a parsed serial index is cached so later checks are fast, OCSP stays the quickest path |
| `$CRL_TOOBIG_TTL`| `21600` (6 h)                   | How long to remember that a distribution point is over `$CRL_MAX`, so an oversized CRL is not re-downloaded every request (a small marker file in `$CRL_CACHE`). `0` disables |
| `$ENABLE_ONLINE_CHECK` | `0`                       | `1` shows the **Check a live server** form (online certificate check). **Off by default.** Needs `openssl`; non-local targets use `$PROXY` when set (via a built-in Perl `CONNECT` tunnel, so OpenSSL < 1.1.0 works). Read-only, no private keys |
| `$ONLINE_TIMEOUT`| `15`                            | Seconds bounding the whole online fetch (connect + TLS handshake) |
| `$OPENSSL_BIN`   | `/usr/bin/openssl`              | OpenSSL command-line binary (config key `OPENSSL_BIN`, alias `OPENSSL`). Drives PKCS#12/PFX read, key conversion, the online check, OCSP and the PFX/JKS download build. Absolute path preferred; a bare name is resolved on `$PATH`|
| `$OPENSSL_CONF`  | `''`                            | Injected as `$ENV{OPENSSL_CONF}` into the forked openssl **child only**, and **only when `$OPENSSL_BIN` is 3.x** (so a 1.0.2 CLI is never fed a 3.x `openssl.cnf`). `''` = the 3.x binary uses its burned-in `OPENSSLDIR`. Point it at the `openssl.cnf` that activates the `default` + `legacy` providers |
| `$OPENSSL_MODULES` | `''`                          | Injected as `$ENV{OPENSSL_MODULES}` into the openssl child (same 3.x-only rule). `''` = burned-in `MODULESDIR`. Point it at the `ossl-modules` directory holding `legacy.so` |
| `$OPENSSL_VER`   | `''` (auto-detect)              | Normally the version is auto-detected from `openssl version` and drives the capability model (provider env, `-legacy`, export encryption). Set this (`1`, `3`, `3.5.9`) **only** to override a misreporting/patched build; a value disagreeing with the detected major version is honoured but logged |
| `$PFX_EXPORT_LEGACY` | `0`                         | `1` builds the **download** PFX with the old RC2-40/3DES + SHA-1-MAC scheme (adds `-legacy`; 3.x only, ignored on 1.0.2) for ancient consumers (legacy Windows import, old keytool). 3.x otherwise emits AES-256/PBKDF2/SHA-256-MAC. *Reading* old PFX is unaffected, that is handled by the legacy provider |
| `$CSR_DEFAULT_KEY_ALG` | `rsa`                     | CSR generator: pre-selected key algorithm (`rsa` or `ec`). Out-of-range → `rsa` |
| `$CSR_DEFAULT_RSA_BITS` | `2048`                   | CSR generator: pre-selected RSA size (`2048` / `3072` / `4096`). Out-of-range → `2048` |
| `$CSR_DEFAULT_EC_CURVE` | `P-256`                  | CSR generator: pre-selected EC curve (`P-256` / `P-384` / `P-521`). Out-of-range → `P-256` |
| `$CSR_DEFAULT_DIGEST`  | `sha256`                  | CSR generator: pre-selected signature digest (`sha256` / `sha384` / `sha512`). Out-of-range → `sha256`. These are only the form's defaults; the user can change them per request |
| `$KEYTOOL`       | `''` (auto-discover)            | `keytool` binary (JDK/JRE) for Java KeyStore (`.jks`/`.jceks`) import and output. `''` auto-discovers (`$PATH`, then Linux `/usr/lib/jvm/*`, Oracle `/usr/java/*`, AIX `/usr/java*`); an explicit absolute path wins. JKS features are hidden when none is found |
| `$CONV_TMP`      | `''`                            | Dir for the brief `0600` PKCS#12 / keystore / token-bundle temp files (`''` = system temp). Keep it private (`0700`, web-user-owned)|
| `$CONV_TMP_TTL`  | `300` (5 min)                   | Seconds after which a crash-stranded conversion temp file (password / p12 / keystore / OCSP) is reaped |
| `$CONV_BUNDLE_TTL`| `600` (10 min)                 | Seconds a conversion key bundle (`cvb_<token>.dat`) stays valid, so every download button on the page keeps working until then |
| `$CA_CACHE`      | `/www/certcache`                | CA-cert cache dir for chain auto-completion; create it `0700` owned by the web user (`''` = off). Stored files are PEM, named `<sha256>.pem`, mode `0600`|
| `$CA_CACHE_MAX`  | `500`                           | Max number of **harvested** CA `.pem` files; once reached, new CAs are not persisted (caps disk only; trust stays bounded to `$TRUST_CA`). Primed trust-store roots and `*_trust.pem` bundles are exempt. `0` = no cap |
| `$TRUST_CA`      | `''`                            | PEM CA bundle used as the trust anchors for trust verification. When `''`, it falls back to `$CA_CACHE/mozilla_trust.pem` if that file is present (written by `prime_trust.pl`). If neither exists, trust verification is disabled and its section is hidden. The individual cache entries are **not** used as a trust store |
| `$CHROME_CA`     | `''`                            | PEM bundle of the **Chrome Root Store** (written by `prime_trust.pl`). When `''`, falls back to `$CA_CACHE/chrome_trust.pem` if present. Every primed store becomes a column in the **"Validate trust"** results table |
| `$MICROSOFT_CA`  | `''`                            | PEM bundle of the **Microsoft** root store (`prime_trust.pl`). When `''`, falls back to `$CA_CACHE/microsoft_trust.pem`. Validated as its own row when present |
| `$APPLE_CA`      | `''`                            | PEM bundle of the **Apple** root store (`prime_trust.pl`). When `''`, falls back to `$CA_CACHE/apple_trust.pem`. Validated as its own row when present |
| `$CUSTOMER_TRUSTED_CA_DIR` | `''`                  | Drop-in **directory** of `*.pem` enterprise roots to trust (e.g. `/etc/decode_cer/customer-trusted-ca.d`). Its own **Customer / Enterprise** column in the trust table, and an extra chain-completion source. A **trust anchor** set, so it must be **admin-owned and read-only to the web user** (dir `0755 root:root`, files `0644 root:root`), never web-writable. `''` = off |
| `$CHROME_DISTRUST`| `''`                           | Chrome **SCTNotAfter** dates (`sha256_hex → epoch`) from `prime_trust.pl`. When present, these override the hard-coded `%CT_DISTRUST` dates for the flagged roots, so the dates stay current without a code edit. `''` falls back to `$CA_CACHE/chrome_distrust.tsv` |
| `$URL_BASE`      | `''` (vhost root)               | Common base path for this tool's assets. The asset URLs are built as `$URL_BASE/$CSS_BASE/decode_cer.css`, `$URL_BASE/$JS_BASE/mermaid.min.js` and `$URL_BASE/$HELP_BASE/README.html` (redundant slashes collapsed). Default `''` assumes the tool owns its vhost, so assets resolve at the server root (`/css`, `/js`, `/help`). Set it to a prefix (e.g. `/decode_cer`) only when sharing a docroot with other content |
| `$CSS_BASE`      | `/css`                          | Stylesheet sub-path, under `$URL_BASE` (`decode_cer.css`) |
| `$JS_BASE`       | `/js`                           | Mermaid sub-path, under `$URL_BASE` (`mermaid.min.js`) |
| `$HELP_BASE`     | `/help`                         | `README.html` sub-path, under `$URL_BASE` → `/help/README.html` by default. The **Help** menu link is shown whenever a help location exists (`$HELP_BASE` or `$URL_BASE` non-empty); set **both** to `''` to omit it |
| `$FONTS_BASE`    | `/fonts`                        | Absolute URL path where the IBM Plex `.woff2`/`.woff` are served (not joined under `$URL_BASE`, since fonts may sit at the server root or beside the tool). The app emits the `@font-face` rules from it; the static CSS has none. `''` disables local web fonts entirely (system stack, no `/fonts` requests). The package ships the fonts under `fonts/` (OFL-1.1); deploy them under this path to use them |
| `$ASSET_DIR`     | `''`                            | Filesystem dir holding the served assets (counterpart of `$URL_BASE`). When set, each asset's cache-busting `?v=` token is that file's own mtime, so a CSS-only edit busts its cache even if the script is unchanged. `''` = use the script mtime for every asset |
| `$CONTACT_EMAIL` | `change.me@acme.com`            | **Reserved, not shown as of 1.0.1.** The footer contact line was removed; the footer now reads **`decode_cer vX.Y.Z | openssl vX.Y.Z`** (the `openssl` segment appears when the `$OPENSSL_BIN` binary is present and its version detected). Version, OpenSSL, run mode, copyright and licence moved to the **About dialog** (click the title-bar logo). The key is still parsed. Key name is `CONTACT_EMAIL` (underscore: the parser accepts only `\w+` key names) |
| `@menu` (`MENU`) | New query                       | Top-right menu; up to 5 entries. Default is just the **New query** self-link. Config key **`MENU`** is one line of `label => url` (or `->`) entries separated by `;` (quotes optional); `@self` expands to this script's own URL. Omit `MENU` to keep the default; `MENU =` (empty) removes the menu. e.g. `MENU = Home => https://www.acme.com ; RZ-Tools => /rz.html ; New query => @self` |

Notes:
- Proxy credentials are URL-encoded and embedded in the proxy URL, so they
  work for both `http` CRLs (GET) and `https` CRLs (CONNECT).
- The CRL cache directory is created automatically; it must be writable by
  the user Apache runs as. Each CRL is refreshed when its `nextUpdate` has
  passed; a failed refresh falls back to the cached copy (reported as
  *unknown* if expired).
- `http` CRL distribution points work directly. `https` ones require the
  proxy to allow the `CONNECT` method; otherwise the status degrades to
  *unknown*.

---

## OpenSSL 1.0.x and 3.x (providers, legacy PKCS#12)

The tool shells out to one openssl binary (`OPENSSL_BIN`) for PKCS#12/PFX reads,
key conversion, the online check, OCSP and the PFX/JKS download build. All the
*parsing* of certificates is pure Perl or the XS modules, which link the
**system** libcrypto; **only** the command-line binary is swapped by this
setting. That separation matters on a host like AIX where Apache and the Perl
XS modules are built against the system OpenSSL 1.0.2: do **not** rebuild those
against a newer library. Instead install a private OpenSSL 3.x build apart from
the system one (e.g. under `/usr/local/openssl`) and point `OPENSSL_BIN` at it.

Why 3.x: reading **modern** PKCS#12 (AES-256-CBC / PBKDF2 / SHA-256 MAC) needs
3.x, and reading **old** PKCS#12 (RC2-40 / single-DES, IBM keytool, legacy
Windows) on 3.x needs its **legacy provider**. In OpenSSL 3.x the `default` and
`base` providers are compiled into `libcrypto`, but `legacy` is a separate
loadable module (`ossl-modules/legacy.so`) that must be activated.

Activation is via the binary's `openssl.cnf`. The minimal provider block:

```
openssl_conf = openssl_init          # in the global (first) section

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
legacy  = legacy_sect

[default_sect]
activate = 1                         # REQUIRED once legacy is activated,
[legacy_sect]                        # otherwise default stops loading
activate = 1
```

Confirm with `openssl list -providers` (both `default` and `legacy`, `status:
active`). Two traps: `legacy.so` must live in the binary's **`MODULESDIR`**
(check `openssl version -m`; usually `<prefix>/lib/ossl-modules`, **not** plain
`<prefix>/lib`), and once `[legacy_sect]` is activated the `default` provider no
longer loads implicitly, `[default_sect] activate = 1` must be present too.

How the tool uses the version:

- The version is **auto-detected** from `openssl version` (override only via
  `OPENSSL_VER`, which is logged if it disagrees). A capability model derived
  from it drives every version-sensitive branch, so the code never hard-codes a
  release.
- `OPENSSL_CONF` / `OPENSSL_MODULES`, when set, are injected into the forked
  openssl **child only** and **only when the binary is 3.x**, a 1.0.2 CLI is
  never handed a 3.x `openssl.cnf`. Leave them empty to use the 3.x binary's
  burned-in `OPENSSLDIR` / `MODULESDIR`. Pair them with a 3.x `OPENSSL_BIN`.
- Reading a PFX tries the binary first with the configured providers, then
  retries once with `-legacy` (force-loads the legacy provider even if the cnf
  did not), then falls back to the in-process XS module.
- On a 1.0.2-only host nothing changes: it reads legacy containers natively and
  builds maximally-compatible RC2/3DES PFX. A modern container it cannot read
  produces a note pointing at a 3.x `OPENSSL_BIN`.

---

## Generating a CSR

Every end-entity certificate's box carries a **`New CSR`** button (top-right of
the header). It opens a separate screen primed from that certificate, so a
renewal starts from the values already in use:

- **Subject**, CN, O, OU, C, ST, L and emailAddress are copied from the
  certificate's subject and are all editable (only the CN is required).
- **SAN**, the Subject Alternative Names are copied as an editable list
  (DNS / IP / email / URI), with add and remove controls.
- **Key & signature**, either *generate a new private key* (algorithm RSA or
  EC, size/curve and signature digest chosen from select boxes whose defaults
  come from the `CSR_DEFAULT_*` config keys), or *use an existing private key*
  by pasting it (with an optional password if it is encrypted) for a same-key
  renewal.

Issuer, validity, serial, AKI/SKI, CRL and OCSP are **not** carried over, a CSR
only requests a subject, a public key and SANs; the CA sets the rest.

The screen's actions are **Generate CSR**, **Cancel** and **Tools**. *Cancel*
returns to the decoded certificate by re-decoding it (the decoded page is a
`no-store` POST result, so a plain browser *Back* would hit "Document Expired").
Only the certificate, which is public, is resubmitted; a private key or
password-protected source (a PFX bag, a keystore) is never carried back, and the
returned page says so in an info banner.

**Security model.** The CSR itself is public: it is shown in a text box and
downloaded client-side (no server round-trip). A **newly generated private key**
is secret, so it is only produced over **HTTPS** with **"Allow conversion"**
ticked, is held server-side and delivered through the same opaque token bundle
as the other key downloads (traditional PEM, PKCS#8, or encrypted PKCS#8): it
never appears in the page. A pasted key is handled server-side only, through
0600 temp files, and is never echoed back.

The request is built with the `openssl` binary (`OPENSSL_BIN`): the subject is
passed via `-subj` (slashes and plus signs escaped) and the SANs via a generated
`openssl.cnf` section, so it works on OpenSSL 1.0.2 through 3.x without relying
on `-addext`. Subject values are stripped of control characters and the cnf
metacharacters `$` and `\`, and each SAN is validated against a per-type
whitelist, so no field value can inject an `openssl.cnf` directive.

---

## Forward proxy and the local network

The server usually has no direct Internet route, so outbound fetches (CRL, OCSP
and the online certificate check) go through a **forward proxy**. Two settings
describe the network, and they work together:

- **`PROXY`** (plus the **`ENABLE_PROXY`** master switch), the proxy URL. The
  proxy is used **iff** `ENABLE_PROXY` is true *and* `PROXY` is non-empty. Leave
  `PROXY` empty for a direct-only deployment; flip `ENABLE_PROXY = 0` to disable
  a configured proxy quickly without clearing it. Credentials, if any, go in
  `PROXY_USER` / `PROXY_PASSWD`.

- **`LOCAL_NETWORK`**: your internal hosts and subnets. This is the key idea:
  it names what is *internal*, and both behaviours follow from that, whether or
  not a proxy is configured:
  1. a target in `LOCAL_NETWORK` is reached **directly**, never through the
     proxy;
  2. it is also the **only** private (RFC 1918 / CGNAT / ULA) address the tool
     will connect to directly. Any other private target is refused by the SSRF
     guard. Loopback, link-local, multicast and reserved addresses are **always**
     refused, even if you list them.

  Entries are comma- or semicolon-separated and may be **hostname globs**
  (`*.acme.com`), **single IPs** (`10.1.2.3`, IPv6), or **CIDR subnets**
  (`192.168.0.0/16`, `10.0.0.0/8`, `fc00::/7`). Hostname entries match the target
  name (case-insensitive); IP/CIDR entries match the target's IP literal or any
  resolved address.

**How a target is routed** (CRL, OCSP and the online check all use the same
rule):

| Situation                                   | Result   |
|---------------------------------------------|----------|
| No proxy active (`PROXY` empty or disabled) | direct   |
| Target matches `LOCAL_NETWORK`              | direct   |
| Otherwise                                   | proxy    |

So CRL/OCSP URLs on public distribution points go via the proxy, while an
internal CRL mirror listed in `LOCAL_NETWORK` is fetched directly, automatic,
no per-request checkbox.

**The one override**, only on the online-check form, is **"Disable proxy"**
(default off, shown whenever a proxy is active). It forces a **direct**
connection for the target, bypassing the proxy even for a non-local host, for a
host you can reach directly from the tool's host and do not want routed through
the proxy (for example, one the proxy cannot reach). The SSRF guard still
applies, so a private target not covered by `LOCAL_NETWORK` is refused even with
this ticked. Revocation (CRL/OCSP) lookups ignore the override and always follow
`PROXY` + `LOCAL_NETWORK`.

> **Example.** `ext.acme.com` is a public host normally reached via the proxy,
> but it is also directly reachable from the tool's host and you want to test
> that path. Tick *Disable proxy* to connect directly instead of through the
> proxy. Revocation lookups for its certificate still follow the proxy
> configuration either way.

```
# example
ENABLE_PROXY  = 1
PROXY         = http://proxy.acme.com:3128
LOCAL_NETWORK = *.acme.com, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
```

### Internal certificates (validity-period warning)

The CA/Browser-Forum maximum-lifetime rules (`VALIDITY_PERIODE`) apply to
**publicly-trusted** TLS certificates. An **internal** certificate, one issued
by a private CA that does not chain to a public root, has no such fixed limit,
so flagging it as "too long" would be noise. When trust validation runs, each
leaf is therefore classified:

- **publicly anchored** (chains to a root in a public store, Mozilla, Chrome,
  Microsoft, Apple, or the configured store): the validity cap **applies**;
- **anchored only in the customer store** (`$CUSTOMER_TRUSTED_CA_DIR`): treated
  as internal, cap **skipped**, with a note;
- **not anchored anywhere**: treated as internal, cap **skipped**, with the note
  *"No CA found in the public trust stores, considered internal."*

This is a soft classification (a public certificate pasted without its
intermediate, and not completable from the cache, can look internal), so it only
ever **suppresses** the length warning: it never makes a hard "this is internal"
claim. When no trust stores are primed at all, the cap is shown as a plain
per-certificate warning (the classifier has nothing to go on).

---

## Running under mod_perl

The script is written to be mod_perl-clean: script-wide values are `our`
(not `my`), request-scoped values are passed into the subs, and the CRL
memo is emptied at the end of every request, so no XS object survives the
request. This removes the "variable will not stay shared" warnings.

However, the OpenSSL-based XS modules (`Crypt::OpenSSL::X509`,
`Crypt::X509::CRL`) can still segfault an Apache worker when reused inside a
long-lived interpreter. If you see `exit signal Segmentation fault (11)` in
the Apache log and intermittent "Secure Connection Failed" in the browser,
run **this one file as plain CGI** (mod_perl stays active for everything
else):

```apache
<Files "decode_cer.mpl">
    SetHandler cgi-script
    Options +ExecCGI
</Files>
```

A fresh process per request removes the shared-interpreter crash entirely.

---

## Testing the proxy / CRL path

`crl_proxy_test.pl` fetches a CRL through the proxy and (if
`Crypt::X509::CRL` is installed) parses it:

```sh
# edit $PROXY at the top, or set http_proxy, then:
perl crl_proxy_test.pl
perl crl_proxy_test.pl http://crl.usertrust.com/USERTrustRSACertificationAuthority.crl
```

Expected output is the HTTP status, size, issuer, validity window and the
number of revoked entries. A `407`/`403` means the proxy refused the request
(auth / policy); a timeout means the proxy could not reach the CRL host.

---

## Priming the trust stores and CA cache (`prime_trust.pl`)

`prime_trust.pl` is the single helper that primes everything the tool's trust
verification needs. It merges the former `prime_cacache.pl`, `prime_chrome.pl`
and `prime_store.pl` into one nightly job, with a shared proxy fetch
(retry/backoff on transient 429/5xx) and an optional e-mail summary.

In one run it writes, under `$CA_CACHE` (`--dir`):

| Store | Output | Extra |
|---|---|---|
| **Mozilla** (CCADB *Websites* roots) | `mozilla_trust.pem` |, |
| **Chrome** (Chromium root store) | `chrome_trust.pem` | `chrome_distrust.tsv`, `fp` ⇥ `SCTNotAfter epoch` ⇥ `min_version` |
| **Microsoft** (CCADB TLS report) | `microsoft_trust.pem` |, |
| **Apple** (CCADB TLS report) | `apple_trust.pem` |, |

Each bundle has its PEM extracted (so a CCADB CSV with an embedded PEM column
works as well as a plain PEM list), de-duplicated by SHA-256, and written
atomically at mode `0644` (cache entries `0600`, in the `0700` directory). The
`$TRUST_CA` / `$CHROME_CA` / `$MICROSOFT_CA` / `$APPLE_CA` variables fall back to
these paths, and `chrome_distrust.tsv` feeds the authoritative SCTNotAfter dates
**and** the Chrome version shown in the DISTRUSTED label (its `min_version`
column).

**Completion cache.** Unless `--no-cache`, **every** store's roots are also
written as per-cert `<sha256>.pem` entries in `$CA_CACHE`, de-duplicated by
fingerprint across stores, so chain auto-completion can reach a root that only
one program ships (e.g. a Microsoft- or Apple-only root). This cache is
**completion-only**: it fills chain gaps for the diagram and is never used as a
trust anchor; the TRUSTED/UNTRUSTED/DISTRUSTED verdict is decided separately
against the `<name>_trust.pem` bundles.

Run it **as the web user**, nightly, through the proxy:

```sh
37 2 * * *  su - nobody -c '/usr/bin/perl /path/prime_trust.pl \
    --dir=/www/certcache --proxy=http://proxy.acme.com:3128 \
    --email "from=certcache@acme.com,to=rz@acme.com,smtp=mail.acme.com"'
```

> **AIX note.** AIX `su` has **no `-s` flag**: its syntax is `su [-] Name [args…]`,
> and the args are passed to the target user's *login shell*. Use `su - nobody -c '…'`
> (the leading `-` sets up `nobody`'s login environment); do **not** write
> `su -s /bin/sh nobody …` as on Linux. If `nobody` has a nologin shell, put the
> job in `nobody`'s **own crontab** instead (`crontab -e nobody`, add `nobody` to
> `/var/adm/cron/cron.allow` if needed), AIX cron runs it as that user via
> `/usr/bin/sh` regardless of login shell, so no `su` is needed. On Linux, either
> the per-user crontab or `su -s /bin/sh nobody -c '…'` works.

**Options:** `--dir`, `--proxy`, `--only=mozilla,chrome,…` (subset),
`--url name=URL` / `--file name=PATH` (per-store override / offline priming;
`name=chrome-distrust` feeds the Chrome textproto), `--no-cache` (skip the
per-cert CA-cache entries for all stores), `--no-distrust` (skip `chrome_distrust.tsv`),
`--email "from=…,to=…,smtp=…[,user=…,password=…]"`, `--timeout`, `--dry-run`
(reports only; with `--email` it prints the HTML instead of sending), `--help`.

**E-mail summary.** When `--email` is given with at least `from=`, `to=` and
`smtp=`, a short HTML table is sent after the run (styled like fetchconfig's
mail: dark header, zebra rows, blue "changed", red "FAILED"), one row per store
with its root count, whether the bundle **changed** since the last run, and any
error. The lock logo is embedded in the script (base64 PNG) and sent inline as
a `multipart/related` Content-ID image (`cid:ctblogo`) with a plain-text
alternative, so it renders in the mail header with no external asset, and the
same structure that makes the inline image display reliably in fetchconfig's
mailer (CRLF throughout, folded boundary, quoted-printable HTML). The script's
exit status is non-zero if any store failed, so cron can alert on it too. It is
entirely opt-in; without `--email` the script just prints the summary to
stdout.

**Which stores do you need?** Mozilla + Chrome cover the two public programs that
carry the distrust / SCTNotAfter rules the tool highlights. **Microsoft** is
worth adding if you serve Windows / schannel (IIS) clients: their trust store
lags, which is how a brand-new cross-signed root (Let's Encrypt Root YR) can be
trusted by Firefox/Chrome yet not by Windows. **Apple** is optional. Select a
subset with `--only`.

> **Air-gapped hosts.** Download the sources elsewhere and prime from copies with
> `--file mozilla=…`, `--file chrome=…`, `--file chrome-distrust=…`,
> `--file microsoft=…`, `--file apple=…`. The default sources are the CCADB
> report engine (`…/ccadb/Report?Name=…TLSServerAuthenticationCSV`) and the
> Chromium root store on googlesource; override with `--url name=URL` as needed.

> **Membership is not a browser verdict.** A store-membership pass is a
> chain-and-dates check, not full browser behaviour (no CT-log enforcement); the
> DISTRUSTED column and the SCTNotAfter note cover the one browser rejection the
> tool actually models.

---

## Embedding an image (`imageconvert.pl`)

`imageconvert.pl` encodes any image (or binary file) as a Base64 blob wrapped in
a ready-to-paste Perl snippet, so it can be embedded directly in a script with
no external asset. It is how the lock logo is baked into `prime_trust.pl` for the
e-mail header (`cid:ctblogo`), where a separate image file would be awkward to
ship with a cron job.

```
imageconvert.pl <input-image> <output-file> <var-name>
```

- **input-image**, the file to encode (e.g. `decode_cer-100.png`).
- **output-file**, where to write the snippet; `-` writes to stdout.
- **var-name**, the Perl scalar for the blob (a leading `$` is accepted),
  e.g. `LOGO_PNG_BASE64`. Must be a valid Perl identifier.

It emits:

```perl
my $LOGO_PNG_BASE64 = do {
    local $/;
    my $raw = <<'B64';
    …base64, wrapped at 80 columns…
B64
    $raw =~ s/\s+//g;
    $raw;
};
```

`$LOGO_PNG_BASE64` then holds the image as a single Base64 **string** (whitespace
stripped), ready to feed to a MIME `Content-Transfer-Encoding: base64` part or a
`data:` URI. To refresh the mail logo after changing the icon:

```sh
rsvg-convert -w 100 -h 100 decode_cer.svg -o decode_cer-100.png
imageconvert.pl decode_cer-100.png - LOGO_PNG_BASE64   # paste the block into prime_trust.pl
```

`-h` / `--help` prints usage; `-V` / `--version` prints the version.

---

## Usage

The home page opens on a grid of **tool tiles**. Click a tile's *Run tool*
button, or go straight to `?tool=<decode|csr|pfx|jks|online>`, to open that
tool. On any page, **New query** reopens the current tool's blank form and
**Tools** returns to the tile picker.

In the **Decode PEM / DER** tool, paste one or more PEM certificates and/or CSRs
into the text box and press **Decode**. To include revocation status, tick
**Check revocation via CRL** before decoding (requires the optional CRL modules
and network/proxy access). With more than one certificate decoded, press
**Analyze chain** to render the chain diagram.

---

## Security notes

- **Output escaping.** Every value taken from a certificate (DN, SAN, CN,
  extension URLs/OIDs, CRL serials, error text, …) is HTML-escaped before it is
  written to the page, and Mermaid node labels are additionally stripped to a
  safe character set, so a hostile certificate cannot inject script into the
  decoded output.
- **Response headers.** HTML pages are served with a `Content-Security-Policy`
  (`default-src 'self'`; scripts only from `'self'` or a fresh per-request
  nonce; `object-src 'none'`; `frame-ancestors 'self'`), plus
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and
  `Referrer-Policy: no-referrer`; downloads and error pages are served `nosniff`
  with `Content-Disposition: attachment` and a non-HTML content type, so
  uploaded bytes are never rendered inline. Mermaid runs with
  `securityLevel: 'strict'` and `htmlLabels: false`.
- **No shell / no secrets on the command line.** `openssl` is always run via
  `IPC::Open3` with an argument list (never a shell), and passphrases are passed
  through short-lived `0600` files (`-pass* file:…`), never via the environment
  or `argv`. Private keys are processed only over HTTPS and only their public
  parameters are shown. Conversion key material is never placed in the page:
  when "Allow conversion" is on, the key/cert/chain are stored in a `0600`
  server-side bundle under `$CONV_TMP`, keyed by an unguessable token, and the
  download form carries only that token (the bundle expires after
  `$CONV_BUNDLE_TTL`).
- **Revocation fetches (SSRF).** When CRL or OCSP checking is enabled, the
  CRL/OCSP URLs come from the submitted certificate and are fetched
  server-side. Each URL is validated before use: `http`/`https` only, no
  embedded credentials, and the target is rejected when it is, or resolves
  to, a loopback, private (RFC 1918), link-local, unique-local, CGNAT,
  multicast or reserved address. Redirects are not auto-followed; each hop is
  re-validated. Fetches are size-capped (`$CRL_MAX`), time-limited
  (`$CRL_TIMEOUT`) and routed per `PROXY` + `LOCAL_NETWORK`, a private
  distribution point is reached directly only when `LOCAL_NETWORK` covers it.
  Keep CRL/OCSP opt-in and the proxy restrictive on an untrusted network.
- **Online check target (SSRF).** The opt-in online certificate check
  (`$ENABLE_ONLINE_CHECK`) connects to a user-supplied `host:port`, so the same
  address guard applies: loopback, link-local, multicast and reserved targets
  are **always** refused. A private (RFC 1918 / CGNAT / ULA) target is reached
  directly only if `LOCAL_NETWORK` covers it: the admin's list is the single
  gate for internal access, so there is no per-request "allow internal"
  checkbox. For a direct connection the host name is resolved and **every**
  returned address is range-checked before connecting (a mixed result with any
  blocked address refuses the whole fetch); through the proxy the proxy enforces
  egress (the forwarder only issues `CONNECT host:port`). The check is read-only
 : it never sends a private key and performs no conversion. Leave it **off** on
  an internet-facing or multi-tenant deployment.
- **File handling.** No user-supplied string is ever used as a filesystem
  path: cache files are content-addressed (`<sha256>.pem`, `<md5-of-URL>.idx`)
  and download names are sanitised (`safe_name`) and used only in the
  `Content-Disposition` header. Cache and temp files are created with
  `O_EXCL`/`File::Temp` (fresh file, no symlink following) at mode `0600` and
  renamed into place; stray conversion temp files are reaped on a TTL. Input
  size is bounded by `$MAX_POST`, the number of PEM blocks per request by
  `$MAX_BLOCKS`, CRLs by `$CRL_MAX`, and the CA cache by `$CA_CACHE_MAX`. Keep
  `$CA_CACHE`, `$CRL_CACHE` and `$CONV_TMP` on private, web-user-owned
  directories (`0700`) and run the CGI with least filesystem privilege.
- **Trust anchors vs. the completion cache.** `$CA_CACHE` is web-writable by
  design (the app auto-harvests every uploaded CA into it) and is **completion
  only**: its entries never decide trust. `$CUSTOMER_TRUSTED_CA_DIR` is the
  opposite: its roots **are** trust anchors, so it must be **admin-owned and
  read-only to the web user**, directory `0755 root`, files `0644 root`, and
  placed **outside** `$CA_CACHE`. If it were web-writable, the web process (or
  anything running as the web user) could drop in a root and have it trusted, a
  MITM foothold. The tool only needs **read** access to it; it never writes
  there. Populate it by hand, `cp` the root's PEM in to trust it, remove the
  file to untrust it.

---

## Helper scripts

The package ships a few standalone Perl scripts alongside `decode_cer.mpl`. None
is required at request time; they are for setup, diagnostics and documentation.

| Script | Purpose |
|---|---|
| `prime_trust.pl` | Prime every trust store and the chain-completion CA cache (Mozilla, Chrome + `SCTNotAfter`, Microsoft, Apple). Run from cron. See *Priming the trust stores and CA cache*. |
| `render-doc.pl` | Render a Markdown file (`README.md`, `CHANGELOG.md`) to a self-contained HTML page **and** a plain-text version. Core modules only. See *Documentation*. |
| `imageconvert.pl` | Encode an image as a base64 blob for embedding in Perl source (used to inline the mail logo in `prime_trust.pl`). See *Embedding an image*. |
| `diag_cache.pl` | Diagnose why a cached issuer is **not** completing a chain: runs the same lookup/verify logic as `decode_cer.mpl` against the CA cache and a child certificate, and prints each step. Run on the server as the web user. |
| `jks_probe.pl` | Diagnose Java KeyStore listing on the host, using the exact `keytool` capture `decode_cer.mpl` uses. Shows, per stream, how many certificates `keytool` emits and dumps the raw output, for when a `.jks` imports oddly. |
| `crl_proxy_test.pl` | Fetch a CRL through the forward proxy and optionally parse it / check one serial, independently of the web app. See *Testing the proxy / CRL path*. |

Each script prints usage with `--help` (or run it with no required arguments).

---

## Documentation

`render-doc.pl` renders this `README.md` into a styled, self-contained HTML
page plus a plain-text version. It is written in Perl and uses only core
modules (`Text::Wrap`), so it runs anywhere the tool itself does, no Python
required.

```sh
perl render-doc.pl --brand=decode_cer README.md     # also: CHANGELOG.md
```

or simply `make doc`. The `README.html` and the plain-text `README` shipped
in this package were both generated that way (the renderer always writes an
ASCII text version alongside the HTML, named after the input with the `.md`
suffix stripped). `--version` sets the version shown in the page and
`--brand` the name shown in the sidebar and footer; both keep the renderer
standalone (it does not look for any other project file).

---

## Licensing

- `decode_cer.mpl`, `prime_trust.pl`, `crl_proxy_test.pl`, `imageconvert.pl` and
  `render-doc.pl`: GNU General Public License v3 (`LICENSE`).
- `js/mermaid.min.js`: Mermaid, MIT license, and its bundled dependencies
  under their own permissive licenses (`COPYING`).
