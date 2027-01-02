# Changelog

All notable changes to **decode_cer** (the Certificate Toolbox) are recorded
here. The format follows [Keep a Changelog](https://keepachangelog.com/), and
the version is V.R.M, with a fourth number (V.R.M.L) for a level between two
releases.

The `$VERSION` string in `decode_cer.mpl` is the authoritative build number and
is stamped into the rendered documentation.

## [1.4.12.3] - 2027-01-02

### Added

- **Printable documents:** `print-docs/` has every document as an A4 PDF with
  title page, table of contents and page numbers.

### Changed

- **Two documents renamed,** so that every document has a name of its own:
  `test-cert/README.md` is now `test-cert/README-test-cert.md`, and
  `reference-material/README.md` is now
  `reference-material/README-reference-material.md`. Their HTML and text forms
  follow. The contents are the same.

### Upgrade note

- Nothing to do on an installed system.

## [1.4.12.2] - 2027-01-02

The result of an audit of all tools: every field against the standards and a
second implementation, the ratings against the documents of the agencies, the
PDF reports against the pages, every error path and every date boundary.

### Fixed

- **Revocation by CRL:** a delta CRL, a CRL that an Issuing Distribution Point
  limits (CA certificates only, some reasons only), an indirect CRL and one
  with an unknown critical extension were used for certificates they do not
  cover and answered "good". Such a CRL is passed over now, with the reason.
  `prime_trust.pl` writes the scope of a CRL beside its index too. An entry
  whose date could not be read was shown as revoked "on 1 January 1970"; it
  has no date now.
- **A certificate block that cannot be read** left the rest of the input
  "VALID". The assessment is NOT VALID now.
- **Certificates that OpenSSL refuses read "VALID":** a key that cannot work
  (RSA exponent 1 or even, even or negative modulus, EC point off its curve)
  and validity dates in another form than RFC 5280 requires are NOT VALID now.
  A serial number that is not DER, a KeyUsage without bits, a path length
  without cA, keyCertSign without cA and a broken extension get a warning.
- **Names** in BMPString, UniversalString or TeletexString were shown as raw
  bytes, and NUL, CR, LF or ESC in a name reached the page. Names are text
  now; control and direction characters are written as `\xNN` and `\u{NNNN}`
  and get a warning.
- **Object identifiers** such as 2.999.1 and those with very large numbers
  were shown wrong.
- **NIST dates:** the NIST status of a key and the ratings of SSH keys, SSH
  servers and OpenPGP keys follow the year. RSA, P-384, P-521 and Ed448 read
  "deprecated since 2029" from 2029 and are legacy from 2033 on; P-256 and
  Ed25519 read "disallowed since 2028". Before, the texts of 2027 stayed.
- **Government ratings:** the BSI recommends ML-DSA only together with a
  classical signature, so ML-DSA-65 and -87 alone are "not listed" and no
  longer "quantum-safe". BSI: an EC key below 250 bits fails. NIST: P-224 has
  the dates of P-256, P-192 fails, and the pre-shared key suites with
  HMAC-SHA-1 fail from 2031 on.
- **Online check: a server that OpenSSL refuses by default** (TLS 1.0 or 1.1
  only, a Diffie-Hellman prime below 2048 bits) could not be checked. The page
  said that the port may not speak TLS, or showed a Server box without cipher
  and without a word on it. One more handshake accepts weak parameters now,
  and the Server box says so.
- **Online check:** a TLS server that accepts only brainpool curves could not
  be reached. When the `openssl` program itself failed, the page said "no
  certificate was served", or "proxy refused the CONNECT tunnel" for output
  that only held the word CONNECTED. With OpenSSL before 3.2 a TLS 1.3
  connection had the warning "Secure renegotiation: not supported"; TLS 1.3
  has no renegotiation, the row is left out.
- **Signing requests:** basicConstraints read `HASH(0x...)`; an Ed25519 or
  ML-DSA request had no self-signature row and no key size.
- **Key match:** an encrypted private key was compared without its passphrase
  and read "unknown".
- **PKCS#12:** a file without a MAC read "verified", and a MAC that does not
  match was not named. With a PBMAC1 integrity check and OpenSSL before 3.4,
  "not verified" now says why.
- **JWT:** a token is expired from the second `exp` names (RFC 7519), not one
  second later, and one that expired within the 60 s of clock skew no longer
  reads "expires in". A token with `"b64": false` read FAILED; it is not
  checked.
- **OCSP:** a response whose `nextUpdate` passed less than 5 minutes ago was
  "valid for another less than a minute". The text says that it has passed.
- **SSH Cert-tools:** a certificate that is cut short wrote warnings to the
  error log and showed a negative byte count; a line whose type differs from
  the type inside read "good". Both are NOT VALID now. A *Valid after* that
  holds the largest value was read as "always" and the certificate as valid.
  OpenSSH never accepts it; it is *never* and not yet valid now. A start of 0
  is shown as *always*.
- **SSH Key-tools:** an encrypted PuTTY v3 file with Argon2i or Argon2d read
  "wrong passphrase". An RSA key of 1024 to 2047 bits shows its strength
  (~80-bit security), as the OpenPGP tool does.
- **SSH cipher test, PDF report:** the row "Software" and the date and source
  of the ratings table were on the page only.
- **CMS:** a certificate bundle was called a detached signature.
- **CSR generator:** a key size, curve, digest, key type or SAN type outside
  the choices of the form was replaced by the default without a word. It is
  refused now.
- **PDF report:** DH, DSA and EC parameters, CRLs and saved OCSP responses of
  the input were on the page only; they are in the report now, and the key
  boxes with all their rows. The report of a PKCS#12 or keystore said nothing
  about the file itself: it starts with the summary of the page now (MAC,
  encryption, weak points, entries). Also new in the report: the note under
  the Overall assessment and the row "Format" of an OpenPGP key. The hash
  reads "SHA-256" as on the page, one day reads "1 day".
- **OpenPGP report:** the tables were shorter than on the page. They have its
  columns and cells now: *Expires* of a user ID, algorithm, hash and type of
  each self-signature and binding signature, the type of a certification, a
  subkey that cannot be read, the reason of a missing back-signature.
- **Upload:** more files than `MAX_BLOCKS` in one request are refused unread;
  every binary file could start several `openssl` runs, with no limit on their
  number. A file that gives nothing is named with the reason: it is empty, it
  is neither PEM text nor binary DER, it is of no known kind, there is no
  `openssl` program, or OpenSSL ran into its time limit (and is no longer
  started five times). Before, the page said "No PEM block found", or counted
  the file as read next to input that was.
- **Messages in place of silence:** an Export PDF button, a download of all
  certificates or a CRL list whose data is no longer on the server showed the
  start page without a word; so did a tool name that does not exist. Each has
  its message now.
- **Container:** the SSH ratings table is refreshed at start only with
  `PRIME_ON_START=1`, like the trust stores. It was refreshed at every start,
  and mailed its summary each time. With 0 nothing is fetched at start.
- **Sample vhosts (Apache 2.2 and 2.4):** `Timeout 300`. As plain CGI a run
  that reaches its limit then ends in the message of the tool, not in "504
  Gateway Timeout". Under mod_perl the line changes nothing.
- Texts that said the wrong thing: "no SubjectAltName" for a SAN without a DNS
  name, "decode error 871 878", "the key is RSA (fine)" under a weak key, and
  others.

### Added

- **Online check, protocol and cipher test:** the key exchange of TLS 1.2 and
  older is listed for each version: the curves and the size of the
  Diffie-Hellman prime. The government ratings rate it, and a prime below 2048
  bits has a security note.
- **Decode:** row "Other extensions" for every extension without a row of its
  own (issuer alternative name, freshest CRL, precertificate poison, unknown
  ones), names for the attributes of EV certificates, the notice reference of
  a policy, warnings for DSA and MD2.
- **CRL view:** version, signature algorithm, authority key identifier,
  critical extensions, scope, invalidity date.
- **PKCS#12:** the MAC with hash and iterations, the encryption of each bag,
  the key-derivation iterations and the friendly names. RC2-40, 3DES, a SHA-1
  MAC and few iterations are flagged.
- **CMS:** the content is compared with the `messageDigest` of each signer.
  AuthEnvelopedData, DigestedData, CompressedData and a message in its S/MIME
  wrapper are read; CRLs are counted; SHA-1 and 3DES get a note.
- **Keys:** RSA-PSS private keys, DSA parameters, a row for explicit EC
  parameters; in the JWK viewer NIST status, SPKI pin and security warnings.
  SSH Key-tools read public keys in PEM form.
- **Signing requests:** the attributes (a challenge password is named, not
  shown) and the name of the curve.
- **Glossary of the README:** a table of what the symbols d, p, q and k mean
  in RSA, DSA and DH, elliptic curves, ML-KEM and a JWK.

### Changed

- **CA key on P-256:** from 2027-03-15 on, a chain that Chrome trusts reads
  VALID WITH CAUTIONS, as Chrome announced to stop trusting such keys. Until
  then the Outlook names the day.
- **256-bit curves in the SSH and OpenPGP tools:** Curve25519 and
  brainpoolP256r1 have no NIST date. Their remark reads "legacy after 2027, as
  P-256 (NIST names no date for this curve)". P-256 and Ed25519 keep "legacy
  after 2027 (NIST)". The ratings are unchanged.
- **SSH ratings table** (`data/ssh_audit_db.txt`): the state of ssh-audit of
  2027-01-01, 332 algorithms.
- **Cross-certificate:** named the same way wherever the role of a certificate
  is given. Its card has a second mark beside "Intermediate-CA", the diagram
  reads "(intermediate CA, cross-certificate)", and the PDF report names it in
  the card title and the certification path, with the path browsers use.
  Before, the card and the report said "intermediate" only.

### Upgrade note

- Replace the scripts (`decode_cer.mpl`, `prime_trust.pl`), or pull the new
  container image. The style sheet is unchanged and no config key is new.
- With CRL priming: one run of `prime_trust.pl --crl --force-crl` writes the
  new scope files at once; without it they follow within seven days.
- Container: set `PRIME_ON_START=1` if the SSH ratings table is to be fetched
  at every start, as before.
- Plain CGI with mod_cgi: set `Timeout 300` in the vhost (see the README).

## [1.4.12.1] - 2027-01-01

Quantum-safe algorithms (ML-DSA, SLH-DSA, ML-KEM), government ratings for the
online check and the SSH cipher test, OpenSSL 4.

### Fixed

- **A chain signed with RSASSA-PSS, Ed25519, Ed448, ML-DSA or SLH-DSA no longer
  reads NOT VALID.** The signature was not checked, but the assessment said
  that it does not verify. It is checked now. What cannot be checked (an older
  OpenSSL, a composite algorithm) reads VALID WITH CAUTIONS with the reason.
- **CMS: recipients that are not RSA.** An ML-KEM recipient was shown with a
  wrong serial number and algorithm, an EC recipient without its issuer. Key
  agreement, key encapsulation, password and shared key are read now.
- **OCSP stapling with OpenSSL 4.** Its output reads differently, so a stapled
  response was not seen.
- **JWK: a private ML-DSA key** (`priv`) was called a public key.
- **New signing request with OpenSSL 3 or later:** the RSA key offered as
  "traditional" was delivered as PKCS#8.
- A TLS server that accepts only ML-KEM-1024 could not be reached.
- **Online check faster.** Each connection took at least 0.2 seconds, however
  fast the server was, and "Handshake + fetch" showed this time. The protocol
  and cipher test makes dozens of them: 1 second instead of 8 in a local
  network.
- **Trust Store Viewer and Cached CA Viewer, filter:** a word like "aaa" no
  longer matches a SHA-256 value that happens to contain these letters. The
  organization and a fingerprint with colons are found now, and matches among
  the hidden distrusted roots are named.
- **Container:** a page that took longer than 60 seconds ended in the middle,
  because the web server gave up before the tool did.
- **SSH cipher test:** no host key was shown for a server that offers only the
  DH groups 15 to 18 or the DH group exchange. A server that sent no list of
  algorithms, and every server without the ratings table, read "good"; it is
  "not rated" now.
- **Online check, protocol and cipher test:** "not offered by the server" was
  also said when the connection failed (time-out, proxy, a limit on
  connections). A control handshake tells the two apart. What could not be asked
  reads "not checked", also a version that the local OpenSSL configuration rules
  out.
- **Structure view:** it left out extensions (CRL distribution points, AIA,
  policies, SCTs, unknown ones) and most critical marks, and showed Basic
  Constraints that the certificate does not have. It lists what is in the
  certificate now.
- **SSH Cert-tools:** a certificate from a CA outside the trusted set, one whose
  signature could not be checked and one with an unknown critical option could
  read "good". They are untrusted, not checked and not valid now.
- **Chain analysis:** a certificate added from the CA cache or via AIA is named,
  the chain no longer reads "as supplied" alone. The revocation time shows a
  total only for the parts it lists.
- **Certificate policies** have their short name (DV, OV, IV, EV) in the table
  of the page and in the PDF report, not only in the path validation.
- A v1 certificate wrote warnings to the error log.
- **Missing SubjectAltName:** the warning also stood at certificates for code
  signing, mail or clients only, which are never matched to a host name.
- **OpenPGP Key-tools:** for a keyring beyond the packet limit the number of
  keys read so far was shown as the total; it reads "at least" now. User IDs of
  an expired key read "valid", they are expired. Certifications by other keys
  were called unverified because the signer's key is not in the input, which is
  not always so. A cipher that a key prefers several times is listed once.
- **OpenPGP Key-tools, PDF report:** it has the notes on the input now, such as
  a limit that was reached, and the foot of a page names the key on that page.

### Added

- **Government ratings** in the online check (BSI TR-02102-2, NIST, NSA CNSA
  2.0, NCSC) and in the SSH cipher test (BSI TR-02102-4, NIST, NSA CNSA 2.0,
  Canadian Cyber Centre), side by side. An option on the form, for the page and
  the PDF report. Information only. The documents are in `reference-material/`,
  those of the BSI and of Canada as links, the terms in `COPYING.md`.
- **ML-DSA, SLH-DSA and ML-KEM** (OpenSSL 3.5 or later): names, sizes and NIST
  status; signatures of certificates, OCSP responses, JWTs (RFC 9964) and
  OpenPGP keys (RFC 9980); private keys, their match and conversion; new
  signing requests.
- Names for composite ML-DSA (RFC 10073), HSS/LMS and XMSS (RFC 9802) and the
  pre-hash variants.
- **Glossary:** terms of the quantum-safe algorithms and the agencies, on the
  page and in the README.
- **OpenSSL 4** is supported, tested with 4.1.1. It has no SSLv3 any more.

### Changed

- **SSH cipher test:** the overall assessment stands at the top of the page, as
  in the PDF report, with the worst rating for each kind of algorithm.
- **SSH cipher test:** RSA host keys and the DH group exchange are rated by size
  too. 2048 bits are legacy, as for DH group 14 and in the SSH Key-tools, less
  is weak. The test may make one more connection for it. MACs are "not used"
  and no longer count when every cipher offered protects the data itself.
- **Ed25519, Curve25519 and P-256** have one rating in the SSH cipher test, the
  SSH Key-tools, the SSH Cert-tools and the OpenPGP Key-tools: good with the
  remark "legacy after 2027 (NIST)", and legacy from 2028 on, by the clock.
  ECDSA host keys are no longer legacy by themselves in the cipher test.
- **Online check:** the overall assessment stands at the top of the page.
- **SSH Cert-tools:** the overall assessment is the same box as in the SSH
  cipher test, with every check.
- **OpenPGP Key-tools** is the new name of "OpenPGP keys & signatures", which
  did not fit on one line of the tile. The address (`?tool=pgp`) is the same.
- **About box:** link to the source code on GitHub, text for all tools.
- **Start page in three sections:** decode / convert / generate, live testing,
  reference. Each has its own color, and the pages of its tools have it too.

### Upgrade note

- Replace the scripts and `decode_cer.css`. The quantum-safe algorithms need
  OpenSSL 3.5 or later as `OPENSSL_BIN`; the container has it.

## [1.4.12] - 2026-12-31

The trust table judges the validity dates on the path of each trust store;
URI and mail name constraints follow RFC 5280; the checks fail closed.

### Fixed

- **Trust table: an expired certificate that a store does not use no longer
  makes every row EXPIRED.** The dates are judged on the path of each store.
  Before, one result covered the certificates of all paths, so a bundle with
  an expired cross-certificate above the root the browsers end at read
  EXPIRED and NOT VALID, although every browser accepts it.
- **A path within its validity dates wins.** Of two issuer certificates with
  the same name and key (a renewed or cross-signed CA) the one in date is
  used, wherever it stands in the input. Before, the order decided.
- **A cross-certificate that the tool added from the CA cache** is no longer
  called a certificate of the input.
- **URI name constraints go by the host of the URI.** Userinfo and port are
  not the host, and a URI is never matched by its text. A URI without a host
  name (no authority, an IP address) under a CA that sets a URI constraint
  rejects the path. Before, such a URI could pass a permitted subtree or
  slip past an excluded one.
- **A URI or rfc822 base without a leading period names one host**; with the
  period, the hosts below it. Before, either form covered both. A mailbox
  base compares the local part exactly.
- **Validity dates that cannot be read are not "in date".** A readable date
  is judged, otherwise the row reads DATES UNREADABLE. No certificate of
  that kind could get onto a path so far; the check no longer relies on it.
- **The checks of the trust path do not rely on their caller**: a missing
  argument gives "not valid" or "not reached", never a pass.
- **Tests: `t/121` and `t/122` are skipped without `CGI.pm`**; they failed.
  `t/114` would have failed from 2027-04-15 on, the day a root of the
  built-in distrust list is fully distrusted; it passes on either side now.
  A test run no longer shows the progress output of `openssl`.

### Added

- **Note for a CA certificate outside its dates that no store uses**: it
  names the certificate and says to remove it from the bundle. The Overall
  assessment counts it as a caution (*Supplied chain*).
- **An EXPIRED or NOT YET VALID row names the certificate** when the rows
  differ, and the validity note names the stores. If only some stores are
  affected, the Overall assessment is a caution, not NOT VALID.
- **A path search that runs into its step limit says so**: the row reads
  "result incomplete", a note names the stores, and the Overall assessment
  counts it as a caution (*Path search*). The limit itself (400 steps
  against a crafted input) is unchanged.

> **Upgrade note.** No setup change. The assessment of a certificate can
> change: a bundle with an outdated certificate that no store uses read
> EXPIRED and NOT VALID, and now reads TRUSTED and VALID WITH CAUTIONS. A
> path under a CA with URI or rfc822 name constraints can read REJECTED
> where it passed (dNSName constraints are unchanged).

## [1.4.11] - 2026-12-31

Second round of the security review, SSH keys in the current OpenSSH format,
PDF reports that match the page, and lookups that reach internal hosts
without a list.

### Security

- **A token for key material counts only in a POST.** A download, the
  hand-off of a decoded SSH key and *Discard now* ignore a token in the
  address. *Convert this key* is a button now, no longer a link.
- **Download bundles are JSON text**, no longer a Storable image. A bundle
  of an older release reads as expired.
- **A reference file the web server user can write is not used**: CT log
  list, Chrome distrust list, Mozilla TLS policy. A red banner names the
  file. `prime_trust.pl` hands a configured `CT_LOG_LIST` or
  `CIPHER_POLICY_FILE` back to root, that file only.
- **`prime_trust.pl` as root no longer reads a CRL index** (a Storable
  file in a directory of the web user); a child without root does. In the
  cache directories it opens regular files only, no link and no pipe.
- **CRL priming has an address guard.** An address from the CA cache or the
  manifest is never fetched from a loopback, link-local or reserved
  address, a redirect included; a refused one is listed.
- **An OpenSSH private key with a passphrase is written as
  `openssh-key-v1`** (aes256-ctr, bcrypt), no longer as PEM with one MD5
  round. Needs CryptX 0.088 or later; an older one keeps the PEM form,
  with a note. Ed448 with a passphrase stays `.ppk` only.
- **An OpenSSH key above 512 bcrypt rounds is refused**, like the other
  key files above the cost limits.

### Added

- **Discard now** on every panel that offers a private key: deletes the
  server copy at once.
- **`PRIVATE_NETWORK`**: ranges that are reached only when `LOCAL_NETWORK`
  covers the target, for public address space used inside. Empty by
  default, and empty limits nothing.
- **SSH Key-tools read a passphrase-protected OpenSSH key** (bcrypt, AES
  in CTR or CBC mode) in *Decode key* and *Convert*. The page shows cipher
  and key derivation and tells a missing or wrong passphrase from a cipher
  it cannot handle.
- **Outlook in the Overall assessment** of a public certificate, page and
  PDF: how long it stays accepted and why it cannot be renewed in this form
  (dates of the root, a CA key on P-256, more than serverAuth, the maximum
  validity). Information only.
- **NIST status** of the key in the certificate, CSR and key boxes, with the
  dates of 2026-12-30: P-256 and Ed25519 are disallowed after 2027.
- **Help pages: the sidebar lists the sections of each chapter.**
- **`--help`** for `diag_cache.pl` and `crl_proxy_test.pl`.
- **README**: how to install from git; web server limits, who may reach the
  tool, keeping the whole path of a trust directory root-owned; CryptX
  0.093 is the recommended version; an upgrade section for 1.3.0 to 1.4.7.

### Fixed

- **Certificate policies: no caution any more for a path that is in order.**
  The check follows RFC 5280 section 6.1 now, mappings and constraints
  included, and leaves the root out. A caution only when a CA requires a
  policy and none is valid.
- **Overall assessment counts the cautions of the trust panel**: a validity
  period above the maximum, and more than serverAuth in a leaf issued on or
  after 2027-03-15.
- **The serverAuth-only rule has its right source**, the Chrome Root Program
  Policy (it named ballot SC-081), and covers every other purpose, not only
  clientAuth. Chrome acts on the root of the CA, not on the certificate.
- **Validity in days is counted as the Baseline Requirements do**, with both
  ends: 200 days and one second are 201. It was one day short.
- **CT policy as in Chrome**: an SCT of a log that was retired later counts,
  so a good certificate no longer reads "not CT-compliant".
- **Browser distrust is red only when it applies to the certificate**; a date
  that is still ahead is information.
- **CRL of a self-signed root reads "not applicable"**, no longer "unknown".
- **Downloads keep the chain of the input.** With a complete chain in a PFX,
  a cross-certificate and the root above it were replaced by a root of the
  CA cache. The cache fills gaps only now; the page says how to get the
  other chain.
- **A key out of a PFX or keystore names its source.** It read "Stored
  encrypted: no", although the file protects it.
- **Security notes and glossary**: outdated or wrong statements and
  references corrected (RFC 9325 for TLS, HMAC-SHA-1, SCT, OpenPGP, others).
- **Key size of RSASSA-PSS and DSA keys** is the real one, and the weak-key
  warning covers RSASSA-PSS. Ed25519 and Ed448 keys are named, and
  "critical" is no longer listed as an extended key usage.
- **PDF reports say what the page says.**
  - New in the certificate report: RFC 5280 path checks, CRL and OCSP results
    with their reasons, all notes of the trust table, SCT and CT policy
    results, the requested host name and purpose, policy constraints and
    mappings, path length, signing requests, keys that could not be read.
  - One assessment and path per server certificate; CA certificates added
    from the cache or via AIA are marked.
  - The cover uses the words of the Overall assessment, and "NOT JUDGED"
    where there is none. It used to say VALID after a look at the dates.
  - Umlauts are printed, characters the fonts do not have by number
    (`<U+8A3C>`); long table cells are wrapped, no longer cut.
  - If a report cannot be made, the page says so and the error log has the
    reason.
- **Lookups behind a proxy.** The direct retry of a CRL or AIA lookup went
  to the proxy again. An internal host the proxy does not deliver is asked
  directly, by the lookups, the live server check and the CRL priming.
- **A subnet in `LOCAL_NETWORK` covers hosts of internal domains too**
  (`.local`, `.corp`, ...). They were refused by their name.
- **CRL priming works for an internal CA that is only in the customer
  store.** Its CRL was dropped as "not verified". Two CA certificates of
  the same name (a renewed CA) no longer get in each other's way.
- **OCSP: a root that is only in a trust store is found** (was "unknown"
  when the CA cache did not hold it).
- **Generate CSR: clear messages** for a key that cannot be read (wrong or
  missing password, damaged key) and for a SAN entry that is not valid for
  its type. The entry used to be left out without a word.
- **The comment of an OpenSSH private key** is shown by *Decode key* and
  kept in a conversion; for an encrypted key that takes its passphrase.
- **Temp files of a request that ends in mid-step are removed** when the
  request ends. They used to stay until the reaper found them.
- **Cisco: a configuration without a certificate gets its own message.** So
  does a download the page cannot deliver (it was an empty file).
- **Container: `decode_cer-prime.container` mounts the customer store.** On
  SELinux hosts the units share the cache volume, the configuration and the
  customer store (label `z`), and `decode_cer-ctl.sh` passes valid volume
  options.
- **`diag_cache.pl`** looks in the CA cache directory by default.

### Changed

- **An empty `LOCAL_NETWORK` limits nothing internal.** Lookups, the live
  server check and the CRL priming reach private addresses; loopback,
  link-local, multicast and reserved ones stay refused. Set, the list
  limits as before; the CRL priming also fetches what a certificate of a
  trusted CA names.
- **Elliptic curves below 384 bits are "legacy"** in the ratings of SSH and
  OpenPGP keys (Ed25519, P-256, Curve25519). The advice is P-384 or RSA with
  3072 bits and more; the SSH cipher test no longer warns of P-384 and P-521.
- **CMS: at most `MAX_BLOCKS` embedded certificates are decoded** (default
  64), as in the Decode box. A warning names how many were left out;
  `MAX_BLOCKS = 0` lifts the limit for all inputs.
- **Container: OpenSSL 3.5.10** (was 3.5.9), with a security fix. The next
  `make container` compiles the new OpenSSL image once.
- **Tests: an "uninitialized value" warning fails the test file**, whether
  a test raises it or the tool does in a test run.
- **README reordered**: overview, the tools in the order of their tiles,
  the checks, setup, security, upgrading, reference. The feature list is an
  overview now; its details moved into the chapters.

> **Upgrade note.** Open to the Internet with an empty `LOCAL_NETWORK`: set
> it, or whoever may use the tool can make it contact internal hosts.
> `PRIVATE_NETWORK` with the private ranges restores the old limit. The
> assessment of a certificate can change, without a switch: no policy caution
> for a path in order, a caution for a validity period above the maximum, a
> warning for a weak RSASSA-PSS key, "legacy" for Ed25519 and P-256 keys. Run
> `prime_trust.pl` once, for the dates of retired CT logs. A script that
> fetches a download must send the token by POST. A reference file outside
> `trusted-ca.d` must belong to root. Container: install the new units and
> `decode_cer-ctl.sh`. Details: README, *Upgrading*.

## [1.4.10] - 2026-12-30

Fixes from an external code and documentation review, Java keystores without
Java, *List entries* for keystores, and failure messages that name their
cause.

### Security

- **A keystore costs one key derivation.** The store password is checked
  before any key is opened, and the import opens only the key that was asked
  for. A JCEKS with many costly key entries could keep a worker busy for
  hours.
- **`prime_trust.pl` keeps the trust files with root.** Run with `WEB_USER`
  it gave the trust bundles to the web user. Now only the CA cache is handed
  over, and trust files with a wrong owner are given back to root.
- **A POST that names no origin starts no lookups.** Without
  `Sec-Fetch-Site`, `Origin` and `Referer` a request is decoded, but CRL,
  OCSP and AIA lookups, the live check and cache writes are left out. A
  script sends `Origin`, or the installation sets
  `ALLOW_HEADERLESS_POST = 1`.
- **A trust store the web server user can write is not used.** Directory
  and files are checked; a red banner on every page names the store.
- **`https` lookups go to the address that was checked.** On the direct
  route the connection is pinned to that address.
- **Every `openssl` run has a time limit:** `EXEC_TIMEOUT`, default 30 s
  (reading a CRL 180 s, key generation and the DH check 60 s).
- **Key files that ask for extreme key-derivation cost are refused** before
  anything is derived: more than 2,000,000 iterations, with limits of their
  own for scrypt, PuTTY and JCEKS keys. The page explains the limit and
  gives the command that rewrites the file.
- **The PDF report token is sent by POST,** no longer in the URL.

### Added

- **Java KeyStore: List entries.** Shows the entries of a keystore without
  leaving the form, turns the alias field into a select box and says which
  password opens each key. Works without JavaScript as well.
- **Config keys `EXEC_TIMEOUT` and `ALLOW_HEADERLESS_POST`** (see
  *Security*).

### Fixed

- **A check that did not run is shown as "not checked",** with the reason,
  not as a signature that does not verify or an unauthorized OCSP response.
- **Failed lookups say why.** CRL and AIA results name each host and the
  cause: name not resolved, connection refused, timed out, HTTP status,
  proxy, time budget. After a CRL address that is not fetched, the next
  distribution point is tried. A PKCS#12 that cannot be read shows what
  `openssl` said.
- **CMS: the certificates of a message signed by key identifier are
  listed.** The certificate set of a SignedData is read by the tool itself.
- **CMS: AuthEnvelopedData and AuthenticatedData** had each other's name.
- **An issuer fetched via AIA completes the chain at once,** not only on
  the next request, and is marked *Fetched via AIA*.
- **The proxy / direct fallback works with LWP before 6.45.**
- **EC private keys are written with the named curve,** the form Java and
  other software read.
- **A JCEKS with secret-key entries can be read.** Such an entry is listed
  and left alone.
- **Keystore passwords with non-ASCII characters** open a keystore Java
  wrote, and the reverse.
- **Keystores for Java.** DSA keys are stored as PKCS#8. The key password
  of a JCEKS must be printable ASCII. A new keystore needs a password of 6
  characters; reading has no minimum.
- **An unusable `CONV_TMP` no longer ends the page.** The tool falls back
  to a private directory and shows a red banner.

### Changed

- **Java is no longer needed.** JKS and JCEKS are read and written by the
  tool itself, in memory. `KEYTOOL`, `JKS_ENGINE`, the container's
  `WITH_JAVA` and `jks_probe.pl` are gone. The tests run without Java:
  reference keystores are data, written by
  `tools/gen_reference_keystore.pl`.
- **Both notification mails start their subject with `[decode_cer]`.**
  `prime_trust.pl` now uses the prefix of `gen_ssh_audit_db.pl`.
- **Trust table.** A line under the heading says that it shows store
  membership, not the verdict on the certificate.
- **OpenPGP.** The ratings behind an assessment stand one per line, on the
  page and in the PDF report.
- **README.** New section *Private key handling*; the introduction points
  to *Scope and trust model*.

> **Upgrade note.** Native install: run `prime_trust.pl --run` once as root;
> it gives the trust files back to root. A trust store the web server user
> can write is left out of trust verification and named in a red banner;
> there is no config switch. A script that POSTs without an `Origin` header
> gets no lookups; `ALLOW_HEADERLESS_POST = 1` restores the old behaviour. An
> `openssl` run is stopped after `EXEC_TIMEOUT` seconds (default `30`), and a
> key file above the cost limits is refused, without a switch. `KEYTOOL` and
> `JKS_ENGINE` are ignored, the container build has no `WITH_JAVA`, and the
> subject of the reference-data mail changed. Details: README, *Upgrading*.

## [1.4.9] - 2026-12-28

Two new tiles, **JWT / JWS** and **OpenPGP keys & signatures**, more block types
in the Decode box (public keys, TRUSTED CERTIFICATE, DH / EC parameters, saved
OCSP responses), sample files to try them with, standard function headers and
top comments throughout the code, the right file name for the SSH cipher report
PDF, the printable CRL-priming and Cisco diagrams no longer swapped, and a
download countdown that no longer starts one second over its limit.

### Security
- **Requests that kept a CPU busy.** Text made of BEGIN lines or of blank lines
  could keep one request running for a very long time, because four places
  searched the input again from every BEGIN or line start, so the time grew
  with the square of the size (200 KB of blank lines in the Decode box ran for
  more than two minutes; a request may be 4 MiB). All are one forward pass now,
  and such a request of the maximum size takes about a second:
  - the Decode box, on blank lines (the check for a pasted OpenSSH key);
  - SSH Key-tools and SSH Cert-tools, on `---- BEGIN SSH2 PUBLIC KEY ----`
    lines and on thousands of small SSH2 blocks;
  - SSH Key-tools, and the PEM / PFX conversion of the Decode box, on
    `-----BEGIN ... PRIVATE KEY-----` lines: text larger than 32 KiB is no
    longer handed to the key loader (one key is far smaller);
  - the number of SSH keys and SSH certificates decoded per request is limited
    to `MAX_BLOCKS` (64), like the PEM blocks of the Decode box.
  Guarded by `t/112-input-scaling.t`.
- **Same-origin check also reads `Referer`.** The actions that make the server
  connect out or write state run only for a same-origin POST, judged by
  `Sec-Fetch-Site` or `Origin`. A browser from before 2020 sends neither with a
  form POST; such a request was accepted like a script's. Its `Referer` is now
  checked too, so a form on another site cannot start a live check from such a
  browser. A POST with none of the three headers (a script) still works.
- **Chain diagram labels are plain SVG text.** The diagram of "Analyze chain"
  is drawn with Mermaid's HTML labels switched off, as a second line of defence
  behind the label whitelist. The bundled Mermaid 12 reads that switch from a
  different configuration key, so node labels were drawn as HTML inside the
  SVG. Both keys are set now. No certificate name could reach that path: names
  are reduced to letters, digits, space and `. _ * @ -` before they enter the
  diagram, and Mermaid runs in strict mode.

### Added
- **JWT / JWS decoder** (`?tool=jwt`, after the JWK tile). Decodes JSON Web
  Tokens and JWS objects (RFC 7519 / RFC 7515): compact tokens, one per line (an
  `Authorization: Bearer` prefix is dropped), and the JSON serialization
  (flattened, or general with several signatures); a JWE shows its header only.
  Shows:
  - an **assessment** (VALID / EXPIRED / NOT YET VALID / FAILED / NOT CHECKED /
    UNSECURED);
  - the **header**: algorithm described and rated, `typ`, `cty`, `kid` (found or
    not in the keys given), `jku` / `x5u` (shown, never fetched), `x5c`, `crit`;
  - every **claim** with its meaning (registered, OpenID Connect, OAuth, Entra
    ID), the times as date and relative time, checked with 60 s of clock skew;
  - **signature verification** with CryptX for HS256/384/512, RS256/384/512,
    PS256/384/512, ES256/384/512, ES256K and EdDSA (Ed25519, Ed448), using a
    JWK / JWKS (picked by `kid`), a PEM public key, a certificate, or the
    token's own `x5c` / `jwk` (flagged as proving nothing by itself). HMAC
    tokens are checked with a secret field offered **over HTTPS only**; the
    secret is never shown or stored. Private and symmetric JWKs and PEM private
    keys are refused in the key field;
  - **security notes**: `alg: none` (also in another spelling such as `None`),
    no `exp`, a time claim that is not a NumericDate, a lifetime over 24 hours,
    expired or not yet valid, an HMAC secret shorter than the hash, an RSA key
    below 2048 bits, a token `alg` that differs from the key's `alg`, `jku` /
    `x5u`, a `crit` list, a key taken from the token.
  A token is untrusted input: header and claim values are shown as escaped text
  whatever their JSON type, time claims are read only as numbers in range, at
  most 20 tokens and `MAX_BLOCKS` `x5c` certificates are processed per request,
  and the secret is limited to 256 characters. An `x5c` chain is decoded and
  trust-checked like a pasted certificate. Nothing is fetched or stored, and
  there is no PDF report (a valid token is a bearer credential). Pasting a JWT
  into the Decode box points to the tile. Tests: `t/110-jwt.t` with tokens made
  by the Node `jose` library (`t/data/jwt/`).
- **OpenPGP keys & signatures** (`?tool=pgp`, after the JWT tile). Reads an
  OpenPGP / GnuPG public key, pasted as ASCII armour or uploaded armoured or
  binary (`.asc`, `.gpg`, `.pgp`, `.key`); several keys per input (up to 50,
  see `PGP_MAX_KEY_COUNT`).
  Key versions 4 (RFC 4880) and 6 (RFC 9580); v3 and v5 keys are shown as well.
  Written in Perl with CryptX: no `gpg` is needed, so it also works where only
  GnuPG 1.4 is installed. Shows:
  - an **overall assessment** (GOOD / LEGACY / WEAK / EXPIRED / REVOKED / NOT
    VALID) with the ratings behind it;
  - the **primary key**: algorithm and size (RSA, DSA, ElGamal, ECDSA / ECDH on
    the NIST and brainpool curves, EdDSA, Ed25519 / Ed448, X25519 / X448),
    rating, fingerprint (v4 SHA-1, v6 SHA-256) with copy button, long key ID,
    creation, expiry, status and usage (inferred from the algorithm when the key
    has no key-flags subpacket);
  - **user IDs**, **subkeys** (with binding signature and, for signing subkeys,
    the back-signature), **preferences** (ciphers, hashes, compression, AEAD,
    features) and **certifications by other keys** (listed, not verified);
  - grouped **security notes** with affected items, solution and references
    (small RSA / DSA keys, SHA-1 or MD5 self-signatures, signatures that do not
    verify, missing back-signature, cipher preferences without AES, legacy
    DSA / ElGamal, obsolete v3 keys, no expiry / key flags / features);
  - the **packet structure**, always shown.
  Every self-signature (direct key, user-ID certification, subkey binding,
  back-signature, revocations) is verified with the primary key (RSA, DSA,
  ECDSA, EdDSA, Ed25519, Ed448); bindings and revocations count only when they
  verify, and an unknown critical subpacket invalidates a signature. Secret-key
  blocks are refused without being processed or stored.
  **Signature verification:** a detached signature (`.asc` armoured or `.sig`
  binary, with the signed file, which is hashed and never stored) or a
  cleartext-signed message (`SHA256SUMS.asc`, `InRelease`; dash-escaping and
  trailing spaces handled as RFC 9580 defines) is verified against the keys
  given: v4 and v6, binary and text mode (hashed with CR LF, so line endings do
  not matter). The signer is found by issuer fingerprint or key ID; the key must
  have been able to sign at that time (Sign flag, subkey binding and
  back-signature, not expired, not revoked, with a key retired or superseded
  later still valid for older signatures; for a subkey the primary key must not
  have expired either). Verdicts VALID / FAILED / NOT VALID / EXPIRED / WEAK
  (SHA-1, MD5, RIPEMD-160, or a signing key below 112-bit security) / NOT
  CHECKED, with the signed data and security notes; inline-signed and encrypted
  messages are named and refused. The verifier rules of RFC 9580 are applied,
  to these signatures and to the keys' self-signatures: a cleartext message
  with a header line other than `Hash:` before the text is not validated
  (section 7.1; such a line is not covered by the signature), a signature whose
  version does not fit the key (5.2.5), one without a hashed creation time
  (5.2.3.11) and one with a hash shorter than the key requires (5.2.3.2 to
  5.2.3.5) are refused. At most 20 signatures are checked per request. Optional
  **PDF report** of keys and signatures (`openpgp-report-<key-id>.pdf`), with
  its Export PDF button at the end of the result like the other tools. Pasting
  an OpenPGP key into the Decode box points to the tile. Tests:
  `t/108-openpgp.t` with public-key fixtures under `t/data/openpgp/` and
  signatures made by GnuPG and OpenPGP.js under `t/data/openpgp/sig/`.
- **Decode box: public keys.** `PUBLIC KEY` (SPKI) and `RSA PUBLIC KEY` (PKCS#1)
  blocks, pasted or uploaded as PEM or DER: RSA, RSA-PSS, EC (named, explicit or
  implicit curve), DSA, Ed25519, Ed448, X25519, X448, DH. Shows type, size,
  curve, public values, SPKI SHA-256 and pin, with warnings for small RSA / DSA
  keys, an invalid RSA exponent, DSA itself, explicit or small curves, and a key
  whose length does not fit its type.
- **Decode box: TRUSTED CERTIFICATE.** OpenSSL's certificate-with-trust-settings
  form is decoded like a certificate, plus its trusted and rejected uses, alias
  and key ID, marked as understood by OpenSSL only.
- **Decode box: DH, X9.42 DH and EC parameters.** Prime size, generator and
  known group (RFC 7919 ffdhe, RFC 3526 / RFC 2409 MODP, RFC 5114), a safe-prime
  check for an unknown prime, the X9.42 subgroup order, the generator, the named
  curve or the explicit curve parameters; warnings for groups below 2048 bits
  (broken up to 768 bits, Logjam up to 1024), primes that are not safe, the
  RFC 5114 groups and explicit curves. The arithmetic is limited to primes of up
  to 16384 bits; a larger one is shown with its size only.
- **Decode box: saved OCSP responses** (`OCSP RESPONSE` PEM or DER, e.g. from
  `openssl ocsp -respout`). Shows the response status, responder, producedAt,
  each certificate's status (good / revoked with reason / unknown), this and
  next update with freshness, and the nonce; matches each entry to the
  certificates in the input and verifies the signature as RFC 6960 (section
  4.2.2.2) asks: against the issuing CA (the certificate whose key and name hash
  to the CertID), or an authorised delegated responder carried in the response
  or given in the input (OCSPSigning EKU, valid when the response was produced,
  issued by that CA). The CA must have signed the certificate the response is
  about, so a response from a CA of the same name with another key is NOT
  AUTHORISED, and a CA certificate that only the response supplies is no anchor
  on its own. A SHA-1 signature is flagged; a response for many certificates
  shows its first 100 entries.
- **Decode box: Ed25519, Ed448, X25519 and X448 private keys** in PKCS#8 (over
  HTTPS only, public values only, like the other private keys).
- **Binary DER recognition.** An uploaded DER OCSP response, public key or
  DH / EC parameter file is recognised in Perl and decoded like its PEM form.
- **Key / request matcher** also compares public keys with certificates, private
  keys and CSRs.
- **`ENABLE_OPENPGP`** and **`ENABLE_JWT`** config keys (default `1`) to hide
  the two new tiles; in the sample config, the container config, the
  `configure.sh` prompts (offered as `1` when an older config has no such
  line), the `podman kube play` ConfigMap and `CONTAINER.install.md`.
- **Configuration viewer: request size limits.** `?config` has a second table
  with the two limits on the request body that are not config keys:
  `$CGI::POST_MAX` (CGI.pm's variable, which the tool sets from `MAX_POST`) and
  Apache's `LimitRequestBody`. Apache's value is read under mod_perl and marked
  when it is below `MAX_POST`; under plain CGI the web server does not pass it
  on and the row says so.
- **`PGP_MAX_KEY_COUNT`** config key: the number of OpenPGP keys read from one
  request, default `50`, range 1 to 250 (a value below 1 is treated as 1, a
  value above 250 as 250). In the same five places; `configure.sh` refuses an
  answer that is not a number from 1 to 250. The packets read from one input
  (400 for each key, at least 2000) and the self-signatures checked in one
  request (20 for each key, at least 1000; the rest are listed as not checked)
  follow from it, so a keyring whose keys carry many certifications is shown up
  to the key limit.
- **Sample files** in `test-cert/`: throwaway public keys, a TRUSTED
  CERTIFICATE, DH and EC parameters and OCSP responses (CA-signed, delegated
  responder, revoked, damaged, look-alike CA) for the Decode box, tokens and a
  JWKS for the JWT / JWS decoder, and OpenPGP keys with detached and cleartext
  signatures, with the expected results in `test-cert/README.md` (also rendered
  as `README.html` and plain-text `README`).
  Tests for the Decode-box additions: `t/109-decode-additions.t` (fixtures in
  `t/data/decode/`).
- **Printable A3 diagrams** `help/12-openpgp-key-decode.a3.pdf`,
  `help/13-jwt-jws-decode.a3.pdf` and `help/14-openpgp-signature-verify.a3.pdf`;
  the input-pipeline diagram (`help/01-input-pipeline.a3.pdf`) shows the new
  block types.
- **Glossary:** twenty new terms (ASCII armour, back-signature, bearer token,
  claim, cleartext signature, detached signature, DH / DHE, ElGamal,
  fingerprint, GnuPG, JWE, JWS, key ID, MDC, OpenPGP, safe prime,
  self-signature, subkey, TRUSTED CERTIFICATE, user ID); the JWT entry is
  updated.
- **`render-doc.pl`: line breaks.** A `<br>` (or `<br/>`) in running text or
  in a table cell is a line break in the HTML rendering; in the plain-text
  rendering it starts a new line under the value in the record form of a wide
  table and is a blank elsewhere. A `<br>` inside a code span stays text. The
  README config table uses it for the `$VALIDITY_PERIODE` default, one schedule
  entry per line. Test: `t/117-render-doc-linebreak.t`.

### Fixed
- **HTML documents lost part of their intro.** `render-doc.pl` put the title
  and the first paragraph into the page header and left out everything else
  that stood before the first `##` heading; only the plain-text rendering had
  it. Missing from the pages were, among others, the "These specifics are a
  snapshot" note and the first code block of the SLES install guide, the Scope
  note of `Features`, and "nothing here is wired up yet" in
  `CONTAINER.publish`. The rest of the intro is now rendered at the top of the
  content, ahead of the numbered sections. A one-line `Author:` paragraph (the
  footer has it) and a rule that only closes the intro are not repeated.
  `t/115-render-doc-intro.t` covers it.
- **`File does not exist: .../favicon.ico` in the Apache error log.** The
  tool's pages and the help pages carry their icon inline, but a browser asks
  for `/favicon.ico` for anything else on the host: a PDF it displays (the A3
  diagram PDFs), an Apache error page. The package now ships `favicon.ico` (the
  lock logo, 16 to 64 pixels) for the top of the DocumentRoot; the container
  image installs it, and the README install step names it.
- **Wait overlay announced CRL / OCSP / AIA lookups on tools that make none.**
  The overlay over a page that is loading had one fixed text. It now depends on
  the tool: the SSH key, SSH certificate and CSR tools say that the input is
  processed on the server and nothing is looked up on the network, and the SSH
  audit names the one connection it makes. The tools that check a certificate
  chain keep the text about revocation and issuer lookups. Test:
  `t/44-ui.t`.
- **"Browser distrust" warning under a table that says TRUSTED.** A store that
  trusts nothing in the input (for example a customer store without the chain's
  root) still follows the input and the CA cache as far as they go. When that
  walk ended at a legacy root, as with a served chain that holds the
  cross-certificate from a new Sectigo root to USERTrust RSA, the trust section
  showed "distrusted in Chrome" and the multi-purpose advisory although every
  browser store ended at its own self-signed root and read TRUSTED. The
  warnings are now taken from the stores that trust the certificate. If none of
  their paths touches the legacy root, an amber caution explains it in four
  points: the chain as supplied, what a browser does (it ends at its own root
  and ignores the cross-certificate and what is above it), who uses the
  supplied chain and which verdict applies there, and what to do. A store whose
  own path runs through the legacy root is
  reported as before (DISTRUSTED, with the red warning).
- **mod_perl: warning in the error log.** Each Apache child wrote
  `Variable "@SSH_AUDIT_BLOCK" will not stay shared` when it compiled the
  script: the list of address ranges the SSH cipher test never connects to was
  a file-scoped `my` variable used by a sub. It is an `our` variable now. The
  list is constant, so the block stayed in force on every request; only the
  warning is gone. `t/113-modperl-closure.t` compiles the script the way
  ModPerl::Registry does and fails on any such warning.
- **Chain diagram: filled wedge on curved edges.** When two certificates had
  the same issuer, the two edges to it are curved and each was drawn with a
  light-green filled area. The node class of root certificates was named
  `root`, a name Mermaid uses for the diagram as a whole, so its colours also
  applied to edges and to intermediate CAs. The class has its own name now and
  the green of CA certificates and edges is set explicitly; the diagram looks
  as before, without the wedges.
- **PDF report file name.** A report that brings its own download name (the SSH
  cipher test report) was served as `cert-report-<host>.pdf` because the name
  was not kept with the stored report; it is now `ssh-cipher-report-<host>.pdf`
  as intended.
- **Download countdown could start at 10:01.** A new bundle file's time stamp
  can be one second ahead of the clock (the kernel stamps files from a finer
  clock than `time()` reads), so the remaining time came out one second over
  the limit. It is now capped at `CONV_BUNDLE_TTL`. This was also the cause of
  a rare failure of `t/102-csr-key-after-mail.t`, which now prints the bundle's
  time stamp, the clock and the token when that check fails.
- **Duplicate "New query" button.** The error pages of the PKCS#12 / PFX and
  Java KeyStore tools (plain HTTP, missing module, empty upload) printed a
  "New query" button of their own above the footer row, which has one already;
  the extra one also led to the tile picker instead of the tool. Result and
  error pages now take both buttons from the shared helpers only: "New query"
  and "Tools" at the top, and again at the bottom.
- **Printable diagrams 10 and 11 were swapped.** `help/10-crl-priming.a3.pdf`
  held the Cisco extraction diagram and `help/11-cisco-extraction.a3.pdf` the
  CRL priming one, because `tools/gen-help-pdf.sh` listed the two out of
  document order. The list now follows the README and the PDFs are regenerated.
- **A revoked issuing CA did not lower the overall assessment.** The
  revocation input of the *Overall assessment* was the leaf alone: a leaf that
  is not revoked under an intermediate CA that its root has revoked showed the
  CA as REVOKED in its own box and red in the chain diagram, but could still
  read VALID. When a revocation check ran, the CA certificates between the leaf
  and each store's anchor are now judged from the same sources (CRL, and OCSP
  when it was requested; the anchor itself is not asked). A verified *revoked*
  reads *issuing CA REVOKED* and NOT VALID, with a red note under the trust
  table that names the CA and the source, also in the PDF report. If only some
  stores use a path through the revoked CA (a revoked cross-certificate that a
  browser with the newer root never uses), it is a caution and the note names
  those stores. The rows of the trust table stay membership results. Tests:
  `t/14-trust-table.t`, `t/90-identity-purpose.t`.
- **Live check: the Cipher row mixed two handshakes.** With "Show offered
  groups & signature algorithms" the row joined the cipher name of the first
  handshake with the wire code and IANA name of the second one, without
  checking that both had negotiated the same suite. Against a pool that
  answers differently per connection it could read
  `ECDHE-RSA-AES256-GCM-SHA384 (0xC02F, ...AES_128_GCM_SHA256)`. Code and IANA
  name are now joined to the row only when they belong to the cipher of the
  first handshake (the code is mapped to its name by a local
  `openssl ciphers -V` listing). Otherwise the row keeps the first handshake's
  name alone and an amber **Second handshake** row names the other suite. A
  key-exchange group that only the second handshake gave is marked as such.
  Test: `t/40-sclient-trace.t`.
- **Legend under the trust table named three of the path checks.** It listed
  name constraints, path length and CA capability, although the panel below it
  also shows critical extensions and Extended Key Usage nesting, and EKU
  nesting rejects a path by default. The legend now names all of them, says
  that the certificate-policy tree is not processed (the panel only reports the
  policies), and explains the EXPIRED / NOT YET VALID rows.
- **README corrections** from a review of the manual against the code:
  - *Forward proxy and the local network* still described the "Disable proxy"
    checkbox that 1.2.6 replaced; it now documents the three-way **Proxy**
    choice (Auto / Force direct / Force proxy), the retry of a revocation fetch
    on the other route, and that the SSRF guard applies on both routes;
  - the trust table has four verdicts, not three, and the feature summary now
    mentions the EXPIRED / NOT YET VALID rows;
  - the path validation panel lists five or six checks, not three, and the
    scope section names EKU nesting and the strict critical-extension switch
    as causes of REJECTED;
  - the order in which CRL and OCSP results are combined is spelled out
    (a verified *revoked* wins, then a verified *good*; stale or unverified
    answers never count as *good*);
  - TRUSTED is one store's result for the chain, not the assessment of the
    certificate;
  - the list of outbound connections includes the SSH cipher test, the CSR
    e-mail and the SSH ratings refresh, and says that path building itself is
    offline;
  - the validity schedule is given in full (1185, 825, 398, 200, 100, 47
    days) and as limits by issue date;
  - the live-check section says exactly what is read from which of the two
    connections.

### Changed
- **Key / request match shows its evidence.** A match lists the SPKI pin
  (base64 of the SHA-256 of the public key) that the two objects share. The
  private-key and request boxes now show *SPKI pin (pin-sha256)* like the
  certificate and public-key boxes, the PFX summary shows it in *Key matches
  certificate*, and the section prints the `openssl` commands that give the pin
  of a certificate and of a key. In the PDF report the match table has a column
  for the pin and each key lists its pin.
- **Cross-certificates: where the browsers really end the chain.** A bundle
  with a cross-certificate (name and key of a new root, issued by an older one)
  leads on to the older root, but a browser that has the new root ends there.
  Each row of the trust table now says where that store ends ("chain ends at
  this store's own root ...; cross-certificate #3 in the input and the chain
  above it are ignored"). The chain diagram draws the stores' own root beside
  the cross-certificate, labels the cross-certificate as such, shows the way up
  from it dashed ("only for clients without the root"), and the text chain
  lists the chain as supplied and the path browsers use.
- **PDF report: notes of the trust table.** The report now carries the notes
  the page shows under the trust table (chain validity, browser distrust,
  cross-sign fork, the cross-certificate caution), so a DISTRUSTED row is
  explained there too, and its trust table has a "Chain ends at" column.
- **Function headers.** Every function of `decode_cer.mpl` and of the helper
  scripts (`prime_trust.pl`, `render-doc.pl`, `tools/gen_ssh_audit_db.pl`,
  `diag_cache.pl`, `imageconvert.pl`, `jks_probe.pl`, `Makefile.PL`) carries a
  standard header box directly in front of its definition:
  `# function name: <name>()`, a blank line, then what the function does,
  every line ending with `#` in column 80. Descriptions that had ended up
  in front of the wrong function were moved to the function they describe.
  Enforced by `t/106-function-headers.t`. Comment-only.
- **Top comment.** The helper scripts (`prime_trust.pl`, `render-doc.pl`,
  `tools/gen_ssh_audit_db.pl`, `diag_cache.pl`, `imageconvert.pl`,
  `jks_probe.pl`, `crl_proxy_test.pl`, `Makefile.PL`) open with the same header
  box as `decode_cer.mpl`: Author, e-mail, File, Purpose, CHANGELOG pointer,
  copyright and the full GPLv3 notice (several carried only a one-line licence
  remark). Each script's description follows below the box unchanged. The
  licence text of `decode_cer.mpl` is re-wrapped so that no line runs into the
  closing `#`. Enforced by `t/107-top-comment.t`.
- **`decode_cer-kube.yaml`** lists every tool gate in its ConfigMap
  (`ENABLE_ONLINE_CHECK`, `ENABLE_AIA_FETCH`, `ENABLE_SSH_KEY`,
  `SSH_AUDIT_ENABLE` with `SSH_AUDIT_DB`, `ENABLE_OPENPGP`, `ENABLE_JWT`,
  `ALLOW_CSR_MAIL`) with the application defaults, so each tile can be switched
  there; a commented `SSH_AUDIT_SCHEDULE` env entry goes with the SSH cipher
  test.
- **Tile order.** The tiles are grouped by kind: X.509 files (Decode, Generate
  CSR, PKCS#12 / PFX, Java KeyStore, CMS / PKCS#7, Cisco config), other key and
  token formats (JWK / JWKS, JWT / JWS, OpenPGP, SSH Key-tools, SSH Cert-tools),
  live checks (Check a live server, SSH cipher test) and reference (Trust Store
  Viewer, Cached CA Viewer, Reference data, Glossary). Before, the live TLS
  check sat between the file tools, the SSH cipher test between the two SSH key
  tools, and the two viewers between the file tools and JWK.
- **One answer pattern for every tool.** A submission that cannot be run shows
  the tool's form again with a banner, "← Tools" at the top and no "New query"
  (the form is on the page): a yellow "No input was provided" banner for an
  empty submission, a red one naming the problem for input that was refused.
  The SSH Key-tools, SSH Cert-tools and the SSH cipher test used an error page
  with a "Back to ..." button instead, and the live-server check mixed a result
  header with the form. A tool that cannot run on this server (switched off, a
  module or HTTPS missing) shows a red banner without a form. Result pages keep
  "New query" and "← Tools" at the top and at the bottom; the SSH cipher test
  and the live-server check are result pages only once the input is accepted
  (for the live check: once the server answered). Covered end to end by
  `t/111-answer-pattern.t`; the tile order by `t/43-tiles.t`.
- **Decode form.** The label, the placeholder and the tile text name the new
  block types; the file picker also offers `.pub`, `.ocsp`, `.ors` and `.resp`.
  The hint for a pasted OpenSSH key now points to the SSH Key-tools tile (when
  it is available), like the hints for OpenPGP keys, JWTs and JWKs.
- **Dead code removed:** the unused `$why` in `_ssh_decode_meta` and the CSS
  rules `.btn-gray` and `.conv-group`, which no markup used.
- **Features.md** has its own sections for SSH Key-tools, the SSH cipher test
  and SSH Cert-tools; the tools table carries one-line summaries.
- **Test helper.** `grab('%NAME')` in `t/testlib.pl` matches a one-line
  `our %NAME = ( ... );` table before trying the multi-line form, which would
  run on to the next table.

## [1.4.8] - 2026-12-26

Fixes from a focused security and standards-conformity review (SSRF/CSRF
surface, certificate parsing against RFC 5280/X.690, and the service-identity
rules), grouped security notes for the live TLS check and the SSH cipher test, a
PDF report for the SSH cipher test, and a pre-release pass over logic, user
interface and documentation.

### Security
- **SSH cipher test is now gated like the other outbound actions.** The probe
  makes the server open an SSH connection to a caller-named host; it now runs
  only for a same-origin POST (`$REQ_WRITE_OK`), exactly like the online
  certificate check and the CRL/OCSP/AIA fetches. A cross-site request can no
  longer drive an intranet browser into scanning internal hosts. (Only reachable
  with `SSH_AUDIT_ENABLE=1`.)
- **CSR e-mail: the From address is held to the recipient allow-list.** The From
  is always Cc'd, so it is itself a recipient. With `CSR_MAIL_RECIPIENTS` set and
  no `CSR_MAIL_SENDER_DOMAINS`, a free-form From that is not an allowed recipient
  is now rejected, closing a path that could deliver attacker-chosen mail to an
  outside address via the Cc. Sender-domain mode is unaffected. (Only reachable
  with `ALLOW_CSR_MAIL=1`.)
- **Hardened sample TLS configuration.** The sample Apache vhosts and the
  container vhost now offer forward-secret AEAD suites only (dropping the non-FS
  and CBC suites the looser `AESGCM:HIGH` list allowed), disable session tickets
  (Apache 2.4 sample and container vhost),
  and set `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Opener-Policy` and `X-Frame-Options` via `Header always set` so
  the static assets (css/js/fonts/help) and error responses carry them too. The
  app's own CSP gains `form-action 'self'`.
- **Help pages make no third-party request.** The rendered help/README pages now
  self-host the IBM Plex web fonts shipped under `fonts/` (the same files the app
  uses) instead of loading them from Google Fonts, so viewing the documentation
  no longer discloses the reader's IP to a third party.

### Changed
- **Service-identity now follows current browser behaviour (RFC 9525).** A host
  matches a certificate only through a `dNSName` or `iPAddress` SAN. The subject
  Common Name is **no longer a positive match** - browsers have ignored it for
  host verification since ~2017. When there is no SAN match the tool still
  reports whether the CN *would* have matched, but as a reference line, not a
  match, and the Overall assessment's Identity dimension reads *does NOT match*.
  This also means a CA constrained by nameConstraints can no longer be bypassed
  by putting the host in the CN (the CN was previously accepted as identity).
  The **Strict identity** option of the decoder is relabelled accordingly: it no
  longer selects SAN-only matching (that is always on), it only hides the
  Common-Name reference line.

### Fixed
- **Overall assessment no longer reads "all checks passed" when a caution is
  shown.** An RFC 5280 path-validation caution (e.g. an unprocessed critical
  extension, which `STRICT_CRITICAL_EXT=0` does not reject) and any leaf Security
  warning (SHA-1/MD5 signature, weak key, no SAN, hygiene lint) now pull the
  aggregate to *VALID WITH CAUTIONS*. A genuine failure (expired, revoked,
  rejected path) still reads *NOT VALID*.
- **A certificate whose issuer is present but whose signature does not verify is
  reported as a signature failure,** not as an "internal/unknown root". The
  Overall assessment reads *NOT VALID - signature does NOT verify against the
  provided issuer*, and the chain text marks the unverified edge, instead of
  showing the chain as complete.
- **Inner/outer signatureAlgorithm mismatch is flagged** (RFC 5280 4.1.1.2 /
  4.1.2.3): a certificate whose `tbsCertificate.signature` differs from the outer
  `signatureAlgorithm` is malformed or altered, and now raises a Security warning.
- **Duplicate X.509v3 extension is rejected.** RFC 5280 forbids more than one
  instance of an extension; such a certificate is now reported as malformed
  (fail closed) rather than silently using the first instance.
- **Structural conformity lints** surfaced as Security warnings: a v1 certificate
  that carries extensions, an unknown version, a non-positive serial number, and
  an empty subject with no critical SAN.
- **Validity dates are parsed from the DER** with correct RFC 5280 semantics,
  independent of the ASN.1 library's time decoding. UTCTime two-digit years now
  pivot correctly (00-49 → 20xx, 50-99 → 19xx) and GeneralizedTime keeps its
  four-digit year, so a certificate valid until, say, 1965 or 2900 is no longer
  mis-dated (one such case was previously read as expired).
- **Deep-chain performance.** The issuer search memoises each pool certificate's
  decoded Subject/SKI per request instead of re-decoding it for every node of the
  chain; a pathological 20-level chain that took ~18 s now takes ~2 s. No
  behaviour change (the depth cap and node budget are unchanged).
- **Wildcard-scope advisory.** A leftmost-label wildcard SAN sitting directly on
  a registry suffix (`*.com`, `*.co.uk`, …) now gets an advisory note, because it
  would match every host under that suffix if it is an official TLD/ccTLD. The
  note is informational and does not change the verdict (the public-suffix list
  cannot be checked offline).
- **Cipher classification of anonymous, NULL and RC4 suites.** An anonymous
  suite (`ADH-*`, `AECDH-*`, `*_anon_*`) was counted as lacking forward secrecy
  although its key exchange is ephemeral; it is now reported as anonymous only.
  A NULL or RC4 suite no longer carries the *CBC, not AEAD* reason, which applies
  to block ciphers in CBC mode only. This affects the per-suite reasons, the
  *forward secrecy: N of M* count and the grouped security notes.
- **Cipher enumeration lists all suites, and an incomplete list is marked.** The
  probe stopped after 48 suites per protocol, fewer than a server with everything
  enabled accepts for TLS 1.2, and it ended silently there and when the request
  time budget was used up. So a long list looked complete and a protocol that was
  never probed looked like one the server declined. The per-protocol guard is now
  128, above what an OpenSSL build can offer, so only the time budget limits the
  scan. When that happens the affected protocol carries a note ("list may be
  incomplete") and a protocol the budget no longer covered is shown as *not
  checked*, in the HTML result and in the PDF report. A server with very many
  suites enabled takes correspondingly longer to scan.
- **`make container_test` runs the container-config lint.** `t/50-container-config.t`
  was skipped wherever `podman` is not in `PATH`, which includes the image the
  suite runs in. It is now skipped on non-Linux platforms only (AIX: the
  generated Makefile has no container targets) and runs on Linux whenever the
  container files are in the tree.
- **CSR e-mail: the summary shows the SAN values.** The *SAN* row of the request
  summary in the message listed the name types only; it now lists the names
  (`DNS:www.acme.com`, ...), as the result page does.
- **Forms post to a fixed URL.** Every form now names the script as its action.
  CGI.pm otherwise derives the action from the request and, where the server
  does not pass `REQUEST_URI`, writes all posted fields into the action URL.

### Added
- **Online check: grouped TLS/SSL "Security notes".** Beside the per-suite
  Mozilla rating, the protocol/cipher enumeration now groups the weaknesses it
  found and explains each one - why it is weak or legacy, which offered protocols
  or cipher suites are affected, how to fix it, and a reference - in the same
  advisory style as the SSH cipher test. It covers cipher weaknesses (no forward
  secrecy, CBC, SHA-1/MD5 MAC, 3DES, single-DES, RC4, export, NULL, anonymous),
  deprecated protocols (TLS 1.0/1.1 per RFC 8996, SSLv3/POODLE) and the leaf
  certificate's own signature or key (SHA-1/MD5 signature, sub-2048-bit RSA). The
  notes are advisory only - they never change the trust verdict - and appear in
  both the HTML result and the online-check PDF report. The ratings stay
  data-driven (Mozilla policy JSON); only the explanations live in code, and a
  test keeps every detectable weakness tied to exactly one description. The SSH
  and TLS notes share one renderer. In the PDF report the notes precede the
  per-protocol cipher lists, as on the page.
- **Reference data: SSH algorithm ratings.** The Reference data page now lists
  the SSH ratings table (`ssh_audit_db.txt`) beside the `prime_trust.pl`
  datasets, with status, age and the tools it feeds (SSH cipher test, SSH
  Cert-tools). The age is the time of the last `gen_ssh_audit_db.pl` fetch, read
  from the table's `# generated:` header, not the file date (the table also
  ships in the tarball and the image). It counts as current for 31 days. The
  page states when the table was generated and from which source and links to
  the rating list. A refreshed table is now picked up on the next request under
  mod_perl too; it used to stay cached until the Apache child was recycled.
- **SSH cipher test: PDF report.** A "Generate PDF report" option (shown when
  PDF::API2 is installed, like the certificate report) produces a formatted PDF
  of the scan - target, banner, SSH versions, host key, the rated algorithm
  tables with their tier colours, and the grouped security notes with references
  - served through the same tokenised download flow as the certificate report.
- **SSH cipher test: grouped security advisories.** Beside the per-algorithm
  good/legacy/weak rating, the result now groups the server's offered algorithms
  by the weakness they share - NIST P-curves, SHA-1, Triple-DES, CBC-mode
  ciphers, RC4/arcfour, MD5 MACs, encrypt-and-MAC MACs and the 1024-bit
  Diffie-Hellman group - each with a short description, the affected offered
  algorithms, a remediation and references (ssh-audit style). The advisories are
  informational and do not change the overall result, which stays driven by the
  per-algorithm tiers.
- **Glossary expansion.** The Glossary tile (and the README glossary it mirrors)
  now covers the SSH tooling and the terms introduced in 1.4.7, which were
  previously undefined: **FIDO**, **SSH**, **OpenSSH**, **PPK / PuTTY**, **KEX**,
  **MAC**, **HMAC**, **KDF**, **DSA**, **ECDH**, **Ed25519 / Ed448**, **AES**,
  **GCM**, **BER**, **IDNA** and **OCSP stapling**.

### Fixed (presentation)
- **"Check a live server": the submit button is now "Run live test".** It was
  labelled *Fetch certificate*, which undersold what the form does (trust
  validation, CRL/OCSP, AIA, protocol/cipher enumeration and rating, offered
  groups, PDF report). The submit spinner text was updated to match ("Running
  live test...").
- **CSR generator: the new private key stays downloadable after the request is
  e-mailed.** Composing/sending the e-mail used to navigate away from the
  generated-CSR result page, and because that page is a no-store POST, the
  browser's Back landed on *Document Expired* — the freshly generated key could
  no longer be downloaded. The key's download panel is now re-shown on every step
  of the e-mail flow (compose → preview → send result), and a **"← Back to the
  generated CSR"** button re-renders the full result page (request, decoded
  summary, composer and key download) from the carried request and key token. No
  key or CSR is regenerated and nothing is re-sent; the key itself never travels
  in the page or the e-mail — only the opaque server-side bundle token does, and
  it still expires after `CONV_BUNDLE_TTL`.
- **Download-TTL countdown shows the real time left, not a fresh 10:00 on every
  screen.** The key/PFX/SSH download panels previously seeded the countdown with
  the full `CONV_BUNDLE_TTL` each time they rendered, so moving to another screen
  (e.g. through the CSR e-mail flow or "back to the request") made the timer jump
  back to 10:00 while the server-side bundle was in fact still counting down from
  when it was generated. The countdown is now seeded from the bundle's actual
  remaining life (its on-disk age, which re-rendering never resets), so the timer
  and the server agree on the real deadline.
- **SAN internal-identifier warning wraps one identifier per line.** The
  "SAN contains internal or reserved identifiers …" Security warning (common on
  internal-CA certificates with many `DNS:` names) was a single run-on line that
  was hard to scan. Each `DNS:`/`IP:` entry now starts on its own line, in both
  the HTML view and the PDF report — the report's text wrapper now honours the
  hard line breaks the note carries instead of reflowing them into one block.
- **CMS "Signed content" preview.** The extracted payload — the *Content
  (source, escaped)* text and the hex view — now sits in an inset code box, so it
  reads as a distinct block instead of blending into the section's tinted
  background (the same treatment as the SSH public-key block).
- **One page header for every result page.** Each result or error page now
  starts with the tool's name as heading, followed by *New query* and *← Tools*;
  entry forms and viewers show *← Tools* and their section, without a second
  heading (the CMS and JWK forms had one). Result pages that had no heading or
  no navigation (SSH tools, CSR e-mail, download errors) follow the same rule.
  The tool names are the same on tile, heading and in the documentation:
  **Check a live server** and **Decode PEM / DER**.
- **Presentation moved from inline `style` attributes to the stylesheet.** The
  pages carry classes only (the CSR e-mail body keeps inline styles, because
  mail clients need them). Two rules that referred to undefined CSS variables,
  and so had no effect, now apply. `decode_cer.css` must be deployed together
  with the script, as with every release.
- **One button style.** A few buttons (*Run test*, *Generate CSR*, *New query*,
  *Export PDF*, the CSR e-mail steps) used a second class that only made the
  label semi-bold. All buttons now use the one `btn` style; the unused class is
  removed from the stylesheet.

> **Upgrade note.** The **service-identity check changed** to match browsers: a
> Common-Name-only certificate (no SAN) now reports *does NOT match* where it
> previously showed a legacy CN match. The **Overall assessment** is stricter
> about cautions (an unprocessed critical extension, a weak/SHA-1/MD5 leaf, or a
> SAN-less leaf now reads *VALID WITH CAUTIONS* rather than *all checks passed*),
> and a certificate with a present-but-unverifying issuer now reads *NOT VALID*.
> A **duplicate extension** is now a hard parse error. These are accuracy fixes,
> not toggles - there is no config switch. With **`ALLOW_CSR_MAIL=1`** and
> `CSR_MAIL_RECIPIENTS` set but no `CSR_MAIL_SENDER_DOMAINS`, a From address that
> is not itself an allowed recipient is now refused; set `CSR_MAIL_SENDER_DOMAINS`
> to allow requesters from your own domain(s). The sample vhosts changed their TLS
> suites and added security headers; review them before copying over a tuned
> deployment. No config key was added or changed.

## [1.4.7] - 2026-12-25

Fixes from a functional-completeness review of the 1.4.6 release and from a
security and consistency audit of the result.

### Security
- **Live-server check: server-controlled text could inject certificates and
  session facts.** The served chain and the session summary were read from the
  whole `openssl s_client` output, which also contains text the server controls
  (a stapled OCSP response with an embedded certificate, a PEM block inside a
  subject/issuer name, anything the server sends after the handshake). A hostile
  server could so add a certificate of its choosing to the chain the tool then
  decoded and trust-validated, or fake the reported cipher, protocol, ALPN and
  renegotiation lines. The chain is now taken from a first handshake that
  requests **neither** stapling nor the trace, and only from the delimited
  `Certificate chain` section of the genuine post-handshake summary; PEM armour
  must stand at the start of a line; every session field is line-anchored. The
  stapled response and the handshake trace come from a **second** connection and
  feed only their own panels. Present since 1.4.0.
- **A stapled OCSP response never counts as "not revoked".** `s_client` prints a
  stapled response but does not verify its signature, so the status in it is the
  server's own claim. It is shown, labelled *signature not verified*, with its
  binding (certID serial vs. the served leaf) and freshness (`thisUpdate` /
  `nextUpdate` / `producedAt`) checked — and those checks now **fail closed**
  when the serial or the window is missing. It can only **lower** the Overall
  assessment (a stapled *revoked* that is bound to the served leaf); a verified
  answer comes from the OCSP check, whose responder signature is validated.
- **Length limits from the standards are enforced on every name the tool
  accepts or reads.** Host names: 253 characters, 63 per label (RFC 1035 /
  RFC 1123) — checked *before* the IDNA conversion, which closes a quadratic-time
  path a 48 KB "host name" could drive for many seconds; e-mail addresses:
  64-character local part, 254 overall (RFC 5321); the legacy common-name
  fallback only for a CN within the X.520 bound of 64 (RFC 5280 App. A); SSH
  identification string 255 bytes and packet 35000 bytes (RFC 4253), algorithm
  names 64 printable characters (RFC 4251). The host-name field is bounded to
  32 names / 4096 bytes. An over-long name is reported as *not a valid host
  name* instead of being matched. Certificates are linted for a serial number
  over 20 octets, a common name over 64 characters and `dNSName` SANs outside the
  DNS limits.
- **SSH cipher test: a server that hangs up mid-probe no longer ends the
  request.** Writing to a connection the peer had already closed raised
  `SIGPIPE`, which under plain CGI cut the page off after the first buffer.
- **Request-scoped verdict stashes are reset per request** (mod_perl): the
  Overall-assessment inputs can no longer survive into a later request on pages
  that do not run a decode.

### Added
- **IDNA / punycode hostname matching.** The optional identity check now
  converts an internationalised (U-label) hostname to its A-label (`xn--…`)
  form before comparing it against the certificate's `dNSName` SANs, which
  RFC 5280 requires to be A-labels. Pure-Perl RFC 3492 encoder, no new
  dependency; UTF-8 octet input (as a CGI field arrives) is decoded first.
- **Combined "Overall assessment" verdict.** The trust-verification section now
  opens each leaf with a single aggregate verdict (VALID / VALID WITH CAUTIONS /
  NOT VALID) that folds together the chain-trust result and the leaf checks that
  actually ran — identity, purpose, revocation, CT policy and validity — so the
  separate panels no longer have to be reconciled by hand. Shown on the decode,
  PFX, JKS and live-server pages, and **in the PDF report** (a dedicated Overall
  assessment section, kept together on one page; the report's cover badge
  mirrors it). A root that every store knowing it has **distrusted** reads
  **NOT VALID**; a chain that reaches no store at all (an internal CA) stays a
  caution. Display only.
- **Stapled-OCSP consistency checks (online check).** For a handshake-stapled
  OCSP response the panel shows whether its certID serial matches the served
  leaf and whether its validity window is current, next to the status. See
  *Security* for what the staple does and does not prove.
- **SSH cipher test: an "unrated" tier.** An algorithm the ratings table does
  not know is shown as *unrated* and counted in the result line instead of being
  presented as good; the negotiation markers `ext-info-*` and `kex-strict-*` are
  shown as such. Neither moves the roll-up. A list is shown up to 200 names.

### Fixed
- **Purpose verdict is now chain-aware.** The "Suitable for …" check computes the
  EKU set that survives the leaf's issuer chain (an intermediate whose EKU omits
  a purpose removes it, per the Microsoft/CA-Browser-Forum nesting rule) instead
  of testing the leaf's own EKU twice, so a purpose an intermediate excludes is
  caught here and not only in the path-validation panel. The chain is built from
  the submitted certificates, so this also holds with the CA cache switched off.
- **CT policy completeness.** When a qualifying SCT's log carries no operator
  metadata (so operator diversity cannot be proven), the CT policy verdict now
  degrades to *indeterminate* instead of silently reporting non-compliant.
- **Rendered-doc favicon.** The generated help pages (`render-doc.pl` output:
  `README.html`, `CHANGELOG.html`, …) now carry the same inline data-URI icon as
  the app, so browsers stop probing `/favicon.ico` — which logged a 404 per view
  with the help page as referer. Self-contained; no asset to deploy.
- **Revocation verdict accuracy (CRL + OCSP).** The Overall assessment's
  revocation dimension now folds **both** the CRL and the live OCSP result: a
  good OCSP answer is no longer hidden behind an absent CRL (so a modern Sectigo/
  Let's Encrypt-style leaf with no CRL DP but a good OCSP status reads **VALID**,
  not "VALID WITH CAUTIONS"). A certificate that simply publishes **no revocation
  endpoint** is now shown as *no revocation endpoint published* — informational,
  not a caution (CAs increasingly move revocation to browser-pushed sets) — and
  is distinguished from *could not be determined* (an endpoint exists but gave no
  answer), which remains a caution. A CRL distribution point that is not an
  HTTP(S) URL (LDAP) **is** a published endpoint: it is not fetched, so the
  status reads *could not be determined*, not *not published*. RFC 7633
  must-staple with no reachable status stays a caution. The per-certificate
  "Revocation (CRL)" row likewise shows *not published* instead of an amber
  *unknown* when there is no distribution point.
- **Live-server check: stapled-response serial.** The binding check read the
  first serial number in the output, which for a response carrying its responder
  certificate was the responder's — reported as "does NOT match". It now reads
  the certID of the response.
- Two warnings written to the error log per request (an uninitialised value in
  the SCT count, a list-context `param` call) are gone.

### Documentation
- README/Features: replaced the unqualified "makes no third-party service calls"
  with an accurate statement — certificate decoding and trust evaluation run
  offline; only the opt-in OCSP/CRL/AIA/live-server checks make outbound calls,
  and those are SSRF-guarded.
- README: clarified that Certificate Transparency is **assessed and displayed**
  (compliant / not-compliant / indeterminate), not **enforced** — the CT policy
  result never changes the trust verdict.

> **Upgrade note.** The Overall-assessment **revocation verdict changed** (it is a
> display/summary only — the per-store trust table is unchanged). A certificate
> that publishes **no CRL distribution point** no longer reads *status unknown*
> (amber): if a `good` OCSP answer is available it reads **not revoked**, and if
> nothing is published it reads **no revocation endpoint published**
> (informational). As a result some certificates that previously showed **VALID
> WITH CAUTIONS** now show **VALID**. "Could not be determined" (an endpoint that
> gave no answer, or one that is not fetched such as LDAP) and must-staple with no
> reachable status remain cautions. A stapled OCSP response alone does not
> produce *not revoked* — tick the OCSP check for that. The live-server check now
> makes **one additional** TLS connection to the target (one for the chain,
> one for stapling/trace). Host names, e-mail addresses and SSH fields outside
> the standard length limits are rejected where they were previously processed.
> There is no config switch — these are accuracy and safety fixes, not toggles.

## [1.4.6] - 2026-12-25

### SSH Cert-tools (new certificate decoder)
- **New `SSH Cert-tools` tile** (after SSH cipher test; shares the `ENABLE_SSH_KEY`
  config key, HTTPS only). Decodes an OpenSSH certificate
  (`*-cert-v01@openssh.com`, e.g. an `id_*-cert.pub`) from a pasted line, an
  RFC 4716 block or a bare base64 blob. Pure wire-format parse
  (`PROTOCOL.certkeys` / draft-miller-ssh-cert); nothing is uploaded or stored.
- **Every key family:** RSA, DSA, ECDSA nistp256/384/521, Ed25519, Ed448, and the
  `sk-*` security-key variants, for both user and host certificates.
- **Full field decode:** certificate type and role, serial (exact 64-bit),
  key id, principals, validity window (with an "always" / "forever" and a
  current-time **valid / not-yet / expired** status), critical options (with the
  `force-command` / `source-address` payload unwrapped) and extensions. A name
  OpenSSH does not define is flagged **unknown** and its raw data shown as hex
  (an unknown critical option is rejection-causing; an unknown extension is
  ignored).
- **Public-key detail** for both the **certified subject key** and the **signing
  CA key:** type and size, the actual key parameters (RSA e/n, ECDSA curve and
  point x/y, Ed25519 public key A, DSA p/q/g/y), SHA256 and MD5 fingerprints, and
  the `authorized_keys` form (one click to copy, incl. the CA's
  `@cert-authority` line).
- **Security rating:** the subject key and the CA key are rated (good / legacy /
  weak), and the certificate's **signature algorithm** is rated against the
  ssh-audit table, flagging the legacy SHA-1 `ssh-rsa` CA signature with a
  reissue hint. An overall assessment combines the three with the validity state.
- **Signature verification** against the embedded CA key (Ed25519, Ed448, RSA
  with `ssh-rsa` / `rsa-sha2-256` / `rsa-sha2-512`, and ECDSA p256/384/521).
  Reported as VALID / FAILED, with a note that this proves only that the CA key
  signed the certificate, not that the CA is trusted.
- **Optional trusted-CA check.** An extra, optional file / paste box takes one or
  more trusted CA **public** keys (an `authorized_keys` / `TrustedUserCAKeys`
  line, a known_hosts `@cert-authority` line, or an RFC 4716 block; the marker,
  host pattern and options are ignored). When given, the certificate's signing CA
  is matched against the set on the exact key blob, adding a **CA trust** line
  (`in your trusted set` / `unknown CA`) beside the verification result and
  flagging an unknown CA in the overall assessment. Public keys only &ndash; a
  private key is refused without being parsed or echoed. Nothing is stored. The
  provided CA key is also **shown in full** in a *CA key decoded* section (same
  layout as the SSH Key-tools decoder), annotated with which loaded certificate it
  signs; a CA key may be **loaded on its own, with no certificate**, just to
  inspect it.

### SSH cipher test (new server-audit tool)
- **New `SSH cipher test` tile** (after SSH Key-tools; `SSH_AUDIT_ENABLE`, off by
  default, HTTPS only). Connects to an SSH server and rates the algorithms it
  offers &ndash; host-key, key-exchange, cipher and MAC for **SSHv2**, cipher set
  for **SSHv1** &ndash; as good / legacy / weak. Only the cleartext handshake is
  read (banner, `KEXINIT`, or the SSHv1 `SMSG_PUBLIC_KEY`); no key exchange,
  encryption or login. Pure Perl, no `ssh-audit`/Python at run time.
- **SSHv1 is always rated weak** (broken CRC-32 integrity / insertion attack,
  CVE-1999-1085; removed from modern SSH).
- **SSRF-safe targeting for an internal host:** RFC1918 and IPv6 ULA are allowed
  (they are the targets); loopback, APIPA/link-local (incl. cloud metadata),
  multicast, broadcast and reserved ranges are always blocked; IPv4-mapped IPv6
  is re-checked. Hostnames are resolved first and the connection pinned to the
  validated address. Optional positive allow list (`SSH_AUDIT_TARGET_CIDRS`) and
  extra block list (`SSH_AUDIT_BLOCK_EXTRA`). Host or **IP literal** accepted.
- **Port allow list** `SSH_AUDIT_PORTS` (exact ports + `N-M` ranges, default
  `22`) and configurable connect / read timeouts.
- **Ratings table shipped** (`data/ssh_audit_db.txt`) with a generated-on /
  source-version provenance footnote on the result screen. Regenerate it with
  **`tools/gen_ssh_audit_db.pl`**, which downloads ssh-audit's `ssh2_kexdb.py`
  (proxy-aware, config-file aware, `--help`/`--version`), distils it, and adds
  the SSHv1 rows. Ratings derived from ssh-audit (MIT); credited in `COPYING`.
- **"View rating list"** button shows the complete table, grouped by category.
- The result now shows a **"Supported SSH versions"** line that includes each
  version's **host key**, e.g. `SSHv2 (3072-bit RSA) and SSHv1 (1024-bit RSA)`.
- **SSHv2 host-key size** is now shown (like SSHv1's): a minimal key exchange is
  driven just far enough for the server to send its host key in `KEXDH_REPLY`
  (like `ssh-keyscan` - no signature verified, the exchange is never completed),
  and the key type/size is read from it (RSA / DSA / ECDSA / Ed25519 / Ed448).
- **Dual-stack (`SSH-1.99`) hosts are split into SSHv2 / SSHv1 subsections** in
  the output - each with its own host key and algorithm groups - so it is clear
  which belongs to which protocol (SSHv1 has its own, always-RSA host key). The
  separate SSHv1 cipher set is probed on a second connection. Single-version
  hosts keep the plain layout.
- **Generator hardened** (`gen_ssh_audit_db.pl`): it **structure-checks** the
  download (category coverage, minimum counts, reason constants, no collapse vs
  the prior table) and, if the upstream format changed, **keeps the old table**,
  warns, and exits 2 - so a scheduled refresh can never overwrite a good table
  with a half-parsed one (`--force` overrides). The table is written atomically.
- **`--email` summary** reusing the same `SMTP_*` / `PRIMER_EMAIL_TO` config as
  `prime_trust.pl`: counts, the **diff against the prior table** (added / removed
  / re-rated) and the full table - or a warning when the structure changed.
  `--email` now also accepts a **following-argument** spec
  (`--email "from=..,to=..,smtp=.."`), not only `--email=...`.
- **`--run` / `--dry-run`, like `prime_trust.pl`:** `--run` is required to do any
  work (a bare call just prints help, so an accidental run never touches the
  network or the table); `--dry-run` fetches and verifies but writes nothing, and
  with `--email` prints the HTML (and the resolved addresses) instead of sending.
  The container oneshot and timer pass `--run` for you.
- **Config auto-discovery** (like `prime_trust.pl`): when `--config` is omitted,
  `$DECODE_CER_CFG` then `/etc/decode_cer.cfg` is used, so a bare
  `gen_ssh_audit_db.pl --run --email` mails off the installed config
  (`--config=''` opts out). The config parser now also strips inline `#` comments
  like the app, so annotated `SMTP_*` lines are read correctly.
- The `gen_ssh_audit_db.pl` **summary e-mail now matches `prime_trust.pl`'s
  design** - the Certificate Toolbox logo header (inline `cid:` PNG,
  multipart/related), a blue-headed zebra results table and a matching footer -
  and **no longer includes the server's hostname**.
- **New `PRIMER_EMAIL_FROM`** config var sets the `From:` **header** of the
  `prime_trust.pl` and `gen_ssh_audit_db.pl` summaries independently of the
  envelope sender (`SMTP_ENVELOPE_FROM`, still the `MAIL FROM`); a per-run
  `header_from=` on `--email` overrides it. README gains an **E-mail options**
  matrix showing which key each sender (CSR composer / primer / SSH-DB) uses.
- **Scheduling**: documented a weekly cron example (native) and wired the
  container to refresh weekly - the `ssh-audit-db` oneshot mode, a
  `decode_cer-ctl.sh ssh-audit-db` subcommand, an in-container
  `SSH_AUDIT_SCHEDULE="DOW HH:MM"` loop, and a
  `decode_cer-ssh-audit.container` + `.timer` Quadlet pair. The container also
  refreshes the table **once at startup** when `SSH_AUDIT_ENABLE=1`, so a freshly
  started container serves a current table instead of only the image seed
  (never blocks startup; a failed refresh keeps the seeded/previous table).
  The container entrypoint passes `--target-dir` explicitly so `gen_ssh_audit_db.pl`
  always writes to the ratings volume, never falling back to `.` (the read-only
  root FS) when an older admin cfg lacks `SSH_AUDIT_DB`.
- **`gen_ssh_audit_db.pl` now reads the proxy exactly like `prime_trust.pl`** —
  `ENABLE_PROXY=0/off/false/no` disables it and `PROXY_USER`/`PROXY_PASSWD` fold
  into the URL — so both downloaders behave identically from one config.
- The container `configure.sh` now **handles the SSH ratings refresh like the
  trust refresh**: it prompts for `SSH_AUDIT_ENABLE` and the SSH ratings
  schedule (`SSH_AUDIT_SCHEDULE`), and the one summary-mail prompt wires **both**
  tools (`PRIME_ARGS` and `SSH_AUDIT_ARGS`) from the same settings, so the SSH
  refresh e-mails a summary exactly as `prime_trust` does.
- `configure.sh` also **comments out image-fixed keys** (set in `base.cfg`, e.g.
  a stale `OPENSSL_VER`) that an older admin cfg still carries, marking them
  `# obsolete` so they stop overriding the image, and **collapses duplicate keys**
  it rewrites (e.g. a doubled `PRIME_SCHEDULE` left by earlier versions).
- Fixed `configure.sh` discarding two answers it prompted for: **`RATE_CIPHERS`**
  and **`ENABLE_AIA_FETCH`** were asked but never written to the cfg. `RATE_CIPHERS`
  is written only when a value is given, so leaving it blank keeps the built-in
  default (1) rather than reading back as off.
- The **SSH cipher test** and its generator are documented in `README.md` (the
  *SSH cipher test* and *Refreshing the SSH ratings table* sections).
- **`?rwprobe=1`**: the SSH ratings row now probes the ratings **directory**, not
  the table file, so it reports READ-ONLY (like the other seeded stores) instead
  of a misleading MISSING / "no such directory" when the table is present.

### Chain / keystore rendering
- **Independent roots are no longer forced into a chain diagram.** A trust store
  (for example Java `cacerts`, ~90 self-signed roots with no links between them)
  previously rendered as an unreadable grid of disconnected nodes and, in the PDF
  report, as a staircase that ran off the page. Now:
  - The **certification path in the PDF** indents each certificate by its real
    depth in the issuer chain rather than its position in the list, so a set of
    independent roots lines up flush on the left instead of cascading rightwards.
  - The **on-page chain diagram** is drawn only when certificates are actually
    linked (an issuer/subject relationship exists in the set). A pure trust store
    (only roots, or only roots + intermediates with no links) has nothing to
    link, so each certificate is listed on its own instead of graphed.
  - When certificates ARE linked, **each chain is now its own top-down diagram**
    and the diagrams are **stacked vertically** down the page, rather than being
    packed side by side by one combined graph &ndash; so several chains read by
    scrolling down instead of sideways.
  - Chain-diagram nodes now use **rounded corners** instead of square ones.

### SSH Key-tools
- **FIDO / security-key (`sk-*`) decode** &ndash; the decoder now recognises
  `sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` public
  keys: labelled `Ed25519-SK` / `ECDSA-SK` (FIDO), rated by the underlying curve
  with a *hardware-backed (FIDO)* note, and the **FIDO application** string (e.g.
  `ssh:`) shown. The same helpers feed SSH Cert-tools, so an `sk-*` certificate's
  subject/CA key now gets a proper label, size and rating too.
- **sk-* private files** (`id_*_sk`, `openssh-key-v1`) are decoded for what they
  actually hold: a **key handle and authenticator flags, not a private scalar** (the
  signing secret stays on the token). The FIDO application is read from the cleartext
  public section, and the **touch / user-verification flags** from the private section
  when the file is unencrypted (shown as a *Security-key flags* row; hidden with a note
  when passphrase-encrypted). The *Contains* row reads "public key + key handle".
- **Key strength rating** on the decode view &ndash; a decoded SSH key now shows a
  colour-coded `Rating` (good / legacy / weak) with its symmetric-equivalent
  security bits (NIST SP 800-57): Ed25519/Ed448, ECDSA P-256/384/521, RSA by
  modulus size (3072+ good, 2048 legacy, below weak), DSA weak. For an RSA key an
  informational note flags that the legacy `ssh-rsa` (SHA-1) *signature* algorithm
  is deprecated in favour of `rsa-sha2-256`/`512` on the same key.
- **Decodes every pasted public key** &ndash; paste several `authorized_keys` lines
  and/or RFC 4716 blocks and each is decoded into its own result box (keys may
  differ in type). Private-key inputs (OpenSSH/PEM, PuTTY `.ppk`) stay a single
  decode, as a private key carries one passphrase. The result heading is now the
  generic **"SSH key decoded"** in the box title bar (numbered `#N` for several
  keys); the algorithm shows on the `Key type` row rather than in the heading.
- **Portability:** RSA SSH-key emission now uses `Math::BigInt::as_hex` instead of
  `to_hex` (which needs Math::BigInt &ge; 1.9993), so the SSH Key-tools work with
  the Math::BigInt that ships with older perls (e.g. SLES 15 SP7).

### Java KeyStore (JKS / JCEKS)
- **Export every certificate of a keystore** &ndash; the keystore import result now offers a
  **"Download all certificates (PEM)"** bundle (public certificates only, no private key),
  de-duplicated across chains. This covers a pure **truststore** (certificate entries, no
  key), which previously could be inspected but not exported at all.
- **Keystore exports now choose JKS or JCEKS** (a Format selector, default JKS) &ndash; the
  pure-Perl engine writes either, and the keytool engine sets `-deststoretype` to match. The
  download file is named `.jks` or `.jceks` accordingly.
- **Single-identity store exports are now labelled** &ndash; the conversion panel states which
  identity (leaf CN, and the source alias when the key came from a keystore) is written, and
  warns that a PKCS#12 or Java KeyStore built here carries **only that one key + chain**, not
  the other entries of a multi-entry source keystore (use the all-certificates PEM bundle to
  keep them all).
- **New pure-Perl keystore engine** &ndash; JKS and JCEKS keystores can now be read *and*
  built entirely in Perl (CryptX only), with no Java `keytool` dependency. It implements
  the Sun keystore format directly: the `FEEDFEED`/`CECECECE` header, length-prefixed
  entries, the trailing SHA-1 store MAC, Sun's SHA-1 keystream for JKS private keys, and
  `PBEWithMD5AndTripleDES` for JCEKS. Validated byte-for-byte against real `keytool` both
  ways (it reads stores `keytool` writes and writes stores `keytool` reads, with the store
  MAC and the private-key decryption verified in each direction).
- **"Do not use Java `keytool`" checkbox** on both the keystore *import* form and the
  keystore *download* panel &ndash; tick it to parse/build with the pure-Perl engine. The
  box is pre-ticked and sticky when no `keytool` is installed (the pure-Perl engine is then
  the only option).
- **New `JKS_ENGINE` config** (`keytool` &vert; `perl` &vert; `auto`, default `keytool`).
  A missing `keytool` always falls back to the pure-Perl engine regardless of the setting;
  the per-request checkbox always forces it.
- The **Java KeyStore tool now appears without `keytool`** (it still requires HTTPS, since
  the store password is transmitted). `make dist`/`make test` gain `t/98-jks.t`
  (codec round-trip for RSA/EC/Ed25519 across JKS and JCEKS, the decode/list contract,
  the PEM-in export path, wrong-password handling, and &ndash; where a `keytool` binary is
  present &ndash; a full keytool round-trip for RSA and EC in both store types, with the
  private key actually decrypted by Java).

### SSH Key-tools
- The SSH Key-tools now render as **three separate boxes** &ndash; *Decode key*, *Generate a
  new key*, *Convert an existing key* &ndash; each titled `SSH Key-tools - <tool>`, instead of
  one combined panel.
- **New "Decode key" tool** (first of the three SSH Key-tools, before *Generate* and
  *Convert*). Load an OpenSSH or PuTTY key &ndash; public or private, uploaded or pasted
  &ndash; and inspect it: format (incl. PPK version and whether it is encrypted), key type,
  algorithm and size, comment, whether it carries the private half, the encryption cipher
  and key-derivation (Argon2id parameters for PPK v3, SHA-1 for v2, bcrypt for
  `openssh-key-v1`), the PuTTY **Private-MAC** verdict, both **SHA256 and MD5**
  fingerprints, and the public key in `authorized_keys` form. Entirely CryptX; nothing is
  uploaded or stored.
  - Public parameters (type, size, fingerprints, comment, public key) are read from the
    always-cleartext public blob, so an encrypted private key or PPK v3 is still inspected
    without the passphrase; the passphrase only verifies the PuTTY MAC and unlocks the
    private half.
  - Handles OpenSSH public lines, RFC 4716 / SSH2 public keys
    (`---- BEGIN SSH2 PUBLIC KEY ----`, as exported by puttygen and ssh.com),
    `openssh-key-v1` (shows the public parameters even of a bcrypt-encrypted key it cannot
    unlock), PEM (PKCS#8 / PKCS#1 / SEC1, encrypted or not), and PuTTY `.ppk` v2 / v3.
  - **Convert this key &rarr;** hands a just-decoded private key straight to the *Convert*
    tool (carried server-side as ciphertext by an opaque token, never in the page), and
    **Copy public key** copies the `authorized_keys` line. Both are HTTPS-only, like the
    rest of the SSH Key-tools.

### Packaging
- **Doc HTML rendering fixes (`render-doc.pl`)** &ndash; two long-standing glitches in
  the generated `.html` doc twins are fixed: an `&ndash;` written in the Markdown is no
  longer double-escaped to the literal text `&ndash;` (HTML entities now pass through),
  and `*` / `_` inside a `` `code span` `` (e.g. `sk-*`, `id_*_sk`, `id_*`, `*.pub`) is no
  longer consumed by the emphasis pass. Bold/italic spanning a code span still render.
- **`openssl-tls-enum.cnf` now ships at the top of the tarball** (was container-only),
  for native installs that run the online TLS protocol/cipher scan against a **system**
  OpenSSL whose `openssl.cnf` pins a floor (`MinProtocol=TLSv1.2` / `SECLEVEL>=1`). Copy
  it readable by the web user and set `TLS_ENUM_OPENSSL_CONF`; it relaxes the policy for
  the enumeration probe children only. A private build with no pin and the legacy provider
  already active does not need it. The container image reuses this same file.
- **`COPYING` is now authored as `COPYING.md`**, with `COPYING` (text) and
  `COPYING.html` generated from it by `render-doc.pl` (the `make doc` target),
  like the other docs.

## [1.4.5] - 2026-12-22

### SSH Key-tools
- A new **SSH Key-tools** tile (after *Cisco config*) **generates** and **converts**
  SSH keys in both **OpenSSH** and **PuTTY (`.ppk`)** format, entirely with CryptX —
  no `ssh-keygen`, `puttygen` or `openssl` binary.
  - **Generate**: **RSA** (2048/3072/4096), **DSA** (ssh-dss, 1024-bit), **ECDSA**
    (nistp256/384/521) and **EdDSA** — **Ed25519** or **Ed448** — with an optional
    passphrase and a choice of PPK **v3** (modern; Argon2id + HMAC-SHA-256, the default)
    or **v2** (legacy; SHA-1 KDF/MAC). The key-type menu drives a **dependent sub-option**
    (RSA size / ECDSA curve / EdDSA Ed25519-or-Ed448), and deprecation / interoperability
    **warnings** are shown for the legacy or OpenSSH-unsupported types (see below).
  - **Convert**: upload or paste a PuTTY `.ppk` (v2 or v3) or an OpenSSH / PEM private
    key and download it in the other format — now for **all** supported types including
    ssh-dss and ssh-ed448. The output passphrase may differ from the input, so the same
    flow **sets, changes or removes** a passphrase. (Encrypted `openssh-key-v1` (bcrypt)
    input is not supported; use an unencrypted OpenSSH key, a PEM, or a `.ppk`.)
- **DSA (ssh-dss)** is provided for legacy interop only: OpenSSH disabled it by default in
  7.0 (2015) and **removed** it entirely in 10.0 (2025); it is fixed at 1024 bits. The UI
  warns accordingly.
- **Default key type is RSA 4096**, with no type tagged "recommended". Following the
  December 2026 NSA/industry advisories about a possible classical weakness in 256-bit
  elliptic curves, the generator shows a short, dated, neutral advisory above the
  key-type menu (nothing is publicly broken; for long-lived keys consider RSA 3072+,
  ECDSA nistp384/521 or Ed448; OpenSSH's development branch has moved its `ssh-keygen`
  default to ECDSA nistp384; some platforms, e.g. AWS, do not accept P-384 SSH keys), and
  a short note explains why this tool defaults to RSA 4096 rather than following that
  pick (maximum compatibility and full EC-avoidance, at the cost of a slower keygen and
  larger keys). RSA 4096 is untouched by the EC advisory and accepted everywhere,
  including legacy and enterprise platforms; all other types remain selectable. The
  advisory and note text/date each live in one place (`$SSH_KEYTYPE_ADVISORY`,
  `$SSH_DEFAULT_NOTE`); set either empty to hide it.
- A **progress spinner** covers the wait on submit ("Generating private key…" /
  "Converting key…"), since RSA-4096 keygen takes a few seconds.
- **Ed448** is a standard SSH key type (RFC 8709) that **PuTTY/Pageant** support but
  **OpenSSH does not** (no ssh-ed448, as of 2026). Its `.ppk` works with PuTTY; its private
  key is emitted as a **PKCS#8 PEM** (readable by OpenSSL 1.1.1+/3.x and other libraries)
  rather than a dead `openssh-key-v1`. The UI warns accordingly.
- Wire formats follow the PuTTY source (`sshpubk.c` / `sshecc.c`) and OpenSSH
  `PROTOCOL.key`, and were cross-checked byte-for-byte against real **puttygen 0.84**
  output (RSA/DSA PPK v2, ECDSA PPK v3 plain and Argon2id-encrypted; the DSA converter is
  validated against the real puttygen ssh-dss sample) and against OpenSSH via CryptX
  round-trips (`t/97-sshkey.t`).
- Private-key material is handled exactly like the other tools that produce keys: it is
  held **server-side only as ciphertext** in the token-keyed conversion bundle, streamed
  to the browser with `Cache-Control: no-store`, and discarded after the bundle TTL. The
  tile and all key material are **HTTPS-only**. The OpenSSH private key is written
  unencrypted (`openssh-key-v1`) when no passphrase is set; with a passphrase it is an
  **encrypted PEM** for RSA/DSA/ECDSA, and for EdDSA (Ed25519 / Ed448, which CryptX cannot
  yet passphrase-encrypt) the OpenSSH private is withheld — the encrypted `.ppk` still
  carries it. As a best-effort defence-in-depth, the plaintext passphrase and key scalars
  are overwritten in place at the end of the request (not a hard guarantee under mod_perl).
- Controlled by **`ENABLE_SSH_KEY`** (**on by default**); the CryptX modules are loaded
  only on first use. PPK **v3 encryption** additionally needs the **`Crypt::Argon2`**
  module; without it the tool still runs and degrades an encrypted v3 request to a
  v2-encrypted `.ppk`. The container `configure.sh` offers the toggle, the image installs
  `Crypt::Argon2`, and `decode_cer.cfg.container` documents it.

> **Upgrade note.** The SSH Key-tools are **on by default** in 1.4.5, so after upgrading
> the **"SSH Key-tools"** tile appears on any **HTTPS** deployment where `CryptX` is
> present. It is self-contained (no outbound connections) and all key material is
> HTTPS-only and held server-side as ciphertext. To keep it hidden, set
> **`ENABLE_SSH_KEY = 0`**.

### Fixed
- The read-only config viewer (`?config`) now shows the **&#8592; Tools** back-navigation
  at the top of the page, like every other tool screen; previously it had no way back to
  the tool picker except the browser's Back button.

## [1.4.4] - 2026-12-18

A new **Cisco configuration certificate extractor**, a **Structure** view for
every certificate, and detection of **Merkle Tree Certificates** (MTC).

### Cisco configuration certificate extractor
- A new **Cisco config** tile (next to *CMS / PKCS#7*) extracts every certificate
  embedded in a Cisco **IOS / IOS-XE / ASA** configuration. Paste the config or
  upload one or more config files; each certificate stored as hex DER (the blocks
  under `crypto pki/ca certificate chain`, between a `certificate …` line and
  `quit`) is unpacked and decoded in full through the normal certificate pipeline,
  so chain building, trust verification and the hygiene **Security warnings** all
  apply exactly as for a pasted PEM.
- The hex is accepted only when it is an even number of digits and begins with a
  DER `SEQUENCE` long-form length (`30 81/82/83/84`); the serial on the
  `certificate` line is treated as metadata, not part of the DER. Certificates
  are identified by content, so the file picker is unfiltered (Cisco TFTP dumps
  are commonly extensionless, e.g. `router-confg`). If the pasted text contains
  no Cisco blocks it falls back to the normal PEM/DER handling.
- Each extracted certificate carries **PEM** and **DER** download buttons in its
  header. These are public certificates (no private-key material), so the
  download needs none of the HTTPS / *Allow conversion* gating the key-bearing
  conversion flow uses: the bytes are saved client-side via a `data:` URI.

### Structure view
- Each certificate box gains a **Structure** button (tree icon), shown for leaf,
  intermediate and root certificates alike. It opens an About-style dialog with
  the certificate's field tree: the `TBSCertificate` fields (version, serial,
  signature algorithm, issuer, validity, subject, SPKI) and its extensions, then
  the outer `signatureAlgorithm` and `signatureValue`. The view is a read-only
  visual aid; it is browser-only and is **not** included in the PDF report.

### Merkle Tree Certificate (MTC) detection
- A certificate whose `signatureAlgorithm` is **`id-alg-mtcProof`**
  (`1.3.6.1.5.5.7.6.67`, draft-ietf-plants-merkle-tree-certs) is recognised as an
  MTC and labelled with an **MTC** info pill. The outer X.509 decodes as usual;
  the serial number is split into its **log number** and **leaf index**
  (`serial = (log << 48) | index`) and shown inline.
- In the Structure view, an MTC's `signatureValue` branch expands into the
  TLS-encoded **MTCProof**: the subtree range, the inclusion-proof sibling
  SHA-256 hashes, and the cosignatures (or a note that it is landmark-relative).
  This is **display only** and never affects the trust verdict; MTCProofs are not
  cryptographically verified (that would need the cosigner/landmark trust state
  and, for ML-DSA cosignatures, OpenSSL 4.x).
- The detection OIDs live in one place at the top of `decode_cer.mpl`
  (`$MTC_PROOF_OID`, `$MTC_CA_EXT_OID`), so a draft reassignment is a one-line
  change.

### Hygiene checks (leaf and CA)
- The **Security warnings** block on an end-entity certificate now also flags,
  for a TLS-server leaf (serverAuth, or no EKU): a **KeyUsage that cannot serve
  TLS** (neither `digitalSignature` nor `keyEncipherment`); the common
  **`dataEncipherment` without `keyEncipherment`** misconfiguration (RSA
  key-exchange needs `keyEncipherment`; `dataEncipherment` is unused by TLS);
  **`nonRepudiation`** on a server certificate; and **internal or reserved
  identifiers in the SAN** that a public CA would reject (single-label names,
  `.local` / other reserved TLDs, `localhost`, and loopback / RFC 1918 / CGNAT /
  link-local / ULA IP addresses). SAN names are shown with their original case,
  unaltered and not de-duplicated.
- For a **CA certificate** it flags: a **KeyUsage without `keyCertSign`** (the CA
  cannot sign certificates); a **root that carries application EKUs**
  (serverAuth / clientAuth) — a multi-purpose root that single-purpose-root
  policies reject; and a **SubjectAltName on a CA** (SANs identify end-entities).
- All of these are display-only cautions and never change the trust verdict. The
  checks run in every tool, since each certificate is rendered through the shared
  `decode_one()`.
- The whole **Security warnings** block (the new hygiene checks plus the existing
  weak-key / MD5 / SHA-1 / over-length-validity / CT-count / must-staple /
  intercepting-proxy warnings) is now also included in the **PDF report**, driven
  by the same captured list so the HTML page and the PDF never disagree.

### Security notice on the landing page
- Below the tool tiles (over HTTPS, where conversion is possible) a short amber
  notice states how sensitive key material is handled: a generated or extracted
  private key is stored server-side **only as ciphertext**, encrypted with a
  SHA-256 keystream cipher (counter mode) under a random 128-bit key held only in
  the browser form; it stays usable for `$CONV_BUNDLE_TTL` (default 10 minutes),
  after which the key is discarded and the encrypted file is deleted on the next
  request. The duration is read from the configured TTL.

### Fixes
- Mermaid is now aligned on **12.4.1** across all three render paths: the
  bundled client `js/mermaid.min.js`, the static HTML docs (`render-doc.pl` now
  loads that local bundle instead of a CDN, so the help diagrams render offline),
  and the A3 PDFs (`mermaid-cli` pinned in `tools/gen-help-pdf.sh` to a release
  that bundles mermaid 12.4.x). Previously the three paths used three different
  versions and the HTML docs depended on a CDN.
- Header buttons on each certificate box (**PEM / DER**, **Structure**, **New
  CSR**, **Open in decoder**) now use a single, uniform left-margin, so they are
  spaced evenly whichever combination is present; previously a CA certificate,
  which has no *New CSR* button, showed a double gap between *Structure* and
  *Open in decoder*.
- Chain diagram: a terminal root's **distrust badge** is now reconciled with the
  live primed trust stores, so it can no longer contradict the **Trust
  verification** table. A full-distrust (`off`) claim for a root that is still a
  TLS anchor in a store's primed bundle (for example AAA Certificate Services,
  still trusted by Mozilla) no longer labels that store as distrusting it;
  Chrome SCTNotAfter (present-but-distrusted) is unaffected.

## [1.4.3] - 2026-12-13

PDF report export for a decode result, and railroad (syntax) diagrams for the
command-line programs in the documentation.

### PDF report export
- A **"Generate PDF report"** checkbox on the decode, PFX, JKS and live-server
  (**"Check a live server"**) forms (shown only when `PDF::API2` is installed)
  renders the whole result as a single PDF: every certificate in the chain in
  full, the certification path, the per-store trust verification, revocation
  results, any private keys, and the key / request match. An **Export PDF** button
  on the result page streams the file. The PFX and JKS reports note the source
  container and include the key extracted from it; the live-server report adds the
  full **Server** box and the **Supported protocols & ciphers** inventory (with
  the Mozilla cipher ratings when rating was run).
- The report is built from the same per-certificate model the HTML page renders
  (a shared `cert_fields()` extractor), so the two can never disagree; it is
  generated once, stashed under a short-lived download token, and served as
  `application/pdf`. Pure-Perl `PDF::API2` with base-14 fonts (no font files), so
  it renders identically on AIX and in the container. No private-key material is
  involved. Absent `PDF::API2`, the checkbox and button simply do not appear.
- `PDF::API2` added to the `recommends` set and to the container image.

### Documentation
- **Railroad (syntax) diagrams** for the command-line programs (`prime_trust.pl`,
  `imageconvert.pl`), generated by `tools/gen-syntax-diagrams.py` into committed
  SVGs and inlined by the doc renderer — no build-time dependency.
- The documentation renderer now honours **nested lists** (2-space indent), and
  the README Features section was restructured for readability (lead line plus
  labelled sub-points).
- A plain-language **introduction to certificates** at the top of the README, for
  readers new to PKI.

### Performance
- Cipher classifier (`_cipher_attrs`) memoised; the PDF report rates each suite
  once instead of up to four times.
- Dropped a dead variable and its stray method call.

## [1.4.2] - 2026-12-10

A large release: nightly CRL cache priming, a read-only config viewer and a
file-system permission probe, service-identity and purpose validation, a
Certificate Transparency policy verdict, and sharper browser-distrust reporting
for the cross-signed-root migration.

### CRL handling
- **Nightly CRL priming** (`prime_trust.pl --crl`, opt-in via `PRIME_CRL`):
  pre-fetches, signature-verifies (configured `openssl`) and indexes CRLs into
  `CRL_CACHE`, so a request never pays the cold-fetch + first-parse cost. URLs come
  from cached intermediates' CDPs, an optional `CRL_URL_MANIFEST`, and
  `PRIME_CRL_URLS`; cache lifetime follows each CRL's `nextUpdate` (`--force-crl`
  overrides). It also warms oversized CRLs the request path skips. A failure never
  touches the trust bundles.
- **Full revoked list as CSV.** A decoded CRL offers a *Download CSV (N entries)*
  link over every revoked serial (`serial_hex, serial_dec, revocation_date_utc,
  reason`); the on-page table still shows the first 50.
- **`.crl` and `.tpmdevcrt`** added to the upload picker.

### prime_trust.pl
- Requires an explicit **`--run`** (fetch + write) or **`--dry-run`** (preview); a
  bare call prints help. The container passes `--run` automatically; update any
  hand-written cron line to `prime_trust.pl --run`.
- Honours **`LOCAL_NETWORK`** and a new **`--proxy-exclude`** (hostname globs, IPs,
  CIDRs), so internal CRL hosts are fetched directly instead of through the proxy.
- **`--email`** takes `from=`/`smtp=`/auth and a new `PRIMER_EMAIL_TO` from the
  shared `SMTP_*` config, so a scheduled run can be a bare `--run --email`.
- **Ownership**: `--owner` / `WEB_USER` / `WEB_GROUP` chown the caches the primer
  writes to the web user; the root-owned trust dir is left alone. CRL and CA caches
  default to the shared `CRL_CACHE` / `CA_CACHE`, matching the web app.
- Summary gains an always-shown `crl-cache` line (with the resolved path) and
  per-row labels in the e-mail.

### Admin diagnostics
- **Read-only config viewer** at `?config`, gated by `ALLOW_CONFIG_DISPLAY` (default
  0): every whitelisted variable with its current / default / allowed values and
  source; secrets shown as `***`.
- **File-system permission probe** at `?rwprobe=1`, gated by `ALLOW_RWPROBE` (default
  0; the container also honours `DECODE_CER_RWPROBE`). Writes a test file as the web
  user into each cache/trust path and reports owner, writability and a verdict —
  catching a root-owned cache the web user can't update, or a web-writable trust
  store. Works natively and in a container (where it also checks the read-only root
  FS).
- Both are linked from the **About** dialog when enabled.

### Validation
- **Service identity (RFC 9525 / 6125).** The hostname check now also matches IP
  SANs (IPv4/IPv6 by packed form) and reports the match basis (DNS SAN / IP SAN /
  legacy CN); a **Strict identity** option drops the CN fallback (SAN-only). No DNS
  resolution.
- **Purpose suitability.** An optional purpose selector (serverAuth, clientAuth,
  codeSigning, …) gives a per-leaf *Suitable for X* verdict from the leaf EKU +
  KeyUsage, independent of trust-store membership. Distinct from EKU chain-nesting
  and from certificate-policy processing.
- **CT policy verdict (display-only):** compliant / not-compliant / indeterminate,
  from signature-valid SCTs on currently-qualified logs meeting Chrome's
  count-by-lifetime and ≥2-operator-diversity policy. It never changes the trust
  verdict and stays indeterminate (never a false fail) when SCTs or operator data are
  absent. `prime_trust.pl` now writes a 5th CT-log operator column (older lists still
  load) — re-run it to populate.

### Trust reporting (cross-signed-root migration)
- **Browser distrust is judged per store**, on that store's own built path — not the
  union of all chains — so a cert validating via a trusted modern root is no longer
  mislabelled DISTRUSTED because a distrusted legacy root appears in another store's
  path or the cache. SCTNotAfter stays Chrome-only; full distrust hits Chrome and
  Mozilla.
- Distrusted terminal roots are **badged in the chain diagram**, and a **cross-sign
  fork advisory** (only with ≥2 distinct roots) explains which chain to serve.
- **Dual-use EKU / clientAuth sunset:** a publicly-anchored leaf carrying both
  `serverAuth` and `clientAuth` is flagged against CA/B Forum SC-081, date-aware on
  `notBefore` (present-tense warning from 2027-03-15, forward-looking before). Not
  shown for internal or serverAuth-only leaves, or CA certs.

### Leaf hygiene
- Flags **no SAN** (CN-only), **insufficient embedded SCTs** vs Chrome's count,
  **OCSP must-staple** (and a missing staple on the online check), and
  **position-aware SHA-1** (leaf/intermediate vs self-signed root). The over-length
  validity cap stays issue-date-keyed (SC-081: 398/200/100/47 days by `notBefore`)
  and applies only to a publicly-anchored leaf.

### Formats & defaults
- **BER (indefinite-length) CMS** now decodes, via an `openssl cms -cmsout` DER
  re-encode fallback on a first-parse miss, so mGuard `.ecs.p7e` and SecurID
  `.p7sp` / `.p7sx` envelopes render. `.p7e` / `.ecs.p7e` added to the CMS picker.
- **New-CSR defaults** lifted to **RSA 3072** and **EC P-384** (every size/curve
  still selectable; the out-of-range fallback moved in step; no existing key
  affected — only the form's starting value).

### Container & build
- The one-time **OpenSSL base image is reused across base-image digest moves** —
  keyed on the build recipe and the base image *family* (repo:tag), not the pinned
  digest — so a routine UBI patch no longer forces a recompile (`REBUILD_OPENSSL=1`
  forces one).
- The build **no longer installs the distro `openssl-devel`**: the Perl XS modules
  (`Net::SSLeay`, `Crypt::OpenSSL::*`) are compiled against the app's private
  `/usr/local/openssl`, making the image independent of the distro's OpenSSL
  packaging.
- The web app honours **`$DECODE_CER_CFG`** for the admin config path (falling back
  to `/etc/decode_cer.cfg`).
- `find_openssl()` / `Makefile.PL` prefer `/usr/local/openssl` so the suite resolves
  the private 3.x build on AIX. New `t/89-e2e-cgi.t` (end-to-end CGI smoke test) and
  `make container_test` (full suite inside the image).

## [1.4.0] - 2026-12-06

Adds **cipher-suite rating** on the online check and a **Reference data** page.
Display only - nothing here changes the trust verdict.

### Added
- **Cipher-suite rating (Mozilla Server-Side TLS).** The online check's protocol/
  cipher inventory can now be rated against the Mozilla SST profiles. A **Rate
  cipher suites** checkbox turns it on; each enumerated suite gets a four-tier
  verdict: **recommended** (Mozilla modern), **acceptable** (intermediate),
  **legacy** (outside the profiles but not broken - e.g. CBC or no forward secrecy)
  or **forbidden** (a hard break: RC4, 3DES, single DES, NULL, export, anonymous,
  MD5), each with the reason. The summary shows the matched Mozilla profile (and,
  when the offered set is not a clean subset, the profile the forward-secret core
  would reach once the extras are dropped), a **forward-secrecy count**, per-tier
  counts, a legacy-protocol warning, and the oldest compatible clients; an info
  tip explains the profiles. The checkbox is shown only when `RATE_CIPHERS` is on,
  and is disabled with a warning until the policy is primed. The policy JSON is
  fetched by `prime_trust.pl` (`CIPHER_POLICY_URL` -> `CIPHER_POLICY_FILE`, default
  `mozilla-tls.json`), parsed with core `JSON::PP`; a download older than the pinned
  copy is refused. (Mozilla v6 dropped the *Old* profile; the **legacy** tier keeps
  non-broken legacy suites out of the alarmist *forbidden* bucket. Display only -
  never changes the trust verdict.)
- **Reference data page + tile.** A new **Reference data** tile (just before the
  glossary) shows what the prime script has downloaded - CT log list, Mozilla TLS
  policy, trust and distrust stores - with presence, age and the feature each
  feeds. When a list an enabled feature relies on is missing or stale, a light-red
  summary box appears **below the tiles** and links to the page. Both are gated
  per feature (CT rows only if `VERIFY_SCT`, the cipher row only if
  `RATE_CIPHERS`).
- **Remember form options (localStorage).** The option checkboxes are remembered
  between requests, client-side only - browser `localStorage`, never a cookie,
  never sent to the server - so running many checks no longer means re-ticking.
  A stored value only exists once you toggle a box, so server-side defaults are
  untouched until then. Disable with `PERSIST_FORM_STATE = 0`.

### Changed
- **Revocation now runs OCSP before CRL.** OCSP is one small signed request; a CRL
  can be multiple MB (large public-CA CRLs) and slow to fetch. Previously CRL ran
  first (inside each certificate's decode) and a slow CRL could exhaust the
  per-request budget (`REQ_BUDGET`) before OCSP ran, so OCSP showed *not checked -
  request budget exceeded*. OCSP is now primed before the first CRL fetch and the
  result memoised, so it gets the budget first and is queried at most once per
  request. Applies to every tool that does live revocation (online check, decode,
  PKCS#12, JKS). Display and ordering of the result sections are unchanged.
- **Default limits raised for large public-CA CRLs.** `CRL_MAX` 6 MB -> **8 MB**
  (a 7 MB Sectigo CRL is otherwise rejected as "too large" out of the box) and
  `REQ_BUDGET` 60 s -> **90 s** (headroom for a cold large-CRL fetch; the parsed
  CRL is cached, so later checks stay fast). `CRL_TIMEOUT` is unchanged at 30 s.

### Added
- **Single-purpose-root / multi-purpose-EKU advisory.** When a TLS server leaf is
  multi-purpose - it asserts serverAuth plus clientAuth and/or a vendor EKU such as
  Intel AMT (`2.16.840.1.113741.1.2.3`) - the trust panel now explains the
  consequence of Chrome's single-purpose-root policy. If the built chain is already
  anchored at a distrust-listed legacy root, it gives the cause and the fix (reissue
  serverAuth-only from a single-purpose root); otherwise it shows a forward-looking
  advisory. serverAuth+clientAuth alone does not trigger the forward-looking note (too
  common), only the at-a-distrusted-root form.
- **Distrust-date provenance.** The browser-distrust note now says when a verdict used
  the built-in `%CT_DISTRUST` fallback (stamped with an as-of date) rather than the
  primed `chrome_distrust.tsv`, so a stale fallback date can't silently mislabel a
  certificate. (The curated Sectigo legacy-root SCTNotAfter dates stay at the
  Chrome-confirmed 2026-09-30, not Sectigo's earlier 2026-06-15 forecast.)

### Fixed
- **"Certificates served" no longer double-counts with the handshake trace.**
  When the protocol/cipher trace is enabled, `openssl s_client -trace` prints
  every certificate twice (once in the `-showcerts` chain, once in the handshake
  Certificate-message dump), so a 3-certificate server (e.g. www.heise.de) was
  scraped and reported as 6. The served chain is now de-duplicated by
  fingerprint, so the count and the chain diagram reflect what the server
  actually sent.
- **Chain diagram no longer invents an alternate trust anchor from the local
  cache.** Cache/AIA backfill now fills only genuine gaps - it climbs from each
  delivered certificate and stops at the first issuer that was already delivered
  or at a self-signed anchor. Previously it resolved a whole chain per served
  cert and, because issuer lookup prefers a self-signed root, a host whose CA
  cache held the self-signed twin of a cross-signed intermediate (e.g. Let's
  Encrypt's self-signed "Root YR" alongside the cross-signed Root YR the server
  delivers) showed that twin as an extra, dangling root node - so the same
  server produced different chains on different hosts (AIX vs. a cold container
  cache). The special per-CA SPKI twin-suppression that papered over this is
  removed. An alternate / cross-signed path is now shown only when the input
  actually contained it. Applies to every tool that builds a chain: live fetch,
  paste/upload decode, PKCS#12 and Java keystore. The upload decode still
  backfills for export; the "incomplete chain - server misconfigured" warning
  stays limited to the live fetch.
- **"No input was provided" now shown for the CMS / PKCS#7 and JWK / JWKS tools.**
  Submitting either form with no file and no pasted text re-rendered the form
  silently; both now show the same warning banner the certificate tools do. A
  fresh `?tool=cms` / `?tool=jwk` form open stays clean (the warning is gated on
  the tool's hidden submit field).
- **`make test` on non-Linux (e.g. AIX).** `t/50-container-config.t` is skipped
  where `podman` is not installed - the container image can only be built on
  Linux/podman, and `make container` emits no Makefile targets elsewhere, so the
  container-config lint no longer fails on native-only deploy hosts. Also silenced
  the harmless "uninitialized value" warnings from `t/43-tiles.t`.

### Config
- New keys (all documented in `decode_cer.cfg.sample`): `RATE_CIPHERS`
  (default 1 - the feature master switch), `CIPHER_POLICY_FILE`, `CIPHER_POLICY_URL`,
  `PERSIST_FORM_STATE` (default 1).

### Container
- The shipped admin profile enables `RATE_CIPHERS = 1` and `PERSIST_FORM_STATE = 1`;
  the nightly prime now also fetches the Mozilla TLS policy. `make container_configure`
  prompts for `RATE_CIPHERS`.

## [1.3.1] - 2026-12-06

Adds **Certificate Transparency SCT signature verification** (display only) and a
small navigation fix. No change to the trust verdict.

### Added
- **SCT signature verification (RFC 6962).** Each embedded SCT is now verified:
  its log is matched by log ID to a public key from the CT log list, and the
  signature is checked against the issuing CA key (`issuer_key_hash`) and the
  log's key, reconstructing the precertificate `TBSCertificate` (the SCT-list
  extension removed) per RFC 6962 §3.2. The SCT row shows a per-SCT badge —
  **signature valid** / **INVALID** / **not verified** (unknown log or issuer
  absent) — with the log's name. This is **display only**: it never changes the
  trust verdict, and it needs `CryptX` plus a CT log list (so it is inert until
  primed). An unknown log shows *not verified*, never *invalid*, so a stale list
  under-claims. Full CT **policy** (SCT count/diversity, log qualification,
  inclusion proofs) remains out of scope — the badge says "signature valid", never
  "CT compliant".
- **`prime_trust.pl` fetches the CT log list.** It downloads Google's v3
  `all_logs_list.json` (the most complete source), verifies its detached
  signature against the Google signing key (fail-closed: an invalid signature
  rejects the list), and writes a processed `log_id → public key` table
  (`ct-logs.tsv`) next to `chrome_distrust.tsv`. `--no-ct` skips it; an optional
  Apple list can be unioned in. The signing key resolves to an explicit
  `CT_LOG_PUBKEY`, else a bundled key, else a previously pinned key, else a
  **one-time bootstrap-fetch** from the official URL pinned under the trust dir —
  so list-signature verification works out of the box (verify the pinned key's
  fingerprint out-of-band; the summary flags it). The summary — and the `--email`
  report — now include the **signing-key SHA-256 fingerprint** (identical to
  `openssl pkey -pubin … -outform DER | openssl dgst -sha256`), so the admin can
  verify it and notice a key change. Both RFC 6962 `logs[]` and the newer
  Static-CT-API `tiled_logs[]` are parsed, so SCTs from tiled 2027+ log shards
  verify too.
- **`prime_trust.pl` auto-discovers the config.** When `--config` is omitted it
  now reads `$DECODE_CER_CFG` then `/etc/decode_cer.cfg` — the same file the web
  app reads — so the **proxy**, cache dir and CT settings are picked up by default
  (a bare run on a proxy-only host no longer fails to connect). CLI flags still
  override; `--config=''` opts out.

### Config
- New keys, all with the current Google URLs as defaults so an untouched install
  just works: `VERIFY_SCT`, `CT_LOG_LIST`, `CT_LOG_LIST_URL`, `CT_LOG_SIG_URL`,
  `CT_LOG_SIG_ALG`, `CT_LOG_LIST_URL_APPLE`, `CT_LOG_PUBKEY`, `CT_LOG_PUBKEY_URL`.
  All fetch endpoints are configurable (internal mirror / Google path change)
  without a code edit. `CT_LOG_SIG_ALG` selects the list-signing-key algorithm:
  `auto` (default) detects **RSA** vs ECDSA — Google's log-list key is RSA, so the
  list signature now verifies (an earlier build hardcoded ECDSA and rejected it);
  pin `rsa-sha256` / `ecdsa-sha256` if Google changes the key type. `CT_LOG_PUBKEY`
  is a trust anchor shipped with the package, documented in
  `decode_cer.cfg.sample` and the README *Certificate Transparency* section.

### Fixed
- **SCT signature verification now resolves the issuer from the submission.** The
  SCT check (and the CRL issuer lookup) previously searched only the persistent CA
  cache for the issuer whose key a precert SCT is signed under. That cache is cold
  on a fresh container and is written only on a same-origin POST (`$REQ_WRITE_OK`),
  so a pasted leaf+chain showed *not verified (issuer absent)* in a container even
  though the issuer was supplied — while a warm cache on a long-running native
  install hid it. The issuer is now resolved from a request-scoped set of the
  certificates in the current paste/upload (`@REQ_CERT_DERS`), unioned with the CA
  cache and customer roots, so it no longer depends on cache warmth, AIA, or the
  same-origin write gate. Still display-only; *issuer absent* now means the issuer
  was genuinely not supplied and is not cached.
- On the CSR **e-mail** pages (compose / preview / send), the top **"New query"**
  button returned to the tile picker instead of the CSR entry form;
  `_current_tool` now attributes the mail flow to the CSR tool. **"← Tools"** still
  goes to the picker.

### Container
- The shipped admin profile (`decode_cer.cfg.container`) now enables the optional
  outbound features **by default**: `ENABLE_ONLINE_CHECK = 1` (the live-server
  tab) and `ENABLE_AIA_FETCH = 1` (the "Fetch missing issuers via AIA" checkbox).
  Both only make the control *available* — a fetch still happens per request and
  under the existing proxy/SSRF rules and budget — and AIA also supplies the
  issuer needed to verify a pasted leaf's SCTs. `make container_configure` now
  also prompts for `ENABLE_AIA_FETCH`. Set either to `0` to hide its control.
- `install.sh` no longer silently skips an existing `decode_cer.cfg` /
  `decode_cer.env`: when it **keeps** your file it now drops the shipped template
  beside it as `<file>.new` (only when they differ) so you can diff it and pick up
  new keys; when it **overwrites** (`FORCE=1` or an interactive *yes*) it saves the
  old file as `<file>.YYYYMMDD_HH-MM-SS` instead of a single `.bak`.

### Diagrams
- The *Validation & check flows* diagrams now include **SCT signature
  verification** and **CT log list acquisition (`prime_trust.pl`)**, and the
  **JWK / JWKS** flow was regrouped (per-key analysis vs. the x5c chain) for
  legibility.
- Each diagram is also shipped as a **single-page A3 PDF** under `help/`, linked
  from the rendered `README.html` (the Help page) and served alongside it; the PDF
  links open in a new tab (`render-doc.pl` adds `target="_blank"` to `.pdf` links).
  A guarded generator — `tools/gen-help-pdf.sh` / `make help-pdf` — rebuilds them
  from the README mermaid blocks on a host that has `mmdc` + Chrome; see
  `help-pdf.md`. `README.md` stays the single source of truth.

### Documented
- README **SLES 15 SP7** notes now also cover the **optional** modules: install
  `cpanm` from the openSUSE `devel:languages:perl` repo, then pull `Crypt::PKCS10`
  and `Crypt::X509::CRL` (pure Perl) from CPAN; `Crypt::OpenSSL::PKCS12` is XS and
  needs `gcc make libopenssl-devel` first — including the `libopenssl-1_1-devel`
  → `libopenssl-devel` (OpenSSL 3.x) conflict and its resolution.

## [1.3.0] - 2026-12-05

Deepens RFC 5280 path validation. **The trust verdict can change on upgrade:** a
chain whose leaf is left with no usable EKU purpose now reports **REJECTED** where
it previously read TRUSTED (configurable). No change to decoding or to the three
existing path checks.

### Added
- **Unprocessable critical-extension handling (RFC 5280 §6.1.3(f)).** A leaf or
  intermediate carrying a *critical* extension the validator cannot process is
  flagged in the Path-validation panel — both an unknown OID **and** a known one
  whose value will not parse. In particular a malformed critical `nameConstraints`
  or `keyUsage` is treated as unprocessable rather than silently as "no constraint"
  / "KeyUsage absent" (either of which would have dropped a real check). Default is
  a **caution** (so an
  unusual-but-benign critical extension does not flip a chain to REJECTED); set
  `STRICT_CRITICAL_EXT = 1` to make it **REJECTED**.
- **Extended Key Usage nesting.** Applied to the standard PKIX `id-kp` purposes
  (`1.3.6.1.5.5.7.3.*`): the effective EKU is the leaf's standard purposes
  intersected with every CA above it that constrains EKU (`anyExtendedKeyUsage`, or
  no EKU extension, imposes no limit). A leaf left with **no** usable standard
  purpose is **REJECTED** by default (`ENFORCE_EKU = 1`; set `0` for a caution). A
  leaf that keeps a usable purpose (e.g. `serverAuth`) but carries an *extra*
  standard one its issuer does not list stays valid for the survivors — a
  **caution**, never a reject, as browsers treat such a certificate.
  **Vendor/application EKUs** outside the `id-kp` arc (Microsoft, Intel AMT, …) are
  validated by their own ecosystem and are **exempt** from nesting (informational
  only) — e.g. an Intel AMT remote-configuration cert (`2.16.840.1.113741.1.2.3`)
  under a public serverAuth CA passes cleanly. This is the CA/Browser-Forum +
  Microsoft nesting rule, not core RFC 5280.
- **Certificate-policy continuity (display only).** The panel now shows which
  policy OIDs run contiguously leaf→root (anyPolicy as a wildcard), with the
  well-known CA/B policies labelled (DV/OV/EV/IV). The full policy tree, mappings
  and constraints are still not processed; this never rejects a path.

### Config
- New booleans `STRICT_CRITICAL_EXT` (default `0`) and `ENFORCE_EKU` (default `1`),
  both documented in `decode_cer.cfg.sample` and the README.

## [1.2.8] - 2026-12-05

Adds a JWK / JWKS viewer and a friendlier "wrong ecosystem" hint. No change to
the existing decode paths or the trust verdict.

### Added
- **JWK / JWKS viewer (new tile).** Inspect a JSON Web Key or key set (RFC 7517):
  per key it shows the type, curve or RSA size, the RSA public exponent, `use`,
  `alg`, `kid`, `key_ops` and `x5u`, computes the **RFC 7638 thumbprint**, and
  detects private/secret members without ever echoing them. When `use` and
  `key_ops` are both present it flags the RFC 7517 §4.3 advisory. An embedded
  **`x5c`** chain is decoded and trust-checked through the normal certificate
  path; the JWK's public key is checked against the leaf (**certificate
  binding** — an exact SubjectPublicKeyInfo match, byte-for-byte with the
  certificate, falling back to a key-material test), and **`x5t` / `x5t#S256`**
  are verified against it. A malformed
  `x5c` reports a **precise reason** (base64url characters, a non-base64
  character, or a truncated DER structure) instead of a generic error. The tile
  is gated on `JSON::PP` (core since Perl 5.14) and sits just before the Glossary.
  Pasting a JWK/JWKS into the main decoder now points to this tile.

### Documented
- **Glossary** gains JWK, JWKS, x5c and SPKI TLV entries (in-app and README), and
  a JWK decode-flow diagram in the README.

## [1.2.7] - 2026-12-05

OCSP joins the revocation proxy↔direct fallback, completing the resilience work
begun in 1.2.6. No change to certificate decoding or the trust verdict.

### Added
- **OpenSSH-key hint.** Pasting an SSH key (OpenSSH PEM block or an
  `authorized_keys` public line) into the decoder now returns a tailored "this is
  an SSH key, not X.509" message instead of the generic "no PEM block" notice.
- **Glossary tile.** A new, always-available "Glossary" tile (kept last on the
  landing page) opens an in-app, letter-grouped glossary of the abbreviations the
  tool uses plus the wider PKI/TLS/web-security terms — no need to open the README.
- **OCSP: automatic proxy↔direct fallback.** The OCSP responder fetch now falls
  back the same way CRL and AIA already do (1.2.6): if it cannot connect on the
  route the config picked, it retries once via the other route, within the
  request budget. Only connection-level failures fall back; an OCSP transport
  error that is a real HTTP answer does not. The fallback lives in the single
  shared `ocsp_check`, so it is active for **every** entry point — paste, file
  upload, PKCS#12/keystore and the live-server check. The direct route keeps the
  full SSRF vetting (IP-pinned to the already-resolved, already-allowed address).

### Changed
- **Trust-verification legend reworked.** The TRUSTED / UNTRUSTED / DISTRUSTED /
  REJECTED definitions are now a bulleted list, each verdict self-contained and
  colour-matched to its table badge. The closing note states the CA check
  precisely as *CA capability* (`basicConstraints cA:TRUE` with `keyCertSign`)
  rather than the looser "CA key usage".
- **Decode spinner names AIA.** The latency hint now reads "Revocation and issuer
  lookups (CRL / OCSP / AIA)" — issuer fetches are outbound, proxied and cached
  like revocation, so they belong in the warning.

### Fixed
- **Config: an inline `# comment` after a value silently disabled the setting.**
  The loader stripped whole-line and trailing-whitespace only, so a value such as
  `ALLOW_CSR_MAIL = 1  # master switch` was read as `1  # master switch` — which,
  for a boolean, failed its exact-match coercion and became **0** (and the CSR
  mail composer never appeared, with no error). Values now drop a
  whitespace-introduced trailing `# …` comment; a value that must contain a
  literal ` #` is quoted (an inner `#` inside quotes is preserved). Applies to
  every config key, string and boolean alike.
- **Generated-CSR page was missing the top nav.** The CSR *generator* result page
  did not emit the standard **New query / ← Tools** top-nav bar that every other
  result page shows; it now does (bottom nav was already present).

### Documented
- **README glossary.** A glossary, grouped by letter, now defines the
  abbreviations the tool and its output use (AIA, CRL, OCSP, SAN, SCT, SPKI,
  STARTTLS, X.509, …) plus the wider PKI/TLS/web-security terms that place them in
  context (PKI, PKIX, HSTS, ACME, CA/B Forum, JWT, mTLS, …).
- **Container hardening: the deferred "S8" audit items.** README *Security notes*
  now records which container-audit findings are intentionally **not** applied —
  a non-root in-image `USER` and a toolchain-stripping multi-stage build — and
  why they are a deliberate trade-off (not an escalation path) under the shipped
  rootless, read-only-root-FS Quadlet, rather than an oversight.

## [1.2.6] - 2026-12-05

Online-check proxy control and revocation resilience. No change to certificate
decoding or the trust verdict.

### Added
- **Online check: a 3-way proxy override** (Auto / Force direct / Force proxy),
  replacing the "Disable proxy" checkbox. *Force proxy* routes a target via the
  proxy even when it is in `LOCAL_NETWORK` — for a split-horizon internal host the
  proxy can reach but a direct connection cannot. *Auto* (default) follows the
  config; *Force direct* is the old bypass. The legacy `p_no_proxy=1` still maps
  to Force direct.
- **Revocation: automatic proxy↔direct fallback.** A CRL or AIA fetch that cannot
  connect on the route the config picked retries once via the other route, within
  the request budget, so a split-horizon distribution point resolves without a
  manual switch. Only connection-level failures fall back; an HTTP status (404,
  403, …) is a real answer and does not. The direct fallback keeps the full SSRF
  vetting — loopback / private / reserved targets outside `LOCAL_NETWORK` stay
  blocked.
- **Read-only-FS probe: Owner and Root-write columns.** The admin diagnostic now
  shows each path's `owner:group mode` and whether *root* (`prime_trust.pl`) can
  write it even where the web user cannot — distinguishing a root-owned dir on a
  read-write volume from a genuinely read-only mount.

### Fixed
- **BasicConstraints field order was non-deterministic.** `Crypt::X509` returns
  the `cA` and `pathLenConstraint` components in hash-key order, which Perl
  randomises per hash instance, so the *same* certificate could render
  `cA = TRUE, pathLenConstraint = N` or the reverse — visible when a PKCS#12
  carries a cert more than once (e.g. an ELSTER `.pfx`). The row is now
  canonicalised to the DER/RFC 5280 order (cA first, then pathLenConstraint).
- **Proxy note said "revocation" only.** The decode/PFX options note and the
  online-check intro now say that *non-local outbound lookups (CRL/OCSP
  revocation and AIA issuer fetches)* use the proxy — the AIA chain-completion
  fetches follow the same proxy rule, which the note previously omitted.
- **Chain diagram: duplicate certs and a mislabeled node.** The *Certificate
  chain* view now collapses byte-identical duplicates (a PKCS#12 often carries
  the same CA cert twice — an ELSTER `.pfx` repeats SoftCA/RootCA) so each unique
  cert appears once, and labels each node by its own basicConstraints (`is_ca`)
  rather than by whether something in the set is issued by it. Previously a
  duplicated CA cert with no children in the graph was drawn as a separate node
  and mislabeled "end-entity". Distinct certs that only share a Subject DN
  (cross-signs, or ELSTER's two same-CN signing/encryption leaves) differ by
  fingerprint and are still shown separately.

### Note
- OCSP uses a distinct openssl-POST fetch path; its proxy↔direct fallback is not
  yet included (CRL and AIA are), to keep this change bounded.

## [1.2.5] - 2026-12-05

Container hardening and operational polish. No change to certificate decoding or
the trust verdict.

### Changed
- **Read-only root filesystem by default.** The Quadlet unit sets `ReadOnly=true`
  with tmpfs for `/run`, `/tmp` and `/var/log/httpd` (the entrypoint recreates
  `/run/httpd`). Persistent state stays on the cache volume; Apache logs become
  ephemeral — use `podman logs`. `ReadOnly=false` opts out.
- **Automatic base-image digest pinning.** `make container` / `build.sh` resolve
  the ubi9 tag to its current registry digest and build every layer against that
  snapshot. `BASE_IMAGE=…@sha256:<hex>` is used verbatim; `PIN_BASE=0` disables it.
- **Read-only-FS probe (admin diagnostic).** An opt-in table on the landing page
  reports per-path writability, to confirm the read-only mounts. Triple-gated —
  container + `DECODE_CER_RWPROBE=1` (default 0) + `?rwprobe=1` — so it is off in
  production and inert on a native install. See CONTAINER.install.md 11.1.
- **Installer restart hint.** `install.sh` advises a scope-aware
  `systemctl [--user] restart decode_cer` when the service is already running.
- **SLES 15 SP7 install guide.** New companion doc
  `INSTALL-additional-Perl-modules-SLES15-SP7.md` for installing the two required
  XS modules from the openSUSE `devel:languages:perl` repo; linked from README.
- **Nav:** the top result-page button row now matches the bottom's spacing.

## [1.2.4] - 2026-12-04

Hardening release: fixes for an external security/consistency audit. No new
features and no behavioural change for well-formed certificates; the trust
verdict for a compliant chain is unchanged.

### Security
- **Pre-auth DoS via DER length (S1).** The low-level TLV reader `_tlv` is now
  bounded — it rejects a length that runs past the buffer and returns a
  terminating sentinel, and every extension decode loop (AIA, name constraints,
  policy constraints, policy mappings, QC statements) stops on it. A single
  crafted certificate can no longer pin a worker.
- **Decompression bomb (S2).** CRL, AIA and OCSP responses are read as the raw,
  size-capped bytes and never passed through `decoded_content`, which would
  inflate a gzip/deflate body in memory before any size check. A response that
  carries a `Content-Encoding` is refused rather than inflated.
- **Unbounded / cross-site outbound fetches (S4).** A per-request wall-clock
  budget (`REQ_BUDGET`, default 60 s) stops every fetch/probe loop once spent;
  caIssuers URLs are capped per certificate (`AIA_MAX_URLS`) and AIA fetches per
  request (`AIA_MAX_FETCHES`); and the CRL, OCSP and AIA fetches now require a
  same-origin POST, like the CA-cache write and the online check.
- **CSR-mail open relay (S3).** A send now requires a same-origin POST and a
  single-use token that the preview issues and binds to a hash of the fields, so
  a cross-site POST, a replay or any post-preview tampering is refused; the
  carried CSR is re-parsed before sending; an optional sender-domain allow-list
  (`CSR_MAIL_SENDER_DOMAINS`, local-part + server-chosen domain), recipient
  allow-list (`CSR_MAIL_RECIPIENTS`) and recipient cap (`CSR_MAIL_MAX_RCPT`)
  constrain who the composer can mail.
- **Path validation gaps (S5).** A certificate counts as a CA only with
  basicConstraints cA:TRUE (keyCertSign alone no longer qualifies); the RFC 5280
  directoryName constraint now compares the DER RDN sequence, so a comma inside
  an attribute value cannot forge an RDN boundary; and a validation exception now
  fails the path closed instead of passing it.
- **CA cache honesty (S6).** The Cached-CA Viewer no longer claims entries were
  signature-verified before caching (they are verified when placed in a chain);
  `find_issuer_der` prefers an issuer whose chain reaches a trust anchor, so a
  look-alike cross-sign is not shown ahead of the genuine one.
- **Temp-file safety (S7).** `make_pfx`, `make_jks`, `ocsp_check` and
  `cert_signed_by_openssl` now create their key/response temp files through the
  owner/mode-checked `conv_tmp_dir()`.
- **Container hardening (S8).** The OpenSSL source checksum is mandatory (the
  build refuses an unverified tarball); the Quadlet units set `NoNewPrivileges`
  and drop all Linux capabilities bar the few the entrypoint needs; and the
  redundant root-run recursive `chown` over the web-writable cache was removed
  (prime_trust.pl already writes each file as the web user). (Base-image digest
  pinning and a read-only root filesystem followed in 1.2.5; CPAN version pinning
  and a non-root `USER` remain recommended.)

### Fixed
- **subjectAltName types rendered wrong.** iPAddress showed raw bytes,
  directoryName / otherName showed `HASH(0x..)`. SANs are now decoded from the
  DER (certificate and CSR): IPv4/IPv6 as text (RFC 5952 `::` compression),
  directoryName as a DN, a Microsoft UPN otherName as `UPN:<principal>`.
- **Public key size wrong for non-NIST EC and DSA.** brainpool curves now report
  their field size (e.g. 256 bits) instead of the SPKI bit-string length, and a
  DSA key reports the prime-P length (e.g. 2048 bits) with the algorithm named.
- **Signature hash empty for RSA-PSS, SHA-3 and DSA.** The hash is now read from
  the RSASSA-PSS parameters, and the DSA / ECDSA-with-SHA-3 signature OIDs are
  mapped, so the *Signature hashing algorithm* row is populated.
- **Weak-key warning used the SPKI bit string**, ~112 bits larger than the
  modulus, so a 1940–2047-bit RSA modulus slipped past the `< 2048` test. It now
  checks the true modulus length.
- **`critical` leaked into extension values.** The KeyUsage list and
  BasicConstraints row no longer show a literal `critical` entry (moved to a
  `(critical)` row-label suffix); a critical cA:FALSE now shows `cA = FALSE`
  instead of just `critical`.
- **BasicConstraints cA shown as a boolean word.** Crypt::X509 renders the cA
  BOOLEAN as `cA = 1` / `cA = 0`; the row now shows `cA = TRUE` / `cA = FALSE`
  (pathLenConstraint is kept).

### Changed
- **Config: every key is now in the sample, and the container config is split.**
  The seven keys added in 1.2.4 (`AIA_MAX_URLS`, `AIA_MAX_FETCHES`, `REQ_BUDGET`,
  `CSR_MAIL_SENDER_DOMAINS`, `CSR_MAIL_RECIPIENTS`, `CSR_MAIL_MAX_RCPT`,
  `CSR_MAIL_TOKEN_TTL`) were missing from `decode_cer.cfg.sample`; all keys are
  now present, each shown at its default. A new optional base-config layer is
  loaded before `/etc/decode_cer.cfg` when `DECODE_CER_BASE_CFG` is set and is
  overridden by it. The container uses it: image-fixed settings (OpenSSL paths,
  docroot, cache/trust layout) move to a baked read-only
  `decode_cer.base.cfg`, and the mounted `decode_cer.cfg.container` now lists
  only admin-tunable keys, each at its default. Documented in README.md and
  CONTAINER.install.md.
- **Navigation: consistent back-links atop result pages.** All "Tools" links use
  the `← Tools` (arrow) form, and the decode/PFX/JKS/online result pages now carry
  both a blue **New query** button and **← Tools** at the top — the same pair
  shown at the bottom — so starting over or returning to the picker is one click
  from the top of a result.
- **No warning spam when a new numeric config key is left blank.** The new
  `CSR_MAIL_MAX_RCPT`, `CSR_MAIL_TOKEN_TTL`, `REQ_BUDGET`, `AIA_MAX_URLS` and
  `AIA_MAX_FETCHES` keys fall back to their defaults when set empty, instead of
  emitting an `uninitialized value in numeric gt` warning to the error log.

## [1.2.3] - 2026-12-04

Consolidated release of all work since 1.0.7.

### Added
- **RFC 5280 path validation** in the trust check — name constraints, path
  length (`pathLenConstraint`) and CA key usage (`keyCertSign`), run as the
  acceptance test inside the backtracking chain walk. A path that reaches an
  anchor but fails one is **REJECTED** (distinct from UNTRUSTED); a per-leaf
  *Path validation* panel shows each check and the reason. Certificate policies,
  EKU chaining and unknown-critical-extension rejection stay out of scope.
- **CMS / PKCS#7 decoder tile** — message type, algorithms, each signer and
  recipient, attached-vs-detached content, and embedded certificates (decoded in
  full). For attached `SignedData` a *Signed content* panel extracts and inspects
  the payload (type, charset, SHA-256; text up to 128 KiB, `.eml` headers, hex
  for binary). Structural view only — nothing is verified or decrypted.
- **TLS protocol & cipher enumeration** on the live-server check (opt-in) — each
  TLS version the OpenSSL build can speak is probed and its cipher suites listed.
  Build capability is detected locally (`openssl ciphers -<proto>`) and probes
  run under a relaxed policy (`@SECLEVEL=0` / optional `TLS_ENUM_OPENSSL_CONF`)
  so legacy versions are reachable; the container's OpenSSL is built with SSLv3.
  An inventory, not a security assessment.
- **Authority Information Access (AIA)** — the decode shows the OCSP and
  caIssuers URLs; an opt-in caIssuers fetch (`ENABLE_AIA_FETCH`) completes a
  chain by fetching a missing issuer (DER or `.p7c`), marked *Fetched via AIA*,
  over the SSRF-vetted proxy path.
- **Five more X.509 v3 extensions** decoded from the DER: Name Constraints,
  Policy Constraints, inhibit-anyPolicy, Policy Mappings and Qualified-Certificate
  Statements (eIDAS set named); critical ones flagged.
- **Email this request** on a generated CSR (opt-in, `ALLOW_CSR_MAIL`) — a
  compose → preview → confirm → send flow with a generic `SMTP_*` config block,
  branded HTML + plain-text body and the `.csr` attached. Hard preview gate,
  per-send logging.
- **"Open in decoder" button** on certificates shown by the other tiles (CMS,
  live server, PFX/JKS, cached-CA, AIA) — re-posts the cert into the main
  decoder with trust validation on.
- **Upload size limit** shown on every upload form and enforced client-side
  before the request is sent (no more bare Apache 413; container ships a styled
  `ErrorDocument 413`).
- **Timing** on the live-server check (handshake + fetch, enumeration scan time),
  and the revocation-timing line moved inside the OCSP box.

### Changed
- **CSR subject hardened** — server-side validation, plain-ASCII only (portable
  substitutes suggested), per-field length caps, and a Country dropdown of ISO
  3166-1 codes, to avoid UTF8String CSRs that public CAs reject.
- **Favicon is an inline `data:` URI** — no served `css/decode_cer.svg` to deploy
  or 404; the `.svg` remains only as the e-mail logo master.

### Fixed
- **Signature hash name spelling was inconsistent.** The *Signature hashing
  algorithm* row showed `SHA384` for RSA (straight from `Crypt::X509`) but
  `SHA-384` for ECDSA. It is now normalised to the hyphenated FIPS 180-4 /
  RFC 6234 form (`SHA-384`) for every key type; the *Signature algorithm
  (OpenSSL)* row keeps its PKIX spelling (`sha384WithRSAEncryption`,
  `ecdsa-with-SHA384`). SHA-3 / SHAKE names are left untouched.
- **Certificate policies rendered a raw Perl structure.** The row printed
  `Crypt::X509`'s `CertificatePolicies` verbatim (`policyQualifiers=ARRAY(0x..)`,
  a stray leading comma on the CPS URI). It is now decoded straight from the
  `certificatePolicies` extension DER into readable lines - `Policy: <oid>`, and
  per qualifier `CPS: <uri>` or `User notice: <text>` - with the critical flag,
  for every certificate (not just EC).
- **EC public keys were mislabelled as an RSA modulus.** `Crypt::OpenSSL::X509`'s
  `modulus` returns the EC public point for a non-RSA key, so the *Public key
  size* row read e.g. `772 bits (RSA modulus)` for an ECDSA P-384 root. The RSA
  path is now gated on the RSA public-key OID; EC keys report the curve field
  size read from the SPKI namedCurve (`384 bits (EC P-384)`), and Ed25519/Ed448
  are labelled too.
- **Empty signature algorithm fields for ECDSA / EdDSA certs.** The "Signature
  encryption algorithm" and "Signature hashing algorithm" rows came straight from
  `Crypt::X509`, which only decodes the RSA PKCS#1 OIDs - for an ECDSA or EdDSA
  certificate both returned undef, so the hashing row was blank and the
  encryption row showed only the bare OID. They now fall back to the signature
  OID itself (e.g. `ecdsa-with-SHA384` -> ECDSA / SHA-384), where the hash is
  encoded in the composite algorithm.
- **`make test` aborted on a host without `CGI.pm`.** The new RFC 5280 test
  (`t/67`) hard-`use`d `CGI` and `Crypt::X509`, so on a build host lacking them
  (e.g. SLES, where `CGI` is not installed) the file failed to compile instead of
  skipping. It now installs the same minimal `CGI::escapeHTML` stub the other
  tests use and guards the openssl-backed block behind `Crypt::X509`, matching the
  suite's degrade-gracefully convention.
- **Container units pointed at a stale image tag.** `build.sh` tags the image
  `:<version>` (now `1.2.3`) and `:latest`, but the Quadlet units
  (`decode_cer.container`, `decode_cer-prime.container`), `decode_cer-ctl.sh` and
  the Kubernetes manifest hardcoded `localhost/decode_cer:1.0.9` (kube: `1.0.7`),
  so after a rebuild `systemctl start` tried to pull a nonexistent `:1.0.9` image
  and failed (exit 125). They now track **`:latest`** (which `build.sh` always
  tags), so the tag can no longer drift; a `t/50` guard rejects any pinned
  `decode_cer:<version>` in the shipped units.
- **`configure.sh`: the "e-mail a summary after refresh?" prompt ignored the
  saved value.** It always showed `[y/N]` and, on re-run, lost the configured
  sender/recipient/SMTP. It now defaults to the current state (`[Y/n]` when
  already on), pre-fills the sub-fields from the existing `--email=` flag, and a
  plain Enter keeps the setting (answering `n` now actually turns it off).
- **`make container` could not find `openssl-tls-enum.cnf`.** The Containerfile
  `COPY`s it, but `container/build.sh` never staged it into the build context, so
  the build stopped at that `COPY` (*"no such file or directory"*). It is now
  staged with the other image-config files, and a `t/50` guard cross-checks every
  bare Containerfile `COPY` source against build.sh's staging.
- **OCSP full-chain verification** — the response signer is validated against the
  issuer's full chain to a root, fixing a false **UNKNOWN** for responders (e.g.
  Sectigo) whose signer chains above the immediate issuer; `-issuer` still
  enforces delegated-responder authorization. Transient/soft failures are retried
  once and shown as a warning.
- **AIA chasing walked from `undef`** — a `my ( %seen, $cur ) = ( (), $leaf )`
  list assignment let `%seen` slurp the list, leaving `$cur` undefined (logging
  *Odd number of elements* / Convert::ASN1 warnings) and making AIA chasing a
  silent no-op.
- CSR decode no longer warns "isn't numeric" when `Crypt::PKCS10` returns the
  version as a string.

### Security
- The mail feature is off by default and must stay behind a network ACL: CR/LF
  stripped from header values, addresses format-checked, attachment re-parsed
  server-side, SMTP connection per request, and no plaintext fallback.

## [1.0.7] - 2026-12-03

Feature release: two new read-only browse tools, plus a summary index so their
lists do not re-decode every certificate on each view.

### Added
- **Trust Store Viewer** (new tool tile). Browses the primed public root stores
  (Mozilla / Chrome / Microsoft / Apple) and the enterprise CAs in
  `customer-trusted-ca.d`, in two tabs. Each public root shows which stores carry
  it (per-store badges), its trust/distrust status (including the Chrome
  SCTNotAfter constraint, with distrusted roots behind a toggle), key, expiry and
  SHA-256. Client-side filter box; click any row for the full decode; per-cert
  **PEM download**.
- **Cached CA Viewer** (new tool tile; shown when the CA cache is enabled).
  Browses the harvested intermediates/roots used for chain completion - role
  (Root / Intermediate), issuer, key, expiry, SHA-256 - with the same
  filter / detail / PEM-download affordances and a clear "caching is not trust"
  note.
- **Per-certificate detail** reuses the full decoder, so "View" shows every
  field, extension and SCT, not a reduced summary.
- **Summary index** so the viewer lists do not re-decode hundreds of
  certificates on each view: a per-process memo backed by an on-disk index under
  the cache volume (`.viewer_public.idx` / `.viewer_cache.idx` /
  `.viewer_custom.idx`), each keyed on a cheap signature of its sources (the
  trust-bundle mtimes, which change only on prime; the cache / customer dir
  file-set otherwise) and rebuilt automatically only when that changes. Browser
  distrust is recomputed per view (it depends on live data), needing no parse.

## [1.0.6] - 2026-12-01

Feature and packaging release focused on the container deployment path and on
removing several deploy-time footguns. No security regressions; the 1.0.5
hardening is carried forward unchanged.

### Fixed
- **About dialog could report an unsupported "FastCGI" run mode.** Only plain
  CGI and mod_perl are supported, but `_run_mode()` also detected and labelled
  fcgid/FastCGI environments. That branch is removed: an FCGI environment now
  reports as plain CGI, and the README no longer lists FastCGI as a run mode.
- **`make` failed to parse on AIX.** The container postamble used GNU make's
  `?=` operator, which AIX make rejects ("Dependency line needs colon…"),
  breaking `make`, `make test` and `make install` for the native AIX build even
  though the container targets are Linux-only. `Makefile.PL` now emits the whole
  container block only on Linux; AIX (and every other non-Linux platform) gets a
  Makefile with just the normal build/test/install/doc targets.
- **No spinner on the online certificate check.** Pressing *Fetch certificate*
  left the page with no feedback for the 3-5 s the TLS fetch and trust/revocation
  checks take, until the result page (which has its own spinner) arrived. The
  submit handler now recognises the online-check form (`p_host`) and shows the
  overlay immediately, labelled "Fetching certificate…"; the decode tools set
  their own "Decoding…" text so the two never bleed together on a back-button
  restore.
- **Prime e-mail never sent under Quadlet, and not on manual prime.** The
  `decode_cer.env` file (where `PRIME_ARGS=--email=…` lives) was never loaded by
  the Quadlet units — `decode_cer.container` carried only inline `Environment=`
  lines with `PRIME_ARGS` commented out — so `prime_trust.pl` always ran without
  `--email`. The units now load the env file via `EnvironmentFile=`, making it
  the single config surface for both the Quadlet and the ctl/podman-run paths.
  Separately, `decode_cer-ctl.sh prime` uses `podman exec`, which does not
  inherit the container's start-up environment, so it now forwards `PRIME_ARGS`
  (and `CERTCACHE_SMTP_PASSWORD`) explicitly, and the entrypoint recovers
  `PRIME_ARGS` from PID 1 as a fallback — so the on-demand prime mails exactly
  like the scheduled one.
- **Quadlet unit and kube/ctl image tags were stuck at `1.0.5`.** Bumped the
  `Image=` / `image:` / ctl `IMAGE` defaults to `1.0.6` so a fresh deploy runs
  the built image.
- **`make test` failed on hosts without `CGI.pm`** (e.g. SLES 15, Perl 5.26,
  where CGI is no longer core). `t/19-spki-match.t` carried a vestigial
  `use CGI ()` even though it defines its own `esc()`; the import is removed, so
  the whole suite now runs with no CGI installed (the application still needs
  CGI at run time — only the tests no longer do).
- **Internal-CA trust directory only read `*.pem`.** A root dropped into
  `customer-trusted-ca.d` as `.crt`, `.cer`, `.cert` or `.der` (or in binary DER
  form) was silently ignored, so a local certificate chaining to it verified as
  untrusted. The loader now accepts those extensions and falls back to raw DER
  when a file holds no PEM block. Downstream validation is unchanged, so this
  only widens which anchor files are seen, never which chains verify.
- **`ENABLE_PROXY is deprecated; use ENABLE_PROXY` self-referential warning.**
  The config loader matched the deprecated-alias table before the canonical
  table and compared keys case-insensitively, so a canonical key that also
  appeared as its own alias warned about itself. Canonical names now win and the
  alias table holds only genuine renames.
- **CSS/font 404s under a vhost root.** Assets were requested under a hard-coded
  `/decode_cer/` prefix and `@font-face` pointed at a fixed `/fonts`. `URL_BASE`
  now defaults to `''` (vhost root) and a new `FONTS_BASE` (default `/fonts`)
  drives the emitted `@font-face`. The IBM Plex faces are shipped with the
  package; their OFL-1.1 notice is in `COPYING`.
- **Help-page sidebar** was neither sticky nor flush to the window edge
  (`.layout` was centered with `margin: 0 auto`); it is now left-anchored.
- **`build.sh` / `entrypoint.sh` / `decode_cer-ctl.sh` lost their execute bits**
  in the tarball, so `make container` failed with `Permission denied` (exit
  126). Execute bits are restored and guarded by `t/56-file-modes.t`.
- **`imageconvert.pl` and `render-doc.pl` shipped read-only (`0555`)** - runnable
  but not owner-writable, so they could not be edited in place after extraction.
  Both are now `0755`, and `t/56-file-modes.t` now asserts the exact mode `0755`
  (not merely the execute bit) for every shipped script, catching a read-only
  regression too.
- **`HEALTHCHECK` dropped** when buildah defaulted to the OCI format; the build
  now pins `--format docker`.
- **OpenSSL recompiled on every `make container`.** OpenSSL 3.5.9 is now built
  once into a dedicated base image (`decode_cer-openssl:<ver>`, via
  `Containerfile.openssl`) and `COPY --from`'d into the app image; subsequent
  builds print `>> reusing OpenSSL base image`.
- **Quadlet install glitches.** `ContainerName=decode_cer` is set so the unit's
  container resolves by name; `decode_cer-ctl.sh` resolves `systemd-%N` as a
  fallback; `prime` runs as root inside the container so it can write the
  persistent volume; the docs' `cp ... ~/.config/containers/systemd/` gains the
  missing `mkdir -p`.
- **`prime --email` did not send.** The argument carried a space
  (`--email from=...`) that systemd/shell split; it is now `--email=from=...`
  everywhere.

### Changed
- **The container now includes a JRE by default (`WITH_JAVA=1`).** The JKS/JCEKS
  keystore tab works out of the box; the image is correspondingly larger. Build
  with `make container WITH_JAVA=0` to drop the JRE for a smaller image. (The
  build still prints a note when it omits Java.)

### Added
- **Configurable container subnet.** Podman's default bridge is `10.88.0.0/16`;
  on a site that routes that range the container became unreachable. A new
  `decode_cer.network` Quadlet unit puts the container on its own network with an
  editable `Subnet=` (default `10.89.0.0/24`), wired into both `.container`
  units via `Network=`. The ctl/`podman run` path honours `SUBNET=` / `NETWORK=`
  from `decode_cer.env` (auto-creating the network). `container_uninstall` lists
  the leftover `podman network rm decode_cer`. Documented in §9.1.
- **Directory / mount / permission map** (`CONTAINER.install.md` §4.4): every
  host and in-volume directory the deployment uses, with owner, mode and
  read-only vs read-write status - the read-only `/etc/decode_cer` config tree
  and the single writable `decode_cer-cache` volume (`cache/`, `crl/`, `tmp/`,
  `trusted-ca.d/`).
- **`make container_uninstall` now reports what it did NOT remove.** It prints
  concrete removal commands for the built images (`localhost/decode_cer` and the
  `decode_cer-openssl` base), any stray container, the optional host-scheduled
  prime units, and — with `PURGE=1` — the volume or config dir if they could not
  be removed, plus a reminder to uninstall the other scope if used.
- **The build warns when it omits Java.** `make container` without `WITH_JAVA=1`
  now prints a note that the JKS keystore tab will be absent and how to enable
  it, so the missing tile is no longer a surprise (JKS needs a JRE in the image;
  it is a build option, not runtime config, so `make container_configure` cannot
  add it).
- **`make container` forwards `WITH_JAVA` / `OPENSSL_SHA256` / `BUILD_FORMAT`**
  so it matches the manual build steps.
- **`make container_install` / `container_uninstall` / `container_configure`.**
  `container_install` creates `/etc/decode_cer{,/tls,/customer-trusted-ca.d}`,
  installs the Quadlet units and `decode_cer-ctl.sh`, and prompts before
  overwriting existing config (backing up to `.bak`; `FORCE=1` to overwrite,
  non-TTY keeps). `container_configure` runs an interactive editor that writes
  `decode_cer.env` + `decode_cer.cfg` from the templates. All `container_*`
  targets refuse to run on non-Linux (e.g. AIX) or without a suitable podman
  (`preflight.sh`).
- **`decode_cer.env.container` template** (commented, `### MUST CHANGE ###` on
  required keys).
- **`ENABLE_ONLINE_CHECK` and `LOCAL_NETWORK`** added to the container config
  template and documented (online-check availability; proxy-exclude list).
- **About dialog shows the deployment environment** (Native / Container
  (Podman|Docker)) via a new `_deploy_env()`.
- **Apache 2.2 and 2.4 `certtool.conf` samples** (mod_perl, replacing the old
  fcgid config).
- **Container runtime install notes** for SLES 15 SP7 and Rocky/RHEL 10.

## [1.0.5] - 2026-11-29

Follow-up security release addressing an external re-audit of 1.0.4. Fixes two
regressions introduced in 1.0.3/1.0.4 and hardens several residuals. Optional
one-time cleanup on upgrade: `rm -f /www/certcache/crl/*.idx` (see the README).

### Fixed (regressions)
- **N2: the shipped Apache config did not parse.** `httpd-decode_cer.conf` 
  carried trailing comments on the `LimitRequestBody` / `RLimitCPU` / 
  `RLimitMEM` directive lines, which Apache rejects, so a container built 
  from 1.0.4 would not start (and the L7 limits were never in effect). The 
  comments are now on their own lines.
- **N1: the root-run trust primer could be redirected by a symlink.**
  `prime_trust.pl` runs as root but writes the per-certificate completion 
  files into the web-writable cache. It opened a predictable `"$path.$$.tmp"` 
  with `>`, so a symlink planted there by the web user could make root overwrite 
  an arbitrary file. `write_file` now creates the temp with `O_CREAT|O_EXCL|
  O_NOFOLLOW` under an unpredictable name, hands the file to the cache dir's
  owner with an fd-based `chown` (so no root-owned file is left behind and no
  recursive chown is needed), and the remaining `chown -R` is now `-h`
  (symlink-safe). The atomic rename never follows a destination symlink.

### Security
- **F6: CA-cache poisoning by a direct client.** Trust verification walked the
  chain greedily and took the first signing candidate, so a planted look-alike
  intermediate (real subject + key, issued by an unrelated root) could flip a
  TRUSTED verdict to UNTRUSTED. The walk now does a depth-first climb with
  backtracking (`_trust_climb`): it explores every signing candidate and returns
  TRUSTED if any path reaches an anchor, so a look-alike cannot hide the genuine
  path. The search is bounded by depth and an overall node-expansion budget, so 
  a crafted dense signing graph cannot make it blow up. The same-origin write 
  gate now accepts only `Sec-Fetch-Site: same-origin`
  (not `same-site`/`none`), and the online check runs only for a same-origin
  POST, so a cross-origin or GET request can no longer make the server connect
  out.
- **F4: a slow-request variant.** `cert_signed_by` fell through to an `openssl`
  fork whenever the issuer key type differed from the signature type (a 64-cert
  RSA-key/ECDSA-sig input took ~2m30s). Since a type mismatch means the issuer
  cannot have produced the signature, it now returns "not signed" immediately;
  the openssl fork is reached only when the key will not load or CryptX throws.
- **F3: a pre-upgrade CRL index was honoured on a failed fetch.** `_crl_load`
  kept any cached index as the stale fallback, including a pre-1.0.3 index with
  no signature-verified flag, so a revoked certificate could show as "good" when
  the distribution point was unreachable. Only a verified index is kept now.
- **F7: the conversion temp-dir fallback was not validated.** When `CONV_TMP` is
  unsafe, `conv_tmp_dir` fell back to a predictable `<tmp>/decode_cer-<uid>` and
  used it even if another user had pre-created it world-writable. It now creates
  the fallback with `mkdir(0700)`, reuses an existing one only when it is ours
  and not world-writable, and otherwise uses a fresh private random directory.
- **L1: a web-writable trust-anchor directory is now caught.** Trust loading
  refuses (fail closed) a group/world-writable anchor directory and warns loudly
  when the directory is owned-and-writable by the web user (the wrong-migration
  symptom).
- **F5: trailing-dot host normalisation.** The online check stripped a trailing
  dot only in one code path, so `localhost.:5432` could be forwarded to the 
  proxy verbatim. The dot is now stripped at the single host parse point.
- **L4:** the temp-file reaper now also removes stranded `cvcrl*` CRL-verify
  temp files.
- **N3:** the Kubernetes manifest (`decode_cer-kube.yaml`) is migrated to the
  L1 trust-dir layout (`PFX_EXPORT_LEGACY = 0`, `CA_CACHE` under `cache/`,
  `TRUSTED_CA_DIR` set); all container image tags are bumped off 1.0.3.

Still residual (documented, lower exposure): F2 key-usage / path-length / name-
constraint checks, and HTTPS CRL/OCSP connection pinning.

## [1.0.4] - 2026-11-29

### Added
- **"Delivered by server" pill.** In the online check, every certificate the
  host actually sent in its TLS handshake now carries a blue *Delivered by
  server* pill, the complement of the grey *Cached* pill shown on certificates
  that had to be completed from the local CA cache. This makes the provenance of
  each chain certificate explicit (served vs. cache-completed). The pill appears
  only in the online check; pasted/uploaded chains are unaffected.
- **Download-TTL countdown.** On the pages that hold a server-side private-key
  bundle (the generated-CSR key panel and the decoded-certificate conversion
  panel), a centered *Download TTL: hh:mm:ss* clock in the title bar counts down
  how long the download links stay valid before the bundle is reaped
  (`$CONV_BUNDLE_TTL`). It is shown only where the TTL really deletes something.
- **Test suite can be pointed at a specific `openssl` (and `keytool`).** The
  openssl-backed tests resolve the binary via `t/testlib.pl` (`find_openssl` /
  `find_keytool`): `$DECODE_CER_OPENSSL` → `$OPENSSL` → common locations
  (`/usr/bin`, `/usr/local/openssl/bin`, `/opt/freeware/bin`, `/usr/local/bin`)
  → `$PATH`. Previously four of them hard-coded `/usr/bin/openssl` and silently
  skipped on hosts (such as AIX) where the real build lives elsewhere. Run the
  suite against a specific build with either form:
  `make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl` or
  `DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl prove -I. t/`.

### Changed
- **No password field is browser-autofillable.** Every password input (decode
  password, PFX/JKS store and key passwords, CSR key password, and all the
  conversion/download passwords) now sets `autocomplete="off"` plus the
  password-manager ignore hints (`data-lpignore` / `data-1p-ignore` /
  `data-bwignore` / `data-form-type="other"`). Because the browsers' own
  autofill ignores those, a small script also clears any pre-filled value and
  keeps each field read-only until the user focuses it, which suppresses
  autofill in Firefox, Chrome and Edge. The fields start empty.
- **Documentation wording.** The em-dash-heavy prose in the docs was rewritten
  with ordinary punctuation (commas, colons, semicolons), keeping em-dashes only
  in each document's hero line, for a more natural read.

### Fixed
- **Conversion downloads showed a raw error page.** When a download session had
  expired (the server-side key bundle was already reaped), or when conversion
  was requested without HTTPS + "Allow conversion", the handler returned a
  `text/plain` 4xx, which Apache wrapped in its own raw `ErrorDocument`, dumping
  HTML source into the browser. Both cases now render a proper, styled page
  (HTTP 200) with a *New query* action, matching the rest of the tool.
- **Encrypted-key download with no password.** Requesting an AES-256 encrypted
  private key (`key_enc` / `key_der_enc`) without entering a password now shows 
  a styled *Password required* banner and lets the user enter one, instead of
  producing an unusable file.
- **Proxy mentioned only when one is configured.** The decoding spinner's
  revocation note and the OCSP result note now append "through the proxy" /
  "(via the proxy)" only when a proxy is active; a direct deployment no longer
  refers to a proxy that is not there.
- **Documentation tables rendered a phantom column.** A table cell containing a
  literal `|` inside an inline code span (e.g. the footer example
  `` `decode_cer vX.Y.Z | openssl vX.Y.Z` ``) was split on that pipe by the
  Markdown renderer, adding a stray column that shifted the whole table (the
  `$CONTACT_EMAIL` row in the configuration table). `render-doc.pl` now splits
  table rows only on pipes outside code spans and honours `\|`, and normalises
  every row to the header's column count.
- **Wide configuration tables overflowed the page.** Long inline-code values
  (e.g. the `$VALIDITY_PERIODE` schedule) were set `white-space:nowrap`, forcing
  horizontal scrolling. Such values now wrap; the identifier (first) column 
  still stays on one line.

## [1.0.3] - 2026-11-29

Security release addressing an external audit. Delivered in stages. **Upgrading
from 1.0.1 requires a one-time directory/config migration: see "Upgrading from
1.0.1 to 1.0.3" in the README.**

### Security: trust-anchor directory model (L1)

- **Trust anchors are no longer web-writable.** Previously the primed trust
  bundles lived in the web-user-writable `CA_CACHE`, so a web-user write
  primitive could replace the trust anchors. They now live in a **root-owned**
  `TRUSTED_CA_DIR` (default `/www/certcache/trusted-ca.d`) under a **root-owned
  parent**, with only the caches (`cache/`, `crl/`, `tmp/`) web-writable.
- **New config keys** `TRUSTED_CA_DIR` and `MOZILLA_CA`. The five vendor keys
  (`MOZILLA_CA`/`CHROME_CA`/`MICROSOFT_CA`/`APPLE_CA`/`CHROME_DISTRUST`) now
  default to `$TRUSTED_CA_DIR/<name>`, so you normally set only `TRUSTED_CA_DIR`.
  `TRUST_CA` is now purely an optional *extra* admin bundle, not the Mozilla
  fallback. 
  Defaults: `CA_CACHE=/www/certcache/cache`, `CONV_TMP=/www/certcache/tmp`.
- **`prime_trust.pl`** gains `--trust-dir` and runs as root: bundles go to the
  root-owned trust dir, the completion cache to the web-writable cache dir.
- The **container entrypoint** lays this out automatically and runs the primer
  as root; just pull the new image.

### Security: stage 1

- **Keystore alias injection (critical).** An alias read from an uploaded Java
  keystore was passed to `keytool` unchecked; an alias beginning with `-`
  (e.g. `-J-showversion`) was treated as a JVM option, code execution as the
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

### Security: stage 2

- **Issuer selection ignored non-CA certificates (false trust).** Chain building
  could pick a leaf or other non-CA as the "issuer" of the next certificate; a
  bundle could be arranged so a walk reached a trusted self-signed root through
  certificates that are not CAs. Candidate issuers must now be CAs
  (`cert_is_ca`) before a signature is even checked, the self-signed test
  additionally requires the certificate to sign itself, and a **leaf** counts as
  trusted only on an exact fingerprint match, never via a same-key shortcut.
- **CRLs are now authenticated before use.** A downloaded CRL is accepted only
  when OpenSSL verifies it against its issuer (`crl -CAfile … verify OK`);
  an unverified CRL is cached as `UNVERIFIED` and never used to assert revocation
  status, and the cached-validity window is capped so a verified CRL is
  re-checked at least weekly. Revocation can no longer be forged or suppressed
  with an unsigned CRL.

### Security: stage 3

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
  host that resolves to an address we cannot clear is refused rather than 
  fetched. Both the direct and proxied paths vet the resolved address.

### Security: stage 4

- **CA-cache writes require a same-origin POST (CSRF / cache poisoning).** The
  shared CA-completion cache is written only when the request is a same-origin
  POST (`_same_origin_post`, via `Sec-Fetch-Site`/`Origin`); a cross-origin page
  or a GET link can no longer poison or flood it. Decoding and rendering are
  unaffected, only the persistent write is gated.
- **Conversion temp dir and bundle are used only when we own them.** The temp
  directory is rejected (and a private per-uid fallback used) if it is not
  owned by the web user or is group/world-writable, and an encrypted conversion
  bundle is read back only when the on-disk file is ours and not world-writable,
  so a file planted by another local user is never `Storable::thaw`-ed.
- **Keystores are HTTPS-only (L5).** The Java KeyStore tool is offered and its
  uploads processed only over HTTPS, matching the existing PKCS#12 rule, so a
  keystore and its store password are never accepted over plaintext HTTP.

### Security: configuration & hardening (L6–L8)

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
  every available store, the configured/Mozilla, Chrome, Microsoft and Apple
  root stores plus a drop-in customer/enterprise directory, with a per-store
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
  compression (flagged if not NONE), secure-renegotiation support, and, on TLS
  1.2, extended-master-secret status, plus the OCSP-stapling status. An optional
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
