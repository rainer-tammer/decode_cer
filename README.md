# decode_cer

decode_cer is a self-hosted, server-side inspection toolbox for X.509
certificates, keystores (PKCS#12, JKS/JCEKS), JOSE (JWK/JWT), OpenPGP public
keys, SSH keys/certificates, and live TLS/SSH handshakes. It works offline by
default and needs no Java, no `gpg` and no client-side crypto. It performs the
checks described in [Scope and trust model](#scope-and-trust-model) and is not
a browser-grade path validator.

Author: Rainer Tammer · License: GNU GPL v3 (see `LICENSE`)

---

## Scope and trust model


decode_cer is a **self-hosted inspection toolbox** — **not** a certificate
authority and **not** a browser. It reads, inspects, converts and cross-checks
certificates and related PKI objects; its **core decoding and trust checks run
fully offline**, and it **issues no certificates**. Building a chain and judging
it against the trust stores needs no network; looking up revocation and fetching
a missing issuer are separate, optional network steps. The only outbound
connections are **opt-in**: revocation lookups (OCSP/CRL), AIA issuer-chasing,
the live-server check, the SSH cipher test, sending a generated CSR by e-mail,
and the two refresh scripts (`prime_trust.pl` for the trust stores,
`tools/gen_ssh_audit_db.pl` for the SSH ratings). Each is off by default, and
every connection to a target taken from a request or a certificate is
SSRF-guarded; nothing else leaves the host. Knowing exactly what its trust verdict
does — and does not — mean keeps it from being mistaken for a browser-grade path
validator.

**What the trust verdict means.** For each root store (Mozilla, Chrome, Microsoft,
Apple, and any customer store) the tool reports **store membership + a
signature-verified chain + a defined subset of RFC 5280 path validation**:

- the chain is built by **signature-verified** issuer resolution and must **reach
  an anchor in that store** (matched by fingerprint *or* public key, so a
  cross-signed root counts) — otherwise **UNTRUSTED**;
- it is checked for **validity dates**, **name constraints** (permitted/excluded
  dNSName, iPAddress, rfc822Name, URI, directoryName), **path length**
  (`pathLenConstraint`), **CA capability** (`basicConstraints cA:TRUE` with
  `keyCertSign`) and **EKU nesting** (`ENFORCE_EKU`, on by default). A violation
  is **REJECTED**, and so is a critical extension the tool cannot process when
  `STRICT_CRITICAL_EXT = 1`;
- a store's own **distrust metadata** (e.g. Chrome's SCTNotAfter) can mark an
  otherwise-member certificate **DISTRUSTED**.

Separately from the verdict it also surfaces a **service-identity match**
(DNS/IP SAN, RFC 9525, with an optional strict SAN-only mode) and an optional
**purpose-suitability** verdict, **weak-key** and **SHA-1-signature** warnings, revocation via **CRL/OCSP** (a
lookup that cannot complete is a **warning**, never a silent `good`), and the full
extension set.

**What it deliberately does *not* do — so a pass is *not* a browser's verdict:**

- **Browser-specific acceptance policy** — it reports store *membership*, not any
  single browser's full accept/reject decision.
- **Certificate Transparency enforcement** — each embedded SCT's **signature is
  verified** against the CT log list (when primed), and Chrome's SCTNotAfter
  *distrust* is applied to the trust verdict. The browser **CT policy** (SCT
  count-by-lifetime, log qualification and operator diversity) is **assessed and
  shown separately** as a *compliant / not-compliant / indeterminate* verdict, but
  it is an **assessment, not enforcement**: it **never changes the trust verdict**,
  a browser may decide differently, and **inclusion-proof verification** and
  **handshake/OCSP-delivered SCTs** remain out of scope. So the SCT badge reports
  signature validity, and the separate CT-policy line reports decode_cer's read of
  the policy — neither is a browser's final accept/reject.
- **Certificate policy enforcement**: policies are evaluated along the path as
  RFC 5280 asks for (mappings and constraints included) and shown, but they
  **never change the trust verdict**. Which policies are acceptable is the
  decision of the relying party.
- **Issuance** (self-sign, sign-a-CSR, ACME) and **private-key storage**
  (PKCS#11 / HSM).

See **Validation & check flows → Trust verification** below for the exact
per-verdict rules and the "membership is not a browser verdict" note.

---

## A short introduction to certificates


*New to this topic? This section is a self-contained primer. If you already work
with PKI, skip ahead to [Scope and trust model](#scope-and-trust-model).*

**The problem: whose key is this?** Secure communication on the Internet rests on
*public-key cryptography*. Each party owns two keys: a *private key* it keeps
secret, and a *public key* it gives out freely. The two form a matched pair.
Something scrambled with the public key can only be unscrambled with the private
one, and a message signed with the private key can be checked by anyone who has
the public key. This is wonderfully convenient, until you ask one awkward
question: when a website sends you *its* public key, how do you know the key
really belongs to that website, and not to an attacker sitting in the middle of
your connection? If you cannot answer that, the attacker simply hands you *their*
key, pretends to be the site, and quietly reads everything you send. Public-key
cryptography solves the secrecy problem but leaves an *authenticity* problem
behind: a public key is only useful once you are sure whose it is.

**The idea: let someone you trust vouch for the key.** We solve this the same way
society solves it offline. You have never met the clerk at a foreign bank, yet he
trusts your passport to identify you, because a government you both recognise
issued it and stamped it in a way that is hard to forge. A **certificate** is the
digital version of that passport. It is a small document that says, in effect,
*"the public key printed here belongs to this named owner,"* and it is
**digitally signed** by a trusted third party called a **Certification Authority
(CA)**. Because the CA signed it with *its own* private key, anyone can verify
that signature with the CA's public key, and nobody can alter the contents without
breaking it.

**What is inside.** Stripped of its formatting, a certificate (the standard
format is called **X.509**) holds just a handful of fields:

- the **subject**: who the certificate is about (for example the domain
  `www.example.com`);
- the subject's **public key**;
- the **issuer**: which CA vouches for it;
- a **validity period**: a "not before" and a "not after" date;
- and the **issuer's digital signature** over all of the above.

That really is all a certificate is: a signed statement binding an identity to a
public key.

**But who vouches for the CA?** Checking the site's certificate only moves the
question up one level: to verify its signature you need the CA's public key, and
now you must trust *that*. The answer is a **chain of trust**. The CA has a
certificate of its own, signed by a higher CA, whose certificate is signed by a
higher one still, and so on, until you reach a **root CA** whose certificate is
*self-signed*. You trust the root not because someone signed it, but because its
certificate ships with your operating system or browser in a carefully curated
list called a **root store**. Verification therefore walks the chain upward, from the
site's **leaf** certificate through one or more **intermediates** to a root,
checking each signature in turn, and it succeeds only if the top of the chain is a
root your system already trusts. (Root keys are precious, so in practice they are
kept offline and used only to sign a few intermediate CAs, which do the everyday
work of issuing certificates. That is why a real chain usually has three or four
links, not two.)

**A few more checks.** A valid signature is necessary but not sufficient. A
careful verifier also confirms that *today's* date falls inside the validity
period, that the name you actually visited matches the certificate's subject, and
that the certificate has not been **revoked** (withdrawn early by its CA, for
instance because the private key was stolen). Revocation is published through
**Certificate Revocation Lists (CRLs)** and the **Online Certificate Status
Protocol (OCSP)**.

**Where this tool fits in.** All of this normally happens silently inside your
browser, which shows you only a padlock. `decode_cer` pries the process open: you
paste or fetch a certificate, and it lays out every field in plain sight, rebuilds
the chain, checks each signature up to the root stores, matches the name, and
looks up revocation, so you can *see* why a certificate is trusted or not,
instead of taking the padlock's word for it. The same page also handles a
certificate's close relatives: the **certificate signing request (CSR)** a subject
sends to a CA to ask for a certificate, the raw **public and private keys**, and
the container files that bundle them, such as **PKCS#12** (`.p12`/`.pfx`) and
**Java keystores**.

---

## Features

This chapter is the overview: one entry per tool and per group of checks, each
with a pointer to the chapter that describes it. `Features.md` lists every
feature in short form.

- **Tile-based landing screen.** The home page opens on a responsive grid of
  tool tiles, Decode PEM / DER, Generate CSR, PKCS#12/PFX, Java KeyStore,
  CMS/PKCS#7, Cisco config, JWK/JWKS, JWT / JWS, OpenPGP Key-tools,
  SSH Key-tools, SSH Cert-tools, Check a live server, SSH cipher test,
  Trust Store Viewer, Cached CA Viewer, Reference data and Glossary (only
  the ones the deployment supports are shown), each
  with a short description and a *Run tool* button. Picking a tile opens just
  that tool's form, selected server-side via `?tool=<id>` (no extra client-side
  script, and each tool is bookmarkable). A **Tools** button sits beside every
  **New query** button: *Tools* returns to the picker, *New query* reopens the
  current tool's blank form.
- **About dialog** (click the title-bar logo): shows the tool version, the
  OpenSSL version, the server **run mode** (plain CGI or mod_perl, the two
  supported modes, auto-detected), a link to the source code on GitHub, the
  copyright and the GPLv3+ licence.
- **Decode PEM / DER**: one or many certificates, CSRs, CRLs, private and public
  keys, DH / EC parameters and OCSP responses, pasted or uploaded, as PEM or
  DER. Chains are built, and a key or a request is matched to its certificate.
  See [Decode PEM / DER](#decode-pem--der).
- **Checks on each certificate**: security warnings, the validity-period limit
  of the issue date, service identity (RFC 9525), purpose (EKU) and
  intercepting-proxy detection. See
  [Checks on a certificate](#checks-on-a-certificate).
- **Trust verification**: pure Perl, against the Mozilla, Chrome, Microsoft and
  Apple root stores and your own enterprise roots, aware of cross-signing and
  of browser distrust dates. See [Trust verification](#trust-verification).
- **Revocation**: opt-in CRL and OCSP checks. See [Revocation](#revocation).
- **Certificate Transparency**: embedded SCTs are shown, their signatures are
  verified and a CT policy verdict is given, for display only. See
  [Certificate Transparency](#certificate-transparency-sct-signature-verification).
- **CSR generator** (`New CSR` button on each end-entity certificate): opens a
  separate screen primed with the certificate's Subject and SAN, editable, with
  select boxes for a new key (RSA 2048/3072/4096 or EC P-256/384/521) and the
  signature digest, or paste an existing private key for a same-key renewal. The
  CSR is public (shown and downloadable); a newly generated private key is HTTPS +
  "Allow conversion" gated and never shown on the page. See *Generating a CSR*.
- **PKCS#12 / PFX** and **Java KeyStore** (`.jks` / `.jceks`, read and written
  by the tool itself, no Java): decode the contents and check that the key
  matches its certificate. See [PKCS#12 / PFX](#pkcs12--pfx) and
  [Java KeyStore](#java-keystore).
- **CMS / PKCS#7**: a structural view of a signed or enveloped message or a
  certificate bundle. See [CMS / PKCS#7](#cms--pkcs7).
- **Cisco config** — extract the certificates embedded in a Cisco **IOS /
  IOS-XE / ASA** configuration. Paste the configuration or upload one or more
  config files (the picker is unfiltered, since Cisco TFTP dumps are commonly
  extensionless such as `router-confg`).
  - **What it extracts** — every certificate stored as **hex DER**: the blocks
    under `crypto pki/ca certificate chain <name>`, between a `certificate [ca |
    self-signed | …] <serial>` line and `quit`. The hex is unpacked to DER and
    accepted when it is an even length and begins with a DER `SEQUENCE` long-form
    length (`30 81/82/83/84`); the serial on the `certificate` line is metadata,
    not part of the DER. If the pasted text has no Cisco blocks it falls back to
    the normal PEM/DER handling.
  - **Decode & check** — each certificate is decoded in full through the normal
    per-certificate view, so chain building, trust verification and the hygiene
    **Security warnings** apply exactly as for a pasted PEM (the extractor is just
    a front end that feeds the shared pipeline).
  - **Save** — each certificate carries **PEM** and **DER** download buttons in
    its header. They are public certificates (no key material), so the download
    is a client-side `data:` URI and needs none of the HTTPS / *Allow conversion*
    gating used for key-bearing conversions.
- **JWK / JWKS viewer**: a JSON Web Key or key set with its thumbprint and any
  embedded certificate chain. See [JWK / JWKS viewer](#jwk--jwks-viewer).
- **JWT / JWS decoder** — paste one or more JSON Web Tokens (compact or JSON
  serialization). Shows the header with the algorithm rated, the claims with
  their meaning and times read against the clock, and **verifies the
  signature** (HS / RS / PS / ES / EdDSA / ML-DSA) with a JWK / JWKS, a PEM public key, a
  certificate, the token's own `x5c`, or — over HTTPS only — an HMAC secret.
  Security notes for `alg: none`, a missing or far-off `exp`, short HMAC
  secrets, small RSA keys, `jku` / `x5u` and unknown `crit`. Nothing is fetched
  or stored, and there is no PDF report. *On by default (`ENABLE_JWT`); see
  [JWT / JWS decoder](#jwt--jws-decoder).*
- **OpenPGP Key-tools** — paste or upload an OpenPGP / GnuPG public key
  (v4 or v6, armoured or binary). Shows the algorithm and size, fingerprint and
  key ID, user IDs, subkeys, expiry, usage and preferences; **verifies every
  self-signature** with CryptX (no `gpg` needed), rates the key, hashes and
  cipher preferences, groups weaknesses into security notes and always shows the
  packet structure. Optionally **verifies a detached or cleartext signature**
  made with the key (v4 and v6). Optional PDF report. Secret keys are refused.
  *On by default (`ENABLE_OPENPGP`); see
  [OpenPGP Key-tools](#openpgp-key-tools).*
- **SSH Key-tools** (`ENABLE_SSH_KEY`, on by default; HTTPS only). Decode, generate
  or convert SSH keys in **OpenSSH** and **PuTTY (`.ppk`)** format, entirely with
  CryptX (no `ssh-keygen`/`puttygen`), with a colour-coded **key-strength rating**
  on the decode view. **Decode** also handles **FIDO / security-key (`sk-*`)** keys
  (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) &ndash; an
  `sk-*` public line or an `id_*_sk` file &ndash; showing the FIDO application, a
  hardware-backed note, and the touch / user-verification flags. See the *SSH
  Key-tools* section for the formats, the rating model, the key-type advisory and
  key handling.
- **SSH Cert-tools** (shares `ENABLE_SSH_KEY`, on by default; HTTPS only). Decode
  an OpenSSH certificate (`*-cert-v01@openssh.com`, e.g. an `id_*-cert.pub`) and
  inspect it in full: the certified subject key and the signing CA key (type,
  size, parameters, fingerprints, `authorized_keys` form), serial, role,
  principals, validity window (with a current-time valid / not-yet / expired
  status), critical options and extensions. Every key family (RSA, DSA, ECDSA,
  Ed25519/Ed448 and the `sk-*` variants). Rates the subject key, the CA key and
  the **signature algorithm** (flagging the SHA-1 `ssh-rsa` CA signature), and
  **verifies the signature** against the embedded CA key. An **optional** trusted
  CA public-key box turns that into a trust check (*in your trusted set* /
  *unknown CA*). Pure wire-format parse with CryptX; nothing is uploaded or
  stored. See the *SSH Cert-tools* section.
- **Check a live server**, opt-in: the chain a TLS server really serves, with
  an optional scan of its protocols and cipher suites and, as another option, the
  recommendations of the BSI, NIST, the NSA and the NCSC side by side. See
  [Check a live server](#check-a-live-server) and
  [Government ratings](#government-ratings-online-check).
- **SSH cipher test** (server audit; `SSH_AUDIT_ENABLE`, **off by default**, HTTPS
  only). Connects to an SSH server and rates the algorithms it offers &ndash;
  host-key, key-exchange, cipher and MAC for **SSHv2**, cipher set for **SSHv1**
  &ndash; as good / legacy / weak, with an overall verdict. Only the cleartext
  handshake is read (banner, `KEXINIT`, or the SSHv1 `SMSG_PUBLIC_KEY`); no key
  exchange, encryption or login is performed. Pure Perl, no `ssh-audit`/Python at
  run time.
  - **SSHv1 is always weak** (broken CRC-32 integrity / insertion attack,
    CVE-1999-1085; removed from modern SSH). Its mere availability is the finding.
  - **Target** is a hostname or an IP literal. Because decode_cer usually runs on
    an internal host, **RFC1918 and IPv6 ULA are allowed** (they are the targets);
    loopback, APIPA / link-local (incl. cloud metadata), multicast, broadcast and
    reserved ranges are always blocked, IPv4-mapped IPv6 is re-checked, and a
    hostname is resolved first with the connection pinned to the validated
    address. Optional `SSH_AUDIT_TARGET_CIDRS` (positive allow list) and
    `SSH_AUDIT_BLOCK_EXTRA` refine this.
  - **Ports** are limited by `SSH_AUDIT_PORTS` (exact ports + `N-M` ranges,
    default `22`); connect and read timeouts are configurable.
  - **Ratings** are loaded from `$SSH_AUDIT_DB` (default
    `/www/certcache/ssh_rating/ssh_audit_db.txt`, `0644`; a copy ships in
    `data/ssh_audit_db.txt`), derived from
    ssh-audit (MIT; see `COPYING`). The result shows a generated-on / source
    footnote, and a **View rating list** button shows the whole table. Regenerate
    it with `tools/gen_ssh_audit_db.pl` (downloads ssh-audit's `ssh2_kexdb.py`,
    proxy- and config-aware). Full details in the *SSH cipher test* section below.
  - **Government ratings**, an option on the form: the recommendations of the BSI, NIST,
    the NSA and the Canadian Cyber Centre side by side.
- **Trust Store Viewer** and **Cached CA Viewer**: read-only lists of the trust
  anchors and of the cached CA certificates; **Reference data** shows what the
  refresh scripts have downloaded and how old it is. See
  [Trust Store Viewer and Cached CA Viewer](#trust-store-viewer-and-cached-ca-viewer).
- **PDF report** and **conversion / download**: a report of a result as one PDF,
  and the certificate, key and chain of a result in other formats. See
  [PDF report, conversion and download](#pdf-report-conversion-and-download).

---

## Usage


The home page opens on a grid of **tool tiles**, one per tool. Click a tile's
*Run tool* button to open its form. On any page, **New query** reopens the
current tool's blank form and **Tools** returns to the tile picker. A tool whose
prerequisites are missing — or, for the HTTPS-only tools, a request made over
plain HTTP — is hidden from the grid rather than shown disabled.

The grid has three sections, each with its own color. The boxes on the pages of a
tool have the color of its section:

| Section | Color | Tools |
|---|---|---|
| Decode / Convert / Generate | green | work on what you paste, upload or enter |
| Live testing | blue | connect from this server to the host you enter |
| Reference | gray | trust stores, cached CAs, downloaded lists and terms |

The tiles, in the order they appear:

- **Decode PEM / DER** — paste or upload one or more PEM/DER **certificates,
  PKCS#10 CSRs, CRLs, private or public keys, DH / EC parameters or OCSP
  responses** and press **Decode**; chains are built and verified. Tick **Check revocation via CRL** before decoding to add revocation
  status (requires the optional CRL modules and network/proxy access). With more
  than one certificate decoded, press **Analyze chain** to render the chain
  diagram. See *Validation &amp; check flows* and *Certificate structure view*.
- **Generate CSR** — build a new certificate signing request from scratch:
  subject, SANs and a fresh or existing key. See *Generating a CSR*.
- **PKCS#12 / PFX** — upload a `.pfx`/`.p12` bundle to list its certificate chain
  and the public parameters of its key (HTTPS only).
- **Java KeyStore** — list every certificate in a `.jks`/`.jceks` keystore, or
  extract a private key to PEM/PFX (HTTPS only).
- **CMS / PKCS#7** — inspect a CMS / PKCS#7 message (SignedData / EnvelopedData):
  type, algorithms, signers, recipients and embedded certificates.
- **Cisco config** — extract the certificates embedded in a Cisco IOS / IOS-XE /
  ASA configuration and decode them, with PEM/DER download. See *Cisco
  configuration extraction*.
- **JWK / JWKS** — inspect a JSON Web Key or key set: type, curve/size, use, kid,
  RFC 7638 thumbprint and any embedded `x5c` certificate chain.
- **JWT / JWS** — decode a JSON Web Token: header, claims and their times, the
  algorithm rating, and signature verification with a JWK / JWKS, a public key,
  a certificate or an HMAC secret. See *JWT / JWS decoder*.
- **OpenPGP Key-tools** — inspect an OpenPGP / GnuPG public key
  (algorithm, fingerprint, user IDs, subkeys, expiry, preferences, verified
  self-signatures, a security rating) and verify detached or cleartext
  signatures made with it; optional PDF report. See *OpenPGP Key-tools*.
- **SSH Key-tools** — decode, generate or convert SSH keys (RSA / ECDSA /
  Ed25519) in OpenSSH and PuTTY (`.ppk`) format (HTTPS only). See *SSH Key-tools*.
- **SSH Cert-tools** — decode an OpenSSH certificate (`*-cert-v01@openssh.com`):
  the certified subject key, serial, role, principals, validity window, critical
  options and extensions, the signing CA, a security rating and signature
  verification (HTTPS only). See *SSH Cert-tools*.
- **Check a live server** — connect to a `host:port` and inspect the live TLS
  chain, cipher and key exchange. See *Cipher-suite rating (online check)* and
  *Government ratings (online check)*.
- **SSH cipher test** — connect to an SSH server and rate the host-key,
  key-exchange, cipher and MAC algorithms it offers, for SSHv2 and SSHv1 (HTTPS
  only). See *SSH cipher test (server audit)*.
- **Trust Store Viewer** — browse the public root stores (Mozilla / Chrome /
  Microsoft / Apple, distrusted entries included) and your enterprise CAs.
- **Cached CA Viewer** — browse the harvested intermediates and roots used to
  complete chains (shown when the CA cache is enabled).
- **Reference data** — the health of the reference data the refresh scripts
  download (CT log list, Mozilla TLS policy, trust and distrust stores, SSH
  algorithm ratings): what is present, its version and how fresh it is.
- **Glossary** — plain-language definitions of the abbreviations and wider
  PKI/TLS terms this tool uses.

**Sample files.** The package's `test-cert/` directory holds throwaway test
material for trying the newer functions: public keys, a TRUSTED CERTIFICATE,
DH and EC parameters and OCSP responses for the Decode box (`test-cert/decode/`),
tokens and a JWKS for the JWT / JWS decoder (`test-cert/jwt/`), and OpenPGP keys
with detached and cleartext signatures (`test-cert/openpgp/`).
`test-cert/README-test-cert.md` (also there as `README-test-cert.html` and as
plain-text `README-test-cert`) lists each file and the result it should give.

---

## Decode PEM / DER

The **Decode PEM / DER** tile takes certificates, requests, keys, parameters,
CRLs and OCSP responses, alone or mixed, and decodes each of them. How the
certificates among them are judged is the subject of *Checks on a certificate*,
*Trust verification* and *Revocation*.

- Decodes **one or many** PEM blocks pasted together; text outside the
  `-----BEGIN/END-----` markers is ignored.
- Input by **paste and/or file**, in **PEM, binary DER, or PKCS#7**: paste PEM
  text, and/or select one or more files (`.pem`, `.crt`, `.cer`, `.der`, `.key`,
  `.p7b`, `.p7c`, `.crl`, …). Binary DER certs / keys / CRLs and `.p7b`/`.p7c`
  bundles are converted to PEM (via `openssl`) and combined with any pasted
  text before decoding. Binary DER must be **uploaded as a file** (it cannot be
  pasted into the text box). A passphrase-encrypted PKCS#8 DER private key is
  accepted too: it is wrapped as an `ENCRYPTED PRIVATE KEY` block and decoded
  with the passphrase field, over HTTPS. A binary OCSP response, public key
  (SPKI or PKCS#1) or DH / EC parameter file is recognised in Perl and wrapped
  as its PEM block. A file that gives nothing is named with the reason, above the
  *No PEM block found* notice: it is empty, it is neither PEM text nor binary
  DER, it is none of the kinds the page reads, OpenSSL ran into its time limit,
  or there is no `openssl` program. Next to input that was read the line is
  *Not read, and not part of the result below: the file "name" ...*, and the
  file is not counted in *Found N objects*. More than `MAX_BLOCKS` files in one
  request are refused unread.
- The whole request (pasted text + uploaded files) is posted in one body,
  capped by `$MAX_POST` (default **4 MiB**) and decoded server-side in a single
  response: there is no client-side batching, so a very large certificate list
  is simply one large upload; raise `$MAX_POST` if you need more.
- Certificates: full subject/issuer DN and components, version, serial
  (hex + decimal), validity window and status, public-key algorithm and
  size, signature algorithm, SAN, key usage / extended key usage, basic
  constraints, CRL distribution points, certificate policies, subject/
  authority key identifiers (hex), fingerprints (MD5/SHA1/SHA256), and more.
  A name is shown as text whatever its string type is: UTF8String,
  PrintableString, BMPString (UTF-16), UniversalString (UTF-32) and
  TeletexString (read as Latin-1). A **control character** in a name (NUL, CR,
  LF, ESC, ...) is written as `\xNN`, a **zero-width or direction character**
  as `\u{NNNN}`, and the certificate gets a security warning: other software
  may cut the name at such a character or show it in another order. The
  attributes of EV certificates carry their names (`jurisdictionC`,
  `businessCategory`, `organizationIdentifier`, ...). With more than one common
  name the *Subject CN* row says that it shows the first of them. An extension
  without a row of its own stands under **Other extensions** with its name or
  OID, on the page and in the PDF report, and one that the tool does not know
  and that is marked critical is flagged there.
- **A block that cannot be read** (cut off, an extension that is there twice, a
  date that does not exist) gets a message in its place that says what is wrong.
  The Overall assessment of that input is then *NOT VALID* with the line
  *Input: a certificate block of the input could not be read*, because the
  chain that was judged is not the chain that was given.
- **Role markers**: a cert is tagged with a *Root-CA* pill (CA and
  self-signed) or an *Intermediate-CA* pill (CA but not self-signed) next to
  its title; end-entity (leaf) certificates carry no pill. An intermediate CA
  that has the key of a root of the trust stores carries a second pill,
  *Cross-certificate*; its tooltip names the root and the stores that hold it
  (see *Trust verification*). The CA property is
  read from the `basicConstraints` **cA** BOOLEAN in the DER (authoritative per
  RFC 5280, and present even on roots that carry no KeyUsage extension). A
  certificate with KeyUsage `keyCertSign` but **without** `cA:TRUE` is *not*
  treated as a CA — it is a mis-issued certificate that OpenSSL also rejects. A
  certificate pulled from the CA cache to complete a chain additionally carries a
  grey *Cached* pill.
- **Extended key usage** OIDs are shown by their readable name and purpose
  (e.g. `serverAuth`, TLS Web Server Authentication), with the raw OID in a
  hover tooltip. Known standard and vendor OIDs (incl. Intel AMT) are mapped
  in `%EKU_NAME`; unknown OIDs fall back to the dotted OID.
- **PKCS#10 CSRs** (`-----BEGIN CERTIFICATE REQUEST-----`): subject, key
  algorithm and size (RSA, EC with its curve, Ed25519, Ed448, X25519, X448,
  ML-DSA), signature algorithm, the requested extensions by name (SAN, key
  usage in the order of its bits, basic constraints as `CA:TRUE, path length
  0`, ...), the attributes of the request (a challenge password is named, never
  shown: it travels in clear text inside the request) and a self-signature
  check. The check is made by `Crypt::PKCS10` and, for a key type that module
  does not verify (Ed25519, Ed448, ML-DSA), by `openssl req -verify`; without
  an answer from either the row reads *not checked*.
- **Private keys** (`PRIVATE KEY`, `RSA/EC/DSA PRIVATE KEY`,
  `ENCRYPTED PRIVATE KEY`): RSA, EC, DSA, and in PKCS#8 also **Ed25519, Ed448,
  X25519 and X448**, and with OpenSSL 3.5 or later **ML-DSA, SLH-DSA and ML-KEM**.
  - **Reports** — type, key size / curve, and **public parameters only** (RSA
    modulus + exponent, EC public point, DSA p/q/g/y, the Ed / X public key)
    plus a public-key SHA-256 and the **NIST status** of the key type
    (*[Key types and the NIST dates](#key-types-and-the-nist-dates)*). Encrypted keys
    are decoded with the passphrase field. An **RSA-PSS** key (`id-RSASSA-PSS`)
    is read with OpenSSL and shown with its size, NIST status and SPKI pin; it
    takes part in the key match, but cannot be converted or downloaded. An EC
    key with **explicit parameters** in place of a named curve gets a
    *Parameters* row that says so.
  - **Safety** — **processed over HTTPS only**; the private scalar is never
    displayed; PEM and PFX inputs are never mixed.
  - **Passphrase fields** — native masked `type=password` inputs; to stop the
    browser offering to save them, a small script moves each value into a hidden
    field on submit and neutralises the password input. With JavaScript disabled
    the field still submits and masks — only the browser's save prompt reappears.
- **Public keys** (`PUBLIC KEY` = SubjectPublicKeyInfo, `RSA PUBLIC KEY` =
  PKCS#1, or a binary DER file): RSA, RSA-PSS, EC (named curve, explicit
  parameters), DSA, Ed25519, Ed448, X25519, X448, ML-DSA, SLH-DSA, ML-KEM. A **Public key #n** box in the
  layout of the private-key box shows the type, format, size and public values,
  the NIST status, the SPKI SHA-256 and the SPKI pin (copy button), with security warnings for
  RSA / DSA below 2048 bits, an invalid RSA exponent, DSA as such, explicit EC
  parameters, curves below 256 bits (weak below 224) and a key whose length does
  not fit its type. Not HTTPS-gated: the input is public.
- **TRUSTED CERTIFICATE** (`-----BEGIN TRUSTED CERTIFICATE-----`, OpenSSL's
  certificate + trust settings, e.g. from `openssl x509 -trustout` or a
  distribution's `ca-bundle.trust.crt`): the certificate is decoded and checked
  like any other, and its box adds the OpenSSL **trusted uses**, **rejected
  uses**, alias and key ID, with a note that only OpenSSL reads them.
- **DH and EC parameters** (`DH PARAMETERS`, `X9.42 DH PARAMETERS`,
  `EC PARAMETERS`, e.g. Apache / nginx / Postfix / OpenVPN `dhparam.pem`):
  prime size, generator and the **known group** it is (RFC 7919 ffdhe2048 –
  8192, RFC 3526 MODP groups, RFC 2409 Oakley groups 1 and 2, RFC 5114), a
  **safe-prime check** with `openssl dhparam -check` for an unknown prime of up
  to 4096 bits, the subgroup order of X9.42 parameters (checked to divide p−1),
  the generator (2 to p−2), the named curve or explicit EC parameters. Warnings
  for groups of up to 768 bits (broken), up to 1024 bits (Logjam) and below 2048
  bits, unsafe primes, the RFC 5114 groups and explicit curves. A "prime" of
  more than 16384 bits is shown with its size only.
- **DSA parameters** (`DSA PARAMETERS`, from `openssl dsaparam`): the sizes of
  the prime and of the subgroup order, a check that q divides p−1, the NIST
  status and the three values, with the warning that DSA is withdrawn
  (FIPS 186-5 keeps it for verifying old signatures only).
- **Saved OCSP responses** (`-----BEGIN OCSP RESPONSE-----` or a binary DER
  file, e.g. from `openssl ocsp -respout`): response status, responder ID,
  producedAt, the certificate status of each single response (good / revoked
  with time and reason / unknown), the cert ID, this / next update with a
  **freshness** verdict, the nonce and other extensions (the first 100 entries
  of a response for many certificates). Each response is matched to the
  certificates of the same input (serial and issuer-name hash), and its
  **signature is verified** with CryptX as RFC 6960 (section 4.2.2.2) asks:
  against the issuing CA, which is the certificate whose key and name hash to
  the CertID (looked for in the input, the CA cache and the customer roots, then
  in the response), or against a delegated responder certificate, carried in the
  response or given in the input, which must hold the OCSP Signing EKU, be valid
  when the response was produced and be issued by that CA. The CA must really
  have signed the certificate the response is about: a response from a CA of the
  same name with another key is shown as *NOT AUTHORISED*, and a CA certificate
  that only the response itself supplies does not make a response *VALID*
  unless it is tied to a certificate you gave. A SHA-1 signature is flagged.
- **CRL decoder**: paste or upload an X.509 CRL (`-----BEGIN X509 CRL-----` or
  binary DER; `.crl` is in the file picker) to see its issuer, this/next-update,
  current-or-superseded status, the revoked count and the first 50 revoked serials
  (with the *invalid since* date of an entry that has one). The box also shows
  the **version**, the **signature algorithm** (SHA-1, MD5 and MD2 are
  flagged), the **authority key identifier**, the **critical extensions** and
  the **scope**: a complete CRL, a delta CRL with the number of its base, or
  what an Issuing Distribution Point limits it to (CA certificates only,
  end-entity certificates only, some reasons only, indirect).
  A **Download CSV (N entries)** link exports the full revoked list
  (`serial_hex, serial_dec, revocation_date_utc, reason`). When the copy of the
  CRL is no longer on the server, the link leads to a page that says so.
- **Key / request matcher.** When a certificate, a private key, a public key
  and/or a PKCS#10 CSR are pasted together, a **Key / request match** section
  reports whether they share a public key (comparing the SubjectPublicKeyInfo
  SHA-256), answering "is this the right key/CSR for this certificate?". It
  covers cert↔key, cert↔CSR, key↔CSR and every public key against the
  certificates, private keys and CSRs; private-key rows appear over HTTPS only.
  An encrypted private key is opened with the passphrase field; without a
  passphrase its row says that the key is encrypted, with a wrong one that the
  passphrase does not open it.
  A match shows its evidence: the **SPKI pin** (base64 of that SHA-256) the two
  objects have in common. The certificate, private-key, public-key and request
  boxes each show the same value as *SPKI pin (pin-sha256)*, so the match can
  be read off the page, and the section prints the two `openssl` commands that
  give the pin of a certificate and of a key for a check outside the tool. A
  PFX shows the pin in its *Key matches certificate* row.
- **Copy-to-clipboard buttons** on the fingerprints (MD5/SHA-1/SHA-256) and the
  SPKI pin, with a plain-`execCommand` fallback and a brief "copied" flash;
  hidden when printing.
- **SPKI pin** (`pin-sha256`, base64) shown per certificate, alongside the
  MD5/SHA-1/SHA-256 fingerprints.
- **Expiry countdown** ("valid (expires in N days)", amber within 30 days, red
  with "N days ago" once expired).
- **Chain analysis**: links are matched by *Issuer DN = Subject DN* and drawn
  as a Mermaid diagram (leaf → … → root), with a plain-text fallback. A link
  whose signature does not verify is named, and so is a certificate that the
  tool added from the CA cache or via AIA. The "Analyze chain" button is active
  only when more than one certificate is decoded.
- **Incomplete-chain detection.** Sending the full chain (leaf + every
  intermediate) is the server's job; only the root may be omitted. If an
  **intermediate** had to be backfilled from the local CA cache, the result
  shows a prominent **"the server is misconfigured"** warning that **names the
  missing intermediate(s)** and the served certificate each one is the issuer
  of, rather than silently presenting a chain the server never sent. The
  backfilled certificates are still shown (marked *Cached*) so the full picture
  is visible, but clearly flagged as **not** served by the server. A missing
  **root** is not flagged (clients ship roots).

---

## Generating a CSR


Every end-entity certificate's box carries a **`New CSR`** button (top-right of
the header). It opens a separate screen primed from that certificate, so a
renewal starts from the values already in use:

- **Subject**, CN, O, OU, C, ST, L and emailAddress are copied from the
  certificate's subject and are all editable (only the CN is required). The DN
  fields are restricted to **plain ASCII** and validated server-side: non-ASCII
  input (umlauts/accents) is rejected with a message suggesting the portable
  substitutes (ö→oe, ü→ue, ä→ae, ß→ss), each field is held to its X.509 upper
  bound (CN/O/OU 64, ST/L 128, e-mail 255), and the e-mail must be a plausible
  address. OpenSSL would otherwise store non-ASCII as a `UTF8String`, which public
  CAs commonly reject or transliterate. The **Country** is chosen from a dropdown
  of ISO 3166-1 alpha-2 codes (with country names), so only a valid code can be
  submitted; it is validated against that table and stored uppercase.
- **SAN**, the Subject Alternative Names are copied as an editable list
  (DNS / IP / email / URI), with add and remove controls. An entry that is not
  valid for its type (an IP that is none, a DNS name with a blank or without a
  dot, an e-mail address without a domain, a URI without a scheme) is named
  with the reason and no request is built; an empty row is ignored. The same
  holds for a type that is none of the four.
- **Key & signature**, either *generate a new private key* (algorithm RSA or
  EC, size/curve and signature digest chosen from select boxes whose defaults
  come from the `CSR_DEFAULT_*` config keys; with OpenSSL 3.5 or later also
  ML-DSA and SLH-DSA, which have a size and a hash of their own), or *use an existing private key*
  by pasting it (with an optional password if it is encrypted) for a same-key
  renewal. A key type, key size, curve or digest that is none of the choices of
  the form is refused with a message that lists the choices, and nothing is
  generated; no other value is put in its place.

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

### Emailing the request *(opt-in)*

When `ALLOW_CSR_MAIL=1`, the generated-CSR page adds an **Email this request**
section so the requester can send the CSR straight to the CA / IT team. It is a
plain mail composer — it builds and sends one e-mail — **not** a request
automation or ticketing API.

The flow is **compose → preview → confirm → send**:

1. **Compose** — From (your address; mandatory, format-checked), To (one or more
   recipients, comma-separated), Subject (defaults to `Certificate request for
   <DN>`) and Body (the cover note; fully editable).
2. **Preview** — the actual HTML message is rendered exactly as it will go out,
   with the attachment named. Nothing has been sent yet.
3. **Confirm send** — only this actually sends. A result banner reports success
   (with the recipients) or the SMTP error (nothing delivered).

Every page of the flow keeps the generated request within reach. When the CSR was
created with a **new private key**, the key's download panel (traditional PEM,
PKCS#8, encrypted PKCS#8) is shown on the compose, preview and result pages, with
a countdown of the time the key bundle remains on the server. A **← Back to the
generated CSR** button returns to the full result page (request, decoded summary,
composer and key download). The key is never part of the message; only the `.csr`
is attached.

The e-mail uses the **same branded styling as the trust-store priming summary**
(the Certificate Toolbox logo card with a decoded-details table), with a
plain-text alternative for non-HTML clients. The decoded CSR fields are rendered
as the table (derived server-side from the PEM, not from the editable body), and
the raw `.csr` is attached (`application/octet-stream`, named from the CN).
Addresses:

- **Envelope** sender (`MAIL FROM`) is `SMTP_ENVELOPE_FROM` — the service mailbox.
- **From:** header is the requester's address, so the CA replies to the human.
- The requester is always **Cc'd** (their own copy).
- **Reply-To:** follows `SMTP_REPLY_TO` (`from` or `envelope`).

> **DMARC/SPF note.** Putting the requester in the **From:** header while the
> envelope is your service mailbox is fine on an internal relay, but a
> DMARC/SPF-checking relay may flag the mismatch. In that case set
> `SMTP_REPLY_TO=envelope` is not enough — instead point `SMTP_ENVELOPE_FROM` at
> a mailbox your relay authorises and rely on **Reply-To** reaching the requester
> (they are Cc'd regardless).

**Security model.** The app has no authentication of its own, so this feature is
**off by default** and must stay behind a network ACL. The CSR itself is public
(it carries no private key), so emailing it is low-risk, but the composer is
still hardened: every user-supplied header value is stripped of CR/LF (so a
`To`/`Subject`/`From` field cannot inject extra headers or a `Bcc`), addresses
are format-checked, the attachment is re-parsed from the PEM **server-side** (a
tampered hidden field cannot attach arbitrary content), TLS has **no plaintext
fallback**, and the SMTP connection is opened and closed **per request** (never
cached across mod_perl requests). Every send attempt is logged to `$EMAIL_LOG`.

Set both allow lists when you switch the feature on: `CSR_MAIL_SENDER_DOMAINS`
(the From address then always lies in one of your domains) and
`CSR_MAIL_RECIPIENTS` (mail goes to the listed addresses or domains only).
With both empty, whoever reaches the tool can send a mail with any From
address to any five recipients.

---

## PKCS#12 / PFX

**PKCS#12 / PFX upload** — HTTPS only.
- **Decodes** — verifies the MAC/password, decodes the bundled certificate(s)
  (reusing the certificate view and chain analysis) and the private key's public
  parameters, and checks that the key matches the leaf certificate (standard SPKI
  SHA-256). The private key itself is never shown.
- **Protection** — how the file itself is secured:
  - *Password / MAC*: *verified* with the hash and the iteration count of the
    integrity check (or PBMAC1). A file **without a MAC** and a file whose
    **MAC does not match** (changed after it was written) are named as such,
    also when the password opens the content. *not verified* for a PBMAC1
    check (RFC 9579) says that the OpenSSL of the server cannot compute it;
    that needs OpenSSL 3.4 or later.
  - *Encryption*: the scheme of each bag, for example *PBES2 with
    AES-256-CBC*. The old schemes (RC2 with 40 bits, 3DES, RC4) are flagged,
    and so is a file whose certificates and key are not encrypted at all.
  - *Key derivation*: the smallest iteration count found. Fewer than 1000
    iterations are flagged.
  - *Protection*: the weak points in one list, with the advice to write the
    file again with AES-256 and a SHA-256 integrity check.
  - *Friendly name*: the names stored with the entries.
- **Reader** — the **openssl binary** when available (a 3.x build reads both
  modern AES-256/PBKDF2 and legacy RC2-40/3DES containers), falling back to the
  in-process `Crypt::OpenSSL::PKCS12`. If only a 1.0.2 reader is present and the
  container is modern, a note points the admin at a 3.x `OPENSSL_BIN`.

---

## Java KeyStore

**Java KeyStore import** (`.jks` / `.jceks`). The tool reads both formats
itself (CryptX); **no Java is needed** on the server and no other program is
started. The keystore and its passwords stay in memory.
- **Tier A: list all entries** (store password alone). In a keystore a
  certificate carries no password of its own (only private keys do), so one
  password reads a whole truststore, and each certificate flows into the
  normal certificate view, chain analysis and trust table. Certificates are
  **grouped by alias**, each labelled with its alias and whether it is a
  private-key entry, so in a multi-key store you can see which alias (and key
  password) holds which certificate. A JCEKS can also hold **secret keys**
  (AES or HMAC keys, as application vaults store them): such an entry is
  listed with its alias and left alone; it is not opened, shown or converted.
- **Tier B: extract one private key, by alias.** Its **public parameters are
  shown over HTTPS just like a PFX decode**, and the **"Allow conversion"**
  checkbox gates only the download buttons. RSA, EC and DSA keys are read.
- **List entries** (button next to *Import keystore*): shows what the
  keystore holds without leaving the form. The file stays selected and the
  passwords stay typed. The *key alias* field becomes a select box of the
  private keys, and a table lists every entry: alias, type (private key,
  certificate, secret key), subject, key, valid until. For each private key
  the tool says which password opens it, and sets the *key password* field
  for the key you select: greyed out when the store password opens the key,
  kept when the key password you typed opens it, required when the key has a
  password of its own. To find that out the tool opens the keys in memory
  and drops them again; the answer holds no key material, and nothing is
  stored on the server. A JKS key costs nothing to test; for JCEKS the tool spends at most
  4,000,000 key-derivation iterations per request on it (20 keys as Java
  writes them, about 3 seconds); keys beyond that are marked *not tested*
  and the field stays free. A key above the cost limit is listed as
  *refused* and cannot be selected. Without JavaScript the same button puts
  the list into a frame under the form, which also stays as it is; the alias
  then has to be typed, because only a script can change the field.
- **Fields:** *store password* (required), *key password* (optional; blank
  means the store password), *key alias* (optional). Each key has its own key
  password, so a keystore holding several keys under **different** key
  passwords is handled one alias at a time: submit with no alias and the
  result lists the private-key aliases to choose from. An alias may contain
  any characters.
- **Passwords** may contain non-ASCII characters (`pässwörd`); they are taken
  as UTF-8, the way a Java VM with a UTF-8 locale reads them.
- **Requirements / limits:** CryptX and HTTPS. Magic-sniffed (JKS
  `0xFEEDFEED`, JCEKS `0xCECECECE`); a PKCS#12 is redirected to the PFX
  upload; BKS/UBER are not supported. Checked against keystores written by
  OpenJDK 21 (the reference set `t/data/jks/openjdk21.fix`). A set for
  another Java, IBM SDK Java 8 for instance, is made on a host that has it
  with `tools/gen_reference_keystore.pl --run`; the tests then check the
  reader against it as well.

---

## CMS / PKCS#7

**CMS / PKCS#7** — decode a CMS message (a `.p7b`/`.p7c` certificate bundle, a
signed `.p7s`/`.p7m`, or an enveloped message), supplied as **DER or PEM**
(upload or paste). *Available when `openssl` is present.*
- **Reports** — the content type (`SignedData` / `EnvelopedData` / …), the
  digest and content-encryption algorithms, attached vs. detached content, and
  per **signer / recipient**: issuer + serial (or subject-key-id), the
  digest / signature / key-encryption algorithm, and the signing time. Also
  read: `AuthEnvelopedData` (AES-GCM), `DigestedData` and `CompressedData`,
  the number of CRLs a `SignedData` carries, and a message in its S/MIME
  wrapper (`Content-Type: application/pkcs7-mime`). A `SignedData` without
  content and without a signer is called what it is: a certificate bundle. A
  SHA-1 digest and 3DES content encryption get a note.
- **Content and signer** (attached `SignedData`): the hash of the content is
  compared with the `messageDigest` attribute each signer signed. A content
  that was exchanged after signing shows as *the content does NOT have the
  hash this signer signed*. This is a comparison of two hashes, not a check of
  the signature.
- **Embedded certificates** — the certificate set of a `SignedData` is read
  from the message structure by the tool itself and decoded in full through
  the normal per-certificate view. That works for every form of the signer
  identifier: issuer and serial, or the subject key identifier of
  `SignedData` version 3, as code-signing and package signatures use it
  (the PKCS#7 reader of `openssl` rejects such a message). `openssl` is
  asked only for a message the tool's reader cannot walk. At most
  `MAX_BLOCKS` certificates (64) are decoded, as in the Decode box; a warning
  says how many more the message carries. Each carries an
  **"Open in decoder"** button that re-posts it into the main decoder with trust
  validation on, for a full decode + trust/revocation check in one click (the
  same button appears on certificates shown by the live-server, PFX/JKS,
  cached-CA and AIA views).
- **Signed content** (attached `SignedData`) — extracts the encapsulated payload
  straight from the DER (works even with no embedded signer certificate) and
  inspects it: detected type (HTML / XML / JSON / PEM / `.eml` / plain text, or a
  recognised binary — PDF / PNG / ZIP / ELF / … by magic bytes), size, charset
  and SHA-256. Textual content is shown as **escaped source** (never rendered —
  inspection and XSS-safe) up to **128 KiB**; an `.eml` lists its
  From / To / Subject / Date / Message-ID headers plus a body preview; binary
  shows a short hex preview.
- **Safety** — a read-only structural inspector, parsed straight from the DER via
  the existing `_tlv()` reader: **no signature is verified and no content is
  decrypted** (the signed content is extracted without validating the signature
  against any trust store), so no private-key material is involved.

---

## Cisco configuration extraction


The **Cisco config** tile unpacks the certificates stored as hex DER in a Cisco
**IOS / IOS-XE / ASA** configuration and feeds them straight into the normal
decode pipeline, so each one is chain-built, trust-checked and hygiene-flagged
exactly like a pasted PEM. The serial on the `certificate` line is metadata (not
part of the DER); a block is accepted only when its hex is an even length and
begins with a DER `SEQUENCE` long-form length (`30 81/82/83/84`). A block that is
not accepted is named on the page with its chain, its serial and the reason (an
odd number of hex digits, no DER `SEQUENCE`), and it counts as a block of the
input that could not be read. Each extracted
certificate then offers a **PEM** and a **DER** download. *(Printable A3:*
[Cisco configuration certificate extraction](help/11-cisco-extraction.a3.pdf).*)*

```mermaid
flowchart TD
  IN["Cisco IOS / IOS-XE / ASA config<br/>(paste or upload)"] --> SC{"scan each line"}
  SC -->|"crypto pki/ca certificate chain &lt;name&gt;"| CH["remember chain name"]
  SC -->|"certificate [ca | self-signed | ...] &lt;serial&gt;"| CB["begin a block<br/>(serial = metadata, not DER)"]
  CB --> HX["collect hex lines until 'quit'<br/>strip every non-hex character"]
  HX --> VAL{"even length AND starts<br/>30 81/82/83/84<br/>(DER SEQUENCE)?"}
  VAL -->|"no"| DROP["not a certificate: named on the page<br/>with chain, serial and reason"]
  VAL -->|"yes"| DER["pack to DER, wrap as PEM<br/>(_cisco_to_pem)"]
  DER --> PIPE["normal decode pipeline<br/>decode_one(): chain building,<br/>trust verification, hygiene warnings"]
  PIPE --> EXP["per-certificate PEM / DER<br/>download (client-side data: URI)"]
```

---

## JWK / JWKS viewer

**JWK / JWKS viewer** — paste or upload a JSON Web Key or key set (RFC 7517).
*Available when `JSON::PP` is present (core Perl since 5.14); pasting a JWK into
the main decoder points here.*
- **Reports** — per key: the type and curve/size, `use`, `alg`, `kid` and
  `key_ops`, the RSA public exponent, and the **RFC 7638 thumbprint** (SHA-256).
  If `use` and `key_ops` are both present it notes the RFC 7517 §4.3 advisory.
  As in the public key box of the decoder there are the **NIST status**, the
  **SPKI pin** (the same value `openssl` gives for the key in PEM form) and
  **security warnings**: an RSA key below 2048 bits, an EC point that is not on
  its curve, a symmetric key (`oct`) that is shorter than the algorithm needs.
- **Safety** — private and secret members (`d`, `p`, `q`, …, `k`) are **detected
  and never echoed**; the key is flagged private instead. Nothing is fetched from
  `x5u`.
- **`x5c` certificate chain** — each certificate is decoded and trust-checked
  through the normal certificate path (chain diagram and trust table included);
  the JWK's public key is checked against the leaf (**certificate binding**), and
  `x5t` / `x5t#S256` are verified against it. A malformed `x5c` gets a **precise
  reason** (base64url where standard base64 is required, a non-base64 character,
  or a truncated DER structure) rather than a generic error.

**JWK / JWKS decode.** The JWK viewer parses the JSON, analyses each key, and —
when a key carries an `x5c` chain — hands the embedded certificate to the very
same certificate path (and therefore the trust flow in *Validation & check
flows*), so a key and its certificate are checked together. *(Printable A3:*
[JWK / JWKS decode](help/08-jwk-jwks-decode.a3.pdf).*)*

```mermaid
flowchart TD
  J["JWK or JWKS (JSON)"] --> P{"parse JSON"}
  P -->|"invalid / not a JWK"| ER["error + form again"]
  P -->|"ok"| K["for each key"]

  K --> ANALYSE
  K --> X5C

  subgraph ANALYSE["per-key analysis"]
    direction TB
    SU["type, curve/size, use, alg,<br/>kid, key_ops, RSA exponent"]
    TP["RFC 7638 thumbprint<br/>(SHA-256)"]
    PV{"private / secret members?<br/>(d / p / q / k)"}
    PV -->|"yes"| PR["flagged PRIVATE / secret<br/>(never displayed)"]
    PV -->|"no"| PB["public key"]
  end

  subgraph X5C["x5c chain &mdash; only when present"]
    direction TB
    XC{"x5c present?"}
    XC -->|"no"| DONE["key summary only"]
    XC -->|"malformed"| XE["precise reason:<br/>base64url char /<br/>non-base64 / truncated DER"]
    XC -->|"valid"| CD["decode certificate + trust table<br/>(the normal certificate path)"]
    CD --> BIND{"JWK public key<br/>== x5c[0]?"}
    BIND -->|"no"| MM["binding MISMATCH"]
    BIND -->|"yes"| OK["binding OK"]
    CD --> XT["x5t / x5t#S256<br/>verified vs x5c[0]"]
  end
```

---

## JWT / JWS decoder


The **JWT / JWS** tile (`ENABLE_JWT`, on by default; needs JSON::PP and CryptX)
decodes JSON Web Tokens and other JWS objects (RFC 7519 / RFC 7515) the way you
need them when an OAuth 2.0 / OpenID Connect login or an API call fails: what
is in the token, whether it is still valid, and whether its signature matches
the issuer's key. Nothing is fetched (`jku` and `x5u` are shown, never
followed), nothing is stored, and there is no PDF report: a token that has not
expired is a bearer credential, so prefer pasting an expired one.

**Input.** One or more tokens in compact form (`header.payload.signature`), one
per line (at most 20 per request); an `Authorization: Bearer` prefix is dropped.
The JSON serialization works too (flattened, or general with several signatures,
each shown as one token). An encrypted token (JWE, five parts) shows its header
only. A token is untrusted input: every header and claim value is shown as text,
and a value of another JSON type than expected (an array as `alg`, say) is shown
as JSON and not interpreted.

**Verification key (optional).** A JWK or JWKS (the key is picked by `kid`), a
PEM public key or a certificate, uploaded or pasted. Public keys only: a private
JWK or PEM key is refused, and a symmetric JWK (`kty` `oct`) is pointed to the
secret field. Over **HTTPS only**, an **HMAC secret** field (up to 256
characters) checks HS256 / HS384 / HS512 tokens; the secret is never shown or
stored (the field is not offered over plain HTTP). Without a key the token is decoded and its signature marked
*not checked*; when the token carries an `x5c` chain or a `jwk` header, that key
is used, with a note that a key inside the token proves nothing by itself.

**What it shows.** Per token:

- **Assessment:** *VALID*, *EXPIRED*, *NOT YET VALID*, *FAILED*, *NOT CHECKED*
  or *UNSECURED*, with the signature, algorithm, time and lifetime behind it.
- **Header:** the algorithm (described and rated: `none` is weak, the registered
  HS / RS / PS / ES / EdDSA / ML-DSA algorithms are good), `typ`, `cty`, `kid` (found or
  not found in the keys given), `jku` / `x5u` (not fetched), `x5c`, `crit`, and
  the header JSON.
- **Claims:** every claim with its value and meaning (`iss`, `sub`, `aud`,
  `exp`, `nbf`, `iat`, `jti` and the common OpenID Connect, OAuth and Entra ID
  claims); the times as date and as "in 42 min" / "3 days ago", with 60 seconds
  of clock skew allowed for `exp` and `nbf`. Inside that allowance the text
  says what is the case: *expired 10 s ago, within the 60 s allowed for clock
  skew*. A token is expired from the second `exp` names (RFC 7519: "on or
  after which" it must not be accepted), with the allowance from 60 seconds
  after it; `nbf` is the first second it is valid. An `iat` that lies more than the allowance ahead of the clock gets the
  note *Issued in the future (iat)*. A time claim must be a NumericDate
  (seconds since 1970, RFC 7519); a numeric string is read too, anything else is
  marked and does not count.
- **Signature:** algorithm, size, the key used (with its RFC 7638 thumbprint)
  and the verification result. Supported: HS256 / 384 / 512, RS256 / 384 / 512,
  PS256 / 384 / 512, ES256 / 384 / 512, ES256K, EdDSA (Ed25519, Ed448) and, with
  OpenSSL 3.5 or later, ML-DSA-44 / 65 / 87 (RFC 9964). A token with
  `"b64": false` (unencoded payload, RFC 7797) is signed over another input,
  and its payload may be detached: its signature is shown as *not checked*,
  never as failed.
- **Security notes:** `alg: none`, also in another spelling (`None`, `NONE`: a
  known way past a verifier that blocks only the exact word), no `exp`, a time
  claim that is not a NumericDate, a lifetime over 24 hours, an expired or
  not-yet-valid token, an HMAC secret shorter than the hash (RFC 7518, section
  3.2), an RSA key below 2048 bits, a token `alg` that differs from the key's
  `alg`, `jku` / `x5u` in the header, a `crit` list, and a key taken from the
  token itself.

An `x5c` chain is decoded below the tokens and trust-checked like a pasted
certificate (at most `MAX_BLOCKS` certificates). Pasting a JWT into the main **Decode** box shows a pointer to this
tile. *(Printable A3:* [JWT / JWS decode](help/13-jwt-jws-decode.a3.pdf).*)*

```mermaid
flowchart TD
  IN["Token(s): compact, one per line,<br/>or JSON serialization"] --> SPL{"split"}
  SPL -->|"5 parts"| JWE["JWE: header only"]
  SPL -->|"3 parts / JSON"| HD["decode header + payload<br/>(base64url JSON)"]
  HD --> CL["claims: meaning, exp / nbf / iat<br/>(NumericDate) against the clock (60 s skew)"]
  HD --> ALG{"alg"}
  ALG -->|"none (any spelling)"| UNS["UNSECURED"]
  ALG -->|"HS256/384/512"| SEC{"HMAC secret given<br/>(HTTPS only)?"}
  SEC -->|"no"| NC["NOT CHECKED"]
  SEC -->|"yes"| HM["HMAC compare"]
  ALG -->|"RS / PS / ES / EdDSA / ML-DSA"| KEY{"key given?<br/>(JWKS by kid, PEM, certificate)"}
  KEY -->|"no"| OWN{"x5c / jwk<br/>in the header?"}
  OWN -->|"no"| NC
  OWN -->|"yes"| VER
  KEY -->|"yes"| FIT["key type fits alg?"]
  FIT --> VER["verify with CryptX"]
  HM --> RES
  VER --> RES{"signature valid?"}
  RES -->|"no"| FAIL["FAILED"]
  RES -->|"yes"| TIME{"time"}
  TIME -->|"exp passed"| EXP["EXPIRED"]
  TIME -->|"nbf ahead"| NYV["NOT YET VALID"]
  TIME -->|"ok"| VALID["VALID"]
  CL --> NOTES["security notes"]
  RES --> NOTES
```

To inspect a JWK or JWKS itself (type, thumbprint, `x5c`), use the *JWK / JWKS*
tile.

---

## OpenPGP Key-tools


The **OpenPGP Key-tools** tile (`ENABLE_OPENPGP`, on by default; needs CryptX)
reads an **OpenPGP public key**, as exported by GnuPG (`gpg --armor --export
<key-id>`), Sequoia, OpenPGP.js or PGP, and shows what is in it: the primary key,
the user IDs, the subkeys and the signatures that bind them. It is written in
Perl with CryptX, so it does not need `gpg` on the server; the GnuPG 1.4 that
ships on some systems would not read ECC or v6 keys anyway. It is not HTTPS-gated:
it handles public keys only, works offline and contacts no key server.

**Input.** Paste one or more ASCII-armoured keys (`-----BEGIN PGP PUBLIC KEY
BLOCK-----`) or upload an `.asc`, `.gpg`, `.pgp` or `.key` file, armoured or
binary. Several keys in one input are shown one after the other (at most 50 per
request; `PGP_MAX_KEY_COUNT` sets this limit, 1 to 250, and the number of
packets read from one input grows with it). Key versions **4** (RFC 4880) and **6** (RFC 9580) are read in full;
v3 keys are shown and rated weak, and v5 (LibrePGP) keys are shown with their
signatures marked *not checked*. A **secret-key** block (`PRIVATE KEY BLOCK`, or
a binary secret-key packet) is **refused** without being processed or stored; the
page says how to export the public key instead. An armour checksum that does not
match, or a binary file that ends inside a packet, is reported and the readable
part is still shown.

**What it shows.**

- **Assessment:** one line with the worst finding (*GOOD*, *LEGACY &ndash; plan
  to replace this key*, *WEAK &ndash; replace this key*, *EXPIRED*, *REVOKED* or
  *NOT VALID*) and, below it, the ratings behind it, each on its own line:
  primary key, self-signatures, encryption and signing subkeys, cipher
  preferences and status. A signature's assessment and the PDF report list
  their ratings the same way; in the PDF report the rating word has the colour
  it has on the page (good and valid green, legacy amber, weak, expired and
  revoked red).
- **Primary key:** format, key version, algorithm and size (RSA, DSA, ElGamal,
  ECDSA / ECDH on the NIST and brainpool curves, EdDSA, Ed25519 / Ed448,
  X25519 / X448, and ML-DSA, SLH-DSA and ML-KEM of RFC 9980), security rating, **fingerprint** (v4: SHA-1, v6: SHA-256) and
  **long key ID**, creation and expiry time, status and usage (from the key-flags
  subpacket, or inferred from the algorithm when an old key has none).
- **User IDs** with their self-signature (verified, algorithm and hash, type),
  creation, expiry and status (valid / expired / revoked / invalid), and which
  one is primary. The user IDs and subkeys of an expired or revoked key are not
  valid either.
- **Subkeys** with key ID and fingerprint, algorithm, usage, creation and
  expiry, binding signature and, for a signing subkey, the **back-signature**
  (primary-key binding, 0x19) that proves the subkey's holder agreed to the
  binding.
- **Preferences:** symmetric ciphers, hashes, compression, AEAD modes and the
  features subpacket (MDC / SEIPDv2).
- **Certifications by other keys** (the web of trust): signer, type, date and
  algorithm. They are listed, not verified: only the self-signatures of a key
  are checked.
- **Security notes:** each weakness grouped with an explanation, the affected
  keys or signatures, a solution and references &ndash; for example a key below
  112-bit security (RSA or DSA under 2048 bits), SHA-1 or MD5 self-signatures,
  self-signatures that do not verify, a signing subkey without a valid
  back-signature, cipher preferences without AES, legacy DSA / ElGamal keys, keys on
  a 256-bit elliptic curve (Ed25519, Curve25519, P-256, brainpoolP256r1: good to the end
  of 2027 with the remark "legacy after 2027 (NIST)" for Ed25519 and P-256 and "legacy
  after 2027, as P-256 (NIST names no date for this curve)" for the others, legacy from
  2028 on, see
  *[Key types and the NIST dates](#key-types-and-the-nist-dates)*), an obsolete v3
  key, or a key with no expiry, key flags or features.
- **Packet structure:** every packet with its offset, tag, length and content,
  and for each signature its type, algorithm, issuer and result.

**Self-signature verification.** Every self-signature (direct key, user-ID
certification, subkey binding, back-signature and revocations) is verified with
the primary key: the hash is computed as RFC 4880 / RFC 9580 define it, compared
with the signature's two-octet hash prefix, and the public-key signature is then
checked with CryptX (RSA, DSA, ECDSA, EdDSA, Ed25519, Ed448), for ML-DSA and
SLH-DSA with OpenSSL 3.5 or later. A user ID or subkey
whose binding does not verify is not counted as part of the key, and a
revocation counts only when it verifies. An unknown subpacket marked critical
makes a signature invalid, as RFC 9580 requires. The effective expiry, usage and
preferences come from the direct-key signature (v6) or the primary user ID's
self-signature (v4).

**Rating.** Key sizes follow the same 112 / 128-bit model as the other tools:
RSA of 3072 bits or more and all ECC keys are *good*, RSA 2048 and DSA / ElGamal
of 2048 bits or more are *legacy*, anything below 2048 bits is *weak*. SHA-1,
MD5 and RIPEMD-160 self-signatures are *weak*, SHA-224 is *legacy*. Cipher
preferences without any AES are *weak*.

Pasting an OpenPGP key into the main **Decode** box shows a pointer to this tile.
*(Printable A3:* [OpenPGP key decode](help/12-openpgp-key-decode.a3.pdf).*)*

```mermaid
flowchart TD
  IN["OpenPGP key<br/>(paste or upload, armoured or binary)"] --> AR{"ASCII armour?"}
  AR -->|"yes"| DA["de-armour each block<br/>(CRC-24 checked when present)"]
  AR -->|"no"| PK
  DA --> TY{"block type"}
  TY -->|"PRIVATE KEY BLOCK"| SEC["refused: secret key<br/>(not processed or stored)"]
  TY -->|"MESSAGE / SIGNATURE"| NK["error: not a public key"]
  TY -->|"PUBLIC KEY BLOCK"| PK["split into packets<br/>(old and new framing)"]
  PK --> SK{"secret-key packet?"}
  SK -->|"yes"| SEC
  SK -->|"no"| GR["group into keys: primary key,<br/>user IDs, subkeys, signatures"]
  GR --> FP["fingerprint + key ID<br/>(v4 SHA-1, v6 SHA-256)"]
  GR --> VER["verify self-signatures<br/>(hash prefix, then CryptX)"]
  VER --> BIND["bindings: direct key, user-ID certifications,<br/>subkey binding + back-signature, revocations"]
  BIND --> EFF["effective expiry, usage,<br/>preferences and status"]
  FP --> RATE
  EFF --> RATE["rate key sizes, hashes<br/>and cipher preferences"]
  RATE --> OUT["assessment + security notes<br/>+ packet structure"]
  OUT --> PDF["optional PDF report"]
```

**Verifying signatures.** The optional second part of the form takes an
OpenPGP **signature** and checks it against the key(s) above:

- a **detached signature** (`file.asc` armoured, or `file.sig` binary) together
  with the **signed file**, which is hashed and discarded, never stored, and
  counts toward the `$MAX_POST` upload limit (4 MiB by default);
- a **cleartext-signed message** (`-----BEGIN PGP SIGNED MESSAGE-----`, e.g.
  `SHA256SUMS.asc` or a Debian `InRelease`), which carries its own text: the
  dash-escaping is removed and trailing spaces are dropped, as RFC 9580 defines.

Binary (0x00) and text (0x01) signatures of versions 4 and 6 are verified; a
text signature is hashed with CR LF line endings, so the file's line endings do
not matter. The signing key or subkey is found by the issuer fingerprint (or key
ID) among the keys given. At most 20 signatures per request are checked. Each
signature gets its own section, shown before the keys: an assessment (*VALID*, *FAILED*, *NOT VALID*, *EXPIRED*, *WEAK* or *NOT
CHECKED*), the signature kind, version, creation time, algorithm and hash
(rated), issuer, the key or subkey that signed and whether it may sign, the
verification result, the signed data (file name, size, SHA-256, or the signed
text) and security notes. Besides the signature itself, the key must have been
able to sign at that time: the Sign key flag, a valid subkey binding and
back-signature, not expired at the signature time, and not revoked (a key
retired or superseded later still counts for older signatures); for a subkey
the primary key must not have expired either. A signature made with SHA-1, MD5
or RIPEMD-160, or with a key below 112-bit security (RSA under 2048 bits), is
*WEAK*; a signature with a passed expiry time is *EXPIRED*. An inline-signed or
encrypted `PGP MESSAGE` is named and refused; a signature whose key is not given
is shown as *not checked* with its issuer.

What RFC 9580 tells a verifier to refuse is refused, also when the signature
value itself is correct:

- a **cleartext message with a header line other than `Hash:`** before the text
  (section 7.1) is *NOT VALID*: such a line is not covered by the signature, yet
  a reader takes it for signed text (the weakness behind the cleartext signature
  forgeries reported against GnuPG in December 2025). A text line that starts
  with `-` without dash-escaping is noted;
- a signature whose **version does not fit the key** (section 5.2.5: a version 6
  key makes version 6 signatures, and only it), one **without a creation time**
  in its hashed area (5.2.3.11), and one with an **unknown critical subpacket**;
- a **hash shorter than the key requires** (sections 5.2.3.2 to 5.2.3.5): at
  least the size of q for DSA and of the curve for ECDSA (512 bits for P-521),
  256 bits for Ed25519 and 512 bits for Ed448.

These rules apply to the keys' self-signatures as well.
*(Printable A3:* [OpenPGP signature verification](help/14-openpgp-signature-verify.a3.pdf).*)*

```mermaid
flowchart TD
  SIN["Signature: detached (.asc / .sig)<br/>or cleartext-signed message"] --> CT{"cleartext?"}
  CT -->|"yes"| HDR{"only Hash: headers<br/>before the text?"}
  HDR -->|"no"| NV
  HDR -->|"yes"| CAN["signed text: dash-escaping removed,<br/>trailing spaces dropped, CR LF"]
  CT -->|"no"| DF{"signed file given?"}
  DF -->|"no"| NC["NOT CHECKED"]
  DF -->|"yes"| TM{"type 0x01 (text)?"}
  TM -->|"yes"| CRLF["line endings -> CR LF"]
  TM -->|"no"| BIN["file bytes"]
  CAN --> FK
  CRLF --> FK
  BIN --> FK
  FK{"signer among the keys?<br/>(issuer fingerprint / key ID)"} -->|"no"| NC
  FK -->|"yes"| WF{"well-formed? version fits the key,<br/>creation time hashed,<br/>hash long enough for the key"}
  WF -->|"no"| FAIL
  WF -->|"yes"| HV["hash: (v6 salt) + data + hashed part + trailer;<br/>compare the 2-byte prefix"]
  HV --> PV["verify with CryptX"]
  PV -->|"no"| FAIL["FAILED"]
  PV -->|"yes"| KC{"key could sign then?<br/>Sign flag, binding + back-signature,<br/>not expired, not revoked"}
  KC -->|"no"| NV["NOT VALID"]
  KC -->|"yes"| HC{"hash and key strength"}
  HC -->|"SHA-1 / MD5 / RIPEMD-160,<br/>or key below 112-bit"| WEAK["WEAK"]
  HC -->|"otherwise"| OK["VALID"]
```

**PDF report.** With *Generate PDF report* ticked, an **Export PDF** button at
the end of the result downloads the whole decode (signatures, assessment, keys,
user IDs, subkeys, preferences, certifications, security notes and packets) as
`openpgp-report-<key-id>.pdf`. The tables of a key have the columns and the
cells of the page.

To decode an X.509 certificate, CSR or key, use *Decode*; an SSH key or OpenSSH
certificate goes to *SSH Key-tools* / *SSH Cert-tools*.

---

## SSH Key-tools


Decode, generate or convert SSH keys in both **OpenSSH** and **PuTTY (`.ppk`)**
format, entirely with CryptX. On by default (`ENABLE_SSH_KEY`; set `0` to hide),
**HTTPS-only**. CryptX loads only when the feature is enabled.

- **Decode** — upload or paste an OpenSSH or PuTTY key (**public or private**; OpenSSH
  `authorized_keys` lines, RFC 4716 / SSH2 public keys, a public key in PEM form
  (`-----BEGIN PUBLIC KEY-----` or `-----BEGIN RSA PUBLIC KEY-----`, as
  `ssh-keygen -e -m PKCS8` and `-m PEM` write it), `openssh-key-v1`, PEM, PuTTY
  `.ppk` v2/v3, and **FIDO / security-key `sk-*`** keys &ndash; an `sk-*` public line or
  an `id_*_sk` file) and inspect it: format
  (PPK version, encrypted or not), key type, algorithm / size, comment, whether
  it carries the private half, the cipher and key-derivation (for PPK v3 the Argon2
  flavour the file names, Argon2id, Argon2i or Argon2d, with its parameters;
  SHA-1 for v2, bcrypt for `openssh-key-v1`), the PuTTY **Private-MAC** verdict, both
  **SHA256 and MD5** fingerprints, and the public key in `authorized_keys` form. An
  encrypted OpenSSH key shows its public half without the passphrase; with it the
  private half and the comment are read too, and the page says whether a
  passphrase is missing, wrong, or the cipher is one the server cannot handle. A
  **security-key** (`sk-ssh-ed25519@openssh.com` / `sk-ecdsa-sha2-nistp256@openssh.com`)
  is labelled `*-SK (FIDO)`, rated by its underlying curve with a *hardware-backed* note,
  and shows its **FIDO application** string (e.g. `ssh:`). For an sk **private** file
  (`id_*_sk`), the file holds a **key handle and authenticator flags, not a private
  scalar** (the signing secret stays on the token): the application is read from the
  always-cleartext public section, and the **touch / user-verification flags** from the
  private section when the file is unencrypted (hidden, with a note, when it is
  passphrase-encrypted). The
  public parameters are read from the always-cleartext public blob, so an encrypted key is
  still inspected without the passphrase (which only verifies the MAC and unlocks the
  private half). **Convert this key &rarr;** hands the decoded key to *Convert*
  (a button that sends the key's token in a POST, never in the address);
  **Discard now** deletes the copy that waits for it; **Copy public key** copies
  the `authorized_keys` line.
- **Key strength rating** — the decode view adds a colour-coded **`Rating`** row that
  grades the key from its **type and size**, together with its **security strength in
  bits** (the symmetric-equivalent strength, per **NIST SP 800-57 Part 1 Rev 5**). There
  is no SSL-Labs-style letter grade for SSH keys; this is a type/size assessment, the same
  model `ssh-audit` applies to individual host-key types. Three tiers are used:

  | Tier | Colour | Meaning |
  |---|---|---|
  | **good** | green | Meets the modern 128-bit (or higher) target; recommended. A 256-bit curve has the remark that it turns legacy. |
  | **legacy** | amber | Still works, but below the 128-bit target, or of a type NIST no longer allows &ndash; plan to replace. |
  | **weak** | red | Avoid / effectively broken or removed from current SSH. |

  The mapping is:

  | Key type | Algorithm id | Size | Security (bits) | Rating |
  |---|---|---|---|---|
  | Ed25519 | `ssh-ed25519` | fixed | ~128 | **good** to the end of 2027, then **legacy** |
  | Ed448 | `ssh-ed448` | fixed | ~224 | **good** |
  | ECDSA P-521 | `ecdsa-sha2-nistp521` | 521 | 256 | **good** |
  | ECDSA P-384 | `ecdsa-sha2-nistp384` | 384 | 192 | **good** |
  | ECDSA P-256 | `ecdsa-sha2-nistp256` | 256 | 128 | **good** to the end of 2027, then **legacy** |
  | RSA | `ssh-rsa` / `rsa-sha2-*` | &ge; 3072 | 128 (4096 a little above) | **good** |
  | RSA | `ssh-rsa` / `rsa-sha2-*` | 2048 | 112 | **legacy** |
  | RSA | &mdash; | &le; 1024 | &le; 80 | **weak** |
  | DSA | `ssh-dss` | 1024 only | 80 | **weak** |

  Notes on the numbers and the edges:
  - **RSA key size → bits** follows the NIST strength bands (2048 &rarr; 112-bit, 3072 &rarr;
    128-bit, 7680 &rarr; 192-bit, 15360 &rarr; 256-bit). NIST only credits RSA with 128-bit
    strength until 7680 bits, so **RSA-4096 is reported as the 128-bit class** (a little
    above 128, not 192) rather than being rounded up.
  - **`ssh-rsa` (SHA-1) is about the signature, not the key.** Every RSA public key carries
    the algorithm id `ssh-rsa`; that id does *not* mean the weak SHA-1 signature is in use.
    So for an RSA key the rating grades the key normally and a separate **informational
    note** is shown: the key is fine, but the legacy `ssh-rsa` (SHA-1) *signature* algorithm
    is deprecated &ndash; modern servers sign with `rsa-sha2-256`/`rsa-sha2-512` using this
    same key. The decoded key does not record which signature algorithm a server negotiates,
    so this stays advisory and never lowers the key's rating.
  - **DSA** is `ssh-dss`, SHA-1, 1024-bit only, and removed in OpenSSH 10.0; it is
    always **weak**.
  - **Ed25519 and ECDSA P-256** have 128-bit strength and are **good** with the remark
    "legacy after 2027 (NIST)": NIST deprecated its elliptic curves below 384 bits on
    2026-12-30 and disallows them for new signatures after 2027. From 2028 on the rating is
    **legacy**, by the clock of the server, without an update. The SSH Cert-tools and the
    SSH cipher test have the same rule. Curve25519 (in the cipher test) gets the same tier
    and the same year, but NIST names no date for it, so its remark reads "legacy after
    2027, as P-256 (NIST names no date for this curve)". See
    *[Key types and the NIST dates](#key-types-and-the-nist-dates)*.
  - **Scope.** The rating judges a **standalone key** (type + size). It is *not* a live
    server audit &ndash; it says nothing about the ciphers, key-exchange or MAC algorithms a
    server negotiates. It is **display only**.
  - **Relationship to the key-type advisory.** The dated **Key-type advisory** below the
    *Generate* menu is stricter for a key that is about to be made, because it will be in
    use for years: RSA 3072+ or ECDSA nistp384/521.
- **Generate** — **RSA** (2048/3072/4096), **DSA** (ssh-dss, 1024-bit),
  **ECDSA** (nistp256/384/521) and **EdDSA** (**Ed25519** or **Ed448**), with an
  optional passphrase and a choice of PPK **v3** (modern; Argon2id + HMAC-SHA-256,
  the default) or **v2** (legacy; SHA-1 KDF/MAC). The key-type menu reveals a
  dependent sub-option (RSA size / ECDSA curve / EdDSA variant). Both formats are
  produced at once, and the public key and its SHA-256 fingerprint are shown on
  the page. Deprecation / interoperability warnings are shown for the legacy and
  OpenSSH-unsupported types (DSA, Ed448 — see below).
- **Convert** — upload or paste a PuTTY `.ppk` (v2 or v3) or an OpenSSH / PEM
  private key, and download it in the other format — for **all** supported types
  (RSA, DSA, ECDSA, Ed25519, Ed448). The output passphrase may differ from the
  input, so the same flow **sets, changes or removes** a passphrase. An encrypted
  OpenSSH key (`openssh-key-v1` with bcrypt and AES in CTR or CBC mode, what
  `ssh-keygen` writes) is read with its passphrase, and its comment is kept; the
  AEAD ciphers of `ssh-keygen -Z` are not read. A key that asks for more than 512
  bcrypt rounds is refused, like the other key files above the cost limits.
- **DSA** is for legacy interop only: OpenSSH disabled it by default in 7.0
  (2015) and removed it entirely in 10.0 (2025), and it is fixed at 1024 bits.
- **Ed448** is a standard SSH key type (RFC 8709) that PuTTY/Pageant support but
  **OpenSSH does not** (no ssh-ed448, as of 2026). Its `.ppk` works with PuTTY;
  its private key is emitted as a **PKCS#8 PEM** (OpenSSL 1.1.1+/3.x and other
  libraries) rather than a dead `openssh-key-v1`.
- **Key-type advisory**: a short dated note above the key-type menu, after the NIST
  dates and the joint statement of ODNI, ONCD, NSA, CISA and NIST of 2026-12-30: Ed25519
  and ECDSA nistp256 are not allowed for new signatures after 2027, so use RSA 3072+ or
  ECDSA nistp384/521. `ssh-keygen` of OpenSSH 10.7 creates ECDSA nistp384 by default; some
  platforms, e.g. AWS, reject P-384 keys. Edit or clear the note via
  `$SSH_KEYTYPE_ADVISORY`.
- The **default key type is RSA 4096** — untouched by the EC advisory, accepted
  everywhere (legacy and enterprise included), and supported for the long term; the
  cost is a slower keygen (a few seconds) and larger keys. All other types stay
  selectable. A progress spinner ("Generating private key…" / "Converting key…")
  covers the wait.
- **Key material** — held **server-side only as ciphertext** in the token-keyed
  conversion bundle, streamed with `Cache-Control: no-store`, and discarded
  after the bundle TTL or at once with **Discard now**, exactly like the CSR /
  PFX / JKS key downloads. The
  OpenSSH private is unencrypted (`openssh-key-v1`) when no passphrase is set.
  With a passphrase it is the **encrypted `openssh-key-v1`** file `ssh-keygen`
  writes (aes256-ctr, the key derived with 24 bcrypt rounds), for RSA, DSA,
  ECDSA and Ed25519; OpenSSH 6.5 and later and PuTTYgen read it. For Ed448,
  which OpenSSH does not know, it is withheld; the encrypted `.ppk` still
  carries the key. As defence-in-depth, the plaintext passphrase and
  key scalars are overwritten in place at the end of the request (best-effort;
  not a hard guarantee under mod_perl).
- **Dependencies** — CryptX (loaded only when the feature is enabled). PPK
  **v3 encryption** additionally needs **`Crypt::Argon2`**, to write such a
  file and to read one: without the module an encrypted v3 request degrades to
  a v2-encrypted `.ppk`, and an encrypted v3 file that is decoded shows its
  public half with the Private-MAC row *not verified (Crypt::Argon2 is not
  installed on this server)*. For an **encrypted
  OpenSSH key** the tool uses the bcrypt key derivation of **CryptX 0.088 or
  later** (`Crypt::KeyDerivation::bcrypt_pbkdf`). With an older CryptX it
  behaves as up to 1.4.10: such a key is left to CryptX's own reader (the
  comment is not read; the limit of 512 rounds applies all the same), an
  RSA / DSA / ECDSA key with a passphrase is written in the traditional PEM
  encryption (one MD5 round over the passphrase; the page says so), and an
  Ed25519 key with a passphrase is withheld.

---

## SSH Cert-tools


The **SSH Cert-tools** tile (`ENABLE_SSH_KEY`, on by default, **HTTPS only** &ndash;
it shares the config key and CryptX requirement of SSH Key-tools) decodes an
**OpenSSH certificate**: the signed credential OpenSSH issues when a CA signs a
public key with `ssh-keygen -s`, used in place of per-host `known_hosts` entries
and per-user `authorized_keys` lines. The certificate is parsed entirely from its
wire format (`PROTOCOL.certkeys`, draft-miller-ssh-cert); nothing is uploaded or
stored, and no private key is ever involved.

**Input.** Paste or upload one or more certificates as an `authorized_keys`-style
line (`<type>-cert-v01@openssh.com <base64> [comment]`, e.g. an `id_ed25519-cert.pub`),
an RFC 4716 (`---- BEGIN SSH2 PUBLIC KEY ----`) block, or the bare base64 blob.

**Key families.** Every certificate type is handled: `ssh-rsa`, `ssh-dss`,
`ecdsa-sha2-nistp256/384/521`, `ssh-ed25519`, `ssh-ed448`, and the FIDO
security-key variants `sk-ssh-ed25519` / `sk-ecdsa-sha2-nistp256`, as both **user**
and **host** certificates.

**What it shows.**

- **Certificate fields:** type, role (user / host), serial (exact, 64-bit), key
  id, principals (the user names or host names the certificate is valid for, or a
  note that it is unrestricted), the validity window with an **always** /
  **forever** reading and a current-time **valid / not-yet-valid / expired**
  status, and the comment. The window is read as OpenSSH reads it: valid from
  the second *Valid after* names, expired from the second *Valid before*
  names. *always* is a start of 0 and *forever* an end of 2^64-1, as
  `ssh-keygen -V always:forever` writes them; a start of 2^64-1 is shown as
  *never*, and such a certificate is not yet valid at any time.
- **Critical options** (enforced &ndash; an unknown one makes the certificate
  refused), with the payload of `force-command` and `source-address` unwrapped,
  and **extensions** (permissions such as `permit-pty`, `permit-port-forwarding`).
  A name OpenSSH does not define is flagged **unknown** and its raw data shown as
  hex, so a vendor or future option is still visible (an unknown critical option
  would be rejected by the server; an unknown extension is ignored).
- **Certified subject key** and **signing CA key**, each with its type and size,
  the actual key parameters (RSA `e`/`n`, ECDSA curve and point `x`/`y`, Ed25519
  public key `A`, DSA `p`/`q`/`g`/`y`), SHA256 and MD5 fingerprints, and the
  `authorized_keys` form with a one-click copy (the CA line is the one to pin as a
  `@cert-authority` entry or in `TrustedUserCAKeys`).

**Rating.** The subject key and the CA key are rated **good / legacy / weak** by
type and size (the same model as SSH Key-tools; Ed25519 and P-256 are good with the
remark "legacy after 2027" and legacy from 2028 on), and the certificate's
**signature algorithm** is rated against the ssh-audit table: a certificate whose
CA signed it with the legacy SHA-1 `ssh-rsa` algorithm is flagged **weak** with a
hint to reissue it using an `rsa-sha2-512` CA signature.

**Overall assessment.** It stands at the top of each certificate, in the same box as in
the SSH cipher test. What makes OpenSSH refuse the certificate comes first:

| Result | Reason |
|---|---|
| NOT VALID | the signature does not verify, there are bytes after the signature, the certificate is cut short (a field runs past its end), the type in front of the key is not the type inside it, or a critical option is unknown |
| EXPIRED, NOT YET VALID | the validity window |
| UNTRUSTED | the signing CA is not in the trusted set you provided |
| NOT CHECKED | the tool cannot verify a signature of this CA key type |
| WEAK, LEGACY, GOOD | otherwise the worst rating of subject key, CA key and signature algorithm |

All reasons are named beside the result, and the line below it lists every check.

**Signature verification.** The certificate's signature is verified against the
**embedded CA key** &ndash; Ed25519, Ed448, RSA (`ssh-rsa` / `rsa-sha2-256` /
`rsa-sha2-512`) and ECDSA (nistp256 / 384 / 521) &ndash; and reported as **VALID**
or **FAILED**. This proves only that this CA key signed the certificate; it does
**not** prove the CA is trusted, which depends on your `TrustedUserCAKeys` /
`@cert-authority` configuration. A certificate whose CA key type is outside the
set above is decoded in full and marked *not checked* for verification.

**Optional trusted-CA check.** Because the CA key travels inside the certificate,
a VALID signature alone says nothing about whether the CA is one you trust: anyone
can sign a certificate with their own CA key and it verifies. To close that gap,
an **optional** second file / paste box takes one or more trusted CA **public**
keys &ndash; an `authorized_keys` / `TrustedUserCAKeys` line, a known_hosts
`@cert-authority` line (the marker, host pattern and options are ignored), or an
RFC 4716 block. When supplied, the certificate's signing CA is matched against
that set and a **CA trust** line appears beside the verification result:
*in your trusted set* (with the matching CA's fingerprint) or *unknown CA*. With
an unknown CA the overall assessment is *UNTRUSTED*, even when the signature
verifies. Public
keys only &ndash; a private key is refused without being parsed or echoed, and
nothing is stored. Leave the box empty to skip the check. Matching the CA is
necessary but not the whole of OpenSSH's decision: acceptance also depends on the
principals, the validity window and any critical options shown above.

A provided CA key is also **shown in full**, in a **CA key decoded** section that
uses the same layout as the SSH Key-tools decoder (format, key type, algorithm and
size, rating, comment, SHA256 and MD5 fingerprints, and the `authorized_keys`
form), annotated with whether it signs a certificate loaded alongside. You can
therefore **load a CA key on its own, with no certificate**, just to inspect it (a
plain public key could also be decoded in SSH Key-tools; this simply keeps CA work
in one place).

To decode a **plain** SSH public key (not a certificate), use *SSH Key-tools*
instead.

---

## Check a live server

**Check a live server** (the online check) — opt-in, **off by default** (set
`$ENABLE_ONLINE_CHECK = 1`). A **Check a live server** form opens a TLS
connection to a `host:port` and decodes the certificate **chain the server
actually serves**, running it through the same chain analysis, trust table and
optional CRL/OCSP checks as pasted input. `$ONLINE_TIMEOUT` (default 15 s) bounds
the whole fetch. The flow is **read-only** — it only inspects what a server
presents, so **no private keys are involved** and the conversion/download panel
does not apply.
- **Server panel** — the negotiated TLS version, cipher (with the trace option
  also its wire code and IANA name),
  key-exchange group, handshake signature, ALPN protocol, TLS compression,
  secure-renegotiation and extended-master-secret status (both for TLS 1.2
  and older only: TLS 1.3 has neither, whatever an older `openssl` prints), plus
  **OCSP-stapling** (`s_client -status`: *not stapled* / *stapled (status:
  good/REVOKED)*). A stapled response is shown with two consistency checks —
  its certID serial against the served leaf (**binding**) and its
  `thisUpdate`/`nextUpdate`/`producedAt` against the clock (**freshness**, 5
  minutes allowed for clock differences; inside them the text says that
  `nextUpdate` has passed) —
  and is labelled *signature not verified*: `s_client` prints the response but
  does not validate the responder signature, so a stapled *good* is the
  server's own claim and never counts as "not revoked" (tick the OCSP check
  for a verified answer). An optional **"Show offered groups & signature algorithms"**
  box (only when the local openssl was built with `enable-ssl-trace`) adds, via
  `s_client -trace`, the groups, signature algorithms and TLS versions the client
  offered and the cipher's wire code and full IANA name.
- **StartTLS** — supported for `smtp` / `imap` / `pop3` / `ftp` (implicit TLS
  otherwise, e.g. 443/465/636/993).
- **What is read from the handshake** — the chain and the session facts
  (protocol, cipher, key exchange, handshake signature, ALPN, renegotiation)
  come from a first `s_client -showcerts` connection made **without**
  `-status`/`-trace`, the chain only from the `Certificate chain` section of
  the post-handshake summary. A second connection supplies the stapled
  response and, with the trace option, the lists the client offered, the wire
  code and IANA name of the cipher, and the key-exchange group when the first
  connection printed none. Text a server controls (a stapled response,
  certificate names, data sent after the handshake) therefore cannot add a
  certificate to the chain or alter the reported session facts.
- **A server that OpenSSL refuses by default.** OpenSSL ends the handshake with a
  server that has only weak parameters: a Diffie-Hellman prime below 2048 bits,
  TLS 1.0 or 1.1 alone, a handshake signed with SHA-1. The check then connects
  once more and accepts them (OpenSSL security level 0, every suite that
  authenticates the server), so that such a server can be assessed. The
  **Server** box says so in an amber **Handshake** row, with the reason the
  first handshake failed, and the values below it are those of the second one.
  When that handshake fails as well but the certificates arrived, they are
  assessed, and the row says that the handshake was not completed. A
  Diffie-Hellman prime below 2048 bits in the **Key exchange** row is amber.
- **Groups offered.** Beside its default groups the first connection offers the
  ones OpenSSL leaves out: ML-KEM alone, SecP384r1MLKEM1024 and the brainpool
  curves (OpenSSL 3.5 or later). A server that accepts nothing else, as the BSI
  allows with brainpool, is reached that way.
- **Two connections can differ.** A server, or a pool behind a load balancer,
  may negotiate another cipher on the second connection. The wire code and
  IANA name are therefore joined to the **Cipher** row only when they belong
  to the cipher of the first connection (a local `openssl ciphers -V` listing
  maps the code to the name). Otherwise the Cipher row keeps the first
  connection's name alone and an amber **Second handshake** row names the
  other suite. A key-exchange group that only the second connection gave is
  marked *from the second handshake*. A stapled response is tied to the
  served leaf by its serial, as described above.
- **Fetch & proxy routing** — uses the system `openssl s_client`; when `PROXY` is
  set, non-local targets are tunnelled through it by a **built-in Perl `CONNECT`
  forwarder** (`_connect_tunnel_fork`, core modules only), so it works even on
  **OpenSSL 1.0.2u**, which has no `s_client -proxy`. Routing follows `PROXY` +
  `LOCAL_NETWORK` (see *Forward proxy and the local network* below): local-network
  targets go direct, everything else via the proxy.
- **Per-request Proxy override** (shown whenever a proxy is active) — **Auto**
  (follow `PROXY` + `LOCAL_NETWORK`, the default); **Force direct** (bypass the
  proxy for this target, even one that would be proxied); **Force proxy** (route
  *via* the proxy even if the target is in `LOCAL_NETWORK` — for a split-horizon
  internal host the proxy can reach but a direct connection cannot).
- **Internal servers behind a proxy:** with *Auto*, an internal server (all
  its addresses private) that is not in `LOCAL_NETWORK` is asked through the
  proxy first. If the proxy does not deliver it, the check connects directly,
  and the cipher enumeration uses the same way. *Force proxy* never does that.
- **Revocation routing + fallback** — revocation lookups ignore the override and
  always follow `PROXY` + `LOCAL_NETWORK`, but gain an **automatic fallback**: if
  a CRL/OCSP/AIA lookup cannot connect on the route the config picked, it retries
  once via the other route (proxy↔direct), so a split-horizon distribution point
  still resolves without a manual switch. A real HTTP status (404, 403, …) is a
  definitive answer and triggers no fallback, except for an internal host asked
  through the proxy: there the status can be the proxy's own.
- **SSRF guard** — on every route, loopback, link-local, multicast and reserved
  addresses are **always** refused. Private targets (RFC1918/CGNAT/ULA) are
  reached unless `LOCAL_NETWORK` is set; then the list must cover them. The
  direct path also **pins the vetted IP**: the connection is made to the address
  that passed the guard, not by re-resolving the name, so DNS rebinding between
  the check and the connection cannot redirect it (the CRL/OCSP `http` fetches pin
  the same way, carrying the original name in `Host:`).
- **Protocol & cipher enumeration** (optional **"Enumerate supported protocols &
  ciphers"** box, off by default) — offers the server every TLS version the local
  OpenSSL was **built** with (decided by a local `openssl ciphers -<proto>` probe,
  not a handshake) and lists, per accepted version, the cipher suites it will
  negotiate (elimination via repeated `s_client -<proto> -cipher` for ≤ TLS 1.2;
  the fixed `-ciphersuites` set for TLS 1.3), in negotiation order (the server's
  preference when it enforces one, otherwise the probe's offer order). Probes run
  under a **relaxed policy** so a stock `openssl.cnf` (`MinProtocol = TLSv1.2`,
  `SECLEVEL=2`) does not mask legacy versions the build supports: each probe
  appends `@SECLEVEL=0` to its cipher list, and — when `TLS_ENUM_OPENSSL_CONF` is
  set — runs with a permissive `OPENSSL_CONF` (`MinProtocol=None`, `@SECLEVEL=0`,
  legacy provider) applied to the **enumeration probe children only**; every other
  openssl call keeps the strict config. A version reported *not compiled into this
  OpenSSL build* was **not checked** (an info note names the skipped versions and
  the flags a legacy build needs: `enable-ssl3 enable-ssl3-method
  enable-weak-ssl-ciphers`), as opposed to one the server *declines*. It is an
  **inventory, not a security assessment** — no suite is graded, flagged weak or
  vulnerability-tested — and each probe reuses the same SSRF vetting and proxy
  routing as the chain fetch. Opt-in because it opens one connection per protocol
  plus one per cipher found. What a failed connection means is described under
  *Incomplete lists are marked* in the next chapter.
- **Key exchange of TLS 1.2 and older.** Under each such version the scan lists
  the key exchanges the server accepts: the curves of its ECDHE suites and the
  size of the prime of its DHE suites (`Key exchange: X25519, secp384r1, DH with
  a prime of 2048 bits`). They are found by elimination: all curves are offered,
  the one the server takes is left out of the next offer, and the same for the
  Diffie-Hellman groups of RFC 7919. That is one connection for each curve and
  one more. A server with a prime of its own gives the same answer to every
  offer. The search needs OpenSSL 3.5 or later, which can list its groups; with
  an older one the line has what the server chose during the cipher scan and
  says that it may accept more. A server that has only an ECDSA certificate
  needs the curve of its key in every offer. The scan keeps that curve as the
  last entry then. A server that picks by its own order can prefer it to others
  it accepts: the line says that the list may be incomplete. A prime below 2048
  bits gets a **Security note** (below 1024 bits: weak, Logjam).
- **Cipher rating (Mozilla SST)** (optional **"Rate cipher suites (Mozilla SST)"**
  box, only when `RATE_CIPHERS` is on) — rates that inventory against the
  **Mozilla Server-Side TLS** profiles (*modern* / *intermediate*; *old* was
  removed in Mozilla v6). Each suite gets a four-tier verdict —
  **recommended** (modern) / **acceptable** (intermediate) / **legacy** (outside
  the profiles but not broken: CBC, no forward secrecy, SHA-1) / **forbidden** (a
  hard break: RC4, 3DES, single DES, NULL, export, anonymous, MD5) — with the
  reason. A summary shows the **matched profile** (and, when the set is not a clean
  subset, the profile the forward-secret core would reach once the extras are
  dropped), a **forward-secrecy count**, per-tier counts, a legacy-protocol
  warning, and the **oldest compatible clients**. It is **display only** — ratings
  never change the trust verdict, and reflect the suites the server *offered*, not
  an endorsement to connect. The policy JSON is primed by `prime_trust.pl`
  (`CIPHER_POLICY_URL` → `CIPHER_POLICY_FILE`, default `mozilla-tls.json`) and
  parsed with core `JSON::PP`; until it is present the checkbox is disabled with a
  warning.

---

## Cipher-suite rating (online check)


When the **"Rate cipher suites (Mozilla SST)"** box is ticked on the online check,
the protocol/cipher **inventory** the scan enumerates is rated against the
[Mozilla Server-Side TLS](https://wiki.mozilla.org/Security/Server_Side_TLS)
profiles. It is **display only** — it never changes the trust verdict, it reflects
the suites the server *offered* (not an endorsement to connect), and it rates the
inventory the scan already produced rather than probing further. The box appears
only when `RATE_CIPHERS` is on, and is disabled with a warning until the Mozilla
policy has been primed (see the **Reference data** page and `prime_trust.pl`).

**The Mozilla profiles.** Mozilla publishes recommended server configurations,
chosen by the oldest clients you must still support:

- **Modern** — TLS 1.3 only, AEAD suites; newest clients.
- **Intermediate** — TLS 1.2 + 1.3, forward-secret AEAD only (no CBC, no non-PFS,
  no RSA key exchange); the general-purpose choice.
- **Old** — adds TLS 1.0/1.1 and CBC for very old clients. **Removed in Mozilla
  v6.0**, so a current policy file has only *modern* and *intermediate* (the
  Reference data page shows which profiles the primed file contains).

**Per-suite verdict.** Each enumerated suite is placed in one of four tiers. The
Mozilla profiles are *allow-lists*, so membership decides the first three; a suite
in **no** profile is split by whether it carries a hard, break-level weakness:

```mermaid
flowchart TD
  S["cipher suite<br/>(from the enumeration)"] --> M{"in Mozilla<br/>modern?"}
  M -->|"yes"| REC["recommended"]
  M -->|"no"| I{"in Mozilla<br/>intermediate?"}
  I -->|"yes"| ACC["acceptable"]
  I -->|"no"| O{"in Mozilla old?<br/>(only if the policy has it)"}
  O -->|"yes"| DEP["deprecated"]
  O -->|"no"| B{"hard break?<br/>RC4 / 3DES / DES / NULL /<br/>export / anonymous / MD5"}
  B -->|"yes"| FORB["forbidden"]
  B -->|"no"| LEG["legacy<br/>(CBC / no PFS / SHA-1 MAC)"]
```

So **legacy** (amber) means "outside Mozilla's profiles but not broken" — a CBC or
non-forward-secret suite you should retire but that is not dangerous — while
**forbidden** (red) is reserved for a genuine break. This split matters since
Mozilla v6 dropped *Old*: without the legacy tier every legacy suite would collapse
to *forbidden* and a well-configured server offering a few compatibility suites
would look alarming. (If you need a stricter policy — e.g. treating non-PFS as
forbidden — that is what a future BSI TR-02102 profile would add.)

**Suite reasons** come from a name classifier (no forward secrecy, CBC, SHA-1 MAC,
3DES, single DES, RC4, export-grade, NULL, anonymous, MD5) and are shown next to a
non-recommended suite. **Forward secrecy** is surfaced explicitly: the summary
shows a row *Forward secrecy: N / M suites*, and any suite lacking it is tagged
*no forward secrecy*.

**Matched profile, and what "none" means.** A server *matches* a profile only when
**every** offered suite is contained in it (Mozilla's configs are exact lists). Most
real servers keep a few compatibility suites, so the strict match is often **none**
— which does **not** mean "bad". When the strict match is none, the summary also
reports the profile the server's forward-secret core would reach once the
out-of-profile suites were removed, shown as *none → Intermediate* with a note like
*"the forward-secret core is Intermediate-grade; N suites sit outside Modern and
Intermediate — a clean Mozilla Intermediate means dropping them."* The summary also
lists any legacy protocols still offered (TLS 1.0/1.1, SSLv3) and the oldest
compatible clients for the matched (or closest) profile.

**Policy data.** The policy JSON is fetched by `prime_trust.pl`
(`CIPHER_POLICY_URL` → `CIPHER_POLICY_FILE`, default `mozilla-tls.json`) and parsed
at decode time with core `JSON::PP`; the fetch refuses a download whose version is
older than the pinned copy. `RATE_CIPHERS = 0` hides the feature entirely. The
rating is inert until the policy is present.

**Grouped security notes.** Whenever the protocol and cipher inventory runs, the
result also groups what it found by cause and explains each group, in the same
style as the SSH cipher test:

- **cipher suites**: no forward secrecy (static RSA or plain PSK key exchange),
  CBC mode, SHA-1 MAC, MD5 MAC, Triple-DES, single DES, RC4, export-grade, NULL
  and anonymous suites;
- **protocols**: TLS 1.0 / 1.1 (deprecated by RFC 8996) and SSLv3 (POODLE);
- **key exchange**: a Diffie-Hellman prime below 2048 bits in TLS 1.2 or older
  (below 1024 bits: weak, Logjam), with the versions it was seen in;
- **the leaf certificate**: a SHA-1 or MD5 signature, or an RSA key below 2048
  bits.

Each note states why the item is weak or legacy, lists the affected protocols or
suites, names a fix and links a reference. The notes are **advisory only** and
never change the trust verdict. They need no Mozilla policy (the suite classifier
works on the suite name), so they also appear when only *Enumerate supported
protocols & ciphers* is ticked, and they are part of the PDF report. An anonymous
suite (`ADH-*`, `AECDH-*`) is listed as anonymous, not as lacking forward
secrecy, because its key exchange is ephemeral.

**Incomplete lists are marked.** Every suite costs one handshake, so a server
with many suites enabled takes longer to scan. The probe stops when the request
time budget is used up (a guard of 128 suites per protocol exists too, above
what an OpenSSL build can offer). A protocol whose list may therefore be
incomplete carries a note saying so, and a protocol that could not be probed any
more is shown as *not checked* rather than left out.

**A failed connection is not a refusal.** *Not offered by the server* means that
the server has answered: with a TLS alert, or by closing the connection (some old
servers do that) while it still accepts other handshakes. When a connection ends
without an alert or runs into the time-out, the scan makes a handshake that is
known to work. If that fails as well, the network, a proxy or a limit on
connections is the cause: the scan stops, the list it was working on is marked as
incomplete, and the other versions read *not checked &ndash; connections to the server
failed during the scan*. A version that the OpenSSL configuration of the host rules
out is *not checked* either.

---

## Government ratings (online check)


**Check a live server** can compare what the server offers with the recommendations of
four agencies. Tick **Government ratings** on the form: the result page and the PDF report
then have them. Without the option neither has them, and no connection is made for them.
The [SSH cipher test](#ssh-cipher-test-server-audit) has the same option.

The ratings need one connection for each protocol version, cipher suite and key-exchange
group the server accepts, one after the other, because a server tells only the one it chose.
For a server with many suites that is about 40 connections: about one second in a local
network, 5 to 10 seconds over the Internet. What could not be tested is named.

| Agency | Document | What it asks for |
|---|---|---|
| BSI (Germany) | TR-02102-2, version 2026-01, and the application notes of December 2026 | TLS 1.2 to the end of 2031; suites and groups each with a year; RSA from 3000 bits; no PKCS #1 v1.5 signatures since 2026 |
| NIST (USA) | [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) of 2026-12-30, SP 800-52 Rev. 2 | TLS 1.3 since 2024; only the AES suites it lists; P-256 and Ed25519 to the end of 2027, RSA and P-384 to the end of 2032 (planned) |
| NSA (USA) | CNSA 2.0 FAQ, version 2.2, and advisory PP-26-4956 (for national security systems only), RFC 9151 for the suites of CNSA 1.0 | TLS 1.3, ML-KEM-1024, ML-DSA-87, AES-256, SHA-384; CNSA 1.0 as an interim step to the end of 2031, for RSA and DH with 3072 or 4096 bits |
| NCSC (United Kingdom) | [Using TLS to protect data](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data), version 1.2 | a hybrid or ML-KEM-768, beside it P-256 and P-384; P-256 or RSA from 2048 bits; AES-128-GCM |

Rated are the protocol versions, the TLS 1.3 key-exchange groups, the key exchange of
TLS 1.2 and older (the curves, and the size of the Diffie-Hellman prime), the cipher suites,
the keys and signatures of the certificates the server sends, and the signature of the
handshake. The table on top has a column for each agency: whether the server meets the
recommendation, whether a **quantum-safe key exchange** is offered, and for each kind how many
values fail or have a remark. The folded boxes below it list every value with its reason:

| Word | Meaning |
|---|---|
| quantum-safe | recommended or accepted, and safe against quantum computers |
| OK | recommended, with the year it ends where the agency names one |
| remark | accepted under a condition, or to be replaced |
| not listed | the agency does not name it; that does not make it insecure. If that is all there is, the result is *meets the recommendation, but not every value is listed* |
| fails | not recommended, disallowed, too short, or its year is over |

Behind a key or a signature of a certificate stands the number of the certificate, as in
`RSA-PKCS1-SHA-256 (#4 cross-certificate)`. Every certificate the server sends is rated. A
browser that has the root itself ignores a **cross-certificate**, so a weak signature on one
does not weaken the connection of a browser; the server can stop sending it.

To read a result:

- **Every value the server accepts counts**, not only the best one. A server that meets an
  agency in every connection of a current client still fails when it accepts one old suite.
- **Many public web servers fail the BSI.** Most public CAs sign with RSA and PKCS #1 v1.5,
  which the operator of the server cannot change, and many certificates still have an RSA key
  of 2048 bits.
- **Many servers fail NIST because of ChaCha20 and X25519.** SP 800-52 allows only the suites
  it lists, and the default list of OpenSSL contains ChaCha20-Poly1305. X25519 is accepted in a
  hybrid with ML-KEM only: NIST disallows key agreement outside SP 800-56A, which does not name
  it.
- **CNSA 2.0** is written for US national security systems. Browsers accept no ML-DSA
  certificate yet, so a public web server fails it.
- **The year counts.** A rule with a year changes its result when the year is over, without
  an update of the tool.
- **It is information.** The ratings never change the Overall assessment.

The groups are found by elimination, with one connection for each group the server accepts
and one more. This needs OpenSSL 3.5 or later for the hybrids; with an older one the
quantum-safe key exchange reads *not tested*. When connections fail during this search, it
reads *not found, but the list of the groups is incomplete* instead of *no*.

The key exchange of TLS 1.2 and older comes from the protocol scan (see *Key exchange of
TLS 1.2 and older* in the chapter before). For Diffie-Hellman the size of the prime is
rated: the BSI asks for 3000 bits and recommends DHE to the end of 2029, NIST for 2048
bits, CNSA 1.0 for 3072. NIST approves only the groups of RFC 7919 and RFC 3526; which
prime a server uses is not checked, the remark says so. When the list may be incomplete,
the line under the table says it.

Not rated is Encrypt-then-MAC, which the BSI and NIST ask for with CBC suites: such a suite
gets a remark.

The rules are one table in `decode_cer.mpl` (`$GOV_RULES`), with the day they were last
compared with the documents; the page shows that day.
The documents are in `reference-material/` of the package, with the machine-readable catalog of the NIST
dates. Those of the BSI are only linked there, because it has to agree first.

---

## SSH cipher test (server audit)


The **SSH cipher test** tile (`SSH_AUDIT_ENABLE=1`, **off by default**, **HTTPS
only**) connects to an SSH server and rates the algorithms it offers — host-key,
key-exchange, cipher and MAC for SSHv2, or the cipher set for SSHv1 — as **good /
legacy / weak**. It is an ssh-audit-style standard audit in pure Perl, with no
runtime dependency on `ssh-audit` or Python. An algorithm the ratings table does
not know is shown as **unrated** and counted in the assessment — it is never
presented as good — and the negotiation markers (`ext-info-*`, `kex-strict-*`)
are shown as such; neither changes the overall verdict. An RSA host key and the
DH group exchange are rated by their size as well, as in the SSH Key-tools: below
3072 bits *legacy*, below 2048 bits *weak*. For the group exchange it is the
smallest prime the server accepts. ECDSA host keys are
*good*, also as in the SSH Key-tools, where ssh-audit says legacy. Ed25519, Curve25519
and P-256 alone are *good* with the remark "legacy after 2027" and turn *legacy* in 2028,
when NIST disallows P-256 and Ed25519. NIST names no date for Curve25519; it is rated as
P-256, and its remark says so. The hybrids with these curves are not concerned. MACs are shown
as **not used** and change nothing when every cipher offered is AES-GCM or
ChaCha20-Poly1305: these protect the data themselves, and OpenSSH cannot send an
empty list of MACs. What the server sends is
held to the protocol limits: identification string 255 bytes, packet 35000 bytes
(RFC 4253), algorithm names 64 printable characters (RFC 4251).

Only the **cleartext** part of the handshake is read: the identification banner
(`SSH-2.0-…` / `SSH-1.5-…`), the SSHv2 `KEXINIT` (RFC 4253 §7.1) and — to learn
the SSHv2 **host-key size** — a minimal key exchange driven just far enough for
the server to send its host key in `KEXDH_REPLY` (like `ssh-keyscan`; no
signature is verified and the exchange is never completed). It works with
Curve25519, the NIST curves, the DH groups 1 and 14 to 18 and the DH group
exchange; a server that offers only ML-KEM or sntrup shows no host key. A server shows one
key per connection: when it offers RSA or the group exchange and the first connection did
not show the size, the test makes one more. For SSHv1 the
`SMSG_PUBLIC_KEY` packet gives the cipher bitmask and the host-key size. No
encryption, authentication or login is performed; the tool never sends
credentials and never gets past algorithm negotiation.

The result starts with the **Overall assessment**, on the page and in the PDF report: the
worst rating of all algorithms (*good*, *legacy*, *weak*) and below it the worst one for
host keys, key exchange, ciphers and MACs, with the number of algorithms that have it. It
reads *not rated* when the server gave no list, or when none of its algorithms is in the
ratings table.

The result shows a **Supported SSH versions** line with each version's host key —
e.g. `SSHv2 (3072-bit RSA) and SSHv1 (1024-bit RSA)`. A host that offers **both**
(an `SSH-1.99` banner) is probed on two connections and the output is split into
**SSHv2** and **SSHv1** subsections — SSHv1 has its own, always-RSA host key,
separate from the SSHv2 host keys. **SSHv1 is always weak**: the protocol has
broken integrity (the CRC-32 "insertion attack", CVE-1999-1085) and was removed
from modern SSH, so its mere availability is the finding. A provenance footnote
shows when the ratings table was generated and from which ssh-audit version.

**Target validation (SSRF).** decode_cer is usually on an internal host, so the
SSH servers worth auditing are on RFC1918 / IPv6 ULA networks — those are
**allowed**. Always blocked (hardcoded, not operator-disableable):

| Range | Why |
|---|---|
| `0.0.0.0/8` | "this network" / unspecified |
| `127.0.0.0/8`, `::1/128` | loopback |
| `169.254.0.0/16`, `fe80::/10` | link-local / APIPA (incl. cloud metadata `169.254.169.254`) |
| `224.0.0.0/4`, `ff00::/8` | multicast |
| `240.0.0.0/4`, `255.255.255.255/32` | reserved / broadcast |
| `2001:db8::/32`, `64:ff9b::/96` | documentation / NAT64 |

A hostname is **resolved first**, the address validated, and the connection made
to **that exact address** (no re-resolve), so a name cannot pass the check then
rebind to a blocked address; IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is unwrapped and
re-checked. `SSH_AUDIT_TARGET_CIDRS` adds a positive allow-list (the target must
fall inside it); `SSH_AUDIT_BLOCK_EXTRA` adds more blocked CIDRs. Target ports are
limited to `SSH_AUDIT_PORTS` (exact ports and `N-M` ranges, default `22`); the TCP
connect and the banner/KEXINIT read use `SSH_AUDIT_CONNECT_TIMEOUT` /
`SSH_AUDIT_READ_TIMEOUT` (7 s each).

The ratings come from a pipe-delimited table
(`category|algname|tier|since|reason`; categories `kex` / `key` / `enc` / `mac` /
`ssh1`) that the tool reads at `$SSH_AUDIT_DB`
(default `/www/certcache/ssh_rating/ssh_audit_db.txt`, admin-owned `0644`; keep it
out of the web-user-owned `$CA_CACHE`). Tier mapping: any ssh-audit *failure* →
**weak**; else any *hard warning* → **legacy**; else **good** (post-quantum-only
"soft" warnings annotate the reason but do not demote). Two ratings are our
own and a refresh keeps them: ECDSA host keys are *good*, and 256-bit curves, those with
P-256 included, are *legacy* after 2027. A ready-made table ships
in the tarball at `data/ssh_audit_db.txt`; build or refresh it with
`gen_ssh_audit_db.pl` (see *Refreshing the SSH ratings table*). Ratings derived from **ssh-audit** (MIT, ©
Joe Testa; see `COPYING`).

**Grouped security notes.** Below the per-algorithm tables the result groups the
offered algorithms by the weakness they share: 256-bit elliptic curves (P-256 and
Curve25519, not the hybrids with a post-quantum algorithm), SHA-1, Triple-DES,
CBC-mode ciphers, RC4/arcfour, MD5 MACs, encrypt-and-MAC MACs and the 1024-bit
`diffie-hellman-group1-sha1` group. Each note explains the weakness, lists the
affected algorithms, names a fix and links a reference (opened in a new tab).
The notes are advisory: the overall result is still driven by the per-algorithm
tiers.

**Government ratings.** Tick **Government ratings** on the form to compare what the
server offers with the recommendations of four agencies, on the page and in the PDF
report. Words and layout are those of the
[online check](#government-ratings-online-check), and so is the option: the browser
remembers it for both tools.

| Agency | Document | What it asks for |
|---|---|---|
| BSI (Germany) | TR-02102-4, version 2026-01, and the application notes of December 2026 | NIST curves, DH groups 15 and 16, group exchange from 3000 bits, all to the end of 2031; ECDSA host keys; AES-GCM and AES-CTR; HMAC-SHA-256 and -512 |
| NIST (USA) | [transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines) of 2026-12-30 | ML-KEM, alone or as a hybrid; P-256 and Ed25519 to the end of 2027, RSA, P-384 and the DH groups 14 to 18 to the end of 2032 (planned); AES only |
| NSA (USA) | RFC 9212 for CNSA 1.0, draft-becker-cnsa2-ssh-profile-08 for CNSA 2.0 (for national security systems only) | ML-KEM-1024 without a hybrid, ML-DSA-87, AES-256-GCM; CNSA 1.0 as an interim step to the end of 2031 |
| Cyber Centre (Canada) | [ITSP.40.062](https://www.cyber.gc.ca/en/guidance/guidance-securely-configuring-network-protocols-itsp40062), version 3, section 5 | NIST curves, ECDSA and EdDSA host keys, AES-GCM recommended; DH groups 15 to 18, RSA, AES-CTR and HMAC-SHA-2 sufficient; no CBC |

To read a result:

- **Not listed is common here and no fault.** The BSI names neither RSA nor Ed25519 host
  keys, nor Curve25519, ChaCha20 or the `-etm` MACs of OpenSSH. It does not reject them either.
  An RSA key below 3000 bits fails all the same: the guideline sets a security level of 120 bits.
- **Most servers in their default configuration fail NIST and the NSA**, because OpenSSH
  offers ChaCha20-Poly1305, UMAC and Curve25519.
- **The hybrid `mlkem768x25519-sha256`**, the first choice of OpenSSH since version 10, is
  quantum-safe for NIST, not listed by the BSI and Canada, and not allowed by the NSA.
  `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384` are the ones the BSI has announced.
- **NIST has no list of algorithms for SSH.** The dates of its transition timelines are
  applied to the algorithm behind each SSH name.
- **Sizes count.** The size of an RSA host key and the smallest prime of the DH group
  exchange (`diffie-hellman-group-exchange-sha256`) decide some ratings.
- **The MACs are left out** when every cipher of the server protects the data itself (AES-GCM,
  ChaCha20-Poly1305): they are offered, but never used.
- It is information and never changes the result of the test.

The rules are in `$GOV_SSH_RULES`, the documents in `reference-material/` of the package. Those of the BSI
and of Canada are only linked there, because their publishers have to agree first.

**PDF report.** With `PDF::API2` installed the form offers *Generate PDF report*.
The result page then carries an *Export PDF* button for a formatted report of the
scan: target, banner, software, SSH versions, host key, the rated algorithm
tables, the grouped security notes, the time and source of the ratings table
and, if asked for, the government ratings. It uses the same token download as
the certificate report, so the file is available for `CONV_BUNDLE_TTL` seconds.

---

## Trust Store Viewer and Cached CA Viewer

- **Trust Store Viewer** (always available). A read-only browse of the anchors
  the tool validates against: the primed public root stores (Mozilla / Chrome /
  Microsoft / Apple) in one tab and the enterprise roots in
  `customer-trusted-ca.d` in another. Each public root shows which stores carry
  it (per-store badges), its status (**Trusted**, **Expired**, or a browser
  **distrust** such as *Chrome SCTNotAfter*, with the distrusted roots behind a
  *Show distrusted* toggle), key, expiry and SHA-256. A client-side filter box
  searches name, organization and SHA-256 (whole bytes: with colons, or six and more
  hex digits without them); a match among the hidden roots is named beside the count
  (*1 distrusted hidden*). Clicking a row shows the **full decode** of that certificate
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
- **Reference data tile** (next to the glossary) — shows what the refresh scripts
  have downloaded (CT log list, Mozilla TLS policy, trust/distrust stores from
  `prime_trust.pl`; the SSH algorithm ratings from `gen_ssh_audit_db.pl`) with
  presence, age and the feature each feeds; when a needed `prime_trust.pl` list is
  missing or stale a light-red box appears below the tiles and links there. The
  age of the SSH ratings is the time of the last fetch (the table's
  `# generated:` header, not the file date); the table counts as current for one
  month (31 days) and is shown on this page only.

---

## PDF report, conversion and download

- **PDF report export** (opt-in checkbox **"Generate PDF report"**; shown only
  when `PDF::API2` is installed).
  - **What** — ticking the box on the **decode**, **PFX**, **JKS** or
    **live-server** form renders the whole result as a single PDF:
    - every certificate in the chain (leaf → intermediate → root) in full, with
      the host name or purpose that was asked for and the SCT and CT policy
      results; a CA certificate that was not in the input is marked as added from
      the CA cache or via AIA;
    - the **certification path** of each server certificate;
    - the **Overall assessment** with the note that it is an aggregate of the
      checks and not a browser's decision, the per-store **Trust verification**
      table with its notes and the **Path validation (RFC 5280)** checks. Several
      server certificates in one input each get their own;
    - the **revocation** results (CRL and OCSP, each with its reason);
    - the **other objects of the input** with the rows of their boxes on the
      page: signing requests, DH, DSA and EC parameters, CRLs and saved OCSP
      responses;
    - **private and public keys** (type, public-key pin and the other rows of the
      box: public values only, NIST status, warnings) and the **key / request
      match**.

    A number of several hundred hex digits (a prime, a modulus) is printed by its
    first and last digits with its length, and of a long list (the revoked
    serials of a CRL) the first twelve lines; the report says that the rest is on
    the page. An input without a certificate has no report.

    The PFX and JKS reports start with the summary of the file as on the page:
    for a PKCS#12 the result of the password / MAC check (also *no MAC* and *the
    MAC does NOT match*), the encryption, the key derivation, the weak points
    and the friendly names; for a keystore its type, its entries and the key
    aliases. The live-server
    (**Check a live server**) report adds the full **Server** box and the
    **Supported protocols & ciphers** inventory (with the Mozilla ratings when
    rating was run). An **Export PDF** button appears on the result page and
    streams the file. If there is no report, the page says why. A report is kept
    on the server for `CONV_BUNDLE_TTL` (10 minutes); after that the button
    leads to a page that says so and asks to run the check again.
  - **Cover**: each judged certificate with the verdict of its Overall
    assessment, in the same words. Without an assessment (*Validate trust* off, or
    no trust store installed) the cover says **NOT JUDGED**, or names a fault that
    shows by itself (expired, not yet valid, revoked).
  - **Characters**: the fonts of the report have the characters of Western
    European languages. Any other character is printed by its number, for example
    `<U+8A3C>`, so a name is never shortened or changed without a trace.
  - **How** — the report is built from the same per-certificate model the HTML
    page renders (`cert_fields()`), so the PDF never disagrees with the screen; it
    is generated once from the decoded data, stashed under a short-lived download
    token, and served as `application/pdf`. The button is a small POST form: the
    token travels in the request body and never in a URL. Pure-Perl `PDF::API2` with base-14
    fonts (no font files), so it renders identically on AIX and in the container.
    No private-key material is involved — the report shows the same public details
    as the page. Degrades silently (no checkbox) when `PDF::API2` is absent.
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
  - *Java KeyStore:* build a `.jks` or `.jceks` (with or without the root),
    prompting for a keystore password and an entry alias (pre-filled with the
    CN). The tool writes the keystore itself, in memory: no Java, no temp file.
    The password protects the store and the key. Two rules apply to a new
    keystore: at least 6 characters (the minimum of Java's `keytool` for a new
    password; the Java API and the file format have none, and the tool reads a
    keystore with a password of any length), and for JCEKS printable ASCII
    only (Java cannot open a JCEKS key under any other password; JKS has no
    such limit). RSA, EC and DSA keys
    can be stored. Shown whenever CryptX is installed. Both are legacy formats;
    on Java 8+ the `.p12` above also loads directly as a keystore of type
    `PKCS12`.
  - *Which chain:* the one of the input, put into order. A certificate that is
    missing is filled from the CA cache; a chain that is complete stays as it is, a
    cross-certificate and an old root included. When the CA cache has another chain for
    the certificate, the page names its root. To export that one, download the private
    key and the certificate and decode only these two: the cache then completes them.
    A supplied certificate that is not part of the chain is named and left out.
  - A **red warning** is shown whenever no root certificate is present (the chain
    cannot be verified, so a missing intermediate cannot be detected). Key
    material is produced on the server and streamed only to the requester with
    `Cache-Control: no-store`; `openssl` is driven via
    an argument list with pass phrases passed through `0600` files, never the
    environment or `argv`. The disk touches are short-lived `0600` temp files
    during PKCS#12 generation (the tool needs seekable inputs),
    unlinked immediately and reaped on a TTL if a crash strands one. Generated
    PKCS#12 files use the host OpenSSL's default algorithms: OpenSSL 1.0.2 emits
    RC2/3DES + SHA-1 MAC (legacy but maximally compatible), while OpenSSL 3.x
    emits AES-256/PBKDF2 + SHA-256 MAC. Set `PFX_EXPORT_LEGACY = 1` to force the
    old scheme on a 3.x build for ancient consumers. An **EC private key** is
    always written with the name of its curve (not with the curve's full
    parameters), in every download: Java, Windows and others read no other
    form.

---

## Checks on a certificate

What is looked at on every decoded certificate, whatever tool it came through.

- **Security warnings** per certificate: weak RSA key (< 2048), SHA-1 / MD5
  signature, over-long validity (configurable schedule, see below), self-signed
  end-entity, expired / not-yet-valid.
- **Validity-period warning by issue date** (`VALIDITY_PERIODE`): the maximum
  allowed leaf lifetime has changed over time (1185 → 825 → 398 → 200 → 100 → 47
  days, by issue date), so the cap is a schedule keyed on the certificate's
  `notBefore` rather than a fixed 398. Each figure is the limit for certificates
  issued in its window, not one limit for all certificates. A
  longer-than-allowed leaf is flagged with the applicable cap and the window it
  falls in. The check applies only to **publicly-anchored** leaves;
  an **internal** certificate (one that does not chain to a public root) has no
  fixed maximum and is exempted with a note saying so (see *Internal
  certificates* under *Trust verification*).
- **Service-identity match (RFC 9525 / RFC 6125)**: an optional check of one or
  more comma-separated **DNS names or IP addresses** against the leaf SAN,
  following current browser behaviour — a host matches **only** a `dNSName`
  (single-label `*.` wildcard) or `iPAddress` SAN (IPv4/IPv6, compared by packed
  form). The subject **Common Name is never a positive match** (browsers have
  ignored it for host verification since ~2017); when there is no SAN match the
  tool still reports whether the CN *would* have matched, as a reference line
  only, and the result reads *does NOT match*. Each successful result shows the
  **basis** (DNS SAN / IP SAN). A **Strict identity** checkbox additionally
  suppresses the CN reference line. The check is pure string/byte comparison and
  does **no DNS resolution**. A leftmost-label wildcard that sits directly on a
  registry suffix (`*.com`, `*.co.uk`) gets an advisory note (it would match
  every host under that suffix if it is an official TLD/ccTLD). An
  internationalised name is converted to its A-label (`xn--…`) form first.
  Names are held to the DNS limits — **253 characters, 63 per label** (RFC 1035)
  — and a name outside them is reported as *not a valid host name* rather than
  matched; the field takes at most 32 names. The CN reference line is computed
  only for a CN within the X.520 bound of 64 characters, and never counts as a
  match. Shown only for end-entity (leaf) certificates.
- **Purpose-aware validation**: optionally select an application purpose
  (`serverAuth`, `clientAuth`, `codeSigning`, `emailProtection`, `timeStamping`,
  `OCSPSigning`) for an explicit **"Suitable for *purpose*"** verdict — the leaf
  EKU must assert it (or be EKU-unrestricted) and the leaf KeyUsage must be
  compatible. This is leaf *suitability* for a requested use, distinct from EKU
  nesting (does a purpose survive the chain) and from certificate-policy processing.
- **Intercepting-proxy detection** (`INTERCEPT_CA`). On a network with a
  TLS-inspecting ("SSL inspection") proxy, an HTTPS fetch through the proxy
  returns a certificate the **proxy minted**, not the origin server's, easy to
  mistake for the real thing. List the inspecting proxy's CA name(s) in
  `INTERCEPT_CA` and any decoded certificate **issued by** (or that **is**) one
  of them raises a prominent red banner, *"⚠ WARNING: Certificate generated by
  intercepting proxy."*, plus a per-certificate warning. Matched
  case-insensitively against the Issuer CN (the intercepted leaf) or Subject CN
  (the proxy CA itself); it fires in every flow (online check, paste, PFX, JKS).

---

## Trust verification

- **Trust verification** — pure Perl, **no** `openssl verify`. When the
  **"Validate trust"** box is ticked, each end-entity leaf (and a self-signed root
  uploaded on its own) is checked for *membership* against **every** available
  trust store. *Shown only when at least one store exists; full detail under
  **Multi-store trust verification** below.*
  - **Verdict** — *trusted / untrusted / distrusted / expired / rejected*, per
    store.
  - **Checks** — the chain, validity dates, and RFC 5280 name constraints, path
    length, CA key usage and **EKU nesting** (certificate policies are shown but
    not fully processed — see *Scope*).
  - **Not a trust anchor** — deliberately distinct from cache completion: the
    individual `$CA_CACHE` entries are a completion aid and are **never** used as
    anchors; only the trust stores and `$CUSTOMER_TRUSTED_CA_DIR` decide trust.
- **Cross-signing aware trust.** Trust anchors are matched by **public key
  (SPKI)**, not only by fingerprint.
  - **Why** — a cross-signed CA that shares a trusted root's key (e.g. *USERTrust
    RSA*, cross-signed by *AAA Certificate Services*) is itself recognised as
    trusted and the chain stops there, instead of following a legacy cross-sign to
    an anchor that is not in the store.
  - **Issuer selection** — when several certificates sign a child, the trust walk
    picks the issuer that best reaches an anchor: a **trusted** candidate first
    (stop there), otherwise a **cross-signed** (non-self-signed) candidate that
    keeps climbing toward a trusted root in preference to a self-signed dead-end.
    A path whose certificates are all within their validity dates wins: a CA
    certificate is often there twice with the same name and key (renewed, or
    cross-signed by an older root), and the order of the input does not decide
    which one is used. A certificate outside its dates is used only when no
    other path reaches a root of the store.
  - **Search limit** — the search tries every issuer certificate and goes back
    when a path ends without a root. CA certificates that sign each other make
    the number of paths grow with every level, so one search stops after 400
    steps; a real chain needs a handful. A search that was stopped is not a
    finding, and the page says so: the row of that store reads "the search for
    a path was stopped after 400 steps: this result is incomplete", an amber
    note names the stores, and the Overall assessment counts it as a caution
    (*Path search*). Decode the certificate with the CA certificates of its own
    chain only.
  - **Effect** — a **brand-new cross-signed root** validates before it lands in
    the trust stores, e.g. Let's Encrypt's *Generation Y* **ISRG Root YR** (RSA) /
    **Root YE** (ECDSA), cross-signed by the already-trusted ISRG Root X1 / X2: the
    chain must include the **cross-signed** Root YR (issuer *ISRG Root X1*), not
    the self-signed one, and X1 must be in the selected store.
- **Browser-distrust warning.** The trust section flags when a chain anchor is
  under a browser distrust constraint, Chrome's `SCTNotAfter` or a full TLS
  distrust, from a curated list of affected Sectigo legacy roots (USERTrust /
  COMODO / AAA). This is browser metadata, **not** part of the certificate; the
  verdict against the configured trust store is unchanged. When the leaf carries
  embedded SCTs, the **earliest SCT** is compared against the `SCTNotAfter`
  cutoff for a precise *before/after* verdict.
- **Where each store really ends the chain.** Every row of the trust table
  says where a client with that store ends ("chain ends at this store's own
  root ..."), because that need not be where the list of certificates ends. A
  bundle can hold a **cross-certificate**: a certificate with the name and key
  of a new root, issued by an older root (Sectigo's *Public Server
  Authentication Root R46* issued by *USERTrust RSA*). Read from bottom to top
  such a bundle leads to the older root, but a browser that has the new root
  ends there and ignores the cross-certificate and everything above it. The
  page says so in three places:
  - the **row** of each store: its own root, and "cross-certificate #n in the
    input and the chain above it are ignored";
  - an amber **caution** under the table: the chain as supplied, what a browser
    does, who uses the supplied chain (with the verdict that applies there,
    such as Chrome's `SCTNotAfter`), and what to do. The red browser-distrust
    warning is shown only when a store that trusts the certificate is affected;
  - the **chain diagram**: the stores' own root is drawn beside the
    cross-certificate (thick border, with the stores that hold it), the way up
    from the cross-certificate is dashed and labelled "only for clients without
    the root", and the text chain lists both paths.

  The certificate itself has the same name wherever its role is given: a
  *Cross-certificate* pill beside *Intermediate-CA* on its card, "(intermediate
  CA, cross-certificate)" in the diagram, "#n cross-certificate" in the
  government ratings, and in the PDF report "Intermediate CA
  (cross-certificate)" in the title of its card and "intermediate,
  cross-certificate" in *Certification path*. The report adds the path browsers
  use under its certification path, and one sentence on what the word means.
  One function decides it from the certificate and the trust stores
  (`_cross_cert`): a CA certificate that is not self-signed and has the key of
  a root that a store holds as another certificate. Without primed trust stores
  no certificate is named so.

  Both bundles are valid; Sectigo publishes the chain with and without the
  cross-certificate. The notes under the trust table and a "Chain ends at"
  column are in the PDF report too. A cross-certificate that is not in the
  input but was added from the CA cache to complete the chain is named as
  that ("cross-certificate #n from the CA cache"), and there is nothing to do.
- **Validity dates per store.** The dates are judged on the path each store
  builds, not over all certificates of the input.
  - **Why** it matters: the stores can build different paths for one leaf. An
    expired cross-certificate above the root a browser ends at does not make
    the chain expired for that browser. Its row stays TRUSTED, while a store
    that has only the older root, and so has to use the cross-certificate,
    reads EXPIRED.
  - **Rows**: EXPIRED or NOT YET VALID stands in the row of a store whose own
    path holds a certificate outside its dates. When the rows differ, the row
    names the certificate and a red note under the table names the stores.
    When no store has a path within its dates, every row shows it, with one
    note ("Chain validity: expired (certificate #2 ...)"). A store without a
    path to one of its roots reads UNTRUSTED unless that is the case.
  - **Dates that cannot be read**: a certificate whose notBefore or notAfter
    cannot be read is not within its dates. A date that can be read is judged
    (an end in the past is EXPIRED whatever the start says); otherwise the row
    reads **DATES UNREADABLE**. The check fails closed.
  - **A certificate no store uses**: a CA certificate of the input that is
    outside its dates and on no store's path gets an amber note ("The input
    contains a certificate outside its validity dates that no trust store
    uses: ..."). The results of the stores stand, but a client that follows
    the chain as it is sent, instead of ending at its own root, can fail on
    it. Remove it from the bundle. The Overall assessment counts it as a
    caution (*Supplied chain*).
- **Multi-store trust verification.** Each leaf (or, if only self-signed
  certificates were uploaded, each root on its own) is validated against **every**
  available store, as a per-store table. The **"Validate trust"** checkbox
  (default on) controls the section.
  - **Stores** — the configured store (`$TRUST_CA` / Mozilla), plus **Chrome**,
    **Microsoft** and **Apple** when primed (`prime_trust.pl`), plus your own
    **Customer / Enterprise** roots via `$CUSTOMER_TRUSTED_CA_DIR` (see below).
  - **Per-store result**:
    - **TRUSTED** — the chain reaches an anchor in that store and passes RFC 5280
      path validation.
    - **UNTRUSTED** — no anchor reached.
    - **REJECTED** — an anchor is reached but path validation fails (name
      constraints, path length, a CA certificate missing `cA:TRUE`/`keyCertSign`,
      EKU nesting, or a strict critical-extension).
    - **DISTRUSTED** — the anchor *is* in the store but that browser rejects this
      certificate via distrust metadata (e.g. Chrome's SCTNotAfter, labelled
      "Chrome 153+").
  - **One view** — so a Sectigo chain can read TRUSTED under Mozilla/Microsoft/
    Apple yet DISTRUSTED under Chrome for a post-cutoff SCT. One validity note and
    one distrust note are shown under the table. The distrust note is red when the
    distrust applies to this certificate, and information (ⓘ) when its date is still
    ahead or the certificate precedes it. **EXPIRED** or **NOT YET VALID**
    replaces one of the four results above in the row of a store whose path
    holds a certificate outside its validity dates (see *Validity dates per
    store* above); when no store has a path within its dates, every row
    shows it.
  - **Membership, not a browser verdict** — validation is a chain-and-dates
    *membership* check plus RFC 5280 name/path-length/key-usage enforcement and the
    curated distrust metadata; it does **not** enforce certificate policies or CT
    logging.
- **Customer / enterprise trust anchors (`$CUSTOMER_TRUSTED_CA_DIR`).** A drop-in
  directory of `*.pem` roots your organisation trusts but no public program ships
  (e.g. an internal `ACME Group Root CA 1`). Each appears as its own **Customer /
  Enterprise** column in the per-leaf trust table — a chain that reaches one
  validates **TRUSTED** — and the roots also feed chain auto-completion. It is
  deliberately distinct from the `$CA_CACHE` completion cache, which only fills
  chain gaps and never decides trust. Set-up, permissions and the full comparison
  are in the **Customer / enterprise trust anchors** subsection under
  *Installation*.
- **CA-certificate cache / chain auto-completion.** Every decoded CA (intermediate
  or root) certificate is stored in a web-writable cache dir (`$CA_CACHE`,
  deduplicated by SHA-256). Set `$CA_CACHE=''` to disable.
  - **Fills gaps only** — when a decoded chain is missing an issuer it is filled
    from the cache, but a cached CA is only ever added when it is
    **cryptographically verified to have signed** the child (RSA/ECDSA via CryptX),
    matched by Authority/Subject Key Identifier or issuer/subject DN. This is **not**
    a trust validation.
  - **Display** — auto-completed certificates are drawn as dashed nodes in the chain
    diagram, shown as full decoded boxes marked with a grey *Cached* pill, and
    included in full-chain / PFX downloads. Because intermediates are cached too, a
    later upload of just a leaf + its private key can often be completed to a full
    chain (and so converted to PFX / full-chain formats) from the cache alone.
  - **Lifetime** — entries are kept **until they expire**: an entry past its
    `notAfter` is dropped the next time the cache is read.
  - **Flood-cap** — `$CA_CACHE_MAX` counts only genuinely **harvested** entries: the
    trust-store roots that `prime_trust.pl --cache` seeds, and the `*_trust.pem`
    bundles, are exempt, so seeding all four stores (~200+ roots) never consumes the
    cap or starves the harvest of a real upload.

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

The period is counted as the Baseline Requirements count it (6.3.2): from `notBefore`
through `notAfter`, both included, and a day that has begun is a full day. From
00:00:00 to 23:59:59 of the 200th day are 200 days, one second more are 201.

This is a soft classification (a public certificate pasted without its
intermediate, and not completable from the cache, can look internal), so it only
ever **suppresses** the length warning: it never makes a hard "this is internal"
claim. When no trust stores are primed at all, the cap is shown as a plain
per-certificate warning (the classifier has nothing to go on).

---

## Revocation

- **Optional CRL revocation check** — opt-in checkbox, offered on both the PEM and
  the PFX form.
  - **Caching** — a CRL is fetched server-side, parsed once, and a compact **serial
    index** is cached on disk (`$CRL_CACHE`); subsequent checks reload the index
    (fast) until the CRL's `nextUpdate`, with no re-parse.
  - **Scope** — a CRL answers only for what it covers. A **delta CRL**, a CRL
    that an Issuing Distribution Point limits to **CA certificates**, to
    **end-entity certificates**, to attribute certificates or to **some
    reasons**, an **indirect CRL**, a CRL with a **critical extension the tool
    does not know** and one whose `thisUpdate` lies in the future are not used
    for a certificate they do not cover. The next distribution point is tried;
    if none answers, the result is *unknown* with the reason (*the CRL was not
    used, it is a delta CRL ...*), not *good*. What a CRL covers is kept in a
    small text file beside its index (`<md5>.scope`), written by the tool and
    by `prime_trust.pl`; the index file itself has the format it always had. An
    index from a version before 1.4.12.2 has no such file and is used as before
    until it expires (seven days at most).
  - **Routing** — follows the proxy configuration automatically (`PROXY` +
    `LOCAL_NETWORK`): local distribution points go direct, everything else via the
    proxy.
  - **Result** — per certificate: *good / REVOKED / unknown*; revoked certificates
    are highlighted red in the chain. No revocation of CSRs. A full-page spinner is
    shown while the form is processed. An *unknown* says why: each distribution
    point that gave no CRL is named with its cause (see *Revocation (CRL)* under
    *Validation & check flows*).
  - **Size cap** — a CRL larger than `$CRL_MAX` (8 MB) is reported "not checked" and
    that decision is remembered for `$CRL_TOOBIG_TTL` so it is not re-downloaded
    every request. The first fetch of a large (but under-cap) CRL is slow in pure
    Perl, after which the cached index is fast; OCSP remains the quickest option for
    big-CRL CAs such as Sectigo.
- **Optional OCSP revocation check** (opt-in checkbox): each non-root certificate
  is queried live from its OCSP responder (routed per `PROXY` + `LOCAL_NETWORK`): the request is
  built and the signed response verified with `openssl` against the issuer's
  **full chain to a trusted root** (so a shared/delegated responder that chains
  above the immediate issuer still verifies — see *Revocation (OCSP)* under
  [Validation & check flows](#validation--check-flows)), the HTTP POST goes via
  `LWP`. Result per certificate: *good / revoked / unknown*, or a *warning* when
  the responder is unreachable or returns a soft `tryLater` after one retry.
- **Revocation timing.** When a CRL or OCSP check runs, a one-line summary
  reports how long the CRL and OCSP lookups took and how many certificates were
  checked (wall-clock, via `Time::HiRes`), so a slow distribution point or
  responder is easy to spot. It is shown **inside the OCSP revocation box** when
  OCSP ran, otherwise on its own. The **Check a live server** panel likewise
  reports its **handshake + fetch** time, and the protocol/cipher enumeration box
  reports its own **scan** time.

---

## Certificate Transparency (SCT signature verification)

What the tool shows for Certificate Transparency:

- **Embedded SCT timestamps** (RFC 6962 Certificate Transparency): leaf
  certificates show each embedded Signed Certificate Timestamp with
  **millisecond precision** (`YYYY-MM-DD HH:MM:SS.mmm UTC`), so several SCTs
  logged within the same second are distinguishable. SCTs are embedded in leaf
  certificates only, so roots and intermediates show none.
- **SCT signature verification** (RFC 6962 §3.2) — *display only*, never changes
  the trust verdict.
  - **How** — when a CT log list has been primed, each embedded SCT is verified:
    its log is matched by log ID to a public key, and the signature is checked
    against the issuing CA key (`issuer_key_hash`) and the log key, over the
    reconstructed precertificate `TBSCertificate` (the SCT-list extension removed).
  - **Badge** — **✓ signature valid**, **✗ signature INVALID**, or **⚠ not
    verified** (the log is not in the list, or the issuing CA is not in the input),
    with the log's name.
  - **Requirements / safety** — needs `CryptX` and a primed list; without them,
    timestamps are shown as before. An unknown log reads *not verified*, never
    *invalid*, so a stale list under-claims. The list is fetched and processed by
    `prime_trust.pl`; see **Certificate Transparency** below.
- **CT policy verdict** (RFC 6962 / browser CT policy) — *display only*, separate
  from per-SCT signature validity; never changes the trust verdict.
  - **Verdict** — a leaf-level row reports **compliant / not-compliant /
    indeterminate**.
  - **Threshold**: the rule Chrome applies: signature-valid SCTs from enough different
    logs (2 for a lifetime of up to 180 days, otherwise 3), at least one of them from a
    log that is accepted today (usable/qualified/readonly), from **≥2 distinct log
    operators** (the log list's operator column).
  - **Retired logs**: an SCT of a log that was retired later still counts when it, and
    the certificate, are older than the retirement. An SCT issued after the retirement,
    or by a rejected log, does not count.
  - **Degrades, never false-fails** — reads **indeterminate** when the list isn't
    primed, lacks the operator column or the retirement date of a log that matters
    (re-run `prime_trust.pl`), an SCT that could decide could not be verified, or the
    leaf carries no embedded SCTs.
  - **Out of scope** — SCTs delivered via the **TLS handshake** or **OCSP
    stapling**, and **inclusion-proof** verification (a later increment), so a cert
    that relies on those channels reads *indeterminate*, not *not-compliant*.


Embedded SCTs (RFC 6962) are not just displayed — when a CT **log list** has been
primed, each SCT's **signature is verified** and the SCT row shows a per-SCT badge
(**✓ signature valid**, **✗ INVALID**, **⚠ not verified**) with the log's name.
This is **display only**: it never changes the trust verdict, and it verifies each
SCT's *signature*, not the CT *policy* (SCT count/diversity, log qualification,
inclusion proofs stay out of scope). It needs `CryptX`; without a primed list it
falls back to timestamps only.

**How it verifies.** For each embedded SCT, the log is matched by its 32-byte log
ID to a public key in the list; the RFC 6962 §3.2 signed structure is rebuilt from
the issuing CA key (`issuer_key_hash` = SHA-256 of the issuer SPKI) and the
precertificate `TBSCertificate` (the final certificate's TBS with the SCT-list
extension removed); and the ECDSA/RSA-SHA256 signature is checked with the log
key. An unknown log reads **not verified**, never **invalid**, so a stale list
only ever under-claims; the issuing CA must be in the input or CA cache (otherwise
**not verified — issuer absent**).

**Priming the list.** `prime_trust.pl` fetches Google's v3 **all-logs** list
(`$CT_LOG_LIST_URL`, the most complete source for verification), verifies its
detached signature (`$CT_LOG_SIG_URL`) over the exact file bytes against the
Google signing key — `$CT_LOG_SIG_ALG` selects the key algorithm, `auto` by
default (Google's current key is **RSA**/SHA-256; it survives a future switch to
ECDSA) — and writes a **processed** `log_id → key` table (tab-separated, *not* the
raw JSON) to `$TRUSTED_CA_DIR/ct-logs.tsv`, beside `chrome_distrust.tsv`. The TSV
is what the decoder reads (no JSON parser needed at decode time); the raw JSON is
what gets signature-checked before it is reduced. Both RFC 6962 `logs[]` and the
newer Static-CT-API `tiled_logs[]` are included, so SCTs from tiled log shards
verify too. The summary — and the `--email` report — carry the **signing-key
SHA-256 fingerprint** (identical to `openssl pkey -pubin … -outform DER | openssl
dgst -sha256`), so you can verify it and spot a key change at a glance.
`--no-ct` skips it; an Apple list can be unioned in with `$CT_LOG_LIST_URL_APPLE`.
New logs appear only a few times a year (annual / semi-annual temporal shards),
so the nightly prime keeps the list fresh; a log's key never rotates, and retired
logs keep their keys so old SCTs still verify. For a retired log the table also has the
time of its retirement, which the CT policy verdict needs.

**`CT_LOG_PUBKEY` — the list signing key.** This is the Google log-list signing
key `prime_trust.pl` uses to verify `$CT_LOG_SIG_URL` over the fetched list, so a
tampered or mirror-swapped list is rejected (fail-closed) before it is trusted. It
is a **trust anchor** and is **not fetched at verify time** — fetching the
verification key over the same channel as the signed data would give no
protection. `prime_trust.pl` resolves it in this order: an explicit
`$CT_LOG_PUBKEY`; a key bundled with the package
(`ct-logs/google-log-list-pubkey.pem`); a key **pinned** by a previous run; and,
failing all of those, it **bootstrap-fetches** the key once from
`$CT_LOG_PUBKEY_URL` (the official Google URL, over HTTPS) and pins it under the
trust dir (`ct-log-pubkey.pem`), so list-signature verification works out of the
box and the pinned key then detects a later list swap. **Verify the pinned key's
SHA-256 fingerprint out-of-band** (e.g. against Google's `ct-policy@chromium.org`
announcement) — `prime_trust.pl` flags the bootstrap in its summary. Set
`$CT_LOG_PUBKEY` to pin your own copy (e.g. an air-gapped install, or after Google
rotates the key); set `$CT_LOG_SIG_URL=''` to turn list-signature checking off (the
list is still fetched over HTTPS and SCTs are still verified).

**Forcing or installing the key.** The bootstrap happens automatically on the next
`prime_trust.pl` run when no key is present. To **force** a fresh download, pass
`--ct-refresh-key` (it removes the pinned key first), or delete
`$TRUSTED_CA_DIR/ct-log-pubkey.pem` and re-run. To install or verify the key by
hand, download it over a trusted path and check its fingerprint before trusting it:

```sh
curl -o ct-log-pubkey.pem https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem
openssl pkey -pubin -in ct-log-pubkey.pem -outform DER | openssl dgst -sha256
```

Compare that SHA-256 against Google's announcement on the `ct-policy@chromium.org`
list, then put the file where `prime_trust.pl` looks for it: at the path in
`$CT_LOG_PUBKEY`, or as `ct-log-pubkey.pem` in `$TRUSTED_CA_DIR` (where the
bootstrap pins it), or bundled beside the script as
`ct-logs/google-log-list-pubkey.pem`.

> **A note on Google's Acceptable Use Policy.** Google publishes the CT log list
> so monitors know which logs exist; using it to drive CT *enforcement* in a
> non-Chrome application is outside that policy. This feature is **monitoring-style
> signature display only** — it never enforces CT or changes the trust verdict —
> which is why that line is held deliberately.

---

## Validation & check flows


The diagrams below summarise how input is processed and how the chain,
revocation, Certificate Transparency and trust checks work. (They render in
`README.html`; the plain-text `README` keeps the surrounding prose.)

**Printable A3 versions.** Each diagram is also shipped as a single-page A3 PDF
under `help/` (in `README.html` the links lead to the files next to that
page), handy for printing:
[Input pipeline](help/01-input-pipeline.a3.pdf) ·
[Chain building](help/02-chain-building.a3.pdf) ·
[Revocation — CRL](help/03-revocation-crl.a3.pdf) ·
[Revocation — OCSP](help/04-revocation-ocsp.a3.pdf) ·
[SCT verification](help/05-sct-verification.a3.pdf) ·
[CT log list (prime)](help/06-ct-log-list-prime.a3.pdf) ·
[Trust verification](help/07-trust-verification.a3.pdf) ·
[JWK / JWKS](help/08-jwk-jwks-decode.a3.pdf) ·
[Cipher rating](help/09-cipher-rating.a3.pdf) ·
[CRL priming](help/10-crl-priming.a3.pdf) ·
[Cisco extraction](help/11-cisco-extraction.a3.pdf) ·
[OpenPGP key decode](help/12-openpgp-key-decode.a3.pdf) ·
[JWT / JWS decode](help/13-jwt-jws-decode.a3.pdf) ·
[OpenPGP signature verification](help/14-openpgp-signature-verify.a3.pdf).
They are generated from this file by `make help-pdf`; see `help-pdf.md`.

**Input pipeline.** Pasted text and uploaded files are normalised to PEM, split
into blocks, and each block is dispatched by type. A Cisco **IOS / IOS-XE / ASA**
configuration (from the *Cisco config* tile) is first run through
`_cisco_to_pem()`, which unpacks its embedded hex-DER certificates into PEM so
they join the same pipeline.

```mermaid
flowchart TD
  CIN["Cisco IOS / ASA config<br/>(Cisco config tile)"] -->|"_cisco_to_pem(): unpack<br/>embedded hex-DER certificates"| IN
  IN["Paste text and/or upload files"] --> NB["normalize_blob()"]
  NB -->|"PEM text"| SP["split into PEM blocks"]
  NB -->|"OCSP response, SPKI / PKCS#1 key,<br/>DH or EC parameters (DER)"| DK["_der_kind(): wrap as PEM"]
  NB -->|"binary DER / PKCS#7"| OS["openssl -> PEM"]
  NB -->|"encrypted PKCS#8 DER"| EK["wrap as ENCRYPTED PRIVATE KEY"]
  NB -->|"a file that gives nothing: empty,<br/>neither PEM nor DER, unknown kind,<br/>no openssl, time limit"| NR["_upload_check(): named as not read,<br/>with the reason; not counted"]
  DK --> SP
  OS --> SP
  EK --> SP
  SP --> TY{"block type?"}
  TY -->|"CERTIFICATE /<br/>TRUSTED CERTIFICATE"| DC["decode_one()<br/>(+ OpenSSL trust settings)"]
  TY -->|"CERTIFICATE REQUEST"| CSR["decode_csr()"]
  TY -->|"PRIVATE KEY"| PK["decode_key() - HTTPS only<br/>(RSA, EC, DSA, Ed25519 / Ed448, X25519 / X448,<br/>ML-DSA, SLH-DSA, ML-KEM)"]
  TY -->|"PUBLIC KEY /<br/>RSA PUBLIC KEY"| PUB["decode_pubkey()"]
  TY -->|"DH / X9.42 DH /<br/>EC PARAMETERS"| PAR["decode_dhparams() /<br/>decode_ecparams()"]
  TY -->|"X509 CRL"| CRLB["decode_crl()"]
  TY -->|"OCSP RESPONSE"| OCR["decode_ocsp_resp():<br/>match + signature check"]
  DC --> MT["Key / request match<br/>(certificates, private keys, public keys, CSRs)"]
  PK --> MT
  PUB --> MT
  CSR --> MT
```

**Chain building & cache completion.** Every decoded CA is harvested into the
cache; missing issuers are filled from the input and the cache, but only after
the signature is cryptographically verified. When **AIA chasing** is enabled
(`ENABLE_AIA_FETCH`, opt-in), a missing issuer is first fetched from the
certificate's **caIssuers** URL and harvested into the cache, so the resolution
below picks it up (marked *Fetched via AIA*). A fetch that gives nothing is
said on the page: "Issuer not fetched (AIA) for #1 www.acme.com - aia.acme.com:
connection refused" (the causes are those of the CRL check below). A signature
check that could not run (OpenSSL failed or timed out, algorithm not
supported) ends the chain as well, but the chain status says "signature NOT
CHECKED" with the reason; "signature does NOT verify" is kept for a signature
that was checked and is wrong.

```mermaid
flowchart TD
  S["decoded certificates"] --> H["harvest CA certs into the cache"]
  S --> A{"AIA chasing enabled?<br/>(ENABLE_AIA_FETCH + opt-in)"}
  A -->|"yes"| AF["fetch missing issuers from each<br/>caIssuers URL (DER / .p7c)"]
  A -->|"no"| R
  AF -->|"certificate received"| AH["harvest into the CA cache"]
  AF -->|"nothing received"| AN["page line: Issuer not fetched (AIA)<br/>for #n name - host: cause"]
  AH --> R["for each cert: find its issuer<br/>(input + CA cache, which the primer fills<br/>with the trust-store roots, + customer roots)"]
  AN --> R
  R --> M{"candidate matches by<br/>AKI=SKI or issuer DN = subject DN?"}
  M -->|"no"| STOP["chain ends here"]
  M -->|"yes"| V["cert_signed_by():<br/>verify signature (CryptX, openssl fallback)"]
  V -->|"signature is wrong"| STOP
  V -->|"check did not run"| NCK["chain ends here;<br/>status: signature NOT CHECKED (reason)"]
  V -->|"verified"| ADD["add issuer<br/>(mark Cached, or Fetched via AIA)"]
  ADD --> R
  R --> O["order leaf -> intermediate -> root,<br/>draw the chain diagram"]
```

**Revocation (CRL).** A self-signed root reads *not applicable*: it has no issuer that
could revoke it, a client trusts it because it is in its store. For every other
certificate, a CRL is parsed once into a cached serial index; later
checks reload the index. OCSP is the fast alternative for big-CRL CAs. Up to
three distribution points of a certificate are tried in turn. One that gives
no CRL is noted with its cause and the next one is tried; when none gives a
CRL, the result is *unknown* and the line names each of them: "CRL not
checked - crl1.acme.com: the host name could not be resolved; crl2.acme.com:
HTTP 404 Not Found". The causes: the host name could not be resolved,
connection refused, timed out, no route to the host, the TLS connection
failed, the proxy refused the connection, an HTTP status, the answer was cut
off, too many redirects, the CRL could not be parsed, not an http(s) address
(ldap), blocked by the SSRF guard (with the kind of address), the time budget of this
request was used up, and the CRL was not used because it does not cover the
certificate (a delta CRL, one limited by an Issuing Distribution Point, an
indirect one, one with a critical extension the tool does not know, see
*Revocation*). A CRL whose signature is wrong, or could not be checked,
is not used and ends the check with that reason.

```mermaid
flowchart TD
  C["CRL check (opt-in)"] --> RT{"self-signed root?"}
  RT -->|"yes"| NA["not applicable<br/>(trusted by the store)"]
  RT -->|"no"| DP["next distribution point<br/>(at most 3 per certificate)"]
  DP --> TB{"'too big' marker still fresh?"}
  TB -->|"yes"| NC["not checked (larger than CRL_MAX)"]
  TB -->|"no"| IX{"fresh serial index cached?"}
  IX -->|"yes"| SC{"does the CRL cover this certificate?<br/>(no delta CRL, not limited to another kind<br/>of certificate or to some reasons, not indirect,<br/>no unknown critical extension)"}
  IX -->|"no"| FE["vet the address (SSRF guard), then<br/>fetch on the configured route<br/>(proxy or direct per LOCAL_NETWORK)<br/>max_size = CRL_MAX"]
  FE -->|"connection fails, or the proxy<br/>does not deliver an internal host"| FB["flip route once (proxy↔direct),<br/>budget permitting"]
  FB --> FE2["fetch via the other route"]
  FE -->|"over CRL_MAX"| WM["write 'too big' marker -> not checked"]
  FE -->|"ok"| SG{"CRL signature verifies<br/>against the issuer?"}
  FE2 -->|"over CRL_MAX"| WM
  FE2 -->|"ok"| SG
  FE -->|"not fetched: no http(s) address,<br/>blocked, name not resolved,<br/>HTTP error, time budget"| WHY["note the cause<br/>for this distribution point"]
  FE2 -->|"still fails"| WHY
  SG -->|"wrong, or the check<br/>did not finish"| NV["not checked (with that reason)"]
  SG -->|"yes"| PA["parse once, cache the serial index<br/>and what the CRL covers (.scope)"]
  PA -->|"cannot be parsed"| WHY
  PA --> SC
  SC -->|"no"| WHY
  SC -->|"yes"| LK["look up serial (fast)"]
  WHY -->|"another one left"| DP
  WHY -->|"none left"| NR["unknown: CRL not checked -<br/>host: cause; host: cause"]
  LK --> Q{"serial listed?"}
  Q -->|"yes"| REV["REVOKED"]
  Q -->|"no"| GD["good (not revoked)"]
```

**Revocation (OCSP) — how a response is trusted.** The request is built with
`openssl`, POSTed to the certificate's OCSP responder via `LWP` (routed per
`PROXY` + `LOCAL_NETWORK`, with a one-shot proxy↔direct fallback, as for
CRL/AIA), and the signed response is verified with `openssl`
before its `good`/`revoked` status is believed. The question is *who is allowed
to sign that response for the certificate's issuer*. RFC 6960 §4.2.2.2 defines
three trust models:

1. **The issuing CA signs directly** — the response is signed with the issuer's
   own key (its `Responder Id` is the issuer's key hash).
2. **A delegated responder** — a separate certificate, issued *by that same
   issuer* and carrying the `id-kp-OCSPSigning` EKU; the response bundles it.
3. **A trusted responder (VA)** — a responder whose certificate is **not** issued
   by the certificate's issuer, but is trusted *out-of-band* because it was
   explicitly configured as trusted.

The tool covers **models 1 and 2** — i.e. every public CA (Let's Encrypt,
Sectigo, DigiCert, …). In both, the signer's certificate chains **into the
certificate's own issuer hierarchy** (issuer → … → root), so OpenSSL is given the
**full chain to a self-signed root** as the verification trust bundle (`-CAfile`),
while `-issuer` stays the immediate issuer so the delegated-responder
authorization is still enforced. Handing OpenSSL only the immediate issuer — as
before 1.2.2 — makes a response whose signer chains *above* that issuer (a shared
responder, or the issuer's own key under a non-root issuer, as with Sectigo) fail
with *"signer certificate not found / unable to get local issuer certificate"*
and a **false UNKNOWN**, even for a `good` response. The chain is taken from the
input, the CA cache and the customer directory; a root that none of them holds
is taken from the trust stores, so the check also works where the primer ran
with `--no-cache` or a bundle was installed by hand.

A responder that is unreachable or returns a soft `tryLater` / `internalError` is
retried once (`OCSP_RETRY_DELAY`) and then shown as a **warning**; a hard status
(`unauthorized`, …) is reported as its own reason. **Model 3 (an explicitly
trusted VA responder, via OpenSSL's `-VAfile`) is a deliberate non-goal** — it is
only needed for an internal responder that is not a delegate of the issuing CA and
does not chain to a known root.

```mermaid
flowchart TD
  O["OCSP check (opt-in)"] --> GA{"responder address<br/>passes the SSRF guard?"}
  GA -->|"no"| UNK["UNKNOWN (with the reason)"]
  GA -->|"yes"| F["build request, POST on the configured route (LWP)"]
  F -->|"cannot connect, or the proxy<br/>does not deliver an internal host"| FB["flip route once (proxy↔direct),<br/>budget permitting"]
  F -->|"soft tryLater / internalError"| RT["retry once after OCSP_RETRY_DELAY"]
  FB -->|"still unreachable"| WARN["warning"]
  RT -->|"still failing"| WARN
  F --> V{"openssl verify:<br/>signer authorized by issuer AND<br/>chain to a trusted root?<br/>(-issuer + full-chain -CAfile)"}
  FB --> V
  RT --> V
  V -->|"no"| UNK
  V -->|"yes"| ST{"Cert Status"}
  ST -->|"good"| GOOD["good (not revoked)"]
  ST -->|"revoked"| RV["REVOKED"]
```

**SCT signature verification (Certificate Transparency, RFC 6962).** Each
embedded SCT is verified against the log that issued it — **display only**, it
never changes the trust verdict. The check needs `VERIFY_SCT` on, `CryptX`
present, and a primed CT log list; otherwise the SCTs are listed but not
verified. An **unknown log** or an **absent issuer** shows *not verified*, never
*INVALID*, so a stale list under-claims rather than raising a false alarm.

```mermaid
flowchart TD
  SC["certificate with embedded SCTs<br/>(ext 1.3.6.1.4.1.11129.2.4.2)"] --> G{"VERIFY_SCT on,<br/>CryptX present, CT log list primed<br/>and not web-writable?"}
  G -->|"no"| OFF["SCTs listed, not verified<br/>(feature inert)"]
  G -->|"yes"| EX["parse SignedCertificateTimestampList<br/>&rarr; each SCT: version, log id,<br/>timestamp, signature"]
  EX --> LM{"log id in<br/>ct-logs.tsv?"}
  LM -->|"no"| NOLOG["badge: not verified<br/>(unknown log)"]
  LM -->|"yes"| IS{"issuer certificate<br/>available?"}
  IS -->|"no"| NOISS["badge: not verified<br/>(issuer absent)"]
  IS -->|"yes"| RB["rebuild precert TBSCertificate<br/>(SCT-list ext stripped) +<br/>issuer_key_hash = SHA-256(issuer SPKI)"]
  RB --> BL["assemble the RFC 6962 §3.2<br/>digitally-signed CertificateTimestamp blob"]
  BL --> VF{"verify with the log's key<br/>(RSA / ECDSA, per the SCT)"}
  VF -->|"ok"| VAL["badge: signature valid<br/>(+ log name)"]
  VF -->|"bad"| INV["badge: INVALID"]

  VAL --> AGG
  INV --> AGG
  NOLOG --> AGG
  NOISS --> AGG
  AGG["ct_policy_verdict():<br/>classify each SCT as valid-qualified /<br/>invalid / unverifiable, using the log's<br/>state (usable, qualified, readonly = yes;<br/>retired = if SCT and certificate are older<br/>than the retirement; rejected = no)"] --> LF{"leaf certificate?<br/>(policy verdict is leaf-only)"}
  LF -->|"no"| SKIP["no CT policy row<br/>(intermediate / root)"]
  LF -->|"yes"| NEED["needed SCT count by lifetime<br/>(2 if &le; 180 days else 3);<br/>one from a log accepted today;<br/>distinct log operators &ge; 2"]
  NEED --> VB{"policy outcome"}
  VB -->|"enough qualified SCTs<br/>+ operator diversity"| COMP["badge: CT-compliant"]
  VB -->|"fails even if every<br/>unverifiable SCT is credited"| NONC["badge: not CT-compliant"]
  VB -->|"would pass only if the<br/>unverifiable SCTs counted"| INDET["badge: indeterminate"]
```

The per-SCT verification (badges above) runs for every certificate that carries
SCTs; the aggregate **CT policy** verdict is computed for the leaf only and, like
the per-SCT check, is **display only** and never changes the trust verdict.

**Where the CT log list comes from (`prime_trust.pl`).** The verifier is inert
until a `log_id → public key` table (`ct-logs.tsv`) has been primed. The primer
fetches the list and its detached signature, verifies the signature
**fail-closed** (an invalid signature rejects the download and keeps the previous
table), and only then rewrites the table — covering both RFC 6962 `logs[]` and
Static-CT-API `tiled_logs[]`. The signing key is resolved through a fixed ladder,
and the summary and `--email` report carry its SHA-256 fingerprint so a key
change is visible.

```mermaid
flowchart TD
  ST["prime_trust.pl --config"] --> FJ["fetch CT log list JSON<br/>(Google all_logs_list.json;<br/>optional Apple list unioned in)"]
  ST --> FS["fetch detached signature<br/>(all_logs_list.sig)"]
  ST --> RK{"resolve signing key<br/>(first that exists)"}
  RK -->|"1"| K1["explicit CT_LOG_PUBKEY"]
  RK -->|"2"| K2["bundled key"]
  RK -->|"3"| K3["pinned key under the trust dir"]
  RK -->|"4"| K4["one-time bootstrap-fetch from<br/>CT_LOG_PUBKEY_URL, then pin"]
  FJ --> VS{"verify list signature<br/>(auto RSA / ECDSA)"}
  FS --> VS
  K1 --> VS
  K2 --> VS
  K3 --> VS
  K4 --> VS
  VS -->|"invalid"| REJ["reject list &mdash; fail-closed<br/>(keep the previous ct-logs.tsv)"]
  VS -->|"valid"| WR["write ct-logs.tsv<br/>(logs[] + tiled_logs[], one row per log:<br/>log_id &rarr; public key, state, description,<br/>operator name, time of retirement;<br/>the last two feed the CT policy verdict)"]
  WR --> EM["summary + --email report:<br/>log count + signing-key SHA-256 fingerprint"]
```

**Trust verification (pure Perl).** When the **"Validate trust"** checkbox is
ticked (default), each end-entity leaf, or, when only self-signed certificates
were uploaded, each root on its own, is validated against **every** available
trust store (Mozilla, Chrome, Microsoft, Apple, a configured `$TRUST_CA` bundle,
and/or your `$CUSTOMER_TRUSTED_CA_DIR` enterprise roots). The chain is walked
upward with signature-verified issuer resolution,
preferring a trusted anchor, then a cross-sign that keeps climbing, over a
self-signed dead-end, and the result is a per-store table.

Each cell shows one of four trust verdicts:

| Verdict | Meaning |
|---|---|
| **TRUSTED** | The built chain reaches a certificate that is **in that store** (matched by fingerprint *or* public key, so a cross-signed root counts), and every certificate in the chain is within its validity dates. |
| **UNTRUSTED** | The chain **does not reach any anchor in that store**: the root it ends at is not present (e.g. a brand-new root not yet shipped, or the wrong hierarchy). This is about *store membership*, nothing else. |
| **DISTRUSTED** | The anchor **is** in the store, so membership passes, **but that browser rejects this specific certificate via distrust metadata** that is not part of the certificate. Today that means Chrome's **SCTNotAfter**: a Sectigo legacy root (USERTrust/COMODO) whose SCTNotAfter date has passed for this leaf's earliest SCT. Labelled **"(Chrome 153+)"** because the constraint is version-gated; older Chrome still trusts it. It is applied **only to the affected store(s)** (SCTNotAfter → Chrome only; a reached full-distrust date → Chrome + Mozilla). |
| **REJECTED** | A signature path **reaches an anchor in that store, but RFC 5280 path validation fails** — a name-constraint violation, a `pathLenConstraint` overrun, an issuer whose KeyUsage omits `keyCertSign`, an **EKU-nesting** violation that leaves the leaf with no usable purpose (`ENFORCE_EKU`), or a strict unknown-critical-extension (`STRICT_CRITICAL_EXT`). Distinct from UNTRUSTED (which means *no* anchor was reached). The **Path validation** panel (below) names the failing check; policy-continuity and non-strict findings are shown as **cautions** and do not reject. |

A chain that is **expired** or **not yet valid** shows **EXPIRED** / **NOT YET
VALID** in every cell instead of one of the four verdicts (validity is a property
of the certificates, not the anchors). One validity note and one browser-distrust
note are shown once under each leaf's table.

**TRUSTED is one store's result for the chain, not the assessment of the
certificate.** A certificate can be TRUSTED in every store while its **Overall
assessment** is NOT VALID, because of an identity mismatch, a revocation or
another check that is made separately (see *Overall assessment* below).

**Path validation (RFC 5280).** Beyond membership, the walk runs a top-down
validation pass over the built leaf→anchor chain **as the acceptance test** inside
its backtracking climb: when a signature path reaches an anchor, it is accepted
only if it also passes the name-constraint, path-length and CA-certificate
checks and, by default, the EKU-nesting check (a critical extension the tool
cannot process rejects only with `STRICT_CRITICAL_EXT = 1`). Otherwise it is
rejected and the walk tries another path (so a cross-signed chain whose
*alternate* path is valid still passes). A **"Path validation (RFC 5280)"**
panel under each leaf's table lists every check: five rows, plus *Extended Key
Usage* when the leaf has an EKU extension:

- **Name constraints** — permitted/excluded subtrees (dNSName, iPAddress,
  rfc822Name, URI, directoryName) accumulated down the chain and checked against
  every subordinate's subject DN and SANs, intersected across all constraining
  CAs. A violation names the offending name, the subtree and the imposing CA.
  The name forms follow RFC 5280 4.2.1.10:
  - *dNSName*: the base covers that name and every name below it.
  - *URI*: the constraint is on the host of the URI, taken from its authority
    (`scheme://[userinfo@]host[:port]`); userinfo and port are not the host. A
    base with a leading period (`.acme.com`) covers the hosts below it and not
    `acme.com` itself; a base without it names that one host. A URI that gives
    no host name (no authority as in `urn:...`, an IP address, or an authority
    that parsers read differently) cannot be held against a URI constraint:
    under a CA that sets one, permitted or excluded, the path is rejected ("has
    no host name, so the URI constraint of ... cannot be applied to it").
  - *rfc822Name*: a base with `@` is one mailbox (local part exact, host
    without regard to case); a base without a period is one host; with a
    leading period the hosts below it.
- **Path length** — non-self-issued intermediates counted against each CA's
  `pathLenConstraint`.
- **CA certificate** — an issuer that does not assert `basicConstraints`
  **cA:TRUE** is rejected (a `keyCertSign` KeyUsage alone is not a CA), and an
  issuer whose KeyUsage is present but omits `keyCertSign` is rejected too.
- **Critical extensions** (RFC 5280 §6.1.3(f)) — a leaf/intermediate carrying a
  *critical* extension the validator cannot process is flagged: either an unknown
  OID, **or** a known one whose value will not parse. A malformed critical
  `nameConstraints` or `keyUsage`, for instance, is treated as unprocessable rather
  than silently as "no constraint" / "KeyUsage absent" (either of which would drop
  a real check). By default this is a **caution** (so an unusual-but-benign
  critical extension does not flip the chain to REJECTED); set
  `STRICT_CRITICAL_EXT = 1` to make it **REJECTED**.
- **Extended Key Usage** — EKU *nesting* (how Windows, NSS and OpenSSL check a path; not
  part of RFC 5280 or of the Baseline Requirements), applied to the standard PKIX `id-kp` purposes
  (`1.3.6.1.5.5.7.3.*`: serverAuth, clientAuth, codeSigning, …). The effective EKU
  is the leaf's standard purposes intersected with every CA above it that
  constrains EKU (`anyExtendedKeyUsage`, or no EKU extension, imposes no limit). A
  leaf left with **no** usable standard purpose — all of them forbidden somewhere
  up the chain — is **REJECTED** (`ENFORCE_EKU = 1`, the default; `0` downgrades it
  to a caution). A leaf that keeps a usable purpose (e.g. `serverAuth`) but carries
  an *extra* standard one its issuer omits is **not** rejected — it stays valid for
  the survivors and the dropped one is a **caution**, as browsers treat it.
  **Vendor/application EKUs** outside the `id-kp` arc (Microsoft, Intel AMT, …) are
  validated by their own ecosystem and are **exempt** from nesting (shown as
  informational): an Intel AMT remote-configuration cert carrying
  `2.16.840.1.113741.1.2.3` under a public serverAuth/clientAuth CA passes cleanly.
- **Certificate policies**: shows which policy is valid for the path. A
  **caution** only when a CA requires a policy (`requireExplicitPolicy`) and none
  is valid; it never rejects a path. A leaf that names no policy is in order as
  long as no CA requires one. See
  **[Certificate policies: how the path check judges them](#certificate-policies-how-the-path-check-judges-them)**.

> **Membership is not a browser verdict.** TRUSTED here means "an anchor for this
> chain is in that store **and** the path passes the RFC 5280 checks above": the
> membership verdict itself does **not** fold in service-identity matching,
> purpose suitability, certificate policies or CT-log enforcement
> (service-identity and purpose are surfaced as their own separate checks).
> DISTRUSTED is the one case where the tool *does* fold in a
> known browser rejection, from its curated/primed distrust data. Treat the table
> as a strong indicator, and the DISTRUSTED/REJECTED notes as the actionable ones.

**Overall assessment (the one aggregate row).** Above the per-store table, each
leaf opens with a single **Overall assessment** — **VALID**, **VALID WITH
CAUTIONS** or **NOT VALID** — that *does* fold together the separate checks that
actually ran for that certificate: chain trust, service-identity match, purpose
suitability, revocation, CT policy and validity (worst dimension wins). A caution
that the panels show counts as well, so the row is never greener than what
stands below it: security warnings on the leaf, a caution of the path
validation, and for a publicly anchored leaf a validity period above the
maximum of its issue date and more than `serverAuth` in a leaf issued on or after
2027-03-15, the day that rule of the Chrome Root Program starts. A CA
certificate of the input that is outside its dates and that no store uses is a
caution too (*Supplied chain*). If the path of some stores is outside its dates
while another store has one within them, *Trust* is a caution (*trusted (path
outside its dates in some stores)*); only when no store has a path within its
dates is it a failure (*chain expired*). It is a
reading aid that summarises the panels below, not itself a browser's decision,
and it is shown identically in the PDF report (whose cover badge mirrors it). *Check a
live server* shows the result for the certificate of the server at the top of the page
as well. Its
**revocation** input folds the CRL *and* OCSP results in a fixed order:

1. A verified *revoked* from either source always wins, and so does a stapled
   *revoked* that is bound to the served leaf. A *good* from the other source
   does not override it.
2. Otherwise a verified *good* from either source counts (a modern leaf with no
   CRL but a `good` OCSP status reads VALID).
3. Otherwise the status is *could not be determined* or *no revocation endpoint
   published* (both explained below).

Only a verified answer counts as *good*. A CRL whose signature cannot be checked
or that is past its `nextUpdate`, and an OCSP response whose signature or
validity window does not verify, give *unknown*; a serial listed on an expired
CRL still reads *revoked*. A handshake-stapled OCSP response is **not** a source
of *good*: its signature is not verified, so it can only lower the verdict,
never raise it.

**Issuing CAs count too.** When a revocation check ran, the CA certificates
between the leaf and each store's anchor are judged from the same sources (the
anchor itself is trusted by decision and is not asked). A verified *revoked* for
such a CA reads *issuing CA REVOKED* and makes the assessment NOT VALID,
whatever the leaf's own status; a red note under the trust table names the CA
and the source. If only some stores use a path through the revoked CA (a revoked
cross-certificate that a browser with the newer root never uses), it is a
caution and the note names those stores. The rows of the trust table stay
membership results.

A
certificate that simply publishes **no revocation endpoint** is shown as *no
revocation endpoint published* — informational, **not** a caution, since CAs
increasingly move revocation to browser-pushed sets — and is kept distinct from
*could not be determined* (an endpoint exists but gave no answer, or is not
fetched — an LDAP distribution point), which is a caution, as is RFC 7633
must-staple with no reachable status. In the **trust** input a root that every
store knowing it has *distrusted* is a failure (NOT VALID); a chain that reaches
no store at all — an internal CA — is a caution.

```mermaid
flowchart TD
  L["leaf certificate<br/>(or a self-signed root on its own)"] --> ST["for each available trust store:<br/>Mozilla / Chrome / Microsoft / Apple /<br/>configured / Customer-Enterprise<br/>(a store the web server user can write<br/>is left out and named in a red banner)"]
  ST --> FP{"chain reaches an anchor<br/>in THIS store?<br/>(fingerprint or SPKI; a path within<br/>its validity dates is looked for first)"}
  FP -->|"no issuer / self-signed<br/>root not in store"| UT["UNTRUSTED"]
  FP -->|"search stopped<br/>after 400 steps"| ST2["UNTRUSTED<br/>the row says: result incomplete"]
  FP -->|"yes"| PV{"RFC 5280 path validation?<br/>name constraints / pathlen /<br/>CA cert: cA:TRUE + keyCertSign /<br/>EKU nesting / critical extensions<br/>(policies shown, not enforced)"}
  PV -->|"fails (or EKU / strict<br/>critical-ext violation)"| RJ["REJECTED"]
  PV -->|"passes<br/>(cautions do not block)"| VD{"path of THIS store<br/>within its validity dates?"}
  VD -->|"a certificate on it is expired /<br/>not yet valid / its dates<br/>cannot be read"| EX["EXPIRED / NOT YET VALID /<br/>DATES UNREADABLE<br/>(this row)"]
  VD -->|"yes"| DV{"browser distrusts this<br/>cert in this store?<br/>(e.g. Chrome SCTNotAfter)"}
  DV -->|"yes"| DS["DISTRUSTED<br/>(Chrome 153+)"]
  DV -->|"no"| TR["TRUSTED"]
  EX -.->|"no store has a path<br/>within its dates"| ALL["the same result<br/>in every row"]
  L -.->|"the input holds a CA certificate<br/>outside its dates that is on<br/>no store's path"| NT["amber note: remove it from the bundle<br/>(a caution in the Overall assessment)"]
```

---

## Certificate structure view


Every decoded certificate box carries a **Structure** button (a small tree icon,
to the left of **New CSR**), shown for leaf, intermediate and root certificates
alike. It opens a dialog, in the same style as the **About** box, holding the
certificate's field tree as a read-only visual aid: the `TBSCertificate` fields
(version, serial, signature algorithm, issuer, validity, subject, public-key
info) and its extensions, then the outer `signatureAlgorithm` and
`signatureValue`. The extensions are read from the certificate itself: all of
them, in the order they have there, each with the mark *critical* if it has it. An
extension the tool does not decode is listed with its OID and its size, and one
that the certificate does not have is not listed. The values are those of the
table on the page. The view is **browser only**: it is not part of the PDF
report.

### Merkle Tree Certificates (MTC)

A certificate whose `signatureAlgorithm` is **`id-alg-mtcProof`**
(`1.3.6.1.5.5.7.6.67`, from draft-ietf-plants-merkle-tree-certs) is a **Merkle
Tree Certificate**. The outer object is ordinary DER X.509, so it decodes as
usual, but its `signatureValue` carries a TLS-encoded **MTCProof** instead of a
classical signature, and its serial number encodes the issuance-log position as
`serial = (log_number << 48) | leaf_index`.

The tool detects this from the OID and marks the certificate with an **MTC**
info pill; the serial is split into its **log number** and **leaf index** and
shown inline. In the Structure view, the `signatureValue` branch of an MTC
expands into the MTCProof: the subtree range, the inclusion-proof sibling
SHA-256 hashes (one per tree level), and the cosignatures (or a note that the
proof is landmark-relative).

This is **display only** and never changes the trust verdict. The MTCProof is
**not** cryptographically verified: that would require the cosigner/landmark
trust state and, for the ML-DSA-44 cosignatures the format targets, an OpenSSL
binary with ML-DSA (3.5 or later) for the signature check. Because the draft is still moving, the
detection OIDs are defined once at the top of `decode_cer.mpl`
(`$MTC_PROOF_OID`, `$MTC_CA_EXT_OID`) and the MTCProof field widths live in a
single parser, so a draft reassignment is a one-spot change.

---

## Certificate hygiene warnings


Alongside the existing weak-key / MD5 / SHA-1 / over-length-validity / CT-count /
must-staple / intercepting-proxy warnings, the **Security warnings** row flags a
few more common problems. They are **display-only cautions** and never change the
trust verdict, and they appear in every tool (the shared `decode_one()` renderer)
and in the **PDF report**.

For a **TLS-server end-entity** certificate (serverAuth, or no EKU):

- a **KeyUsage that cannot serve TLS** (neither `digitalSignature` nor
  `keyEncipherment`);
- **`dataEncipherment` without `keyEncipherment`** — `dataEncipherment` is unused
  by TLS and RSA key-exchange suites need `keyEncipherment`, so this is usually a
  misconfiguration;
- **`nonRepudiation`** (contentCommitment), which has no role in TLS;
- **internal or reserved identifiers in the SAN** that a public CA would reject:
  single-label names, `.local` and other reserved TLDs, `localhost`, and
  loopback / RFC 1918 / CGNAT / link-local / ULA IP addresses. SAN names are shown
  with their original, unaltered case and are not de-duplicated.

For a **CA** certificate:

- a **KeyUsage without `keyCertSign`** (the CA cannot sign certificates);
- a **root that carries an Extended Key Usage**: a public TLS root must not have the
  extension (Baseline Requirements, 7.1.2.1). Flagged on a self-signed root only; on an
  intermediate it is the normal way to limit it;
- a **SubjectAltName on a CA** (SANs identify end-entities, not CAs).

For **every** certificate, what other software reads differently or refuses:

- a **serial number that is not DER** (not in its shortest form) or is empty;
- a **KeyUsage extension without any usage**, a **path length constraint** that
  is negative or stands in a certificate that is not a CA, and **`keyCertSign`
  without `cA`**;
- a basicConstraints, keyUsage, authorityKeyIdentifier or certificatePolicies
  extension that **is not the structure RFC 5280 defines**;
- a **public key algorithm the tool does not know**, and an RSA key with the
  public exponent 3;
- **control or direction characters** in a name (subject, issuer, alternative
  name);
- a SubjectAltName that holds **no DNS name and no IP address** on a server
  certificate.

Three things are more than a caution and make the Overall assessment *NOT
VALID*:

- a **public key that cannot work**: an RSA exponent of 1 or an even one, an
  even or negative RSA modulus, an EC point that is not on its curve;
- **validity dates in another form than RFC 5280 requires** (UTCTime or
  GeneralizedTime in UTC with seconds, without a fraction and without an
  offset). The *Validity status* then reads *not judged*: OpenSSL and browsers
  refuse such a certificate, so the tool does not call it valid or expired;
- a **block of the input that could not be read** (see *Decode PEM / DER*).

---

## Certificate policies: how the path check judges them


A CA names in `certificatePolicies` the rules under which it issues, each as an
OID; `anyPolicy` (`2.5.29.32.0`) stands for all of them. A CA can also demand
that every path below it has a valid policy (`policyConstraints` with
`requireExplicitPolicy`).

**What is checked.** The row *Certificate policies* follows RFC 5280 section 6.1.
From the CA below the root down to the leaf, a policy stays valid only as long
as each certificate names it, or `anyPolicy`. Policy mappings, policy
constraints and `inhibitAnyPolicy` are applied. The root is not part of the path,
so it does not matter whether the root names a policy.

| The path | What the row says |
|----------|-------------------|
| No certificate names a policy | **OK**: no certificate policies in the path |
| A policy is valid down to the leaf | **OK**, with the policy; DV, OV, EV and IV are named |
| The leaf names no policy, or one that a CA above it does not cover, and no CA requires one | **OK**, with that information. RFC 5280 calls this path valid: it is valid for no particular policy. Usual for an internal CA whose issuing CA carries `anyPolicy` |
| A CA requires a policy and none is valid | **CAUTION**: a validator that processes policies rejects this path |

**Why a caution and not REJECTED.** The trust table says whether the chain leads
to a root of a store. Which policies are acceptable is up to the relying party,
and the tool does not know them; it accepts any. The caution counts in the
Overall assessment, the trust verdict stays as it is.

**How it is computed.** The tool carries the set of valid policies down the path
instead of building the `valid_policy_tree` of RFC 5280. The answer is the same,
without a tree that can grow very large (the reason why RFC 9618 replaced it).
Policy qualifiers are shown with the certificate and play no part in the result.

The table of each certificate shows the decoded `certificatePolicies`,
`policyConstraints`, `inhibitAnyPolicy` and `policyMappings`.

---

## Key usage, EKU, and the Outlook


Two different X.509 extensions constrain what a certificate may be used for, and
they are **independent** of each other. The decoder reports both. From 2027 on, public
TLS certificates may carry one EKU only; this chapter has the rule, the **Outlook** that
tells when a certificate is affected, and the dates NIST has set for key types.

### KeyUsage (KU) vs. Extended Key Usage (EKU)

**KeyUsage** is a bit-field over the *key operation* — what the key is allowed to
do cryptographically. For TLS it is typically:

| Role | Usual KeyUsage |
|------|----------------|
| RSA leaf | `digitalSignature`, `keyEncipherment` |
| ECDSA leaf | `digitalSignature` only (no `keyEncipherment` — ECDHE signs, it does not encipher) |
| CA (intermediate or root) | `digitalSignature`, `keyCertSign`, `cRLSign` |

`keyEncipherment` on an RSA leaf is normal and still issued — Let's Encrypt, for
example, issues RSA leaves with `digitalSignature, keyEncipherment`. KU is not
affected by the rule described below.

**Extended Key Usage** names the *purposes* the certificate is approved for, by
OID. The two that matter for TLS are:

| OID | Name | Meaning |
|-----|------|---------|
| `1.3.6.1.5.5.7.3.1` | `serverAuth` | TLS Web **Server** Authentication |
| `1.3.6.1.5.5.7.3.2` | `clientAuth` | TLS Web **Client** Authentication |

A browser validating a web server presents the leaf for `serverAuth`; it never
uses `clientAuth` on a server certificate. `clientAuth` is for the *other*
direction — mutual TLS, where the connecting party authenticates itself.

The two extensions are orthogonal: the rule below is an **EKU** rule and says nothing
about KeyUsage. A leaf keeps `digitalSignature, keyEncipherment` in its KU whether or
not it drops `clientAuth` from its EKU.

### serverAuth only: the rule of the Chrome Root Program

Public CAs used to issue TLS certificates with **both** `serverAuth` and `clientAuth`,
and some with a vendor purpose such as Intel AMT, although the server side only ever
needs `serverAuth`. The
[Chrome Root Program Policy](https://googlechrome.github.io/chromerootprogram/crp/policy)
(version 1.8, section 1.3.2) ends that:

- **2026-06-15**: a new intermediate CA below a root of the Chrome Root Store must be
  limited to `serverAuth`. One that was disclosed before may have `clientAuth` as well.
- **2027-03-15**: a TLS certificate issued on or after this date must have the EKU
  extension with `serverAuth` and nothing else.

The rule binds the CA, not the single certificate: Chrome phases out the root of a CA that
issues others, 90 days after it was found. It is a rule of the Chrome Root Program; the
Baseline Requirements of the CA/Browser Forum allow `clientAuth` and advise against any
other purpose.

It concerns only the **public** web PKI. `clientAuth` on an **internal** certificate, one
of a private or enterprise CA, is in order; mutual TLS inside an organisation relies on it.
Who needs a client certificate or Intel AMT takes it from a CA outside the browser root
programs.

### The Outlook in the Overall assessment

For a certificate that a public store trusts, the Overall assessment adds an **Outlook**
when something will change: how long the certificate stays accepted, and what will not be
possible when it is renewed. An example:

> ⓘ **Outlook:** accepted until it expires on 2027-02-15. It cannot be renewed in this form:
>
> - Root "Example Root CA": Chrome accepts no certificates logged after 2026-09-30; full
>   distrust 2027-04-15.
> - clientAuth: not allowed in public certificates issued on or after 2027-03-15 (Chrome
>   Root Program Policy).
> - Validity 397 days: the maximum is 200 days now, and 100 from 2027-03-15.
>
> For mutual TLS, use a CA outside the browser root programs.

It shows only the lines that apply:

- **Root**: the last SCT date Chrome accepts and the date of full distrust, from the
  distrust data of the path. When the full distrust comes before the expiry date, the
  first sentence names that day.
- **CA key on ECDSA P-256**: Chrome
  [intends](https://blog.google/security/keeping-https-connections-safe-in-chrome/) to stop
  trusting such CA keys on 2027-03-15, in chains to a root of its own store. Until that day
  the line is information. From that day on it is a caution as well, see below. The key of
  the server certificate and private CAs are not concerned.
- **EKU**: more than `serverAuth` in a certificate issued before 2027-03-15.
- **Validity**: a period above the maximum of today, or above the next one when it starts
  within a year (`VALIDITY_PERIODE`).

The Outlook is information and never changes the assessment. The PDF report has the same
text. The lines on the CA key and the EKU appear only when Chrome trusts the chain (or no
Chrome store is primed).

A **caution** (⚠, and **VALID WITH CAUTIONS** in the assessment) appears for a
certificate that breaks a rule itself: issued on or after 2027-03-15 with more than
`serverAuth`, or with a validity period above the maximum of its issue date. From
2027-03-15 on, by the clock of the server, a chain that Chrome trusts and that has a CA key
on P-256 has a caution too (**CA key** in the assessment): Chrome announced to stop
trusting such keys from that day. The row of the Chrome Root Store stays *TRUSTED*: the
store still holds the root, and whether Chrome rejects the chain cannot be seen from here.

### Key types and the NIST dates

NIST moved its dates for classical public-key algorithms on 2026-12-30
([transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines)):

| Key type | Status |
|---|---|
| Elliptic curves below 384 bits: P-256, Ed25519 | **deprecated** since 2026-12-30, **disallowed** after 2027-12-31 |
| RSA from 2048 bits, P-384, P-521, Ed448 | acceptable through 2028, **deprecated** from 2029, **disallowed** from 2033 (planned) |
| RSA below 2048 bits, DSA | **disallowed** |
| ML-KEM, ML-DSA, SLH-DSA (post-quantum) | acceptable, no end date; see *[Quantum-safe algorithms](#quantum-safe-algorithms)* |

*Disallowed* is meant for new signatures and new key agreement; existing signatures may
still be verified. For curves without a NIST date (X25519, secp256k1, brainpool below 384
bits) the
[joint statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography)
of ODNI, ONCD, NSA, CISA and NIST of the same day applies: it advises to replace prime-field
curves other than P-384 and P-521 quickly.

Where the tool uses the dates:

- the **NIST status** row of a certificate, a signing request, a private or a public key,
  and of EC parameters. It is neutral and changes no verdict: browsers accept a server
  certificate with a P-256 key, and the Baseline Requirements allow it;
- the **ratings** of SSH keys, SSH certificates, SSH servers and OpenPGP keys: a 256-bit
  curve (Ed25519, Curve25519, P-256, in OpenPGP also brainpoolP256r1) is *good* to the end
  of 2027 and *legacy* from 2028 on, by the clock of the server. The remark is "legacy
  after 2027 (NIST)" where the date is NIST's (P-256, Ed25519), and "legacy after 2027,
  as P-256 (NIST names no date for this curve)" for Curve25519 and brainpoolP256r1;
- the same ratings for the second row of the table: RSA from 3072 bits, P-384, P-521 and
  Ed448 are *good* to the end of 2032 and *legacy* from 2033 on, in the SSH cipher test
  also the Diffie-Hellman key exchanges. The remark is the one of the year: "acceptable through 2028",
  from 2029 "deprecated since 2029, disallowed from 2033", from 2033 "disallowed from 2033
  on". Curves without a NIST date (brainpool from 384 bits, X448) do not change;
- the **security notes** of the SSH cipher test and of the OpenPGP tool, and the key-type
  advisory of the SSH key generator. A note names P-384 or RSA from 3072 bits as the key
  to move to as long as NIST accepts them, a quantum-safe algorithm from 2033 on.

The **NIST status** row has the text of the year as well: a P-256 key reads "disallowed
since 2028-01-01" from 2028 on, an RSA key "deprecated since 2029-01-01" from 2029 and
"disallowed from 2033 on" from 2033. No update of the tool is needed for that. The date
of 2033 is a plan of NIST; when NIST changes it, the tool needs the new date.

### Quantum-safe algorithms

The quantum-safe (post-quantum) algorithms of FIPS 203, 204 and 205 are ML-KEM (key
agreement), ML-DSA and SLH-DSA (signatures). Everything that computes with them uses the
configured `openssl`, which must be **3.5 or later**. An older one still shows names, sizes
and identifiers, and says what it could not check.

| Area | Supported | Not supported |
|---|---|---|
| TLS server check | the negotiated group, hybrids and ML-KEM alone included; the groups the server accepts and their rating (*[Government ratings](#government-ratings-online-check)*); ML-DSA certificates and handshake signatures | |
| SSH server check | the hybrids `mlkem768x25519-sha256`, `mlkem1024nistp384-sha384` and `sntrup761x25519-sha512`, and ML-DSA host keys, each with a rating and with the [view of four agencies](#ssh-cipher-test-server-audit) | the host key of a server that offers only ML-KEM or sntrup |
| Certificates | name, size and security category of the key, the NIST status, the signature check with ML-DSA and SLH-DSA in the chain, the trust stores and the path check | composite signatures (RFC 10073), HSS/LMS and XMSS (RFC 9802), HashML-DSA and HashSLH-DSA: shown by name, not checked |
| Certificate requests | decoding; new requests with ML-DSA or SLH-DSA | |
| CRL and OCSP | the signature of a CRL and of an OCSP response | |
| Public and private keys | reading, also encrypted; the match with a certificate; PKCS #8, PFX and JKS | a traditional key format does not exist |
| CMS | signers and recipients, ML-KEM recipients included (RFC 9629) | opening an encrypted message (for no algorithm) |
| JWK and JWT | the key type `AKP` with thumbprint; the signature check with ML-DSA (RFC 9964) | SLH-DSA (no RFC yet) |
| OpenPGP | the keys of RFC 9980 with rating; the check of their signatures | |
| SSH keys and certificates | | keys with ML-DSA (`ssh-mldsa44-ed25519`, a draft) |

Points to know when reading a result:

- **"Not checked" is not "invalid".** When the signature of a certificate cannot be checked
  (an older OpenSSL, a composite), the assessment reads VALID WITH CAUTIONS and names the
  reason. Nothing is proven by that in either direction.
- **With an OpenSSL before 3.5 the TLS check offers no hybrid**, so the page shows a classical
  group even if the server supports a hybrid.
- **Java** reads ML-DSA keys from a keystore from version 24 on.

What the agencies recommend (as of 2027-01-01):

| Agency | Key agreement | Signatures | Dates |
|---|---|---|---|
| [NIST](https://csrc.nist.gov/projects/crypto-transitions/timelines) (US) | ML-KEM, by default ML-KEM-768 | ML-DSA, by default ML-DSA-65; SLH-DSA | the dates of the classical algorithms are in *[Key types and the NIST dates](#key-types-and-the-nist-dates)* |
| NSA, CNSA 2.0 (US, national security systems) | ML-KEM-1024 | ML-DSA-87; LMS or XMSS for firmware | new acquisitions from 2027-01-01 |
| [BSI TR-02102](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr-02102.html) (Germany) | ML-KEM-768, ML-KEM-1024 or FrodoKEM, as a hybrid with a classical algorithm | ML-DSA-65 or ML-DSA-87 as a hybrid; SLH-DSA | classical key agreement alone until the end of 2031, classical signatures alone until the end of 2035 |
| [NCSC](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography) (UK, part of GCHQ) | ML-KEM-768 | ML-DSA-65 | plan by 2028, highest priorities by 2031, complete by 2035 |

For TLS 1.3, the BSI accepts `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and `X25519MLKEM768`;
the [NCSC](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data) recommends
`X25519MLKEM768` or `SecP256r1MLKEM768`.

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

> **CryptX 0.093 is the recommended version** for every feature of this list
> that uses it: it contains many fixes over earlier releases. Older ones work;
> below 0.088 a passphrase-protected OpenSSH key is limited (see *SSH
> Key-tools*, Dependencies). `perl -MCryptX -e 'print "$CryptX::VERSION\n"'`
> prints the installed version, and so does `make test` at its start.

**Optional – PKCS#12 / PFX upload:**
- `Crypt::OpenSSL::PKCS12` (plus `CryptX`, as above, for the key). Only used
  over HTTPS.

**Optional – JWK / JWKS viewer, and every download:**
- `JSON::PP` (core since Perl 5.14). When absent the JWK tile is hidden and no
  download can be prepared (key conversion, CSR key, SSH key files, PDF
  report, all certificates): the data of a download waits on the server as
  JSON text.

**Optional – conversion / download:**
- the `openssl` command-line binary (for PKCS#8, encrypted-key and PKCS#12
  output); `CryptX` and `Crypt::OpenSSL::PKCS12` as above; `POSIX`,
  `File::Temp`, `File::Spec` (all core). Traditional-PEM and plain certificate
  downloads work without `openssl`; the PKCS#8/encrypted/PFX buttons are hidden
  when it is not found.
- for the **Java KeyStore** features (the JKS/JCEKS **import** upload and the
  keystore download *buttons*): `CryptX`, nothing else. **Java is not needed**;
  the tool starts no `keytool`.

**Optional – SSH Key-tools (`ENABLE_SSH_KEY`, on by default, HTTPS only):**
- `CryptX` (`Crypt::PK::RSA`, `Crypt::PK::ECC`, `Crypt::PK::DSA`, `Crypt::PK::Ed25519`,
  `Crypt::PK::Ed448`, `Crypt::Mode::CBC`, `Crypt::Mode::CTR`, `Crypt::Mac::HMAC`,
  `Crypt::PRNG`, `Crypt::KeyDerivation`); `Digest::SHA` (core). Loaded only when
  the feature is enabled. **CryptX 0.088 or later** is needed for a
  passphrase-protected OpenSSH key in the format of `ssh-keygen`
  (`bcrypt_pbkdf`); an older CryptX keeps the behaviour of 1.4.10 (see *SSH
  Key-tools*, Dependencies).
- `Crypt::Argon2` — **only** for **encrypted PuTTY PPK v3 files** (Argon2 KDF), to
  write them and to read them. Without it the tool still runs: an encrypted v3
  request degrades to a v2-encrypted `.ppk`, and an encrypted v3 file is shown
  with its public half only.

**Optional – JWT / JWS decoder (`ENABLE_JWT`, on by default):**
- `JSON::PP` (core since Perl 5.14) and `CryptX` (`Crypt::PK::RSA`,
  `Crypt::PK::ECC`, `Crypt::Mac::HMAC`; `Crypt::PK::Ed25519` / `Crypt::PK::Ed448`
  for EdDSA tokens). Without them the tile is hidden; an EdDSA token whose class
  is missing is shown as *not checked*.

**Optional – OpenPGP Key-tools (`ENABLE_OPENPGP`, on by default):**
- `CryptX` (`Crypt::Digest` with SHA-1 / SHA-2 / SHA-3 / MD5 / RIPEMD-160 for
  fingerprints and signature hashes, and `Crypt::PK::RSA`, `Crypt::PK::DSA`,
  `Crypt::PK::ECC`, `Crypt::PK::Ed25519`, `Crypt::PK::Ed448` for the signature
  checks); `MIME::Base64` (core). Loaded only when the tile is used. Without
  `Crypt::Digest` the tile is hidden; a signature whose algorithm module is
  missing is shown as *not checked*. No `gpg` binary is used.

**Optional – CRL revocation check:**
- `LWP::UserAgent`
- `Crypt::X509::CRL` (pulls in `Convert::ASN1`, already required by
  `Crypt::X509`)
- `Digest::MD5`, `File::Path` (both core)

**Minimum versions of the lookup modules (CRL, OCSP, AIA):**

| Module | Minimum | Tested with |
|---|---|---|
| `LWP::UserAgent` (libwww-perl) | 6.31 | 6.31, 6.36, 6.76 |
| `LWP::Protocol::https` | 6.04 | 6.04, 6.06, 6.07, 6.13 |
| `IO::Socket::SSL` | 2.084 | 2.084, 2.085, 2.099 |
| `Net::SSLeay` | 1.91 | 1.94 |

The last three are needed for `https` URLs only. On the direct route an `https`
lookup is tied to the address that passed the SSRF check (see *Security
notes*); that uses the socket options of exactly these modules, which is why
the versions matter. The minimum is the lowest version the pin was tested
with, except for `Net::SSLeay`: 1.91 is what SLES 15 SP7 ships (AIX 7.2 TL5:
1.96) and was not available to test here. `make test` checks the installed
versions on the spot: `t/119-https-pin.t` starts a TLS server on the loopback
address and runs a pinned lookup against it. SLES 15 SP7 (6.31 / 6.06 / 2.084 /
1.91) and AIX 7.2 TL5 (6.36 / 6.07 / 2.099 / 1.96) meet the minimum.

**Optional – PDF report export:**
- `PDF::API2` (pure Perl; base-14 fonts only, so no font files and no `Font::TTF`
  on the runtime path). When absent the **"Generate PDF report"** checkbox and the
  **Export PDF** button are hidden.

If an optional module is missing, the corresponding feature is disabled
gracefully and the rest of the tool keeps working.

> **SLES 15 SP7 — required modules.** The two required modules
> (`Crypt::OpenSSL::X509`, `Crypt::X509`) are not in the base SLES channels. You
> can install them as RPMs from the openSUSE `devel:languages:perl` repository
> instead of building them with `cpan` — see
> **`INSTALL-additional-Perl-modules-SLES15-SP7.md`** for the full procedure
> (repository, signing key, the `Convert::ASN1` version quirk, and how to disable
> the repo again afterwards).
>
> **SLES 15 SP7 — optional modules.** The optional feature modules are likewise
> absent from the SLES channels. SUSE does ship **`perl-App-cpanminus`** (in the
> same `devel:languages:perl` repository), so install `cpanm` from there and pull
> the optional modules from CPAN:
>
> ```sh
> zypper in perl-App-cpanminus
> # behind a proxy: export http_proxy/https_proxy first (see the cpan example below)
> cpanm Crypt::PKCS10 Crypt::X509::CRL
> ```
>
> `Crypt::PKCS10` (CSR decoding) and `Crypt::X509::CRL` (CRL revocation check) are
> pure Perl and build without a compiler. **`Crypt::OpenSSL::PKCS12`** (PFX
> upload) is an **XS** module: it fails to build on a stock SLES box because there
> is no C toolchain or OpenSSL headers. Install those first, then it builds:
>
> ```sh
> zypper in gcc make libopenssl-devel
> cpanm Crypt::OpenSSL::PKCS12
> ```
>
> On a stock SLES 15 SP7 box `libopenssl-devel` (the OpenSSL **3.x** headers meta)
> conflicts with the already-installed **`libopenssl-1_1-devel`** (the 1.1.1 dev
> headers):
>
> ```
> Problem: the installed libopenssl-1_1-devel-1.1.1w conflicts with
>   'libopenssl-devel > 1.1.1w' provided by libopenssl-devel-3.5.0
>  Solution 1: deinstallation of libopenssl-1_1-devel
>  Solution 2: do not install libopenssl-devel-3.5.0
> ```
>
> Take **Solution 1** — build the XS module against the OpenSSL 3.x headers that
> match the system OpenSSL. Only the 1.1 *dev headers* are removed; the 1.1
> runtime libraries (`libopenssl1_1`) stay, so nothing that links against 1.1 at
> run time is affected. (`libopenssl-devel` pulls in `libopenssl-3-devel`, which
> carries the actual headers.)
>
> Each missing optional module only disables its own feature (the per-feature
> breakdown is above), so install just the ones whose features you need. The same
> `gcc make libopenssl-devel` prerequisite applies to any XS module built from
> CPAN, including `Crypt::OpenSSL::X509` if you build it with `cpan` instead of
> taking the RPM.

### CPAN distributions

For provisioning, the complete set of CPAN distributions (the directly used
modules plus their dependency closure), as resolved on **Perl 5.28.1**, is:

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
- `CryptX`: version 0.093 is recommended.
- `HTML-Parser`, `HTTP-Date`, `HTTP-Message`, `libwww-perl`, `Try-Tiny` and
  `URI` make up the `LWP::UserAgent` stack used for **all** outbound fetches (CRL,
  OCSP, AIA chasing and the live-server check); omit them for a fully offline
  decoder.
- **`JSON`** (the CPAN front-end) is *not* required: the JWK/JWKS viewer uses
  core **`JSON::PP`** (Perl ≥ 5.14). It appears in the closure above only because
  the reference host happened to have `JSON` installed — a host without it runs
  the JWK viewer unchanged.
- Core modules used but not listed above (on 5.28): `MIME::Base64`,
  `Digest::SHA`, `Digest::MD5`, `File::Path`, `Encode`, `JSON::PP`.
- Verified on **AIX 7.2 TL5** with Perl 5.28.1 (the primary native platform):
  `perlmods.pl --noncore --dist` resolves exactly these 15 distributions.
- On some hosts `perlmods.pl` leaves a few rows' distribution **unresolved**
  (`?`) or marks **`Storable::Limit`** as *removed* — e.g. the `Convert::ASN1::*`
  submodules (already covered by the `Convert-ASN1` distribution listed above)
  and `Storable::Limit` (pulled in by the core `Storable`, depending on the
  host's `Module::CoreList` data). Neither adds any install requirement beyond
  the 15 distributions above.
- **Hard vs. recommended:** `PREREQ_PM` holds only three hard prerequisites —
  `CGI`, `Crypt-X509`, `Crypt-OpenSSL-X509`; MakeMaker flags these when missing.
  The feature modules (`CryptX`, `Crypt-PKCS10`, `Crypt-OpenSSL-PKCS12`,
  `Crypt-X509-CRL`, `LWP::UserAgent` + `URI`, `Math::BigInt`, `PDF::API2`,
  `Crypt-Argon2`) are `recommends`, so
  they never block the build and each missing one only disables its own feature.
  On **Linux**, `perl Makefile.PL` additionally prints a report of every required
  *and* optional module that is not installed (naming the feature each gap
  disables), so a native, non-container install does not miss them silently. Pull
  the complete set with `cpanm --installdeps --with-recommends .`.
- A **container** install bundles the complete module set inside the image, so
  the host's own Perl needs none of these; what `perlmods.pl` finds in the host
  source tree is independent of what the container actually runs.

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
core or comes from a CPAN distribution (generated with `perlmods.pl`). This is a
**static** scan, so it does **not** list the modules the **SSH Key-tools**
(`ENABLE_SSH_KEY`) load lazily at request time: `Crypt::PK::Ed25519`,
`Crypt::PK::Ed448`, `Crypt::Mac::HMAC`, `Crypt::Mode::CTR`,
`Crypt::KeyDerivation` (all CryptX) and **`Crypt::Argon2`** (PPK v3
encryption). Install those too when you enable that feature. The **OpenPGP keys
& signatures** tool (`ENABLE_OPENPGP`) likewise loads `Crypt::Digest::SHA1`,
`Crypt::Digest::SHA256`, `Crypt::Digest::MD5`, `Crypt::PK::Ed25519` and
`Crypt::PK::Ed448` (all CryptX) only when used. The **JWT / JWS** decoder
(`ENABLE_JWT`) loads `Crypt::PK::Ed25519` / `Crypt::PK::Ed448` for EdDSA tokens,
and the Decode box loads them together with `Crypt::PK::X25519` and
`Crypt::PK::X448` when it decodes a private key.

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

## Installation

Get the package, either with git (next section) or as the release tarball, test
it, and copy the files to their places (*Placing the files*). The container has
its own guide, `CONTAINER.install.md`.

### How-To install from git

The repository holds the complete package: the rendered help pages, the A3
diagrams, the fonts and the test data are in it, so nothing has to be built
after a clone. Clone into a source directory, **not into the docroot**: the web
server must not deliver the `.git` directory.

**Get a release.** Each release has a tag, its version number:

```sh
TAG=1.4.12.3
cd /usr/local/src
git clone --branch $TAG --depth 1 https://github.com/rainer-tammer/decode_cer.git
cd decode_cer
git describe --tags            # shows the version
```

`--depth 1` leaves the history out. The note about a *detached HEAD* is normal
for a tag. Without `--branch` you get `main`, the state of the last push, which
can be ahead of the last release; use a tag for a production server. This lists
the releases:

```sh
git ls-remote --tags --refs https://github.com/rainer-tammer/decode_cer.git
```

**Through a proxy**, give the proxy with the clone. It is stored in this clone
only and also used for later updates:

```sh
git clone -c http.proxy=http://proxy.acme.com:3128 --branch $TAG --depth 1 \
    https://github.com/rainer-tammer/decode_cer.git
```

If the proxy opens TLS connections, git needs the CA of the proxy as well: add
`-c http.sslCAInfo=/path/to/ca-bundle.pem`.

**A server without Internet access.** Clone on another machine, make an archive
of the release there and copy it over:

```sh
# on the machine with the clone
git archive --format=tar.gz --prefix=decode_cer-$TAG/ \
    -o ../decode_cer-$TAG.tar.gz $TAG
scp ../decode_cer-$TAG.tar.gz root@server:/usr/local/src/

# on the server (this form also works with the tar of AIX)
cd /usr/local/src
gunzip -c decode_cer-$TAG.tar.gz | tar -xf -
```

**Test it**, then copy the files as described in *Placing the files*:

```sh
perl Makefile.PL
make test
```

**Update** a clone to a later release (`TAG` is the new version):

```sh
cd /usr/local/src/decode_cer
git fetch --depth 1 origin tag $TAG
git checkout $TAG
```

Then read *Upgrading*, run the tests and copy the files again. Your
configuration is not touched: it lies outside the clone (`/etc/decode_cer.cfg`).
Do not edit files in the clone, or `git checkout` will refuse to replace them;
`git status` shows such changes.

### Makefile and tests

This is a web tool, not a CPAN module, so there is nothing to compile. A
`Makefile.PL` is provided only for convenience:

```sh
perl Makefile.PL     # generate the Makefile
make                 # no-op build (present so the usual flow works)
make test            # perl -c on every source file + unit tests (t/*.t)
make doc             # render README.md -> README.html + README (plain text)
make install         # PRINT a pointer to the install guide - copies nothing
```

`make test` runs `perl -c` on every source file and a small unit-test suite
under `t/` that exercises the pure helpers directly from `decode_cer.mpl`
(without a web server): DN normalisation for chain linking, hostname/SAN
matching with wildcards, the ASN.1 TLV / SPKI / signature-field parsing behind
SPKI pinning and signature verification, PEM↔DER round-trips, filename
sanitising, the revocation-timing formatter, and the OpenSSL password-argument
selector. A source file that fails to compile only because an optional module
is missing on the build host is skipped rather than failed.

A test file also fails when a Perl warning "Use of uninitialized value" is
raised while it runs, by the test itself or by the tool in a run the test
started. The warning is printed, and a failing test at the end of the file
(`no "uninitialized value" warning ...`) repeats it.

A handful of tests shell out to a real `openssl` to cross-check the pure-Perl
parsers; they skip themselves when no binary is found. No test starts Java.
The keystore tests compare the tool with keystores that Java's `keytool`
wrote, kept as data under `t/data/jks` (see `tools/gen_reference_keystore.pl`
below).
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

### Placing the files

`make install` deliberately installs nothing (the destinations depend on your
Apache layout); it just prints a short pointer (`INSTALL.md`) to the
file-placement guide shown below. Copy the files by hand:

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

   Two ready-to-adapt **mod_perl vhost samples** ship with the package —
   `certtool.conf-sample-apache-2.2.x` and `certtool.conf-sample-apache-2.4.x` —
   each a name-based TLS vhost (with an HTTP→HTTPS redirect) that auto-loads the
   tool and runs `decode_cer.mpl` under `ModPerl::RegistryPrefork`. Copy the one
   matching your Apache version and adjust the hostnames and certificate paths.
   Both set `Timeout 300` (see *Web server limits*).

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

   Adjust `$URL_BASE` / `$JS_BASE` in the script to match your layout. The
   bundled copy is **mermaid 12.4.1**; the diagrams load it locally (no CDN), so
   they render on an air-gapped host. The static help pages reference it
   relatively as `../js/mermaid.min.js`, so keep `help/` and `js/` as siblings
   under the docroot (the default layout does).

3. **Stylesheet**: copy `decode_cer.css` to a location served by your web
   server, under `$URL_BASE/$CSS_BASE` (default `/css/`):

   ```sh
   cp decode_cer.css /path/to/docroot/css/
   ```

   The favicon and the title-bar logo are both **inlined** in the page (the
   favicon as a `data:` URI), so the tool's pages and the help pages need no
   image file and make no `css/decode_cer.svg` request. `decode_cer.svg` ships
   only as the **logo master** used to regenerate the e-mail PNGs (see
   *Embedding an image*);
   it is not served.

   Also copy **`favicon.ico`** to the top of the DocumentRoot:

   ```sh
   cp favicon.ico /path/to/docroot/
   ```

   A browser asks for `/favicon.ico` whenever what it shows is not one of those
   HTML pages: a PDF it displays itself (the A3 diagram PDFs under `help/`), or
   an error page made by Apache (404, 413). Scanners and monitoring probes
   request it unasked. Without the file each such request leaves a `File does
   not exist: .../favicon.ico` line in the Apache error log. The file is the
   same lock logo in 16, 32, 48 and 64 pixels. The container image has it in
   place.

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

### Runtime directories

The tool keeps its caches, temp files and (optional) mail spool under one cache
root — `/www/certcache` by default; change the paths in the config if you prefer
another location. **The parent must be root-owned**, and because the app does
**not** create directories under a root-owned parent, the administrator
pre-creates them: the web-writable ones owned by the Apache run user (e.g.
`wwwrun`, `apache`, `www-data`) at mode `0700`; the admin-owned ones root-owned
and read-only to the web user.

```sh
WEBUSER=wwwrun                                     # your Apache run user
# AIX: the group of root is "system". Write -g system here and root:system
# wherever this guide says root:root.

install -d -m 0755 -o root     -g root     /www/certcache               # parent (root-owned)
install -d -m 0700 -o "$WEBUSER" -g "$WEBUSER" /www/certcache/cache     # $CA_CACHE   chain-completion cache
install -d -m 0700 -o "$WEBUSER" -g "$WEBUSER" /www/certcache/crl       # $CRL_CACHE  CRL serial index
install -d -m 0700 -o "$WEBUSER" -g "$WEBUSER" /www/certcache/tmp       # $CONV_TMP   brief key/PFX temps
install -d -m 0700 -o "$WEBUSER" -g "$WEBUSER" /www/certcache/spool     # $SPOOL_DIR  mail spool (only if mail enabled)

install -d -m 0755 -o root     -g root     /www/certcache/trusted-ca.d  # $TRUSTED_CA_DIR  primed bundles (prime_trust.pl)
install -d -m 0755 -o root     -g root     /www/certcache/ssh_rating    # $SSH_AUDIT_DB dir  ratings table (gen_ssh_audit_db.pl)
```

Create only what the features you enable need: no mail → no `spool/`; CRL checks
off → no `crl/`; `SSH_AUDIT_ENABLE = 0` → no `ssh_rating/`. The app creates the
cache **files** inside these directories itself; it never creates the
directories. The enterprise trust-anchor directory (`$CUSTOMER_TRUSTED_CA_DIR`)
is a seventh, admin-owned directory — covered next.

**A trust store that the web server user can write is not used.** This holds
for `trusted-ca.d` (`$TRUSTED_CA_DIR`), for `$CUSTOMER_TRUSTED_CA_DIR` and for
an extra bundle (`$TRUST_CA`), in every setup; there is no switch for it. The
tool looks at the directory and at each file it would read from it. If one of
them is group- or world-writable, or belongs to the user the web server runs
as and has the owner write bit, the whole store is left out of trust
verification, and **every page** shows a red banner that names it:

> ⚠ Trust store public (`TRUSTED_CA_DIR`) is WEB server writable!

With both stores affected the banner names both (`public` and `customer`). The
error log has the path and the reason, once per worker. To put it right:

```sh
chown root:root /www/certcache/trusted-ca.d && chmod 0755 /www/certcache/trusted-ca.d    # AIX: root:system
prime_trust.pl --run          # as root: also hands the bundle files back to root
```

For the customer directory, `chown root:root` and `chmod 0644` its files by
hand. The banner goes away with the next request.

**The same holds for the three reference files** that `prime_trust.pl`
downloads and the tool only reads: the CT log list (`ct-logs.tsv`, or
`$CT_LOG_LIST`), the Chrome distrust list (`chrome_distrust.tsv`, or
`$CHROME_DISTRUST`) and the Mozilla TLS policy (`mozilla-tls.json`, or
`$CIPHER_POLICY_FILE`). They decide what a page says: which CT log signed an
SCT, from when Chrome distrusts a root, how a cipher suite rates. A copy that
the web server user can write, or that lies in a directory that user can
write, is not read. The check it feeds then behaves as if the file were not
primed (SCT signatures are not checked, the built-in Chrome dates apply,
cipher suites are not rated), the *Reference data* page shows the file as
*not used: web server writable*, and every page carries a banner:

> ⚠ Reference file `ct-logs.tsv` (SCT verification) is WEB server writable!

In `trusted-ca.d` these files are root's after any `prime_trust.pl --run` as
root. A file that `$CT_LOG_LIST` or `$CIPHER_POLICY_FILE` places elsewhere is
handed back to root by the same run (`ref-owner ... handed back to root`),
that one file and nothing next to it. The primer does not change a directory:
if the directory itself is writable for the web server user, the run reports
it as failed, and you correct the directory or move the file. A file named by
`$CHROME_DISTRUST` is one you placed yourself; give it to root by hand.

**Recommended: keep the whole path root-owned.** The tool looks at the trust
directory and at the files in it, not at the directories above. Whoever can
write one of those can rename it and put another directory in its place. So
every directory on the way (`/www`, `/www/certcache`, and the parents of a
`$CUSTOMER_TRUSTED_CA_DIR`, `$CT_LOG_LIST` or `$CIPHER_POLICY_FILE` elsewhere)
should belong to root and not be writable for group or others:

```sh
ls -ld / /www /www/certcache /www/certcache/trusted-ca.d    # all: root, no w for group/others
```

### Customer / enterprise trust anchors

`$CUSTOMER_TRUSTED_CA_DIR` is a drop-in **directory** of `*.pem` files, each a
root your organisation trusts but that no public program ships. Every `*.pem` is
read (sorted, one or more PEM blocks per file) and used as a trust store: it gets
its own **Customer / Enterprise** column in the per-leaf trust table (a chain
reaching one validates **TRUSTED**), and the roots are offered to chain
auto-completion so uploading just a leaf + its intermediate completes to the root
in the diagram. It is deliberately separate from the `$CA_CACHE` completion cache:

| | `$CA_CACHE` (completion cache) | `$CUSTOMER_TRUSTED_CA_DIR` (trust anchors) |
|---|---|---|
| role | fill chain gaps only | **decide trust** (validate against) |
| contents | every CA harvested from uploads + primed roots | only roots **you** place there |
| populated by | the web app (auto-harvest) + `prime_trust.pl` | an **admin**, by hand |
| ownership | web-user owned, **web-writable** | **admin-owned, read-only to the web user** |

Because entries here are **trust anchors**, the directory must *not* be
web-writable; otherwise anyone who could drop a file in it could have their own
root trusted (a MITM foothold). A directory or certificate file that the web
server user can write is therefore **not used** and reported on every page
(see *Runtime directories*). Required permissions:

```sh
install -d -m 0755 -o root -g root /etc/decode_cer/customer-trusted-ca.d
install -m 0644 -o root -g root  ACME_Group_Root_CA_1.pem \
                                 /etc/decode_cer/customer-trusted-ca.d/
```

The web user needs **read** on the directory and files, never **write**. To trust
a root, copy its PEM in; to untrust it, remove the file. The directory is ignored
when empty or unset (`''`).

### Web server limits

The tool limits its own work, in CGI and in mod_perl alike: the size of a
request (`$MAX_POST`), the run time of one `openssl` process
(`$EXEC_TIMEOUT`), the cost of opening a key file, the time a request spends
on lookups, and the number of certificates, keys and list entries it decodes
per request (see *Security notes*). It does not limit how many requests run at
once, and it cannot stop a worker that the Perl interpreter itself keeps busy.
That is the web server's part. A starting point for Apache; adjust the numbers
to your host:

```apache
# a little above MAX_POST (4 MiB), never below it
LimitRequestBody 4718592
# how many requests may run at once
MaxRequestWorkers 25

# --- the script as plain CGI ---
# CPU seconds per CGI process (soft limit, hard limit)
RLimitCPU 120 180
# address space per CGI process, in bytes
RLimitMEM 1073741824 1610612736
# longest wait for output of the script. With mod_cgi (prefork) that is
# "Timeout"; mod_cgid (threaded MPMs, httpd 2.4.10 and later) has its own
# directive. The default of "Timeout" is 60 s, and that is as long as the tool
# itself lets one OpenSSL run take (key generation, the check of DH
# parameters); a request may also spend REQ_BUDGET (90 s) on lookups. With 60 s
# such a request ends in "504 Gateway Timeout" in place of the message of the
# tool, so give it more. Both sample vhosts set this line:
Timeout 300
<IfModule cgid_module>
    CGIDScriptTimeout 300
</IfModule>

# --- the script under mod_perl ---
# a worker is replaced after 500 connections
MaxConnectionsPerChild 500
# "Timeout" does not end a request under mod_perl, the tool's own limits do.
# The line above still belongs into a mod_perl vhost: it is what the plain CGI
# fallback for decode_cer.mpl (see "Running under mod_perl") needs.
```

An Apache configuration file takes a comment on a line of its own only, as
above. `RLimitCPU` and `RLimitMEM` act on the processes that Apache starts
for a request (CGI scripts), not on Apache's own workers. Under mod_perl the
worker is the process that runs the script: `MaxConnectionsPerChild` renews
it, and `Apache2::SizeLimit` (part of mod_perl) ends a worker that has grown
beyond a size you set. When a limit ends a CGI process or a request, files
may stay in `$CONV_TMP`; the tool removes them as described under *Private
key handling* / *Cleanup*.

### Who may reach the tool

The tool has no user accounts and no access list of its own: whoever can reach
it can use it. On an internal installation that is usually what you want. If
it should be narrower, limit access in the web server configuration, for
example by network:

```apache
<Location /cgi-bin/decode_cer.mpl>
    Require ip 10.0.0.0/8 192.168.0.0/16
</Location>
```

Any other Apache access control works as well (`Require host`, a login with
`AuthType`, client certificates).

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
- **OpenSSL 4.x** works too, tested with 4.1.1. It has no SSLv3 any more and no option to
  build it in, so the protocol scan cannot test SSLv3; the build recipe below fails with it
  (`enable-ssl3`). OpenSSL 3.5 stays the recommended version: it has every algorithm the
  tool uses and is supported to April 2030, 4.1 to November 2027. One binary is enough.
- On a 1.0.2-only host nothing changes: it reads legacy containers natively and
  builds maximally-compatible RC2/3DES PFX. A modern container it cannot read
  produces a note pointing at a 3.x `OPENSSL_BIN`.

### Building a private OpenSSL 3.x on AIX 7.2 / 7.3

A worked recipe for a self-contained OpenSSL **3.5.x** under `/usr/local/openssl`,
alongside (not replacing) the system 1.0.2 — built with legacy-protocol support
so the tool's PFX reads *and* the opt-in TLS protocol/cipher scan can reach SSLv3
and weak ciphers. Verified on **AIX 7.2 and 7.3**.

**Prerequisites**

- **make** and a **64-bit perl** (`/usr/opt/perl5/bin/perl_64bit`) to run
  `Configure`. The AIX Toolbox **`gmake`** is recommended, but the stock AIX
  `make` should work too.
- **AIX Toolbox `zlib`** (e.g. `zlib-1.2.11`) — headers in `/opt/freeware/include`,
  runtime in `/opt/freeware/lib`. Needed on the **build host and the target** (see
  the `-blibpath` note below), unless you drop `zlib` or use `zlib-dynamic`.
- A compiler: **IBM XL C/C++ for AIX V16** (`cc_r`; V17 should work too) **or**
  **gcc 8.3.0**.

Set the environment once (64-bit object mode, 64-bit perl):

```sh
gmake distclean
export PERL=/usr/opt/perl5/bin/perl_64bit
export OBJECT_MODE=64
```

**Configure — IBM XL C/C++ (`cc_r`):**

```sh
/usr/opt/perl5/bin/perl_64bit ./Configure \
  --prefix=/usr/local/openssl \
  --openssldir=/usr/local/openssl/ssl \
  --libdir=lib \
  --with-zlib-include=/opt/freeware/include \
  --with-zlib-lib=/opt/freeware/lib \
  enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers zlib \
  aix64-cc CC=cc_r \
  -Wl,-blibpath:/usr/local/openssl/lib:/usr/lib:/lib:/opt/freeware/lib
```

**Configure — gcc 8.3.0:** identical, but replace the last two lines with the
`aix64-gcc` target (no `CC=` override):

```sh
  enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers zlib \
  aix64-gcc \
  -Wl,-blibpath:/usr/local/openssl/lib:/usr/lib:/lib:/opt/freeware/lib
```

> **`-blibpath` includes `/opt/freeware/lib`.** With link-time `zlib`,
> `libssl`/`libcrypto` carry a hard runtime dependency on `libz.so`; if the
> Toolbox lib dir is not on the runtime search path the binary fails to load at
> runtime. Adding `/opt/freeware/lib` to `-blibpath` (as above) is the simplest
> fix; alternatively build with `zlib-dynamic` (lazy `dlopen`, no hard
> dependency) or set `LIBPATH` on the target.

**Build:**

```sh
gmake            # (optional: gmake test — a few sub-tests may fail on AIX, non-fatal)
```

**Install.** A full `gmake install` is **not** required — copying the minimal
runtime set below into place is sufficient. Run `gmake install` only if you want
the complete tree (headers, man pages, `c_rehash`, …) laid out under the prefix.

The minimal runtime set (paths are under the `--prefix`, `/usr/local/openssl` —
not `/usr/local/bin`); the same list is what you copy when deploying to another
AIX host:

```
/usr/local/openssl/bin/openssl
/usr/local/openssl/lib/libcrypto64.so.3            # the libcrypto/libssl .so as
/usr/local/openssl/lib/libssl64.so.3               #   named by your build
/usr/local/openssl/lib/ossl-modules/legacy.so      # MUST stay under ossl-modules
/usr/local/openssl/ssl/openssl.cnf
```

Plus the **Toolbox `libz`** on the target (per the `-blibpath` note) unless you
built with `zlib-dynamic`. Keep `legacy.so` in **`MODULESDIR`**
(`openssl version -m`; usually `<prefix>/lib/ossl-modules`), never flattened into
`lib/`.

**Activate the legacy provider** in `/usr/local/openssl/ssl/openssl.cnf` with the
full provider block from *"Activation is via the binary's `openssl.cnf`"* above —
note it needs the top-level `openssl_conf = openssl_init` **and** the
`[openssl_init] providers = provider_sect` lines, not only `[provider_sect]`;
without them the `legacy`/`default` sections are never read. Verify with
`openssl list -providers` (both `default` and `legacy`, `status: active`).

**Point the tool at it:** `OPENSSL_BIN = /usr/local/openssl/bin/openssl`. The
binary's burned-in `OPENSSLDIR` already finds its own `ssl/openssl.cnf`, so
`OPENSSL_CONF` / `OPENSSL_MODULES` can stay empty; set them only to override.

---

## Configuration


Every setting has a built-in default at the top of `decode_cer.mpl` and may be
overridden, **without editing the script**, from an external file at
`/etc/decode_cer.cfg` (the path is `$CONFIG_FILE`). The file is a simple
`KEY = VALUE` list:

```
# /etc/decode_cer.cfg
OPENSSL_BIN = /opt/freeware/bin/openssl
PROXY       = http://proxy.acme.com:3128
CRL_MAX     = 8_000_000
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

**Optional base/system config layer.** If the environment variable
`DECODE_CER_BASE_CFG` names a readable file, it is loaded **before**
`/etc/decode_cer.cfg`, and the admin file overrides it. This lets a deployment
image carry the settings it fixes (binary paths, docroot, cache layout) in a
baked, read-only file while keeping the admin-mounted config limited to the keys
an operator tunes. The container build uses exactly this: image-fixed keys live
in `/opt/decode_cer/etc/decode_cer.base.cfg` (shipped as
`container/decode_cer.base.cfg`) and the mounted `decode_cer.cfg` holds only
tunable keys — see CONTAINER.install.md §4. On an ordinary install the variable
is unset and nothing changes.

**Inspecting the live configuration.** With `ALLOW_CONFIG_DISPLAY = 1` (default
`0`), a read-only viewer is served at `?config` (e.g.
`/cgi-bin/decode_cer.mpl?config`). It lists every whitelisted variable with its
current value, the compiled-in **default**, the allowed values/type, and whether
the value came from the config or the default — handy for confirming what the
running instance actually uses (for example that `CRL_CACHE` matches the primer).
Secret values are redacted (passwords shown as `***`, proxy `user:pass@` stripped
to `***@`) and nothing can be changed through it. Below the variables, a
**Request size limits** table shows the two limits on the request body that are
not config keys: `$CGI::POST_MAX`, a variable of the Perl module CGI.pm that the
tool sets from `MAX_POST`, and Apache's `LimitRequestBody`, which is set in the
web server configuration. Apache passes its value to the tool under mod_perl
only; there it is shown, with a warning when it is lower than `MAX_POST` (Apache
then refuses a larger request with its own error page). Under plain CGI the row
reads *not readable*. When the flag is off, `?config`
shows only a short "disabled" notice. Enable it only where exposing the
(non-secret) configuration to whoever can reach the page is acceptable.

**Checking file-system permissions.** With `ALLOW_RWPROBE = 1` (default `0`), an
admin probe is served at `?rwprobe=1`. It writes a test file **as the web user**
into each cache and trust path and reports the owner, whether it is writable, and
a verdict: the caches (`CA_CACHE`, `CRL_CACHE`, `CONV_TMP`, the mail spool) must be
web-user-writable, and the root-seeded trust stores (`TRUSTED_CA_DIR`,
`CUSTOMER_TRUSTED_CA_DIR`) must stay read-only to it — so it catches exactly the
ownership mistakes that stop the web app updating its caches, or that would let it
rewrite the trust anchors. It works on a native AIX/Linux install and inside a
container (where it also doubles as the read-only-root-FS check, and the container
image honours the `DECODE_CER_RWPROBE` env switch as well). No secrets or file
contents are shown; when enabled, the **About** dialog links to it.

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
| `$AIA_MAX_FETCHES` | `10`                          | Maximum AIA fetches made across one request, regardless of chain length |
| `$AIA_MAX_URLS`  | `3`                             | Maximum caIssuers URLs tried per certificate during AIA chasing, so a certificate advertising many slow URLs cannot stall a request |
| `$ALLOW_CONFIG_DISPLAY` | `0` | `1` enables the read-only **`?config`** viewer (effective configuration, secrets redacted). Off by default; the app has no auth of its own, so enable it **only behind a network ACL**. See *Inspecting the live configuration* |
| `$ALLOW_CSR_MAIL` | `0`                            | Master switch for the opt-in **"Email this request"** flow on a generated CSR (`0`/`1`). Off by default. The app has no auth of its own, so enable it **only behind a network ACL**. The mail section appears only when this is on **and** the pre-flight passes (mandatory keys set, `Crypt::PKCS10` present, and for `starttls`/`ssl` the TLS modules installed) |
| `$ALLOW_HEADERLESS_POST` | `0`                     | Lookups (CRL, OCSP, AIA), the CA cache update, the live server check, the SSH cipher test and the CSR e-mail run only for a form POST that comes from the tool's own pages. A browser shows that with a `Sec-Fetch-Site`, `Origin` or `Referer` header. `0` = a POST with **none** of the three (a script) is still decoded, but gets none of these actions. `1` = such a POST is treated as coming from the tool's pages, as before 1.4.10. A script should rather send `Origin: https://<host of the tool>` than rely on this switch. |
| `$ALLOW_RWPROBE` | `0` | `1` enables the **`?rwprobe=1`** permission / read-only-FS probe: writes a test file as the web user to each cache and trust path and reports owner, writability and verdict (no secrets). Works natively and in a container (the image also honours the `DECODE_CER_RWPROBE` env switch). See *Checking file-system permissions* |
| `$APPLE_CA`      | `''`                            | PEM bundle of the **Apple** root store (`prime_trust.pl`). When `''`, falls back to `$TRUSTED_CA_DIR/apple_trust.pem`. Validated as its own row when present |
| `$ASSET_DIR`     | `''`                            | Filesystem dir holding the served assets (counterpart of `$URL_BASE`). When set, each asset's cache-busting `?v=` token is that file's own mtime, so a CSS-only edit busts its cache even if the script is unchanged. `''` = use the script mtime for every asset |
| `$CA_CACHE`      | `/www/certcache/cache`          | CA-cert cache dir for chain auto-completion; create it `0700` owned by the web user (`''` = off). Stored files are PEM, named `<sha256>.pem`, mode `0600`|
| `$CA_CACHE_MAX`  | `500`                           | Max number of **harvested** CA `.pem` files; once reached, new CAs are not persisted (caps disk only; trust stays bounded to `$TRUST_CA`). Primed trust-store roots and `*_trust.pem` bundles are exempt. `0` = no cap |
| `$CHROME_CA`     | `''`                            | PEM bundle of the **Chrome Root Store** (written by `prime_trust.pl`). When `''`, falls back to `$TRUSTED_CA_DIR/chrome_trust.pem` if present. Every primed store becomes a column in the **"Validate trust"** results table |
| `$CHROME_DISTRUST`| `''`                           | Chrome **SCTNotAfter** dates (`sha256_hex → epoch`) from `prime_trust.pl`. When present, these override the hard-coded `%CT_DISTRUST` dates for the flagged roots, so the dates stay current without a code edit. `''` falls back to `$TRUSTED_CA_DIR/chrome_distrust.tsv`. Not read while the web server user can write the file or its directory (see *Runtime directories*) |
| `$CIPHER_POLICY_FILE` | `''` → `$TRUSTED_CA_DIR/mozilla-tls.json` | Mozilla TLS-policy JSON used to rate cipher suites on the online check. `''` derives it under `$TRUSTED_CA_DIR`. Primed by `prime_trust.pl`; the rating stays inert until it is present. Not read while the web server user can write the file or its directory |
| `$CIPHER_POLICY_URL` | `https://ssl-config.mozilla.org/guidelines/latest.json` | Source URL `prime_trust.pl` fetches into `$CIPHER_POLICY_FILE`. Point it at an internal mirror when the host has no direct Internet access |
| `$CONTACT_EMAIL` | `change.me@acme.com`            | **Reserved, not shown as of 1.0.1.** The footer contact line was removed; the footer now reads **`decode_cer vX.Y.Z \| openssl vX.Y.Z`** (the `openssl` segment appears when the `$OPENSSL_BIN` binary is present and its version detected). Version, OpenSSL, run mode, copyright and licence moved to the **About dialog** (click the title-bar logo). The key is still parsed. Key name is `CONTACT_EMAIL` (underscore: the parser accepts only `\w+` key names) |
| `$CONV_BUNDLE_TTL`| `600` (10 min)                 | Seconds a download bundle (`cvb_<hash of the token>.dat`, encrypted) stays valid, so every download button on the page keeps working until then. See *Private key handling* |
| `$CONV_TMP`      | `/www/certcache/tmp`            | Dir for the brief `0600` PKCS#12 / keystore / token-bundle temp files. Keep it private (`0700`, web-user-owned). `''` = system temp (`File::Spec->tmpdir`). If the directory cannot be used (it is missing and cannot be created, it belongs to another user, or group or others can write it), the tool works on with a private directory under the system temp directory, **every page shows a red banner** (*Temporary directory `CONV_TMP` cannot be used: ...*) and the error log names the path and the reason |
| `$CONV_TMP_TTL`  | `300` (5 min)                   | Seconds after which a crash-stranded conversion temp file (password / p12 / keystore / OCSP) is reaped |
| `$CRL_CACHE`     | `/www/certcache/crl`            | CRL cache directory (must be writable by the web user). Holds the parsed **serial index** per CRL (`<md5>.idx`), what the CRL covers (`<md5>.scope`, a text file) and oversized markers (`<md5>.toobig`)|
| `$CRL_MAX`       | `8000000` (8 MB)                | Max CRL size (bytes); a larger CRL is reported "not checked". The **first** fetch of a big CRL still parses it in pure Perl (slow), but a parsed serial index is cached so later checks are fast, OCSP stays the quickest path |
| `$CRL_TIMEOUT`   | `30`                            | CRL fetch timeout in seconds (download of a large CRL)|
| `$CRL_TOOBIG_TTL`| `21600` (6 h)                   | How long to remember that a distribution point is over `$CRL_MAX`, so an oversized CRL is not re-downloaded every request (a small marker file in `$CRL_CACHE`). `0` disables |
| `$CRL_URL_MANIFEST` | `''` | Optional CRL-priming feed. Set to a **web-user-writable** path and each decode appends the CRL distribution-point URLs seen on submitted certificates, so a nightly `prime_trust.pl --crl` run can pre-fetch and index those (large issuing-CA) CRLs. An address from a certificate that leads to a CA of a trust store, the customer store included, is marked `trusted-ca`. `''` = off |
| `$CSR_DEFAULT_DIGEST`  | `sha256`                  | CSR generator: pre-selected signature digest (`sha256` / `sha384` / `sha512`). Out-of-range → `sha256`. These are only the form's defaults; the user can change them per request |
| `$CSR_DEFAULT_EC_CURVE` | `P-384`                  | CSR generator: pre-selected EC curve (`P-256` / `P-384` / `P-521`). Out-of-range → `P-384`. (P-384 = CNSA 1.0 floor; NIST disallows P-256 after 2027; set `P-256` for maximum legacy reach) |
| `$CSR_DEFAULT_KEY_ALG` | `rsa`                     | CSR generator: pre-selected key algorithm (`rsa` or `ec`). Out-of-range → `rsa` |
| `$CSR_DEFAULT_RSA_BITS` | `3072`                   | CSR generator: pre-selected RSA size (`2048` / `3072` / `4096`). Out-of-range → `3072`. (3072 = 128-bit security / CNSA 1.0; NIST accepts RSA from 2048 bits through 2028; set `2048` for maximum legacy reach) |
| `$CSR_MAIL_MAX_RCPT` | `5`                          | Maximum number of **To:** recipients accepted per message |
| `$CSR_MAIL_RECIPIENTS` | `''`                       | Comma-separated recipient allow-list: fixed addresses (`pki@acme.com`) and/or domains (`acme.com` or `@acme.com`). When set, every **To:** recipient must match an entry. Empty = unrestricted (legacy) |
| `$CSR_MAIL_SENDER_DOMAINS` | `''`                  | Comma-separated allow-list of sender (**From:**) domains. When set, the composer no longer takes a free-form From: the user types only the local part and picks a domain from this list, and the server rebuilds `From` as `localpart@domain`, so the sender domain can never be an arbitrary one. Empty = free-form From (legacy) |
| `$CSR_MAIL_TOKEN_TTL` | `3600`                      | Seconds a preview's single-use send token stays valid before a fresh preview is required. Every send must carry the token the preview issued (bound to a hash of the fields and same-origin), which ties each send to a preview, makes it one-shot and refuses a replay or any post-preview tampering |
| `$CSS_BASE`      | `/css`                          | Stylesheet sub-path, under `$URL_BASE` (`decode_cer.css`) |
| `$CT_LOG_LIST`   | `''`                            | Processed `log_id → key` table the decoder reads. `''` = `$TRUSTED_CA_DIR/ct-logs.tsv` (root-owned, written by `prime_trust.pl` beside `chrome_distrust.tsv`). Not read while the web server user can write the file or its directory |
| `$CT_LOG_LIST_URL` | Google v3 `all_logs_list.json` | Where `prime_trust.pl` fetches the CT log list. Editable for an internal mirror or a Google path change |
| `$CT_LOG_LIST_URL_APPLE` | `''`                    | Optional Apple list to union in (`''` = off). Set to `https://valid.apple.com/ct/log_list/current_log_list.json` |
| `$CT_LOG_PUBKEY` | `''`                            | Path to the Google log-list **signing key** (PEM) — a **trust anchor** used by `prime_trust.pl` to verify the list signature; **not fetched at verify time**. `''` resolves to: the bundled key, else a previously **pinned** key, else a one-time **bootstrap-fetch** from `$CT_LOG_PUBKEY_URL` pinned under the trust dir. Set a path to pin your own copy. See the *Certificate Transparency* section |
| `$CT_LOG_PUBKEY_URL` | Google v3 `log_list_pubkey.pem` | Official URL `prime_trust.pl` **bootstrap-fetches** the signing key from when none is configured/bundled/pinned. **Verify the pinned key's fingerprint out-of-band** before relying on list-signature verification |
| `$CT_LOG_SIG_ALG` | `auto`                          | Signing-key algorithm for the list signature: `auto` detects RSA vs ECDSA from the key (Google's current key is **RSA**, SHA-256); pin `rsa-sha256` / `ecdsa-sha256` if Google changes the key type |
| `$CT_LOG_SIG_URL` | Google v3 `all_logs_list.sig`  | Detached signature `prime_trust.pl` verifies over the list (with `$CT_LOG_PUBKEY`). `''` = skip the list-signature check (list still fetched over HTTPS, SCTs still verified) |
| `$CUSTOMER_TRUSTED_CA_DIR` | `''`                  | Drop-in **directory** of `*.pem` enterprise roots to trust (e.g. `/etc/decode_cer/customer-trusted-ca.d`). Its own **Customer / Enterprise** column in the trust table, and an extra chain-completion source. A **trust anchor** set, so it must be **admin-owned and read-only to the web user** (dir `0755 root:root`, files `0644 root:root`), never web-writable. `''` = off |
| `$EMAIL_LOG`     | `''` → `<SPOOL_DIR>/email.log`  | Path of the per-send TSV log (time, remote IP, envelope/header from, To, Cc, subject, result). Its directory is created if missing and must be writable by the web user. `''` places it under `$SPOOL_DIR` |
| `$ENABLE_AIA_FETCH` | `0`                          | `1` offers an opt-in **"Fetch missing issuers via AIA (caIssuers)"** checkbox. When ticked, a missing intermediate is fetched from the certificate's AIA caIssuers URL (a DER cert or PKCS#7 `.p7c`), harvested into the CA cache and used to complete the chain (marked *Fetched via AIA*). **Off by default** — it makes outbound connections; the fetch follows the same proxy/SSRF rules, `$CRL_TIMEOUT` and `$CRL_MAX` as the CRL/OCSP lookups, with a hop cap, the per-certificate URL cap and the per-request fetch cap and wall-clock budget below. Gated to a same-origin POST. Needs the CA cache and `LWP::UserAgent` |
| `$ENABLE_ONLINE_CHECK` | `0`                       | `1` shows the **Check a live server** form (online certificate check). **Off by default.** Needs `openssl`; non-local targets use `$PROXY` when set (via a built-in Perl `CONNECT` tunnel, so OpenSSL < 1.1.0 works). Read-only, no private keys |
| `$ENABLE_SSH_KEY` | `1`                            | The **SSH Key-tools** form (decode / generate / convert SSH keys in OpenSSH and PuTTY `.ppk` format). **On by default**, **HTTPS-only**; set `0` to hide it. Entirely CryptX — no `ssh-keygen`/`puttygen`; the CryptX modules load only on first use. Default generated type is **RSA 4096**. PPK **v3** encryption additionally needs `Crypt::Argon2` (without it an encrypted v3 request degrades to v2). Private key material is held server-side only as ciphertext and streamed with `no-store` |
| `$ENABLE_JWT`    | `1`                             | The **JWT / JWS** decoder tile (header, claims and their times, algorithm rating, signature verification with a JWK / JWKS, a PEM public key, a certificate, the token's own `x5c`, or an HMAC secret). **On by default**; set `0` to hide it and refuse the handler. The HMAC secret field is offered and used **over HTTPS only** and never shown; `jku` / `x5u` are never fetched; nothing is stored and there is no PDF report (a valid token is a credential). Needs **JSON::PP** and **CryptX** |
| `$ENABLE_OPENPGP` | `1`                            | The **OpenPGP Key-tools** tile (read an OpenPGP / GnuPG public key, verify its self-signatures, rate algorithms, hashes and preferences, verify detached and cleartext signatures, optional PDF report). **On by default**; set `0` to hide it and refuse the handler. Public keys only — a secret-key block is refused; entirely local, no key-server lookups, not HTTPS-gated. Needs **CryptX** |
| `$ENABLE_PROXY`  | `1`                             | Master switch. The proxy is used iff this is true **and** `$PROXY` is non-empty; set `0` to disable a configured proxy quickly |
| `$ENFORCE_EKU`   | `1`                             | `1` = an EKU-nested path whose leaf is left with **no** usable standard (PKIX `id-kp`) purpose is **REJECTED**; `0` = caution only. A leaf that keeps a usable purpose while carrying an extra standard one its issuer omits is a caution, never a reject; vendor EKUs (Microsoft, Intel AMT, …) are out of nesting scope |
| `$EXEC_TIMEOUT`   | `30`                            | Longest run of **one** `openssl` process, in seconds. Allowed values are `5` to `300`; anything else gives `30`. A process that is still running then is stopped and the page reports `timed out after N s`. Ordinary files need a fraction of a second; the limit is for input built to keep a process busy. Steps that are slow by nature get more time on their own: reading and verifying a CRL 180 s, generating a key and checking DH parameters 60 s. The live server check has its own limit, `$ONLINE_TIMEOUT`. |
| `$FONTS_BASE`    | `/fonts`                        | Absolute URL path where the IBM Plex `.woff2`/`.woff` are served (not joined under `$URL_BASE`, since fonts may sit at the server root or beside the tool). The app emits the `@font-face` rules from it; the static CSS has none. `''` disables local web fonts entirely (system stack, no `/fonts` requests). The package ships the fonts under `fonts/` (OFL-1.1); deploy them under this path to use them |
| `$HELP_BASE`     | `/help`                         | `README.html` sub-path, under `$URL_BASE` → `/help/README.html` by default. The **Help** menu link is shown whenever a help location exists (`$HELP_BASE` or `$URL_BASE` non-empty); set **both** to `''` to omit it |
| `$HSTS` | `max-age=63072000; includeSubDomains` | `Strict-Transport-Security` value, sent **only on HTTPS** responses (plain-HTTP intranet use unaffected). `''` disables it. Often set at the Apache vhost instead; the app also sends it as defense-in-depth |
| `$INTERCEPT_CA`  | `''`                            | Names of TLS-intercepting proxy CAs (semicolon-separated, quotes optional). A certificate issued by, or that is, one of these raises a red "intercepting proxy" banner. Matched case-insensitively against Issuer/Subject CN. `''` = off |
| `$JS_BASE`       | `/js`                           | Mermaid sub-path, under `$URL_BASE` (`mermaid.min.js`) |
| `$LOCAL_NETWORK` | `''`                            | Empty (the default): internal hosts are not limited. Set: these hosts/subnets are reached **directly**, not via the proxy (a revocation or AIA host that cannot be reached directly is tried once through the proxy), and any other private address is refused. Hostname globs (`*.acme.com`), single IPs, CIDRs (`192.168.0.0/16`, `fc00::/7`). See *Forward proxy and the local network* |
| `$PRIVATE_NETWORK` | `''`                          | Empty (the default) limits nothing. Set it only to limit access: the ranges listed here are reached only when `LOCAL_NETWORK` covers the target, also while `LOCAL_NETWORK` is empty. Meant for public address space used inside. Single IPs or CIDRs. See *Forward proxy and the local network* |
| `$MAX_BLOCKS`    | `64`                            | Max number of PEM blocks accepted per request (independent of the byte cap); a larger input is refused. More uploaded files than this are refused unread, because a binary file can cost several `openssl` runs. Also the number of `x5c` certificates of a JWT, of SSH keys or SSH certificates, and of the embedded certificates of a CMS message decoded per request (the rest is reported, not decoded). `0` disables |
| `$MAX_POST`      | `4194304` (4 MiB)               | Max request-body size (`$CGI::POST_MAX`): caps a PFX upload and the total size of a pasted/uploaded certificate list |
| `@menu` (`MENU`) | New query                       | Top-right menu; up to 5 entries. Default is just the **New query** self-link. Config key **`MENU`** is one line of `label => url` (or `->`) entries separated by `;` (quotes optional); `@self` expands to this script's own URL. Omit `MENU` to keep the default; `MENU =` (empty) removes the menu. e.g. `MENU = Home => https://www.acme.com ; RZ-Tools => /rz.html ; New query => @self` |
| `$MICROSOFT_CA`  | `''`                            | PEM bundle of the **Microsoft** root store (`prime_trust.pl`). When `''`, falls back to `$TRUSTED_CA_DIR/microsoft_trust.pem`. Validated as its own row when present |
| `$MOZILLA_CA` | `''` | PEM bundle of the **Mozilla** (CCADB) root store (`prime_trust.pl`). When `''`, falls back to `$TRUSTED_CA_DIR/mozilla_trust.pem`. Validated as its own row when present |
| `$OCSP_RETRY_DELAY` | `5`                          | Seconds before a **single** OCSP retry when the responder is unreachable or returns a soft `tryLater`/`internalError`; after the retry the check is shown as a warning. `0` disables the retry (no blocking pause). One pause per affected certificate |
| `$ONLINE_TIMEOUT`| `15`                            | Seconds bounding the whole online fetch (connect + TLS handshake) |
| `$OPENSSL_BIN`   | `/usr/bin/openssl`              | OpenSSL command-line binary (config key `OPENSSL_BIN`, alias `OPENSSL`). Drives PKCS#12/PFX read, key conversion, the online check, OCSP and the PFX/JKS download build. Absolute path preferred; a bare name is resolved on `$PATH`|
| `$OPENSSL_CONF`  | `''`                            | Injected as `$ENV{OPENSSL_CONF}` into the forked openssl **child only**, and **only when `$OPENSSL_BIN` is 3.x** (so a 1.0.2 CLI is never fed a 3.x `openssl.cnf`). `''` = the 3.x binary uses its burned-in `OPENSSLDIR`. Point it at the `openssl.cnf` that activates the `default` + `legacy` providers |
| `$OPENSSL_MODULES` | `''`                          | Injected as `$ENV{OPENSSL_MODULES}` into the openssl child (same 3.x-only rule). `''` = burned-in `MODULESDIR`. Point it at the `ossl-modules` directory holding `legacy.so` |
| `$OPENSSL_VER`   | `''` (auto-detect)              | Normally the version is auto-detected from `openssl version` and drives the capability model (provider env, `-legacy`, export encryption). Set this (`1`, `3`, `3.5.9`) **only** to override a misreporting/patched build; a value disagreeing with the detected major version is honoured but logged |
| `$PERSIST_FORM_STATE` | `1`                        | Remember form option toggles (checkboxes, selects) in the browser between queries via **localStorage** — never a cookie, never sent to the server. A value is stored only once the user toggles a control, so server-side form defaults are untouched until then. `0` = never remember |
| `$PFX_EXPORT_LEGACY` | `0`                         | `1` builds the **download** PFX with the old RC2-40/3DES + SHA-1-MAC scheme (adds `-legacy`; 3.x only, ignored on 1.0.2) for ancient consumers (legacy Windows import, old keytool). 3.x otherwise emits AES-256/PBKDF2/SHA-256-MAC. *Reading* old PFX is unaffected, that is handled by the legacy provider |
| `$PGP_MAX_KEY_COUNT` | `50`                         | Largest number of OpenPGP keys the **OpenPGP Key-tools** show from one request. Allowed values are `1` to `250`. A value below `1` is treated as `1` and a value above `250` as `250` (so `0` gives one key and `500` gives 250 keys); a value that is not a whole number is ignored and the default `50` applies. When the input holds more keys than the limit, the first ones are shown and a note says how many the input holds. Two other limits are calculated from this value, so that it alone decides how much of a keyring is shown. **Packets read from one input:** 400 times the value, but at least 2000 and at most 100000 (`50` gives 20000, `250` gives 100000); reading stops there, and the note gives the number of keys as "at least". **Self-signatures checked in one request:** 20 times the value, but at least 1000 (`50` gives 1000, `250` gives 5000); the self-signatures beyond that are listed as *not checked*, with a note. Measured with ECDSA P-256 self-signatures only, the slowest input takes about 1.5 s at `50` and about 5 s at `250` |
| `$PRIMER_EMAIL_TO` | `''`                          | Default summary recipient (`to=`) for the CLI mailers `prime_trust.pl` **and** `gen_ssh_audit_db.pl`, so a scheduled run can be a bare `--run --email` (with `from=`/`smtp=` from `SMTP_ENVELOPE_FROM`/`SMTP_SERVER`). Not used by the web app |
| `$PRIMER_EMAIL_FROM` | `''`                        | `From:` **header** for those CLI summaries, independent of the envelope sender. `''` = use `SMTP_ENVELOPE_FROM` for both header and envelope. The envelope `MAIL FROM` is always `SMTP_ENVELOPE_FROM`; a `header_from=` on `--email` overrides this per run. Not used by the web app |
| `$PROXY`         | `''`                            | Forward proxy URL (`''` = direct). Used by CRL, OCSP and the online check |
| `$PROXY_PASSWD`  | `''`                            | Proxy password                                       |
| `$PROXY_USER`    | `''`                            | Proxy username (empty = no authentication)           |
| `$RATE_CIPHERS` | `1` | Master switch for the online-check **cipher-suite rating**. `0` hides the checkbox and the rating entirely. When on, the rating appears only once the Mozilla policy (`$CIPHER_POLICY_FILE`) is primed |
| `$REQ_BUDGET`    | `90`                            | Overall wall-clock budget in seconds for one request's outbound work. Every fetch/probe loop (CRL, OCSP, AIA, TLS enumeration) checks it and stops once spent, so a set of slow or unresponsive targets cannot pin a worker. `0` disables the budget (unbounded) |
| `$SMTP_ENVELOPE_FROM` | `''`                       | Envelope sender (`MAIL FROM`), i.e. the service mailbox; bounces go here. **Mandatory** when `ALLOW_CSR_MAIL=1`. Distinct from the **From:** header, which is the requester's address entered at send time |
| `$SMTP_PASSWORD` | `''`                            | `AUTH LOGIN` password (inline). Used only with `SMTP_USER`. `AUTH LOGIN` sends the password base64-encoded (not encrypted), so set `SMTP_TLS` whenever the relay is off a trusted network |
| `$SMTP_PASSWORD_FILE` | `''`                       | Read the `AUTH` password from this file (store it `0600`). **Wins over** `SMTP_PASSWORD`; keeps the secret out of a world-readable config. A single trailing newline is stripped; inner characters are kept verbatim |
| `$SMTP_PORT`     | `0` (derive)                    | TCP port. Precedence: explicit `SMTP_PORT` > a `:port` in `SMTP_SERVER` > the TLS-mode default (25 for `off`/`starttls`, 465 for `ssl`). `0` = derive. Range 1–65535 |
| `$SMTP_REPLY_TO` | `from`                          | `Reply-To:` policy: `from` (the requester — replies reach the human) or `envelope` (the service mailbox). The requester is always **Cc'd** regardless |
| `$SMTP_SERVER`   | `''`                            | SMTP relay as `host` or `host:port` (plain host → port 25 by default). **Mandatory** when mail is enabled |
| `$SMTP_TLS`      | `off`                           | Transport security: `off` (plain), `starttls` (connect clear, upgrade) or `ssl` (implicit TLS from the start). `starttls`/`ssl` need `IO::Socket::SSL` + `Net::SSLeay` (and `ssl` needs `Net::SMTP` 3.00+). **No plaintext fallback** — if TLS can't be established the mail is not sent |
| `$SMTP_USER`     | `''`                            | `AUTH LOGIN` user. `AUTH` is attempted **only** when this is set |
| `$SPOOL_DIR`     | `''` → `<cache root>/spool`     | Mail spool directory — a **sibling** of the `crl`/`cache`/`tmp` dirs (e.g. `/www/certcache/spool`), not nested under the CRL cache. `''` derives it as the parent of `$CRL_CACHE` plus `/spool`. Must be writable by the web user |
| `$SSH_AUDIT_BLOCK_EXTRA` | `''`                    | **SSH cipher test**: extra CIDRs (comma-separated, IPv4/IPv6) to refuse as targets, on top of the built-in special ranges (loopback, APIPA/link-local, multicast, broadcast, reserved). `''` = none |
| `$SSH_AUDIT_CONNECT_TIMEOUT` | `7`                | **SSH cipher test**: TCP connect timeout in seconds for the probe |
| `$SSH_AUDIT_DB`  | `/www/certcache/ssh_rating/ssh_audit_db.txt` | **SSH cipher test**: path to the ratings table the tool **reads** at run time (admin-owned, `0644`; the web app never writes it). Built/refreshed by `gen_ssh_audit_db.pl`. `''` falls back to `data/ssh_audit_db.txt` beside the script |
| `$SSH_AUDIT_DB_URL` | ssh-audit `ssh2_kexdb.py` on GitHub `master` | Source URL the **`gen_ssh_audit_db.pl`** generator downloads to build the ratings table (override for an internal mirror). Not used by the web app |
| `$SSH_AUDIT_ENABLE` | `0`                          | Master switch for the **SSH cipher test** tile (connect to an SSH server and rate its host-key / KEX / cipher / MAC algorithms, SSHv2 and SSHv1, from the cleartext handshake only). **Off by default**, **HTTPS-only**; it makes outbound SSH connections, so enable it only behind a network ACL |
| `$SSH_AUDIT_PORTS` | `22`                           | **SSH cipher test**: allow-list of target ports — exact ports and `N-M` ranges, comma-separated (e.g. `22,2200-2299`). A target port must match or the probe is refused |
| `$SSH_AUDIT_READ_TIMEOUT` | `7`                    | **SSH cipher test**: read timeout in seconds for the banner + `KEXINIT` (or the SSHv1 public-key packet) |
| `$SSH_AUDIT_TARGET_CIDRS` | `''`                    | **SSH cipher test**: optional **positive** allow-list of CIDRs (comma-separated) a target must fall in. `''` = any address that passes the SSRF block-list (RFC1918/ULA allowed, special ranges blocked) |
| `$STRICT_CRITICAL_EXT` | `0`                       | `1` = a path whose leaf/intermediate carries a **critical** extension the validator cannot process — an unknown OID, or a known one whose value will not parse (e.g. a malformed critical `nameConstraints` or `keyUsage`) — is **REJECTED** (RFC 5280 §6.1.3(f)); `0` = flag it as a caution only |
| `$TLS_ENUM_OPENSSL_CONF` | `''`                    | Path to a permissive `openssl.cnf` (`MinProtocol=None`, `@SECLEVEL=0`, legacy provider) used **only** by the online check's protocol/cipher enumeration probes, so a strict system policy does not hide legacy TLS versions the build supports. Applied via `OPENSSL_CONF` to the probe children only; every other openssl call keeps the strict config. Empty = inline `@SECLEVEL=0` cipher list only (still unlocks TLS 1.0/1.1 on most builds), which is all a private build with no `MinProtocol` pin and the legacy provider already active needs. Only installs on a **system** OpenSSL that pins a floor (`MinProtocol=TLSv1.2` / `SECLEVEL>=1`) need the file. A ready-made `openssl-tls-enum.cnf` ships at the top of the tarball (copy it to e.g. `/etc/decode_cer/` and set this key); the container installs and wires `/usr/local/openssl/ssl/openssl-tls-enum.cnf` for you |
| `$TRUSTED_CA_DIR` | `/www/certcache/trusted-ca.d`  | Directory of the reference data `prime_trust.pl` writes: the vendor root bundles (`mozilla_trust.pem`, `chrome_trust.pem`, `microsoft_trust.pem`, `apple_trust.pem`), `chrome_distrust.tsv`, `ct-logs.tsv`, `ct-log-pubkey.pem` and `mozilla-tls.json`. Root-owned, `0755`, files `0644`; a store or reference file the web server user can write is not used and a red banner names it. Each bundle can be placed elsewhere with its own key (`$MOZILLA_CA` and so on) |
| `$TRUST_CA`      | `''`                            | Optional **extra** admin trust-anchor bundle (PEM), added to the trust-verification store **alongside** the primed vendor stores (Mozilla / Chrome / Microsoft / Apple, each at `$TRUSTED_CA_DIR/<name>_trust.pem`) — not a replacement for them and with no default path of its own. `''` = none. The completion-cache entries are **not** used as a trust store |
| `$TRUST_FORWARDED_PROTO` | `0`                     | `0` = detect HTTPS only via `$query->https` (this server terminates TLS). `1` = also trust `HTTPS=on` / `X-Forwarded-Proto: https`, **only** behind a trusted TLS-terminating reverse proxy |
| `$URL_BASE`      | `''` (vhost root)               | Common base path for this tool's assets. The asset URLs are built as `$URL_BASE/$CSS_BASE/decode_cer.css`, `$URL_BASE/$JS_BASE/mermaid.min.js` and `$URL_BASE/$HELP_BASE/README.html` (redundant slashes collapsed). Default `''` assumes the tool owns its vhost, so assets resolve at the server root (`/css`, `/js`, `/help`). Set it to a prefix (e.g. `/decode_cer`) only when sharing a docroot with other content |
| `$VALIDITY_PERIODE` | `2015-04-01/1185;`<br>`2018-03-01/825;`<br>`2020-09-01/398;`<br>`2026-03-15/200;`<br>`2027-03-15/100;`<br>`2029-03-15/47` | Maximum-leaf-validity warning schedule, `YYYY-MM-DD/maxdays` breakpoints keyed on `notBefore`. Empty/unparseable → a single 398-day cap. Applies to publicly-anchored leaves only |
| `$VERIFY_SCT`    | `1`                             | `1` = verify each embedded SCT's signature (RFC 6962, **display only** — never the trust verdict) when a CT log list is primed; `0` = show SCT timestamps only. Needs `CryptX`. |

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

## Forward proxy and the local network


The server usually has no direct Internet route, so outbound fetches (CRL, OCSP
and the online certificate check) go through a **forward proxy**. Two settings
describe the network, and they work together:

- **`PROXY`** (plus the **`ENABLE_PROXY`** master switch), the proxy URL. The
  proxy is used **iff** `ENABLE_PROXY` is true *and* `PROXY` is non-empty. Leave
  `PROXY` empty for a direct-only deployment; flip `ENABLE_PROXY = 0` to disable
  a configured proxy quickly without clearing it. Credentials, if any, go in
  `PROXY_USER` / `PROXY_PASSWD`.

- **`LOCAL_NETWORK`**: your internal hosts and subnets.
  - **Empty (the default): nothing internal is limited.** Private addresses
    (RFC 1918 / CGNAT / ULA) are reached like any other. No list of networks is
    needed, which matters at a site with many of them.
  - **Set, it does two things**, whether or not a proxy is configured: a target
    in the list is reached **directly**, never through the proxy; and it is the
    **only** private address the tool connects to. Any other private target is
    refused by the SSRF guard.

  Loopback, link-local, multicast and reserved addresses are **always** refused,
  with or without a list, and even if you list them. A list that contains only
  entries that cannot be read (a typing error) counts as set.

  Entries are comma- or semicolon-separated and may be **hostname globs**
  (`*.acme.com`), **single IPs** (`10.1.2.3`, IPv6), or **CIDR subnets**
  (`192.168.0.0/16`, `10.0.0.0/8`, `fc00::/7`). Hostname entries match the target
  name (case-insensitive); IP/CIDR entries match the target's IP literal or any
  resolved address.

- **`PRIVATE_NETWORK`** is empty by default, and an empty value limits
  nothing. Set it only if you want to limit access: the ranges listed here
  (single IPs or CIDRs) are reached only when `LOCAL_NETWORK` covers the target,
  also while `LOCAL_NETWORK` is empty. It is meant for a network that uses
  **public address space inside**, which nothing marks as internal.

The rule is the same for the lookups of the web tool (CRL, OCSP, AIA), the live
server check and the nightly CRL priming. The priming has one addition: an
address from a certificate of a trusted CA is fetched also when the list does not
cover it (see *CRL priming* under *Priming the trust stores and CA cache*).

> **Open to the Internet?** Set `LOCAL_NETWORK` there. Without it, whoever may
> use the tool can make it contact an internal host: directly in the live server
> check, or through the CRL, OCSP or AIA address in a certificate they submit.
> If the tool needs no internal host at all, close all private ranges instead:

```
PRIVATE_NETWORK = 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7
```

**How a target is routed** (CRL, OCSP and the online check all use the same
rule):

| Situation                                   | Result   |
|---------------------------------------------|----------|
| No proxy active (`PROXY` empty or disabled) | direct   |
| Target matches `LOCAL_NETWORK`              | direct   |
| Otherwise                                   | proxy    |

So CRL/OCSP URLs on public distribution points go via the proxy, while an
internal CRL mirror listed in `LOCAL_NETWORK` is fetched directly, automatic,
with nothing to choose per request. If a revocation or AIA fetch cannot connect
on that route, it is retried once on the other one. An internal host that is not
in the list goes to the proxy first; when the proxy does not deliver it (it
cannot be reached, or the proxy answers with an error), it is asked directly.
The live server check does the same with *Auto*.

**The one override**, only on the online-check form, is the **Proxy** choice
(shown whenever a proxy is active):

| Choice             | Route for the target |
|--------------------|----------------------|
| **Auto** (default) | follows `PROXY` and `LOCAL_NETWORK`, as in the table above |
| **Force direct**   | direct, even for a host that would be proxied (for example one the proxy cannot reach) |
| **Force proxy**    | via the proxy, even for a host in `LOCAL_NETWORK` (a split-horizon host that the proxy reaches and a direct connection does not) |

The SSRF guard applies on both routes: with `LOCAL_NETWORK` set, a private target
it does not cover is refused whatever is chosen. Revocation (CRL/OCSP) and AIA
lookups ignore the choice and always follow `PROXY` + `LOCAL_NETWORK`. A request
that still sends the old `p_no_proxy=1` is treated as *Force direct*.

> **Example.** `ext.acme.com` is a public host normally reached via the proxy,
> but it is also directly reachable from the tool's host and you want to test
> that path. Choose *Force direct* to connect directly instead of through the
> proxy. Revocation lookups for its certificate still follow the proxy
> configuration either way.

```
# example
ENABLE_PROXY  = 1
PROXY         = http://proxy.acme.com:3128
LOCAL_NETWORK = *.acme.com, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
```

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
# plain CGI: Apache ends a request that gives no output for "Timeout" seconds
# (default 60), which is as long as the tool lets one OpenSSL run take
Timeout 300
```

A fresh process per request removes the shared-interpreter crash entirely.
As plain CGI the `Timeout` of Apache counts: with the default of 60 seconds a
request that reaches a limit of the tool ends in "504 Gateway Timeout" in place
of the tool's message. `Timeout 300` is in both sample vhosts
(`certtool.conf-sample-apache-2.2.x`, `-2.4.x`) and under *Web server limits*.
Under mod_perl itself it is not needed: the same request ends after 60 seconds
with the message of the tool.

---

## Priming the trust stores and CA cache (`prime_trust.pl`)


`prime_trust.pl` is the single helper that primes everything the tool's trust
verification needs. It merges the former `prime_cacache.pl`, `prime_chrome.pl`
and `prime_store.pl` into one nightly job, with a shared proxy fetch
(retry/backoff on transient 429/5xx) and an optional e-mail summary.

**Pass `--run`** to do the work (or `--dry-run` for a no-write preview); a bare
`prime_trust.pl` only prints the help, so an accidental run never touches the
network or the cache. All paths and the proxy come from the auto-discovered
`/etc/decode_cer.cfg`, so a normal line is just `prime_trust.pl --run` (plus
`--email` to mail a summary). The full option list is the table below.

The invocation as a syntax (railroad) diagram — follow the path left→right; a
branch is an alternative, and an item the line can skip past is optional:

```railroad
prime-trust
Exactly one of `--run` / `--dry-run` is required; every other option is optional and repeatable, in any order. `--help` prints the usage and `--version` the version; each exits at once.
```

The `--email` value — a bare `--email` takes everything from the config:

```railroad
prime-trust-email
A bare `--email` reads `to=` / `from=` / `smtp=` / `user=` / `tls=` from the config's `PRIMER_EMAIL_TO`, `PRIMER_EMAIL_FROM` and `SMTP_*`; anything given on `--email` overrides it.
```

The `SMTP_*` / `PRIMER_EMAIL_*` keys are shared with the SSH-table generator and
the web CSR composer; the **E-mail options** section (after the
`gen_ssh_audit_db.pl` documentation below) has the full matrix of which key each
sender uses.

In one run it writes, under the CA cache (`CA_CACHE`):

| Store | Output | Extra |
|---|---|---|
| **Mozilla** (CCADB *Websites* roots) | `mozilla_trust.pem` | none |
| **Chrome** (Chromium root store) | `chrome_trust.pem` | `chrome_distrust.tsv`, `fp` ⇥ `SCTNotAfter epoch` ⇥ `min_version` |
| **Microsoft** (CCADB TLS report) | `microsoft_trust.pem` | none |
| **Apple** (CCADB TLS report) | `apple_trust.pem` | none |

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
trust anchor; the TRUSTED/UNTRUSTED/REJECTED/DISTRUSTED verdict is decided
separately against the `<name>_trust.pem` bundles.

**CRL priming (opt-in).** With `PRIME_CRL=1` in the config (or `--crl`), the same
nightly run also pre-fetches, **signature-verifies** and indexes CRLs into
`$CRL_CACHE`, so a request never pays the cold-fetch + first-parse cost of a large
revocation list. It writes the *exact* Storable serial index the web tool's
`_crl_load()` reads (`<md5(url)>.idx`), caps each index's lifetime at the CRL's own
`nextUpdate` (a still-fresh index is skipped on the next run; `--force-crl`
overrides), and clears any `.toobig` marker so even an oversized CRL the request
path would skip becomes usable once indexed. Beside each index it writes
`<md5(url)>.scope`, a text file that says what the CRL covers (delta CRL,
limited by an Issuing Distribution Point, ...; see *Revocation*), read from the
CRL itself in the same way as the web tool does. The `openssl` used for the verify
(`crl -CAfile`) and the index (`crl -text`) is the configured one (`OPENSSL_BIN` /
`--openssl`, else `/usr/local/openssl`, else `PATH`). A failure here never affects
the trust bundles; each skipped CRL prints its reason (refused / fetch /
unverified / parse / write).

A CRL is verified with the CAs of the trust bundles, the customer store
(`$CUSTOMER_TRUSTED_CA_DIR`), `$TRUST_CA` and the CA cache, so an internal CA
needs to be in the customer store only. A CA that was renewed with a new key
has two certificates of the same name and a CRL for each; keep both
certificates in the store and both lists are verified.

An address from the CA cache or the manifest comes from an upload in the end,
so it passes an address guard before it is fetched:

- **Never fetched:** a loopback, link-local or reserved address, an address
  with a user name, and a redirect that leads to one of these.
- **Internal (private) addresses are not limited by default.** With
  `LOCAL_NETWORK` (and `--proxy-exclude`) empty, a CRL on an internal host is
  fetched like any other. An installation is not asked to list its internal
  networks.
- **With `LOCAL_NETWORK` set**, the list says which internal hosts are meant.
  An internal address is then fetched when the list covers the host, **or when
  the address comes from a certificate of a trusted CA**. The web tool notes
  that in the manifest (the word `trusted-ca` behind the address) for a
  certificate that leads to a CA of a trust store, the customer store
  included. So the CRL of an internal CA whose certificate lies in
  `$CUSTOMER_TRUSTED_CA_DIR` is primed whatever internal network it is on, as
  long as the server can reach that host, and the validity of its certificates
  can be checked. The web tool reads a primed
  index before it tries to fetch, so this also works where its own lookup of
  that host would be refused.

The ranges in `PRIVATE_NETWORK` are limited in the same way, also while
`LOCAL_NETWORK` is empty.

A refused address is listed with its reason (`crl-cache: not fetched (refused:
...)`) and counted in the summary line. An address you put into
`PRIME_CRL_URLS` is fetched as it is.

With a proxy, the route is chosen in this order:

1. **The exclude list first.** A host that `LOCAL_NETWORK` or
   `--proxy-exclude` covers is asked directly. If it cannot be reached (name
   not resolved, refused, timed out), the proxy is tried once.
2. **Every other host goes through the proxy.** If that does not deliver the
   CRL and the host is internal, the host is asked once directly. A public
   host is not.

When both fail, the reason names both routes.

On an installation that is open to the Internet, set `LOCAL_NETWORK` (see
*Forward proxy and the local network*). For the priming this means: without it,
whoever can submit a certificate can make the nightly job send one GET request
to an internal address named in that certificate. The answer is not shown to
them, and it is kept only if it is a CRL whose signature verifies.

```mermaid
flowchart TD
  H["harvest CRL DP URLs"] --> HA["CDPs of the cached CA certs<br/>(intermediates): openssl x509 -ext"]
  H --> HB["CRL_URL_MANIFEST<br/>(URLs the web tool saw on submitted certs)"]
  H --> HC["PRIME_CRL_URLS<br/>(static list)"]
  HA --> U{"for each unique http(s) URL"}
  HB --> U
  HC --> U
  U --> FR{"cached &lt;md5(url)&gt;.idx<br/>still fresh (&le; nextUpdate)?<br/>(read by a child process without root)"}
  FR -->|"yes (no --force-crl)"| SK["skip (fresh)"]
  FR -->|"no"| GD{"address from the cache or the manifest:<br/>does it pass the address guard?"}
  GD -->|"no"| RF["skip: refused<br/>(loopback, link-local, reserved; internal only if<br/>LOCAL_NETWORK is set or PRIVATE_NETWORK lists it,<br/>LOCAL_NETWORK does not cover the host and no<br/>certificate of a trusted CA names the address)"]
  GD -->|"yes, or from PRIME_CRL_URLS"| FE["fetch (proxy-aware, 25 MB cap;<br/>exclude list first: direct, else through the proxy;<br/>on failure once by the other route;<br/>each redirect passes the guard again)"]
  FE --> VF{"verify signature<br/>openssl crl -CAfile &lt;trust bundles + customer store<br/>+ TRUST_CA + CA cache&gt;"}
  VF -->|"not verify OK"| UV["skip: unverified<br/>(issuer in none of them)"]
  VF -->|"verify OK"| IX["index: openssl crl -text &rarr;<br/>{ nu, list: HEXSERIAL &rarr; revDate, fmt=hex }"]
  IX --> WR["write &lt;md5(url)&gt;.scope (what the CRL covers),<br/>then &lt;md5(url)&gt;.idx (v=1,<br/>exp = min(nextUpdate, now+7d));<br/>clear .toobig marker"]
  WR --> RD["request-time _crl_load() now hits<br/>the warm, pre-indexed cache"]
```

Run it **as root**, nightly, through the proxy (root can write the root-owned
trust bundles in `trusted-ca.d`; the web-writable caches `cache/` and `crl/` are
chowned to the web user automatically — see *Ownership* below):

```sh
# in root's crontab (crontab -e):
37 2 * * *  /usr/bin/perl /path/prime_trust.pl --run \
    --email "from=certcache@acme.com,to=rz@acme.com,smtp=mail.acme.com"
#   --run is required to do work (bare prints help; --dry-run previews). Paths
#   (CA_CACHE, TRUSTED_CA_DIR, CRL_CACHE), the proxy and the LOCAL_NETWORK
#   proxy-excludes come from the auto-discovered /etc/decode_cer.cfg. Do not pass
#   --dir=/www/certcache: that is the cache parent, and an explicit --dir overrides
#   the config CA_CACHE, writing the cache to the wrong (root-owned) directory.
#   Internal CRL hosts need no entry anywhere: when the proxy does not deliver
#   the CRL, the primer asks the host directly. A host in LOCAL_NETWORK (or
#   --proxy-exclude=HOST) is asked directly first, then through the proxy.
```

> **Why root.** The trust-anchor bundles live in a **root-owned** `trusted-ca.d`
> (read-only to the web user, so a compromised web process can't rewrite what the
> tool trusts), and only root can update them. The primer writes those as root and
> hands the web-writable caches (the per-cert completion cache and the CRL indexes)
> to the web user via the ownership rules below. Set `WEB_USER` / `WEB_GROUP` in the
> config (or `--owner=USER[:GROUP]`) so it knows who the web user is. Running it
> as the web user is not an option: that needs a web-writable `trusted-ca.d`,
> and the tool does not use a trust store the web server user can write. On AIX,
> put the line in **root's crontab** (`crontab -e`); no `su` is needed.

**Options.** Every `prime_trust.pl` option is listed below. All paths and the
proxy default to the auto-discovered `/etc/decode_cer.cfg`, so a normal run needs
no flags beyond the action and (optionally) `--email`.

| Option | Required | Description |
|---|---|---|
| `--run` | **one of these two** | Perform the fetch and update the caches. A bare invocation (no `--run`/`--dry-run`) just prints the help, so an accidental run never touches the network or cache. |
| `--dry-run` | **one of these two** | Fetch and verify but write **nothing** (a safe preview). With `--email` it prints the HTML instead of sending. Exactly one of `--run` / `--dry-run` must be given. |
| `--config=FILE` | optional | Read `CA_CACHE`, `TRUSTED_CA_DIR`, `CRL_CACHE`, the proxy, `LOCAL_NETWORK` and the `CT_LOG_*` settings from this file. Omitted → `$DECODE_CER_CFG` then `/etc/decode_cer.cfg` are auto-discovered; `--config=''` skips that. |
| `--dir=PATH` | optional | CA completion-cache dir (web-user owned). Default: `CA_CACHE` from the config, else `/www/certcache/cache`. Do **not** set it to the cache *parent* — see the cache-path note above. |
| `--trust-dir=PATH` | optional | Trust-anchor bundle dir (root-owned). Default: `TRUSTED_CA_DIR` from the config, else `/www/certcache/trusted-ca.d`. |
| `--proxy=URL` | optional | Forward proxy, e.g. `http://proxy.acme:3128`. Default: `PROXY`/`ENABLE_PROXY` from the config (or the `*_proxy` env vars). |
| `--proxy-exclude=LIST` | optional | Hosts/subnets reached **directly**, not via the proxy, added to the config's `LOCAL_NETWORK`. A CRL host in it that cannot be reached directly is tried once through the proxy. Comma or semicolon separated; hostname globs, single IPs or CIDRs. With `--crl` a list also limits which internal hosts an address from an upload may name, with or without a proxy (see *CRL priming* above). |
| `--only=LIST` | optional | Comma-separated subset of `mozilla,chrome,microsoft,apple` (default: all). |
| `--url name=URL` | optional | Override a store's source URL (repeatable; `name=chrome-distrust` feeds the Chrome textproto). |
| `--file name=PATH` | optional | Prime a store from a local file instead of fetching (offline priming; same names as `--url`). |
| `--cache` / `--no-cache` | optional | Per-cert CA-cache entries for all stores. Written by **default** (`--cache`); `--no-cache` skips them. |
| `--distrust` / `--no-distrust` | optional | `chrome_distrust.tsv`. Written by **default** (`--distrust`); `--no-distrust` skips it. |
| `--ct` / `--no-ct` | optional | CT log list (`ct-logs.tsv`, used for SCT verification). Fetched by **default** (`--ct`); `--no-ct` skips it. |
| `--ciphers` / `--no-ciphers` | optional | Mozilla TLS policy (`mozilla-tls.json`, used for cipher rating). Fetched by **default** (`--ciphers`); `--no-ciphers` skips it. |
| `--ct-refresh-key` | optional | Force a re-download of the pinned CT log-list signing key. |
| `--crl` / `--no-crl` | optional | Turn CRL priming on/off. Default: `PRIME_CRL` from the config, else off. |
| `--crl-cache=DIR` | optional | CRL cache dir. Default: `CRL_CACHE` from the config, else `/www/certcache/crl`. **Not** derived from `--dir`, so the primer and web app always agree. |
| `--force-crl` | optional | Re-fetch a CRL even if its cached index is still fresh. |
| `--openssl=PATH` | optional | openssl binary for CRL verify/index. Default: `OPENSSL_BIN` from the config, else `/usr/local/openssl/bin/openssl`, else `PATH`. |
| `--owner=USER[:GROUP]` | optional | chown the cache files/dirs this (root) prime writes to the web-server owner (see ownership below). Default: `WEB_USER`/`WEB_GROUP` from the config, else inherit the dir owner. |
| `--email [to=…,from=…,smtp=…,user=…,tls=auto\|require\|off]` | optional | E-mail an HTML summary after the run (see below). The value is **optional**: a bare `--email` takes `to=` from `PRIMER_EMAIL_TO` and `from=`/`smtp=`/`tls=`/`user=`/password from the config's `SMTP_*` keys, so the nightly job can be `prime_trust.pl --run --email`. Anything given on `--email` wins. Omit the whole flag → summary to stdout only. |
| `--timeout=SEC` | optional | HTTP timeout (default 60). |
| `--version`, `-V` | optional | Print the version and exit. |
| `--help`, `-h` | optional | Print the usage screen. Also shown for a bare invocation. |

A `crl-cache` line always appears in the summary — the stats plus the resolved
cache dir when on, or `off (set PRIME_CRL=1 or --crl)` when not.

> **Cache path must match.** The primer writes the exact index the web app reads,
> so both must point at the same directory. They agree automatically on the default
> `/www/certcache/crl`; if you moved the CRL cache, set `CRL_CACHE` in the **shared**
> `/etc/decode_cer.cfg` (read by both) rather than relying on `--dir`.

> **Ownership.** The primer usually runs as **root** but writes caches the web app
> (running as the web user) must be able to update. By default it chowns each file
> and any dir it creates to the **owner of the cache directory**, so a dir
> pre-created with the right owner just works. If the primer has to create a cache
> dir itself (or you want it explicit), set `WEB_USER` / `WEB_GROUP` in the config or
> pass `--owner=USER[:GROUP]`, and it chowns the cache files it writes to that
> user/group.
>
> **The trust-anchor files are never handed over.** Everything the primer writes
> into `trusted-ca.d` (the trust bundles, the Chrome distrust table, the CT log
> list and key, the TLS policy) belongs to root, mode `0644`, whatever `WEB_USER`
> says. The web tool only reads them. A file that the web user owns could be
> rewritten by anything running as that user, even in a root-owned directory.
> At the start of every run as root the primer therefore hands any file in
> `trusted-ca.d` that belongs to another user, or that group or others can
> write, back to root and lists it in its summary (`trust-owner ... handed back
> to root: ...`). A CT log list or TLS policy that the config places outside
> `trusted-ca.d` (`CT_LOG_LIST`, `CIPHER_POLICY_FILE`) gets the same treatment
> (`ref-owner ...`): only that file, never through a link, and not when the
> file has a second name (hard link); then, and for a directory the web user
> can write, the line reads `FAILED` and says what to correct.

**E-mail summary.** With `--email` (and `to=`/`from=`/`smtp=` resolved — see the
**E-mail options** section for how), a short HTML table is sent after the run,
one row per store with its root count, whether the bundle **changed** since the
last run, and any error. It uses the shared CLI-summary design: the Certificate
Toolbox lock logo embedded as an inline `multipart/related` Content-ID image
(`cid:ctblogo`, no external asset), a blue header, zebra rows, blue "changed" and
red "FAILED". The script's exit status is non-zero if any store failed, so cron
can alert on it too. Without `--email` the summary just prints to stdout.

The subject is `[decode_cer] reference data: OK (7 sets)`, or `... 2 FAILED
(7 sets)` when a set failed, with `, dry-run` added on a dry run. The SSH
rating mail of `gen_ssh_audit_db.pl` uses the same prefix (`[decode_cer] SSH
rating table refreshed (no rating changes)`), so one mail rule on
`[decode_cer]` catches both.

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
> chain-and-dates check plus RFC 5280 path validation (name constraints, path
> length, CA key usage, EKU nesting, critical-extension handling), not full
> browser behaviour (no certificate-policy or
> CT-log enforcement); the DISTRUSTED column and the SCTNotAfter note cover the
> one browser rejection the tool actually models.

---

## Refreshing the SSH ratings table (`gen_ssh_audit_db.pl`)


`gen_ssh_audit_db.pl` builds the rating table the **SSH cipher test** loads at run
time (`$SSH_AUDIT_DB`; the package carries a ready-made copy as
`data/ssh_audit_db.txt`). It downloads ssh-audit's algorithm database
(`ssh2_kexdb.py`), distils each algorithm's verdict lists into a compact
`category|algname|tier|since|reason` table, and adds the fixed SSHv1 rows. The
ratings and reason texts are derived from **ssh-audit** (MIT, © Joe Testa; see
`COPYING`).

Every successful run stamps the table with a `# generated:` header. The
**Reference data** page shows the age of that fetch and marks the table *stale*
once it is older than 31 days. The web tool re-reads a refreshed table on the
next request; no Apache restart is needed.

**Pass `--run`** to do the work (or `--dry-run` for a no-write preview); like
`prime_trust.pl`, a bare invocation just prints the help, so an accidental run
never touches the network or the table. The source URL, target directory, proxy
and — for `--email` — the mail keys come from the auto-discovered
`/etc/decode_cer.cfg`, so a normal line is just `gen_ssh_audit_db.pl --run` (plus
`--email` to mail a summary).

**Structural safety.** Before writing anything the script structure-checks the
download: the `ALGORITHMS`/`MASTER_DB` dict must be present, all four categories
(`kex`/`key`/`enc`/`mac`) populated above minimum counts, enough `FAIL_`/`WARN_`
reason constants must parse, and the algorithm count must not collapse versus the
prior table. If any check fails the **existing table is kept unchanged**, a
warning is logged (and mailed, with `--email`), and the script exits **2** — so a
scheduled refresh can never overwrite a good table with a half-parsed one if
ssh-audit changes the file's format. `--force` writes anyway (once the parser has
been updated). The table is written atomically (temp file + rename).

Run it **as the owner of the ratings-table directory** (usually root/admin — it is
admin-owned reference data the web app only reads):

```sh
# in root's crontab (crontab -e) — weekly, Mondays 04:20:
20 4 * * 1  CERTCACHE_SMTP_PASSWORD=secret \
    /usr/bin/perl /path/gen_ssh_audit_db.pl --run --email
#   --run is required (bare prints help; --dry-run previews). The source URL,
#   target dir (from SSH_AUDIT_DB), proxy and the SMTP_* / PRIMER_EMAIL_* mail
#   keys come from the auto-discovered /etc/decode_cer.cfg.
```

In the **container**, use the `ssh-audit-db` oneshot instead (the
`decode_cer-ctl.sh ssh-audit-db` subcommand, the in-container `SSH_AUDIT_SCHEDULE`,
or the `decode_cer-ssh-audit` timer) — see `CONTAINER.install.md`.

**Options.** Every `gen_ssh_audit_db.pl` option is listed below.

| Option | Required | Description |
|---|---|---|
| `--run` | **one of these two** | Fetch and update the table. A bare invocation (no `--run`/`--dry-run`) just prints the help, so an accidental run never touches the network or the table. |
| `--dry-run` | **one of these two** | Fetch and verify but write **nothing** (a safe preview). With `--email` it prints the HTML (and the resolved addresses) instead of sending. |
| `--config=FILE` | optional | Read `SSH_AUDIT_DB_URL`, `SSH_AUDIT_DB` (target dir), the proxy and the `SMTP_*` / `PRIMER_EMAIL_*` keys from this file. Omitted → `$DECODE_CER_CFG` then `/etc/decode_cer.cfg` are auto-discovered; `--config=''` skips that. |
| `--url=URL` | optional | Source of `ssh2_kexdb.py`. Default: `SSH_AUDIT_DB_URL` from the config, else ssh-audit's `master` on GitHub. A local path or `file://` URL is read directly (offline builds). |
| `--target-dir=DIR` | optional | Where to write `ssh_audit_db.txt`. Default: the directory of `SSH_AUDIT_DB` from the config, else the current directory. |
| `--proxy=URL` | optional | HTTP(S) proxy for the download. Default: `HTTPS_PROXY` / `HTTP_PROXY` / `PROXY` from the config, or the `*_proxy` env vars. |
| `--email ["to=…,from=…,header_from=…,smtp=…,user=…,tls=auto\|require\|off"]` | optional | E-mail a summary (counts, the diff vs the prior table, and the full table) — or a warning if the structure changed and the table was kept. The value is optional and may be a following argument or `--email=…`: a bare `--email` resolves everything from the config. See **E-mail options**. |
| `--force` | optional | Write the table even if the structural check fails (overrides the keep-the-old-version safety). |
| `--version`, `-V` | optional | Print the version and exit. |
| `--help`, `-h` | optional | Print the usage screen. Also shown for a bare invocation. |

Exit status: **0** = written (or previewed) OK; **2** = structural change, the
existing table was kept.

---

## E-mail options


The same `SMTP_*` keys in `decode_cer.cfg` drive three independent senders: the
web **CSR composer**, the **`prime_trust.pl`** trust-store summary and the
**`gen_ssh_audit_db.pl`** SSH-ratings summary. Set them once; for the two CLI
tools, `PRIMER_EMAIL_TO` then supplies the recipient and (optionally)
`PRIMER_EMAIL_FROM` the `From:` header, so a bare `--run --email` mails off the
config.

| Config key (or input) | CSR composer (web) | `prime_trust.pl` | `gen_ssh_audit_db.pl` |
|---|:---:|:---:|:---:|
| `ALLOW_CSR_MAIL`, `CSR_MAIL_*` | ✓ | — | — |
| `SMTP_SERVER`, `SMTP_PORT` | ✓ | ✓ | ✓ |
| `SMTP_TLS` | ✓ | ✓ | ✓ |
| `SMTP_USER`, `SMTP_PASSWORD[_FILE]` | ✓ | ✓ | ✓ |
| `$CERTCACHE_SMTP_PASSWORD` (env) | — | ✓ | ✓ |
| `SMTP_ENVELOPE_FROM` | envelope `MAIL FROM` | envelope `MAIL FROM` | envelope `MAIL FROM` |
| `SMTP_REPLY_TO` | ✓ | — | — |
| `PRIMER_EMAIL_TO` | — | `To:` (bare `--email`) | `To:` (bare `--email`) |
| `PRIMER_EMAIL_FROM` | — | `From:` header | `From:` header |
| **`From:` header** | requester (form field) | `PRIMER_EMAIL_FROM`, else `SMTP_ENVELOPE_FROM` | `PRIMER_EMAIL_FROM`, else `SMTP_ENVELOPE_FROM` |

The envelope sender (`MAIL FROM`) is always `SMTP_ENVELOPE_FROM`;
`PRIMER_EMAIL_FROM` sets only the visible `From:` header (empty → same as the
envelope). Per-run `--email` keys (`to=`, `from=` = envelope, `header_from=`,
`smtp=`, `user=`, `tls=`) override the matching config value. The password comes
from `$CERTCACHE_SMTP_PASSWORD`, then `SMTP_PASSWORD_FILE`, then `SMTP_PASSWORD`
(keep it out of the command line, where `ps` could read it). `--dry-run` prints
the message and the resolved addresses instead of sending.

Both CLI summaries share one design — the **Certificate Toolbox** lock logo
embedded inline (`multipart/related`, `cid:ctblogo`, no external asset), a blue
header, zebra rows and a matching footer — rendered reliably across clients
(fixed-width table, `bgcolor=` attributes, CRLF, quoted-printable HTML).

---

## Private key handling


This section is for the administrator. It says what happens to a private key
that a user gives to the tool: where it is while the request runs, what stays
on the server and for how long, and what the tool cannot protect against.

### In short

- A private key is accepted **over HTTPS only**.
- A page shows **public parameters only**. A private key, a passphrase or a
  secret is never written into a page.
- A private key is kept on disk in **one** case: as an encrypted download
  bundle, for at most `$CONV_BUNDLE_TTL` (10 minutes), or until the user
  presses **Discard now**.
- While a request runs, the key is in the memory of the web process and, for
  some steps, for a moment in a file under `$CONV_TMP` that only the web
  server user can read.
- The tool never sends a private key anywhere. Revocation lookups, the live
  server check and the CSR e-mail carry public data only.
- The tool has **no user accounts**. Whoever can reach it can use it, so who
  may reach it is decided by your network and your web server.

### Where a private key can enter

| Tool | What the user gives | What the tool does with it |
|---|---|---|
| Decode box | a private key (PEM), with its passphrase if it is encrypted | shows type, size and public parameters, and whether it matches a certificate; offers conversion when *Allow conversion* is ticked |
| PKCS#12 / PFX | the file and its password | opens it, decodes the certificates, shows the key's public parameters; offers conversion |
| Java KeyStore | the keystore, the store password and, for a key entry, the key password | lists the certificates, shows the key's public parameters; offers conversion |
| Generate CSR | nothing (the server creates a new key), or an existing key | signs the request; a new key is offered as a download |
| SSH Key-tools | nothing (new key), or an existing OpenSSH / PuTTY key with its passphrase | creates, converts or inspects the key; the result is offered as a download |
| JWT / JWS | the HMAC secret of a token | verifies the signature; the secret is not shown again |

Not accepted: an OpenPGP **secret** key (the tool reads public keys only), and
a private or symmetric JWK in the key field of the JWT decoder. The JWK viewer
takes a private JWK but does not show its private members.

### On the way in and out

- **HTTPS only.** Over plain HTTP the tools that take a key are hidden and a
  key that is sent anyway is refused. Behind a reverse proxy that ends TLS, set
  `$TRUST_FORWARDED_PROTO` only if that proxy is yours.
- **Nothing secret in a URL.** Keys, passphrases and tokens travel in the body
  of a POST. They do not appear in the web server's access log or in the
  browser history. The tool does not take them from a URL either: a token for
  key material (a download, the hand-off of a decoded SSH key, the key of a
  CSR in the e-mail steps, *Discard now*) counts only in a POST. In any other
  request it is ignored, the answer is the ordinary page and the bundle is not
  touched. A script that fetches a download must therefore use POST.
- **No caching.** Every page and every download that comes from a key is sent
  with `Cache-Control: no-store`.
- **Downloads go through a token.** The result page does not contain the key.
  It contains a random token; a download button sends the token back, and the
  server answers with the file.
- **Discard now.** Every panel that offers a private key (key conversion, the
  key of a generated CSR, SSH key files, a decoded SSH key that waits for
  *Convert*) has this button. It deletes the server copy at once and answers
  with a short page; the download buttons of the page it came from then say
  that the download is no longer valid. It works without JavaScript. Files
  that were already downloaded are not affected.

### While the request runs

- Decoding is done inside the web process (CryptX). The key exists in that
  process's memory.
- Java keystores are read and written inside the web process as well; a
  keystore, its passwords and the key taken from it are never in a file.
  *List entries* sends the keystore and its passwords a first time, to find
  out which password opens which key; that answer names aliases, subjects
  and key types only, and nothing of it is kept on the server.
- Some steps are done by the `openssl` program: reading and
  writing PKCS#12, encrypted PKCS#8 output, signing a CSR,
  creating a key. The program gets its input and its passphrase through files
  under `$CONV_TMP`, mode `0600`, owned by the web server user. Such a file can
  hold the private key **unencrypted** for as long as the step runs: usually a
  fraction of a second, at most `$EXEC_TIMEOUT`. The step deletes it when it
  ends.
- A passphrase is never put on a command line or into the environment of a
  program, where other local users could read it.
- A key file cannot keep the server busy: see *Time and cost limits for key
  files* under *Security notes*.

### What stays on disk

Only the **download bundle**. It is written when a user ticks *Allow
conversion*, or creates a key with the CSR generator or the SSH Key-tools, so
that the download buttons of the result page have something to deliver.

- It is one file, `cvb_<hash>.dat`, under `$CONV_TMP`, mode `0600`.
- It is **encrypted**. The key for it is the token: 128 random bits that exist
  only in the user's page. The file name is the SHA-256 hash of the token, so
  the name does not give the token away. Someone who gets hold of the file (a
  backup, a snapshot) cannot open it without the token.
- It **expires** after `$CONV_BUNDLE_TTL` (default 600 seconds). After that the
  server refuses the token and deletes the file. The title bar of the page
  counts the time down. **Discard now** deletes it earlier.
- Until it expires it can be used more than once, so that every download
  button of the page works.
- It is encrypted, not signed. The server reads it only when the file belongs
  to the web server user and nobody else can write it.
- Its content is JSON text (it needs `JSON::PP`, part of Perl). Reading it
  yields plain strings and nothing else, whatever the file holds. A bundle
  that a release before 1.4.11 wrote is not read: its download says that it
  has expired, and the page has to be produced again.

A PDF report is stored the same way. It holds the decode result, never a key.

### Cleanup

- Every temp file is deleted by the step that created it.
- A request that ends in the middle of a step (an error, an abort) removes
  the temp files it created as it ends: under plain CGI when the process
  exits, under mod_perl when the worker has finished the request. Should a
  mod_perl worker miss that, it removes its own leftovers at the start of its
  next request. Bundles are not touched by this.
- If the process itself is killed (a crashed worker, a limit or timeout of
  the web server that ends it), nothing of that runs and a file can be left
  behind. For that case the tool looks at the start of **every** request for
  temp files older than `$CONV_TMP_TTL` (300 seconds) and bundles older than
  `$CONV_BUNDLE_TTL` and deletes them.
- On a server that gets no request at all, a leftover stays until the next
  request. A timer job closes that gap, see below.

### What the tool cannot protect against

- **root and the web server user.** Both can read the memory of the web
  process and every file under `$CONV_TMP` while it exists. That includes any
  other application that runs as the same web server user.
- **Memory is not wiped.** Perl does not clear memory after use. Under
  mod_perl a worker process serves many requests, and bytes of a key can stay
  in its memory until they are overwritten or the worker ends. Under plain CGI
  the process ends with the request.
- **Swap and core dumps** can write memory to disk.
- **Deleted is not erased.** Deleting a file frees its blocks; it does not
  overwrite them.
- **No separation between users.** There are no accounts. A download belongs
  to whoever holds the token while it is valid.
- **The path to the server.** A TLS-inspecting proxy between the user and the
  server sees the key.

A key that must never leave its owner's machine does not belong in a web form,
this one included. For such keys use `openssl` locally.

### Recommended setup

- **Restrict access.** Allow only the networks or users that should reach the
  tool (`Require ip ...`, or authentication in the web server; see *Who may
  reach the tool* under *Installation*).
- **Do not share the web server user** with applications you trust less.
- **Put `$CONV_TMP` on a RAM-backed file system**, so that key temp files never
  reach a disk. Linux example for `/etc/fstab` (use your web server user; 256
  MB leaves ample room for the default limits):

  ```
  tmpfs /www/certcache/tmp tmpfs rw,nosuid,nodev,noexec,mode=0700,uid=wwwrun,gid=www,size=256m 0 0
  ```

- **Encrypt swap** or run without swap.
- **Keep core dumps off** for the web server: no `CoreDumpDirectory` in the
  Apache configuration, `fs.suid_dumpable = 0`, and `LimitCORE=0` in the
  systemd unit.
- **Under mod_perl, recycle the workers**, for example
  `MaxConnectionsPerChild 500`, so that no worker keeps old memory for days.
- **Remove leftovers on an idle server** with a timer job, for example every
  15 minutes: `find /www/certcache/tmp -type f -mmin +15 -delete`.
- **No TLS inspection** on the way to this server.

---

## Security notes


- **Output escaping.** Every value taken from a certificate (DN, SAN, CN,
  extension URLs/OIDs, CRL serials, error text, …) is HTML-escaped before it is
  written to the page, and Mermaid node labels are additionally stripped to a
  safe character set, so a hostile certificate cannot inject script into the
  decoded output.
- **Response headers.** Beyond the app's own per-response CSP/HSTS, the sample
  Apache vhosts and the container vhost set `X-Content-Type-Options`,
  `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy` and
  `X-Frame-Options` via `Header always set`, so the static assets and error
  responses are covered too, and offer forward-secret AEAD cipher suites only.
  The CSP includes `form-action 'self'`. The rendered help pages self-host the
  IBM Plex fonts (no third-party font request).
- **Length limits.** Names are held to the limits of their standards before any
  work is done on them: host names 253 characters / 63 per label (RFC 1035,
  RFC 1123), e-mail addresses 64-character local part / 254 overall (RFC 5321),
  the common name 64 (X.520 `ub-common-name`, RFC 5280 App. A), SSH
  identification string 255 bytes and packet 35000 bytes (RFC 4253), SSH
  algorithm names 64 printable characters (RFC 4251). The host-name field takes
  at most 32 names (4096 bytes). A decoded certificate is linted against the
  same bounds (serial number over 20 octets, CN over 64, `dNSName` outside the
  DNS limits) — as a warning, it is still decoded.
- **Live-server output is not trusted.** The served chain is read only from the
  `Certificate chain` section of a handshake made without stapling or tracing;
  PEM armour must start a line; session fields are line-anchored. A stapled OCSP
  response is displayed but, its signature being unverified, cannot make a
  certificate read "not revoked".
- **Response headers.** HTML pages are served with a `Content-Security-Policy`
  (`default-src 'self'`; scripts only from `'self'` or a fresh per-request
  nonce; `object-src 'none'`; `frame-ancestors 'self'`), plus
  `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN` and
  `Referrer-Policy: no-referrer`; downloads and error pages are served `nosniff`
  with `Content-Disposition: attachment` and a non-HTML content type, so
  uploaded bytes are never rendered inline. Mermaid runs with
  `securityLevel: 'strict'` and `htmlLabels: false`. The keystore list
  (*List entries*) is answered as `application/json` (ASCII only, markup
  characters escaped, `nosniff`, `no-store`) or, without JavaScript, as a
  page for the frame under the form with `default-src 'none'; style-src
  'self'`, so it can run no script at all.
- **No shell / no secrets on the command line.** `openssl` is the only
  program the tool runs for key files. It is
  started with `fork` and `exec` and an argument list (never a shell), with a
  time limit (`$EXEC_TIMEOUT`), and passphrases are passed
  through short-lived `0600` files (`-pass* file:…`), never via the environment
  or `argv`. Private keys are processed only over HTTPS and only their public
  parameters are shown. Conversion key material is never placed in the page:
  when "Allow conversion" is on, the key/cert/chain are stored in a `0600`
  server-side bundle under `$CONV_TMP`, keyed by an unguessable token, and the
  download form carries only that token (the bundle expires after
  `$CONV_BUNDLE_TTL`). The whole path of a key through the tool, and what the
  tool cannot protect against, is described in *Private key handling*.
- **Revocation fetches (SSRF).** When CRL or OCSP checking is enabled, the
  CRL/OCSP URLs come from the submitted certificate and are fetched
  server-side. Each URL is validated before use: `http`/`https` only, no
  embedded credentials, and the target is rejected when it is, or resolves
  to, a loopback, link-local, multicast or reserved address. Private addresses
  (RFC 1918, CGNAT, unique-local) are limited only when `LOCAL_NETWORK` is set:
  then the list must cover the target. Redirects are not auto-followed; each hop
  is re-validated. Fetches are size-capped (`$CRL_MAX`), time-limited
  (`$CRL_TIMEOUT`) and routed per `PROXY` + `LOCAL_NETWORK`.
  On the direct route the connection goes to the address that was checked, not
  to whatever the name resolves to a moment later: an `http` URL is rewritten to
  the address (the name travels in the `Host` header), an `https` URL keeps its
  name and the socket is pinned to the address, with the name still sent as SNI
  and the certificate still checked against the name. Through the proxy nothing
  is pinned; the proxy resolves the name and is the egress control.
  Keep CRL/OCSP opt-in and the proxy restrictive on an untrusted network, and
  set `LOCAL_NETWORK` on an installation that is open to the Internet: without
  it, a submitted certificate can name an internal host, and the tool contacts it.
  The page shows the outcome (such as the HTTP status), never the content.
- **Requests that start an action must come from the tool's own pages.**
  Lookups (CRL, OCSP, AIA), the CA cache update, the live server check, the SSH
  cipher test and the CSR e-mail run only for a same-origin form POST:
  `Sec-Fetch-Site: same-origin`, or an `Origin` (failing that a `Referer`) that
  names this host. A POST from another site is still decoded, without these
  actions. So is a POST with none of the three headers, which no browser
  sends; `$ALLOW_HEADERLESS_POST = 1` restores the old behaviour for scripts
  that cannot send an `Origin` header.
- **A failed check or lookup says what happened.** A check that did not run
  is never shown as a negative result: "signature does NOT verify" appears
  only for a signature that was checked and is wrong; when OpenSSL failed,
  ran into the time limit, or the algorithm is not supported, the chain view
  says "signature NOT CHECKED" with the reason, and an OCSP response is
  *unchecked*, not *unauthorized*. A lookup that failed names its host and
  the cause: "CRL not checked - crl.acme.com: the host name could not be
  resolved", "connection refused", "timed out", "HTTP 404 Not Found", "the
  proxy refused the connection", or that the time budget of the request was
  used up. An issuer certificate that could not be fetched (AIA) gets a line
  on the page, "Issuer not fetched (AIA) for #1 www.acme.com - aia.acme.com:
  timed out", and the same in the chain status. Causes are fixed phrases;
  text sent by a server is reduced to plain characters and never shown as
  markup, and a resolved address is not shown.
- **A keystore costs one key derivation.** The store password is checked
  before any key is touched, so a wrong one is answered at once. The import
  opens the one key that was asked for. *List entries* works within a fixed
  budget (see *Java KeyStore import*). A keystore with thousands of key
  entries, each stating the highest allowed iteration count, therefore costs
  seconds, not hours.
- **Time and cost limits for key files.** No `openssl` process
  runs longer than `$EXEC_TIMEOUT` (default 30 s; a CRL 180 s, key generation
  and the DH parameter check 60 s); it is stopped and the page says so. A
  PKCS#12 that timed out is not handed to the in-process reader. Before any
  password-protected key is opened, the work it asks for is read from the file
  and checked: more than 2,000,000 iterations (PBKDF2, PBES1, the PKCS#12
  schemes and the PKCS#12 integrity check), scrypt above N = 2^20, r = 32 or
  p = 16, a JCEKS key above 5,000,000 iterations, an encrypted OpenSSH key
  above 512 bcrypt rounds (`ssh-keygen` writes 16 or 24), or a PuTTY v3 key above
  256 MiB, 256 passes, 16 threads or 8 GiB in all (memory times passes) is
  refused. The page then says what happened (the passphrase was not tried, the
  file is unchanged), what the number means and what common tools write, and
  how to get a file the tool opens, with the command for it. Files written by
  common tools are far below these limits: OpenSSL writes 2,048 iterations,
  Java 10,000 (older releases up to 100,000), GnuTLS and NSS / Firefox 600,000,
  and Windows does not import a PKCS#12 above 600,000. Only a file whose count
  was raised by hand can be refused; its owner re-encrypts it with a lower
  count, for example `openssl pkcs8 -topk8 -in key.pem -iter 600000 -out
  key2.pem`. What the check cannot see is a count inside an encrypted part of
  a PKCS#12; there the time limit of the `openssl` process applies.
- **Online check target (SSRF).** The opt-in online certificate check
  (`$ENABLE_ONLINE_CHECK`) connects to a user-supplied `host:port`, so the same
  address guard applies: loopback, link-local, multicast and reserved targets
  are **always** refused. A private (RFC 1918 / CGNAT / ULA) target is allowed
  while `LOCAL_NETWORK` is empty; once it is set, the list must cover the target.
  The admin's list is the single gate for internal access, so there is no
  per-request "allow internal" checkbox. For a direct connection the host name is
  resolved and **every** returned address is range-checked before connecting (a mixed result with any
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
  size is bounded by `$MAX_POST`, the number of PEM blocks, SSH keys, SSH
  certificates and embedded CMS certificates per request by `$MAX_BLOCKS`,
  OpenPGP keys by
  `$PGP_MAX_KEY_COUNT` (OpenPGP signatures and JWTs by 20), CRLs by `$CRL_MAX`, and the CA cache by `$CA_CACHE_MAX`. The
  text splitters make one forward pass over the input, so a request of the
  maximum size made of BEGIN lines or blank lines costs about a second
  (`t/112-input-scaling.t`). Keep
  `$CA_CACHE`, `$CRL_CACHE` and `$CONV_TMP` on private, web-user-owned
  directories (`0700`) and run the CGI with least filesystem privilege.
- **The primer and the directories of the web user.** `prime_trust.pl` runs as
  root and works in `$CA_CACHE` and `$CRL_CACHE`, which belong to the web user,
  so it takes nothing from there on trust. It writes through a new file of an
  unpredictable name that is moved into place, and opens for reading only what
  is a regular file: a link is not followed and a named pipe does not hold up
  the nightly job. The CRL index is a Storable file, and reading one runs code
  of whatever class the file names, so root never reads it: whether an index is
  still fresh is decided by a child process that has given up root for good.
  With CRL priming on, the addresses come from the certificates in the cache
  and from the manifest the web tool keeps, that is from uploads. They pass an
  address guard: loopback, link-local and reserved addresses are never
  fetched; internal (private) addresses are limited only where `LOCAL_NETWORK`
  or `--proxy-exclude` is set, and then to the hosts it covers and to
  addresses from certificates of a trusted CA, which the web tool marks in the
  manifest; the ranges in `PRIVATE_NETWORK` are limited always. The connection is
  pinned to the address that was judged, and each redirect is judged again. `PRIME_CRL_URLS` is your own list and is fetched
  as it is. *CRL priming* under *Priming the trust stores and CA cache* has
  the rule, and what to set on an installation that is open to the Internet.
- **Trust anchors vs. the completion cache.** `$CA_CACHE` is web-writable by
  design (the app auto-harvests every uploaded CA into it) and is **completion
  only**: its entries never decide trust. `$CUSTOMER_TRUSTED_CA_DIR` is the
  opposite: its roots **are** trust anchors, so it must be **admin-owned and
  read-only to the web user**, directory `0755 root`, files `0644 root`, and
  placed **outside** `$CA_CACHE`. If it were web-writable, the web process (or
  anything running as the web user) could drop in a root and have it trusted, a
  MITM foothold. The tool enforces this for all trust stores: a store whose
  directory or files the web server user can write is not used, and every page
  says so (see *Runtime directories*). The tool only needs **read** access to
  it; it never writes there. Populate it by hand, `cp` the root's PEM in to
  trust it, remove the file to untrust it.
- **Container hardening — what is applied, and what is not.** The shipped Quadlet
  unit runs the image **rootless** (a user-namespace Podman service), with
  `NoNewPrivileges`, a dropped capability set, a **read-only root filesystem**
  (`ReadOnly=true`, state on the cache volume), and a base image **pinned to a
  digest** at build time. Two findings from the external container audit (the
  "S8" group) are **intentionally not applied**, as a deliberate trade-off for an
  already-rootless internal deployment, not an oversight:
  - **A non-root `USER` inside the image.** Under a rootless Quadlet the container
    process already maps to an unprivileged host UID, so the in-image user is not
    a privilege boundary here; `httpd` still needs to bind and hand off workers in
    the usual way. Adding an in-image `USER` would complicate the Apache start-up
    for no real gain on this deployment. (On a *rootful* host it would matter —
    revisit it there.)
  - **A multi-stage build that drops the compiler/toolchain from the final
    image.** OpenSSL is compiled in an earlier stage, but the toolchain is not
    stripped from the runtime image. With a read-only root FS and no package
    manager reachable at runtime, the leftover toolchain is **not an escalation
    path**; removing it mainly quiets image-scanner inventory noise. It is a
    size/cosmetic improvement, not a security fix, so it is deferred.

  Neither item changes the request-time security posture above. See
  CONTAINER.install.md for the unit, the read-only-FS probe (§11.1) and the
  base-image pinning.

---

## Upgrading


### From 1.0.1 to 1.0.3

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
sudo perl prime_trust.pl --run --config /etc/decode_cer.cfg
# --run performs the work; a bare `prime_trust.pl` just prints help, and
# --dry-run fetches + verifies but writes nothing (a safe preview).
# Paths come from the config; override explicitly only if you must:
#   --trust-dir=/www/certcache/trusted-ca.d --dir=/www/certcache/cache
# prime_trust.pl writes each cache file as the web user itself, so no recursive
# chown is needed afterwards; just ensure the cache dir is web-owned once.
```

**Behavioural changes to be aware of (no config needed):**

- **OCSP** now reports **unknown** (not "good") when the responder's signature
  can't be verified or the response is stale/replayed.
- A Java keystore whose key **alias starts with `-`** is refused for extraction
  (it was an option-injection vector); normal aliases are unaffected. (Up to
  1.4.9 only. Since 1.4.10 the tool starts no `keytool`, and any alias can be
  extracted.)
- The per-request trust cache is cleared each request under mod_perl, so a
  replaced anchor takes effect immediately.

The remaining audit fixes (CRL authentication, trust-chain CA checks, SSRF, CSRF
and temp-file hardening) ship in the same 1.0.3 line and need no configuration.

### From 1.0.3 / 1.0.4 to 1.0.5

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

### From 1.0.5 to 1.2.3

A **drop-in** upgrade — no data or trust-store migration. Replace the scripts
(or pull the new container image) and you are current. (On 1.0.3 / 1.0.4, do the
*"Upgrading … to 1.0.5"* steps above first.) Everything added since 1.0.5 is
additive, and every network-touching feature is **off by default** — switch on
only what you need:

| Feature | Turn on with | Also needs |
| --- | --- | --- |
| **Email a CSR** | `ALLOW_CSR_MAIL=1` + the `SMTP_*` keys (+ `SPOOL_DIR`) | `Crypt::PKCS10`; for TLS `IO::Socket::SSL` + `Net::SSLeay` (+ `Net::SMTP` 3.00 for `ssl`). Keep it behind a network ACL |
| **AIA caIssuers fetch** | `ENABLE_AIA_FETCH=1` | `LWP::UserAgent` (the same stack as CRL/OCSP); outbound via the proxy |
| **TLS protocol/cipher scan** | the per-check checkbox | nothing; to probe SSLv3, an OpenSSL built with `enable-ssl3` (the container image already is) and optionally `TLS_ENUM_OPENSSL_CONF` |

Always-on additions need no action: the **CMS / PKCS#7** tile, five more decoded
v3 extensions, the **AIA** block in the decode, **RFC 5280 path validation** in
the trust check (adds a **REJECTED** verdict), the **"Open in decoder"** button,
and the upload-size limit shown and enforced client-side.

Two small operational notes:

- **Upload limit.** The forms now enforce `MAX_POST` client-side; make sure
  Apache's `LimitRequestBody` is **≥ `MAX_POST`** so a legitimate upload is not
  cut off at the server before the tool sees it. The container config and its
  styled `ErrorDocument 413` already match.
- **Favicon.** It is now an inline `data:` URI, so `css/decode_cer.svg` is no
  longer served — you can delete it from the docroot. `decode_cer.svg` stays in
  the package only as the e-mail logo master.

If you deploy the container, just pull the new image: it rebuilds OpenSSL with
SSLv3 support, lays out `SPOOL_DIR`, and ships the updated Apache config.

### From 1.2.3 to 1.2.4

A **drop-in** hardening upgrade (fixes for an external security audit) — no data
or trust-store migration, and no new tools. Replace the scripts (or pull the new
container image). Everything below is **optional and backward-compatible**: the
defaults preserve 1.2.3 behaviour, so an upgrade needs no config change.

**New: a sender-domain allow-list for the CSR e-mail composer.** When
`ALLOW_CSR_MAIL=1`, you can now constrain who the composer can mail — most
usefully, pin the **From:** domain so a user can only type the local part:

| Key | Default | Effect |
| --- | --- | --- |
| `CSR_MAIL_SENDER_DOMAINS` | `''` | Comma-separated list of allowed **From:** domains. When set, the compose form drops the free-form From field and instead shows a **local-part input + a domain picker** limited to this list; the server rebuilds `From` as `localpart@domain`, so the sender domain can never be an arbitrary or spoofed one. Empty = the old free-form From (unchanged). |
| `CSR_MAIL_RECIPIENTS` | `''` | Comma-separated recipient allow-list: fixed addresses (`pki@acme.com`) and/or domains (`acme.com` or `@acme.com`). When set, every **To:** recipient must match an entry. Empty = unrestricted (unchanged). |
| `CSR_MAIL_MAX_RCPT` | `5` | Maximum **To:** recipients per message. |
| `CSR_MAIL_TOKEN_TTL` | `3600` | Seconds a preview's single-use send token stays valid. |

Example (two sender domains, recipients limited to the PKI team):

```
CSR_MAIL_SENDER_DOMAINS = acme.com, acme.de
CSR_MAIL_RECIPIENTS     = pki@acme.com, ca@acme.com
CSR_MAIL_MAX_RCPT       = 3
```

**Behavioural change to be aware of (only with the mail feature on).** A send now
requires a **same-origin POST** and a **single-use token** that the preview
issues and binds to the message fields. In practice the normal *compose → preview
→ confirm* flow is unchanged; what stops working is sending without previewing,
replaying a send, or posting a send cross-site — the composer is no longer usable
as an open relay. If you had automation that POSTed straight to the send step, it
must now go through the preview to obtain a token.

**Other new optional knobs (safe defaults, no action needed):** a per-request
outbound wall-clock budget `REQ_BUDGET` (60 s, since 1.4.0 90 s), and AIA caps `AIA_MAX_URLS` (3)
and `AIA_MAX_FETCHES` (10). The CRL, OCSP and AIA fetches now also require a
same-origin POST, like the online check already did.

**One trust-verdict change.** A certificate is now treated as a CA only when
`basicConstraints` asserts **cA:TRUE** (a `keyCertSign` KeyUsage alone no longer
qualifies), matching OpenSSL. A **mis-issued internal CA** that set `keyCertSign`
but forgot `cA:TRUE` will now read as UNTRUSTED/REJECTED instead of TRUSTED — that
is the corrected behaviour, but re-issue such a CA with `cA:TRUE` if you relied on
it. Well-formed CAs are unaffected.

If you deploy the container, pull the new image; the Quadlet units gain
`NoNewPrivileges` and a capability drop, and the build now verifies the OpenSSL
source checksum.

---

### From 1.2.4 to 1.2.5

A **drop-in** upgrade — no application config change. Native installs are
unaffected. For the **container**, the shipped Quadlet unit now runs with a
read-only root filesystem by default (`ReadOnly=true`); all state stays on the
cache volume, but Apache logs become ephemeral — use `podman logs decode_cer`.
Set `ReadOnly=false` to opt out. `make container` now pins the base image to a
digest automatically. See CONTAINER.install.md 11.1.

### From 1.2.5 to 1.2.6

A **drop-in** upgrade — no config change. The live-server check's "Disable proxy"
checkbox becomes a 3-way **Proxy** choice (Auto / Force direct / Force proxy); the
old `p_no_proxy=1` still maps to Force direct. Revocation (CRL/AIA) fetches gain
an automatic proxy↔direct fallback on a connection failure. Replace the scripts
(or pull the new container image); native and container behaviour is otherwise
unchanged.

### From 1.2.6 to 1.2.7

A **drop-in** upgrade — no config change. The OCSP responder fetch gains the same
automatic proxy↔direct fallback that CRL and AIA got in 1.2.6, so a split-horizon
OCSP responder now resolves without a manual proxy switch; it applies to every
decode path (paste, file, PKCS#12, online check). Replace the scripts (or pull the
new container image); native and container behaviour is otherwise unchanged. The
*Security notes* section now also documents the container-audit items left
intentionally unapplied (non-root in-image `USER`, toolchain-stripping build) and
why.

### From 1.2.7 to 1.2.8

A **drop-in** upgrade — no config change. Adds a **JWK / JWKS** tile (a JSON Web
Key viewer: key type/size, `kid`, RFC 7638 thumbprint, and any embedded `x5c`
chain decoded and trust-checked). The tile appears automatically when `JSON::PP`
is present (core Perl since 5.14); if it is missing the tile stays hidden and the
rest of the tool is unaffected. Pasting a JWK into the main decoder now points to
the new tile, and an OpenSSH key paste gets a tailored "not X.509" hint. Replace
the scripts (or pull the new container image); nothing else changes.

### From 1.2.8 to 1.3.0

**Read this one before upgrading** — it can change a trust verdict. The RFC 5280
path check gains three steps shown in the Path-validation panel: unknown
critical-extension handling, Extended Key Usage nesting, and certificate-policy
continuity (display only). **`ENFORCE_EKU` defaults to `1`**, so a chain whose
leaf is left with **no** usable EKU purpose (every purpose it asserts forbidden by
a CA above it) now reports **REJECTED** where it previously read TRUSTED; set
`ENFORCE_EKU = 0` to keep that a caution. A leaf that keeps a usable purpose
(e.g. `serverAuth`) while carrying an extra one its issuer does not list is a
**caution**, not a reject — it stays TRUSTED.
Unknown critical extensions are a **caution** by default (`STRICT_CRITICAL_EXT =
0`). Both switches are documented in `decode_cer.cfg.sample`. Replace the scripts
(or pull the new container image); nothing else changes.

### From 1.3.0 to 1.4.7

Replace the scripts and `decode_cer.css` (or pull the new container image). The
config keys added in these versions all have working defaults, so an existing
config keeps running; `decode_cer.cfg.sample` documents them. What an existing
installation notices:

- **`prime_trust.pl` needs `--run`** (since 1.4.2). A bare call prints the help
  and changes nothing. Change a hand-written cron line to
  `prime_trust.pl --run`; the container passes it by itself.
- **SSH Key-tools and SSH Cert-tools** (1.4.5, 1.4.6) are on by default and
  show on any HTTPS installation with CryptX. `ENABLE_SSH_KEY = 0` hides both.
- **SSH cipher test** (1.4.6) is off by default (`SSH_AUDIT_ENABLE`). If you
  switch it on, give `SSH_AUDIT_DB` a root-owned place and refresh the table
  from cron with `tools/gen_ssh_audit_db.pl --run` (see *Refreshing the SSH
  ratings table*).
- **Cipher-suite rating and remembered form options** (1.4.0) are on by default
  (`RATE_CIPHERS`, `PERSIST_FORM_STATE`); set either to `0` to switch it off.
- **SCT verification** (1.3.1) is on by default (`VERIFY_SCT`) and uses the CT
  log list the primer fetches; the next primer run brings it.

### From 1.4.7 to 1.4.8

No config key was added or changed. Replace the scripts and `decode_cer.css` (or
pull the new container image). Two points touch an existing setup:

- **CSR e-mail** (`ALLOW_CSR_MAIL = 1` only). With `CSR_MAIL_RECIPIENTS` set and
  `CSR_MAIL_SENDER_DOMAINS` empty, the From address must now itself be an allowed
  recipient, because it always receives a copy. If your requesters use their own
  addresses, set `CSR_MAIL_SENDER_DOMAINS` to your mail domain(s).
- **Apache vhost.** The sample vhosts (`certtool.conf-sample-apache-2.2.x` /
  `-2.4.x`) and the container vhost now offer forward-secret AEAD suites only
  and set the security headers with `Header always set`; the 2.4 sample and the
  container vhost also disable session tickets.
  An installed vhost is not touched by an upgrade; compare it with the new sample
  and take over what fits your clients.

The service-identity result changed without a switch: a certificate that carries
the host name only in the Common Name (no SAN) now reads *does NOT match*.

### From 1.4.8 to 1.4.9

Replace the scripts and `decode_cer.css` (or pull the new container image). Two
config keys for new tiles were added, both on by default: **`ENABLE_OPENPGP`** shows the new
**OpenPGP Key-tools** tile and **`ENABLE_JWT`** the new **JWT / JWS**
tile. They need CryptX (and JSON::PP for JWT), which the SSH and JWK tools
already use; nothing has to be set to get them. Add `ENABLE_OPENPGP = 0` or
`ENABLE_JWT = 0` to your config only if you want a tile hidden. A third new key,
**`PGP_MAX_KEY_COUNT`** (default `50`, range 1 to 250), sets how many OpenPGP
keys one request may hold; it is optional as well. The Decode box
reads the new block types (public keys, TRUSTED CERTIFICATE, DH / EC parameters,
OCSP responses) without any setting.

### From 1.4.9 to 1.4.10

Replace the scripts and `decode_cer.css` (or pull the new container image). No
config key has to be set. The points below can show on an existing
installation; the first two need an action on a native install.

**Native install: run `prime_trust.pl --run` once as root.** Up to 1.4.9 the
primer gave the files in `trusted-ca.d` to the web user when `WEB_USER` (or
`--owner`) was set, although the directory is root-owned. The new primer hands
them back to root and reports it once (`trust-owner ... handed back to root`).
Afterwards `ls -l /www/certcache/trusted-ca.d` must show root as the owner of
every file. The container image is not affected (its config sets no
`WEB_USER`).

**Trust stores the web server user can write are no longer used.** Up to 1.4.9
a `trusted-ca.d` or customer directory that belonged to the web user was only
reported in the error log and still loaded. Now such a store is left out and
every page shows a red banner (`Trust store ... is WEB server writable!`).
After the primer run above the public store is in order. Check the customer
directory yourself: directory `root:root 0755`, files `root:root 0644`. Until
both are in order the trust table lacks the affected stores.

**Scripts that POST to the tool need an `Origin` header.** A POST without
`Sec-Fetch-Site`, `Origin` and `Referer` is still decoded, but no longer gets
lookups (CRL, OCSP, AIA), the live server check, the SSH cipher test or the CSR
e-mail. Browsers are not affected. For a script, add
`Origin: https://<host of the tool>` (curl: `-H 'Origin: https://...'`), or set
`ALLOW_HEADERLESS_POST = 1`.

**Optional: `EXEC_TIMEOUT`** (default `30`, range 5 to 300) limits how long one
`openssl` process may run. Raise it only if ordinary files time
out on a very slow host.

**The reference data mail has a new subject.** `prime_trust.pl` now sends
"[decode_cer] reference data: OK (7 sets)" where it sent "decode_cer reference
data: ...", the same prefix as the SSH rating mail. Adjust a mail rule that
matches the old subject.

**Java is no longer needed.** The tool reads and writes Java keystores itself
and starts no `keytool`. Remove **`KEYTOOL`** and **`JKS_ENGINE`** from your
config; they are ignored if they stay. If nothing else on the host needs it,
the JRE can be uninstalled. Container: the build argument `WITH_JAVA` is gone
and the image no longer contains a JRE, so drop it from your build command.
The helper `jks_probe.pl` (a diagnosis of keytool's output) was removed with
it; delete the installed copy.

### From 1.4.10 to 1.4.11

Replace the scripts and `decode_cer.css` (or pull the new container image,
which now carries OpenSSL 3.5.10). No config key has to be set, with one
exception: `LOCAL_NETWORK` on an installation that is open to the Internet.

**Internal hosts need no entry in `LOCAL_NETWORK` any more.** Up to 1.4.10 an
empty `LOCAL_NETWORK` refused every private address. Now it limits nothing:
lookups and the live server check reach internal hosts. With `LOCAL_NETWORK` set
nothing changes. To keep the old behaviour with an empty list, set
`PRIVATE_NETWORK` to the private ranges (*Forward proxy and the local network*
has the line).

**Reference files the web server user can write are no longer used.** This is
the rule of 1.4.10 for trust stores, now also for the CT log list, the Chrome
distrust list and the Mozilla TLS policy. In `trusted-ca.d` these files are
root's since the primer run of the 1.4.10 update, so a standard installation
has nothing to do. Check only if `CT_LOG_LIST`, `CIPHER_POLICY_FILE` or
`CHROME_DISTRUST` name a file elsewhere: the file and its directory must
belong to root and must not be writable for the web server user. Run
`prime_trust.pl --run` once as root; it hands the first two files back to
root (`ref-owner ...`) and reports a directory it cannot accept. A file that
is not in order is named in a red banner on every page (`Reference file ...
is WEB server writable!`).

**Run `prime_trust.pl --run` once.** The CT log list gets a column with the time a log
was retired. Until then the CT policy of a certificate with an SCT of a retired log can
read *indeterminate*.

**Downloads that are open during the update expire.** A download prepared by
the old release is not read by the new one. Decode or generate again.

**Scripts that fetch a download must use POST.** A token in the address
(`?dl=...&cv_token=...`) is ignored. Browsers are not affected: the tool's own
pages have always sent it in a POST.

**Only with CRL priming (`PRIME_CRL = 1` or `--crl`).**

- *Your own CA:* its CRL is now verified with the certificates of the customer
  store as well. Before, it was dropped as "not verified" unless the CA lay in
  the CA cache.
- *Internal hosts* need no entry anywhere. A CRL the proxy does not deliver is
  fetched from the internal host directly. Only where `LOCAL_NETWORK` (or
  `--proxy-exclude`) is set, a host outside that list is fetched for
  certificates of a trusted CA only (a CA in a trust store, the customer store
  included); any other is listed as `crl-cache: not fetched (refused: ...)`.
- *Loopback, link-local and reserved addresses* are no longer fetched when they
  come from a cached certificate or from the manifest. `PRIME_CRL_URLS` is not
  affected.
- *Container with the systemd timer:* install the new
  `decode_cer-prime.container`; it mounts the customer store.

**Optional: CryptX 0.088 or later for the SSH Key-tools** (0.093 is the
recommended version for all tools, it contains many fixes). With it a
passphrase-protected OpenSSH private key is written in the format of
`ssh-keygen` (bcrypt) and read with its comment. With an older CryptX nothing
changes against 1.4.10: such a key is written in the traditional PEM
encryption, and the page says so. The container image has a current CryptX.

**Optional: `PRIVATE_NETWORK`.** Empty by default, and empty limits nothing.
Set it only to limit access, for example to internal networks that use public
address space.

**Container on a host with SELinux (Rocky, RHEL):** install the new
`decode_cer.container`, `decode_cer-prime.container`,
`decode_cer-ssh-audit.container` and `decode_cer-ctl.sh`. The old units gave the
cache and the configuration to the container that started last, and the old
script passed volume options that Podman does not accept.

### From 1.4.11 to 1.4.12

Replace the scripts (or pull the new container image). No config key has to be
set and no primer run is needed.

**The trust table can read differently, without a switch.** A bundle with a CA
certificate outside its validity dates that no trust store uses (an expired
cross-certificate above the root the browsers end at, the certificate of a CA
from before its renewal) read EXPIRED in every row and NOT VALID. It now reads
TRUSTED where a store has a path within its dates, with a note that names the
certificate, and VALID WITH CAUTIONS.

**A path under a CA with URI or rfc822 name constraints can read REJECTED.**
These constraints are now applied as RFC 5280 defines them (and as OpenSSL
does): a base without a leading period names one host and no longer the hosts
below it, and a URI without a host name is rejected where a URI constraint
applies. dNSName constraints, the common case, are unchanged.

### From 1.4.12 to 1.4.12.1

Replace the scripts and `decode_cer.css` (or pull the new container image). No
config key has to be set and no primer run is needed.

**For ML-DSA, SLH-DSA and ML-KEM** `OPENSSL_BIN` must be OpenSSL 3.5 or later. The
container has it.

### From 1.4.12.1 to 1.4.12.2

Replace the scripts (or pull the new container image). The style sheet is
unchanged, no config key has to be set and no primer run is needed.

**Where `prime_trust.pl --crl` fills the CRL cache:** one run with `--force-crl`
after the update writes the new `<md5>.scope` file beside every primed index at
once. Without that run the files follow as the indexes expire (seven days at
most); until then a primed CRL is used as before.

**Container:** the SSH ratings table is no longer refreshed at every start. It
follows `PRIME_ON_START` like the trust stores: with 0, the default, nothing is
fetched at start and the table of the cache volume is used; set
`PRIME_ON_START=1` in `decode_cer.env` if you want both downloads at start. The
daily and the weekly schedule are unchanged.

**Plain CGI with mod_cgi (prefork):** where the Apache configuration sets no
`Timeout`, its default of 60 seconds is as long as the tool lets one OpenSSL run
take. Set `Timeout 300` as in *Web server limits*, so that a run that reaches
its limit ends in the message of the tool and not in "504 Gateway Timeout".
Both sample vhosts (`certtool.conf-sample-apache-2.2.x`, `-2.4.x`) have the
line now; an installed vhost is not touched by an upgrade. Under mod_perl the
line changes nothing, it only prepares the plain CGI fallback. Nothing to do
with mod_cgid and `CGIDScriptTimeout`, or in the container.

### From 1.4.12.2 to 1.4.12.3

Documents only: two of them have a new name. An installed system needs no
update.

---

## Helper scripts


The package ships a few standalone Perl scripts alongside `decode_cer.mpl`. None
is required at request time; they are for setup, diagnostics and documentation.

| Script | Purpose |
|---|---|
| `prime_trust.pl` | Prime every trust store and the chain-completion CA cache (Mozilla, Chrome + `SCTNotAfter`, Microsoft, Apple). Run from cron. See *Priming the trust stores and CA cache*. |
| `tools/gen_ssh_audit_db.pl` | Build or refresh the ratings table of the SSH cipher test from ssh-audit's algorithm database, with an optional summary mail. Run from cron. See *Refreshing the SSH ratings table*. |
| `render-doc.pl` | Render a Markdown file (`README.md`, `CHANGELOG.md`) to a self-contained HTML page **and** a plain-text version. Core modules only. See *Documentation*. |
| `imageconvert.pl` | Encode an image as a base64 blob for embedding in Perl source (used to inline the mail logo in `prime_trust.pl`). See *Embedding an image*. |
| `diag_cache.pl` | Diagnose why a cached issuer is **not** completing a chain: runs the same lookup/verify logic as `decode_cer.mpl` against the CA cache and a child certificate, and prints each step. Run on the server as the web user. |
| `tools/gen_reference_keystore.pl` | Build the reference keystores of the test suite with Java's `keytool` and write them as one set under `t/data/jks/<set>.fix` (RSA, EC and DSA keys in JKS and JCEKS, two keys under different passwords, secret-key entries, non-ASCII passwords). The only part of the package that needs Java; run by hand on a host with a JDK or JRE: `perl tools/gen_reference_keystore.pl --run` (`--keytool PATH`, `--set NAME`). One set per Java, named after it (`openjdk21`, `ibm8`); add a new file to `MANIFEST`. The tool and its tests need no Java. |
| `crl_proxy_test.pl` | Fetch a CRL through the forward proxy and optionally parse it / check one serial, independently of the web app. See *Testing the proxy / CRL path*. |

Each script prints its usage with `--help`. `prime_trust.pl`,
`gen_ssh_audit_db.pl` and `gen_reference_keystore.pl` do the same when started
without `--run`, so a bare call changes nothing.

### Embedding an image (`imageconvert.pl`)


`imageconvert.pl` encodes any image (or binary file) as a Base64 blob wrapped in
a ready-to-paste Perl snippet, so it can be embedded directly in a script with
no external asset. It is how the lock logo is baked into `prime_trust.pl` for the
e-mail header (`cid:ctblogo`), where a separate image file would be awkward to
ship with a cron job.

```
imageconvert.pl <input-image> <output-file> <var-name>
```

The invocation as a syntax (railroad) diagram:

```railroad
imageconvert
Three positional arguments; `output-file` may be `-` for stdout. `--help` and `--version` print and exit.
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

## Documentation


`render-doc.pl` renders this `README.md` into a styled, self-contained HTML
page plus a plain-text version. It is written in Perl and uses only core
modules (`Text::Wrap`), so it runs anywhere the tool itself does, no Python
required.

```sh
perl render-doc.pl --brand=decode_cer --served-in=help README.md   # also: CHANGELOG.md
```

or simply `make doc`. The `README.html` and the plain-text `README` shipped
in this package were both generated that way (the renderer always writes an
ASCII text version alongside the HTML, named after the input with the `.md`
suffix stripped). `--version` sets the version shown in the page and
`--brand` the name shown in the sidebar and footer; both keep the renderer
standalone (it does not look for any other project file). `--served-in=help`
says that the page is served from `help/`: this file links the A3 diagrams as
`help/...`, which is right here and on the repository page, and the renderer
drops the prefix for the HTML page that lies beside them. `make doc` passes
it.

**Printable documents (`print-docs/`).** Every document of the package is also
there as an A4 PDF with title page, table of contents and page numbers. They are
made for a release, and the title page names its version. `make doc` does not
write them, so between two releases they can be older than the Markdown files.

**Internals (`DEVELOPER.md`).** The architecture of `decode_cer.mpl` for
contributors (execution model, naming conventions, the DER-centric data model,
the subsystems, the test harness, and how to add a check, a field or a tool) is
documented separately in [`DEVELOPER.md`](DEVELOPER.md). Read that before
changing the source.

---

## Glossary


Abbreviations used across this tool and its output, plus the wider PKI, TLS, SSH
and web-security terms that help place them in context. Grouped alphabetically.

### A

- **ACME** — Automatic Certificate Management Environment. The protocol (RFC 8555)
  that automates certificate issuance and renewal, popularised by Let's Encrypt.
- **AEAD** — Authenticated Encryption with Associated Data. A cipher that
  encrypts the data and protects it against changes in one step (AES-GCM,
  ChaCha20-Poly1305), so no separate MAC is used.
- **AES** — Advanced Encryption Standard. The symmetric block cipher behind most
  TLS and SSH record encryption; seen in suite names as `AES-GCM` (AEAD) or the
  older `AES-CBC` / `AES-CTR` modes.
- **AIA** — Authority Information Access. A certificate extension (RFC 5280) that
  tells a verifier where to find online information about the issuing CA — chiefly
  the *CA Issuers* URL (used to fetch a missing intermediate) and the *OCSP*
  responder URL.
- **AKI** — Authority Key Identifier. Identifies the public key of the CA that
  signed this certificate; pairs with the SKI to link a certificate to its issuer.
- **ASCII armour** — The text form of OpenPGP data: the binary packets in base64
  between `-----BEGIN PGP ...-----` and `-----END PGP ...-----` lines, optionally
  with header lines and a CRC-24 checksum line (RFC 9580).
- **ASN.1** — Abstract Syntax Notation One. The structure-definition language
  X.509 is written in; DER is one way to encode it.

### B

- **Back-signature** — In OpenPGP, the primary-key binding signature (type 0x19)
  that a signing subkey makes over its primary key. It proves that the holder of
  the subkey agreed to the binding, so nobody can attach another person's signing
  key to their own key.
- **BasicConstraints (`cA`)** — The extension that marks whether a certificate may
  act as a CA (`cA:TRUE`) and, via `pathLenConstraint`, how many CAs may sit below
  it in a path.

- **Bearer token** — A token that grants access to whoever presents it, such as a
  JWT sent in an `Authorization: Bearer` header. A leaked one can be used by
  anyone until it expires.
- **BER** — Basic Encoding Rules. The looser superset of DER; the CMS decoder
  normalises BER input to DER before it parses the message.
- **BSI TR-02102** — Technical guideline of the German Federal Office for
  Information Security (BSI) on cryptographic mechanisms and key lengths. Part 2
  covers TLS, part 4 SSH; both name, for each mechanism, the year up to which it
  is recommended.

### C

- **CA** — Certificate Authority. An entity that issues and signs certificates; a
  trust anchor is usually a self-signed root CA.
- **CAA** — Certification Authority Authorization. A DNS record naming which CAs
  may issue certificates for a domain.
- **CA/B Forum** — CA/Browser Forum. The body whose Baseline Requirements govern
  publicly trusted certificates.
- **CCADB** — Common CA Database. The shared database of the root programs of Apple,
  Google Chrome, Microsoft and Mozilla, in which the CAs disclose their certificates.
- **Claim** — A name / value pair in the payload of a JWT, such as `iss` (issuer),
  `sub` (subject), `aud` (audience) or `exp` (expiry time). RFC 7519 registers the
  common ones; the JWT / JWS tile explains them and reads the times against the
  clock.
- **Cleartext signature** — An OpenPGP signed message that keeps its text readable
  (`-----BEGIN PGP SIGNED MESSAGE-----`), as in `SHA256SUMS.asc` files. The
  signature covers the text with trailing spaces removed and CR LF line endings.
- **CMS** — Cryptographic Message Syntax. The IETF successor to PKCS#7 for signed
  and enveloped data.
- **CN** — Common Name. The subject's primary name field (for TLS historically the
  hostname, now carried in the SAN).
- **CNSA 2.0** — Commercial National Security Algorithm Suite 2.0. The
  algorithms the NSA requires for US national security systems: ML-KEM-1024,
  ML-DSA-87, AES-256 and SHA-384 or SHA-512. CNSA 1.0 is the classical suite
  before it (P-384, RSA with 3072 bits), accepted as an interim step.
- **Composite** — A key or signature made of a quantum-safe and a classical
  algorithm that counts as one, such as ML-DSA-65 with ECDSA (RFC 10073). This
  tool shows its name and does not check it.
- **CRL** — Certificate Revocation List. A CA-signed, periodically published list
  of revoked certificate serial numbers. Its location is the *CRL distribution
  point* (CRL DP).
- **CSR** — Certificate Signing Request (PKCS#10). A signed request carrying a
  public key and subject, submitted to a CA to obtain a certificate.
- **CT** — Certificate Transparency. Public append-only logs of issued
  certificates; see SCT.
- **Cyber Centre** — Canadian Centre for Cyber Security. Its guidance
  ITSP.40.062 covers TLS, IPsec, SSH and S/MIME.

### D

- **DER** — Distinguished Encoding Rules. The binary encoding of an X.509
  structure; PEM is its base64 wrapping.
- **Detached signature** — A signature kept in a file of its own (`file.asc` /
  `file.sig`), apart from the file it signs. Verifying it needs the signature, the
  file and the signer's public key.
- **DH / DHE** — Diffie-Hellman key agreement over a prime-number group, described
  by DH parameters (prime p and generator g); DHE is its ephemeral use in TLS. The
  named groups of RFC 7919 (ffdhe2048 and larger) are the safe choice; groups
  below 2048 bits are within reach of precomputation (Logjam).
- **DN** — Distinguished Name. The ordered set of RDNs naming a subject or issuer
  (e.g. `CN=…, O=…, C=…`).
- **DSA** — Digital Signature Algorithm. The legacy DSS signature algorithm;
  retired for TLS but still met in old SSH host keys.
- **DV / OV / EV** — Domain-, Organization- and Extended-Validation: the three
  assurance levels, by how thoroughly the CA verifies the subject.

### E

- **ECDH** — Elliptic Curve Diffie–Hellman. The key-agreement step TLS and SSH
  use to derive a shared session secret (ephemeral form: ECDHE).
- **ECDSA / EdDSA** — Elliptic Curve, and Edwards-curve, Digital Signature
  Algorithms — the two elliptic-curve signature families (alongside RSA).
- **Ed25519 / Ed448** — The two Edwards curves used by EdDSA (see *ECDSA / EdDSA*).
  Ed25519 is common for SSH keys; NIST deprecated it on 2026-12-30 and disallows it
  after 2027. OpenSSH has no Ed448, and public TLS certificates may use neither.
- **EKU** — Extended Key Usage. Restricts the purposes a certificate may serve
  (e.g. TLS server or client authentication).

- **ElGamal** — A public-key algorithm based on discrete logarithms, used in
  OpenPGP for encryption subkeys, typically paired with a DSA primary key in older
  GnuPG keys. RFC 9580 deprecates it for new keys.
### F

- **FIDO** — The authentication standards (FIDO U2F / WebAuthn / CTAP) behind
  hardware security keys. In SSH they appear as the OpenSSH `sk-*` key types
  (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) whose
  private half never leaves the authenticator.
- **Fingerprint** — A hash that identifies a key or certificate. This tool shows
  SHA-256 over the DER for X.509, SHA-256 over the public key blob for SSH keys,
  and for OpenPGP SHA-1 (v4 keys) or SHA-256 (v6 keys) over the key packet.
- **FQDN** — Fully Qualified Domain Name. A complete hostname including every
  domain label (e.g. `host.example.com`).

### G

- **GCM** — Galois/Counter Mode. An AEAD cipher mode (e.g. `AES-GCM`) that provides
  confidentiality and integrity together; preferred in modern TLS suites.

- **GnuPG / GPG** — GNU Privacy Guard, the most widely used OpenPGP
  implementation. `gpg --armor --export <key-id>` prints a public key in ASCII
  armour.
### H

- **HMAC** — Hash-based Message Authentication Code. A keyed integrity tag built
  from a hash (e.g. `hmac-sha2-256`); the usual MAC construction in TLS and SSH.
- **HSM** — Hardware Security Module. Tamper-resistant hardware that stores CA
  private keys and performs the signing.
- **HSTS** — HTTP Strict Transport Security. A response header (RFC 6797) that
  tells browsers to reach a site over HTTPS only.
- **HTTPS** — HTTP over TLS.
- **Hybrid key exchange** — A key exchange that runs a classical and a
  quantum-safe algorithm side by side and derives the session key from both, for
  example `X25519MLKEM768`. It holds as long as one of the two does.

### I

- **IDNA** — Internationalized Domain Names in Applications. Converting a Unicode
  hostname (a *U-label*) to its ASCII `xn--` *A-label* form (punycode, RFC 3492/5890);
  the identity check does this before matching `dNSName` SANs.
- **IETF** — Internet Engineering Task Force. The body that publishes the RFC
  standards, including RFC 5280.
- **ITU-T** — The telecommunication standards body that defines X.509.

### J

- **JWE** — JSON Web Encryption (RFC 7516). An encrypted token with five base64url
  parts; only its header can be read without the recipient's key.
- **JWK** — JSON Web Key (RFC 7517). A key represented as JSON (`kty`, `crv`/`n`,
  `kid`, …), optionally carrying an X.509 chain in `x5c`. The **JWK / JWKS** tile
  decodes these.
- **JWKS** — JSON Web Key Set. A JSON object with a `keys` array of JWKs, as served
  at an OIDC/OAuth `jwks_uri`.
- **JWS** — JSON Web Signature (RFC 7515). A signed payload in compact form
  (`header.payload.signature`) or as JSON. A JWT is usually a JWS whose payload is
  a set of claims.
- **JWT** — JSON Web Token (RFC 7519). A signed (or encrypted) JSON credential
  carrying claims, used by OAuth 2.0 and OpenID Connect; usually a JWS. The JWT /
  JWS tile decodes one and verifies its signature.
### K

- **KDF** — Key Derivation Function. Stretches a passphrase into an encryption key
  to protect a private key on disk (OpenSSH `bcrypt`-pbkdf, PuTTY-v3 `Argon2`).
- **KEM** — Key Encapsulation Mechanism. One side derives a secret from the
  public key of the other and sends a ciphertext from which the other recovers
  the same secret. ML-KEM works this way.
- **KEX** — Key Exchange. The SSH negotiation that agrees a shared secret (e.g.
  `curve25519-sha256`, ECDH, Diffie–Hellman); the SSH cipher test rates the
  algorithms a server offers.
- **Key ID** — A short OpenPGP key identifier: the last 8 octets of a v4
  fingerprint or the first 8 octets of a v6 fingerprint. Key IDs can be made to
  collide; compare the full fingerprint to identify a key.
- **KU** — Key Usage. The low-level operations a key is permitted (e.g.
  `keyCertSign`, `digitalSignature`, `keyEncipherment`).

### L

- **LMS / XMSS** — Stateful hash-based signatures (NIST SP 800-208), used to
  sign firmware; HSS is LMS on several levels. Each one-time key inside may sign
  only once, so the signer has to keep count.

### M

- **MAC** — Message Authentication Code. A keyed integrity tag on each record
  (usually HMAC-based, or an AEAD cipher's built-in tag); the SSH cipher test rates
  the MAC algorithms a server offers.
- **MDC** — Modification Detection Code. The integrity check of OpenPGP's SEIPD
  version 1 encryption; a key advertises support for it in its features subpacket.
  SEIPD version 2 (RFC 9580) uses AEAD instead.
- **MITM** — Man-in-the-Middle. An attacker who intercepts a connection; trust
  validation exists to detect exactly this.
- **ML-DSA** — Module-Lattice-Based Digital Signature Algorithm (FIPS 204). A
  quantum-safe signature in three sizes: ML-DSA-44, ML-DSA-65 and ML-DSA-87.
- **ML-KEM** — Module-Lattice-Based Key-Encapsulation Mechanism (FIPS 203). The
  quantum-safe replacement for the key agreement, in three sizes: ML-KEM-512,
  ML-KEM-768 and ML-KEM-1024. It cannot sign.
- **mTLS** — Mutual TLS. TLS in which both client and server present certificates.

### N

- **NCSC** — National Cyber Security Centre (United Kingdom). Publishes *Using
  TLS to protect data* and the timeline of the migration to quantum-safe
  algorithms.
- **NIST** — National Institute of Standards and Technology (USA). Publishes the
  FIPS standards and the SP 800 series; its transition timelines say until when
  an algorithm may be used.
- **NSA** — National Security Agency (USA). Publishes the CNSA suites.

### O

- **OCSP** — Online Certificate Status Protocol. A request/response protocol for
  checking a single certificate's revocation status in real time.
- **OCSP stapling** — The server delivering a signed OCSP response inside the TLS
  handshake (RFC 6066), so the client need not contact the responder. *Must-staple*
  (RFC 7633) is a certificate flag that requires it. The live-server check shows and
  consistency-checks a stapled response, but does not treat it as a verified
  "not revoked".
- **OID** — Object Identifier. The dotted-number namespace (e.g. `2.5.29.19`) that
  names X.509 extensions and algorithms.

- **OpenPGP** — The open standard for signed and encrypted messages and the keys
  behind them (RFC 4880, replaced by RFC 9580 in 2024). Sequoia and OpenPGP.js
  implement RFC 9580; GnuPG follows RFC 4880 and its own successor LibrePGP. A key is
  a sequence of packets: the primary key, user IDs, subkeys and the signatures that
  bind them.
- **OpenSSH** — The dominant SSH implementation; it defines the key and certificate
  formats this tool decodes — `ssh-ed25519` and friends, the `*-cert-v01@openssh.com`
  certificate, and the `sk-*` security-key types.

### P

- **PEM** — Privacy-Enhanced Mail. The base64 `-----BEGIN…-----` text encoding of
  DER.
- **PFX / PKCS#12** — A password-protected container bundling a certificate (and
  its chain) with the matching private key.
- **PKCS** — Public Key Cryptography Standards. The RSA-authored family this tool
  meets often: #7 (messages), #8 (keys), #10 (CSRs), #12 (bundles).
- **PKCS#7** — A container for certificates and/or signed data (a chain without
  private keys).
- **PKCS#8** — A standard private-key container, optionally encrypted.
- **PKI** — Public Key Infrastructure. The whole system of CAs, certificates,
  revocation and trust that lets parties verify each other's keys.
- **PKIX** — The IETF profile of X.509 for the Internet (the working group behind
  RFC 5280).

- **PPK / PuTTY** — PuTTY Private Key. PuTTY's own private-key file format (versions
  2 and 3); the SSH Key-tools tile reads and writes it alongside OpenSSH keys.
- **PQC / quantum-safe** — Post-quantum cryptography. Algorithms that a large
  quantum computer is not expected to break. RSA, ECDSA, ECDH and EdDSA are not
  among them.

### R

- **RA** — Registration Authority. The entity that verifies a request before a CA
  issues; often combined with the CA.
- **RDN** — Relative Distinguished Name. One component of a DN (e.g. `CN=example`).
- **RFC** — Request for Comments. The IETF standards series; X.509 for the Internet
  is profiled by RFC 5280.
- **RSA / RSASSA-PSS** — The Rivest–Shamir–Adleman public-key algorithm; PSS is its
  modern probabilistic signature scheme.

### S

- **Safe prime** — A prime p for which (p-1)/2 is also prime. DH parameters built
  on a safe prime resist small-subgroup attacks.
- **SAN** — Subject Alternative Name. The extension listing the names (DNS, IP,
  email, URI) a certificate is valid for.
- **SCT** — Signed Certificate Timestamp. A CT log's signed promise to add a
  certificate to its log (RFC 6962); Chrome's *SCTNotAfter* distrust keys off it.
- **Self-signature** — An OpenPGP signature made by a key's own primary key. It
  binds a user ID or subkey to the key and carries the key's properties: expiry,
  key flags and preferences. A user ID or subkey without a valid self-signature is
  not part of the key.
- **SHA** — Secure Hash Algorithm (e.g. SHA-256), the digest family used in
  fingerprints and signatures.
- **SKI** — Subject Key Identifier. A hash of this certificate's public key; pairs
  with the AKI.
- **SLH-DSA** — Stateless Hash-Based Digital Signature Algorithm (FIPS 205). A
  quantum-safe signature that relies on a hash function only; small keys, large
  signatures.
- **SNI** — Server Name Indication. The TLS handshake field naming the host, so a
  server can present the right certificate.
- **SPKI** — Subject Public Key Info. The public-key structure; its fingerprint
  links a cross-signed CA to its root.
- **SPKI TLV** — The standard binary representation of a public key and its
  algorithm identifier: the SubjectPublicKeyInfo encoded with ASN.1 DER in
  Tag-Length-Value (TLV) form. The JWK tile builds this from a key to compare it
  byte-for-byte with a certificate's.
- **SSH** — Secure Shell. The remote-login protocol whose keys, certificates and
  server-offered algorithms the SSH Key-tools, Cert-tools and cipher-test tiles
  inspect.
- **SSL** — Secure Sockets Layer. The deprecated predecessor of TLS; the name
  persists colloquially.
- **SSRF** — Server-Side Request Forgery. The attack class the online and
  revocation fetchers are hardened against.
- **STARTTLS** — An in-band upgrade from a plaintext protocol (SMTP, IMAP, …) to
  TLS on the same port; the live-server check can drive it.

- **Subkey** — An additional key pair bound to an OpenPGP primary key, usually for
  encryption (sometimes for signing or authentication), so that the primary key
  can stay offline and only certify.
### T

- **TLS** — Transport Layer Security. The protocol behind HTTPS that the
  live-server check speaks.

- **TRUSTED CERTIFICATE** — OpenSSL's PEM form (`-----BEGIN TRUSTED
  CERTIFICATE-----`) of a certificate followed by trust settings: the purposes it
  is trusted or rejected for and an alias. Only OpenSSL reads them; they are not
  part of the signed certificate.
### U

- **URI / URL** — Uniform Resource Identifier / Locator. The address forms that
  appear in SAN, AIA and CRL-distribution-point entries.

- **User ID** — The name and e-mail address in an OpenPGP key, for example `Alice
  Example <alice@example.com>`. It counts only when the primary key has certified
  it with a self-signature.
### X

- **X.509** — The ITU-T standard for public-key certificates, profiled for the
  Internet by RFC 5280.
- **x5c** — X.509 Certificate Chain. An optional JWK parameter (RFC 7517 §4.7)
  carrying a chain of one or more X.509 certificates that validate the public key
  the JWK represents; the JWK tile decodes and trust-checks it.

### Symbols: d, p, q, k

The same letter means different things in different algorithms.

| Symbol | RSA | DSA, DH | EC (ECDSA, ECDH) | ML-KEM (FIPS 203) |
|:------:|-----|---------|------------------|-------------------|
| `d` | Private exponent: (e · d) mod λ(n) = 1; older texts use φ(n) | Not used; the private key is `x` | Private key: a number below the order n of the base point G | Seed of the key generation, 32 bytes; the private key in seed form is d ‖ z. `d_u` and `d_v` are something else: the bits kept per coefficient when the ciphertext is compressed (10 and 4 in ML-KEM-768) |
| `p` | First secret prime factor of the modulus: n = p · q | Prime modulus of the group | Prime of the field the curve is defined over | Not used |
| `q` | Second secret prime factor of the modulus | Order of the subgroup: a prime that divides p − 1 (*Subprime q*, *Subgroup order q* on the pages) | Capital `Q` = d · G is the public key, a point of the curve. Lower-case `q` is the size of the field in SEC 1 and the order of G in RFC 6979 | Modulus of the coefficients: the prime 3329, in every parameter set |
| `k` | Length of the modulus in bytes (RFC 8017) | DSA: the secret random number of one signature | ECDSA: the secret random number of one signature. A k that repeats or can be guessed gives the private key away | Rank of the module: 2, 3 and 4 for ML-KEM-512, -768 and -1024 |

In a JWK, also inside a JWK Set (RFC 7517), the letters are member names
(RFC 7518): `d`, `p` and `q` of an RSA key and `d` of an EC or OKP key as above;
`k` is the key itself of a symmetric key (`kty` `oct`).

---

## Licensing


- `decode_cer.mpl`, `prime_trust.pl`, `crl_proxy_test.pl`, `imageconvert.pl` and
  `render-doc.pl`: GNU General Public License v3 (`LICENSE`).
- `js/mermaid.min.js`: Mermaid, MIT license, and its bundled dependencies
  under their own permissive licenses (`COPYING`).
