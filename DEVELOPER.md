# decode_cer internals (DEVELOPER.md)

This document describes how `decode_cer` is built, so an experienced Perl
programmer can read the source, find their way around it, and add a feature
without guessing at conventions. It assumes you know X.509, ASN.1 DER, TLS and
CGI/mod_perl. It does not re-explain PKI; the README and the glossary cover the
domain. Here the subject is the code.

If you only want to use or deploy the tool, read `README.md` instead. This file
is for people changing `decode_cer.mpl`.

## 1. What the program is

`decode_cer` is a self-hosted certificate inspection toolbox. One Perl script,
`decode_cer.mpl`, serves every screen: a certificate/CSR/CRL/key decoder, a CMS
inspector, a CSR generator, PFX and JKS handling, a JWK viewer, a JWT / JWS
decoder, an OpenPGP key and signature tool, a live-server
TLS check, trust-store and cached-CA browsers, and a glossary. A companion
script, `prime_trust.pl`, runs offline (cron) to download and verify the
reference data the web tool reads (root stores, CT log list, Mozilla TLS
policy).

Design constraints that shape everything below:

- **Runs on old platforms.** The target is IBM AIX 7.2/7.3 (Perl 5.28, system
  OpenSSL 1.0.2) and SLES15, plus a Podman container. The web tool uses only
  modules that are present or buildable there, and degrades when an optional
  module or a modern OpenSSL is missing rather than failing.
- **Pure-Perl where it matters.** Chain building, signature verification, ASN.1
  parsing, name-constraint and policy checks, and SCT verification are done in
  Perl so the core works even where `openssl` is old. `openssl` is shelled out
  to only for jobs Perl cannot do portably (PKCS#12, CMS normalization, s_client,
  CSR key generation).
- **Single file, no framework.** There is no web framework and no router object.
  `decode_cer.mpl` is the whole application; dispatch is a sequence of `if`
  guards near the end of the file.

## 2. Distribution layout

```
decode_cer.mpl       the entire web application (one file, ~34k lines)
prime_trust.pl       offline primer: fetch + verify reference data (cron)
render-doc.pl        core-Perl Markdown -> HTML docs builder (make doc)
imageconvert.pl      logo/base64 helper
diag_cache.pl        cache diagnostics helper
crl_proxy_test.pl    fetch one CRL through a proxy (diagnosis)
Makefile.PL          ExtUtils::MakeMaker; adds doc/, container*/ targets
decode_cer.css       stylesheet (served, not inlined)
js/                  bundled mermaid.min.js (docs diagrams; no CDN)
fonts/               self-hosted web fonts
help/                pre-rendered A3 PDF diagrams (make help-pdf)
print-docs/          every document as an A4 PDF, made for a release
data/                ssh_audit_db.txt, the SSH rating table
decode_cer.cfg.sample   annotated config template
t/                   test suite (prove); testlib.pl is the harness
t/data/jks/          reference keystores written by Java's keytool, as data
                     (read through t/jks-fixtures.pl; no test starts Java)
test-cert/           sample files to try the tools with
                     (described in README-test-cert.md)
reference-material/  documents behind the government ratings, for reading only
                     (listed in README-reference-material.md)
tools/               gen-help-pdf.sh, gen-syntax-diagrams.py (docs);
                     gen_ssh_audit_db.pl (SSH rating table, cron);
                     gen_reference_keystore.pl (a new t/data/jks set)
tools/syntax-cache/  committed railroad (CLI syntax) diagram SVGs
container/           container build/run assets
*.md / *.html / *    docs: Markdown source, rendered HTML, plain-text fallback
```

The `.md` file is the source of truth for each document. `make doc` renders it
to `<name>.html` (for the in-app Help page) and a plain-text `<name>` fallback.
Each document has a base name of its own, also in a sub-directory:
`test-cert/README-test-cert.md`, `reference-material/README-reference-material.md`.
A new document needs a line in the `doc` target of `Makefile.PL` and its three
forms in `MANIFEST` (only `INSTALL.md` ships as Markdown alone); `t/141` checks
this.

In the HTML the title and the first paragraph form the page header; whatever
else stands before the first `##` heading is rendered at the top of the content,
ahead of the numbered sections (a one-line `Author:` paragraph is left to the
page footer).
`README.md` is additionally the single source for the flow diagrams; the A3 PDFs
under `help/` are generated from its ```mermaid blocks by `make help-pdf` and
committed. The **CLI syntax (railroad) diagrams** come from ```railroad fences
(naming a pre-built SVG): `tools/gen-syntax-diagrams.py` builds them into
`tools/syntax-cache/*.svg` (committed, so `make doc` needs no extra dependency),
and `render-doc.pl` inlines the SVG wherever the fence appears.

## 3. Runtime and execution model

`decode_cer.mpl` is a CGI script that also runs under mod_perl
(`Registry`/`PerlRun`). Two facts about that runtime drive the structure of the
file:

1. **The main body runs at the top level, not inside a sub.** Everything that
   is not a `sub`, a `my`/`our` declaration or a `use` runs once per request as
   the script executes top to bottom. There is deliberately no `sub main`.
   Under mod_perl a named outer sub that closed over file-scoped lexicals would
   trigger the "variable will not stay shared" warning and leak state between
   requests. So the request logic lives at file scope, and the helper functions
   it calls are the `sub`s. For the same reason a variable that a `sub` uses is
   declared with `our`, never with a file-scoped `my`: ModPerl::Registry wraps
   the whole script in a sub, so each of its named subs would keep the `my`
   variable of the first request (`t/113-modperl-closure.t`).

2. **The interpreter persists between requests.** Any state left in a package
   global outlives the request under mod_perl. The code treats that as a hazard:
   request-scoped globals are reset at the start of a request and cleared at the
   end. The clearest example is `%CRL_MEM`, emptied with `%CRL_MEM = ()`
   immediately before every `exit`, so no XS `Crypt::X509::CRL` object survives
   into the next request. When you add request-scoped state, follow the same
   rule: initialise it per request and clear it before exit.

   The reverse case needs the same care. A line such as `our $X = 0;` at file
   scope is part of the script body, so under ModPerl::Registry it **runs
   again at the start of every request**. State that a worker has to carry
   from one request to the next (the list of temp files `@REQ_TMP` and its
   owner `$REQ_TMP_PID`, the "already written to the error log" marks) is
   therefore declared **without a value** (`our $X;`) and tested with
   `defined`. With a value, the first thing the next request does is wipe it
   (`t/127`).

The request lifecycle:

```mermaid
flowchart TD
  REQ["request (CGI or mod_perl)"] --> CFG["load_config(): read /etc/decode_cer.cfg,<br/>assign whitelisted keys to package globals"]
  CFG --> CAP["capability probes:<br/>HAVE_PK / HAVE_CRL / HAVE_PKCS12 / HAVE_JSON /<br/>HAVE_OPENSSL + version, HAVE_JKS"]
  CAP --> Q["CGI->new; read params;<br/>set request-scoped globals<br/>(CHECK_HOST, IDENTITY_STRICT, CHECK_PURPOSE,<br/>VALIDATE_TRUST, REQ_WRITE_OK, REQ_TOOL, ...)"]
  Q --> ORD["early-exit handlers, tried in this order:<br/>discard, download, viewer download, CRL CSV,<br/>PDF report, all-certificates report, config view,<br/>then the tools with a page of their own:<br/>CSR (form, generate, result, mail), CMS, JWK, JWT,<br/>OpenPGP, SSH Key-tools, SSH Cert-tools,<br/>SSH cipher test, SSH ratings"]
  ORD --> EARLY{"one of them<br/>matched?"}
  EARLY -->|"yes"| TOOLPAGE["that handler answers (a page,<br/>a file or a PDF) and exits"]
  EARLY -->|"no"| DEC{"input present?"}
  DEC -->|"yes"| NORM["normalize_blob(): paste + uploads -> PEM"]
  NORM --> PIPE["decode pipeline:<br/>split blocks -> decode_one / decode_csr /<br/>decode_key / decode_crl; build + validate chain"]
  DEC -->|"no"| FORM["render the tile picker<br/>or the active tool's form"]
  PIPE --> FOOT["page_foot; clear %CRL_MEM; exit"]
  TOOLPAGE --> FOOT
  FORM --> FOOT
```

The early-exit guards are the nearest thing to a router. Each is a small block:
"if this parameter is set or `?tool=` names me, render my page, clear the memo,
exit". They live together at the end of the file, just after `trust_section`.
The handlers that deliver or delete stored data come first (`handle_discard`,
`handle_download`, `viewer_pem_download`, `crl_csv_download`,
`pdf_report_download`, `certs_report_download`), then the config view, then
the tools. The default path (no early guard matched) is the certificate decode
pipeline; the PKCS#12, keystore, Cisco, live-server and viewer tools run inside
it, selected by `$REQ_TOOL`.

## 4. Naming conventions

The code is consistent about names. Learn these and you can predict where a
function lives and what it returns.

### 4.1 Functions

- **`_leading_underscore`**: a private helper, not a page or a tool entry point.
  The bulk of the file. Pure where it can be. Examples: `_tlv`, `_ext_by_oid`,
  `_cert_san`, `_der_oid`.
- **No underscore**: a higher-level operation or a renderer that other code or
  the dispatch calls directly: `decode_one`, `decode_csr`, `decode_crl`,
  `cms_summary`, `rfc5280_validate`, `resolve_chain`, `render_chain`,
  `crl_status`, `ocsp_check`.
- **`*_page` / `*_section` / `_form_*`**: output producers.
  `cms_decode_page`, `jwk_decode_page`, `jwt_decode_page`, `pgp_decode_page`,
  `csr_form_page` render a whole page and
  exit. `trust_section`, `ocsp_section`, `tls_enum_section`,
  `decode_chain_section` render one block within a page. `_form_decode`,
  `_form_cms`, `_form_cisco`, `_form_online`, `_form_truststore` render the input
  form for a tool.
- **Subsystem prefixes** group related helpers:
  - `_cert_*` read a field out of a certificate DER (`_cert_san`,
    `_cert_eku_set`, `_cert_ku_bits`, `_cert_policies`, `_cert_self_issued`,
    `_cert_sig_algid`).
  - `_decode_*` turn one extension's DER value into a display structure
    (`_decode_name_constraints`, `_decode_policy_constraints`,
    `_decode_cert_policies`, `_decode_inhibit_anypolicy`,
    `_decode_policy_mappings`, `_decode_aia`, `_decode_qc_statements`).
  - `_sct_*` and `_ct_*` are Certificate Transparency (`_sct_entries`,
    `_sct_verify`, `_sct_badge`, `_ct_logs`, `ct_policy_verdict`).
  - `_nc_*` are name-constraint matching (`_nc_host_match`, `_nc_ip_match`,
    `_nc_dn_prefix`, `_nc_struct`).
  - `_cms_*` are CMS/PKCS#7 (`_cms_enveloped`, `_cms_signed`, `_cms_signer`,
    `_cms_recipient`, `_cms_signing_time`).
  - `_csr_*` are CSR build/validate/mail (`_csr_write_cnf`, `_csr_newkey`,
    `_csr_san_ok`, `_csr_san_problem`, `_csr_mail_issue_token`).
  - `_pgp_*` are the OpenPGP Key-tools (`_pgp_packets`,
    `_pgp_parse_key`, `_pgp_parse_sig`, `_pgp_verify`, `_pgp_evaluate`,
    `_pgp_issues`, and for signatures `pgp_parse_sigs`, `_pgp_sig_evaluate`).
    `_pgp_verify` is the one place that decides whether a signature is
    acceptable (version pairing, creation time, hash size, the signature
    value), for self-signatures and document signatures alike.
    The limits of one request all follow from `PGP_MAX_KEY_COUNT`:
    `_pgp_max_keys` (keys), `_pgp_max_packets` (packets read from one input)
    and `_pgp_max_verify` (self-signature checks, counted down in
    `$PGP_VERIFY_LEFT` by `_pgp_evaluate`). Reading a packet is cheap, a
    signature check is not, so the check count is what bounds the time.
  - `_jwt_*` / `_jws_*` are the JWT / JWS decoder (`_jwt_tokens`, `_jwt_keys`,
    `_jwt_evaluate`, `_jws_verify`, `_jwt_render`).
  - `_spki_*`, `_pubkey_*`, `_ocsp_*` (response side), `_cert_aux_*` and
    `decode_pubkey` / `decode_dhparams` / `decode_ecparams` /
    `decode_ocsp_resp` are the newer Decode-box block types; `_der_items` lists
    the TLVs of a DER structure on top of `_tlv`.
  - `_jwk_*`, `_tls_*`/`tls_*`, `_cipher_*`, `_jks_*`, `_pfx_*`/`make_pfx`,
    `_ocsp_*`/`ocsp_*`, `_crl_*`/`crl_*` follow the same idea for their areas.
  - `_ip_*`, `_ln_*` (local-network packing), `_dn_*` (distinguished names),
    `_der_*` (raw DER primitives) are low-level utilities.

### 4.1.1 Function header

Every function of `decode_cer.mpl` and of the helper scripts (`prime_trust.pl`,
`render-doc.pl`, `tools/gen_ssh_audit_db.pl`, `tools/gen_reference_keystore.pl`,
`diag_cache.pl`, `imageconvert.pl`, `Makefile.PL`) carries a header box directly in front of its
definition:

```
#------------------------------------------------------------------------------#
# function name: _parse_menu()                                                 #
#                                                                              #
# Parse the one-line MENU value into a list of [ label, url ] (max 5), the     #
# same shape as the hard-coded @menu default.                                  #
#------------------------------------------------------------------------------#
sub _parse_menu
```

- The first line is always `# function name: <name>()`.
- One boxed blank line separates the name from the prose.
- The prose says what the function does (inputs and return value where they are
  not obvious). It is hard-wrapped so that every line ends with the trailing `#`
  in column 80.
- A comment that describes a whole group of functions stays a plain comment
  above the first box; it is not a substitute for the box.

`t/106-function-headers.t` enforces the form for all of these files and that the
name in the box is the name of the sub that follows (a sub inside a package block
may carry its package, e.g. `MY::test` in `Makefile.PL`). That is what stops a description from ending up in
front of the wrong function when a helper is inserted between a comment and its
sub.

### 4.1.2 Top comment

Every Perl script (`decode_cer.mpl`, the helper scripts above and
`crl_proxy_test.pl`) opens, right after the shebang, with the same 80-column box:

```
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : prime_trust.pl                                                      #
# Purpose: - prime the decode_cer.mpl trust stores (Mozilla, Chrome,           #
#            Microsoft, Apple) and the chain-completion CA cache               #
#          - optionally e-mail a summary of the run                            #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: ... (the full GPLv3 notice, three paragraphs) #
#------------------------------------------------------------------------------#
```

A longer description of the script (usage, cron examples) follows below the box
as a plain comment. `t/107-top-comment.t` checks the box, the file name and the
complete licence text.

### 4.2 Variables

- **`our $UPPER_CASE`**: configuration or capability globals, declared near the
  top of the file. Three sub-kinds:
  - **Deployment config** assigned from the config file through the whitelist
    (`$OPENSSL`, `$CRL_CACHE`, `$ENABLE_AIA_FETCH`, `$VERIFY_SCT`, `$TRUST_CA`,
    the `$SMTP_*` set, and so on).
  - **Capability flags** probed at startup: `$HAVE_PK` (CryptX), `$HAVE_CRL`
    (`Crypt::X509::CRL`), `$HAVE_PKCS12`, `$HAVE_JSON`, `$HAVE_OPENSSL` and
    `$OPENSSL_VER`, `$HAVE_JKS` (Java keystores, CryptX), `$HAVE_PDF` (`PDF::API2`, for the PDF report
    export). Features gate on these so a missing dependency hides a tool instead
    of crashing it. The **SSH Key-tools** add two *lazy* probes used only when
    `$ENABLE_SSH_KEY` is set — `_ssh_have()` (the CryptX key classes +
    `Crypt::Mode::CBC`/`Crypt::Mac::HMAC`/`Crypt::PRNG`) and `_ssh_have_argon2()`
    (`Crypt::Argon2`, required for PuTTY PPK v3 *encryption*; without it an
    encrypted v3 request degrades to v2). Both are memoised (`$_SSH_HAVE`,
    `$_SSH_ARGON2`). The **OpenPGP Key-tools** have their own lazy
    probe, `_pgp_have()` (needs `$ENABLE_OPENPGP` and the `Crypt::Digest`
    hashes), memoised in `$_PGP_HAVE`; the **JWT / JWS** decoder's
    `_jwt_have()` needs `$ENABLE_JWT`, `$HAVE_JSON` and `$HAVE_PK`.
  - **Request-scoped globals**, marked with a comment "request-scoped" at their
    declaration: `$CHECK_HOST`, `$IDENTITY_STRICT`, `$CHECK_PURPOSE`,
    `$VALIDATE_TRUST`, `$REQ_TOOL`, `$REQ_WRITE_OK`, `%OCSP_MEM`,
    `@REQ_CERT_DERS`, `$AIA_WANTED`, `$REQ_DEADLINE`. These are set from request
    params and reset each request. Treat them as the request context object that
    the single-file design has instead of passing a `$ctx` everywhere.
- **`our %UPPER_CASE`**: lookup tables (`%EKU_NAME`, `%KU_BIT`, `%EC_CURVE`,
  `%PURPOSE_OID`, `%PURPOSE_KU`, `%CFG_TYPE`, `%CFG_ALIAS`, `%CFG_VARMAP`).
- **`my` lexicals**: everything local. Function-internal state is always `my`.

The one rule you must not break: a `sub` may read the `our` globals, but a
contributor adding persistent state must decide consciously whether it is
deployment config (whitelist it), a capability flag (probe it once), or
request-scoped (reset and clear it).

## 5. Configuration system

Config lives in `/etc/decode_cer.cfg` (`$CONFIG_FILE`), a simple `KEY = value`
file. `load_config` reads it and assigns values into package globals, but only
through a whitelist, so a config file can never set an arbitrary variable.

The three tables that govern it:

- **`%CFG_TYPE`**: the whitelist. Maps each settable config KEY to a type:
  `s` string, `i` integer, `b` boolean. A key not in `%CFG_TYPE` is ignored.
  To expose a new setting you add it here.
- **`%CFG_VARMAP`**: canonical config KEY to script variable name, only where the
  two differ. Example: the config key is `OPENSSL_BIN` (clear), the code uses
  `$OPENSSL` (short). The list value `MENU` maps to `@menu`.
- **`%CFG_ALIAS`**: backward-compatible old key to current key
  (`CRL_PROXY` -> `PROXY`, `proxy_pass` -> `PROXY_PASSWD`, `OPENSSL` ->
  `OPENSSL_BIN`), so old config files keep working.

Capability probes run after config load. Each is an `eval { require ... }`
guarded assignment, so the absence of an optional module is a false flag, not a
fatal error. `_openssl_probe_cached` discovers the `openssl` binary and version
once and caches the result.

To add a configurable feature: pick the global, declare it with a sensible
default, add the KEY to `%CFG_TYPE` (and `%CFG_VARMAP` if the names differ),
document it in `decode_cer.cfg.sample` (the `t/75` base-config test fails if a
`%CFG_TYPE` key is undocumented), and gate the feature on it.

`%CFG_DEFAULT` is snapshotted from the config globals *before* `load_config` runs
(so after the `our $X = default` lines but before any file overrides them), keyed
by canonical config KEY. The `?config` viewer (`config_page`, gated by
`$ALLOW_CONFIG_DISPLAY`) uses it to show default-vs-current. `config_page` redacts
secrets: `_cfg_is_secret` flags password/secret keys (not `*_FILE` paths),
`_cfg_redact` shows `***`, and `_cfg_mask_proxy` strips `user:pass@` from a proxy
URL. Never print a config value in a new surface without routing it through the same
redaction.

## 6. The data model

The program is organised around DER. A certificate is carried as its raw DER
byte string, and almost every `_cert_*` and `_decode_*` helper takes a DER
scalar and returns a Perl structure. PEM is an input and output encoding only;
internally the code converts to DER early (`pem_body_der`, `cert_der_from_pem`)
and works on bytes.

### 6.1 ASN.1 primitives

There is a tiny hand-written ASN.1 reader rather than a dependency:

- **`_tlv($der, $pos)`**: read one tag-length-value triple at `$pos`. Returns
  the tag, the content, and the offset of the next element. This is the spine of
  every structural walk in the file. It is written to resist malformed input
  (see `t/70-dos-tlv.t`): indefinite lengths and absurd length headers are
  rejected rather than trusted.
- **`_der_int`, `_der_oid`, `_der_int_hex`**: decode an INTEGER, an OBJECT
  IDENTIFIER (to dotted string), and an INTEGER as hex. `_der_oid` reads the
  first subidentifier in full (2.999 takes two octets) and computes a number of
  more than 56 bits with `Math::BigInt`.
- **`_name_text($tag, $raw)`** (with `_name_chars`, `_name_visible`): the value
  of a name as UTF-8 text, whatever its string type is (BMPString as UTF-16,
  UniversalString as UTF-32, TeletexString as Latin-1). Control characters come
  out as `\xNN`, zero-width and direction characters as `\u{NNNN}`;
  `$NAME_CTRL_SEEN` counts them for the security warning. `_dn_string`,
  `_general_name` and the other name helpers go through it. `esc()` is the
  second line: a control character other than TAB, LF and CR never reaches a
  page.
- **`_x509_wrap()`**: puts a wrapper around `Crypt::X509->new`, once for each
  interpreter (`$X509_NEW_ORIG` keeps the original), called at the start of
  every request. Every certificate the tool parses then has the names of its
  subject and issuer normalised (`_x509_fix_names`), the warnings of the module
  during the parse stay out of the error log, and a KeyUsage without bits is
  read as "no usage". A new caller of `Crypt::X509->new` needs nothing more.
- **`_ext_by_oid($der, $oid_hex)`**: find one extension in a certificate by its
  OID (passed as the hex of the encoded OID) and return `(critical, value_der)`.
- **`_ext_list($der)`**: enumerate all extensions (OID, critical, value) in their order;
  `_ext_rows` turns them into the lines of the structure view, `%EXT_NAME` has the names.
- **`_extensions_der`, `_spki_from_cert_der`, `_tbs_without_sct`**: extract the
  extensions block, the SubjectPublicKeyInfo, and a precert TBSCertificate with
  the SCT-list extension stripped (needed to verify embedded SCTs).

When you need a certificate field, look for an existing `_cert_*` or `_decode_*`
helper before walking ASN.1 yourself. If you must walk, use `_tlv`; do not add a
second ASN.1 parser.

### 6.2 The chain

Chain building produces an ordered Perl array of DER strings, leaf first, root
last. The relevant functions:

- **`ca_cache_harvest` / `ca_cache_list`**: every CA certificate seen (in input
  or the on-disk cache) is harvested into `$CA_CACHE` so later requests can
  complete chains. Harvesting is gated on verified signatures.
  `ca_cache_list` reads the directory once per request (`@CA_CACHE_CERTS`,
  `$CA_CACHE_LOADED`). A certificate that `ca_cache_harvest` stores after
  that joins the list of the running request (K13): AIA looks for an issuer,
  which reads the list, then fetches and stores it, and the same page has to
  build its chain with it. The list mirrors the directory: nothing joins it
  that was not stored (no write permission for the request, cache full), and
  no expired certificate.
- **`cache_completion_ders` / `order_cert_pairs`**: the certificates that
  complete a chain come as `[ $der, $cached, $aia ]`; the third element says
  "fetched via AIA in this request". `order_cert_pairs` keeps all three, and
  the callers hand them to `decode_one` (`$cached`, `$from_aia`), so the
  certificate box and the chain view show the same origin.
- **`cache_complete_components` / `_download_chain`**: the chain of the downloads.
  At every step an issuer from the input wins over the cache, so a complete chain is
  exported as supplied. `{from_cache}`, `{left_out}` and `{other_root}` carry what
  `conversion_panel` tells the user.
- **`find_issuer_candidates` / `find_issuer_der`**: given a certificate, find
  candidate issuers by AKI=SKI or issuer-DN = subject-DN, across the input, the
  CA cache, and the trust and customer stores.
- **`cert_signed_by` / `cert_signed_by_openssl`**: verify that a candidate
  actually signed the certificate. Pure-Perl via CryptX when present, `openssl`
  fallback otherwise. A candidate is only added to the chain after this passes.
- **`resolve_chain`**: the climb. It prefers an anchor-terminated path, then a
  cross-sign that keeps climbing, over a self-signed dead end, backtracking when
  a path fails validation (see `t/52-trust-backtrack.t`).
- **`aia_fetch_chain` / `aia_complete_into_cache`**: optional AIA chasing
  (`$ENABLE_AIA_FETCH`), fetching a missing issuer from the certificate's
  caIssuers URL and harvesting it so `resolve_chain` picks it up.
- **`order_cert_pairs` / `cache_completion_ders`**: order a loose bag of certs
  into leaf -> root and fill gaps from the cache.

### 6.3 The check model

Path validation produces a list of check records, not a boolean.
`rfc5280_validate($chain)` walks the built leaf -> anchor chain top down and
returns an array of `@checks`, each a hashref shaped like:

```
{ name => 'Name constraints', ok => 1, warn => 0, detail => '...' }
```

`ok => 0` is a failure, `warn => 1` is a caution (shown, does not reject). The
renderer turns each record into a row; the overall verdict folds the `ok`
values, with specific checks gated by config (`$ENFORCE_EKU`,
`$STRICT_CRITICAL_EXT`) deciding whether a given failure becomes REJECTED or a
caution. The checks currently produced: name constraints, path length, CA
certificate (cA:TRUE + keyCertSign), critical-extension processability, EKU
nesting, and certificate policies (`_policy_check`, a caution at most).

This is the extension point for new path checks. To add one, append a record to
`@checks` inside `rfc5280_validate` and, if it should ever reject, add a config
flag following the `$ENFORCE_EKU` pattern (default to caution so a new check
cannot silently change existing verdicts).

### 6.4 Other request state

- **`@REQ_CERT_DERS`**: every certificate DER in the current submission, so
  cross-cert lookups (for example, is a leaf's issuer also pasted?) do not
  re-parse input.
- **`%REQ_CROSS`**, **`$REQ_ROOT_KEYS`**: what `_cross_cert` found for a
  certificate (by its fingerprint: the root it is a cross-certificate of, or
  0), and the certificates of the trust stores by their key, read once for a
  request. Both are emptied with every request, because the stores can change
  between two requests of a mod_perl process.
- **`%CRL_MEM`**: per-request CRL object memo, cleared before every exit.
- **`%OCSP_MEM`**: per-request OCSP result memo keyed by fingerprint.
- **`%AIA_FETCHED`**, `$AIA_FETCH_COUNT`, `$REQ_DEADLINE`, `$REQ_BUDGET`: the
  network budget. `_req_over_budget` stops slow network work (cold large-CRL
  fetch, AIA, OCSP) from blowing the request time limit.
- **`%CERT_SIG_WHY`**, **`%CRL_WHY`**, **`%AIA_WHY`**: why a check did not
  run or a lookup gave nothing, for the page of this request. Keys: the
  fingerprint pair of child and issuer, the CRL address, the fingerprint of
  the certificate whose issuer is missing. Plain strings; emptied at the
  start of every request together with `%CERT_SIGNED_MEMO`. A memo hit in
  `cert_signed_by` keeps its reason, because both live for the same request.
- **`$REQ_REFUSED_CERTS`**: how many certificate blocks of the input could not
  be read (`decode_one` counts each of its refusals, the Cisco extractor adds
  the blocks in `@CISCO_BAD`). `_combined_verdict_model` turns a count above
  zero into the line *Input* and NOT VALID. Set to zero with every request.
- **`@REQ_UPLOAD_WHY`**: why an upload gave no object (`normalize_blob`: no
  `openssl` program, a run stopped at the time limit, a file of no known kind,
  a PKCS#7 bundle without a certificate; `_upload_check`: an empty file, a
  file that is neither PEM text nor binary DER), or that more than
  `$MAX_BLOCKS` files were uploaded and none was read. `_upload_check` puts
  the name of the file (`_upload_name`) into its entries. The decode page prints
  the entries in front of *No PEM block found*, or as *Not read, and not part
  of the result below* under the line that counts what was found. Emptied with
  every request and before the uploads are read.
- **`$REQ_DER_UPLOADS`**, **`@PFX_FRIENDLY`**, **`$SSH_SHORT`**,
  **`$NAME_CTRL_SEEN`**: binary files read as DER (for the wording of the
  "Found N objects" line), the friendly names of the PKCS#12 being shown,
  fields of an SSH structure that ran past its end (`_ssh_gs`, `_ssh_gu32`,
  `_ssh_gu64`), control characters made visible in names. All reset with the
  request or by the function that fills them.
- **`$JKS_LIST_BUDGET`** is no request state but a fixed limit (4,000,000
  JCEKS iterations for one "List entries" request). It is not a
  configuration key.

## 7. Subsystems and their entry points

| Area | Entry point(s) | Notes |
|------|----------------|-------|
| Input normalization | `normalize_blob`, `_upload_check`, `_upload_name`, `extract_blocks`, `split_pem` | paste + uploads -> PEM blocks; binary DER / PKCS#7 go through `openssl`; a file that gives nothing leaves its reason in `@REQ_UPLOAD_WHY`, and a run stopped at the time limit is not repeated for the other kinds; `_upload_check` decides for each uploaded file whether it counts as a binary file that was read (only when a PEM block came out of it) and names the file in its reasons, also for content that is neither PEM nor DER, which `normalize_blob` passes on as text |
| Pages for what is gone or not there | `_gone_page`, `_conv_ttl_human` | a PDF report, a list of certificates or a CRL list whose data is no longer on the server gets a page that says so (HTTP 200, so the web server does not put its own error page in its place); `?tool=` with a name that does not exist or is switched off gets a banner on the start page |
| Tool registry + dispatch | `_tool_defs`, `_tool_groups`, `_tool_group`, `_norm_tool`, early-exit guards | `_tool_defs` is the single list of tiles/tools; `_tool_groups` has the sections of the start page with their tools |
| Certificate decode | `decode_one`, `cert_fields` | `decode_one` renders; `cert_fields` is the shared per-certificate model that both the HTML page and the PDF report read; also the x5c target for JWK |
| CSR decode | `decode_csr`, `_csr_ext_text`, `_csr_sig_openssl` | PKCS#10; the requested extensions by name (`%EXT_NAME`), key usages in the order of their bits, the attributes (a challenge password is named, not shown); the self-signature by `Crypt::PKCS10`, and by `openssl req -verify` for a key type that module does not verify (Ed25519, Ed448, ML-DSA), else "not checked" |
| Structure checks of a certificate | `_cert_struct_lints`, `_cert_ext_lints`, `_cert_fatal_lints`, `_ec_point_off_curve`; `$date_form` in `decode_one` | what other software refuses or reads differently. Cautions: a serial number that is not DER, a KeyUsage without bits, pathLen negative or without cA, keyCertSign without cA, an extension that is not its structure, an unknown key algorithm, RSA e = 3, control characters in a name. Fatal (`$REQ_LEAF_VERDICTS{fp}{broken}`, NOT VALID): RSA e = 1 or even, an even or negative modulus, an EC point off its curve. Validity dates that are not in the form of RFC 5280 give the validity state `malformed`: "not judged" on the page and in the report, `dates unreadable` from `_cert_date_state` |
| Key decode | `decode_key`, `_pem_is_pss_key` | HTTPS only; a key no reader took gets its reason (passphrase, RSA-PSS key that needs `openssl`) |
| CRL decode | `decode_crl` | |
| Chain build | `resolve_chain`, `ca_cache_*`, `find_issuer_*`, `cert_signed_by`, `cert_signed_by_openssl`, `_sig_verify_raw` (EdDSA, ML-DSA, SLH-DSA), `_sig_verify_pss`, `cert_sig_unchecked`; issuer fetch: `aia_fetch_chain`, `_aia_fetch_one`, `_aia_note` | section 6.2; `cert_signed_by_openssl` returns `( $ok, $why )`, `_aia_fetch_one` returns `( $why, @certs )` |
| Path validation | `rfc5280_validate` | section 6.3 |
| Trust stores | `trust_stores`, `trust_store_ders`, `customer_trust_ders`, `_trust_climb`, `verify_trust_store`, `trust_section` | per-store TRUSTED/UNTRUSTED/DISTRUSTED/REJECTED |
| Cross-certificate | `_cross_cert`, `_cross_root_absent`, `_cross_cert_title`, `$CROSS_CERT_NOTE` | `_cross_cert` is the one place that says whether a certificate is a cross-certificate: a CA certificate that is not self-signed and has the key of a root a trust store holds as another certificate (by key, as `verify_trust_store` anchors by key). `decode_one` puts the answer into the meta of the certificate (`cross`) and marks the card; `render_chain` names it in the diagram and draws the root of the stores beside it when that root is not among the certificates (`_cross_root_absent`); `_gov_cert_facts` names it in the ratings; `report_pdf` names it in the card title, the row *Type* and the certification path and adds the path browsers use. `$CROSS_CERT_NOTE` is the sentence that explains the word, on the page and in the report |
| Validity dates per store | `_cert_date_state`, `chain_validity`, `verify_trust_store` (two walks), `_trust_climb` (`$dated`), `trust_section` (`{validity}`, `{vcert}` per result; `$validity` chain-wide) | the dates are judged on the path of each store, never over the certificates of all paths; a path within its dates is looked for first, and an issuer outside its dates is used only when no other path reaches an anchor; the stores that reached an anchor decide while there is one; a CA certificate of the input outside its dates on no deciding path sets `$REQ_LEAF_VERDICTS{fp}{stale_cert}` (dimension *Supplied chain*). `_cert_date_state` fails closed: a readable date is judged, anything else, a value that is no certificate included, is `dates unreadable` |
| Step limit of the path search | `_trust_walk_steps` (400), `_trust_climb` (`$budget`), `verify_trust_store` (fourth return value), `trust_section` (`{stopped}` per result) | a search that ran into the limit reports "not reached" and the limit as fourth value; the row, an amber note and the PDF say that the result is incomplete, `$REQ_LEAF_VERDICTS{fp}{walk_stopped}` adds the dimension *Path search* |
| URI and rfc822 name constraints | `_nc_uri_host`, `_nc_base_host_match`, `_nc_uri_match`, `_nc_email_match`, `rfc5280_validate` | RFC 5280 4.2.1.10: the host of the URI's authority (never the text of the URI; an authority that parsers read differently gives none); a base with a leading period is a domain, without it one host; a URI without a host name under any URI constraint rejects the path. dNSName keeps its own rule (`_nc_host_match`) |
| Arguments of the path checks | `_trust_climb`, `verify_trust_store`, `rfc5280_validate`, `chain_validity`, `_cert_date_state`, `_der_validity`, the `_nc_*` matchers | each function is right on its own: a missing or wrong argument gives "not reached", "not valid", "no match" or `dates unreadable`, never a pass and never a warning; `_trust_climb` without `$accept` validates the path with `rfc5280_validate` |
| Distrust | `load_chrome_distrust`, `chain_distrust_info`, `_distrust_entry` | Chrome SCTNotAfter and full-distrust metadata |
| Revocation (CRL) | `crl_get`, `crl_status`, `_crl_result`, `_crl_load`, `_crl_verify`, `_crl_to_index`; scope: `_crl_scope`, `_crl_scope_problem`, `_crl_scope_file` | a self-signed root is not asked for (*not applicable*, `_crl_result`); cached serial index; signature-verified; a CRL that does not cover the certificate is passed over (`_crl_scope_problem`: delta CRL, limited by an Issuing Distribution Point, indirect, unknown critical extension, thisUpdate in the future) and the next distribution point is tried. `crl_status` takes `{ serial, is_ca }` for that; with a bare serial the kind is unknown and a CRL for one kind only is not used. The scope is kept in `<md5>.scope` beside the index (`_crl_scope_file`: "name=value" lines read by patterns, marked with the nextUpdate of the index it belongs to; no Storable) and joins the index in memory only, so the index file keeps its format; `crl_get` answers an index, or `TOOBIG` / `BLOCKED` / `UNVERIFIED` / nothing, and leaves the cause in `%CRL_WHY`; `crl_status` tries the next distribution point after `BLOCKED` or nothing and names every cause; `_crl_verify` returns `( $ok, $why )` |
| CRL CSV export | `crl_csv_download`, `_crl_spool_der`, `_csv_field` | spools the CRL DER content-addressed; streams the full revoked list as CSV |
| Revocation (OCSP) | `ocsp_check`, `_ocsp_do`, `_ocsp_outcome`, `ocsp_section`, `_trust_issuer_der` | RFC 6960 models 1+2; `openssl`-verified. The chain for `-CAfile` comes from the input, the CA cache and the customer directory; `_trust_issuer_der` adds an issuer (in practice the root) that only a trust store holds |
| CRL priming manifest | `_crl_manifest_feed`, `_crl_manifest_add`, `crl_urls_of`, `_leads_to_trusted_ca` | every CRL address of a checked certificate goes into `$CRL_URL_MANIFEST` for `prime_trust.pl --crl`; an address from a certificate that leads to a CA of a trust store is marked `trusted-ca` (section 12 has the rule the primer applies) |
| Revocation in the Overall assessment | `_combine_revocation`, `_path_ca_revocation`, `_combined_verdict_model` | leaf: a verified *revoked* from CRL, OCSP or a bound staple wins, then a verified *good*; issuing CAs: the certificates between the leaf and each store's anchor are judged too (`{rev_ca}`), NOT VALID when every deciding store's path holds a revoked CA, a caution when only some do |
| Policy cautions in the Overall assessment | `trust_section` (writes `$REQ_LEAF_VERDICTS{fp}{policy_validity}` / `{policy_eku}`), `_combined_verdict_model` | a caution the trust panel prints must show in the aggregate row: validity above the cap of the issue date always; more than serverAuth (`_eku_extras`) only when `notBefore` is on or after `$SERVERAUTH_ONLY_FROM`. `_validity_days` counts the period as the Baseline Requirements do |
| Outlook | `trust_section` (writes `$REQ_LEAF_VERDICTS{fp}{outlook}`), `_outlook_model`, `_combined_verdict_model`; `_eku_extras`, `_p256_ca_name`, `_next_validity_cap` | what changes for a publicly trusted leaf, from the path of the Chrome store when there is one; information only: the model gets `{outlook}`, never a dimension. `$SERVERAUTH_ONLY_FROM` and `$CHROME_P256_CA_END` are the two dates of the Chrome Root Program; when Chrome ships the P-256 change, a verdict can replace the line |
| NIST dates | `_nist_key_status`, `_curve256_tier`, `_classic_ok`, `_nist_row`, `_nist_cert_args`, `_nist_csr_args`, `$NIST_TIMELINE_REF` | the one place for the transition dates; the rows of the key boxes, `_ssh_key_rating`, `_ssh_rating`, `_pgp_key_rating` and the security notes read them there. State, tier and text are those of the year of the clock, read at each call: 256-bit curves turn legacy in 2028, RSA and the longer curves in 2033. Every function takes a year for the tests, as its last argument; `_curve256_tier` takes it first and then the name of the curve or algorithm, which decides the wording: "(NIST)" only for the curves NIST names a date for (P-256, Ed25519), "as P-256 (NIST names no date for this curve)" for Curve25519, brainpoolP256r1 and secp256k1. `_pgp_curve256` returns that name for an OpenPGP key |
| Trust store safety | `_trust_path_safe`, `_web_writable`, `_trust_store_candidates`, `trust_store_problems`, `trust_unsafe_banner` | a store the web server user can write (directory or a file read from it) is not loaded; `%TRUST_UNSAFE` holds the refused kinds for the request and `page_head` prints the banner on every page |
| Reference file safety | `_ref_file_refused`, `ref_file_problems`, `ref_unsafe_banner` | the same rule for `ct-logs.tsv`, `chrome_distrust.tsv` and `mozilla-tls.json` (or the configured paths): the three readers (`_ct_logs`, `load_chrome_distrust`, `_cipher_policy`) ask first, drop a copy held in memory and behave as not primed; `%REF_UNSAFE` holds the answers for the request; `_primed_data_status` reports `unsafe` |
| Child processes | `openssl_exec`, `_exec_limit`, `_exec_timed_out` | `openssl` is the only program run for key files; every run has a time limit (`EXEC_TIMEOUT`, or the caller's longer one); exit code -2 = stopped at the limit |
| Key-derivation cost | `_kdf_cost_problem`, `_kdf_costs`, `_p12_mac_iterations`, `_ppk_cost_problem`, `_ber_hdr` / `_ber_end` / `_ber_uint`; `_kdf_refusal_reason`, `_kdf_refusal_parts`, `_kdf_refusal_html`, `_kdf_refusal_text`, `_kdf_or_esc`, `_num_grp` | reads the iteration count or memory a key file asks for, without the password, and refuses above the limits before anything is derived; the refusal sentence is turned into the full message (what happened, what the number means, what to do) as HTML or as text |
| Lookup pinning | `_pin_request`, `_pin_sock_opts`, `_pinned` | direct route only: `http` by URL rewrite, `https` at the socket |
| Temp directory | `conv_tmp_dir`, `conv_tmp_banner`, `conv_tmp_reap` | `CONV_TMP` is used only when it can be examined, is ours and is not group- / world-writable; otherwise a private fallback, with the reason in `$CONV_TMP_PROBLEM`, one error-log line per worker and a banner on every page (`page_head`) |
| PDF export | `emit_pdf_report_button`, `pdf_export_form`, `pdf_report_download` | the report is stored as a bundle; the page carries a POST form with the token, never a URL; `pdf_report_download` serves a POST only |
| CT / SCT | `_sct_entries`, `_sct_verify`, `_sct_badge`, `_ct_logs`, `ct_policy_verdict`, `_ct_policy_badge` | display only; section 9 |
| CMS / PKCS#7 | `cms_summary`, `_cms_*`, `cms_decode_page`; certificates: `_cms_cert_ders`, `_cms_embedded_certs` | BER -> DER fallback via `openssl cms -cmsout`; the certificate set of a SignedData is read from the structure (`_cms_cert_ders`: a list, `[]` for none, `undef` when it cannot walk the message), `openssl pkcs7 -print_certs` only as the fallback, and no other content type is asked for certificates; at most `$MAX_BLOCKS` are decoded, a warning names the rest For each signer `_cms_signed_attr` reads the `messageDigest` attribute; the page compares it with the hash of the attached content (a comparison of hashes, no signature check). `AuthEnvelopedData`, `DigestedData`, `CompressedData` and a message in its S/MIME wrapper (`_cms_input_der`) are read too |
| Cisco config extractor | `_cisco_extract_certs`, `_cisco_to_pem`, `_form_cisco` | unpacks hex-DER certs from an IOS / IOS-XE / ASA config; the resulting PEM is appended to `$cert_in` and flows through the normal `decode_one` pipeline (no dedicated result page) |
| CSR generate | `csr_form_page`, `csr_generate_page`, `csr_build`, `_csr_newkey`, `_csr_result_render`, `csr_result_page` | `openssl` for key + request; `_csr_result_render` draws the result page and `csr_result_page` re-renders it from the posted PEM without generating again (the *Back to the generated CSR* button) |
| CSR mail | `csr_mail_page`, `_mail_build`, `smtp_send`, `_csr_mail_followups`, `_csr_mail_key_panel`, `_csr_key_tok_state`, token helpers | opt-in `$ALLOW_CSR_MAIL`; the key-bundle token (`p_mail_keytok`) is threaded through compose, preview and send so the key panel stays available |
| PKCS#12 | `decode_pfx`, `pfx_components`, `make_pfx`, `_p12_protection` | HTTPS only; `Crypt::OpenSSL::PKCS12` + `openssl`. `_p12_protection` reads from the DER how the file is secured (MAC hash and iterations or PBMAC1, the encryption scheme of each bag with a level, the smallest iteration count) for the rows *Password / MAC*, *Encryption*, *Key derivation* and *Protection*; no MAC and a MAC that does not match are named |
| Java KeyStore | `decode_jks`, `jks_list`, `jks_extract_key`, `make_jks`, `_jks_scan`, `_jks_mac_ok`, `_jks_open_key`, `_jks_key_cost`, `_jks_parse`, `_jks_build`, `_jks_pkcs8`, `_jks_skip_sealed`, `_jks_pw_units` | HTTPS only; read and written by the tool itself (CryptX), in memory, no Java and no temp file; structure first, store password second, a key only on demand; RSA, EC and DSA keys; JCEKS secret-key entries are stepped over and listed |
| Java KeyStore: List entries | `jks_list_request`, `jks_inventory`, `_jks_cert_brief`, `_jks_pw_text`, `_jks_list_table`, `_json_ascii`, `_jks_list_script`, `_form_jks` | the button `p_jkslist`: JSON for the page script (`p_jkslist=json`), else a bare page for the inline frame; password state per key within `$JKS_LIST_BUDGET`; no key material in the answer, nothing stored |
| Failure reasons | `_fetch_fail_reason`, `_conn_failed`, `cert_sig_unchecked`, `_aia_note`, `%CERT_SIG_WHY`, `%CRL_WHY`, `%AIA_WHY` | why a check did not run or a lookup gave nothing, per request; the pages say "not checked: reason" in place of a negative, and name host and cause of a failed lookup |
| Key conversion | `conversion_panel`, `key_convert_file`, `key_to_pkcs8`, `chain_to_p7b_der` | downloads gated; conv temp dir |
| Online check | `online_fetch_chain`, `openssl_sclient`, `_parse_sclient_*`, `server_report_rows`, `_cipher_hs2_state`, `_cipher_name_by_code` | opt-in `$ENABLE_ONLINE_CHECK`; two handshakes: the session facts come from the first, staple and trace from the second, and the second's cipher code is joined to the Cipher row only when `_cipher_hs2_state` says both negotiated the same suite. When OpenSSL ends the first handshake over weak parameters (`_sclient_hs_reason`), it is repeated once at security level 0 and the Server box says so (`hs_weak`, or `hs_failed` when the certificates arrived and no handshake was completed). `_tls_more_groups` adds the groups OpenSSL does not offer by itself (ML-KEM alone, brainpool) to every offer |
| Cipher rating | `tls_enumerate`, `tls_enum_section`, `_rate_suite`, `_cipher_rating_summary`, `_tls_enum_ask`, `_tls_enum_status_text`, `_tls_enum_partial_text` | Mozilla policy JSON (parsed once, memoised); the `_cipher_attrs` suite classifier is memoised by name; each protocol row carries `partial` (`cap` / `budget`) when its suite list may be incomplete, and a protocol the time budget no longer covered has status `skipped`. Every question of the scan goes through `_tls_enum_ask`, which tells a refusal from a failed connection (control handshake; `$ctx->{down}` ends the scan: status and partial `failed`) and from a version the local OpenSSL rules out (`blocked`); the texts are in `_tls_enum_status_text` and `_tls_enum_partial_text`, for page and report |
| Government ratings | `_gov_run`, `gov_rating`, `gov_rating_ssh`, `_gov_ssh_facts`, `_gov_rows`, `_gov_matrix`, `gov_section`, `_pdf_gov`, `_gov_rules`, `_gov_rate`, `_tls_enum_groups`, `_tls_group_list`, `_tls_enum_kx_legacy`, `_gov_kx_name`, `_gov_cert_facts`, `_gov_where` | the rules are one table (`$GOV_RULES`, agencies in `@GOV_AGENCY`, day of the last comparison in `$GOV_ASOF`); `gov_rating` is a pure function over the facts and `_gov_matrix` turns its result into the table, both used by the page and by `_pdf_gov` for the report; SSH has its own table and agencies (`$GOV_SSH_RULES`, `@GOV_SSH_AGENCY`) and shares everything from `_gov_rows` on; one option of the form (`p_govrate`, the same name in both tools) asks for page and report; the groups of TLS 1.3 are found by elimination (`_tls_enum_groups`), the key exchange of TLS 1.2 and older comes from the rows of the scan (`kx`, rule kind `kx12`: a curve, or `DH-<bits>`); `{of}` of the facts names the certificates behind a value, a cross-certificate by `_store_roots_for` (shared with the chain diagram); no verdict reads the result. See 15.5 |
| Quantum-safe algorithms | `_pq_table` / `%PQ_ALG`, `_pq_alg`, `_pq_oid`, `_pq_size_text`, `_pq_spki`, `_sig_verify_raw`, `_pq_key_load`, `_pkcs8_pq_alg`, `_tls_more_groups`, `_csr_pq_algs` | `%PQ_ALG` is the one place for names, sizes and OIDs and feeds `%ALG_OID`, `%SIG_ALG_PARTS` and `%SPKI_ALG`; signatures and keys go through the `openssl` binary (`openssl_cap('pq')`, 3.5 or later), at most `_sig_run_limit()` signature checks per request; a key is a `DecodeCer::PqKey`, which answers the calls of a CryptX key object |
| Grouped security notes | `_issue_notes_section`, `_tls_issue_defs`, `_tls_issues`, `_tls_leaf_sig_info`, `_tls_issue_section`, `_ssh_audit_issue_defs`, `_ssh_audit_issues`, `_ssh_audit_issue_section` | one renderer for both tools; the `*_issue_defs` tables hold the reviewed descriptions, the detection is driven by `_cipher_attrs` (TLS) and the rating table (SSH); advisory only |
| SSH Key-tools | `sshkey_result_page`, `sshkey_decode_page`, `_ssh_load_any`, `_ssh_emit`, `_ssh_decode_meta`, `_ssh_key_rating`; `_ssh_openssh_priv`, `_ssh_openssh_v1_pub`, `_ssh_openssh_v1_decrypt`, `_ssh_openssh_v1_plain`, `_ssh_have_bcrypt` | CryptX only, no `ssh-keygen`; OpenSSH + PuTTY `.ppk` v2/v3; HTTPS only for private keys. `openssh-key-v1` is read and written here, encrypted too (bcrypt + AES-CTR/CBC): `_ssh_openssh_v1_decrypt` returns the private section or the reason, `_ssh_openssh_v1_plain` rebuilds an unencrypted file from it for CryptX, `_ssh_openssh_priv` writes aes256-ctr with `$SSH_BCRYPT_ROUNDS`. `_ssh_have_bcrypt` is true from CryptX 0.088 (`bcrypt_pbkdf`); without it `_ssh_load_any` hands an encrypted file to the key classes as before (the round limit is checked first, the comment stays unread) and `_ssh_emit` falls back to the PEM form with `priv_note = 'old_pem'` |
| Reference data | `_form_refdata`, `_primed_data_status`, `_primed_data_alerts`, `_ssh_audit_generated` | one row per dataset (`off` / `missing` / `stale` / `ok`); a row with a `stamp` code ref takes its age from the data's own timestamp (SSH ratings: the `# generated:` header) instead of the mtime; only `alert` rows feed the tiles warning box |
| SSH cipher test | `ssh_audit_page`, `_ssh_audit_verdict` (the overall assessment, for page and report), `ssh_audit_ratings_page`, `_ssh_audit_probe`, `_ssh_audit_v2_kex`, `_ssh_audit_parse_kexinit`, `_ssh_audit_rate`, `_ssh_audit_db` (cache keyed on path, mtime and size), `_ssh_db_note` (time and source of the ratings table, one line for page and report), `ssh_report_pdf` | opt-in; reads the cleartext handshake only; `_ssh_audit_v2_kex` starts one key exchange to see the host key, the RSA size and the smallest prime of the group exchange (at most one more connection for the sizes); `_ssh_audit_rate` takes the result of the probe to rate by size and to leave out MACs that are never used (`_ssh_aead_only`); `_ssh_audit_db` overrules ssh-audit for ECDSA host keys, `_curve256_tier` rates 256-bit curves by the year (the one place, used by `_ssh_rating` for algorithms in the test, the rating list and Cert-tools, by `_ssh_key_rating` for keys in Key-tools and Cert-tools, and by `_pgp_key_rating` for OpenPGP keys); own SSRF guard (`_ssh_audit_ip_blocked`, `_ssh_audit_port_ok`); ratings from `$SSH_AUDIT_DB` |
| SSH Cert-tools | `sshcert_decode_page`, `_ssh_cert_decode`, `_ssh_cert_verify`, `_ssh_cert_validity`, `_ssh_cert_window`, `_ssh_cert_verdict` | OpenSSH certificates of every key family; optional signature check against pasted CA keys; the overall assessment is a pure function, drawn by `_ssh_audit_verdict_html` like that of the cipher test |
| Identity / purpose | `identity_match`, `_ip_eq`, `_ip_ntop`, `_purpose_verdict` | section 8 |
| JWK / JWKS | `jwk_decode_page`, `_render_jwk_key`, `_jwk_spki`, `_jwk_matches_cert` | x5c re-enters `decode_one` |
| Decode box: public keys, parameters, OCSP | `extract_pubkey_blocks` / `decode_pubkey` (`_spki_info`, `_pkcs1_pub_to_spki`), `extract_param_blocks` / `decode_dhparams` / `decode_ecparams` (`%DH_KNOWN_GROUP` keyed on SHA-256 of p), `extract_ocsp_blocks` / `decode_ocsp_resp` (`_ocsp_resp_parse`, `_ocsp_match_cert`, `_ocsp_signer_check`), `_cert_aux_parse` / `_cert_aux_rows`, `_der_kind` | `extract_blocks` turns a TRUSTED CERTIFICATE into a plain CERTIFICATE and keeps its trust settings in the request-scoped `%REQ_CERT_AUX` for `decode_one`; `_der_kind` recognises uploaded binary OCSP / SPKI / PKCS#1 / DH / EC files in Perl before `normalize_blob`'s openssl tries; OCSP signatures reuse `%SIGALG` and `cert_pubkey` `decode_dsaparams` shows `DSA PARAMETERS`; `_pubkey_warnings` also names an EC point that is not on its curve (`_ec_point_off_curve`) |
| JWT / JWS decoder | `jwt_decode_page`, `_jwt_tokens`, `_jwt_keys`, `_jwt_evaluate`, `_jws_key_fits`, `_jws_verify`, `_jwt_render` | `%JWS_ALG` maps each `alg` to family, hash and description; keys become SPKI DER (`_jwk_spki`, `_pubkey_block_spki`, `_spki_from_cert_der`) and are checked with CryptX, ML-DSA with `_sig_verify_raw`; the HMAC secret is read only over HTTPS; an `x5c` chain re-enters `decode_one` + `chain_controls` like the JWK tool; no PDF by design |
| OpenPGP Key-tools | `pgp_decode_page`, `pgp_parse_input`, `pgp_parse_sigs`, `_pgp_sig_evaluate`, `_pgp_render_sig`, `_pgp_dearmor`, `_pgp_packets`, `_pgp_group`, `_pgp_verify` / `_pgp_pk_verify`, `_pgp_evaluate`, `_pgp_assessment`, `_pgp_issues`, `_pgp_render_key`, `_pgp_sig_what` / `_pgp_uid_sig` / `_pgp_uid_expiry` (what page and report say about a signature and a user ID, one source for both), `pgp_report_pdf` | pure Perl + CryptX (ML-DSA and SLH-DSA of RFC 9980, `%PGP_PQ`: `openssl`), no `gpg`; public keys only (`_pgp_group` refuses tag 5 / 7); `_pgp_evaluate` decides which user IDs, subkeys and revocations count from the verified self-signatures; the security notes reuse `_issue_notes_section`; the PDF is served through the shared `?pdf=` token with its own `pdf_name` |
| Download | `handle_download`, `stream_download`, `conv_bundle_*`, `_bundle_pack`, `_bundle_unpack`, `_bundle_crypt`, `_key_tokens_post_only` | token-bundled file downloads; a bundle is encrypted JSON text (strings marked `b:` / `u:` and Base64-coded), a token for key material is read from a POST only |
| Discard now | `handle_discard`, `conv_bundle_discard`, `_discard_item`, `_discard_form` | deletes the bundle of a token before its time is up; a row in the download form (`cv_discard`), or a one-button form where the page has a token but no download form; answers with a short page, no script |
| OpenSSL text for a page | `_openssl_reason` | what OpenSSL wrote to stderr as a short text: the reasons of the error queue, no source file, no path of a temp file, no prompt; used by `openssl_run`, `make_pfx`, `csr_build`, `_csr_newkey`, the PKCS#12 reader and the signature check. `_clean_err` is for Perl module errors |
| Request temp files | `req_tmp_cleanup`, `@REQ_TMP`, `$REQ_TMP_PID` | every `File::Temp::tempfile` enters its path; removed at the start of the next request of the worker and in the `END` block (CGI: process exit, Registry: after each request); bundles are never in the list |
| PDF report export | `report_pdf`, `pgp_report_pdf`, `ssh_report_pdf`, `_pdf_kit`, `_pdf_text`, `_pdf_paths`, `_page_rows`, `_pdf_obj_add`, `_pdf_short_value`, `_pdf_container_rows`, `pdf_offer`, `emit_pdf_report_button`, `pdf_report_download`, `pdf_report_checkbox`, `server_report_rows` | opt-in `$HAVE_PDF`; renders the `cert_fields` model + server/ciphers/trust/key/match context to `PDF::API2`; token-served as `application/pdf`. All three reports draw through `_pdf_kit`: headings are held back until the next block is drawn, table cells wrap, every text goes through `_pdf_text` (no direct `$txt->text` with data from outside). What the page says already is taken over with `_page_rows` instead of being worked out again. `pdf_offer` prints the button or the reason why there is none. `emit_pdf_report_button` is shared by the decode, PFX, JKS and live-server result pages (one report, same shape everywhere), reading the request-scoped `@PDF_*` rows cleared by `_pdf_rows_reset`: `@PDF_LEAVES` holds assessment, trust table, notes and path checks of each server certificate, `_pdf_revocation_rows` the CRL and OCSP results (the page and the report share one OCSP query through `_ocsp_rows`). A text of the Overall assessment that points to another part names a heading that both the page and the report have. `server_report_rows` is the shared model for the online check's **Server** box (HTML box + PDF). The protocols/ciphers section reuses `_rate_suite` / `_cipher_policy` so its ratings match the page What is no certificate reaches the report as the rows of its box on the page: `decode_csr` fills `@PDF_CSR_ROWS`; the parameter, CRL and OCSP response views call `_pdf_obj_add($out)`, which fills `@PDF_OBJ_ROWS` (headline, rows; long numbers and lists shortened by `_pdf_short_value`); the key views put the rows of their box into `{extra}` of their `@PDF_KEY_ROWS` entry. The PKCS#12 and keystore pages pass the rows of their summary table as `container` (`_pdf_container_rows`). A new view that shall be in the report calls `_pdf_obj_add` before it returns; `_pdf_rows_reset` empties the lists for every result page |
| Rendering | `page_head`, `page_foot`, `row`, `row_text`, `row_copy`, `esc`, `_render_tiles`, topnav helpers | section 10 |
| Config viewer | `config_page`, `_cfg_is_secret`, `_cfg_redact`, `_cfg_mask_proxy`, `%CFG_DEFAULT` | `?config`, gated by `$ALLOW_CONFIG_DISPLAY`; secrets redacted |

## 8. Service identity and purpose (the two 2024/2025 additions)

Two leaf-level checks live outside the trust verdict on purpose, because they
answer a different question than "does this chain reach a root".

- **`identity_match($host, $dns_aref, $ip_aref, $cn, $strict)`** returns
  `($matched, $how)` with `$how` one of `san-ip`, `san-dns`, `cn-ref`, `none`,
  `invalid`. It
  compares a requested host or IP against the leaf's SANs with RFC 6125 / RFC
  9525 rules: an IP matches only an `iPAddress` SAN, compared by packed bytes
  (`_ip_eq` via `inet_pton`, so `::1` equals the long form); a DNS name matches
  `dNSName` SANs only (RFC 9525 / browser behaviour); the CN is never a positive
  match, but a would-be CN match is reported as a reference (`cn-ref`) unless
  `$strict` suppresses it. There is
  no DNS resolution. The match is a pure string/byte comparison of what the user
  typed against what the certificate asserts.
- **`_purpose_verdict($leaf_eku, $survive_eku, $ku_bits, $purpose)`** returns
  `($ok, $detail)`: whether the leaf is usable for a named purpose
  (serverAuth, clientAuth, codeSigning, emailProtection, timeStamping,
  OCSPSigning). It checks the purpose OID is in the leaf EKU (`%PURPOSE_OID`),
  survives EKU nesting up the chain, and is compatible with KeyUsage
  (`%PURPOSE_KU`, `_cert_ku_bits`).

Both render as their own rows in `decode_one`, driven by the request-scoped
`$CHECK_HOST`, `$IDENTITY_STRICT` and `$CHECK_PURPOSE`. `_purpose_verdict` is
deliberately rendered leaf-only in `decode_one`, not inside `rfc5280_validate`,
because the latter is store-gated and would not render without a trust store
present.

## 9. Certificate Transparency

Two layers, both display only (they never change the trust verdict):

- **Per-SCT verification.** `_sct_entries` parses the embedded
  SignedCertificateTimestampList. For each SCT, `_sct_verify` rebuilds the RFC
  6962 signed blob (precert TBS via `_tbs_without_sct`, issuer key hash) and
  verifies the signature against the log's key from `_ct_logs`. `_sct_badge`
  renders the result: `signature valid`, `INVALID`, or `not verified` for an
  unknown log or an absent issuer. A stale log list under-claims (`not
  verified`) rather than raising a false `INVALID`.
- **Aggregate CT policy.** `ct_policy_verdict($results, $lifetime_days)`
  applies the rule of Chrome's `chrome_ct_policy_enforcer.cc`: enough SCTs by
  certificate lifetime (2 up to exactly 180 days, else 3), from at least
  `$CT_POLICY_MIN_OPERATORS` distinct log operators, one of them from a log
  accepted today (usable/qualified/readonly). An SCT of a retired log counts when
  it and the earliest SCT of the certificate are older than the retirement; a
  rejected log never counts, a pending one is undecided.
  It returns a three-way verdict: compliant, not compliant, or indeterminate.
  Indeterminate is the important subtlety: if the leaf would pass only when the
  undecided SCTs are credited (issuer absent, so they could not be checked, or a
  retired log without a date in a table written by an older primer),
  the verdict is indeterminate, not a false "not compliant". It is computed for
  the leaf only.

The log table `ct-logs.tsv` is written by `prime_trust.pl` and read by
`_ct_logs`, which splits each row into `{key, state, desc, operator, retired}`. The
`operator` column (the 5th field) feeds operator diversity. The 6th field exists for
a retired log only: the time of its retirement (`_iso_epoch` reads it).

## 10. Rendering layer

Output is assembled as HTML strings, not through a template engine.

- **`page_head` / `page_foot`**: the chrome (head, nav, footer, CSP nonce,
  asset versioning via `$ASSET_VER`).
- **`row` / `row_text` / `row_copy`**: the key/value row primitives used
  throughout the per-certificate and per-message tables. `row_copy` adds a copy
  button.
- **`esc`**: HTML-escape. Every value interpolated into output goes through it.
  This matters for the memory of past bugs: a detail string that already
  contains an HTML entity will be double-escaped, so detail strings use plain
  characters (a literal `-`, not `&ndash;`) and `esc` adds the escaping once.
  When you build a detail string that `esc` will later process, keep it plain
  text.
- **`_render_tiles`, `_tool_topnav`, `_result_topnav`, `_result_header`**: the
  tile picker and the per-tool navigation. The page-header rule is fixed: an
  entry form or viewer prints `_tool_topnav` (the *← Tools* link) and its
  `.tool-section` box, with no `<h1>`; every result or error page prints
  `_result_header($query, $title)`, which is the `<h1>` followed by
  `_result_topnav` (*New query* + *← Tools*). The launcher is the only other
  page with an `<h1>`.
- **`_tool_form_again`, `_tool_unavailable`**: the two answers that are not a
  result. A submission that cannot be run (empty, or input that was refused)
  gets `_tool_form_again($query, $tool, $level, $html)`: `_tool_topnav`, a
  `warn` or `error` banner, the tool's form and `page_foot(new_query => 0)`. A
  tool that cannot run on this server gets `_tool_unavailable($query, $tool,
  $msg)`: `_tool_topnav`, an error banner and the page foot, no form. Only the
  shared helpers print *New query* (`_result_topnav`, `page_foot`,
  `chain_controls`); `t/43-tiles.t` checks that no page adds its own. The
  order of `_tool_defs` is the tile order (files, other formats, live checks,
  reference) and is fixed by the same test.
- **Colors of boxes and tiles**: `page_head` sets the class `grp-work`, `grp-live`
  or `grp-ref` on `<body>`, from the tool of the page (`_current_tool`,
  `_tool_group`). `decode_cer.css` has one set of `--box-*` and `--tile-*`
  variables per class, and `.tool-section` and `.tool-tile` use only these. So
  forms, results and error pages need nothing of their own. The red box for key
  material (`.conv-section`) keeps its colors. A new tool is green until its id
  is in the `tools` list of another section in `_tool_groups`.
- **`_form_action`**: every `start_form` / `start_multipart_form` passes
  `-action => _form_action()`. Without it CGI.pm falls back to `self_url` when
  `REQUEST_URI` is unset and writes all posted fields into the form's action URL.
- **No inline `style` attributes.** Presentation lives in `decode_cer.css`; the
  markup carries classes only (`_tier_class` maps a rating tier to its class).
  The one exception is the CSR e-mail body (`_csr_mail_card` / `_csr_mail_html`),
  because mail clients ignore stylesheets. `t/105` enforces both this and that
  every `var(--x)` used in the stylesheet is defined.
- **Viewer helpers** (`_viewer_*`, `_vidx*`, `_trust_row_html`): the trust-store
  and cached-CA browsers.

## 11. Security model (where to be careful)

- **SSRF.** Any outbound fetch (CRL, OCSP, AIA, online check, prime) goes
  through `url_is_safe` / `_ip_is_blocked` / `_pin_request` and the routing in
  `route_for_host` / `safe_lwp_get_routed`. `_ip_is_blocked( $ip, $allow )`
  refuses loopback, link-local, multicast and reserved addresses always.
  `_internal_rule( $host, \@ips )` gives `$allow` for the internal ones: `1` the
  target is in `$LOCAL_NETWORK` (all pass), `2` `$LOCAL_NETWORK` is empty (all
  pass but the ranges in `$PRIVATE_NETWORK`), `0` a list is set and does not cover
  the target (none pass). "Set" goes by the text, not by the parsed entries: a
  list with a typing error must not open anything. The primer has the same rule
  (`_crl_url_refused`); `t/145-internal-hosts.t` compares both address by
  address. Do not add a raw `LWP` call;
  route through these. On the direct route the request goes to the address
  `url_is_safe` returned: `_pin_request` rewrites an `http` URL to it (name in
  `Host`), and for `https` `_pinned` runs the request with the socket options of
  `_pin_sock_opts` (`PeerAddr`, `SSL_hostname`, `SSL_verifycn_name`: all three,
  or SNI and the certificate check go wrong) appended to
  `@LWP::Protocol::http::EXTRA_SOCK_OPTS`. A new LWP call has to be wrapped in
  `_pinned` as well. `t/119-https-pin.t` proves the pin on the installed
  modules against a local TLS server.
- **Same-origin write gate.** State-changing actions (downloads that write temp
  files, mail) check `$REQ_WRITE_OK`, set by `_same_origin_post`, so a
  cross-origin POST cannot trigger them. The verdict comes from
  `Sec-Fetch-Site` (only `same-origin` passes), else from the `Origin` host,
  else from the `Referer` host; a POST with none of the three (a script) passes
  only when `$ALLOW_HEADERLESS_POST` is set. End-to-end tests therefore send
  `HTTP_ORIGIN` and `HTTP_HOST`, as a browser would.
- **Trust stores must not be web-writable.** `_trust_path_safe` decides whether
  a store may be loaded: the directory and every file read from it are checked
  with `_web_writable` (group- or world-writable, or owned by the effective
  user with the owner write bit). A refused store is recorded in
  `%TRUST_UNSAFE` for the request; `trust_store_problems` runs the same checks
  for every configured store without parsing anything, and `page_head` prints
  `trust_unsafe_banner` on every page. There is no override. Tests build their
  stores in a directory of their own and call `seal_trust` (testlib) on it,
  because the user running the tests is "the web server user" there.
- **Reference files must not be web-writable either.** The CT log list, the
  Chrome distrust list and the TLS policy decide what a page says, so their
  readers call `_ref_file_refused( $label, $path )` before they look at the
  file or at a copy in memory: the file and its directory go through
  `_web_writable`. A refused file reads as "not primed"; the answer is kept
  in `%REF_UNSAFE` for the request (reset in the dispatch, next to
  `%TRUST_UNSAFE`), and `page_head` prints `ref_unsafe_banner`. A new reader
  of a file that `prime_trust.pl` writes has to make the same call. A test
  that gives a reader a fixture seals its directory, as for a trust store
  (`t/09`, `t/131`).
- **Child processes have a time limit.** `openssl_exec` sets `alarm` in the
  child before `exec` (the timer survives `exec`; the signal is unblocked and
  set to its default action first, both are inherited). `openssl` is the only
  program the tool executes (t/120 asserts it). A stopped run returns exit code -2
  (`_exec_timed_out`); do not retry such a run with other options and do not
  fall back to an in-process reader (`_pfx_extract_cli` returns a third value
  for that). A step that is slow by nature passes `{ timeout => N }`.
- **A keystore is read in three steps, and only as far as needed (K11).**
  `_jks_scan` reads the structure and derives nothing. `_jks_mac_ok` checks
  the store password; with a wrong one nothing else happens. `_jks_open_key`
  opens ONE key. The import (`jks_extract_key`) opens the key that was asked
  for; the list (`jks_inventory`) tests passwords within `$JKS_LIST_BUDGET`
  JCEKS iterations per request. `_jks_parse` (scan, store check, keys within
  a budget) is for tests and tools; no page path calls it (t/125 asserts
  that). Never add a loop that opens every key of an uploaded keystore: the
  file states the cost of each one.
- **A check that did not run is not a negative result.** `cert_signed_by`
  answers 0 when nothing was proven, and keeps the reason in `%CERT_SIG_WHY`
  when the check did not run (OpenSSL failed or timed out, unknown
  algorithm). Code that is about to print a negative ("does NOT verify",
  "was not issued by") asks `cert_sig_unchecked` first. The same for
  `_crl_verify`, which returns `( $ok, $why )`. A failed lookup records its
  cause (`%CRL_WHY` per URL, `%AIA_WHY` per certificate) through
  `_fetch_fail_reason`, which answers in fixed phrases and passes nothing
  from a server on except a reduced HTTP status text, and no resolved
  address. A request the SSRF guard did not send is told by its cause as
  well: a name that does not resolve is not called "blocked".
- **Java keystores are handled in the web process.** `_jks_scan` reads JKS
  and JCEKS, `_jks_build` writes them; nothing is executed and nothing is
  written to disk (`decode_jks`, `make_jks`). An alias is only compared and
  printed (escaped), so it may contain anything. Passwords become UTF-16 code
  units the way Java sees them (`_jks_pw_units`: UTF-8 in, surrogate pairs
  out). A JCEKS secret-key entry is a Java-serialised object without a
  length; `_jks_skip_sealed` follows the object stream to find the next entry
  and builds no object. `make_jks` applies Java's password rules (6
  characters; JCEKS printable ASCII only), because a store that breaks them
  cannot be opened by Java (6 characters is `keytool`'s minimum for a new
  password, not Java's; reading has no minimum). **No test starts Java.**
  Java is the reference as data: `t/data/jks/<set>.fix` holds keystores that
  `keytool` wrote, one set per Java, read through `t/jks-fixtures.pl`
  (`jks_fixture_sets`, `jks_fixture`). A set is made with
  `tools/gen_reference_keystore.pl --run` on a host that has Java; it checks
  every store it writes itself (magic and integrity value, computed in Perl)
  and leaves out what that Java cannot write. Tests loop over the sets and
  take what a set holds.
- **EC private keys leave with the named curve.** `key_traditional` asks
  CryptX for `private_short`; the plain `private` form writes the curve's
  full parameters, which Java and Windows refuse. Every key download starts
  from `key_traditional`, so there is one place to keep right.
- **Key derivation is checked before it runs.** A password-protected key
  states its own cost. `_kdf_cost_problem` reads it from the DER / BER without
  the password (`_kdf_costs`: every PBES1, PKCS#12-PBE, PBKDF2 and scrypt
  parameter block; `_p12_mac_iterations`: the PKCS#12 integrity check) and
  returns a refusal sentence above the limits (`$KDF_MAX_ITER` and friends).
  Call it before anything that derives in the web process: `decode_key`,
  `load_pk`, `_ssh_load_any`, `decode_pfx`, `pfx_components`. The PuTTY v3 and
  the JCEKS reader have their own checks (`_ppk_cost_problem`,
  `$JKS_MAX_ITER`), and so has the OpenSSH reader: `_ssh_openssh_v1_decrypt`
  refuses above `$KDF_MAX_BCRYPT` rounds before it derives (one round costs
  about as much as 2,000 PBKDF2 iterations). A page does not print the bare sentence: it hands it to
  `_kdf_refusal_html` (error box or banner, optional lead such as "Private
  key #1 was not opened.") or `_kdf_refusal_text` (a note, a text-only error);
  both take their content from `_kdf_refusal_parts`, which recognises the kind
  of file by the start of the sentence. A caller that receives an error text
  from below asks `_kdf_refusal_reason` whether it is a refusal. Numbers in
  these sentences carry thousands separators (`_num_grp`). Tests that load one
  of these routines pull the
  dependencies with `main::kdf_decls()`, tests that load a process runner with
  `main::exec_decls()`.
- **Splitting text is one forward pass.** A request may carry megabytes of
  text, so never restart a `BEGIN.*?END` pattern at every BEGIN (`m//g` with a
  lazy quantifier, or a `s/BEGIN.*?END//` loop) and never write `^\s*` under
  `/m`: on a flood of BEGIN lines whose END never matches, or of blank lines,
  both take time that grows with the square of the input. Find the BEGIN with a
  pattern and its END with `index()` or a second `m//g` from the same position
  (`extract_blocks`, `split_pem`, `_pgp_dearmor`, `_ssh2_blocks`), use
  `[ \t]*` for indentation, bound what goes into the CryptX key classes
  (`load_pk`, `_ssh_load_any`: one key is under 32 KiB), and cap the number of
  items a page decodes. `t/112-input-scaling.t` runs each splitter on 300 KB of
  such text.
- **Tokens never go into a URL.** A bundle token (key download, PDF report)
  is a bearer secret for its lifetime. Put it into a hidden field of a POST
  form (`cv_token`, `cv_from`, `p_mail_keytok`, `pdf`), never into a link: a
  URL ends up in the access log and in the browser history.
  `pdf_report_download` refuses a GET for that reason, and
  `_key_tokens_post_only` removes `dl`, `cv_token`, `cv_from`,
  `p_mail_keytok` and `cv_discard` from every request that is not a POST,
  once, right after `$REQ_WRITE_OK` is set, so no handler can read them from
  a query string. A new parameter that carries a key token goes into that
  list (`t/128`). A hand-off between two pages is a small POST form
  (`class="inline-post"`), not a link.
- **A bundle is data, not code.** `conv_bundle_store` writes JSON
  (`_bundle_pack`), `conv_bundle_load` accepts only what the writer produces
  (`_bundle_unpack`: objects with plain keys, arrays, `null`, strings marked
  `b:` or `u:`). Do not store anything else in a bundle and do not go back to
  `Storable` for a file that a request reads: `thaw` can create objects.
  `Storable` is left for the CRL serial index, a cache the tool writes for
  itself and that is far too large for `JSON::PP` (`t/129`).
- **OpenSSL's text does not go to the page as it comes.** It starts with the
  path of our temp file and continues with the error queue. Pass it through
  `_openssl_reason`, and where the tool knows more than OpenSSL says, word
  the message itself: `csr_build` returns a kind (`key`, `timeout`,
  `other`), and `csr_generate_page`, which knows whether the pasted key is
  encrypted, turns `key` into "could not be opened with this password" or
  "could not be read" (`t/133`). `handle_download` checks first that the
  page holds what the file needs, and sends a file only when it has content
  (`t/134`).
- **Every temp file is entered in `@REQ_TMP`.** Write
  `push @REQ_TMP, $path;` right after `File::Temp::tempfile`, and still
  `unlink` the file in the routine. The list is what removes it when the
  routine does not get that far: `req_tmp_cleanup` runs at the start of a
  request and in the `END` block, and only in the process that owns the list
  (a forked child inherits it and must not act on it). A file that has to
  outlive the request (a bundle, a cache entry) is not entered (`t/127`,
  `t/132`).
- **HTTPS-only tools.** Key decode, PFX, JKS and key conversion are gated on
  `is_https`, because they handle private keys. The tiles for them disappear on
  plain HTTP.
- **Constant-time compares.** Token checks use `_const_eq`.
- **Malformed input.** `_tlv` and the DER helpers are written to reject hostile
  ASN.1 (`t/70-dos-tlv.t`). Upload size is capped (`$MAX_POST`, `$MAX_BLOCKS`).

## 12. prime_trust.pl

The offline primer. It downloads the reference data the web tool reads and
verifies it before writing, so a bad download never replaces a good table:

- **CT log list** -> `ct-logs.tsv`. Fetches the Google list (optionally unions
  Apple's), fetches the detached signature, verifies it fail-closed (an invalid
  signature keeps the previous table), then writes one row per log:
  `log_id -> public key, state, description, operator`, and for a retired log the
  time of its retirement. The signing key is
  resolved through a fixed ladder (explicit config, bundled, pinned,
  one-time bootstrap then pin). `_ct_json_to_tsv` builds the rows.
- **Trust stores**: Mozilla, Chrome, Microsoft, Apple roots, plus the Chrome
  distrust metadata.
- **Mozilla TLS policy** -> the JSON the cipher rating reads.
- **CRLs** (opt-in, `--crl` / `PRIME_CRL`) -> `prime_crls()`. Harvests CRL URLs
  from the CDPs of the cached CA certs (`openssl x509 -ext crlDistributionPoints`),
  the `CRL_URL_MANIFEST`, and `PRIME_CRL_URLS`; for each it fetches (its own binary,
  proxy-aware fetch, not `fetch()` which base64-mangles binary), verifies with
  `openssl crl -CAfile <trust bundles, customer store, TRUST_CA, CA cache> -noout`
  ("verify OK"), indexes
  with `openssl crl -text`, and writes the **exact** Storable index `_crl_load()`
  consumes (`$CRL_CACHE/<md5(url)>.idx`, `{ nu, list, fmt=>'hex', v=>1, exp }`),
  clearing any `.toobig` marker. This is the one primer pass that writes a format
  owned by the web tool, so its index shape, the hex-serial normalisation
  (`uc`, strip leading zeros) and the `exp = min(nextUpdate, now+7d)` cap must stay
  in lockstep with `decode_cer.mpl` (`_crl_load` / `_parse_crl_text` / `_hexnorm`);
  `t/92-crl-prime.t` pins that contract. The verify/index binary is the configured
  `openssl` (`OPENSSL_BIN` / `--openssl`, else `/usr/local/openssl`, else `PATH`).
  Helpers: `_ossl` (run openssl, capture out/err/rc), `_ossl_stdin` (the same
  with the input on stdin, so no cache file is named on a command line),
  `_crl_build_cafile`, `_crl_pem_cert`, `_crl_harvest_urls`, `_crl_fetch_der`,
  `_crl_get_once`, `_crl_body`, `_crl_verify_der`, `_crl_issuer_name`,
  `_crl_index_der`, `_crl_date_epoch`, `_crl_store_idx`, `_crl_store_file`.
- **The scope file.** Beside each index the primer writes `<md5(url)>.scope`,
  the text file of the web tool's `_crl_scope_file()`: what the CRL covers
  (delta CRL, limits of an Issuing Distribution Point, indirect, critical
  extensions the tool does not know, thisUpdate). `_crl_scope_text` reads it
  from the DER of the CRL with a small reader of its own (`_der_tlv`,
  `_der_list`, `_der_oid_text`), not from the text of `openssl`, so that both
  programs write the same bytes for the same CRL; `t/158-field-audit.t`
  compares the two. It is written before the index. A change of the format
  has to be made in both programs.
- **Two certificates of one CA name.** `openssl crl -CAfile` looks the issuer up
  by name and takes the first certificate it finds. A CA renewed with a new key
  has two, with a CRL for each key, so one would never verify; a certificate
  planted in the CA cache under the name of a real CA would do the same.
  `_crl_build_cafile` puts the cache last and keeps all certificates in
  `@CRL_CA_DERS`; when the bundle does not verify the CRL, `_crl_verify_der`
  tries each certificate that bears the issuer name (`_crl_issuer_name`, compared
  as DER) on its own, 20 at most.
- **What comes from the web user is not trusted.** `$CA_CACHE`, `$CRL_CACHE` and
  the manifest belong to the web user, and the primer is root. Three rules
  follow, and a change here must keep all three:
  1. *Regular files only.* Everything read from those places goes through
     `_open_regular`: the name is judged with `lstat` and must be a regular
     file, the open uses `O_NOFOLLOW|O_NONBLOCK` where the system has them, and
     the opened file must be the one that was judged (device and inode), as in
     `_owner_repair_file`. A link is not followed and a named pipe cannot stall
     the job, with or without the two flags. `write_file` reads the old content
     the same way.
  2. *Root never thaws.* A Storable file runs code of the class it names when
     it is read. `_crl_idx_fresh` therefore forks; the child drops to the owner
     of the file (or `nobody`) with `setgid`/`setuid`, checks that root is gone
     and that no other group is left, reads the index with
     `_crl_idx_read_fresh` and answers by its exit status only. Where root
     cannot be given up (no `CAP_SETUID`/`CAP_SETGID`, a user namespace that
     forbids `setgroups`) the child reads nothing and the index counts as not
     fresh: the CRL is fetched again, which costs time and nothing else. Not root: read directly. The web tool keeps Storable for this index
     on purpose (it reads its own file); do not move that read back into the
     parent.
  3. *Addresses pass the guard.* `_crl_harvest_urls` records where each address
     came from (`%CRL_URL_SRC`: `static`, `cache`, `manifest`). `_crl_fetch_der`
     sends every address that is not `static` through `_crl_url_refused`
     (`_crl_addr_kind`: never / listed / private / public):
     - *never* (loopback, link-local, reserved), a user name in the address,
       another scheme: refused, always.
     - *private*: **not limited unless a list of internal destinations is
       set** (`LOCAL_NETWORK` or `--proxy-exclude`, `@PX_GLOBS` / `@PX_NETS`).
       An installation is not asked to enumerate its networks (a large site
       has thousands, and a list of them is never complete). With
       a list, a private address is fetched when `_px_host_is_local` covers
       the host or the address is marked as coming from a certificate of a
       trusted CA (`%CRL_URL_TRUSTED`).
     - *listed* (in `PRIVATE_NETWORK`, `_pn_in`): the same, list or no list.
     - The mark comes from the web tool. `_crl_manifest_feed` writes each CRL
       address of a checked certificate into the manifest, with the word
       `trusted-ca` behind it when `_leads_to_trusted_ca` finds a
       signature-verified way from the certificate to a CA of a trust store
       (customer store or public). Such an address was written by that CA,
       not by the uploader. The feed drops an address with a blank, a control
       or non-ASCII character or a user name, so the word cannot be brought
       in through an address; the primer accepts exactly "address" or
       "address, one blank, `trusted-ca`". A mark holds for the address it
       was given to and for a redirect on the same host, not for another host.
     - The web tool's own lookups (`url_is_safe`) have the same rule without
       the mark: it answers anyone at once, the primer fetches at night and
       keeps only a CRL that verifies. The web tool reads a primed index before
       it fetches (`_crl_load`), so with a list set, the revocation of a
       certificate of an internal CA outside the list is checked all the same.

     Redirects are followed by hand, at most five, each one judged again, and
     on the direct route the connection is pinned to the judged address
     (`@LWP::Protocol::http::EXTRA_SOCK_OPTS`). `_crl_fetch_der` returns
     `($body)` or `(undef, $reason)`; `prime_crls` counts a refusal on its own
     line.
- **The route of a CRL, and the other one.** `_crl_fetch_der` sends one request
  per hop (`_crl_get_once`); `_apply_proxy` picks the route, the exclude list
  first. When that gave no CRL (`_crl_body`: an error, or an answer that is no
  DER or PEM CRL), `_crl_other_route` names the route for one more try:
  *direct -> proxy* when a proxy is configured and the host could not be
  reached (LWP's `Client-Warning: Internal response`; a host that answers with
  a status has answered), *proxy -> direct* when every address of the host is
  internal, after any failure, because a proxy reports an unreachable host
  with a status or an HTML page of its own. Without the second case, a site
  with a proxy would have to list its networks after all. The web tool does
  the same: `safe_lwp_get_routed` for CRL and AIA, `_ocsp_do` for OCSP,
  `online_fetch_chain` for the live server check (`_all_internal`). A user agent
  that was given the proxy keeps it until `proxy( [...] => undef )` takes it off;
  `no_proxy()` without a domain does not (`apply_proxy_to_ua`). The guard has judged the
  address before the first try, so the other route is no way round it.
- **Invocation gate.** The primer does work only with an explicit `--run` (fetch +
  write) or `--dry-run` (fetch + verify, no write). A bare call, or `--help`, prints
  the usage screen, so an accidental run never touches the network or the cache. The
  container entrypoint passes `--run`.
- **Proxy routing** mirrors the web app. `_apply_proxy($ua, $url)` sends a fetch
  through `$proxy` unless the target host is in the proxy-exclude set, in which case
  it goes direct; with no proxy configured it falls back to `env_proxy`. The exclude
  set is the union of `LOCAL_NETWORK` (from the shared config) and `--proxy-exclude`,
  parsed by `_px_parse` into hostname globs (`@PX_GLOBS`) and IP/CIDR nets
  (`@PX_NETS`); `_px_host_is_local` matches the name, a literal-IP host, or a resolved
  address. This is a compact port of `decode_cer.mpl`'s `host_is_local` / `_ln_parse`,
  so an internal host in the list is reached the same way by both. CRL priming
  has a rule of its own for internal hosts that are not in the list (above).
  `t/94-proxy-exclude.t` pins the parser and the routing.

- **Ownership.** What the primer writes for the tool to read belongs to root
  (`write_file` without the hand-over flag). At the start of a run as root,
  `trust_owner_repair` hands every regular file in the trust directory back to
  root, and `ref_owner_repair` does the same for a `CT_LOG_LIST` or
  `CIPHER_POLICY_FILE` that lies elsewhere: exactly the paths given, nothing
  next to them. Both go through `_owner_repair_file`, which looks at the name
  with `lstat`, never follows a link, leaves a file with a second name (hard
  link) alone, and changes owner and mode on the opened file after comparing
  device and inode. No directory is changed; one that the web user can write
  is reported as failed. Keep it that narrow: the primer runs as root next to
  directories the web user owns.

The web tool never downloads any of this itself; it only reads what the primer
has written. Keep that split. A health view of what the primer has produced is
the `refdata` tool in the web app.

One ordering trap worth stating, because it bit this code once: a file-scope
`our %H = (...)` is **assigned when execution reaches it**, which for a helper
hash placed after the main passes is *after* those passes have already run. A sub
called during the passes then sees an empty hash. Keep such lookup data inside the
sub (or in a `BEGIN`), not as a top-level assignment below the main flow.

## 13. Documentation build

- **`render-doc.pl`** converts a Markdown file to `<name>.html` and a plain-text
  `<name>` fallback, using core Perl only (it must run on AIX/SLES with nothing
  extra). It embeds ```mermaid blocks for the browser to draw with the bundled
  `js/mermaid.min.js`; it does not rasterize. `make doc` runs it for each shipped
  document. The sidebar (`nav_html`) lists every chapter (H2) with its sections
  (H3) beneath; the script at the end of the page marks the entry whose heading
  was last scrolled past. `--served-in=DIR` names the directory the HTML page is
  served from: a link that starts with `DIR/` loses that prefix in the HTML
  (and keeps it in the text version), so the Markdown can link `help/x.pdf`,
  which is right in the repository, and the page in `help/` still finds the
  file beside it.
- **`tools/gen-help-pdf.sh`** (`make help-pdf`) regenerates the A3 PDFs under
  `help/` from the README mermaid blocks, using `mmdc` (mermaid-cli) and a
  headless Chrome. It is guarded: if either tool is missing it prints a notice
  and exits 0, leaving the committed PDFs in place. Run it only after changing a
  README diagram, and update the ordered block list at the top of the script (and
  the links in `README.md`) when you add, remove or reorder a diagram.

`README.md` is the single source of truth for the diagrams. The PDFs are a
pre-generated convenience, committed to the package.

**`print-docs/`** holds one A4 PDF for each Markdown document, all in one
directory and named after the document (`test-cert/README-test-cert.md` is
`print-docs/README-test-cert.pdf`). They are built out of tree with
[md2ibm](https://github.com/rainer-tammer/md2ibm-manuals) and added as finished
files: md2ibm is not part of the package, and no target and no test needs it.
Replace the PDFs for a release only, when the documents and `$VERSION` are
final; a development state keeps those of the last release. A new document needs
its PDF in `MANIFEST`; `t/141` checks the names, not the age.

## 14. Test suite

The suite is plain `prove`. `make test` runs `t/*.t`. There are two kinds of
test, and one harness that makes unit testing a CGI script possible.

### 14.1 The harness: testlib.pl

`decode_cer.mpl` cannot be `require`d, because that would run its request
dispatch. So `t/testlib.pl` reads the source text and evals the specific
declarations a test needs into the test's own package:

- **`grab('sub name')`** returns the source of one sub. It relies on a layout
  convention: a multi-line sub closes with a brace in column 0. A one-line sub is
  matched separately. If you write a sub whose closing `}` is indented, `grab`
  will swallow the following sub when both are loaded.
- **`grab('%NAME')`** returns an `our %NAME = ( ... );` table, multi-line
  (closing `);` in column 0) or one-line.
- **`load_decls('sub a', '%B', ...)`** evals the named declarations into the
  caller's package under `no strict 'vars'`, so a helper can reference tool
  globals it does not itself declare.
- **`find_openssl`** resolves the `openssl` binary for tests
  that shell out, honouring `DECODE_CER_OPENSSL` and
  preferring the private `/usr/local/openssl` 3.x build ahead of an old system
  `openssl`.
- **`cgi_run( $method, \@fields, cfg => $file, dir => $scratch )`** runs the
  real script as a CGI process and returns the body, or body and header block
  in list context. A POST sends the fields as a form body (as
  `multipart/form-data` when a field has a third element, the file name of an
  upload), any other method puts them into the query string. The `Origin`
  header is the tool's own, so a POST counts as same-origin.
- **The warning guard.** Loading `testlib.pl` installs a `$SIG{__WARN__}`
  handler (`pass_warning`). A warning "Use of uninitialized value" is printed
  as usual and remembered; `done_testing` (wrapped here) then adds one failing
  test that lists what was seen, so the file fails. A warning that comes
  later (an `END` block), or in a test with a fixed plan, is reported as a
  test more than planned. The tool's own error output counts too:
  `cgi_run` checks it, and a test with a runner of its own uses
  **`tool_out( $cmd, $dir )`** in place of backticks, or keeps the error
  output in a file and calls **`check_tool_stderr( $file )`**. Rules that
  `t/135` enforces: every test file loads `testlib.pl`; no test sends the
  tool's error output to `/dev/null`; a test that sets `$SIG{__WARN__}` for
  the whole file hands what it does not want to `main::pass_warning($m)`.
  A test that expects a warning catches it with `local $SIG{__WARN__}`.
- **`pq_decls()`** names the functions behind the quantum-safe algorithms, for a test
  that loads a function using them; `%PQ_ALG = main::_pq_table()` fills the table.
- **`quiet_run( @command )`** runs a helper program like `system()` in list
  form and keeps its error output off the screen: `openssl` prints the dots of
  a key generation and lines such as "Certificate request self-signature ok"
  there. The return value and `$?` are those of `system()`; when the program
  fails, its error output is printed after all. Use it for every `openssl` call
  that makes test material. It refuses to run the tool, whose error output is
  checked.
- **`seal_trust` / `unseal_trust`** make a directory look root-owned for the
  user running the tests (files `0444`, directory `0555`): needed for every
  trust store and reference file a test wants the tool to read.

The practical consequence: **keep top-level subs and `our %TABLE` declarations
in the column-0-closing-brace form**, or you cannot unit-test them and you may
break a test that grabs a neighbour. This is the single most important
contributor convention in the file.

A unit test looks like:

```perl
use lib 't'; require 'testlib.pl';
load_decls('sub _ip_eq', 'sub identity_match', '%PURPOSE_OID',
           'sub _purpose_verdict');
# ... then call the loaded subs and assert.
```

### 14.2 Unit vs end-to-end

Most `t/*.t` files unit-test individual helpers through `load_decls`. The
numbering is roughly chronological, grouped by area (for example `09-sct.t`,
`81-ct-loglist.t`, `82-sct-issuer-source.t`, `91-ct-policy.t` for CT;
`67-rfc5280-path.t`, `68-rfc5280-wiring.t`, `80-eku-critext.t`,
`88-leaf-hygiene.t`, `90-identity-purpose.t` for path validation).

`t/89-e2e-cgi.t` is the end-to-end test: it drives the real script as a CGI
process with built fixtures (`decode_pem`, `decode_cms` helpers), so the dispatch
and rendering are exercised, not just the helpers. Newer end-to-end tests
(`t/128`, `t/130`, `t/131`, `t/132`) use `cgi_run` from testlib for that.

Fixtures that need certificates generate them with `find_openssl`, using a
portable path (CSR + `x509 -req -extfile`) rather than `-addext`, because the AIX
system `openssl` 1.0.2 lacks `-addext`.

Fixtures that cannot be made at test time are checked in under `t/data/`: the
OpenPGP keys and signatures (made with GnuPG 2.4 and OpenPGP.js 6), the JWT
tokens (Node `jose`), and the public keys, parameters and OCSP responses of
`t/109`. Tests that read the time out of such fixtures pass a fixed clock
(`$NOW`) instead of `time()`, so they keep passing after the fixtures expire.
`test-cert/` is separate: sample files for trying the tools by hand, not read by
any test, with the expected results in `test-cert/README-test-cert.md` (`make doc`
renders it to HTML and plain text like the other documents).

### 14.3 Index of test files

Every `t/NN-name.t` carries a header comment stating what it covers and why;
this index is the map. Grouped by area, numeric order within a group.

**Build, packaging & configuration**

| File | Covers |
| --- | --- |
| `00-compile` | `perl -c` on every shipped Perl source; skips on an absent optional module. Prints the Perl, CryptX and OpenSSL that the tests use |
| `06-config` | external config loader (`load_config` / `_have_exe`) |
| `23-config-keys` | config keys: case-insensitive, canonical spelling, deprecation warnings |
| `28-openssl-config` | OpenSSL config keys (`OPENSSL_BIN` canonical, legacy aliases, varmap) |
| `29-openssl-caps` | OpenSSL capability model and the forked-child provider env |
| `37-asset-ver` | `asset_ver()` per-asset cache-busting token (mtime, else fallback) |
| `41-openssl-cap-cache` | `_openssl_probe_cached()` on-disk probe cache keyed by binary path+mtime+size |
| `50-container-config` | lint the shipped container config (Apache syntax, kube ConfigMap) and the container targets of the generated Makefile; Linux only (skipped on AIX, where Makefile.PL emits no container targets), not gated on podman so it also runs inside the image; the web server waits longer for the script than `$REQ_BUDGET` |
| `54-fonts` | `font_face_html()` @font-face from `FONTS_BASE`; nothing when empty |
| `55-asset-base` | default vhost-root asset URL layout; Help-link gating |
| `56-file-modes` | every file in MANIFEST that starts with `#!` (outside `t/`) is mode 0755 or 0775, what a git clone gives with umask 022 or 002; no other file is executable. The list comes from MANIFEST, so a new script is covered without touching the test |
| `75-base-config` | layered base-then-admin config; sample lists every key |
| `93-config-view` | `?config` read-only viewer, off unless `ALLOW_CONFIG_DISPLAY=1` |

**Core decoding, ASN.1 & fields**

| File | Covers |
| --- | --- |
| `01-dn-host` | DN normalisation and hostname vs SAN/CN matching |
| `02-asn1` | ASN.1 / X.509 byte helpers (`_tlv`, SPKI, signature parts) |
| `03-pem-name` | PEM<->DER, block splitting, filename sanitising, password-arg selector |
| `59-ext-decode` | DER-level v3 extensions Crypt::X509 omits (name/policy constraints, QC) |
| `69-sig-alg-parts` | signature enc/hash rows for ECDSA / EdDSA via `%SIG_ALG_PARTS` |
| `74-decoder-fields` | decoder correctness: SAN forms, key sizes, PSS/SHA-3/DSA, weak-key |
| `78-ssh-hint` | `_looks_like_ssh_key()` tailored "not X.509" hint for SSH keys |

**SPKI & key identity**

| File | Covers |
| --- | --- |
| `07-spki` | `_spki_fp()`: the same key yields one fingerprint (cross-sign case) |
| `12-ca-identity` | SPKI as CA key-identity; a cross-signed twin shares a fingerprint |
| `19-spki-match` | cert / key / CSR match: the same key yields one SPKI SHA-256; a match row shows the shared SPKI pin, equal to what `openssl` prints for the certificate and for the key; the PDF match rows carry it in a column of its own |

**Trust, chains, hygiene & RFC 5280**

| File | Covers |
| --- | --- |
| `08-distrust` | `_distrust_info()` legacy-root browser-distrust warnings by date (the test reads its `msg` field through a local `_distrust_msg` wrapper) |
| `10-truststore` | `trust_stores()` available-store registry; a store whose directory or bundle file the web server user can write is refused (`_trust_path_safe`, `_web_writable`) and reported by `trust_store_problems()`, per kind (public / configured) |
| `13-chrome-distrust` | primed `chrome_distrust.tsv` overrides the curated distrust date |
| `14-trust-table` | `trust_section()` per-leaf TRUSTED/UNTRUSTED table across stores; the line under the heading that says what the table is (store membership) and where the rest is judged; each row says where its store ends the chain and which cross-certificate it ignores; the distrust notes come from the stores that trust the certificate, a supplied chain that only a non-trusting store walked gets the cross-certificate caution, and the notes and "Chain ends at" texts reach the PDF report; a revoked issuing CA on a store path is recorded for the Overall assessment and explained under the table; the legend names every path check and the EXPIRED / NOT YET VALID rows; validity dates per store with the path builder replaced: a path in date stays TRUSTED beside an EXPIRED one, a store without a path stays UNTRUSTED, chain-wide when every deciding path is affected, each walk on its own when no store reaches an anchor; DATES UNREADABLE as a result of its own; a search that was stopped at its limit: row, note, PDF and the record for the Overall assessment |
| `15-ca-detect` | `_bc_is_ca()` CA detection from the basicConstraints DER |
| `16-customer-store` | `$CUSTOMER_TRUSTED_CA_DIR` as trust store + chain-completion source; one writable certificate file takes the whole customer store out, a writable file the store never reads does not; public and customer are both reported |
| `21-missing-intermediate` | `_missing_intermediates()` flags non-self-signed backfilled certs |
| `46-trusted-ca-dir` | anchors move to a root-owned `$TRUSTED_CA_DIR`; web-writable dirs siblings |
| `52-trust-backtrack` | `_trust_climb` explores every issuer candidate and backtracks; the budget tells the caller that a search was stopped; without `$accept` the path validation decides (refusing, dying, accepting); missing and wrong arguments reach nothing by accident; no budget passed: the built-in limit |
| `57-viewers` | Trust Store & Cached CA viewers (registration, summary index, fp abbrev); the filter: name, organization and SHA-256 are searched apart, colons, hidden matches, the count (with `node`, if it is there) |
| `67-rfc5280-path` | `rfc5280_validate()`: name constraints, path length, CA key usage |
| `68-rfc5280-wiring` | RFC 5280 validation wired into the trust walk/table (source guards) |
| `80-eku-critext` | unknown critical-extension handling and EKU nesting (STRICT/ENFORCE) |
| `85-chain-backfill` | cache backfill fills gaps only, never an alternate trust anchor |
| `87-eku-advisory` | the Outlook: `_eku_extras`, `_p256_ca_name` (real certificates), `_outlook_model` (root dates, CA key on P-256, purposes, validity; which lead sentence), its box in the assessment, which it never changes |
| `88-leaf-hygiene` | leaf hygiene (must-staple, CN-only, SCT count, position-aware SHA-1) |
| `90-identity-purpose` | identity matching (IDNA, DNS/X.520 length limits) + `_purpose_verdict` EKU suitability + Overall-assessment model, including a revoked issuing CA on the path (`_path_ca_revocation`: which certificates are asked, all stores vs. some) |

**Certificate Transparency (CT / SCT)**

| File | Covers |
| --- | --- |
| `09-sct` | SCT parse + RFC 6962 signature verification; precert TBS reconstruction |
| `81-ct-loglist` | `prime_trust.pl` CT log-list parsing (`_ct_json_to_tsv`, the time of a retirement included) + wiring |
| `82-sct-issuer-source` | SCT/CRL issuer resolution uses this submission's certs, not just the cache |
| `91-ct-policy` | `ct_policy_verdict()` Chrome CT compliance: count, operator diversity, retired logs by date, the exact limit of 180 days, undecidable cases |

**Revocation (CRL & OCSP)**

| File | Covers |
| --- | --- |
| `25-crl` | `decode_crl()` rendering + `_clean_err()` |
| `38-crl-openssl` | openssl-binary CRL fallback parse + hex-serial matching |
| `64-ocsp-outcome` | OCSP attempt-outcome classification (retry / status / detail) |
| `84-ocsp-order` | OCSP primed before CRL; one query per certificate per request |
| `92-crl-prime` | contract between `prime_trust.pl --crl` index and `crl_status()`; the manifest: `_crl_manifest_add` (the two forms of an entry, size cap) and `_crl_manifest_feed` (an address of a certificate that leads to a CA of a trust store gets `trusted-ca`, any other none; an address cannot carry the word in; the primer reads what the web tool wrote); `_leads_to_trusted_ca` with real certificates (root in the customer store, issuing CA in the store, root only in a bundle, no store, a self-made certificate beside trusted CAs); the verification with real CRLs (`_crl_build_cafile`, `_crl_verify_der`, `_crl_issuer_name`): a CA in the customer store only (PEM and DER file), a CA renewed with a new key, a certificate of the same name planted in the CA cache, an unknown CA |

**Online check, TLS & network**

| File | Covers |
| --- | --- |
| `20-online` | online-check plumbing (host/port, IP-block, local-network, routing) |
| `24-intercept` | `INTERCEPT_CA` detection (config parse + CN match) |
| `35-sclient-session` | `_sclient_summary()` / `_parse_sclient_session()` (line-anchored, hostile-output cases), `_parse_sclient_staple()`, fail-closed `_staple_verify()` |
| `36-ssrf-pin` | `_pin_request()` DNS-rebinding SSRF pin for `http`; `_pin_sock_opts()` / `_pinned()` for `https` (address, SNI and certificate name; IPv6 in brackets; nothing left in the socket options afterwards); token RNG fails closed |
| `40-sclient-trace` | `_parse_sclient_trace()` ClientHello groups + sig algs (first hello); the two handshakes of the live check: cipher code table (`_cipher_table_parse`, `_cipher_name_by_code`), same / differs / unknown (`_cipher_hs2_state`) and the Cipher, Second handshake and Key exchange rows of `server_report_rows` |
| `61-tls-enum` | opt-in TLS protocol/cipher enumeration (spec, OPENSSL_CONF, HTML); `openssl_sclient` returns at once after a fast handshake and ends at the timeout |
| `62-aia` | AIA parsing (OCSP / caIssuers URLs; a cert or a `.p7c` bundle); K13: with a stand-in for the fetch, a fetched issuer is stored, completes the chain of the same request and keeps its "fetched via AIA" mark through `order_cert_pairs` to `decode_one`; the request list mirrors the cache directory (not same-origin, cache full, expired: not added) |
| `65-timing` | revocation / online timing line emitted once |
| `76-proxy-fallback` | proxy override + CRL/AIA proxy<->direct connection fallback; `_conn_failed` on LWP before and after 6.45 (the overwritten `Client-Warning`), and against the installed LWP with a refused port and a server that answers 500, 302 and 200 |
| `83-cipher-rating` | cipher-suite rating against the Mozilla SST profiles |
| `86-online-cert-scrape` | `_scrape_cert_ders()` de-dups certs from `s_client -trace` |
| `94-proxy-exclude` | `prime_trust.pl --proxy-exclude` / LOCAL_NETWORK direct routing |

**Import / convert tools (JKS, PFX, CMS, CSR, JWK, OpenPGP)**

| File | Covers |
| --- | --- |
| `05-jks` | keystore generation helpers: the alias the tool writes; `make_jks` guards (CryptX missing, password shorter than 6 characters for a new keystore, JCEKS with a non-ASCII or control character); no keytool path, engine switch or engine tick left in the program; no test looks for a keytool or starts one |
| `18-jks-import` | reading a JKS that the real `keytool` wrote, for every reference set (`kt_two.jks`): magic detection, `jks_list` with the store password alone (two keys under different key passwords plus a trusted certificate, grouped per alias), `jks_extract_key` by alias with its own key password and the right key for each certificate, wrong store and key password |
| `98-jks` | JKS/JCEKS codec (CryptX only): build and parse both formats, key-protection round-trips, `jks_list` / `jks_extract_key`, wrong key password, wrong store password (store MAC), non-keystore input; passwords as UTF-16 code units (`_jks_pw_units`: UTF-8, euro sign, surrogate pair); for every reference set under `t/data/jks`: RSA, EC and DSA keys in JKS and JCEKS open, belong to their certificate, and the writer stores the key byte for byte as Java does (RSA, DSA) or with the same curve name and scalar (EC); non-ASCII store and key password; a JCEKS with secret-key entries (`_jks_skip_sealed`, refusals for cut-off or foreign data, entry type 3 in a JKS); DSA keys as PKCS#8; `make_jks` password rules; reading has no minimum password length; an alias with any characters; a key above the cost limit comes back as a refusal |
| `27-pfx-components` | `pfx_components()` passes DER only to `new_from_string` |
| `33-csr` | CSR generator pure helpers (defaults, subject/SAN injection defence) |
| `34-csr-wiring` | CSR generator wiring + security gates (source guards) |
| `58-csr-mail` | opt-in CSR mail composer (config, SMTP, validation, multipart, log) |
| `60-cms` | CMS / PKCS#7 decoding (`cms_summary`) + signing-time formatter; the names of the two authenticated content types; `_cms_cert_ders`: the certificate of a message for both signer identifier forms (issuer and serial, key identifier), detached, without certificates, cut off, another content type, absurd lengths |
| `66-cms-payload` | CMS signed-content payload: content-type sniff + extraction |
| `79-jwk` | JWK / JWKS viewer (base64url, RFC 7638 thumbprint, sniff, render) |
| `109-decode-additions` | Decode box: public keys (SPKI, PKCS#1; RSA, EC, DSA, Ed25519, X25519) with SPKI hashes checked against OpenSSL, Ed25519 / Ed448 private keys, TRUSTED CERTIFICATE trust settings, DH / X9.42 / EC parameters (known groups, RFC 5114, explicit curves, generator, oversized primes), OCSP responses (parse, match, freshness, signature valid / failed / unchecked, delegated responder with and without EKU, expired responder, look-alike CA, embedded CA as non-anchor), `_der_kind` (DSA parameters are not X9.42) and the parser bounds; fixtures in `t/data/decode/` |
| `110-jwt` | JWT / JWS decoder against tokens made by the Node `jose` library (`t/data/jwt/`): splitting, key input and refusals, RS / PS / ES / EdDSA / HS verification, `kid` selection, `x5c`, times, `alg: none` and its other spellings, JWE, untrusted header and claim values (markup in `alg`, wrong JSON types, time claims out of range), HTML (the HMAC secret is never echoed) |
| `111-answer-pattern` | End-to-end through the CGI: every tool answers an empty submission with its form and the "No input" banner, refused input with its form and a red banner (no "New query", no heading, no button of its own), a result with the heading and "New query" + "Tools" at the top and the bottom, and a tool that cannot run with a banner and no form; the PKCS#12 error page has no third "New query" |
| `112-input-scaling` | The text splitters on 300 KB of hostile input (BEGIN lines whose END never matches, blank lines, thousands of small blocks): the OpenSSH hint, `split_pem`, `_pgp_dearmor`, `_ssh2_blocks`, each within a time a linear scan needs; the key loaders refuse text too large to be one key |
| `113-modperl-closure` | Compiles `decode_cer.mpl` as the body of a sub, the way ModPerl::Registry does, and expects no "will not stay shared" warning: no named sub uses a file-scoped `my` variable |
| `114-cross-certificate` | A generated PKI with a cross-signed root, decoded through the CGI: each trust row says where its store ends, the cross-certificate caution, the stores' root beside the cross-certificate in the chain diagram, both paths in the text chain; a store without the new root is DISTRUSTED with the red warning; a cross-certificate that the CA cache added is not called a certificate of the input. The old root carries a name of the built-in distrust list; the expectations follow the date of its full distrust, so the file passes before and after that day; the card of the certificate carries the mark *Cross-certificate*, the diagram reads "(intermediate CA, cross-certificate)", also when the root itself is in the input (then no root is drawn beside it); `_cross_cert`, `_cross_root_absent` and `_cross_cert_title` with stores that hold the root, the very certificate, or nothing |
| `115-render-doc-intro` | `render-doc.pl`: the first paragraph is the lede of the page header, the rest of the intro (paragraphs, blockquote, list, code block) is rendered at the top of the content, the `Author:` line and a closing rule are not; the text rendering has everything |
| `116-changelog-layout` | the newest `CHANGELOG.md` section: no line over 80 characters, no trailing blank, no inline code span split over two lines |
| `117-render-doc-linebreak` | `render-doc.pl`: a `<br>` in running text or a table cell is a line break in the HTML and in the record form of the plain-text rendering, a blank elsewhere, and text inside a code span; the README `$VALIDITY_PERIODE` row uses it and matches the default in the code |
| `118-trust-writable` | end-to-end: a trust store the web server user can write is not used and every page (start page, tools, `?config`, result) carries the banner naming it: public, customer, or both; a writable certificate file is enough; sealed again, the banner is gone |
| `119-https-pin` | the `https` pin on the installed LWP / IO::Socket::SSL: `safe_lwp_get` on the direct route reaches a TLS server started on the loopback address although the URL's name (`.invalid`) cannot resolve, the server receives the name as SNI, a URL for a name the certificate does not cover is refused and counts as a connection failure on every LWP (`_conn_failed`); the OCSP POST; IPv6 where the host has it |
| `120-exec-timeout` | `EXEC_TIMEOUT` and `_exec_limit`; `openssl_exec` stops a program that runs past the limit (exit code -2, "timed out after N s"); no `-legacy` retry and no in-process reader after a timed-out PKCS#12; a signal death is a failure; `openssl` is the only program the tool executes (no keytool runner is left); the real `openssl` is stopped as well |
| `121-kdf-cost` | key-derivation cost limits: `_kdf_costs` on crafted DER and BER (indefinite lengths, long length forms, salt in pieces) and on files written by OpenSSL (PBES2, PBE-SHA1-3DES, scrypt, PKCS#12); `_p12_mac_iterations`; `_kdf_cost_problem` at and above each limit; `load_pk`, the PuTTY v3 and the JCEKS reader refuse before deriving; end to end, the key decoder, the PKCS#12 upload and the SSH key decoder name the value and the limit at once; the full message: `_num_grp`, `_kdf_refusal_reason` for every kind of file, `_kdf_refusal_parts` (private key, PKCS#12 with its two commands, scrypt, PuTTY, JCEKS), the HTML and the text form; the CSR generator refuses an existing key above the limit. Skipped without `CGI.pm` |
| `122-conv-tmp-fallback` | `conv_tmp_dir()`: a `CONV_TMP` that cannot be examined (missing and not creatable), is a file, belongs to another user or is group- / world-writable falls back to a private directory under the system temp directory; the reason is kept for the request, logged once per worker and shown by `conv_tmp_banner()`; a planted fallback directory is not used; end to end the page is complete and carries the banner. Skipped without `CGI.pm` |
| `123-ec-named-curve` | K9: `key_traditional` writes an EC key with the OID of its curve (P-256, P-384, P-521, secp256k1, brainpoolP256r1), never with explicit parameters; RSA and Ed25519 unchanged; a curve without a name keeps the full form; the SSH key tools follow the same rule; with `openssl`: the key and its PKCS#8 form are named-curve keys |
| `124-keystore-page` | the Java KeyStore pages through the tool, without Java: listing, key extraction, wrong store and key password, no engine tick, nothing written to the temp directory; an alias with a leading dash, blanks and an umlaut; a JCEKS with a secret-key entry (listed, named, left alone); a key above the cost limit with the full explanation; "Build keystore" as JKS and JCEKS read back, the password rules, and every EC key download with the named curve |
| `125-jks-list` | K11 and "List entries": `_jks_scan` derives nothing, a wrong store password ends the request before any key is tried, the import opens one key (derivations are counted, not timed); the work budget (`$JKS_LIST_BUDGET`, `_jks_key_cost`); `jks_inventory`: the password state of every key (store, given, own, untested, refused), kinds and the certificate summary for RSA, EC and DSA; `_json_ascii`; through the tool: the JSON answer, an alias with markup and quotes, the errors, plain HTTP, the page for the inline frame and its policy, six keys at the iteration limit; the form: button, frame, the script with the page nonce that builds elements from text only |
| `126-failure-messages` | what is said when a program run or a lookup fails: the signature check through OpenSSL has three outcomes (verified, wrong, not run) and the chain view and the OCSP decoder say "not checked" for the third; `_fetch_fail_reason` for every cause, also in the LWP < 6.45 shape; the CRL status line per distribution point, for LDAP addresses, for the time budget, for a signature check that did not finish; `_crl_verify`; the DH check and the CMS helper step after a time-out; the issuer fetch and the PKCS#12 reader hand their reason on |
| `108-openpgp` | OpenPGP Key-tools against the public-key fixtures in `t/data/openpgp/` (signature samples from GnuPG and OpenPGP.js in `t/data/openpgp/sig/`: detached, binary, text mode, cleartext, v6, SHA-1, a weak signing key; and the RFC 9580 verifier rules: cleartext headers, version pairing, creation time, hash size, signature cap): v4 and v6 fingerprints and key IDs (expected values from GnuPG and OpenPGP.js), self-signature verification for RSA, DSA, ECDSA (NIST and brainpool), EdDSA, Ed25519 and Ed448, back-signatures, expiry, key and user-ID revocation, ratings and security notes, a tampered user ID, a bad armour checksum, a truncated file, secret-key refusal, the key / packet / self-signature-check limits that follow from `PGP_MAX_KEY_COUNT`, the decoder hint, the HTML renderer and the PDF report; the assessment lists one verdict per line on the page and in the PDF report, where the verdict word is coloured by its state (`_pgp_dim_parts`); the report of every key in `t/data/openpgp/` against its page: every row of every table of the page has to stand in the report with all its words, the rows in the order of the page |

**UI, page structure & tiles**

| File | Covers |
| --- | --- |
| `17-page-nav` | floating Top/Bottom nav markup, CSP nonce, smooth-scroll (source) |
| `26-foot-newquery` | foot "New query" suppression gating |
| `30-footer` | page footer (tool version always; openssl version when present) |
| `31-chain-cache-note` | dashed-nodes caption lives inside the chain box (source) |
| `32-menu` | configurable top-right menu parsing (`@self`, max 5) |
| `39-dup-banner` | `page_banner` levels + duplicate-certificate detection |
| `42-about` | About dialog + server run-mode detection |
| `43-tiles` | landing tiles: id normalisation, `?tool=` URL, availability, grid; the three sections of the start page, the class that colors the pages of a tool and the stylesheet behind it; the reference-data status incl. the SSH ratings row (age from the `# generated:` header, 31-day window, mtime fallback, no tiles alert) |
| `44-ui` | 1.0.1 UI refinements (reveal-eye, info-icon, autofill) (source); no `conv-row` (a flex row) carries running text, the two notes of the conversion panel are `conv-note` paragraphs |
| `63-upload-limit` | upload-size label/hint + client-guard plumbing; every upload form has the hint (with the one error container) after its first file input, and a second group of file inputs (OpenPGP signature, SSH CA key) repeats it with a note |
| `77-glossary` | Glossary tile: known, last in the catalogue, grouped render; the same terms in the same order as in the glossary of `README.md`; the table of the symbols d, p, q, k at the end of the README chapter: four rows, five columns, no formula markup, no-break spaces inside each formula, and outside ASCII only characters the fonts of the documents have (none of them inside a code span) |

**Security hardening & DoS**

| File | Covers |
| --- | --- |
| `04-security` | SSRF guard + server-side conversion bundle (audit F-01 / F-02); chain diagram: label whitelist `chain_label`, Mermaid strict mode and HTML labels off, no node class named `root` (F-03); `PRIVATE_NETWORK` (`_ip_in_private_net`): ranges refused like `10.0.0.0/8`, single IPs, IPv6, IPv4-mapped, invalid entries left out, reached through `LOCAL_NETWORK` |
| `45-security-stage1` | stage 1 (no alias reaches a command line: no keytool call left, alias compared and escaped; OCSP auth, trust cache, temp reaper) |
| `47-security-stage2` | stage 2 (trust-chain hardening, CRL authentication) |
| `48-security-stage3` | stage 3 (DoS, SSRF) |
| `49-security-stage4` | stage 4 (CA-cache poisoning/CSRF, the bundle is read as JSON and no longer with Storable, HTTPS-only keystore); `_same_origin_post` including the header-less POST and `ALLOW_HEADERLESS_POST` |
| `51-prime-hardening` | `prime_trust.pl` write_file symlink defence (N1); only the CA-cache write is handed to the web user, files for the trust directory stay with root, and `trust_owner_repair` hands existing trust files back to root without following a link (ownership checks run as root only); `_owner_repair_file` leaves a file with a second name alone; `ref_owner_repair` corrects exactly the configured CT log list and TLS policy outside the trust directory (neighbours, links and directories untouched, a web-writable directory is reported) |
| `53-security-reaudit` | 1.0.5 re-audit fixes (F3/F4/F5/F7/L1/L4) |
| `70-dos-tlv` | `_tlv` sentinel bounds every decoder loop on a malformed length (S1) |
| `71-content-encoding` | `_raw_http_body` refuses a Content-Encoded (bomb) body (S2) |
| `72-request-budget` | outbound work gated on a same-origin POST + wall-clock/fetch caps (S4) |
| `73-tmpdir-cache` | `conv_tmp_dir` owner/mode checks; no false "verified" cache claim (S6/S7); keystores never touch the temp directory (`decode_jks`, `make_jks`) |
| `127-request-cleanup` | `req_tmp_cleanup`: listed files and links are removed, a directory and a bundle are not, only the process that owns the list acts (forked child); an `openssl_exec` run cut short by a signal leaves three files that the cleanup removes; every `File::Temp::tempfile` in the tool is followed by `push @REQ_TMP`; the call at request start and the `END` block; the declarations carry no value, so a second request in the same process (mod_perl) removes what the first left; no warning when the list has no owner yet |
| `133-csr-key-message` | `_openssl_reason` on the texts of OpenSSL 3 and 1.0.2 (no path, no source file, no queue id, no prompt); `csr_build` with stand-in programs returns the kind of failure and a path-free reason and leaves no temp file; end-to-end: wrong password (PKCS#8 and traditional PEM), no password, a damaged key, each with its sentence and without a temp path on the page |
| `134-download-missing` | a download is never empty: every download action against an SSH result without an OpenSSH private key file and against the key panel of a CSR; each answer is a file with content or a page that says what is missing ("this page holds no certificate / no private key", "not part of the result"), and no message names a temp file |
| `135-warning-guard` | the guard of `testlib.pl`, with small test scripts run in a scratch tree: a warning in the middle of a test, after `done_testing` (an `END` block of the test or of code compiled later), with a fixed plan, through a handler of the test's own, and raised by the tool in `cgi_run` / `tool_out` / `check_tool_stderr` each fail the script; no warning, a caught warning, other warnings and a skipped test pass; every test file loads `testlib.pl`, none discards the tool's error output; `quiet_run` keeps the error output of a helper program back, shows it when the program fails, restores the error output and refuses to run the tool |
| `128-key-token-post` | `_key_tokens_post_only` (GET, HEAD and the rest lose `dl`, `cv_token`, `cv_from`, `p_mail_keytok`, `cv_discard`; a POST keeps them); the tool builds no URL with a token; end-to-end: a GET with a token gets the ordinary page and leaves the bundle alone, the same POST downloads, for the certificate key, the SSH files and the CSR key; "Convert this key" is a POST form and a token whose key is gone is not shown as loaded |
| `129-bundle-json` | the bundle format: every kind of bundle (key conversion, PDF bytes, SSH files, hand-off, all certificates, names above U+00FF) comes back unchanged and holds no object; what `_bundle_pack` refuses and what `_bundle_unpack` refuses (numbers, booleans, unmarked strings, bad Base64, deep nesting); a Storable bundle of an older release, also one with an object in it, is not read; nothing is stored without `JSON::PP`; Storable is left for the CRL index only |
| `130-discard` | "Discard now": `conv_bundle_discard` (token shape, only that bundle, a directory or link under the name is left alone); the button in the three download panels and the form on the decoded SSH key, none on the PDF and all-certificates buttons; end-to-end: a GET deletes nothing, a POST deletes one bundle and answers with the info page, later downloads say "no longer valid" |
| `131-ref-file-writable` | a reference file the web server user can write is not used: the three readers with a sealed, a group-writable and an owner-writable file and a writable directory, the copy in memory is dropped and read again once the file is in order; `ref_file_problems` honours `VERIFY_SCT` / `RATE_CIPHERS`; banner text for one and three files; end-to-end: banner on every page, "not used: web server writable" on the Reference data page, the reason in the error log |
| `132-no-key-left-behind` | end-to-end over every path that handles a private key (certificate with key and its ten downloads, encrypted key, PKCS#12, keystore, CSR generator, SSH generate / convert / decode), each with success, wrong password, a key above the cost limit and an `openssl` that hangs: after every request the temp directory holds bundles only and no file in the temp, CA cache or CRL cache directory contains a key marker or bytes of a key that was used |
| `136-prime-crl-guard` | the primer and what the web user can write: `_open_regular` (regular file read; link, directory, missing file refused; a named pipe does not block); `_crl_idx_fresh` (fresh, stale, no version, not an index, junk, link; as root a planted index runs its code in the child, as the owner of the file); `_crl_addr_kind` and `PRIVATE_NETWORK`; `_crl_url_refused`: loopback, link-local, user name always refused; no `LOCAL_NETWORK`: nothing internal refused; with a list: internal only when covered or marked `trusted-ca`; `_crl_harvest_urls` records the origin, reads the mark (exact form only, anew on each run) and does not read a manifest that is a link; `_crl_fetch_der` against a local web server: a guarded address is refused without a request, a listed one is fetched, a redirect is judged again and keeps the mark on its own host only, a redirect loop ends; a proxy that does not reach internal hosts: the host is asked once directly (error, HTML page, redirect, proxy from the environment, static list), a public host is not, a refused address on neither route; an excluded host is asked directly first and through the proxy when it cannot be reached, not when it answers with a status; the same with an LWP before 6.45, which marks every response alike (`_conn_failed`, the same rule as in `decode_cer.mpl`); the group list after giving up root, with the group of `nobody` written as 4294967294 and as -2 (AIX, `_other_groups`); the web tool hands the addresses to the manifest through `_crl_manifest_feed` |
| `137-ssh-openssh-enc` | passphrase-protected OpenSSH private keys: written as `openssh-key-v1` (aes256-ctr, bcrypt, salt per file) for RSA / DSA / ECDSA / Ed25519, Ed448 withheld; read back with comment and the same public key; wrong and missing passphrase, AEAD cipher, other key derivation, damaged options each with their reason; the round limit `$KDF_MAX_BCRYPT` is checked before the derivation and its refusal is a cost refusal; aes256-cbc; no `substr()` goes straight into a call of CryptX (0.091 refuses it); without bcrypt in CryptX (before 0.088): PEM form with `old_pem`, Ed25519 withheld, the file is left to CryptX's reader with the limit in force; cross-check in both directions with `ssh-keygen` when installed |
| `138-csr-san-refusal` | `_csr_san_problem`: the sentence per type (IP, DNS, e-mail, URI), long and control characters, empty rows are no entry; end-to-end: an invalid row stops the generation and the page names it (escaped), the form comes back, valid rows with empty ones between give a request with exactly these names |
| `139-verdict-policy` | the two policy cautions in the Overall assessment: `_combined_verdict_model` with `policy_eku` / `policy_validity` (a caution, never above a failure); `trust_section` with real dates around `$SERVERAUTH_ONLY_FROM`: before 2027-03-15 no caution and nothing is counted, from that day on a caution that counts; not publicly anchored and serverAuth-only: nothing; validity above the cap of the issue date is counted, the cap itself and an internal certificate are not; *Trust* when the path of some stores is outside its dates, the *Supplied chain* caution and the *Path search* caution; a CA key on P-256 in a chain that Chrome trusts, with the clock of the tool set to both sides of `$CHROME_P256_CA_END`: the Outlook before, a caution that counts from that day on, the row of the store unchanged; not for another curve, a private CA or the key of the leaf |
| `140-ocsp-root-cisco` | `_trust_issuer_der` with a root, a legacy root, an intermediate and a cross-certificate: the issuer from a trust store, a self-signed one preferred (also from a later store), unreadable and empty stores passed over, no store / no certificate / no signature modules: undef; `_ocsp_do` uses it for the issuer and for the climb. Cisco tile: a configuration without a certificate gets the Cisco message, the Decode box keeps the PEM message |
| `141-render-doc-nav` | `render-doc.pl`: the sidebar (one group per chapter, chapter and section links, no entry from a code block), heading ids unique in the page (`-1`, `-2` for repeated titles) and every sidebar target present, the script that marks the place (by id, end-of-page rule, the sidebar follows); `--served-in` (prefix dropped in HTML only, other links untouched, unusable values ignored); `Makefile.PL` passes it, `README.md` links the A3 PDFs as `help/...` and the files exist; the documents of `MANIFEST`: each with a base name of its own, each but `INSTALL.md` with its HTML and text form and its line in the `doc` target, and each with its PDF in `print-docs/`, which holds nothing else |
| `142-readme-structure` | the order of `README.md`: a rule above every chapter, no title twice, every link into the page resolves; the tool chapters follow the tiles of `_tool_defs`; overview, tools, checks, setup, security, upgrading, reference in this order; the upgrade steps join up and end at `$VERSION`; Features stays an overview with a link to each tool chapter; one entry in `tools/gen-help-pdf.sh` and one PDF in `help/` per mermaid block, in the order of the page |
| `143-policy-path` | `_policy_check` against the verdicts of `openssl verify -policy_check`: CA and leaf policies, required policies, mappings, inhibited `anyPolicy` and mappings, self-issued CA certificates, longer paths; what the row says; the PDF report has the path checks, the notes of the trust table and the revocation results for each server certificate, and every "see" of the Overall assessment names a part that page and report have |
| `144-pdf-reports` | the PDF reports against the page: characters the fonts lack are shown by number, colours follow the page, cells wrap, headings stay with their content, a long table repeats its head; cover badge (words of the assessment, not judged, several certificates), critical flags, path length, policies, SCT results, requested checks, added CA certificates, signing requests, unread keys; `_pdf_paths`, `_report_base`, `_spki_rsa_bits`; `pdf_offer` with and without a report; the summary of a PKCS#12 or keystore, parameters, CRLs and OCSP responses, all rows of a key box (`_pdf_obj_add`, `_pdf_short_value`, `_pdf_container_rows`), the note under the assessment, one spelling of the hash, "1 day"; a cross-certificate in the card title, the row *Type* and the certification path, the path browsers use and the sentence on the word, and none of it without one |
| `145-internal-hosts` | which internal hosts the lookups may reach: addresses of every class against nine configurations of `LOCAL_NETWORK` / `PRIVATE_NETWORK`, for `url_is_safe`, the live server check, the cipher enumeration and the primer (all four must agree); host names (`.corp`, `.local`, `localhost`, several addresses); behind a proxy the direct attempt for an internal host, and that it leaves the proxy out; the live check of a server that OpenSSL refuses by default: the reason from the error output, the second handshake with weak parameters, and when none is made |
| `146-nist-dates` | `_nist_key_status` by key type, `_validity_days`, `_crl_result` (a self-signed root is not applicable), the retirement time in `_ct_logs`; statements about standards that were wrong or are out of date do not come back in the tool and the documents; state and texts of `_nist_key_status` for the years 2027 to 2040, `_classic_ok` and the warning for a small curve in 2032 and 2033 |
| `147-download-chain` | `cache_complete_components` with real certificates (a cross-certificate, its self-signed twin, an old root): the chain of the input is kept, the cache fills gaps only, the leaf alone is completed from the cache; what is left out and the other chain are named |
| `148-store-validity` | validity dates per trust store, with a generated PKI through the CGI: an expired cross-certificate that only another store's path holds leaves a store with a path in date TRUSTED; the store whose only path runs over it is EXPIRED; an expired or not yet valid certificate on every path is in every row; two certificates of one CA (one expired, either order) give the path in date; no store reaching a root; the note for a certificate no store uses, under the chain it belongs to; the Overall assessment follows the rows; `_cert_date_state`, `chain_validity` and `_der_validity` on their own, with the validity field of a certificate overwritten and with values that are no certificate |
| `149-uri-email-constraints` | URI and rfc822 name constraints: `_nc_uri_host` (userinfo, port, trailing dot, no authority, IP addresses, percent-encoding, two `@`, backslash), `_nc_base_host_match` (domain with a period, one host without), the two matchers, and 20 paths through `rfc5280_validate` with certificates made by openssl; `rfc5280_validate` with no chain |
| `150-walk-limit` | eight CA certificates that sign each other, through the CGI: the search stops at its limit, every row says that its result is incomplete, the note names the stores, the Overall assessment counts it, the page comes back promptly; a store that has a root finds its path in the same input; a plain chain shows nothing of this |
| `151-quantum-safe` | ML-DSA, SLH-DSA, ML-KEM: the table against the list of OpenSSL; good, changed and foreign signatures, the limit, an OpenSSL without them; RSASSA-PSS and EdDSA chains; private keys, conversions offered, a new request; the thumbprints of RFC 9964; CMS recipients that are not RSA; the OpenPGP keys and signatures published with RFC 9980; the stapling output of OpenSSL 4. Skips what needs OpenSSL 3.5 with an older one |
| `152-government-ratings` | the rule table: every line read, every agency and kind covered; the BSI rules against tables 2 to 14 of TR-02102-2, typed in a second time with their years; the suites of SP 800-52 Rev. 2 and tables I and II of the NSA advisory with the end of CNSA 1.0; a server that refuses TLS 1.3; the steps with the years; group names and the search by elimination (simulated server); four model servers; the matrix, the section and the PDF; nothing without the option; the files in `reference-material/` have the SHA-256 their README names |
| `153-nist-catalog` | the NIST rules, year by year, against the catalog of the transition timelines in `reference-material/crypto-status.json`: TLS groups and signature schemes by their IANA names, certificate keys, hashes, HMAC-SHA-1; the algorithms of SSH, each assigned to its record; the dates of `_nist_key_status`; X25519 is not in it. `NIST_CATALOG=<file>` compares a new edition |
| `154-ssh-government-ratings` | the ratings of the SSH cipher test: the rule table; tables 2 to 5 of TR-02102-4, the lists of RFC 9212 and of the CNSA 2.0 draft, tables 14 to 17 of ITSP.40.062, typed in a second time; *not listed* kept apart from *fails*; sizes, markers, invalid names, unused MACs; the quantum-safe key exchange per agency; four model servers; the rating of the test itself by size, the same as in the SSH Key-tools; the page, the form and the PDF; the probe with a simulated server (DH groups 15 to 18, group exchange, the connection for the sizes) |
| `155-tls-scan-failures` | the protocol and cipher scan when connections fail: each kind of answer (alert, closed, reset, time-out, proxy, overloaded, ruled out locally, budget) with the number of connections it costs; whole scans with a program in place of `openssl` that plays a server; the texts on the page, in the report and in the ratings; the overall assessment above the scan |
| `157-tls12-key-exchange` | the key exchange of TLS 1.2 and older: its name from the output of `s_client`; the search against model servers (order of the client or of the server, ECDSA certificate, a prime of its own, RFC 7919, an OpenSSL before 3.5, budget); the rows of the scan, the line on the page and in the report; the security notes for a small prime; the rules of the four agencies with their years and the row of the rating; ML-DSA and ML-KEM alone, curves below 250 bits, P-224, P-192 and HMAC-SHA-1 with a pre-shared key |
| `156-structure-view` | the field tree of the structure view against the output of `openssl x509 -text`: every extension, its order and its critical mark; the values; unknown, empty and unreadable extensions; a v1 certificate without extensions; two different signature algorithms |
| `158-field-audit` | fields that a second implementation read differently: object identifiers with a long first part; names as BMPString, UniversalString and TeletexString, control and direction characters made visible; serial numbers that are not DER, a KeyUsage without bits, path lengths, keys that cannot work; validity dates in another form than RFC 5280 requires; the assessment for a refused block; the scope of a CRL (delta, CA only, some reasons, indirect, unknown critical extension), its file beside the index and the check that passes such a CRL over; the protection of a PKCS#12; signing requests (basicConstraints, key usages, Ed25519 self-signature); the `messageDigest` of a CMS signer; texts of parser errors; the choices of the CSR generator |
| `159-error-messages` | a read, execution or decode error ends in a message: a binary upload that cannot be converted says why (no OpenSSL, time limit, unknown kind; `normalize_blob`, `@REQ_UPLOAD_WHY`), an uploaded file that is empty or neither PEM text nor binary DER is named as not read and not counted as read (`_upload_check`, `_upload_name`, through the script with a certificate as text and a picture as file), an RSA-PSS key OpenSSL did not read (`_pem_is_pss_key`), the live check when the openssl program itself fails (`_sclient_err`), a CRL entry without a date; through the script: pages for a report, a list of certificates or a CRL list that is no longer on the server (`_gone_page`), a tool that is not there or switched off, an empty form |
| `160-boundaries` | the values at which a rating, a date state or a limit changes, each on both sides, with the clock of the loaded code pinned: NIST states by size and curve name, tier and security strength of OpenPGP and SSH keys at every step (SP 800-57), the window of an SSH certificate as OpenSSH reads it (`_ssh_cert_validity`, `_ssh_cert_window`), OCSP freshness and its texts, thisUpdate of a CRL, the sizes at which `_pubkey_warnings` starts, which certificates `_path_ca_revocation` asks, the next step of the maximum validity and the Outlook at it, both ends of a certificate's dates, the Common Name bound of `identity_match`. Written after a mutation run over the decision functions (every comparison turned round, every number moved by one) |

**Validity, email & end-to-end**

| File | Covers |
| --- | --- |
| `22-validity-period` | `VALIDITY_PERIODE` notBefore step-function cap |
| `95-email-config` | `prime_trust.pl --email` config fallback (`_merge_smtp_cfg`) |
| `89-e2e-cgi` | end-to-end: run the real CGI with a pasted cert, assert the HTML; no SubjectAltName is a warning for a server certificate only; a header-less POST is decoded without the revocation lookup unless `ALLOW_HEADERLESS_POST = 1`; CMS: a BER message, an EnvelopedData without a "could not be listed" line, a SignedData signed with `-keyid` whose certificate is listed; a CMS bundle with 66 certificates: 64 decoded and a warning, 64 without warning |
| `96-pdf-report` | end-to-end PDF report export (`cert_fields` -> `report_pdf` -> POST of the token); Export PDF is a POST form with the token in a hidden field, the page holds no URL with the token, and a GET with `?pdf=<token>` is not served |
| `97-sshkey` | SSH Key-tools engine: generate/convert/**decode** RSA/DSA/ECDSA/Ed25519/Ed448 in OpenSSH + PuTTY `.ppk` (v2/v3), MAC self-check, round-trips, and `_ssh_decode_meta` (public-or-private introspection: type/size/comment/cipher/KDF/MAC/SHA256+MD5 fp) (`_ssh_*`); the comment of an OpenSSH private key (`_ssh_openssh_v1_comment`): read for every key type, returned by the loader, shown by Decode, kept by Convert, control characters removed, malformed and encrypted sections give none (an encrypted key: `137-ssh-openssh-enc`) |
| `99-sshaudit` | SSH cipher test: port allow-list, SSRF address blocking, `KEXINIT` parsing, rating tiers (good/legacy/weak, *unrated*, markers), RFC 4251 algorithm-name limits, and a loopback server that hangs up mid-probe (no `SIGPIPE`), and the ratings table being re-read when the file changes; MACs that are not used; the own ratings of ECDSA host keys and of 256-bit curves, by year; the overall assessment, which never reads *good* when nothing was rated; RSA, Diffie-Hellman, P-384, P-521 and Ed448 legacy from 2033 on, the names the rule covers, and the advice of the notes before and after; the report has the row *Software* and the line on the ratings table of the page (`_ssh_db_note`), read from the text drawn into the PDF |
| `100-sshcert` | SSH Cert-tools engine: decode an OpenSSH certificate (`*-cert-v01@openssh.com`) of every key family (RSA/DSA/ECDSA/Ed25519/Ed448, `sk-*`); field parse, subject/CA key parameters, validity window, unknown critical-option/extension flagging, signature-algorithm rating, signature verification valid/tampered/cross-key, the optional trusted-CA parse + exact-blob match, the overall assessment, and the standalone CA-key section render (`_ssh_cert_*`, `_sshcert_*`) |
| `101-review-1_4_8` | 1.4.8 security/conformity review: inner/outer sigAlg, duplicate-extension reject, DER validity (UTCTime pivot / GeneralizedTime), SAN-only identity, wildcard-suffix advisory, aggregate caution folding, signature-failure vs unknown-root, SSH-test gate, CSR-mail From allow-list |
| `102-csr-key-after-mail` | The generated key stays downloadable after the CSR is e-mailed: `_csr_key_tok_state` (live/expired/malformed/absent) against a real key bundle, the `p_mail_keytok` threading through compose→preview→send, the shared `_csr_result_render`, and the `p_csr_result` "back to the generated CSR" re-render (no regeneration/send) |
| `104-tls-notes` | Grouped TLS/SSL security notes: `_tls_issues` detection per cipher attribute, protocol and leaf signature/key (`_tls_leaf_sig_info`), ordering and severity, the shared `_issue_notes_section` renderer (new-tab reference links, escaping), the PDF hand-over (`@PDF_TLS_ISSUES`), and a consistency check that every weakness `_cipher_attrs` can report has exactly one description in `_tls_issue_defs` |
| `105-prerelease-1_4_8` | 1.4.8 pre-release review fixes: SAN value in the CSR mail summary, the `_cipher_attrs` cases for anonymous / NULL / RC4 suites (forward secrecy, no CBC tag), the incomplete-enumeration marker (`partial`, status `skipped`, `_tls_enum_partial_text`), the strict-identity label, `-action => _form_action()` on every form, no inline `style` outside the mail HTML, every stylesheet `var(--x)` defined, the single `btn` button class, and the PDF security notes placed before the cipher list |
| `106-function-headers` | every function of `decode_cer.mpl` and of the shipped helper scripts has the header box of section 4.1.1 directly in front of it: `# function name: <name>()` with the name of the sub that follows, a boxed blank line, prose, every line 80 columns wide |
| `107-top-comment` | every shipped Perl script opens with the standard top comment box of section 4.1.2: Author, e-mail, File (the script's own name), Purpose, CHANGELOG pointer, copyright and the full GPLv3 notice, 80 columns wide |

## 15. How to add things

### 15.1 A new path-validation check

1. Compute the result inside `rfc5280_validate` as it walks the chain.
2. Push a `{ name, ok, warn, detail }` record onto `@checks`. Use `warn => 1`
   for an informational finding, `ok => 0` for a failure.
3. If it should ever reject, add a config flag like `$ENFORCE_EKU` (default to
   caution) so existing verdicts do not change until an operator opts in. Add the
   key to `%CFG_TYPE`.
4. Add a unit test that loads `rfc5280_validate` (and its helpers) and asserts
   the record, plus a no-change regression for the default config.
5. Note it in `README.md` (the Path validation list) and `CHANGELOG.md`.

### 15.2 A new field read from a certificate

1. Add a `_cert_*` helper that takes the DER and returns a structure, using
   `_tlv` / `_ext_by_oid` / `_der_*`. Do not add a second ASN.1 parser.
2. Render it in `decode_one` with `row` / `row_text`.
3. Unit-test the helper with a fixture DER.

### 15.3 A new tool / tile

1. Add an entry to `_tool_defs` with `id`, `title`, `icon`, `desc`, an `avail`
   expression (gate on the right `HAVE_*` or `is_https`), and a `render`
   coderef to your `_form_*` sub.
2. Add the id to the `_norm_tool` whitelist regex.
3. Add an early-exit guard near the end of the file: when your parameter is set
   or `?tool=<id>`, render your page, clear `%CRL_MEM`, exit.
4. Keep private keys and writes behind `is_https` / `$REQ_WRITE_OK` as
   applicable; route any network fetch through `safe_lwp_get_routed`.
5. Add a `t/*.t` for the new helpers and, if it renders, a case in the e2e test.

### 15.4 A new config setting

Declare the global with a default, add the KEY to `%CFG_TYPE` (type `s`/`i`/`b`),
add a `%CFG_VARMAP` entry if the config key and variable name differ, document it
in `decode_cer.cfg.sample`, and gate the feature on it.

### 15.5 A change in a government rating

1. Compare the rules with the current documents of the agencies.
   `reference-material/README-reference-material.md` lists them with version and address. Look for a newer version, an erratum, or an RFC in
   place of a draft, and write down the differences before you change anything.
   For NIST, download the new catalog and run
   `NIST_CATALOG=<file> prove t/153-nist-catalog.t`: it names every date that changed.
   The program itself downloads nothing for the ratings.
2. Change the lines of `$GOV_RULES` (TLS) or `$GOV_SSH_RULES` (SSH). The first rule that matches counts; a value without a
   rule is "not listed". A level with a year holds to the end of that year, then the next
   step follows, or `bad`.
3. Set `$GOV_ASOF`, and `doc`, `url`, `dates` and `need` (a version the agency requires) of
   the agency in `@GOV_AGENCY` or `@GOV_SSH_AGENCY`. Replace the document in `reference-material/`, its SHA-256 in
   the README there, and its entry in `COPYING.md`.
4. Type the new values into `t/152-government-ratings.t` (TLS),
   `t/157-tls12-key-exchange.t` (the key exchange of TLS 1.2 and older) or
   `t/154-ssh-government-ratings.t` (SSH) from the document, not from the rules.

The kinds of a TLS rule are `proto`, `group` (TLS 1.3), `kx12` (TLS 1.2 and older),
`suite`, `key`, `csig` and `hsig`. Every agency needs at least one rule of each kind;
`t/152` checks that.

A date that does not come from an agency is a variable of its own with a comment that
names the source: `$VALIDITY_PERIODE`, `$SERVERAUTH_ONLY_FROM`, `$CHROME_P256_CA_END`,
`%CT_DISTRUST`, and the years in `_nist_key_status` and `_curve256_tier`. A result that
depends on one of them changes on that day without an update. The tests give the year or
set the clock, so they do not depend on the day they run, with one exception: tests that
expect *good* for RSA, P-384 or Diffie-Hellman without giving a year assume a year before
2033.

### 15.6 A new quantum-safe algorithm

Add it to `_pq_table`: name, `kind`, category, bytes of key and signature, OID. With kind
`sig` its signatures are verified by `_sig_verify_raw` and its private keys read by
`_pq_key_load`, if `openssl` knows it. A composite or a pre-hash variant has a name only.

---

## 16. Conventions checklist

Before you commit, confirm:

- Top-level subs and `our %TABLE` close with a brace/`);` in column 0 (so
  `grab` works).
- No named outer sub wraps request logic (mod_perl shared-variable rule).
- New request-scoped state is reset per request and cleared before every `exit`.
- All output is passed through `esc`; detail strings handed to `esc` are plain
  text, not pre-escaped entities.
- Network fetches go through the SSRF-safe routing, not raw `LWP`.
- Optional dependencies are gated on a `HAVE_*` probe, not assumed present.
- The code works with an old `openssl`, or shells out only where a modern one is
  required and degrades otherwise.
- New behaviour has a `t/*.t`; a new verdict-affecting check has a default-off
  flag and a no-change regression.
- Placeholder identities in code and fixtures use ACME / example domains, not
  real customer names.
- Every new function has the header box of section 4.1.1 (`t/106`); a new Perl
  script opens with the top comment of section 4.1.2 (`t/107`).
- A new script starts with `#!`, is listed in MANIFEST and is executable,
  also in git (`git add --chmod=+x`; `t/56`). A file without `#!` is not
  executable.
- A temp file is entered in `@REQ_TMP`; a token for key material travels in a
  POST form and its parameter is in the list of `_key_tokens_post_only`; a
  file the primer writes is read only after `_ref_file_refused` says no.
- A new test file loads `t/testlib.pl`, also when it needs none of its
  helpers, and does not send the tool's error output to `/dev/null`
  (`t/135`). Before a delivery, read the whole output of a test run, not its
  last lines.
- `$VERSION` is bumped only when the maintainer asks for a release.
