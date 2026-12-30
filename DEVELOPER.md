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
data/                ssh_audit_db.txt, the SSH rating table
decode_cer.cfg.sample   annotated config template
t/                   test suite (prove); testlib.pl is the harness
t/data/jks/          reference keystores written by Java's keytool, as data
                     (read through t/jks-fixtures.pl; no test starts Java)
test-cert/           sample files to try the tools with (its own README)
tools/               gen-help-pdf.sh, gen-syntax-diagrams.py (docs);
                     gen_ssh_audit_db.pl (SSH rating table, cron);
                     gen_reference_keystore.pl (a new t/data/jks set)
tools/syntax-cache/  committed railroad (CLI syntax) diagram SVGs
container/           container build/run assets
*.md / *.html / *    docs: Markdown source, rendered HTML, plain-text fallback
```

The `.md` file is the source of truth for each document. `make doc` renders it
to `<name>.html` (for the in-app Help page) and a plain-text `<name>` fallback.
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

The request lifecycle:

```mermaid
flowchart TD
  REQ["request (CGI or mod_perl)"] --> CFG["load_config(): read /etc/decode_cer.cfg,<br/>assign whitelisted keys to package globals"]
  CFG --> CAP["capability probes:<br/>HAVE_PK / HAVE_CRL / HAVE_PKCS12 / HAVE_JSON /<br/>HAVE_OPENSSL + version, HAVE_JKS"]
  CAP --> Q["CGI->new; read params;<br/>set request-scoped globals<br/>(CHECK_HOST, IDENTITY_STRICT, CHECK_PURPOSE,<br/>VALIDATE_TRUST, REQ_WRITE_OK, REQ_TOOL, ...)"]
  Q --> EARLY{"early-exit dispatch:<br/>download? viewer download?<br/>tool = csr / cms / jwk / jwt / pgp / mail?"}
  EARLY -->|"matched"| TOOLPAGE["that tool renders its own<br/>page and exits"]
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
The default path (no early guard matched) is the certificate decode pipeline.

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
    `_csr_san_ok`, `_csr_mail_issue_token`).
  - `_pgp_*` are the OpenPGP keys & signatures tool (`_pgp_packets`,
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
    `$_SSH_ARGON2`). The **OpenPGP keys & signatures** tool has its own lazy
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
  IDENTIFIER (to dotted string), and an INTEGER as hex.
- **`_ext_by_oid($der, $oid_hex)`**: find one extension in a certificate by its
  OID (passed as the hex of the encoded OID) and return `(critical, value_der)`.
- **`_ext_list($der)`**: enumerate all extensions.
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
nesting, and certificate-policy continuity (informational).

This is the extension point for new path checks. To add one, append a record to
`@checks` inside `rfc5280_validate` and, if it should ever reject, add a config
flag following the `$ENFORCE_EKU` pattern (default to caution so a new check
cannot silently change existing verdicts).

### 6.4 Other request state

- **`@REQ_CERT_DERS`**: every certificate DER in the current submission, so
  cross-cert lookups (for example, is a leaf's issuer also pasted?) do not
  re-parse input.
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
- **`$JKS_LIST_BUDGET`** is no request state but a fixed limit (4,000,000
  JCEKS iterations for one "List entries" request). It is not a
  configuration key.

## 7. Subsystems and their entry points

| Area | Entry point(s) | Notes |
|------|----------------|-------|
| Input normalization | `normalize_blob`, `extract_blocks`, `split_pem` | paste + uploads -> PEM blocks; binary DER / PKCS#7 go through `openssl` |
| Tool registry + dispatch | `_tool_defs`, `_norm_tool`, early-exit guards | `_tool_defs` is the single list of tiles/tools |
| Certificate decode | `decode_one`, `cert_fields` | `decode_one` renders; `cert_fields` is the shared per-certificate model that both the HTML page and the PDF report read; also the x5c target for JWK |
| CSR decode | `decode_csr` | PKCS#10 |
| Key decode | `decode_key` | HTTPS only |
| CRL decode | `decode_crl` | |
| Chain build | `resolve_chain`, `ca_cache_*`, `find_issuer_*`, `cert_signed_by`, `cert_signed_by_openssl`, `cert_sig_unchecked`; issuer fetch: `aia_fetch_chain`, `_aia_fetch_one`, `_aia_note` | section 6.2; `cert_signed_by_openssl` returns `( $ok, $why )`, `_aia_fetch_one` returns `( $why, @certs )` |
| Path validation | `rfc5280_validate` | section 6.3 |
| Trust stores | `trust_stores`, `trust_store_ders`, `customer_trust_ders`, `_trust_climb`, `verify_trust_store`, `trust_section` | per-store TRUSTED/UNTRUSTED/DISTRUSTED/REJECTED |
| Distrust | `load_chrome_distrust`, `chain_distrust_info`, `_distrust_entry` | Chrome SCTNotAfter and full-distrust metadata |
| Revocation (CRL) | `crl_get`, `crl_status`, `_crl_load`, `_crl_verify`, `_crl_to_index` | cached serial index; signature-verified; `crl_get` answers an index, or `TOOBIG` / `BLOCKED` / `UNVERIFIED` / nothing, and leaves the cause in `%CRL_WHY`; `crl_status` tries the next distribution point after `BLOCKED` or nothing and names every cause; `_crl_verify` returns `( $ok, $why )` |
| CRL URL manifest | `_crl_manifest_add`, `crl_urls_of` | appends submitted-cert CDP URLs to `$CRL_URL_MANIFEST` for the primer |
| CRL CSV export | `crl_csv_download`, `_crl_spool_der`, `_csv_field` | spools the CRL DER content-addressed; streams the full revoked list as CSV |
| Revocation (OCSP) | `ocsp_check`, `_ocsp_do`, `_ocsp_outcome`, `ocsp_section` | RFC 6960 models 1+2; `openssl`-verified |
| Revocation in the Overall assessment | `_combine_revocation`, `_path_ca_revocation`, `_combined_verdict_model` | leaf: a verified *revoked* from CRL, OCSP or a bound staple wins, then a verified *good*; issuing CAs: the certificates between the leaf and each store's anchor are judged too (`{rev_ca}`), NOT VALID when every deciding store's path holds a revoked CA, a caution when only some do |
| Trust store safety | `_trust_path_safe`, `_web_writable`, `_trust_store_candidates`, `trust_store_problems`, `trust_unsafe_banner` | a store the web server user can write (directory or a file read from it) is not loaded; `%TRUST_UNSAFE` holds the refused kinds for the request and `page_head` prints the banner on every page |
| Child processes | `openssl_exec`, `_exec_limit`, `_exec_timed_out` | `openssl` is the only program run for key files; every run has a time limit (`EXEC_TIMEOUT`, or the caller's longer one); exit code -2 = stopped at the limit |
| Key-derivation cost | `_kdf_cost_problem`, `_kdf_costs`, `_p12_mac_iterations`, `_ppk_cost_problem`, `_ber_hdr` / `_ber_end` / `_ber_uint`; `_kdf_refusal_reason`, `_kdf_refusal_parts`, `_kdf_refusal_html`, `_kdf_refusal_text`, `_kdf_or_esc`, `_num_grp` | reads the iteration count or memory a key file asks for, without the password, and refuses above the limits before anything is derived; the refusal sentence is turned into the full message (what happened, what the number means, what to do) as HTML or as text |
| Lookup pinning | `_pin_request`, `_pin_sock_opts`, `_pinned` | direct route only: `http` by URL rewrite, `https` at the socket |
| Temp directory | `conv_tmp_dir`, `conv_tmp_banner`, `conv_tmp_reap` | `CONV_TMP` is used only when it can be examined, is ours and is not group- / world-writable; otherwise a private fallback, with the reason in `$CONV_TMP_PROBLEM`, one error-log line per worker and a banner on every page (`page_head`) |
| PDF export | `emit_pdf_report_button`, `pdf_export_form`, `pdf_report_download` | the report is stored as a bundle; the page carries a POST form with the token, never a URL; `pdf_report_download` serves a POST only |
| CT / SCT | `_sct_entries`, `_sct_verify`, `_sct_badge`, `_ct_logs`, `ct_policy_verdict`, `_ct_policy_badge` | display only; section 9 |
| CMS / PKCS#7 | `cms_summary`, `_cms_*`, `cms_decode_page`; certificates: `_cms_cert_ders`, `_cms_embedded_certs` | BER -> DER fallback via `openssl cms -cmsout`; the certificate set of a SignedData is read from the structure (`_cms_cert_ders`: a list, `[]` for none, `undef` when it cannot walk the message), `openssl pkcs7 -print_certs` only as the fallback, and no other content type is asked for certificates |
| Cisco config extractor | `_cisco_extract_certs`, `_cisco_to_pem`, `_form_cisco` | unpacks hex-DER certs from an IOS / IOS-XE / ASA config; the resulting PEM is appended to `$cert_in` and flows through the normal `decode_one` pipeline (no dedicated result page) |
| CSR generate | `csr_form_page`, `csr_generate_page`, `csr_build`, `_csr_newkey`, `_csr_result_render`, `csr_result_page` | `openssl` for key + request; `_csr_result_render` draws the result page and `csr_result_page` re-renders it from the posted PEM without generating again (the *Back to the generated CSR* button) |
| CSR mail | `csr_mail_page`, `_mail_build`, `smtp_send`, `_csr_mail_followups`, `_csr_mail_key_panel`, `_csr_key_tok_state`, token helpers | opt-in `$ALLOW_CSR_MAIL`; the key-bundle token (`p_mail_keytok`) is threaded through compose, preview and send so the key panel stays available |
| PKCS#12 | `decode_pfx`, `pfx_components`, `make_pfx` | HTTPS only; `Crypt::OpenSSL::PKCS12` + `openssl` |
| Java KeyStore | `decode_jks`, `jks_list`, `jks_extract_key`, `make_jks`, `_jks_scan`, `_jks_mac_ok`, `_jks_open_key`, `_jks_key_cost`, `_jks_parse`, `_jks_build`, `_jks_pkcs8`, `_jks_skip_sealed`, `_jks_pw_units` | HTTPS only; read and written by the tool itself (CryptX), in memory, no Java and no temp file; structure first, store password second, a key only on demand; RSA, EC and DSA keys; JCEKS secret-key entries are stepped over and listed |
| Java KeyStore: List entries | `jks_list_request`, `jks_inventory`, `_jks_cert_brief`, `_jks_pw_text`, `_jks_list_table`, `_json_ascii`, `_jks_list_script`, `_form_jks` | the button `p_jkslist`: JSON for the page script (`p_jkslist=json`), else a bare page for the inline frame; password state per key within `$JKS_LIST_BUDGET`; no key material in the answer, nothing stored |
| Failure reasons | `_fetch_fail_reason`, `_conn_failed`, `cert_sig_unchecked`, `_aia_note`, `%CERT_SIG_WHY`, `%CRL_WHY`, `%AIA_WHY` | why a check did not run or a lookup gave nothing, per request; the pages say "not checked: reason" in place of a negative, and name host and cause of a failed lookup |
| Key conversion | `conversion_panel`, `key_convert_file`, `key_to_pkcs8`, `chain_to_p7b_der` | downloads gated; conv temp dir |
| Online check | `online_fetch_chain`, `openssl_sclient`, `_parse_sclient_*`, `server_report_rows`, `_cipher_hs2_state`, `_cipher_name_by_code` | opt-in `$ENABLE_ONLINE_CHECK`; two handshakes: the session facts come from the first, staple and trace from the second, and the second's cipher code is joined to the Cipher row only when `_cipher_hs2_state` says both negotiated the same suite |
| Cipher rating | `tls_enumerate`, `tls_enum_section`, `_rate_suite`, `_cipher_rating_summary`, `_tls_enum_partial_text` | Mozilla policy JSON (parsed once, memoised); the `_cipher_attrs` suite classifier is memoised by name; each protocol row carries `partial` (`cap` / `budget`) when its suite list may be incomplete, and a protocol the time budget no longer covered has status `skipped` |
| Grouped security notes | `_issue_notes_section`, `_tls_issue_defs`, `_tls_issues`, `_tls_leaf_sig_info`, `_tls_issue_section`, `_ssh_audit_issue_defs`, `_ssh_audit_issues`, `_ssh_audit_issue_section` | one renderer for both tools; the `*_issue_defs` tables hold the reviewed descriptions, the detection is driven by `_cipher_attrs` (TLS) and the rating table (SSH); advisory only |
| SSH Key-tools | `sshkey_result_page`, `sshkey_decode_page`, `_ssh_load_any`, `_ssh_emit`, `_ssh_decode_meta`, `_ssh_key_rating` | CryptX only, no `ssh-keygen`; OpenSSH + PuTTY `.ppk` v2/v3; HTTPS only for private keys |
| Reference data | `_form_refdata`, `_primed_data_status`, `_primed_data_alerts`, `_ssh_audit_generated` | one row per dataset (`off` / `missing` / `stale` / `ok`); a row with a `stamp` code ref takes its age from the data's own timestamp (SSH ratings: the `# generated:` header) instead of the mtime; only `alert` rows feed the tiles warning box |
| SSH cipher test | `ssh_audit_page`, `ssh_audit_ratings_page`, `_ssh_audit_probe`, `_ssh_audit_parse_kexinit`, `_ssh_audit_rate`, `_ssh_audit_db` (cache keyed on path, mtime and size), `ssh_report_pdf` | opt-in; reads the cleartext handshake only; own SSRF guard (`_ssh_audit_ip_blocked`, `_ssh_audit_port_ok`); ratings from `$SSH_AUDIT_DB` |
| SSH Cert-tools | `sshcert_decode_page`, `_ssh_cert_decode`, `_ssh_cert_verify`, `_ssh_cert_validity` | OpenSSH certificates of every key family; optional signature check against pasted CA keys |
| Identity / purpose | `identity_match`, `_ip_eq`, `_ip_ntop`, `_purpose_verdict` | section 8 |
| JWK / JWKS | `jwk_decode_page`, `_render_jwk_key`, `_jwk_spki`, `_jwk_matches_cert` | x5c re-enters `decode_one` |
| Decode box: public keys, parameters, OCSP | `extract_pubkey_blocks` / `decode_pubkey` (`_spki_info`, `_pkcs1_pub_to_spki`), `extract_param_blocks` / `decode_dhparams` / `decode_ecparams` (`%DH_KNOWN_GROUP` keyed on SHA-256 of p), `extract_ocsp_blocks` / `decode_ocsp_resp` (`_ocsp_resp_parse`, `_ocsp_match_cert`, `_ocsp_signer_check`), `_cert_aux_parse` / `_cert_aux_rows`, `_der_kind` | `extract_blocks` turns a TRUSTED CERTIFICATE into a plain CERTIFICATE and keeps its trust settings in the request-scoped `%REQ_CERT_AUX` for `decode_one`; `_der_kind` recognises uploaded binary OCSP / SPKI / PKCS#1 / DH / EC files in Perl before `normalize_blob`'s openssl tries; OCSP signatures reuse `%SIGALG` and `cert_pubkey` |
| JWT / JWS decoder | `jwt_decode_page`, `_jwt_tokens`, `_jwt_keys`, `_jwt_evaluate`, `_jws_key_fits`, `_jws_verify`, `_jwt_render` | `%JWS_ALG` maps each `alg` to family, hash and description; keys become SPKI DER (`_jwk_spki`, `_pubkey_block_spki`, `_spki_from_cert_der`) and are checked with CryptX; the HMAC secret is read only over HTTPS; an `x5c` chain re-enters `decode_one` + `chain_controls` like the JWK tool; no PDF by design |
| OpenPGP keys & signatures | `pgp_decode_page`, `pgp_parse_input`, `pgp_parse_sigs`, `_pgp_sig_evaluate`, `_pgp_render_sig`, `_pgp_dearmor`, `_pgp_packets`, `_pgp_group`, `_pgp_verify` / `_pgp_pk_verify`, `_pgp_evaluate`, `_pgp_assessment`, `_pgp_issues`, `_pgp_render_key`, `pgp_report_pdf` | pure Perl + CryptX, no `gpg`; public keys only (`_pgp_group` refuses tag 5 / 7); `_pgp_evaluate` decides which user IDs, subkeys and revocations count from the verified self-signatures; the security notes reuse `_issue_notes_section`; the PDF is served through the shared `?pdf=` token with its own `pdf_name` |
| Download | `handle_download`, `stream_download`, `conv_bundle_*` | token-bundled file downloads |
| PDF report export | `report_pdf`, `emit_pdf_report_button`, `pdf_report_download`, `pdf_report_checkbox`, `server_report_rows` | opt-in `$HAVE_PDF`; renders the `cert_fields` model + server/ciphers/trust/key/match context to `PDF::API2`; token-served as `application/pdf`. `emit_pdf_report_button` is shared by the decode, PFX, JKS and live-server result pages (one report, same shape everywhere), reading the request-scoped `@PDF_*` rows cleared by `_pdf_rows_reset`. `server_report_rows` is the shared model for the online check's **Server** box (HTML box + PDF). The protocols/ciphers section reuses `_rate_suite` / `_cipher_policy` so its ratings match the page |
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
  classifies the per-SCT results into valid-qualified, invalid, and unverifiable,
  using each log's state (usable/qualified/readonly count as qualified; retired
  and rejected do not). It applies the Chrome-style policy: enough SCTs by
  certificate lifetime (2 if the certificate is 180 days or shorter, else 3) and
  SCTs from at least `$CT_POLICY_MIN_OPERATORS` distinct qualified log operators.
  It returns a three-way verdict: compliant, not compliant, or indeterminate.
  Indeterminate is the important subtlety: if the leaf would pass only when the
  unverifiable SCTs are credited (issuer absent, so they could not be checked),
  the verdict is indeterminate, not a false "not compliant". It is computed for
  the leaf only.

The log table `ct-logs.tsv` is written by `prime_trust.pl` and read by
`_ct_logs`, which splits each row into `{key, state, desc, operator}`. The
`operator` column (the 5th field) feeds operator diversity and is the reason the
TSV format carries it.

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
  entry form or viewer prints `_tool_topnav` (the *← Tools* link) and its green
  section, with no `<h1>`; every result or error page prints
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
  `route_for_host` / `safe_lwp_get_routed`. Internal address ranges are blocked
  unless the host is explicitly in `$LOCAL_NETWORK`. Do not add a raw `LWP` call;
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
  `$JKS_MAX_ITER`). A page does not print the bare sentence: it hands it to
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
  form (`cv_token`, `pdf`), never into a link: a URL ends up in the access log
  and in the browser history. `pdf_report_download` refuses a GET for that
  reason.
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
  `log_id -> public key, state, description, operator`. The signing key is
  resolved through a fixed ladder (explicit config, bundled, pinned,
  one-time bootstrap then pin). `_ct_json_to_tsv` builds the rows.
- **Trust stores**: Mozilla, Chrome, Microsoft, Apple roots, plus the Chrome
  distrust metadata.
- **Mozilla TLS policy** -> the JSON the cipher rating reads.
- **CRLs** (opt-in, `--crl` / `PRIME_CRL`) -> `prime_crls()`. Harvests CRL URLs
  from the CDPs of the cached CA certs (`openssl x509 -ext crlDistributionPoints`),
  the `CRL_URL_MANIFEST`, and `PRIME_CRL_URLS`; for each it fetches (its own binary,
  proxy-aware fetch, not `fetch()` which base64-mangles binary), verifies with
  `openssl crl -CAfile <CA cache + trust bundles> -noout` ("verify OK"), indexes
  with `openssl crl -text`, and writes the **exact** Storable index `_crl_load()`
  consumes (`$CRL_CACHE/<md5(url)>.idx`, `{ nu, list, fmt=>'hex', v=>1, exp }`),
  clearing any `.toobig` marker. This is the one primer pass that writes a format
  owned by the web tool, so its index shape, the hex-serial normalisation
  (`uc`, strip leading zeros) and the `exp = min(nextUpdate, now+7d)` cap must stay
  in lockstep with `decode_cer.mpl` (`_crl_load` / `_parse_crl_text` / `_hexnorm`);
  `t/92-crl-prime.t` pins that contract. The verify/index binary is the configured
  `openssl` (`OPENSSL_BIN` / `--openssl`, else `/usr/local/openssl`, else `PATH`).
  Helpers: `_ossl` (run openssl, capture out/err/rc), `_crl_build_cafile`,
  `_crl_harvest_urls`, `_crl_fetch_der`, `_crl_verify_der`, `_crl_index_der`,
  `_crl_date_epoch`, `_crl_store_idx`.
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
  so the primer reaches the same internal CRL hosts the web app does.
  `t/94-proxy-exclude.t` pins the parser and the routing.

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
  document.
- **`tools/gen-help-pdf.sh`** (`make help-pdf`) regenerates the A3 PDFs under
  `help/` from the README mermaid blocks, using `mmdc` (mermaid-cli) and a
  headless Chrome. It is guarded: if either tool is missing it prints a notice
  and exits 0, leaving the committed PDFs in place. Run it only after changing a
  README diagram, and update the ordered block list at the top of the script (and
  the links in `README.md`) when you add, remove or reorder a diagram.

`README.md` is the single source of truth for the diagrams. The PDFs are a
pre-generated convenience, committed to the package.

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
and rendering are exercised, not just the helpers.

Fixtures that need certificates generate them with `find_openssl`, using a
portable path (CSR + `x509 -req -extfile`) rather than `-addext`, because the AIX
system `openssl` 1.0.2 lacks `-addext`.

Fixtures that cannot be made at test time are checked in under `t/data/`: the
OpenPGP keys and signatures (made with GnuPG 2.4 and OpenPGP.js 6), the JWT
tokens (Node `jose`), and the public keys, parameters and OCSP responses of
`t/109`. Tests that read the time out of such fixtures pass a fixed clock
(`$NOW`) instead of `time()`, so they keep passing after the fixtures expire.
`test-cert/` is separate: sample files for trying the tools by hand, not read by
any test, with the expected results in `test-cert/README.md` (`make doc` renders
it to `test-cert/README.html` and `test-cert/README` like the other documents).

### 14.3 Index of test files

Every `t/NN-name.t` carries a header comment stating what it covers and why;
this index is the map. Grouped by area, numeric order within a group.

**Build, packaging & configuration**

| File | Covers |
| --- | --- |
| `00-compile` | `perl -c` on every shipped Perl source; skips on an absent optional module |
| `06-config` | external config loader (`load_config` / `_have_exe`) |
| `23-config-keys` | config keys: case-insensitive, canonical spelling, deprecation warnings |
| `28-openssl-config` | OpenSSL config keys (`OPENSSL_BIN` canonical, legacy aliases, varmap) |
| `29-openssl-caps` | OpenSSL capability model and the forked-child provider env |
| `37-asset-ver` | `asset_ver()` per-asset cache-busting token (mtime, else fallback) |
| `41-openssl-cap-cache` | `_openssl_probe_cached()` on-disk probe cache keyed by binary path+mtime+size |
| `50-container-config` | lint the shipped container config (Apache syntax, kube ConfigMap) and the container targets of the generated Makefile; Linux only (skipped on AIX, where Makefile.PL emits no container targets), not gated on podman so it also runs inside the image |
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
| `14-trust-table` | `trust_section()` per-leaf TRUSTED/UNTRUSTED table across stores; the line under the heading that says what the table is (store membership) and where the rest is judged; each row says where its store ends the chain and which cross-certificate it ignores; the distrust notes come from the stores that trust the certificate, a supplied chain that only a non-trusting store walked gets the cross-certificate caution, and the notes and "Chain ends at" texts reach the PDF report; a revoked issuing CA on a store path is recorded for the Overall assessment and explained under the table; the legend names every path check and the EXPIRED / NOT YET VALID rows |
| `15-ca-detect` | `_bc_is_ca()` CA detection from the basicConstraints DER |
| `16-customer-store` | `$CUSTOMER_TRUSTED_CA_DIR` as trust store + chain-completion source; one writable certificate file takes the whole customer store out, a writable file the store never reads does not; public and customer are both reported |
| `21-missing-intermediate` | `_missing_intermediates()` flags non-self-signed backfilled certs |
| `46-trusted-ca-dir` | anchors move to a root-owned `$TRUSTED_CA_DIR`; web-writable dirs siblings |
| `52-trust-backtrack` | `_trust_climb` explores every issuer candidate and backtracks |
| `57-viewers` | Trust Store & Cached CA viewers (registration, summary index, fp abbrev) |
| `67-rfc5280-path` | `rfc5280_validate()`: name constraints, path length, CA key usage |
| `68-rfc5280-wiring` | RFC 5280 validation wired into the trust walk/table (source guards) |
| `80-eku-critext` | unknown critical-extension handling and EKU nesting (STRICT/ENFORCE) |
| `85-chain-backfill` | cache backfill fills gaps only, never an alternate trust anchor |
| `87-eku-advisory` | `_multipurpose_eku_note()` single-purpose-root advisory |
| `88-leaf-hygiene` | leaf hygiene (must-staple, CN-only, SCT count, position-aware SHA-1) |
| `90-identity-purpose` | identity matching (IDNA, DNS/X.520 length limits) + `_purpose_verdict` EKU suitability + Overall-assessment model, including a revoked issuing CA on the path (`_path_ca_revocation`: which certificates are asked, all stores vs. some) |

**Certificate Transparency (CT / SCT)**

| File | Covers |
| --- | --- |
| `09-sct` | SCT parse + RFC 6962 signature verification; precert TBS reconstruction |
| `81-ct-loglist` | `prime_trust.pl` CT log-list parsing (`_ct_json_to_tsv`) + wiring |
| `82-sct-issuer-source` | SCT/CRL issuer resolution uses this submission's certs, not just the cache |
| `91-ct-policy` | `ct_policy_verdict()` Chrome CT compliance (count + operator diversity) |

**Revocation (CRL & OCSP)**

| File | Covers |
| --- | --- |
| `25-crl` | `decode_crl()` rendering + `_clean_err()` |
| `38-crl-openssl` | openssl-binary CRL fallback parse + hex-serial matching |
| `64-ocsp-outcome` | OCSP attempt-outcome classification (retry / status / detail) |
| `84-ocsp-order` | OCSP primed before CRL; one query per certificate per request |
| `92-crl-prime` | contract between `prime_trust.pl --crl` index and `crl_status()` |

**Online check, TLS & network**

| File | Covers |
| --- | --- |
| `20-online` | online-check plumbing (host/port, IP-block, local-network, routing) |
| `24-intercept` | `INTERCEPT_CA` detection (config parse + CN match) |
| `35-sclient-session` | `_sclient_summary()` / `_parse_sclient_session()` (line-anchored, hostile-output cases), `_parse_sclient_staple()`, fail-closed `_staple_verify()` |
| `36-ssrf-pin` | `_pin_request()` DNS-rebinding SSRF pin for `http`; `_pin_sock_opts()` / `_pinned()` for `https` (address, SNI and certificate name; IPv6 in brackets; nothing left in the socket options afterwards); token RNG fails closed |
| `40-sclient-trace` | `_parse_sclient_trace()` ClientHello groups + sig algs (first hello); the two handshakes of the live check: cipher code table (`_cipher_table_parse`, `_cipher_name_by_code`), same / differs / unknown (`_cipher_hs2_state`) and the Cipher, Second handshake and Key exchange rows of `server_report_rows` |
| `61-tls-enum` | opt-in TLS protocol/cipher enumeration (spec, OPENSSL_CONF, HTML) |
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
| `114-cross-certificate` | A generated PKI with a cross-signed root, decoded through the CGI: each trust row says where its store ends, the cross-certificate caution, the stores' root beside the cross-certificate in the chain diagram, both paths in the text chain; a store without the new root is DISTRUSTED with the red warning |
| `115-render-doc-intro` | `render-doc.pl`: the first paragraph is the lede of the page header, the rest of the intro (paragraphs, blockquote, list, code block) is rendered at the top of the content, the `Author:` line and a closing rule are not; the text rendering has everything |
| `116-changelog-layout` | the newest `CHANGELOG.md` section: no line over 80 characters, no trailing blank, no inline code span split over two lines |
| `117-render-doc-linebreak` | `render-doc.pl`: a `<br>` in running text or a table cell is a line break in the HTML and in the record form of the plain-text rendering, a blank elsewhere, and text inside a code span; the README `$VALIDITY_PERIODE` row uses it and matches the default in the code |
| `118-trust-writable` | end-to-end: a trust store the web server user can write is not used and every page (start page, tools, `?config`, result) carries the banner naming it: public, customer, or both; a writable certificate file is enough; sealed again, the banner is gone |
| `119-https-pin` | the `https` pin on the installed LWP / IO::Socket::SSL: `safe_lwp_get` on the direct route reaches a TLS server started on the loopback address although the URL's name (`.invalid`) cannot resolve, the server receives the name as SNI, a URL for a name the certificate does not cover is refused and counts as a connection failure on every LWP (`_conn_failed`); the OCSP POST; IPv6 where the host has it |
| `120-exec-timeout` | `EXEC_TIMEOUT` and `_exec_limit`; `openssl_exec` stops a program that runs past the limit (exit code -2, "timed out after N s"); no `-legacy` retry and no in-process reader after a timed-out PKCS#12; a signal death is a failure; `openssl` is the only program the tool executes (no keytool runner is left); the real `openssl` is stopped as well |
| `121-kdf-cost` | key-derivation cost limits: `_kdf_costs` on crafted DER and BER (indefinite lengths, long length forms, salt in pieces) and on files written by OpenSSL (PBES2, PBE-SHA1-3DES, scrypt, PKCS#12); `_p12_mac_iterations`; `_kdf_cost_problem` at and above each limit; `load_pk`, the PuTTY v3 and the JCEKS reader refuse before deriving; end to end, the key decoder, the PKCS#12 upload and the SSH key decoder name the value and the limit at once; the full message: `_num_grp`, `_kdf_refusal_reason` for every kind of file, `_kdf_refusal_parts` (private key, PKCS#12 with its two commands, scrypt, PuTTY, JCEKS), the HTML and the text form; the CSR generator refuses an existing key above the limit |
| `122-conv-tmp-fallback` | `conv_tmp_dir()`: a `CONV_TMP` that cannot be examined (missing and not creatable), is a file, belongs to another user or is group- / world-writable falls back to a private directory under the system temp directory; the reason is kept for the request, logged once per worker and shown by `conv_tmp_banner()`; a planted fallback directory is not used; end to end the page is complete and carries the banner |
| `123-ec-named-curve` | K9: `key_traditional` writes an EC key with the OID of its curve (P-256, P-384, P-521, secp256k1, brainpoolP256r1), never with explicit parameters; RSA and Ed25519 unchanged; a curve without a name keeps the full form; the SSH key tools follow the same rule; with `openssl`: the key and its PKCS#8 form are named-curve keys |
| `124-keystore-page` | the Java KeyStore pages through the tool, without Java: listing, key extraction, wrong store and key password, no engine tick, nothing written to the temp directory; an alias with a leading dash, blanks and an umlaut; a JCEKS with a secret-key entry (listed, named, left alone); a key above the cost limit with the full explanation; "Build keystore" as JKS and JCEKS read back, the password rules, and every EC key download with the named curve |
| `125-jks-list` | K11 and "List entries": `_jks_scan` derives nothing, a wrong store password ends the request before any key is tried, the import opens one key (derivations are counted, not timed); the work budget (`$JKS_LIST_BUDGET`, `_jks_key_cost`); `jks_inventory`: the password state of every key (store, given, own, untested, refused), kinds and the certificate summary for RSA, EC and DSA; `_json_ascii`; through the tool: the JSON answer, an alias with markup and quotes, the errors, plain HTTP, the page for the inline frame and its policy, six keys at the iteration limit; the form: button, frame, the script with the page nonce that builds elements from text only |
| `126-failure-messages` | what is said when a program run or a lookup fails: the signature check through OpenSSL has three outcomes (verified, wrong, not run) and the chain view and the OCSP decoder say "not checked" for the third; `_fetch_fail_reason` for every cause, also in the LWP < 6.45 shape; the CRL status line per distribution point, for LDAP addresses, for the time budget, for a signature check that did not finish; `_crl_verify`; the DH check and the CMS helper step after a time-out; the issuer fetch and the PKCS#12 reader hand their reason on |
| `108-openpgp` | OpenPGP keys & signatures against the public-key fixtures in `t/data/openpgp/` (signature samples from GnuPG and OpenPGP.js in `t/data/openpgp/sig/`: detached, binary, text mode, cleartext, v6, SHA-1, a weak signing key; and the RFC 9580 verifier rules: cleartext headers, version pairing, creation time, hash size, signature cap): v4 and v6 fingerprints and key IDs (expected values from GnuPG and OpenPGP.js), self-signature verification for RSA, DSA, ECDSA (NIST and brainpool), EdDSA, Ed25519 and Ed448, back-signatures, expiry, key and user-ID revocation, ratings and security notes, a tampered user ID, a bad armour checksum, a truncated file, secret-key refusal, the key / packet / self-signature-check limits that follow from `PGP_MAX_KEY_COUNT`, the decoder hint, the HTML renderer and the PDF report; the assessment lists one verdict per line on the page and in the PDF report, where the verdict word is coloured by its state (`_pgp_dim_parts`) |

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
| `43-tiles` | landing tiles: id normalisation, `?tool=` URL, availability, grid; the reference-data status incl. the SSH ratings row (age from the `# generated:` header, 31-day window, mtime fallback, no tiles alert) |
| `44-ui` | 1.0.1 UI refinements (reveal-eye, info-icon, autofill) (source) |
| `63-upload-limit` | upload-size label/hint + client-guard plumbing; every upload form has the hint (with the one error container) after its first file input, and a second group of file inputs (OpenPGP signature, SSH CA key) repeats it with a note |
| `77-glossary` | Glossary tile: known, last in the catalogue, grouped render |

**Security hardening & DoS**

| File | Covers |
| --- | --- |
| `04-security` | SSRF guard + server-side conversion bundle (audit F-01 / F-02); chain diagram: label whitelist `chain_label`, Mermaid strict mode and HTML labels off, no node class named `root` (F-03) |
| `45-security-stage1` | stage 1 (no alias reaches a command line: no keytool call left, alias compared and escaped; OCSP auth, trust cache, temp reaper) |
| `47-security-stage2` | stage 2 (trust-chain hardening, CRL authentication) |
| `48-security-stage3` | stage 3 (DoS, SSRF) |
| `49-security-stage4` | stage 4 (CA-cache poisoning/CSRF, Storable thaw, HTTPS-only keystore); `_same_origin_post` including the header-less POST and `ALLOW_HEADERLESS_POST` |
| `51-prime-hardening` | `prime_trust.pl` write_file symlink defence (N1); only the CA-cache write is handed to the web user, files for the trust directory stay with root, and `trust_owner_repair` hands existing trust files back to root without following a link (ownership checks run as root only) |
| `53-security-reaudit` | 1.0.5 re-audit fixes (F3/F4/F5/F7/L1/L4) |
| `70-dos-tlv` | `_tlv` sentinel bounds every decoder loop on a malformed length (S1) |
| `71-content-encoding` | `_raw_http_body` refuses a Content-Encoded (bomb) body (S2) |
| `72-request-budget` | outbound work gated on a same-origin POST + wall-clock/fetch caps (S4) |
| `73-tmpdir-cache` | `conv_tmp_dir` owner/mode checks; no false "verified" cache claim (S6/S7); keystores never touch the temp directory (`decode_jks`, `make_jks`) |

**Validity, email & end-to-end**

| File | Covers |
| --- | --- |
| `22-validity-period` | `VALIDITY_PERIODE` notBefore step-function cap |
| `95-email-config` | `prime_trust.pl --email` config fallback (`_merge_smtp_cfg`) |
| `89-e2e-cgi` | end-to-end: run the real CGI with a pasted cert, assert the HTML; a header-less POST is decoded without the revocation lookup unless `ALLOW_HEADERLESS_POST = 1`; CMS: a BER message, an EnvelopedData without a "could not be listed" line, a SignedData signed with `-keyid` whose certificate is listed |
| `96-pdf-report` | end-to-end PDF report export (`cert_fields` -> `report_pdf` -> POST of the token); Export PDF is a POST form with the token in a hidden field, the page holds no URL with the token, and a GET with `?pdf=<token>` is not served |
| `97-sshkey` | SSH Key-tools engine: generate/convert/**decode** RSA/DSA/ECDSA/Ed25519/Ed448 in OpenSSH + PuTTY `.ppk` (v2/v3), MAC self-check, round-trips, and `_ssh_decode_meta` (public-or-private introspection: type/size/comment/cipher/KDF/MAC/SHA256+MD5 fp) (`_ssh_*`) |
| `99-sshaudit` | SSH cipher test: port allow-list, SSRF address blocking, `KEXINIT` parsing, rating tiers (good/legacy/weak, *unrated*, markers), RFC 4251 algorithm-name limits, and a loopback server that hangs up mid-probe (no `SIGPIPE`), and the ratings table being re-read when the file changes |
| `100-sshcert` | SSH Cert-tools engine: decode an OpenSSH certificate (`*-cert-v01@openssh.com`) of every key family (RSA/DSA/ECDSA/Ed25519/Ed448, `sk-*`); field parse, subject/CA key parameters, validity window, unknown critical-option/extension flagging, signature-algorithm rating, signature verification valid/tampered/cross-key, the optional trusted-CA parse + exact-blob match, and the standalone CA-key section render (`_ssh_cert_*`, `_sshcert_*`) |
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
- `$VERSION` is bumped only when the maintainer asks for a release.
