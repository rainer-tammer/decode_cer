#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : decode_cer.mpl                                                      #
# Purpose: - display content of one or more PEM public key certificates        #
#          - decode a certificate request                                      #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2021-2026 by Rainer Tammer.                                    #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it under#
# the terms of the GNU General Public License as published by the Free Software#
# Foundation, either version 3 of the License, or (at your option) any later   #
# version.                                                                     #
#                                                                              #
# This program is distributed in the hope that it will be useful,              #
# but WITHOUT ANY WARRANTY; without even the implied warranty of               #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the                #
# GNU General Public License for more details.                                 #
#                                                                              #
# You should have received a copy of the GNU General Public License            #
# along with this program.  If not, see <https://www.gnu.org/licenses/>.       #
#------------------------------------------------------------------------------#

#------------------------------------------------------------------------------#
# load perl modules                                                            #
#------------------------------------------------------------------------------#
use strict;
use warnings;
use CGI ();
use Crypt::X509;
use Crypt::OpenSSL::X509;
use MIME::Base64 ();

# Release version. Single source of truth: the documentation generator
# (render-doc.pl) reads this to label README.html.
our $VERSION = '1.4.6';

# Merkle Tree Certificate (MTC) detection. A certificate whose signatureAlgorithm
# is id-alg-mtcProof is an MTC (draft-ietf-plants-merkle-tree-certs): the outer
# X.509 is ordinary DER, but the signatureValue carries a TLS-encoded MTCProof
# instead of a classical signature. These are the draft-assigned OIDs; if the
# draft reassigns them, change them here (the one place both detection and the
# Structure view read).
our $MTC_PROOF_OID  = '1.3.6.1.5.5.7.6.67';   # id-alg-mtcProof (SMI PKIX algorithms 67)
our $MTC_CA_EXT_OID = '1.3.6.1.5.5.7.1.38';   # id-pe-mtcCertificationAuthority-SHA256
our $MTC_HASH_SIZE  = 32;                      # SHA-256 inclusion-proof node hashes

# Maximum request-body size.  Caps a PFX upload and bounds how large a pasted
# or uploaded certificate list may be (every certificate in the list is posted
# in a single request and decoded server-side in one response - there is no
# client-side batching).  Raise it for very large chains / bundles; lower it to
# tighten the DoS surface.  Must be set before CGI parses the body.
our $MAX_POST = 4 * 1024 * 1024;                       # 4 MiB
{ no warnings 'once'; $CGI::POST_MAX = $MAX_POST; }

# Independent of the byte cap: a bound on how many PEM blocks one request may
# contain. $MAX_POST alone still allows thousands of tiny blocks, each costing
# a Base64 decode, an ASN.1 parse, a fingerprint and O(N^2) chain sorting. A
# real chain/bundle is a handful of blocks, so this never impedes legitimate
# use. Set to 0 to disable the check.
our $MAX_BLOCKS = 64;

# HTTPS detection. By default only $query->https (this server terminates TLS).
# Set to 1 ONLY when behind a trusted TLS-terminating reverse proxy, to also
# honour HTTPS=on / X-Forwarded-Proto: https. Never enable with an untrusted
# front end - a client could then forge the header and unlock key handling.
our $TRUST_FORWARDED_PROTO = 0;

# RFC 5280 path-validation strictness (both shown in the Path-validation panel).
# STRICT_CRITICAL_EXT: when 1, a path carrying a *critical* extension the
#   validator does not process (RFC 5280 6.1.3(f)) is REJECTED; when 0 (default)
#   it is only flagged as a caution, so an unusual-but-benign critical extension
#   does not flip a chain to REJECTED.
# ENFORCE_EKU: when 1 (default), an EKU-nested path whose leaf is left with NO
#   usable standard (PKIX id-kp) purpose - every one forbidden by a constraining CA
#   above it - is REJECTED; set 0 to flag that as a caution only. A leaf that keeps
#   a usable purpose (e.g. serverAuth) while carrying an extra standard one its
#   issuer omits is always a caution, never a reject. Vendor/application EKUs
#   (Microsoft, Intel AMT, ...) are out of nesting scope and never reject.
our $STRICT_CRITICAL_EXT = 0;
our $ENFORCE_EKU         = 1;

# HTTP Strict-Transport-Security header value, sent ONLY on HTTPS responses 
#(so a plain-HTTP intranet deployment is unaffected). '' disables it. Set via 
# config to tune the max-age or add 'preload'. Often better set at the Apache 
# vhost; theapp sends it too as defense-in-depth for a tool that handles 
# private keys.
our $HSTS = 'max-age=63072000; includeSubDomains';

# Per-request Content-Security-Policy nonce (set in page_head, used by the
# inline mermaid bootstrap in render_chain). Empty until page_head runs.
our $CSP_NONCE = '';

# Per-request flags that decide whether the foot "New query" button is a
# duplicate: $CONTROLS_SHOWN is set once chain_controls prints its own "New
# query" row; $POST_CONTROLS_CONTENT is set if anything substantial is rendered
# after it (a chain diagram, trust table, OCSP/revocation section or conversion
# panel). page_foot suppresses its "New query" when controls were shown and
# nothing followed. Reset each request in page_head.
our $CONTROLS_SHOWN        = 0;
our $POST_CONTROLS_CONTENT = 0;

# Crypt::PKCS10 (optional) decodes CERTIFICATE REQUEST / PKCS#10 blocks.
# Loaded softly so the certificate path still works if it is not installed.
our $HAVE_PKCS10 = eval {
    require Crypt::PKCS10;
    Crypt::PKCS10->setAPIversion(1);
    1;
} ? 1 : 0;

# CryptX (optional) decodes PEM private keys - RSA / EC / DSA, including
# encrypted keys given a passphrase. Loaded softly like the others.
# (Digest::SHA is core and used for the SPKI fingerprint.)
our $HAVE_PK = eval {
    require Crypt::PK::RSA;
    require Crypt::PK::ECC;
    require Crypt::PK::DSA;
    require Digest::SHA;
    1;
} ? 1 : 0;

# SSH Key-tools capability is probed lazily (see _ssh_have / _ssh_have_argon2
# in the SSH Key-tools engine, below). The CryptX modules are loaded only when
# the feature is enabled ($ENABLE_SSH_KEY), so a server with it off never pays
# the require cost. The master toggle $ENABLE_SSH_KEY is declared with the other
# ENABLE_* switches further down.

# curve_name -> [ named-curve OID DER (hex), coordinate size in bytes ].
# Used to build a STANDARD SubjectPublicKeyInfo for the EC fingerprint,
# because CryptX's own export_key_der('public') is not the named-curve form.
our %EC_CURVE = (
    secp256r1  => [ '06082A8648CE3D030107', 32 ],
    prime256v1 => [ '06082A8648CE3D030107', 32 ],
    secp384r1  => [ '06052B81040022',       48 ],
    secp521r1  => [ '06052B81040023',       66 ],
    secp256k1  => [ '06052B8104000A',       32 ],
    secp224r1  => [ '06052B81040021',       28 ],
    secp192r1  => [ '06082A8648CE3D030101', 24 ],
    prime192v1 => [ '06082A8648CE3D030101', 24 ],
    brainpoolP160r1 => [ '06092B2403030208010101', 20 ],
    brainpoolP192r1 => [ '06092B2403030208010103', 24 ],
    brainpoolP224r1 => [ '06092B2403030208010105', 28 ],
    brainpoolP256r1 => [ '06092B2403030208010107', 32 ],
    brainpoolP320r1 => [ '06092B2403030208010109', 40 ],
    brainpoolP384r1 => [ '06092B240303020801010B', 48 ],
    brainpoolP512r1 => [ '06092B240303020801010D', 64 ],
);

# ExtKeyUsage OID -> [ standard name, common purpose ]. Convert::ASN1 decodes
# EKUs to dotted-decimal OIDs (standard and vendor alike), so this map is
# keyed by OID. The decoded cert shows the readable text with the OID in a
# tooltip. Extend by adding lines.
our %EKU_NAME = (
    '2.5.29.37.0'              => [ 'anyExtendedKeyUsage',   'Any Extended Key Usage' ],
    '1.3.6.1.5.5.7.3.1'        => [ 'serverAuth',            'TLS Web Server Authentication' ],
    '1.3.6.1.5.5.7.3.2'        => [ 'clientAuth',            'TLS Web Client Authentication' ],
    '1.3.6.1.5.5.7.3.3'        => [ 'codeSigning',           'Code Signing' ],
    '1.3.6.1.5.5.7.3.4'        => [ 'emailProtection',       'S/MIME Email Protection' ],
    '1.3.6.1.5.5.7.3.8'        => [ 'timeStamping',          'Trusted Timestamping' ],
    '1.3.6.1.5.5.7.3.9'        => [ 'OCSPSigning',           'OCSP Signing' ],
    '1.3.6.1.4.1.311.20.2.2'   => [ 'msSmartcardLogin',      'Microsoft Smart Card Logon' ],
    '1.3.6.1.4.1.311.10.3.4'   => [ 'msEFS',                 'Microsoft Encrypting File System' ],
    '2.16.840.1.113741.1.2.1'  => [ 'intelAmtRemoteConsole', 'Intel AMT Remote Console' ],
    '2.16.840.1.113741.1.2.2'  => [ 'intelAmtLocalConsole',  'Intel AMT Local Console' ],
    '2.16.840.1.113741.1.2.3'  => [ 'intelAmtProvisioning',  'Intel AMT Remote Configuration (ACM)' ],
);

# Crypt::X509 returns the well-known EKUs by name (serverAuth, clientAuth, ...)
# and only unknown/vendor ones as dotted OIDs. Index the map by standard name
# too, so a lookup succeeds either way and the OID tooltip is always present.
our %EKU_BY_NAME = map { lc( $EKU_NAME{$_}[0] ) => $_ } keys %EKU_NAME;

# KeyUsage bits (extension OID 2.5.29.15). Each bit has no OID of its own,
# only a position in the BIT STRING. Keyed by the normalised bit name
# Crypt::X509 returns -> [ display name, purpose, bit number ]. nonRepudiation
# and contentCommitment are the two names for the same bit.
our %KU_BIT = (
    digitalsignature  => [ 'digitalSignature',  'Digital Signature',                     0 ],
    nonrepudiation    => [ 'nonRepudiation',    'Non-Repudiation (Content Commitment)',  1 ],
    contentcommitment => [ 'contentCommitment', 'Content Commitment (Non-Repudiation)',  1 ],
    keyencipherment   => [ 'keyEncipherment',   'Key Encipherment',                      2 ],
    dataencipherment  => [ 'dataEncipherment',  'Data Encipherment',                     3 ],
    keyagreement      => [ 'keyAgreement',      'Key Agreement',                         4 ],
    keycertsign       => [ 'keyCertSign',       'Certificate Signing',                   5 ],
    crlsign           => [ 'cRLSign',           'CRL Signing',                           6 ],
    encipheronly      => [ 'encipherOnly',      'Encipher Only',                         7 ],
    decipheronly      => [ 'decipherOnly',      'Decipher Only',                         8 ],
);

#------------------------------------------------------------------------------#
# CONFIGURATION  (edit these - a config file would be overkill)                #
#------------------------------------------------------------------------------#

# NOTE: configuration and other script-wide values are declared with 'our'
# (package globals), not 'my'. Under mod_perl the named subs below would
# otherwise close over a stale copy of a file-scoped 'my' ("variable will
# not stay shared"); 'our' avoids that. Only request-scoped values (e.g.
# $query) are passed into the subs as parameters.

# program name (strip the path) - used by the default menu self-link
our $ProgName;
( $ProgName = $0 ) =~ s{^.*/}{};

# --- top-right menu (up to 5 entries; empty list = no menu) ---------------   #
# Each entry is [ 'label', 'url' ]. Override from decode_cer.cfg with the MENU
# key (see the sample); leave @menu empty to omit the menu entirely. The default
# is just the "New query" self-link; add site links (Home, RZ-Tools, ...) there.
our @menu = (
    [ 'New query',    "/cgi-bin/$ProgName"    ],
);

# --- proxy (for the optional CRL check) ----------------------------------    #
# The server usually has no direct Internet route, so outbound fetches (CRL,   #
# OCSP, the online certificate check) go through a forward proxy. The proxy is #
# USED iff $ENABLE_PROXY is true AND $PROXY is a non-empty URL - so leaving    #
# $PROXY empty means "direct", and $ENABLE_PROXY is a master switch to disable #
# a configured proxy quickly without clearing it.                              #
#                                                                              #
# $LOCAL_NETWORK lists the hosts and subnets that are INTERNAL. It does two    #
# things, and reads sensibly whether or not a proxy is configured:             #
#   1. targets in $LOCAL_NETWORK are reached DIRECTLY, never via the proxy;    #
#   2. they are the ONLY private (RFC1918 / CGNAT / ULA) addresses the tool    #
#      will connect to directly - any other private target is refused (SSRF).  #
# Entries are comma/semicolon separated and may be hostname globs              #
# (*.acme.com), single IPs, or CIDR subnets (192.168.0.0/16, 10.0.0.0/8,       #
# fc00::/7). Loopback / link-local / multicast / reserved are ALWAYS refused,  #
# even if listed here.                                                         #
our $ENABLE_PROXY = 1;                 # master switch; 0 disables the proxy
our $PROXY        = '';                # forward proxy URL ('' = direct)
our $PROXY_USER   = '';                # optional proxy auth ('' = none)
our $PROXY_PASSWD = '';                #
our $LOCAL_NETWORK = '';               # internal hosts/subnets (see above)

# Known TLS-intercepting proxy / "SSL inspection" CAs. When a decoded 
# certificate is issued by (or IS) one of these CAs, the result page shows a 
# red banner: the certificate was minted by the inspecting proxy, not the 
# origin server. Namesare matched case-insensitively against the Issuer CN 
# (the intercepted leaf) or the Subject CN (the proxy CA itself). 
# Semicolon-separated; quotes optional:
# INTERCEPT_CA = "ACME Proxy CA"; "ACME SSL Inspection CA"
our $INTERCEPT_CA = '';

# Maximum TLS leaf validity by issue date (certificate notBefore), as a warning
# threshold. Semicolon-separated "YYYY-MM-DD/maxdays" breakpoints: for a cert,
# the entry with the greatest date <= notBefore gives the allowed maximum, and
# a longer validity is flagged. A notBefore before the earliest entry raises no
# warning (such a leaf is long expired). If unset or unparseable, a single 398
# is used. The defaults track the CA/Browser-Forum caps:
#   2015-04-01/1185 (39 mo) ; 2018-03-01/825 ; 2020-09-01/398 ;
#   2026-03-15/200 ; 2027-03-15/100 ; 2029-03-15/47
our $VALIDITY_PERIODE =
  '2015-04-01/1185;2018-03-01/825;2020-09-01/398;2026-03-15/200;2027-03-15/100;2029-03-15/47';

# Online certificate check: connect to a live host:port and decode the served
# chain (openssl s_client). OFF by default - enable deliberately per deployment.
# Internal (RFC1918) targets are allowed by a checkbox that defaults ON; loopback,
# link-local and multicast stay blocked. External targets go through the proxy
# (a pure-Perl CONNECT tunnel, so OpenSSL < 1.1.0 works too).
our $ENABLE_ONLINE_CHECK = 0;          # 0 = feature off (no UI, handler refuses)
our $ONLINE_TIMEOUT      = 15;         # seconds for the handshake/fetch

# SSH Key-tools (generate/convert SSH keys in OpenSSH and PuTTY .ppk format).
# On by default: 1 = feature on (tile shown over HTTPS, CryptX modules loaded on
# first use); set 0 to turn it off (no tile, handler refuses, CryptX modules never
# loaded). Needs CryptX; PPK v3 ENCRYPTION additionally needs Crypt::Argon2 (the
# feature degrades to v2-encrypted .ppk without it). HTTPS-gated, like the other
# tools that handle private-key material.
our $ENABLE_SSH_KEY = 1;
# --- SSH cipher test (server audit) -------------------------------------------
our $SSH_AUDIT_ENABLE         = 0;        # master toggle (off by default; HTTPS only)
our $SSH_AUDIT_PORTS          = '22';     # allow list: exact ports + N-M ranges, e.g. "22,2200-2299"
our $SSH_AUDIT_TARGET_CIDRS   = '';       # optional positive allow list (comma-separated CIDRs)
our $SSH_AUDIT_BLOCK_EXTRA    = '';       # extra CIDRs to block, on top of the built-in special ranges
our $SSH_AUDIT_CONNECT_TIMEOUT = 7;       # TCP connect timeout (seconds)
our $SSH_AUDIT_READ_TIMEOUT    = 7;       # banner + KEXINIT read timeout (seconds)
our $SSH_AUDIT_DB           =           # path to the ratings table (0644, admin-owned)
    '/www/certcache/ssh_rating/ssh_audit_db.txt';
our $SSH_AUDIT_DB_URL         =           # source for tools/gen_ssh_audit_db.pl
    'https://raw.githubusercontent.com/jtesta/ssh-audit/master/src/ssh_audit/ssh2_kexdb.py';

# Dated, neutral key-type advisory shown above the SSH key generator (and omitted
# if set empty). Edit the text/date here in one place. It is emitted as-is (it
# carries intentional markup), so keep it trusted HTML.
our $SSH_KEYTYPE_ADVISORY =
    '<strong>Key-type advisory (Dec&nbsp;2026):</strong> following NSA and industry '
  . 'advisories about a possible classical weakness in 256-bit elliptic curves, '
  . '<code>Ed25519</code> and <code>ECDSA nistp256</code> are under scrutiny &ndash; '
  . 'nothing has been publicly broken. For long-lived keys consider '
  . '<code>RSA 3072+</code>, <code>ECDSA nistp384/521</code>, or <code>Ed448</code>. '
  . "OpenSSH's development branch has switched its <code>ssh-keygen</code> default to "
  . 'ECDSA nistp384; note some platforms (e.g. AWS) do not accept P-384 SSH keys.';

# Rationale note shown under the advisory, explaining this tool's RSA-4096 default.
# Edit in one place; set empty to hide.
our $SSH_DEFAULT_NOTE =
    '&#9888; <strong>Note:</strong> this tool defaults to <code>RSA&nbsp;4096</code>, '
  . "which diverges from OpenSSH's pick &ndash; upstream chose <code>ECDSA P-384</code> "
  . '(and kept its RSA default at 3072, not 4096). RSA&nbsp;4096 trades '
  . '&ldquo;match&nbsp;upstream&rdquo; for &ldquo;maximum&nbsp;compatibility '
  . '+ full&nbsp;EC-avoidance&rdquo;.';

# AIA chasing: when an intermediate is missing from a chain, fetch the issuing
# CA certificate from the certificate's Authority Information Access caIssuers
# URL (what browsers do). Opt-in per request (a checkbox) AND gated here, because
# it makes the server open outbound connections - the fetch reuses the same SSRF
# vetting, proxy routing, timeout ($CRL_TIMEOUT) and size cap ($CRL_MAX) as the
# CRL/OCSP lookups. 0 = feature off (no checkbox, never fetches).
our $ENABLE_AIA_FETCH    = 0;

# S4: bounds on AIA chasing so a hostile certificate cannot turn one request into
# a long series of outbound fetches. At most this many caIssuers URLs are tried
# per certificate (the CRL path already caps distribution points at a similar
# number), and at most this many AIA fetches are made across the whole request,
# regardless of chain length or how many URLs each certificate advertises.
our $AIA_MAX_URLS        = 3;          # caIssuers URLs tried per certificate
our $AIA_MAX_FETCHES     = 10;         # total AIA fetches per request

# S4: overall wall-clock budget (seconds) for one request's outbound work - every
# fetch/probe loop (CRL, OCSP, AIA, TLS enumeration) checks it and stops once the
# budget is spent, so a set of slow or unresponsive targets cannot pin a worker
# for many minutes. 0 disables the budget (unbounded, the old behaviour).
our $REQ_BUDGET          = 90;         # headroom for a cold large-CRL fetch (cached after)

# Protocol/cipher enumeration (opt-in on the online check) runs its probes with
# a RELAXED OpenSSL policy so it can actually offer legacy protocols the build
# supports - a stock distro openssl.cnf pins MinProtocol=TLSv1.2 / SECLEVEL=2,
# which would otherwise make TLS 1.0/1.1 look unsupported. Set this to a
# dedicated permissive openssl.cnf (MinProtocol=None, @SECLEVEL=0, legacy
# provider active); it is applied via OPENSSL_CONF to the ENUMERATION PROBE
# children ONLY - every other openssl call (chain fetch, verification, OCSP,
# CRL, decode) keeps the normal strict config. Empty = no config override; the
# probes still append :@SECLEVEL=0 to their cipher list, which alone unlocks
# TLS 1.0/1.1 on most builds. SSLv3 additionally needs a binary built with
# enable-ssl3 enable-ssl3-method.
our $TLS_ENUM_OPENSSL_CONF = '';

# --- CRL cache -----------------------------------------------------------    #
our $CRL_CACHE    = '/www/certcache/crl';   # must be writable by web user
our $CRL_TIMEOUT  = 30;                     # seconds (download of a large CRL)

# OCSP transient-failure retry: a responder that is unreachable or answers with a
# soft error (tryLater / internalError) is retried ONCE after this many seconds
# before the check is reported as a warning. 0 disables the retry. Kept small; a
# single blocking pause per affected certificate.
our $OCSP_RETRY_DELAY = 5;                  # seconds before the single OCSP retry

# CRLs larger than this (bytes) are not downloaded/parsed - Crypt::X509::CRL is
# pure Perl and the FIRST parse of a big revocation list (e.g. Sectigo) can take
# a while (a parsed serial index is then cached, so later checks are fast). A
# CRL over this size is reported as "not checked"; OCSP stays the quickest path.
our $CRL_MAX      = 8_000_000;         # 8 MB (large public-CA CRLs, e.g. Sectigo, exceed 6 MB)

# How long (seconds) to remember that a distribution point is oversized, so an
# over-$CRL_MAX CRL is not re-downloaded on every request. A small marker file
# is written in $CRL_CACHE; 0 disables the negative cache.
our $CRL_TOOBIG_TTL = 6 * 3600;        # 6 hours

# Optional manifest of CRL distribution-point URLs seen on submitted certificates.
# When set to a writable path, each decode appends the leaf CDP URLs here so the
# nightly priming script (prime_trust.pl --crl) can pre-fetch and index those
# CRLs, warming the cache for the big issuing-CA lists that live on leaf certs
# (the CA cache only yields the intermediate CRLs). Empty = feature off.
our $CRL_URL_MANIFEST = '';
our $CRL_URL_MANIFEST_MAX = 2_000_000; # stop appending past this size (primer dedups)

# --- CA-certificate cache (auto-complete missing chain links) ------------    #
# Every decoded CA (intermediate/root) certificate is stored here; when a      #
# chain is missing an issuer it is filled from this cache, but only when       #
# the cached CA cryptographically signed the child. Set '' to disable.         #
our $CA_CACHE = '/www/certcache/cache'; # CA completion cache dir (web-user owned, 0700); '' = off
our $CA_CACHE_MAX = 500;               # cap on cached CA .pem files (0 = no cap); caps disk
                                       # growth only - trust is always bounded to the trust stores

# --- trust verification --------------------------------------------------    #
# Directory of primed trust-anchor bundles (mozilla/chrome/microsoft/apple     #
# _trust.pem + chrome_distrust.tsv), written by prime_trust.pl. The per-store   #
# keys below default to $TRUSTED_CA_DIR/<name> when left ''. SECURITY: this is  #
# a TRUST ANCHOR dir - it must be owned by root/admin and read-only to the web  #
# user (never web-writable), with a root-owned parent, so neither it nor its    #
# files can be replaced by the web process.                                    #
our $TRUSTED_CA_DIR = '/www/certcache/trusted-ca.d';

# Optional EXTRA "Configured store": an admin-supplied CA bundle (PEM) shown as #
# its own column IN ADDITION to the vendor stores. Leave '' if you do not need  #
# a separate publicly-trusted bundle. This is NOT the Mozilla store - that is   #
# $MOZILLA_CA / $TRUSTED_CA_DIR/mozilla_trust.pem.                              #
our $TRUST_CA = '';                    # e.g. '/var/ssl/ca-bundle.crt'

# Mozilla CCADB root store. '' falls back to $TRUSTED_CA_DIR/mozilla_trust.pem  #
# (written by prime_trust.pl); parallel to $CHROME_CA/$MICROSOFT_CA/$APPLE_CA.  #
our $MOZILLA_CA = '';

# Optional second trust store: the Chrome Root Store. When left '', it falls   #
# back to $TRUSTED_CA_DIR/chrome_trust.pem if present (written by              #
# prime_trust.pl). When a Chrome store AND at least one other store            #
# (configured/Mozilla) are available, the input form shows a "Validate trust   #
# against" selector; otherwise the single available store is used silently.    #
# Note: an openssl/membership check against the Chrome anchors is NOT full     #
# Chrome behaviour (no CT-log enforcement); the SCTNotAfter distrust note below#
# complements it.                                                              #
our $CHROME_CA = '';                   # e.g. '/www/certcache/chrome_trust.pem'

# Further optional trust stores, same pattern as $CHROME_CA: '' falls back to  #
# $TRUSTED_CA_DIR/<name>_trust.pem when present (written by prime_trust.pl).   #
# available store becomes an option in the "Validate trust against" selector.  #
our $MICROSOFT_CA = '';                # Microsoft root store (prime_trust.pl)
our $APPLE_CA     = '';                # Apple root store     (prime_trust.pl)

# Customer / enterprise trust anchors: a drop-in DIRECTORY of *.pem files, each#
# a root the organisation trusts but that no public program carries (e.g. "ACME#
# Group Root CA 1"). Every *.pem in the dir is concatenated and used as a trust#
# store - it appears as its own column in the per-leaf trust table, and a chain#
# reaching one of these roots validates as TRUSTED. Unlike the CA completion   #
# cache ($CA_CACHE), this is a TRUST ANCHOR set: it must be owned by an admin  #
# and *read-only* to the web user (never web-writable), or anyone who could    #
# drop a file here could have their own root trusted. Leave '' to disable.     #
# Perms: dir 0755 root:root, each *.pem 0644 root:root (web user: read, not    #
# write). To trust a root: copy its PEM into the dir; to untrust: remove it.   #
our $CUSTOMER_TRUSTED_CA_DIR = '';     # e.g. '/etc/decode_cer/customer-trusted-ca.d'

# --- e-mail / SMTP (opt-in: "Email this request" on a generated CSR) ---------#
# OFF by default. When ALLOW_CSR_MAIL=1 the generated-CSR page offers a         #
# compose -> preview -> confirm flow that mails the request (decoded summary in #
# the body, the raw .csr attached) to a free-form recipient. This is a plain    #
# mail composer, NOT a request-automation/ticket API. The SMTP_* block is       #
# generic (envelope, server, port, TLS, AUTH) and reusable by any later mail    #
# feature. See CONTAINER.install / README for the security notes (no auth on    #
# the app itself; header-injection is stripped; every send is logged).          #
our $ALLOW_CSR_MAIL     = 0;           # 0|1 master switch for the mail feature
our $ALLOW_CONFIG_DISPLAY = 0;         # 0|1 ?config read-only config viewer (secrets redacted)
our $ALLOW_RWPROBE       = 0;          # 0|1 ?rwprobe=1 permission/RO-FS probe (native gate; container also honours DECODE_CER_RWPROBE)
our $SMTP_ENVELOPE_FROM = '';          # envelope MAIL FROM (mandatory when enabled)
our $SMTP_SERVER        = '';          # host or host:port (default port 25)
our $SMTP_PORT          = 0;           # 0 = derive from SMTP_TLS (25 off/starttls, 465 ssl)
our $SMTP_TLS           = 'off';       # off | starttls | ssl
our $SMTP_USER          = '';          # AUTH LOGIN user (optional; AUTH only when set)
our $SMTP_PASSWORD      = '';          # AUTH LOGIN password (inline; only with SMTP_USER)
our $SMTP_PASSWORD_FILE = '';          # read the password from this file (0600; wins over SMTP_PASSWORD)
our $SMTP_REPLY_TO      = 'from';      # Reply-To policy: 'from' (requester) | 'envelope'
our $PRIMER_EMAIL_TO    = '';          # CLI mailers (prime_trust.pl, gen_ssh_audit_db.pl): default summary recipient for a bare --email
our $PRIMER_EMAIL_FROM  = '';          # CLI mailers: From: header for the summary (default: SMTP_ENVELOPE_FROM); the envelope sender stays SMTP_ENVELOPE_FROM

# S3: constrain the composer so it cannot act as an open mail relay. ----------
# Allowed sender (From) domains, comma-separated. When set, the composer no
# longer takes a free-form From: the user types only the local part and picks a
# domain from this list, and the server rebuilds From as localpart@domain - the
# sender domain can never be an arbitrary one. Empty = free-form From (legacy).
our $CSR_MAIL_SENDER_DOMAINS = '';
# Allowed recipients, comma-separated: fixed addresses (pki@acme.com) and/or
# domains (acme.com or @acme.com). When set, every To: recipient must match an
# entry. Empty = unrestricted (legacy).
our $CSR_MAIL_RECIPIENTS = '';
# Maximum number of To: recipients accepted per message.
our $CSR_MAIL_MAX_RCPT  = 5;
# Seconds a preview's single-use send token stays valid before a fresh preview
# is required.
our $CSR_MAIL_TOKEN_TTL = 3600;

our $SPOOL_DIR          = '';          # mail spool dir; '' = <cache root>/spool (sibling of crl/cache/tmp)
our $EMAIL_LOG          = '';          # send log path; '' = <SPOOL_DIR>/email.log

# Certificate Toolbox logo (PNG) for the HTML mail, embedded inline as
# cid:ctblogo - the same asset and card styling as prime_trust.pl's summary
# e-mail, so a mailed CSR looks identical. Regenerate with imageconvert.pl.
our $LOGO_PNG_BASE64 = do {
    local $/;
    my $raw = <<'B64';
iVBORw0KGgoAAAANSUhEUgAAAGQAAABkCAYAAABw4pVUAAAABmJLR0QA/wD/AP+gvaeTAAAMtElEQVR4
nO2deXQURR7HPzVJyA0BAiFcifC4QpBjDeB7EFxAUEQF5BJBwKeAkEQFdXUPYVVc9q3ooit4LI+AELkW
lSMu4gOJqBAPcCXIIRgEgXBJDpKQkKn9I5lJ90xPzySZ6Rm1v3/wpn9V9fv9Oh+qq7uqegZMmTLlWsIb
TrrP3hVlFTLVahGpwkp3kJ2AlkAUEIKUSFULSa2htkRK9bHCqKor1f9o+AR7RI04Sp9So61WXUWLSiQl
IAqg6hiIPGEVOWFllZ/kbRhf4upv5KkaAESKzmm7bwuC6RJ5FxDq/EeqPqFfEQwXPkEiy0FsloIV+Zmj
t4NwOBnPVC8gSWkfj7PCX4AeqE7+NwvDMfdvhJTPnnh73CbqqDoB6ZaxuxOSZVLKIarETBjauQu5w1Il
Zx9fPf57PJTHQLqm7bxHYFkuoYkqMROGbu5Iiq1Czjq5anwWHsjivooUSRm7FggsG00YSrNHMJAQLSRr
Eu/fsAik2w7gpoIU3TJylmKVsxxPy4Shn3ttc+UljGX5q8bN0Rvwg1wVACRlDP4bVvmoCUNprieM6rop
TXrkBRV+u3EXLuSyh3RL2z0B5FoThtLcIBjK3CefXD1xDRrSBNItY3cnrPJrWf1gZ8LwIowaT0XWSvqc
WjfxOA7SHtQly0wYSrNXYYCkcVCQWIaGnIB0T9811nzOUJq9DqP6SFhvTbjvndE4yAGIFFVSPOMYzITh
Ovf6wFB8mO94K6wC0jlt923mdIhhMEDKnomTsoYpm6qAWCQPmDAMg1FjEdOUze3dpcuTe6JFaeUFc9bW
OBg1KquMKo498+bMUpQ9xHK1YqAJw3AYSGR4UGHkANuxHYjVIlJNGPq5+wAGSBAWyy02mx1IzUqfUyAT
hm9h1JQl2ezBiiqdHQMFIozw0CBSk1syKLkFiXGRNG8cSnzTcADOXC7jcvE1fjhXwu5vC8g5eJ7Sa1WB
DQNAyC62jwogxCodBBqMpPZNmDOyE4N6tCQ0RHuCoWN8FB3jo0jp3JzxqQmUV1SRc/A8r24+zKGThYEJ
o/rA/rdXAomyOQgkGG2bhzN3dBfu6Nsai6jbinNYoyCG9YlnaO9WbNl7mpc2HeL0xdJAgwFSRtssyv9q
jQINRmr3WN5/ZiB39mtTZxhKWYTg7pvbkf3cEIb2ig8wGACE2nNVOggkGFOHJPJmRl8aR4TgLUWGBfN6
Rn8eGdVNN3djYajrWhyq1B75EcZDwzvw54ndCbJ4ZduYSkLAI6O68eBtnQIGhrJYY3T0/2Vq3piuzml5
WU9NSGZwr3h1fD/DQGO21+8D+JKZv/NJz3CURQhenpVCm9hwhzT9AEPRNljVwI8wkJK5o7sQFa688XOt
PXkXyP7iJ748domzl6vvnOKbRXBTp2aM6NuGAd1buvURHR7CvHuSmft6bkDAQAXEzzCS2jfhjr6tcacf
zpXwx8wD5B695BTn+Nkijp8tYl1OPv26xPLC9N4kxkXp+rvr5na8mX2E7368onueRsBA85KlqmsMDIA5
Izu5vbXNPXKRe57P0YThEJC9hy8w+tld5B65qOvTIgTpd3dTGw2HUfvZomU0GkZEaDCDeuhfYk5duMqc
176gsLRSI44ahi1m4dVKZr7yOfkF+pvSf98znojQYM3zNBIGWndZ/pgoHJjcwuV0iE1PrzjA5ZIKjTja
MGwqLKngqeVf6foOaxTEwOQ4v8PAEYi/Zm0HJbdwSkypPXkX+PzwxdoWHsKwxck9cpHPDp3XjfH7nq1U
52IoDMVHi7qu8TBAktAyEj1tzT2tEcczGLYK2/adRk/tW0bZ6xoPw80Y4sqBL2AgoUVMGHr68tjlBsEA
yD18QTdGXNNwv8FQlrrYKGccDIC4mFD0VPBzWYNgIOHMz2W6MVo1Dfc7DDSB+GGlLyJU/2GwtPy65gnV
Zda2tLwSPUWEBfsdBk5A/L3sqqv6w/A8hmMcg2Ao6lq0jCYM/8DA5WxvQMFwDO8rGK58GgcDV1MnhsLQ
SEpTXl121YvjDxhalywTht9h4PSkjvEwPPlTGQJDK6ZRMBQm9RJuAMJwUgOWXT0O4ScYOK+HGAujeeNQ
pg69AXc6kTnGbR1vaN64G1mx/QiXCssVVt/DUNZ0MXXiexgjUlqza9FQ5ozsQqAofVR3Pnn5Tkb0a19j
MRYG7jc5+A7GK7NSiAzzbLnWSEWGhbA0YwAj+rWrNhgIA/1NDr67TC2a3psG7HvzuYSAf8zoT/PoUGNg
aA3qRg3gU4feEJA9w1FR4SFMG159OfU9DK0xxAAYIBmsWggKbA3p08ZQGDhstlY38AEMJG4Xo3yhvSf3
s27/VgAm9B5J/4TeHrVLiKvZA20QDByBGPGyTISbqXZva+M32Tz23vNYpbXm+AP+PWERw7umum0bFR5i
EAyNS5bhby4ZoN3H9zFv8wt2GABWaeVfe1bVw5sPYWgP6r8uGAfPHmXG+qe5XnXdqeznssI6evMtDKVF
Y1D/5cM4deUsU7LmUnKtVLP81s4DNO3aMg4GejsXfQLDAC5XyoqYsuYxzhdr71js1SaJJwfPrLtjn8LQ
GEOMgKG9iuw9XbtewfR3nuDYhXzN8oSmbci890XCQ/R3uTjJIBi42+TwS4JhlVbSNy0g98dvNMubRcTw
9n0v0SKqWd0cGwgDp+eQAIJRWVXJityN7P8pj8SmbXno5ok0i4hxWX/Bf//JtkM7NcvCQ8JYOelFOsYm
1DkPQ2AofAZrGf0NA+DBdU/z0dE99uN3v93OhmlLaRcT71T39c/WsHzfek0/QRYLS8c+R5+2yfXKw0gY
aG62VjjQTKshMDxcvTtccFwFg5o7p7GZD3PqylmV/f2DO1i44zWXvhaOeJxhXQZ6FFdXBsBAcwnXzzDQ
eU44feWcCsrn+V/z6HvPqh78lMoYOI0pN3lhccsgGDi/het/GNTcmsZGNtUss0H56OgeHlj7Byqua+9I
HNvz9vrd3jrKEBi1xy6n330DwzMw4SFhvDVhERGNwjXLT185x9SsxykqL9YsT+3Yl8V3/Qnh1UUX38FQ
mjSn3/0Jw6a+7XuSNXkJUaERdWrXNa4jb4xbSHCQNycxjYGB3s5FpQOvwajjDVdK+xtZOWmxy57iqLYx
rciavITGYdEe1PZUxsHAk6kTb8Kozw1w/4TeHvWU6LAoVt67mLjoWN169ZLPYbgaQxwceB9GfZC47ymh
wY1Yee+LdI3rWC//ujIQBnpTJ4ECwyZXPcUiLLw6ZgH9Eno1yL+efA5Dc1DHGBhXy53XJzxVSvsbeWfK
K/YpkNjIpiwZPZ87kgbX26eeSsoqDYJRW+A0deLrnnGyoISkBNdzUu7Up20yOWnrKC4vITI0Aovw4Ddp
6qn8c0W1BwbAQPtJHZ/BQEp2HjiDNxQdFuVTGAA7vjpV/cEgGGh/X5bvYABkfnisQZcto1RcWsGK7EOG
wFBW8ejrmbwFA+BSUTlPvJVb37cEDJGUMHfpHi4XlRsDQ1FRedtb4WsYNk/Z+04x59XPKCnTfzPWHyou
rWDG4p18sDffSBjXbDbl6wglQDNfw7BVyc79kb2HC5g2rDODe7XmhlbRfttierW8khNnivjo61OsyD7k
j55hn5Szz751mPbuYaj9Ql9fwtA7IX+8LGP0ra3jZQrJd+e2zEnC4bXoY+ocTBiGwACEkEdtn2uBCA7W
5mDCMApGTZA825Hiy/hFjglDYTAOBlWCj20WO5CwsspPqn+C2v0JmTAU2TcQBlAaLEM+tVntQKp/nF1s
dndCJgxF9g2HgUC+f2bLTPueV/XUiWCF3gmZMBTZewEGSAQyU1nqsOgsRYep//lSSvo4BjJhKLL3Egwp
OFCwOa2P8seKHaZOhMQqFzoGMmEosvcSjBrNd/zlaM1tGR3u35At4XYThkP2XoQh4cOCLenDHSpqf8Wf
sMoMJMUmDEX23oVRiDXoYTSkCeT46vHfI8WDJgx8AQNgdsG22SfQkMsVnh9Wj10vYKF2oiaM+sIQkr8W
bEnPwoWCXBUAXPnf+l0xvQ61RMoUVZKYMNQhPIMhpXytYGvGk+jIzRqokPmrxs8GnrIniQlDHcLTy5T8
+/mtGWm4kcebXxOmrB2DZDmSGFWSGkmZMJTnKYqxMqNgW9paPJDHuwROvj1xk7WSmyRsN2F4BsMKH4Ds
6SkM6tJDlEqcnDVKSst8pFW1O82EYa+xXwoWFGxO30wd1YD9+lIkTsoaVvN74HdLZPhvHEaZQL4nkJln
tqTvcHwC91ReeYGi9Yw3IoIKIwcIi+UWpExCyM5AHJIokI34VcGQFdX7D0SBEPIokrwqwcfBMuRT5ayt
KVOmfKH/A54jQpbS7Kf3AAAAAElFTkSuQmCC
B64
    $raw =~ s/\s+//g;
    $raw;
};

# Authoritative Chrome SCTNotAfter dates (sha256_hex -> epoch), written by     #
# prime_trust.pl. When present, these override the hard-coded dates in         #
# %CT_DISTRUST for the roots we flag, so the SCTNotAfter dates stay current    #
# without editing the script. '' falls back to $TRUSTED_CA_DIR/chrome_distrust.tsv.
our $CHROME_DISTRUST = '';             # e.g. '/www/certcache/trusted-ca.d/chrome_distrust.tsv'

# Certificate Transparency SCT signature verification (RFC 6962, display only -
# it never changes the trust verdict). prime_trust.pl fetches the CT log list and
# writes a processed table of  log_id(hex) -> public key  that the decoder reads
# to verify each embedded SCT's signature. All endpoints are configurable so a
# mirror can be used or Google can move a path without a code change.
our $VERIFY_SCT          = 1;          # 0 = show SCT timestamps only (no signature check)
our $CT_LOG_LIST         = '';         # processed log table; '' = $TRUSTED_CA_DIR/ct-logs.tsv
our $CT_LOG_LIST_URL     = 'https://www.gstatic.com/ct/log_list/v3/all_logs_list.json';
our $CT_LOG_SIG_URL      = 'https://www.gstatic.com/ct/log_list/v3/all_logs_list.sig';
# Signature algorithm of the CT log-list signing key (prime_trust.pl only).
# 'auto' (default) detects RSA vs ECDSA from the key; Google's current key is RSA
# (verified with SHA-256, as `openssl dgst -sha256 -verify` does). Set 'rsa-sha256'
# or 'ecdsa-sha256' to pin it if Google changes the key type.
our $CT_LOG_SIG_ALG      = 'auto';
our $CT_LOG_LIST_URL_APPLE = '';       # '' = Apple off; set to Apple's current_log_list.json to union
# CT_LOG_PUBKEY is the Google log-list SIGNING key, used by prime_trust.pl to
# verify CT_LOG_SIG_URL over the fetched list. It is a TRUST ANCHOR, so it ships
# with the package (not fetched at verify time); point it at your own copy to
# override. '' = the bundled key (ct-logs/google-log-list-pubkey.pem next to the
# script). See the README "Certificate Transparency" section. CT_LOG_PUBKEY_URL
# lets prime_trust.pl BOOTSTRAP-fetch the key once if it is missing - verify its
# fingerprint out-of-band before relying on list-signature verification.
our $CT_LOG_PUBKEY       = '';         # path to the Google log-list signing key (PEM); '' = bundled
our $CT_LOG_PUBKEY_URL   = 'https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem';

# --- Cipher-suite rating (online check) -------------------------------------
# Rates the protocol/cipher inventory the online check enumerates against the
# Mozilla Server-Side TLS profiles (modern / intermediate / old). Display only -
# it never changes the trust verdict. RATE_CIPHERS is the feature master switch:
# 0 hides the "Rate cipher suites" checkbox and the rating entirely. The policy
# JSON is primed by prime_trust.pl (CIPHER_POLICY_URL -> CIPHER_POLICY_FILE); the
# feature is inert until it is present.
our $RATE_CIPHERS        = 1;          # 0 = no cipher rating (hides the checkbox)
our $CIPHER_POLICY_FILE  = '';         # Mozilla policy JSON; '' = $TRUSTED_CA_DIR/mozilla-tls.json
our $CIPHER_POLICY_URL   = 'https://ssl-config.mozilla.org/guidelines/latest.json';

# Remember the option checkboxes on the forms between requests, client-side only
# (localStorage - never sent to the server, no cookies). 0 disables the script.
our $PERSIST_FORM_STATE  = 1;          # 0 = do not remember form option state

our $CHECK_HOST      = '';             # request-scoped: hostname/IP to match vs SAN/CN
our $IDENTITY_STRICT = 0;              # request-scoped: strict identity (SAN only, no CN fallback)
our $CHECK_PURPOSE   = '';             # request-scoped: EKU purpose to validate the leaf for
our $VALIDATE_TRUST = 1;               # request-scoped: "Validate trust" checkbox (default on)
our $REQ_TOOL       = '';              # request-scoped: the tool this request belongs to
our $REQ_WRITE_OK   = 0;               # request-scoped: same-origin POST (F6 state-write gate)
our %OCSP_MEM = ();                    # request-scoped OCSP memo, keyed by cert fingerprint,
                                       # so OCSP can be primed before CRL and reused by the
                                       # OCSP section without a second query.
our $OCSP_PRIME_WANTED = 0;            # request-scoped: run OCSP before CRL this request
our $OCSP_PRIMED       = 0;            # request-scoped: OCSP priming already done
our @REQ_CERT_DERS;                    # request-scoped: all certificate DERs in THIS submission.
                                       # Lets per-cert checks that run with an empty $known (the
                                       # SCT and CRL issuer lookups) resolve an issuer supplied in
                                       # the same paste/upload, independent of the persistent CA
                                       # cache - which only fills on a same-origin POST
                                       # ($REQ_WRITE_OK) and may be cold (e.g. a fresh container).

# --- asset base URLs -----------------------------------------------------    #
# $URL_BASE is the common base path under which this tool's static assets are
# served. The individual asset URLs are built from it:
#     stylesheet  ->  $URL_BASE/$CSS_BASE/decode_cer.css
#     mermaid JS  ->  $URL_BASE/$JS_BASE/mermaid.min.js
#     help page   ->  $URL_BASE/$HELP_BASE/README.html
# Redundant slashes between the parts are collapsed, so any part may be left ''.
# DEFAULT: $URL_BASE is '' - the tool is assumed to own its vhost, so the asset
# directories live directly at the server root (/css, /js, /help, /fonts),
# matching the docroot layout css/ js/ help/ fonts/. When the tool instead
# shares a docroot with other content, set $URL_BASE = /decode_cer (and lay the
# dirs out under <docroot>/decode_cer/) so its assets sit under a private prefix.
# The "Help" menu link is shown whenever a help location exists ($HELP_BASE or
# $URL_BASE non-empty); set BOTH to '' to omit it.
our $URL_BASE  = '';                   # common base path for assets ('' = vhost root)
our $CSS_BASE  = '/css';               # stylesheet sub-path  (decode_cer.css)
our $JS_BASE   = '/js';                # mermaid sub-path      (mermaid.min.js)
our $HELP_BASE = '/help';              # README.html sub-path  -> $URL_BASE/help

# URL base under which the local IBM Plex web fonts are served. Unlike the
# other asset bases this is an ABSOLUTE URL path (not joined under $URL_BASE),
# because the fonts may live at the server root (/fonts) or alongside the tool
# (/decode_cer/fonts) depending on how the vhost is laid out - the stylesheet is
# served statically by Apache and cannot know the mount point, so the tool emits
# the @font-face rules itself from this value (see font_face_html).
#   FONTS_BASE = /fonts            -> fonts at the server docroot
#   FONTS_BASE = /decode_cer/fonts -> fonts beside the tool (sub-path vhost)
#   FONTS_BASE =                   -> empty: no web fonts, system stack only,
#                                     and NO /fonts requests (hence no 404s).
# The package ships no font files; deploy the .woff2/.woff under this path to
# use them. The font-family stacks (--font-ui / --font-mono) already fall back
# to the system fonts, so an empty or unpopulated FONTS_BASE is purely cosmetic.
our $FONTS_BASE = '/fonts';

# Contact address shown in the page footer ("Questions? Contact ..."). Change it
# per deployment. Config key: CONTACT_EMAIL (underscore - the config parser only
# accepts \w+ key names, so a hyphen would be ignored).
our $CONTACT_EMAIL = 'change.me@acme.com';

# Cache-busting token appended to the CSS / JS URLs (?v=...), so a redeployed
# stylesheet or script is re-fetched instead of served from the browser cache.
# Derived from this script's mtime, which changes on every redeploy; falls back
# to the interpreter start time if the stat is unavailable. Used as the global
# fallback when a specific asset file cannot be stat'd (see $ASSET_DIR below).
our $ASSET_VER = do { my $m = eval { ( stat(__FILE__) )[9] }; $m ? $m : time };

# Filesystem directory that holds the served static assets - the counterpart of
# $URL_BASE: the dir under which $CSS_BASE/decode_cer.css, $JS_BASE/mermaid.min.js
# etc. physically live (e.g. '/opt/decode_cer/htdocs' in the container, or your
# docroot's asset folder). When set, each asset's ?v= token is taken from THAT
# FILE's mtime, so editing only the stylesheet busts its cache even when the
# script itself is unchanged. Leave '' to use the script mtime for every asset.
our $ASSET_DIR = '';

# Per-asset cache-busting token: the asset file's own mtime when $ASSET_DIR is
# set and the file is statable, otherwise the script-wide $ASSET_VER. $sub is the
# URL sub-path ($CSS_BASE / $JS_BASE), $file the bare filename.
sub asset_ver
{
  my ( $sub, $file ) = @_;
  if ( length $ASSET_DIR )
  {
    my $m = eval { ( stat( $ASSET_DIR . $sub . '/' . $file ) )[9] };
    return $m if $m;
  }
  return $ASSET_VER;
}

# Join URL path segments with single slashes (empty segments dropped, leading
# slash guaranteed): url_join('/decode_cer','/css','decode_cer.css')
#   -> '/decode_cer/css/decode_cer.css'
sub url_join
{
  my @p;
  for my $s (@_)
  {
    next unless defined $s && length $s;
    ( my $t = $s ) =~ s{^/+}{};
    $t =~ s{/+$}{};
    push @p, $t if length $t;
  }
  return '/' . join( '/', @p );
}

# Inline <style> with the local IBM Plex @font-face rules, built from the
# configured $FONTS_BASE. The static decode_cer.css carries NO active @font-face
# (its block is commented out), so this is the single, deployment-aware source
# of the web-font rules. Returns '' when $FONTS_BASE is empty, so FONTS_BASE=''
# turns local web fonts off entirely: no @font-face is emitted, the browser
# requests no /fonts/* files, and the UI renders from the system stack in
# --font-ui / --font-mono. Served same-origin, so it satisfies the page CSP
# (style-src 'self' 'unsafe-inline'; font-src inherits default-src 'self').
# The .woff2/.woff files are not shipped; deploy them under $FONTS_BASE to use
# them (font-display:swap shows the system fallback until they load).
sub font_face_html
{
  my $b = defined $FONTS_BASE ? $FONTS_BASE : '';
  $b =~ s{/+$}{};                                   # trim trailing slash(es)
  return '' unless length $b;
  my @faces = (
    [ 'IBM Plex Sans', 400, 'IBMPlexSans-Regular'  ],
    [ 'IBM Plex Sans', 600, 'IBMPlexSans-SemiBold' ],
    [ 'IBM Plex Mono', 400, 'IBMPlexMono-Regular'  ],
    [ 'IBM Plex Mono', 600, 'IBMPlexMono-SemiBold' ],
  );
  my $css = '';
  for my $f (@faces)
  {
    my ( $fam, $w, $stem ) = @$f;
    $css .= "\@font-face{font-family:'$fam';font-weight:$w;font-style:normal;"
          . "font-display:swap;"
          . "src:url($b/$stem.woff2) format('woff2'),"
          . "url($b/$stem.woff) format('woff');}";
  }
  return qq{<style>$css</style>};
}

# per-REQUEST memo: url -> parsed Crypt::X509::CRL. 'our' so the named subs
# share it; emptied at the end of every request (see "exit") so no XS CRL
# object survives the request under a persistent mod_perl interpreter.
our %CRL_MEM;

# Per-request set of SHA-256 fingerprints of CA certificates fetched via AIA this
# request, so the chain view can mark them "fetched via AIA" (distinct from the
# cache). Reset in page_head() each request (mod_perl persistence).
our %AIA_FETCHED;
# Whether AIA chasing was requested this request (the p_aia checkbox AND the
# feature enabled). Set in page_head() from $query; read by the completion path.
our $AIA_WANTED = 0;
# S4: number of AIA fetches made so far this request (capped at $AIA_MAX_FETCHES),
# and the wall-clock instant by which this request's outbound work must stop
# (0 = no budget). Both reset in page_head() each request.
our $AIA_FETCH_COUNT = 0;
our $REQ_DEADLINE    = 0;

# per-REQUEST revocation timing (seconds / count). Re-zeroed on every request
# because this top-level code re-runs under ModPerl::Registry.
our ( $CRL_TIME, $CRL_COUNT, $OCSP_TIME, $OCSP_COUNT ) = ( 0, 0, 0, 0 );
# Online-check timing (seconds): the TLS handshake + chain fetch, and the opt-in
# protocol/cipher enumeration. Re-zeroed per request in page_head.
our ( $ONLINE_FETCH_TIME, $TLS_ENUM_TIME ) = ( 0, 0 );
# Set once the revocation-timing line has been emitted (inside the OCSP box), so
# the standalone call that follows does not print it a second time.
our $REV_TIMING_SHOWN = 0;
our $HAVE_HIRES = eval { require Time::HiRes; 1 } ? 1 : 0;
sub _now { return $HAVE_HIRES ? Time::HiRes::time() : time(); }

# S4: true once this request has spent its outbound wall-clock budget. Every
# fetch/probe loop checks it and stops rather than starting another slow target.
# No budget configured (or not yet armed) -> never over budget.
sub _req_over_budget { return ( $REQ_DEADLINE && _now() >= $REQ_DEADLINE ) ? 1 : 0; }
our $HAVE_CRL = eval {
    require LWP::UserAgent;
    require Crypt::X509::CRL;
    require Digest::MD5;
    require File::Path;
    1;
} ? 1 : 0;

# Crypt::OpenSSL::PKCS12 (optional) decodes PKCS#12 / PFX uploads.
our $HAVE_PKCS12 = eval { require Crypt::OpenSSL::PKCS12; 1 } ? 1 : 0;

# PDF::API2 drives the optional "Generate PDF report" export. Pure-Perl, base-14
# fonts only (no Font::TTF on the runtime path); when absent the checkbox and the
# "Export PDF" pill stay hidden, like every other FEATURE module.
our $HAVE_PDF = eval { require PDF::API2; 1 } ? 1 : 0;

# Request-scoped rows captured during page assembly and handed to report_pdf():
# the trust-verification table, the private-key summaries, the key/request match
# table, and (online check only) the Server box rows and the protocol/cipher
# enumeration. Cleared at the start of each result page (mod_perl safety) via
# _pdf_rows_reset().
our @PDF_TRUST_ROWS;
our @PDF_MATCH_ROWS;
our @PDF_KEY_ROWS;
our @PDF_SERVER_ROWS;     # online check: [label, value, state, mono] rows
our @PDF_CIPHER_ROWS;     # online check: the tls_enumerate() row structure
our $PDF_CIPHER_RATED;    # online check: 1 if the Mozilla rating was run

sub _pdf_rows_reset
{
  @PDF_TRUST_ROWS = @PDF_MATCH_ROWS = @PDF_KEY_ROWS
      = @PDF_SERVER_ROWS = @PDF_CIPHER_ROWS = ();
  $PDF_CIPHER_RATED = 0;
}

# JSON parser for the JWK / JWKS viewer. JSON::PP is core since Perl 5.14; when
# it is absent the JWK tile stays hidden (avail gate), like the other features.
our $HAVE_JSON = eval { require JSON::PP; 1 } ? 1 : 0;

# --- OpenSSL CLI (for PKCS#8/encrypted key output and PFX generation) -----   #
# Only the container/encryption steps shell out; everything else is pure       #
# Perl. Point $OPENSSL at the binary; conversion features that need it are     #
# hidden when it is not executable.                                            #
our $OPENSSL = '/usr/bin/openssl';     # config key: OPENSSL_BIN (alias OPENSSL).
                                       # Absolute path preferred (a bare name is
                                       # still resolved on $PATH, but an explicit
                                       # path avoids any dependence on the CGI PATH)
									   
# When OPENSSL_BIN points at a private OpenSSL 3.x build (e.g. /usr/local/openssl,
# kept apart from the system libcrypto that Apache/XS link), these let the forked
# openssl child find its providers. Both optional; empty = the binary uses its
# burned-in OPENSSLDIR/MODULESDIR. They are injected ONLY into the openssl child
# (never the parent) and ONLY when the binary is 3.x, so a 1.0.2 CLI is never fed
# a 3.x openssl.cnf. Pair them with a 3.x OPENSSL_BIN; do not set them for 1.0.2.
our $OPENSSL_CONF    = '';             # -> child $ENV{OPENSSL_CONF}    (3.x only)
our $OPENSSL_MODULES = '';             # -> child $ENV{OPENSSL_MODULES} (3.x only)

# Normally the version is auto-detected from `openssl version`; set this only to
# override a misreported/patched build ('1', '1.0.2', '3', '3.5.9'). A value that
# disagrees with the detected major version is honoured but logged.
our $OPENSSL_VER = '';                 # '' = auto-detect

# The PFX we BUILD for download: 3.x defaults to AES-256-CBC/PBKDF2/SHA256-MAC,
# which some old consumers (legacy Windows import, ancient keytool) reject. Set
# this to emit the old RC2-40/3DES/SHA1 scheme instead (adds -legacy; 3.x only,
# ignored on 1.0.2 which already uses the legacy scheme). Reading old PFX is
# unaffected - that is handled by the legacy provider.
our $PFX_EXPORT_LEGACY = 0;            # 1 = build download PFX with legacy encryption
our $CONV_TMP = '/www/certcache/tmp';  # 0700 web-user dir for brief key/PFX/pw temps ('' = system temp)
our $CONV_TMP_TTL = 300;               # seconds: stale conv temp files are reaped after this
our $CONV_BUNDLE_TTL = 600;            # seconds: a conversion token bundle stays valid this long

# --- CSR generator defaults (the "New CSR" screen) ------------------------   #
# Pre-selected values in the key/signature select boxes; the user can change   #
# them per request. Out-of-range values fall back to the built-in default.     #
our $CSR_DEFAULT_KEY_ALG = 'rsa';      # rsa | ec
our $CSR_DEFAULT_RSA_BITS = 3072;      # 2048 | 3072 | 4096 (3072 = 128-bit / CNSA 1.0, ahead of the 2030 RSA-2048 deprecation)
our $CSR_DEFAULT_EC_CURVE = 'P-384';   # P-256 | P-384 | P-521 (P-384 = CNSA 1.0 floor, ahead of the 2030 P-256 deprecation)
our $CSR_DEFAULT_DIGEST   = 'sha256';  # sha256 | sha384 | sha512

# keytool - produces/reads Java KeyStores (.jks/.jceks). Leave '' to auto-discover
# the binary ($PATH, then the usual JDK layouts on Linux and AIX); set an absolute
# path (the JDK/JRE bin) to pin a specific one - an explicit value always wins.
# Passwords are passed to keytool via :file (0600 temp), the same channel as
# openssl -pass file:, so they never appear on the process list.
our $KEYTOOL = '';                     # '' = auto-discover (see _find_keytool)
our $JKS_ENGINE = 'keytool';           # keystore engine: keytool | perl | auto
                                       # (a per-request "Do not use Java keytool"
                                       #  checkbox always forces the pure-Perl one)

#------------------------------------------------------------------------------#
# External configuration file: /etc/decode_cer.cfg                             #
#                                                                              #
# Any tuneable above may be overridden from a simple KEY = VALUE file, so the  #
# script itself need not be edited per host. Only the whitelisted keys below   #
# are honoured. The file is parsed as plain DATA - it is never eval'd or       #
# executed - so it cannot inject code. Unknown keys and malformed integers are #
# ignored. Keep the file root-owned; if it carries proxy_pass, make it readable#
# only by root and the web group (e.g. 0640 root:nobody).                      #
#------------------------------------------------------------------------------#
our $CONFIG_FILE = $ENV{DECODE_CER_CFG} || '/etc/decode_cer.cfg';  # $DECODE_CER_CFG overrides (matches prime_trust.pl, and lets tests isolate from the host's admin config)

# deprecated config keys -> current name (proxy rename, 1.0.x; OPENSSL->OPENSSL_BIN).
# Only GENUINE renames belong here. A pure case change (old enable_proxy ->
# ENABLE_PROXY, proxy_user -> PROXY_USER) must NOT be listed: keys are matched
# case-insensitively below, so the old spelling already resolves to the canonical
# key, and listing it would make the alias "deprecate" the canonical key against
# itself (uc('enable_proxy') eq 'ENABLE_PROXY').
our %CFG_ALIAS = (
  CRL_PROXY  => 'PROXY',
  proxy_pass => 'PROXY_PASSWD',
  OPENSSL    => 'OPENSSL_BIN',
);

# canonical config key -> script variable, where the two differ. The loader
# assigns to ${pkg}::<var>; everything the code already references by $OPENSSL
# keeps that name while the config key is the clearer OPENSSL_BIN.
our %CFG_VARMAP = (
  OPENSSL_BIN => 'OPENSSL',
  MENU        => 'menu',               # list value -> @menu
);

# whitelist of settable keys -> type: s = string, i = integer, b = boolean
our %CFG_TYPE = (
  OPENSSL_BIN             => 's',
  KEYTOOL                 => 's',
  JKS_ENGINE              => 's',
  OPENSSL_CONF            => 's',
  OPENSSL_MODULES         => 's',
  OPENSSL_VER             => 's',
  PFX_EXPORT_LEGACY       => 'b',
  CONV_TMP                => 's',
  CONV_TMP_TTL            => 'i',
  CONV_BUNDLE_TTL         => 'i',
  MAX_POST                => 'i',
  MAX_BLOCKS              => 'i',
  TRUST_FORWARDED_PROTO   => 'b',
  STRICT_CRITICAL_EXT     => 'b',
  ENFORCE_EKU             => 'b',
  HSTS                    => 's',
  ENABLE_PROXY            => 'b',
  PROXY                   => 's',
  PROXY_USER              => 's',
  PROXY_PASSWD            => 's',
  LOCAL_NETWORK           => 's',
  VALIDITY_PERIODE        => 's',
  INTERCEPT_CA            => 's',
  ENABLE_ONLINE_CHECK     => 'b',
  ENABLE_SSH_KEY          => 'b',
  SSH_AUDIT_ENABLE        => 'b',
  SSH_AUDIT_PORTS         => 's',
  SSH_AUDIT_TARGET_CIDRS  => 's',
  SSH_AUDIT_BLOCK_EXTRA   => 's',
  SSH_AUDIT_CONNECT_TIMEOUT => 'i',
  SSH_AUDIT_READ_TIMEOUT  => 'i',
  SSH_AUDIT_DB          => 's',
  SSH_AUDIT_DB_URL        => 's',
  ONLINE_TIMEOUT          => 'i',
  ENABLE_AIA_FETCH        => 'b',
  AIA_MAX_URLS            => 'i',
  AIA_MAX_FETCHES         => 'i',
  REQ_BUDGET              => 'i',
  TLS_ENUM_OPENSSL_CONF   => 's',
  CRL_CACHE               => 's',
  CRL_TIMEOUT             => 'i',
  CRL_MAX                 => 'i',
  CRL_URL_MANIFEST        => 's',
  OCSP_RETRY_DELAY        => 'i',
  CRL_TOOBIG_TTL          => 'i',
  CA_CACHE                => 's',
  CA_CACHE_MAX            => 'i',
  TRUSTED_CA_DIR          => 's',
  TRUST_CA                => 's',
  MOZILLA_CA              => 's',
  CHROME_CA               => 's',
  MICROSOFT_CA            => 's',
  APPLE_CA                => 's',
  CHROME_DISTRUST         => 's',
  VERIFY_SCT              => 'b',
  CT_LOG_LIST             => 's',
  CT_LOG_LIST_URL         => 's',
  CT_LOG_SIG_URL          => 's',
  CT_LOG_SIG_ALG          => 's',
  CT_LOG_LIST_URL_APPLE   => 's',
  CT_LOG_PUBKEY           => 's',
  CT_LOG_PUBKEY_URL       => 's',
  RATE_CIPHERS            => 'b',
  CIPHER_POLICY_FILE      => 's',
  CIPHER_POLICY_URL       => 's',
  PERSIST_FORM_STATE      => 'b',
  CUSTOMER_TRUSTED_CA_DIR => 's',
  ALLOW_CSR_MAIL          => 'b',
  ALLOW_CONFIG_DISPLAY    => 'b',
  ALLOW_RWPROBE           => 'b',
  CSR_MAIL_SENDER_DOMAINS => 's',
  CSR_MAIL_RECIPIENTS     => 's',
  CSR_MAIL_MAX_RCPT       => 'i',
  CSR_MAIL_TOKEN_TTL      => 'i',
  SMTP_ENVELOPE_FROM      => 's',
  SMTP_SERVER             => 's',
  SMTP_PORT               => 'i',
  SMTP_TLS                => 's',
  SMTP_USER               => 's',
  SMTP_PASSWORD           => 's',
  SMTP_PASSWORD_FILE      => 's',
  SMTP_REPLY_TO           => 's',
  PRIMER_EMAIL_TO         => 's',
  PRIMER_EMAIL_FROM       => 's',
  SPOOL_DIR               => 's',
  EMAIL_LOG               => 's',
  URL_BASE                => 's',
  CSS_BASE                => 's',
  JS_BASE                 => 's',
  HELP_BASE               => 's',
  FONTS_BASE              => 's',
  ASSET_DIR               => 's',
  CONTACT_EMAIL           => 's',
  MENU                    => 'm',
  CSR_DEFAULT_KEY_ALG     => 's',
  CSR_DEFAULT_RSA_BITS    => 'i',
  CSR_DEFAULT_EC_CURVE    => 's',
  CSR_DEFAULT_DIGEST      => 's',
);

# Config keys are matched case-insensitively: UPPERCASE(typed key) -> canonical
# whitelist spelling (and deprecated aliases likewise). Built once from the two
# hashes above.
our %CFG_CANON    = map { uc($_) => $_             } keys %CFG_TYPE;
our %CFG_ALIAS_UC = map { uc($_) => $CFG_ALIAS{$_} } keys %CFG_ALIAS;

# Is $p an executable - an absolute/relative path, or a bare name on $PATH?
sub _have_exe
{
  my $p = shift;
  return 0 unless defined $p && length $p;
  if ( $p !~ m{/} )
  {
    my ($f) = grep { -x "$_/$p" } split /:/, ( $ENV{PATH} || '' );
    return 0 unless $f;
    $p = "$f/$p";
  }
  return ( -x $p ) ? 1 : 0;
}

# Locate a keytool binary when $KEYTOOL is not set in the config. Returns an
# absolute path, or '' if none is found. An explicit config value always wins
# (this is only consulted when $KEYTOOL is empty). Order: $PATH first (respects
# the admin's chosen JDK / alternatives), then the usual JDK layouts on Linux
# (OpenJDK, Oracle) and AIX (IBM SDK). Paths are returned absolute so exec() 
# does not re-resolve a bare name against a possibly narrower mod_perl $PATH.
sub _find_keytool
{
  # 1. $PATH, resolved to an absolute path
  for my $d ( split /:/, ( $ENV{PATH} || '' ) )
  {
    next unless length $d;
    return "$d/keytool" if -x "$d/keytool";
  }
  # 2. common fixed locations and JDK layouts (globs expand to absolute paths)
  my @cand = (
    '/usr/bin/keytool',                           # alternatives symlink (RHEL/SLES/Debian)
    ( sort glob '/usr/lib/jvm/*/bin/keytool' ),   # OpenJDK (SLES15, RHEL, Debian)
    ( sort glob '/usr/java/*/bin/keytool' ),      # Oracle JDK rpm
    ( sort glob '/usr/java*/jre/bin/keytool' ),   # AIX IBM SDK (jre)
    ( sort glob '/usr/java*/bin/keytool' ),       # AIX IBM SDK
    '/opt/java/bin/keytool',
  );
  for my $c (@cand)
  {
    return $c if defined $c && length $c && -x $c;
  }
  return '';
}

# Load KEY = VALUE overrides from $file into the whitelisted package vars.
# Values may be bare or wrapped in matching single/double quotes. Lines that
# are blank or start with '#' are ignored, as are keys not in %CFG_TYPE.
# Parse the one-line MENU value into a list of [ label, url ] (max 5), the same
# shape as the hard-coded @menu default. Entries are separated by ';'; within an
# entry the label and url are separated by '=>' or '->'. Surrounding quotes on
# either field are optional. The token '@self' (or '{self}') expands to this
# script's own "New query" URL. An empty value yields an empty list (no menu).
sub _parse_menu
{
  my $raw = shift;
  return () unless defined $raw;
  $raw =~ s/^\s+|\s+$//g;
  return () unless length $raw;
  my @out;
  for my $ent ( split /;/, $raw )
  {
    $ent =~ s/^\s+|\s+$//g;
    next unless length $ent;
    my ( $label, $url ) = $ent =~ /^(.*?)\s*(?:=>|->)\s*(.*)$/;
    next unless defined $label && length $label && defined $url && length $url;
    $label =~ s/^(["'])(.*)\1$/$2/;                # optional surrounding quotes
    $url   =~ s/^(["'])(.*)\1$/$2/;
    $url   = "/cgi-bin/$ProgName" if $url =~ /^(?:\@self|\{self\})$/i;
    push @out, [ $label, $url ];
    last if @out >= 5;                             # same cap as the renderer
  }
  return @out;
}

sub load_config
{
  my $file = shift;
  return unless defined $file && length $file && -f $file && -r _;
  open my $fh, '<', $file or return;
  my $pkg = __PACKAGE__;
  while ( my $line = <$fh> )
  {
    $line =~ s/\r?\n\z//;
    $line =~ s/^\s+//;
    next if $line eq '' || $line =~ /^#/;
    my ( $k, $v ) = $line =~ /^(\w+)\s*=\s*(.*)$/ or next;
    # Value parsing. A quoted value is taken verbatim between the outermost
    # matching quotes (so an inner '#' survives), with an optional trailing inline
    # comment allowed after the closing quote. An unquoted value drops a trailing
    # inline comment introduced by whitespace + '#'. Admins annotate config lines
    # this way (the shipped templates model it); without this a boolean such as
    # `ALLOW_CSR_MAIL = 1  # master switch` fails its exact-match coercion and
    # silently reads as 0. A value that must contain a literal ' #' is quoted.
    if ( $v =~ /^(["'])(.*)\1\s*(?:#.*)?$/ )
    {
      $v = $2;                                    # quoted: inner text, '#' preserved
    }
    else
    {
      $v =~ s/\s+#.*\z//;                          # unquoted: strip inline comment
      $v =~ s/\s+\z//;                             # and any trailing whitespace
    }
    # keys are case-insensitive; resolve to the canonical whitelist spelling,
    # and accept the pre-rename proxy keys as deprecated aliases
    my $uk = uc $k;
    # Canonical spelling first: a key that IS a current config key (in any case)
    # is never a deprecated alias - otherwise a case-only historical rename like
    # enable_proxy/ENABLE_PROXY would "deprecate" the canonical key against
    # itself. Only a key that is NOT canonical is looked up as a deprecated alias.
    if ( defined $CFG_CANON{$uk} )
    {
      $k = $CFG_CANON{$uk};
    }
    elsif ( my $new = $CFG_ALIAS_UC{$uk} )
    {
      warn "decode_cer: config key '$k' is deprecated; use '$new'\n";
      $k = $new;
    }
    my $t = $CFG_TYPE{$k};
    next unless defined $t;                        # ignore keys not in the whitelist
    if ( $t eq 'i' )
    {
      ( my $n = $v ) =~ s/_//g;                    # allow 6_000_000
      next unless $n =~ /^-?\d+$/;
      $v = $n + 0;
    }
    elsif ( $t eq 'b' )
    {
      $v = ( $v =~ /^\s*(?:1|y|yes|true|on)\s*$/i ) ? 1 : 0;
    }
    my $var = $CFG_VARMAP{$k} || $k;               # canonical key -> script variable
    if ( $t eq 'm' )                               # list value -> @var
    {
      no strict 'refs';
      @{"${pkg}::$var"} = _parse_menu($v);
      next;
    }
    no strict 'refs';
    ${"${pkg}::$var"} = $v;
  }
  close $fh;
  return 1;
}

# Optional system/image base config, loaded BEFORE the admin config so the admin
# file can override it. Its purpose is to carry settings that are fixed by the
# deployment image (e.g. the container's OpenSSL paths and docroot) and that the
# admin must not have to - or be able to - edit in the mounted config. Set via
# the DECODE_CER_BASE_CFG environment variable (the container points it at a
# read-only baked file); unset on an ordinary install, so nothing changes there.
# Snapshot the compiled-in defaults BEFORE any config file overrides them, so the
# ?config viewer (ALLOW_CONFIG_DISPLAY) can show default-vs-current. Keyed by the
# canonical config KEY. Re-run each request (the whole script re-runs under
# mod_perl Registry, re-applying the `our $X = default` lines first), so it always
# reflects the current build's defaults.
our %CFG_DEFAULT;
{
  no strict 'refs';
  my $pkg = __PACKAGE__;
  %CFG_DEFAULT = ();
  for my $k ( keys %CFG_TYPE )
  {
    my $var = $CFG_VARMAP{$k} || $k;
    $CFG_DEFAULT{$k} = ( $CFG_TYPE{$k} eq 'm' )
        ? _cfg_fmt_m( @{"${pkg}::$var"} )
        : ${"${pkg}::$var"};
  }
}
load_config($ENV{DECODE_CER_BASE_CFG})
    if defined $ENV{DECODE_CER_BASE_CFG} && length $ENV{DECODE_CER_BASE_CFG};
load_config($CONFIG_FILE);                         # admin config - overrides the base

# Normalise the e-mail/SMTP settings to their enums/ranges once, after the
# config is loaded, so the mail code can trust them. Invalid values fall back to
# the safe default rather than being rejected (the feature is opt-in and the
# pre-flight gate below still refuses to send when the mandatory keys are unset).
$SMTP_TLS      = lc( $SMTP_TLS // '' );
$SMTP_TLS      = 'off'  unless $SMTP_TLS =~ /^(?:off|starttls|ssl)$/;
$SMTP_REPLY_TO = lc( $SMTP_REPLY_TO // '' );
$SMTP_REPLY_TO = 'from' unless $SMTP_REPLY_TO =~ /^(?:from|envelope)$/;
$SMTP_PORT     = 0 unless defined $SMTP_PORT && $SMTP_PORT =~ /^\d+$/
                         && $SMTP_PORT >= 1 && $SMTP_PORT <= 65535;

# Reap stranded conversion temps (incl. expired key bundles) on EVERY request,
# not just conversion ones - so a bundle left after a CSR-with-key-download is
# cleaned up by the next hit of any kind once it is past its TTL, instead of
# lingering until the next conversion request happens to come along.
conv_tmp_reap();

# $CGI::POST_MAX was set from the default $MAX_POST; re-apply in case the
# config changed it (CGI reads it when the request body is parsed, below).
{ no warnings 'once'; $CGI::POST_MAX = $MAX_POST; }

# capability probes must use the (possibly overridden) binary paths.
# $KEYTOOL: an explicit config value wins; otherwise auto-discover a binary.
$KEYTOOL = _find_keytool() unless defined $KEYTOOL && length $KEYTOOL;
our $HAVE_OPENSSL = _have_exe($OPENSSL);
our $HAVE_KEYTOOL = _have_exe($KEYTOOL);
our $HAVE_JKS_PERL = _jks_have();      # pure-Perl keystore codec usable (CryptX)

#------------------------------------------------------------------------------#
# OpenSSL version / capability model                                           #
#                                                                              #
# Behaviour that differs between OpenSSL 1.0.x and 3.x (provider loading, the  #
# -legacy flag, the default PKCS#12 export encryption) is driven off a         #
# capability table derived from the binary's OWN reported version - never off a#
# hand-set number that could drift from the actual $OPENSSL_BIN. The optional  #
# OPENSSL_VER config key overrides detection only for odd/patched builds, and a#
# disagreement is logged. Detection runs once per worker and is cached per     #
# binary path (so a config-changed binary re-detects). All consumers branch on #
# a named capability, so a new release is a one-line table edit.               #
#------------------------------------------------------------------------------#
our %OPENSSL_CAP;                                  # capability flags (lazy)
our $OPENSSL_VER_DETECTED = '';                    # "3.5.9" etc, or '' if unknown
our $_OPENSSL_CAP_FOR;                             # binary path the cache was built for
our $_OPENSSL_TRACE;                               # -trace support (lazy; undef = unprobed)
our $_OPENSSL_TRACE_FOR = '';                      # binary path the probe was run for
our %_OSSL_PROBE_MEMO;                             # per-process memo: name => {key,val}
our %_TLS_PROTO_COMPILED;                          # id => 0/1 (which TLS methods the binary has)
our $_TLS_PROTO_FOR;                               # binary path that cache was built for

# Persisted capability probe. Under plain CGI each request is a fresh process, so
# the in-memory caches here do not survive and every request would re-exec
# openssl just to learn its version or whether -trace exists. This caches one
# probe's string result in $CA_CACHE, keyed on the binary's path + mtime + size,
# so the exec runs again only when the binary actually changes (size is part of
# the key because a rebuild can preserve mtime). Falls back to simply running the
# probe - no persistence - when $CA_CACHE is unset/not writable or the binary
# cannot be stat'd. Best-effort: any I/O hiccup re-probes rather than failing,
# and the result is a single tab-free line so a torn read can only miss.
sub _openssl_probe_cached
{
  my ( $name, $probe ) = @_;                       # $probe->() returns a string
  my $bin = $OPENSSL // '';
  my @st  = length $bin ? stat($bin) : ();
  my $key = @st ? join( ':', $bin, $st[9], $st[7] ) : '';   # path:mtime:size

  if ( $key ne '' )                                 # per-process memo
  {
    my $m = $_OSSL_PROBE_MEMO{$name};
    return $m->{val} if $m && $m->{key} eq $key;
  }

  my $use_disk = ( $key ne '' && length $CA_CACHE && -d $CA_CACHE && -w _ ) ? 1 : 0;
  my $file     = $use_disk ? "$CA_CACHE/.osslcap-$name" : '';

  if ( $use_disk && open my $fh, '<', $file )       # try the on-disk cache
  {
    my $line = <$fh>; close $fh;
    if ( defined $line )
    {
      chomp $line;
      my ( $k, $v ) = split /\t/, $line, 2;
      if ( defined $k && $k eq $key && defined $v )
      {
        $_OSSL_PROBE_MEMO{$name} = { key => $key, val => $v };
        return $v;
      }
    }
  }

  my $v = $probe->();                               # cache miss: run the probe
  $v = '' unless defined $v;
  $_OSSL_PROBE_MEMO{$name} = { key => $key, val => $v } if $key ne '';

  if ( $use_disk )                                  # persist atomically
  {
    my $tmp = "$file.$$." . int( rand 1_000_000 ) . '.tmp';
    if ( open my $o, '>', $tmp )
    {
      print $o "$key\t$v\n";
      if ( close $o ) { rename $tmp, $file or unlink $tmp; }
      else            { unlink $tmp; }
    }
  }
  return $v;
}

# Whether this openssl was built with the SSL message tracer (enable-ssl-trace).
# s_client -trace exists only then; without it, passing -trace aborts the whole
# command, so the online check must gate on this. Probed from `s_client -help`
# (lists -trace iff the feature is compiled in) and cached per binary.
sub openssl_has_trace
{
  return 0 unless $HAVE_OPENSSL;
  return $_OPENSSL_TRACE
      if defined $_OPENSSL_TRACE && $_OPENSSL_TRACE_FOR eq ( $OPENSSL // '' );
  $_OPENSSL_TRACE_FOR = $OPENSSL // '';
  my $v = _openssl_probe_cached( 'trace', sub {
      my ( $out, $err ) = openssl_exec( [ 's_client', '-help' ] );
      my $help = ( $out // '' ) . "\n" . ( $err // '' );   # -help prints to stderr
      return ( $help =~ /^\s*-trace\b/m ) ? '1' : '0';
  } );
  $_OPENSSL_TRACE = ( $v eq '1' ) ? 1 : 0;
  return $_OPENSSL_TRACE;
}

# Parse `openssl version` -> "MAJOR.MINOR.PATCH" (or '' when unavailable). Uses
# raw_env so it never depends on the capability table (avoids a detect cycle);
# cached per binary on disk so a fresh CGI process skips the exec.
sub openssl_version_string
{
  return '' unless $HAVE_OPENSSL;
  return _openssl_probe_cached( 'ver', sub {
      my ( $out, $err ) = openssl_exec( [ 'version' ], undef, { raw_env => 1 } );
      my $t = ( defined $out ? $out : '' ) . ' ' . ( defined $err ? $err : '' );
      return $t =~ /OpenSSL\s+(\d+\.\d+\.\d+)/ ? $1 : '';
  } );
}

# Build (once, cached) and return the capability hashref for the current binary.
sub openssl_capabilities
{
  return \%OPENSSL_CAP
      if %OPENSSL_CAP && defined $_OPENSSL_CAP_FOR && $_OPENSSL_CAP_FOR eq ( $OPENSSL // '' );

  %OPENSSL_CAP      = ();
  $_OPENSSL_CAP_FOR = $OPENSSL // '';
  $OPENSSL_VER_DETECTED = openssl_version_string();

  my ( $maj, $ver );
  if ( length $OPENSSL_VER && $OPENSSL_VER =~ /^(\d+)(?:\.(\d+))?(?:\.(\d+))?$/ )
  {
    $maj = $1 + 0;
    $ver = join( '.', $1, defined $2 ? $2 : 0, defined $3 ? $3 : 0 );
    if ( length $OPENSSL_VER_DETECTED
         && $OPENSSL_VER_DETECTED =~ /^(\d+)/ && $1 + 0 != $maj )
    {
      warn "decode_cer: OPENSSL_VER=$OPENSSL_VER overrides detected OpenSSL "
         . "$OPENSSL_VER_DETECTED\n";
    }
  }
  elsif ( length $OPENSSL_VER_DETECTED )
  {
    ( $maj ) = $OPENSSL_VER_DETECTED =~ /^(\d+)/;
    $maj += 0;
    $ver  = $OPENSSL_VER_DETECTED;
  }
  else { $maj = 0; $ver = ''; }

  my $is3 = ( $maj >= 3 ) ? 1 : 0;
  %OPENSSL_CAP = (
    version     => $ver,                           # display string
    major       => $maj,
    providers   => $is3,                           # provider config mechanism
    legacy_flag => $is3,                           # pkcs12 -legacy exists
    noenc       => $is3,                           # -noenc (vs deprecated -nodes)
    modern_p12  => $is3,                           # read AES-256/PBKDF2/SHA256-MAC p12
  );
  return \%OPENSSL_CAP;
}

sub openssl_cap
{
  return openssl_capabilities()->{ $_[0] };
}

# Environment to add to the forked openssl CHILD (computed in the parent). Only
# a 3.x binary understands provider config, so a 1.0.2 CLI is never handed a 3.x
# openssl.cnf. Empty values are left unset (binary uses its burned-in dirs).
sub _openssl_child_env
{
  my %e;
  return \%e unless openssl_cap('providers');
  $e{OPENSSL_CONF}    = $OPENSSL_CONF    if length $OPENSSL_CONF;
  $e{OPENSSL_MODULES} = $OPENSSL_MODULES if length $OPENSSL_MODULES;
  return \%e;
}

#------------------------------------------------------------------------------#
# global vars                                                                  #
#------------------------------------------------------------------------------#
my $query = CGI->new;
$REQ_TOOL = _current_tool($query);   # which tool's result/form this is (for New query / Tools)
$REQ_WRITE_OK = _same_origin_post($query);   # F6: gate state-writing actions
@REQ_CERT_DERS = ();                  # reset the per-submission certificate set
%OCSP_MEM = ();                       # reset the per-request OCSP memo
$OCSP_PRIMED = 0;
# Run OCSP before CRL when both are wanted, so the small OCSP requests get the
# request budget first and a slow/large CRL cannot starve them.
$OCSP_PRIME_WANTED = _net_ocsp_wanted($query) ? 1 : 0;

#------------------------------------------------------------------------------#
# helper: HTML escape (never emit raw certificate-derived text)                #
#------------------------------------------------------------------------------#
sub esc
{
  my $s = shift;
  return '' unless defined $s;
  my $e = CGI::escapeHTML($s);
  # Crypt::X509 returns UTF8String DN fields (e.g. "Baden-Wurttemberg")
  # as decoded character strings with the UTF-8 flag on. Printed raw they
  # downgrade to single Latin-1 bytes (U+00FC -> 0xFC), which is invalid on
  # the charset=UTF-8 page and renders as the replacement glyph. Encode such
  # strings to proper UTF-8 bytes. Plain byte strings (flag off) are left
  # untouched, so already-UTF-8 bytes are never double-encoded. This avoids
  # any dependency on a STDOUT PerlIO layer, which is fragile under mod_perl.
  utf8::encode($e) if utf8::is_utf8($e);
  return $e;
}

# Render one ExtKeyUsage entry. Known OIDs show the readable text (standard
# name + purpose) with the raw OID in a hover tooltip; unknown OIDs show the
# raw OID itself.
sub eku_label
{
  my $v = shift;
  return '' unless defined $v;
  my $oid;
  if    ( exists $EKU_NAME{$v} )         { $oid = $v; }
  elsif ( exists $EKU_BY_NAME{ lc $v } ) { $oid = $EKU_BY_NAME{ lc $v }; }
  if ( defined $oid )
  {
    my ( $name, $purpose ) = @{ $EKU_NAME{$oid} };
    return qq{<span class="eku-name" title="OID } . esc($oid) . qq{">}
         . esc($name) . qq{</span> }
         . qq{<span class="rev-detail">} . esc($purpose) . qq{</span>};
  }
  return esc($v);
}

# Render one KeyUsage bit: readable name + purpose, with the bit position and
# the KeyUsage extension OID in a hover tooltip. Unknown values pass through.
sub ku_label
{
  my $v = shift;
  return '' unless defined $v;
  ( my $key = lc $v ) =~ s/\s+//g;
  if ( exists $KU_BIT{$key} )
  {
    my ( $name, $purpose, $bit ) = @{ $KU_BIT{$key} };
    return qq{<span class="eku-name" title="KeyUsage bit $bit (OID 2.5.29.15)">}
         . esc($name) . qq{</span> }
         . qq{<span class="rev-detail">} . esc($purpose) . qq{</span>};
  }
  return esc($v);
}

#------------------------------------------------------------------------------#
# helper: format a binary key identifier as colon separated upper hex          #
#------------------------------------------------------------------------------#
sub hex_id
{
  my $b = shift;
  return '' unless defined $b;
  return join( ':', map { sprintf( '%02X', $_ ) } unpack( 'C*', $b ) );
}

#------------------------------------------------------------------------------#
# helper: stringify a value that may be a scalar or an array reference         #
#------------------------------------------------------------------------------#
sub flat
{
  my $v = shift;
  return undef unless defined $v;
  return join( ', ', @{$v} ) if ref $v eq 'ARRAY';
  return "$v";
}

#------------------------------------------------------------------------------#
# helper: is this request served over HTTPS? (private keys require it)         #
#------------------------------------------------------------------------------#
sub is_https
{
  my $query = shift;
  my $h = eval { $query->https };
  return 1 if defined $h && $h =~ /^on$/i;
  # Opt-in only: behind a TLS-terminating reverse proxy the request reaches
  # this server as plain HTTP, so $query->https is empty. When the admin sets
  # $TRUST_FORWARDED_PROTO (and the proxy is trusted to set these), also honour
  # HTTPS=on or X-Forwarded-Proto: https. Default off -> no change for a server
  # that terminates TLS itself, and no trust of client-supplied headers.
  if ($TRUST_FORWARDED_PROTO)
  {
    return 1 if defined $ENV{HTTPS} && $ENV{HTTPS} =~ /^on$/i;
    my $xfp = eval { $query->http('X-Forwarded-Proto') };
    return 1 if defined $xfp && $xfp =~ /^https$/i;
  }
  return 0;
}

# F6: true only for a same-origin POST. Actions that write state (the CA cache)
# or make outbound connections are gated on this, so a cross-origin page cannot
# drive an intranet user's browser into poisoning the cache or triggering
# fetches (CSRF). Sec-Fetch-Site is honoured when the browser sends it;
# otherwise the Origin host must match the request Host. A request without
# either header (non-browser client, older browser) is allowed only for POST.
sub _same_origin_post
{
  my $query = shift;
  my $method = uc( eval { $query->request_method } || $ENV{REQUEST_METHOD} || '' );
  return 0 unless $method eq 'POST';
  my $sfs = eval { $query->http('Sec-Fetch-Site') } // $ENV{HTTP_SEC_FETCH_SITE};
  if ( defined $sfs && length $sfs )
  {
    # F6: accept only same-origin. 'same-site' would let any host in the same
    # registrable domain (e.g. an attacker-controlled sibling subdomain) write
    # the shared cache; 'none' is a non-navigational / directly-opened request.
    return ( $sfs =~ /^same-origin$/i ) ? 1 : 0;
  }
  my $origin = eval { $query->http('Origin') } // $ENV{HTTP_ORIGIN};
  if ( defined $origin && length $origin )
  {
    my $host = eval { $query->http('Host') } // $ENV{HTTP_HOST} // '';
    my ($ohost) = $origin =~ m{^https?://([^/]+)}i;
    return ( defined $ohost && lc $ohost eq lc $host ) ? 1 : 0;
  }
  return 1;           # no Origin/Sec-Fetch-Site: a plain POST (e.g. a script)
}

# S4: CRL, OCSP and AIA all make the server fetch a URL derived from the
# submitted certificate, so each is gated on a same-origin POST, exactly like
# the state-writing actions and the online check. A cross-site POST can still
# decode a certificate; it just cannot drive the server into fetching
# attacker-chosen URLs. $REQ_WRITE_OK carries this request's same-origin verdict.
sub _net_crl_wanted
{
  my $q = shift;
  return ( $REQ_WRITE_OK && $q && $q->param('p_crl') && $HAVE_CRL ) ? 1 : 0;
}
sub _net_ocsp_wanted
{
  my $q = shift;
  return ( $REQ_WRITE_OK && $q && $q->param('p_ocsp') ) ? 1 : 0;
}

#------------------------------------------------------------------------------#
# helper: DER length octets (hex) - short form < 128, else long form           #
#------------------------------------------------------------------------------#
sub _der_len
{
  my $n = shift;                       # number of content bytes
  return sprintf( '%02X', $n ) if $n < 128;
  my $h = sprintf( '%X', $n );
  $h = '0' . $h if length($h) % 2;
  return sprintf( '%02X', 0x80 | ( length($h) / 2 ) ) . $h;
}

#------------------------------------------------------------------------------#
# helper: standard SubjectPublicKeyInfo SHA-256 for an EC named-curve key      #
#         (matches `openssl pkey -pubout -outform DER | sha256`)               #
#------------------------------------------------------------------------------#
sub ec_spki_sha256
{
  my ( $curve, $x, $y ) = @_;
  return undef unless defined $curve && defined $x && defined $y;
  my $e = $EC_CURVE{$curve} or return undef;    # unknown curve -> no fingerprint
  my ( $coid, $clen ) = @{$e};

  $x = lc $x;
  $y = lc $y;
  return undef if $x =~ /[^0-9a-f]/ || $y =~ /[^0-9a-f]/;
  # left-pad coordinates to the field width (handles leading-zero coords)
  $x = ( '0' x ( $clen * 2 - length $x ) ) . $x if length $x < $clen * 2;
  $y = ( '0' x ( $clen * 2 - length $y ) ) . $y if length $y < $clen * 2;
  return undef if length $x != $clen * 2 || length $y != $clen * 2;

  my $algid_body = '06072A8648CE3D0201' . $coid;             # ecPublicKey + curve
  my $algid  = '30' . _der_len( length($algid_body) / 2 ) . $algid_body;
  my $point  = '0004' . $x . $y;                             # 00 unused | 04 | X | Y
  my $bitstr = '03' . _der_len( length($point) / 2 ) . $point;
  my $body   = $algid . $bitstr;
  my $spki   = '30' . _der_len( length($body) / 2 ) . $body;
  return uc Digest::SHA::sha256_hex( pack( 'H*', $spki ) );
}

#------------------------------------------------------------------------------#
# helper: standard SPKI SHA-256 of a CryptX key object (public part)           #
#------------------------------------------------------------------------------#
sub pk_spki_sha256
{
  my $pk = shift or return undef;
  my $h  = eval { $pk->key2hash } || {};
  return ec_spki_sha256( $h->{curve_name}, $h->{pub_x}, $h->{pub_y} )
      if ref($pk) eq 'Crypt::PK::ECC';
  return eval {
      my $der = $pk->export_key_der('public');
      $der ? uc Digest::SHA::sha256_hex($der) : undef;
  };
}

#------------------------------------------------------------------------------#
# helper: SPKI SHA-256 of a private key PEM, via CryptX                        #
#------------------------------------------------------------------------------#
sub key_pem_spki_sha256
{
  my $key_pem = shift;
  return undef unless $HAVE_PK;
  for my $c ( 'Crypt::PK::RSA', 'Crypt::PK::ECC', 'Crypt::PK::DSA' )
  {
    my $pk = eval { $c->new( \$key_pem ) };
    return pk_spki_sha256($pk) if $pk;
  }
  return undef;
}

#------------------------------------------------------------------------------#
# helpers: standard SPKI SHA-256 taken straight from a certificate DER         #
#          (no CryptX cert-import, no X509->pubkey which gives PKCS#1)         #
#------------------------------------------------------------------------------#
sub _tlv       # ( tag, header_len, content_len, total_len ) at offset $o
{
  my ( $d, $o ) = @_;
  # S1: never return a length the buffer cannot back. A malformed DER that
  # declares e.g. 30 84 7FFFFFFF must NOT yield a 2-billion-byte $end that then
  # drives a decoder's `while ($p < $end)` loop off the end of the data. Return
  # an empty list on any out-of-bounds or absurd length; every loop treats an
  # undef tag as end-of-structure (`last unless defined $t`), and the top-level
  # `$t == 0x30` guards fail closed. A well-formed certificate is unaffected.
  # On any malformed/out-of-bounds TLV return a terminating sentinel rather than
  # a real length: tag 0x00 (never a tag any decoder matches, so every `$t==0x30`
  # / `$t==0x06` guard fails closed) with a 2-byte advance, so a `while($p<$end)`
  # loop always makes progress and ends. This makes _tlv safe without touching
  # every caller.
  my $buflen = length $d;
  my @bad = ( 0, 2, 0, 2 );
  return @bad if !defined $o || $o < 0 || $o + 2 > $buflen;    # need tag + length octet
  my $tag = ord( substr( $d, $o, 1 ) );
  my $l   = ord( substr( $d, $o + 1, 1 ) );
  my ( $hl, $len );
  if ( $l < 0x80 ) { $hl = 2; $len = $l; }
  else
  {
    my $n = $l & 0x7f;
    return @bad if $n == 0 || $n > 4;                          # indefinite / absurd (>4 GiB)
    return @bad if $o + 2 + $n > $buflen;                      # length octets run past the end
    $len = 0;
    $len = ( $len << 8 ) | ord( substr( $d, $o + 2 + $_, 1 ) ) for 0 .. $n - 1;
    $hl = 2 + $n;
  }
  return @bad if $o + $hl + $len > $buflen;                    # content runs past the end
  return ( $tag, $hl, $len, $hl + $len );
}
sub _spki_from_cert_der
{
  my $d = shift;
  my ( $t, $hl, $len, $tot ) = _tlv( $d, 0 );  return undef unless $t == 0x30;  # Certificate
  my $o = $hl;
  ( $t, $hl, $len, $tot ) = _tlv( $d, $o );     return undef unless $t == 0x30;  # tbsCertificate
  my $p = $o + $hl;
  my ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );   $p += $tv if $tt == 0xA0;         # [0] version (opt)
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );      $p += $tv;                        # serialNumber
  for ( 1 .. 4 ) { ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv; }          # sig,issuer,validity,subject
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );      return undef unless $tt == 0x30;  # SPKI
  return substr( $d, $p, $tv );
}

# EC public key -> ( friendly curve name, field size in bits ) read from the
# SubjectPublicKeyInfo's namedCurve OID, or () when it is not a recognised EC
# key. Crypt::X509 does not expose the curve, so we parse the SPKI algorithm
# parameters and reverse-match %EC_CURVE.
our %EC_CURVE_INFO = (
    secp256r1 => [ 'P-256', 256 ], prime256v1 => [ 'P-256', 256 ],
    secp384r1 => [ 'P-384', 384 ], secp521r1  => [ 'P-521', 521 ],
    secp224r1 => [ 'P-224', 224 ], secp192r1  => [ 'P-192', 192 ],
    prime192v1 => [ 'P-192', 192 ], secp256k1 => [ 'secp256k1', 256 ],
    brainpoolP160r1 => [ 'brainpoolP160r1', 160 ],
    brainpoolP192r1 => [ 'brainpoolP192r1', 192 ],
    brainpoolP224r1 => [ 'brainpoolP224r1', 224 ],
    brainpoolP256r1 => [ 'brainpoolP256r1', 256 ],
    brainpoolP320r1 => [ 'brainpoolP320r1', 320 ],
    brainpoolP384r1 => [ 'brainpoolP384r1', 384 ],
    brainpoolP512r1 => [ 'brainpoolP512r1', 512 ],
);
# True RSA modulus size in bits from a Crypt::OpenSSL::X509 object (the hex
# modulus, leading zeros stripped). This is the key strength admins read off -
# NOT Crypt::X509::pubkey_size, which is the ~112-bit-larger SPKI bit-string
# length. Used by both the weak-key warning and the key-size row so a 2000-bit
# modulus is correctly flagged below 2048 (S-decoder). undef when unavailable.
sub _rsa_modulus_bits
{
  my $x509 = shift;
  return undef unless $x509;
  my $m = eval { $x509->modulus };
  return undef unless defined $m && length $m;
  $m =~ s/[^0-9A-Fa-f]//g;
  $m =~ s/^0+//;
  return length($m) ? length($m) * 4 : undef;
}

sub _ec_curve_info
{
  my $der  = shift;
  my $spki = eval { _spki_from_cert_der($der) };
  return () unless defined $spki && length $spki;
  my ( $st, $sh ) = _tlv( $spki, 0 );      return () unless $st == 0x30;   # SPKI
  my ( $at, $ah ) = _tlv( $spki, $sh );    return () unless $at == 0x30;   # AlgorithmIdentifier
  my $q = $sh + $ah;
  my ( $o1t, undef, undef, $o1tot ) = _tlv( $spki, $q );
  return () unless $o1t == 0x06;           # algorithm OID (id-ecPublicKey)
  $q += $o1tot;
  my ( $pt, undef, undef, $ptot ) = _tlv( $spki, $q );
  return () unless $pt == 0x06;            # params: the namedCurve OID
  my $hex = uc unpack( 'H*', substr( $spki, $q, $ptot ) );
  for my $name ( keys %EC_CURVE ) {
    next unless uc( $EC_CURVE{$name}[0] ) eq $hex;
    my $info = $EC_CURVE_INFO{$name} or next;
    return @$info;
  }
  return ();
}

# DSA key size in bits = the bit length of the domain prime P, taken from the
# SPKI parameters (Dss-Parms ::= SEQUENCE { p INTEGER, q, g }). Crypt::X509
# reports the SPKI public-value bit string instead, which is ~40 bits larger.
sub _dsa_key_bits
{
  my $der  = shift;
  my $spki = eval { _spki_from_cert_der($der) };
  return undef unless defined $spki && length $spki;
  my ( $st, $sh ) = _tlv( $spki, 0 );      return undef unless $st == 0x30;   # SPKI
  my ( $at, $ah ) = _tlv( $spki, $sh );    return undef unless $at == 0x30;   # AlgorithmIdentifier
  my $q = $sh + $ah;
  my ( $o1t, undef, undef, $o1tot ) = _tlv( $spki, $q );
  return undef unless $o1t == 0x06;        # algorithm OID (id-dsa)
  $q += $o1tot;
  my ( $pt, $ph ) = _tlv( $spki, $q );     return undef unless $pt == 0x30;   # Dss-Parms
  my ( $it, $ih, $il ) = _tlv( $spki, $q + $ph );
  return undef unless $it == 0x02;         # p INTEGER
  my $pbytes = substr( $spki, $q + $ph + $ih, $il );
  $pbytes =~ s/^\x00+//;                    # strip the DER sign byte / leading zeros
  return length($pbytes) * 8;
}

# SHA-256 over a cert's SubjectPublicKeyInfo (DER). Two certificates that share
# the same key - e.g. a self-signed root and its cross-signed intermediate
# variant - have the same value, which lets us treat them as one trust anchor.
sub _spki_fp
{
  my $der  = shift;
  my $spki = eval { _spki_from_cert_der($der) };
  return '' unless defined $spki && length $spki;
  require Digest::SHA;
  return Digest::SHA::sha256_hex($spki);
}

#------------------------------------------------------------------------------#
# Certificate Transparency: embedded SCT timestamps (RFC 6962).                #
#                                                                              #
# A leaf certificate may carry a SignedCertificateTimestampList in the         #
# extension OID 1.3.6.1.4.1.11129.2.4.2. Each SCT records the time the cert    #
# (precert) was logged to a CT log. The earliest SCT is what Chrome's          #
# SCTNotAfter distrust compares against. These helpers parse it in pure Perl.  #
#------------------------------------------------------------------------------#

# ( raw SignedCertificateTimestampList bytes ) -> list of epoch-seconds.
# Wire format: uint16 total-length, then repeated { uint16 len, SCT } where each
# SCT is version(1) logID(32) timestamp(8, ms since epoch) extensions signature.
sub _parse_sct_list
{
  my $s = shift;
  return () unless defined $s && length $s >= 2;
  my $total = unpack( 'n', substr( $s, 0, 2 ) );
  my $pos   = 2;
  my $limit = 2 + $total;
  $limit = length $s if $limit > length $s;
  my @ts;
  while ( $pos + 2 <= $limit )
  {
    my $slen = unpack( 'n', substr( $s, $pos, 2 ) ); $pos += 2;
    last if $pos + $slen > $limit;
    my $sct = substr( $s, $pos, $slen ); $pos += $slen;
    next if length $sct < 41;                        # v(1)+logid(32)+ts(8)
    my $hi = unpack( 'N', substr( $sct, 33, 4 ) );
    my $lo = unpack( 'N', substr( $sct, 37, 4 ) );
    push @ts, $hi * 4294967296 + $lo;                # epoch MILLISECONDS
  }
  return @ts;
}

# Raw bytes of the extensions SEQUENCE content ([3] ... SEQUENCE OF Extension).
sub _extensions_der
{
  my $d = shift;
  my ( $t, $hl, $len ) = _tlv( $d, 0 );  return undef unless $t == 0x30;   # Certificate
  my $o = $hl;
  ( $t, $hl, $len ) = _tlv( $d, $o );    return undef unless $t == 0x30;   # tbsCertificate
  my $p   = $o + $hl;
  my $end = $o + $hl + $len;
  my ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );  $p += $tv if $tt == 0xA0;   # [0] version (opt)
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );     $p += $tv;                  # serialNumber
  for ( 1 .. 4 ) { ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv; }   # sig,issuer,validity,subject
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );     $p += $tv;                  # SPKI
  while ( $p < $end )                                                      # [1],[2] opt, then [3]
  {
    ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );
    if ( $tt == 0xA3 )
    {
      my $inner = $p + $th;
      my ( $st, $sh, $sl ) = _tlv( $d, $inner );
      return undef unless $st == 0x30;
      return substr( $d, $inner + $sh, $sl );
    }
    $p += $tv;
  }
  return undef;
}

# Epoch-seconds of every embedded SCT in a certificate DER (empty if none).
sub _sct_timestamps
{
  my $der  = shift;
  my $exts = _extensions_der($der);
  return () unless defined $exts;
  my $oid = pack( 'H*', '060A2B06010401D679020402' );   # OID 1.3.6.1.4.1.11129.2.4.2
  my ( $p, $elen, $extn ) = ( 0, length $exts, undef );
  while ( $p < $elen )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }  # skip critical
      if ( $ct == 0x04 ) { $extn = substr( $exts, $q + $ch, $cl ); last; }
    }
    $p += $tot;
  }
  return () unless defined $extn;
  my ( $it, $ih, $il ) = _tlv( $extn, 0 );              # extnValue wraps an OCTET STRING
  return () unless $it == 0x04;
  return _parse_sct_list( substr( $extn, $ih, $il ) );
}

# True if the certificate carries the RFC 7633 TLS Feature extension
# (1.3.6.1.5.5.7.1.24) asserting status_request (feature value 5) - i.e. OCSP
# must-staple: the server must deliver a stapled OCSP response or enforcing
# clients hard-fail the connection.
sub _must_staple
{
  my $der  = shift;
  my $exts = _extensions_der($der);
  return 0 unless defined $exts;
  my $oid = pack( 'H*', '06082B06010505070118' );       # 1.3.6.1.5.5.7.1.24
  my ( $p, $elen ) = ( 0, length $exts );
  while ( $p < $elen )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }  # skip critical
      return 0 unless $ct == 0x04;                        # extnValue OCTET STRING
      my $val = substr( $exts, $q + $ch, $cl );
      my ( $st, $sh2, $sl ) = _tlv( $val, 0 );
      return 0 unless $st == 0x30;                         # SEQUENCE OF INTEGER
      my $r = $sh2;
      while ( $r < $sh2 + $sl )
      {
        my ( $vt, $vh, $vl, $vtot ) = _tlv( $val, $r );
        if ( $vt == 0x02 && $vl >= 1 )                     # INTEGER
        {
          my $n = 0; $n = ( $n << 8 ) | ord( substr( $val, $r + $vh + $_, 1 ) ) for 0 .. $vl - 1;
          return 1 if $n == 5;                             # status_request
        }
        $r += $vtot;
      }
      return 0;
    }
    $p += $tot;
  }
  return 0;
}

#------------------------------------------------------------------------------#
# SCT signature verification (RFC 6962 3.2) - DISPLAY ONLY, never the verdict.  #
# Each embedded SCT is checked against the issuing CA key (issuer_key_hash) and #
# the log's public key from the primed CT log list.                            #
#------------------------------------------------------------------------------#

# Raw SignedCertificateTimestampList bytes from a cert DER, or undef.
sub _sct_list_bytes
{
  my $der  = shift;
  my $exts = _extensions_der($der);
  return undef unless defined $exts;
  my $oid = pack( 'H*', '060A2B06010401D679020402' );   # 1.3.6.1.4.1.11129.2.4.2
  my ( $p, $elen ) = ( 0, length $exts );
  while ( $p < $elen )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }  # skip critical
      if ( $ct == 0x04 )                                  # extnValue OCTET STRING
      {
        my $inner = substr( $exts, $q + $ch, $cl );
        my ( $it, $ih, $il ) = _tlv( $inner, 0 );         # wraps another OCTET STRING
        return $it == 0x04 ? substr( $inner, $ih, $il ) : undef;
      }
    }
    $p += $tot;
  }
  return undef;
}

# Parse a SignedCertificateTimestampList into full SCT structs:
# { version, log_id(32 raw), log_id_hex, timestamp(ms), ext(raw),
#   hash_alg, sig_alg, signature(raw DER) }.
sub _sct_entries
{
  my $s = shift;
  return () unless defined $s && length $s >= 2;
  my $total = unpack( 'n', substr( $s, 0, 2 ) );
  my $pos   = 2;
  my $limit = 2 + $total;  $limit = length $s if $limit > length $s;
  my @out;
  while ( $pos + 2 <= $limit )
  {
    my $slen = unpack( 'n', substr( $s, $pos, 2 ) ); $pos += 2;
    last if $pos + $slen > $limit;
    my $sct = substr( $s, $pos, $slen ); $pos += $slen;
    next if length $sct < 43;                             # v(1)+logid(32)+ts(8)+extlen(2)
    my $o   = 1;                                          # skip version
    my $lid = substr( $sct, $o, 32 ); $o += 32;
    my $hi  = unpack( 'N', substr( $sct, $o, 4 ) );
    my $lo  = unpack( 'N', substr( $sct, $o + 4, 4 ) ); $o += 8;
    my $elen = unpack( 'n', substr( $sct, $o, 2 ) ); $o += 2;
    last if $o + $elen + 4 > length $sct;                 # ext + hash(1)+sig(1)+siglen(2)
    my $ext = substr( $sct, $o, $elen ); $o += $elen;
    my $ha  = ord substr( $sct, $o, 1 ); $o += 1;
    my $sa  = ord substr( $sct, $o, 1 ); $o += 1;
    my $sl  = unpack( 'n', substr( $sct, $o, 2 ) ); $o += 2;
    last if $o + $sl > length $sct;
    push @out, {
      version => ord( substr( $sct, 0, 1 ) ), log_id => $lid,
      log_id_hex => unpack( 'H*', $lid ), timestamp => $hi * 4294967296 + $lo,
      ext => $ext, hash_alg => $ha, sig_alg => $sa, signature => substr( $sct, $o, $sl ),
    };
  }
  return @out;
}

sub _sct_entries_of
{
  my $b = _sct_list_bytes(shift);
  return defined $b ? _sct_entries($b) : ();
}

# Processed CT log table: log_id(hex) -> { key(base64 SPKI), state, desc }.
# prime_trust.pl writes it as TSV:  logid_hex \t base64key \t state \t description.
our %CT_LOGS_MEM;
our $CT_LOGS_LOADED = 0;
sub _ct_log_file { length $CT_LOG_LIST ? $CT_LOG_LIST : ( length $TRUSTED_CA_DIR ? "$TRUSTED_CA_DIR/ct-logs.tsv" : '' ) }
sub _ct_logs
{
  return \%CT_LOGS_MEM if $CT_LOGS_LOADED;
  $CT_LOGS_LOADED = 1;
  my $f = _ct_log_file();
  return \%CT_LOGS_MEM unless length $f && -r $f;
  open my $fh, '<', $f or return \%CT_LOGS_MEM;
  while ( my $ln = <$fh> )
  {
    chomp $ln;
    next if $ln =~ /^\s*(?:#|$)/;
    my ( $id, $key, $state, $desc, $operator ) = split /\t/, $ln, 5;
    next unless defined $id && defined $key && $id =~ /^[0-9a-fA-F]{64}$/ && length $key;
    $CT_LOGS_MEM{ lc $id } = { key => $key, state => ( $state // '' ),
                               desc => ( $desc // '' ), operator => ( $operator // '' ) };
  }
  close $fh;
  return \%CT_LOGS_MEM;
}

# The leaf TBSCertificate with the SCT-list extension (1.3.6.1.4.1.11129.2.4.2)
# removed - the precert TBSCertificate the log signed (RFC 6962 3.2). undef when
# the structure cannot be parsed.
sub _tbs_without_sct
{
  my $d = shift;
  my ( $t, $hl ) = _tlv( $d, 0 );          return undef unless defined $t && $t == 0x30;   # Certificate
  my ( $tt, $th, $tl ) = _tlv( $d, $hl );  return undef unless defined $tt && $tt == 0x30; # TBSCertificate
  my $cstart = $hl + $th;
  my $cend   = $cstart + $tl;
  my $p  = $cstart;
  my $a3;                                               # offset of the [3] extensions element
  while ( $p < $cend )
  {
    my ( $et, $eh, $el, $etot ) = _tlv( $d, $p );
    last unless defined $etot && $etot > 0;
    if ( $et == 0xA3 ) { $a3 = $p; last; }
    $p += $etot;
  }
  return undef unless defined $a3;
  my ( $at, $ah ) = _tlv( $d, $a3 );                             # [3]
  my ( $st, $sh, $sl ) = _tlv( $d, $a3 + $ah );                  # SEQUENCE OF Extension
  return undef unless defined $st && $st == 0x30;
  my $xs = $a3 + $ah + $sh;
  my $xe = $xs + $sl;
  my $sctoid = pack( 'H*', '060A2B06010401D679020402' );
  my $newexts = '';
  my $q = $xs;
  while ( $q < $xe )
  {
    my ( $xt, $xh, $xl, $xtot ) = _tlv( $d, $q );
    last unless defined $xtot && $xtot > 0;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $d, $q + $xh );
    my $is_sct = ( defined $ot && $ot == 0x06 && substr( $d, $q + $xh, $otot ) eq $sctoid );
    $newexts .= substr( $d, $q, $xtot ) unless $is_sct;
    $q += $xtot;
  }
  my $seq    = pack( 'H*', '30' . _der_len( length $newexts ) ) . $newexts;
  my $wrap   = pack( 'H*', 'A3' . _der_len( length $seq ) ) . $seq;
  my $prefix = substr( $d, $cstart, $a3 - $cstart );
  my $tbsc   = $prefix . $wrap;
  return pack( 'H*', '30' . _der_len( length $tbsc ) ) . $tbsc;
}

# RFC 6962 3.2 digitally-signed CertificateTimestamp blob for an embedded SCT.
sub _sct_signed_blob
{
  my ( $leaf_der, $issuer_der, $e ) = @_;
  my $tbs  = _tbs_without_sct($leaf_der);                return undef unless defined $tbs;
  my $spki = eval { _spki_from_cert_der($issuer_der) };  return undef unless defined $spki && length $spki;
  my $ikh  = Digest::SHA::sha256($spki);                 # 32-byte issuer_key_hash
  my ( $hi, $lo ) = ( int( $e->{timestamp} / 4294967296 ), $e->{timestamp} % 4294967296 );
  my $len   = length $tbs;
  my $len24 = pack( 'C3', ( $len >> 16 ) & 0xFF, ( $len >> 8 ) & 0xFF, $len & 0xFF );
  my $ext   = defined $e->{ext} ? $e->{ext} : '';
  return "\x00"                      # version v1(0)
       . "\x00"                      # signature_type certificate_timestamp(0)
       . pack( 'N2', $hi, $lo )      # timestamp (uint64 ms)
       . "\x00\x01"                  # entry_type precert_entry(1)
       . $ikh . $len24 . $tbs        # PreCert { issuer_key_hash, tbs_certificate }
       . pack( 'n', length $ext ) . $ext;   # CtExtensions
}

# Verify one embedded SCT. Returns: valid | invalid | nolog | noissuer | error |
# off. DISPLAY ONLY - callers never change the trust verdict on this.
sub _sct_verify
{
  my ( $e, $leaf_der, $issuer_der ) = @_;
  return 'off'      unless $VERIFY_SCT && $HAVE_PK;
  my $log = _ct_logs()->{ $e->{log_id_hex} };
  return 'nolog'    unless $log;
  return 'noissuer' unless defined $issuer_der && length $issuer_der;
  my $blob = _sct_signed_blob( $leaf_der, $issuer_der, $e );
  return 'error'    unless defined $blob;
  my $keyder = eval { MIME::Base64::decode_base64( $log->{key} ) };
  return 'error'    unless defined $keyder && length $keyder;
  my $hash = { 4 => 'SHA256', 5 => 'SHA384', 6 => 'SHA512' }->{ $e->{hash_alg} } || 'SHA256';
  my $ok = eval {
      if ( $e->{sig_alg} == 3 ) {                          # ECDSA
        Crypt::PK::ECC->new( \$keyder )->verify_message( $e->{signature}, $blob, $hash );
      }
      elsif ( $e->{sig_alg} == 1 ) {                       # RSA PKCS#1 v1.5
        Crypt::PK::RSA->new( \$keyder )->verify_message( $e->{signature}, $blob, $hash, 'v1.5' );
      }
      else { 0 }
  };
  return 'error' if $@;
  return $ok ? 'valid' : 'invalid';
}

# ( css-class, label ) for an SCT verification state.
sub _sct_badge
{
  my $st = shift;
  return ( 'st-success',  '&#10003; signature valid' )            if $st eq 'valid';
  return ( 'st-failed',   '&#10007; signature INVALID' )          if $st eq 'invalid';
  return ( 'rev-unknown', '&#9888; not verified (unknown log)' )  if $st eq 'nolog';
  return ( 'rev-unknown', '&#9888; not verified (issuer absent)') if $st eq 'noissuer';
  return ( 'rev-unknown', '&#9888; not verified' );               # error / off
}

# CT policy compliance over the embedded SCTs (DISPLAY ONLY - never changes the
# trust verdict). Distinct from per-SCT signature validity: this applies the
# browser CT policy (count by lifetime + log-operator diversity + log
# qualification). Chrome's rule: >= 2 SCTs for leaves <= 180 days, else >= 3,
# each from a distinct qualified (usable/qualified/readonly) log, spread across
# >= 2 distinct log operators. (Verify the exact thresholds against the current
# Chrome CT policy; the mechanism is stable.)
#
# $results is [ { e => <sct entry>, v => <_sct_verify verdict> }, ... ]. Returns
# { verdict => compliant|noncompliant|indeterminate, detail, need, logs, operators }.
# INDETERMINATE when the log list is not primed, or lacks operator data (so
# diversity cannot be judged) - it degrades, it never falsely fails.
our $CT_POLICY_MIN_OPERATORS = 2;
sub ct_policy_verdict
{
  my ( $results, $lifetime_days ) = @_;
  return { verdict => 'indeterminate', detail => 'no embedded SCTs (may be delivered via TLS or OCSP stapling)' }
      unless $results && @$results;
  my $logs = _ct_logs();
  return { verdict => 'indeterminate', detail => 'CT log list not primed - run prime_trust.pl (SCT signatures and policy cannot be checked)' }
      unless $VERIFY_SCT && $HAVE_PK && %$logs;

  my $need = ( defined $lifetime_days && $lifetime_days <= 180 ) ? 2 : 3;
  my ( %qlogs, %ops, $have_opdata, $retired, $invalid, $unverifiable );
  for my $r (@$results)
  {
    my $v = $r->{v} // '';
    if ( $v eq 'valid' )
    {
      my $log   = $logs->{ $r->{e}{log_id_hex} };
      my $state = lc( $log ? ( $log->{state} // '' ) : '' );
      if ( !$log )                                       { $unverifiable++; next; }
      if ( $state eq 'retired' || $state eq 'rejected' ) { $retired++;      next; }  # not qualifying
      $qlogs{ $r->{e}{log_id_hex} } = 1;
      if ( length $log->{operator} ) { $ops{ $log->{operator} } = 1; $have_opdata = 1; }
    }
    elsif ( $v eq 'invalid' ) { $invalid++; }                 # signature INVALID (confirmed bad)
    else                      { $unverifiable++; }            # noissuer / nolog / error / off
  }
  my $L = scalar keys %qlogs;
  my $O = scalar keys %ops;
  my $retnote = $retired ? " ($retired SCT" . ( $retired == 1 ? '' : 's' ) . ' from a retired/rejected log, not counted)' : '';
  my %base = ( need => $need, logs => $L, operators => $O );

  # Enough signature-verified, qualified SCTs: the only open question is diversity.
  if ( $L >= $need )
  {
    return { %base, verdict => 'indeterminate',
             detail => "$L qualified SCTs$retnote; operator diversity not evaluable "
                     . '(log list has no operator column - re-run prime_trust.pl)' }
        unless $have_opdata;
    return { %base, verdict => 'compliant',
             detail => "$L qualified SCTs across $O log operators$retnote "
                     . "(needs $need SCTs, $CT_POLICY_MIN_OPERATORS operators)" }
        if $O >= $CT_POLICY_MIN_OPERATORS;
    return { %base, verdict => 'noncompliant',
             detail => "only $O distinct log operator" . ( $O == 1 ? '' : 's' )
                     . " (needs $CT_POLICY_MIN_OPERATORS)$retnote" };
  }

  # Too few verified-qualified SCTs. Only NOT-compliant when it fails even giving
  # the unverifiable SCTs the benefit of the doubt; otherwise it is merely not
  # provable here (issuer CA absent, or an unknown/unprimed log) -> indeterminate.
  if ( $unverifiable && ( $L + $unverifiable ) >= $need )
  {
    return { %base, verdict => 'indeterminate',
             detail => "$L verified, $unverifiable SCT" . ( $unverifiable == 1 ? '' : 's' )
                     . ' could not be verified (issuer CA absent, or log not in the list)'
                     . "$retnote - add the issuing CA / full chain and prime the log list to check "
                     . "(needs $need SCTs)" };
  }
  my @why = ( "only $L qualified SCT" . ( $L == 1 ? '' : 's' ) . " (needs $need by lifetime)" );
  push @why, "$invalid signature-invalid" if $invalid;
  return { %base, verdict => 'noncompliant', detail => join( '; ', @why ) . $retnote };
}

# ( css-class, label ) for a CT-policy verdict.
sub _ct_policy_badge
{
  my $v = shift;
  return ( 'st-success',  '&#10003; CT-compliant' )   if $v eq 'compliant';
  return ( 'st-failed',   '&#10007; not CT-compliant' ) if $v eq 'noncompliant';
  return ( 'rev-unknown', '&#9888; indeterminate' );
}

#==============================================================================#
# Extra X.509 v3 extensions decoded straight from the DER (no network, no        #
# Crypt::X509 support for these): Name Constraints, Policy Constraints,          #
# inhibit-anyPolicy, Policy Mappings and Qualified-Certificate Statements. All   #
# built on the _tlv() TLV reader, the same way the SCT list is parsed above.     #
#==============================================================================#

# Content ($critical, $value_bytes) for the extension whose OID DER is $oid_hex,
# or () if absent. $value_bytes is what sits *inside* the extnValue OCTET STRING.
sub _ext_by_oid
{
  my ( $der, $oid_hex ) = @_;
  my $exts = _extensions_der($der);
  return () unless defined $exts;
  my $oid = pack( 'H*', $oid_hex );
  my $p   = 0;
  while ( $p < length $exts )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my $crit = 0;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $crit = ord( substr( $exts, $q + $ch, 1 ) ) ? 1 : 0;
                           $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }
      return ( $crit, substr( $exts, $q + $ch, $cl ) ) if $ct == 0x04;
      return ();
    }
    $p += $tot;
  }
  return ();
}

# Every extension in a cert as { oid => dotted, crit => 0|1 }, in DER order.
# Built on the same extensions walk as _ext_by_oid.
sub _ext_list
{
  my $der  = shift;
  my $exts = _extensions_der($der);
  return () unless defined $exts;
  my @out;
  my $p = 0;
  while ( $p < length $exts )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 )
    {
      my $oid = _der_oid( substr( $exts, $ec + $oh, $ol ) );
      my $q   = $ec + $otot;
      my $crit = 0;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      $crit = ord( substr( $exts, $q + $ch, 1 ) ) ? 1 : 0 if $ct == 0x01;
      push @out, { oid => $oid, crit => $crit };
    }
    $p += $tot;
  }
  return @out;
}

# Extension OIDs whose semantics decode_cer processes or safely renders, so a
# *critical* one of these does not trip the unknown-critical-extension check
# (RFC 5280 6.1.3(f)). Everything else, when critical, is flagged.
our %KNOWN_CRIT_EXT = map { $_ => 1 } qw( 2.5.29.14 2.5.29.15 2.5.29.17 2.5.29.18 2.5.29.19 2.5.29.30 2.5.29.31 2.5.29.32 2.5.29.33 2.5.29.35 2.5.29.36 2.5.29.37 2.5.29.54 1.3.6.1.5.5.7.1.1 1.3.6.1.5.5.7.1.3 );

# Readable label for an EKU OID (standard name when known, else the OID).
sub _eku_label
{
  my $oid = shift;
  return 'anyExtendedKeyUsage' if $oid eq '2.5.29.37.0';
  return $EKU_NAME{$oid}[0] if exists $EKU_NAME{$oid};
  return $oid;
}

# The set of EKU purposes a cert asserts, as { OID => 1 }, or undef when the cert
# carries no ExtKeyUsage extension (i.e. unrestricted). Crypt::X509 returns the
# well-known purposes by name and the rest as dotted OIDs (plus a stray 'critical'
# token for a critical extension); both are normalised to OIDs here.
sub _cert_eku_set
{
  my $der = shift;
  my $cd  = eval { Crypt::X509->new( cert => $der ) };
  return undef if !$cd || $cd->error;
  my $eku = eval { $cd->ExtKeyUsage };
  return undef unless $eku && @$eku;
  my %set;
  for my $e (@$eku)
  {
    next if $e =~ /^critical$/i;
    my $oid = ( $e =~ /^[\d.]+$/ )            ? $e
            : ( $EKU_BY_NAME{ lc $e } )       ? $EKU_BY_NAME{ lc $e }
            :                                   $e;
    $set{$oid} = 1;
  }
  return keys %set ? \%set : undef;
}

# The Chrome Root Program / CA-Browser Forum SC-081 sunset of the clientAuth EKU on
# publicly-trusted TLS SERVER certificates: a leaf issued on or after this date must
# assert serverAuth only (no clientAuth) or Chrome rejects it. Before it, a dual-use
# leaf is still trusted but deprecated. (Intermediates with mixed EKU have been
# untrusted for new hierarchies since 2025-06-15.) This is an EKU rule only - it does
# not touch KeyUsage. Keyed on the leaf's issue date, like VALIDITY_PERIODE.
our $CLIENTAUTH_SUNSET = '2027-03-15';

# Standard PKIX EKU purposes other than serverAuth / anyEKU. Anything on a TLS
# server leaf outside this set is a vendor / application purpose (e.g. Intel AMT).
our %STD_EKU_PURPOSE = (
  '1.3.6.1.5.5.7.3.2' => 'clientAuth',
  '1.3.6.1.5.5.7.3.3' => 'codeSigning',
  '1.3.6.1.5.5.7.3.4' => 'emailProtection',
  '1.3.6.1.5.5.7.3.8' => 'timeStamping',
  '1.3.6.1.5.5.7.3.9' => 'OCSPSigning',
);

# --- purpose-aware validation (request-scoped $CHECK_PURPOSE) --------------- #
# The selectable application purposes: name -> EKU OID. 'any' means no purpose
# constraint (skip the check). Used to validate a leaf FOR a requested use,
# which is distinct from EKU chain-nesting (does a purpose survive the chain).
our %PURPOSE_OID = (
  serverAuth      => '1.3.6.1.5.5.7.3.1',
  clientAuth      => '1.3.6.1.5.5.7.3.2',
  codeSigning     => '1.3.6.1.5.5.7.3.3',
  emailProtection => '1.3.6.1.5.5.7.3.4',
  timeStamping    => '1.3.6.1.5.5.7.3.8',
  OCSPSigning     => '1.3.6.1.5.5.7.3.9',
);
# KeyUsage bits acceptable for each purpose: the leaf KU (when present) must
# assert at least one of these. KU and EKU are independent (RFC 5280 4.2.1.3 /
# 4.2.1.12); a leaf with no KU extension is unconstrained by KU.
our %PURPOSE_KU = (
  serverAuth      => [qw(digitalsignature keyencipherment keyagreement)],
  clientAuth      => [qw(digitalsignature keyagreement)],
  codeSigning     => [qw(digitalsignature)],
  emailProtection => [qw(digitalsignature keyencipherment keyagreement nonrepudiation contentcommitment)],
  timeStamping    => [qw(digitalsignature nonrepudiation contentcommitment)],
  OCSPSigning     => [qw(digitalsignature nonrepudiation contentcommitment)],
);

# KeyUsage bit names asserted by a cert DER, as a lowercased-name set, or undef
# when the certificate has no KeyUsage extension (KU then imposes no limit).
sub _cert_ku_bits
{
  my $der = shift;
  my $cd  = eval { Crypt::X509->new( cert => $der ) };
  return undef if !$cd || $cd->error;
  my $ku = eval { $cd->KeyUsage };
  return undef unless $ku && @$ku;
  my %set;
  for my $b (@$ku) { next if $b =~ /^critical$/i; $set{ lc $b } = 1; }
  return keys %set ? \%set : undef;
}

# Reserved / non-public class of a raw SAN iPAddress (4 or 16 bytes): '' when it
# is an ordinary routable address, else a short label (loopback, private, ...).
sub _ip_reserved_class
{
  my ($r) = @_;
  my @b = unpack( 'C*', ( defined $r ? $r : '' ) );
  if ( @b == 4 )
  {
    return 'loopback'           if $b[0] == 127;
    return 'private (RFC 1918)' if $b[0] == 10;
    return 'private (RFC 1918)' if $b[0] == 172 && ( $b[1] & 0xF0 ) == 16;
    return 'private (RFC 1918)' if $b[0] == 192 && $b[1] == 168;
    return 'link-local'         if $b[0] == 169 && $b[1] == 254;
    return 'CGNAT (RFC 6598)'   if $b[0] == 100 && ( $b[1] & 0xC0 ) == 64;
    return 'unspecified'        if $b[0] == 0;
    return '';
  }
  if ( @b == 16 )
  {
    my $v = join( '.', @b );
    return 'loopback'           if $v eq join( '.', ( (0) x 15 ), 1 );
    return 'unspecified'        unless grep { $_ } @b;
    return 'unique-local (ULA)' if ( $b[0] & 0xFE ) == 0xFC;
    return 'link-local'         if $b[0] == 0xFE && ( $b[1] & 0xC0 ) == 0x80;
    return '';
  }
  return '';
}

# TLS-server leaf hygiene (display only; never a trust verdict). Flags a
# KeyUsage that cannot serve TLS, the dataEncipherment-without-keyEncipherment
# misconfiguration, nonRepudiation on a server cert, and internal / reserved
# identifiers in the SAN that a public CA would reject. Returns a list of notes.
sub _tls_leaf_hygiene
{
  my ($der) = @_;
  my @notes;
  my $eku    = _cert_eku_set($der);
  my $server = ( !$eku ) || $eku->{'1.3.6.1.5.5.7.3.1'};   # serverAuth, or unrestricted
  return () unless $server;                                 # these are TLS-server concerns
  my $ku     = _cert_ku_bits($der);

  if ( $ku )
  {
    my $ds = $ku->{digitalsignature};
    my $ke = $ku->{keyencipherment};
    my $de = $ku->{dataencipherment};
    my $nr = $ku->{nonrepudiation} || $ku->{contentcommitment};
    push @notes, 'KeyUsage has neither digitalSignature nor keyEncipherment, so this '
               . 'certificate cannot authenticate a TLS server (ECDHE / TLS 1.3 need '
               . 'digitalSignature; RSA key-exchange needs keyEncipherment)'
        if !$ds && !$ke;
    push @notes, 'KeyUsage asserts dataEncipherment but not keyEncipherment: dataEncipherment '
               . 'is not used by TLS, and RSA key-exchange suites require keyEncipherment '
               . '(usually keyEncipherment was intended)'
        if $de && !$ke;
    push @notes, 'KeyUsage asserts nonRepudiation (contentCommitment), which has no role in '
               . 'TLS server authentication'
        if $nr;
  }

  my $san = _cert_san( $der, 1 );   # original case: show the real, unaltered names
  my @bad;
  for my $d ( @{ $san->{dns} } )
  {
    my $l = lc $d;                  # DNS is case-insensitive: classify on lc, display $d
    if    ( $l eq 'localhost' ) { push @bad, "DNS:$d (loopback)"; }
    elsif ( $d !~ /\./ )        { push @bad, "DNS:$d (single-label, not an FQDN)"; }
    elsif ( $l =~ /\.(?:local|localhost|internal|intranet|lan|home|corp|localdomain)\z/ )
                                { push @bad, "DNS:$d (reserved/internal TLD)"; }
  }
  for my $ipr ( @{ $san->{ip} } )
  {
    my $cls = _ip_reserved_class($ipr);
    next unless $cls;
    my $txt = _ip_ntop($ipr) // unpack( 'H*', $ipr );
    push @bad, "IP:$txt ($cls)";
  }
  push @notes, 'SAN contains internal or reserved identifiers that publicly-trusted '
             . 'certificates may not use: ' . join( ', ', @bad )
             . ' (fine for an internal CA; a public CA would reject them)'
      if @bad;

  return @notes;
}

# CA-certificate hygiene (display only; never a trust verdict). Flags a CA that
# cannot sign certificates (no keyCertSign), a root that carries application
# EKUs (a multi-purpose root that single-purpose-root policies reject), and a
# SAN on a CA (SANs identify end-entities). Returns a list of notes.
sub _ca_hygiene
{
  my ( $der, $selfsigned ) = @_;
  my @notes;
  my $ku  = _cert_ku_bits($der);
  my $eku = _cert_eku_set($der);

  push @notes, 'KeyUsage does not include keyCertSign, so this CA certificate cannot '
             . 'sign certificates'
      if $ku && !$ku->{keycertsign};

  if ( $eku && $selfsigned )
  {
    my $app = $eku->{'1.3.6.1.5.5.7.3.1'} || $eku->{'1.3.6.1.5.5.7.3.2'};
    push @notes, 'root CA asserts Extended Key Usage'
               . ( $app ? ' including serverAuth/clientAuth' : '' )
               . '; a root normally carries no EKU, and a root that asserts application '
               . 'purposes is a multi-purpose root that public programs (for example '
               . "Chrome's single-purpose-root policy) reject for TLS";
  }

  my $san = _cert_san( $der, 1 );
  push @notes, 'CA certificate carries a SubjectAltName ('
             . join( ', ', ( map { "DNS:$_" } @{ $san->{dns} } ),
                     ( map { 'IP:' . ( _ip_ntop($_) // unpack( 'H*', $_ ) ) } @{ $san->{ip} } ) )
             . '); SANs identify end-entities, not CAs'
      if @{ $san->{dns} } || @{ $san->{ip} };

  return @notes;
}

# Decide whether a leaf is suitable for a requested EKU purpose. Inputs: the leaf
# EKU set (undef = no EKU extension), the PKIX purposes surviving the chain after
# nesting (hashref), the leaf KeyUsage bit set (undef = no KU extension), and the
# purpose name. Returns ( ok, detail_html ). Unknown purpose -> ( 1, '' ) (skip).
sub _purpose_verdict
{
  my ( $leaf_eku, $survive, $ku, $purpose ) = @_;
  my $poid = $PURPOSE_OID{ $purpose // '' } or return ( 1, '' );
  my ( @reason, @note );
  if ( !$leaf_eku )
  {
    push @note, 'leaf has no EKU extension (EKU imposes no restriction)';
  }
  elsif ( $leaf_eku->{'2.5.29.37.0'} )
  {
    push @note, 'leaf asserts anyExtendedKeyUsage';
  }
  elsif ( !$leaf_eku->{$poid} )
  {
    push @reason, "the leaf EKU does not assert $purpose";
  }
  elsif ( $survive && !$survive->{$poid} )
  {
    push @reason, "$purpose is excluded by an intermediate's EKU constraint (nesting)";
  }
  if ( $ku && $PURPOSE_KU{$purpose} )
  {
    my @need = @{ $PURPOSE_KU{$purpose} };
    unless ( grep { $ku->{$_} } @need )
    {
      push @reason, 'KeyUsage asserts none of ('
        . esc( join( ', ', map { $KU_BIT{$_} ? $KU_BIT{$_}[0] : $_ } @need ) )
        . ") required for $purpose";
    }
  }
  return @reason
      ? ( 0, "NOT suitable for $purpose &ndash; " . join( '; ', @reason ) )
      : ( 1, "the leaf is suitable for $purpose"
            . ( @note ? ' (' . join( '; ', @note ) . ')' : '' ) );
}

# Readable purpose label for the advisory (prefer the long description).
sub _eku_desc
{
  my $oid = shift;
  return $EKU_NAME{$oid}[1] if exists $EKU_NAME{$oid} && defined $EKU_NAME{$oid}[1];
  return _eku_label($oid);
}

# Advisory when a publicly-trusted TLS server leaf is MULTI-PURPOSE: it asserts
# serverAuth plus clientAuth and/or a vendor/application EKU (e.g. Intel AMT).
# Chrome's single-purpose-root policy makes publicly-trusted TLS roots
# serverAuth-only, so such a leaf cannot be issued from a modern single-purpose
# root and comes from a legacy multi-purpose hierarchy that is being distrusted.
#   $dinfo : the chain_distrust_info() hashref for this leaf's built chain.
# Returns the note text, or '' when the cert is serverAuth-only / not a TLS leaf.
sub _multipurpose_eku_note
{
  my ( $leaf_der, $dinfo ) = @_;
  my $set = _cert_eku_set($leaf_der);
  return '' unless $set && $set->{'1.3.6.1.5.5.7.3.1'};      # must assert serverAuth
  my @extra = grep { $_ ne '1.3.6.1.5.5.7.3.1' && $_ ne '2.5.29.37.0' } keys %$set;
  return '' unless @extra;                                   # serverAuth-only -> clean
  # "unusual" = any extra that is not plain clientAuth (vendor, or another
  # standard purpose like codeSigning). serverAuth+clientAuth alone is common, so
  # it does not by itself trigger the forward-looking advisory.
  my $unusual = grep { !( $STD_EKU_PURPOSE{$_} && $STD_EKU_PURPOSE{$_} eq 'clientAuth' ) } @extra;
  my $extras  = join( ', ', sort map { _eku_desc($_) } @extra );
  my $at_sp_root = ( $dinfo && length( $dinfo->{msg} // '' ) ) ? 1 : 0;

  return "This certificate is multi-purpose (serverAuth plus $extras). Chrome's "
       . 'single-purpose-root policy requires publicly-trusted TLS roots to be '
       . 'serverAuth-only, so a certificate like this cannot be issued from a '
       . 'modern single-purpose TLS root and is instead anchored at a legacy '
       . 'multi-purpose root that Chrome distrusts. For public web use, reissue as '
       . 'a serverAuth-only certificate from a single-purpose TLS root.'
      if $at_sp_root;                                        # cause + fix (at a distrusted root)

  return '' unless $unusual;                                 # avoid noise on serverAuth+clientAuth
  return "This certificate is multi-purpose (serverAuth plus $extras). Under "
       . "Chrome's single-purpose-root policy, publicly-trusted TLS roots are "
       . 'becoming serverAuth-only and multi-purpose certificates are issued from '
       . 'legacy hierarchies that are being distrusted. If this is used as a public '
       . 'web-server certificate, prefer a serverAuth-only certificate from a '
       . 'single-purpose TLS root.';                         # forward-looking advisory
}

# Well-known certificate-policy OIDs, for a readable label in the policy row.
our %POLICY_NAME = (
  '2.5.29.32.0'      => 'anyPolicy',
  '2.23.140.1.1'     => 'EV',
  '2.23.140.1.2.1'   => 'DV',
  '2.23.140.1.2.2'   => 'OV',
  '2.23.140.1.2.3'   => 'IV',
);
sub _policy_label
{
  my $oid = shift;
  return exists $POLICY_NAME{$oid} ? "$oid ($POLICY_NAME{$oid})" : $oid;
}

# The certificatePolicies OIDs a cert asserts, as { OID => 1 }, or undef when the
# cert carries no certificatePolicies extension.
sub _cert_policies
{
  my $der = shift;
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D20' );   # 2.5.29.32
  return undef unless defined $val;
  my %set;
  my ( $t, $hl, $len ) = _tlv( $val, 0 );
  return \%set unless $t == 0x30;
  my $q = $hl;
  my $end = $hl + $len;
  while ( $q < $end )
  {
    my ( $pt, $ph, $pl, $ptot ) = _tlv( $val, $q );
    last unless $pt == 0x30;
    my ( $ot, $oh, $ol ) = _tlv( $val, $q + $ph );
    $set{ _der_oid( substr( $val, $q + $ph + $oh, $ol ) ) } = 1 if $ot == 0x06;
    $q += $ptot;
  }
  return \%set;
}

# INTEGER content bytes -> number (small, non-negative values: SkipCerts etc.).
sub _der_int
{
  my $d = shift;
  my $n = 0;
  $n = ( $n << 8 ) | ord($_) for split //, $d;
  return $n;
}

# OBJECT IDENTIFIER content bytes -> dotted-decimal string.
sub _der_oid
{
  my @b = map { ord } split //, shift;
  return '' unless @b;
  my $f = shift @b;
  my $x = $f < 80 ? int( $f / 40 ) : 2;
  my @o = ( $x, $f - 40 * $x );
  my $v = 0;
  for my $byte (@b)
  {
    $v = ( $v << 7 ) | ( $byte & 0x7f );
    unless ( $byte & 0x80 ) { push @o, $v; $v = 0; }
  }
  return join '.', @o;
}

# A GeneralName's iPAddress in a name constraint is address+mask -> CIDR.
sub _nc_ip
{
  my $d = shift;
  my $n = length $d;
  if ( $n == 8 )
  {
    my @a    = map { ord } split //, substr( $d, 0, 4 );
    my $bits = unpack( '%32b*', substr( $d, 4, 4 ) );
    return sprintf( '%d.%d.%d.%d/%d', @a, $bits );
  }
  if ( $n == 32 )
  {
    my $bits = unpack( '%32b*', substr( $d, 16, 16 ) );
    return sprintf( join( ':', ('%x') x 8 ), unpack( 'n8', substr( $d, 0, 16 ) ) ) . "/$bits";
  }
  return unpack( 'H*', $d );
}

our %DN_ATTR = (
  '2.5.4.3' => 'CN', '2.5.4.6' => 'C',  '2.5.4.7' => 'L',  '2.5.4.8' => 'ST',
  '2.5.4.10' => 'O', '2.5.4.11' => 'OU', '2.5.4.5' => 'serialNumber',
  '1.2.840.113549.1.9.1' => 'emailAddress',
  '0.9.2342.19200300.100.1.25' => 'DC',
);
sub _attr_short { my $o = shift; return $DN_ATTR{$o} || $o; }

# A directoryName Name (RDNSequence SEQUENCE bytes) -> "CN=a, O=b" string.
sub _dn_string
{
  my $d = shift;
  my ( $t, $hl, $len ) = _tlv( $d, 0 );
  return '' unless $t == 0x30;
  my $p   = $hl;
  my $end = $hl + $len;
  my @rdns;
  while ( $p < $end )
  {
    my ( $st, $sh, $sl, $stot ) = _tlv( $d, $p );             # RDN SET
    my ( $q, $qe, @ava ) = ( $p + $sh, $p + $sh + $sl );
    while ( $q < $qe )
    {
      my ( $at, $ah, $al, $atot ) = _tlv( $d, $q );           # ATAV SEQUENCE
      my $ai = $q + $ah;
      my ( $ot, $oh, $ol, $otot ) = _tlv( $d, $ai );          # type OID
      my $oid = _der_oid( substr( $d, $ai + $oh, $ol ) );
      my $vi = $ai + $otot;
      my ( $vt, $vh, $vl ) = _tlv( $d, $vi );                 # value (string)
      push @ava, _attr_short($oid) . '=' . substr( $d, $vi + $vh, $vl );
      $q += $atot;
    }
    push @rdns, join( '+', @ava );
    $p += $stot;
  }
  return join( ', ', @rdns );
}

# One GeneralName at offset $o -> a "type:value" label.
sub _general_name
{
  my ( $d, $o ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  my $c = substr( $d, $o + $hl, $len );
  return 'email:' . $c              if $t == 0x81;
  return 'DNS:' . $c                if $t == 0x82;
  return 'URI:' . $c                if $t == 0x86;
  return 'IP:' . _nc_ip($c)         if $t == 0x87;
  return 'DirName:' . _dn_string($c) if $t == 0xA4;   # [4] EXPLICIT Name
  return 'registeredID:' . _der_oid($c) if $t == 0x88;
  return 'otherName'                if $t == 0xA0;
  return sprintf( 'name[tag 0x%02x]', $t );
}

# NameConstraints value -> (\@permitted, \@excluded) of GeneralName labels.
sub _decode_name_constraints
{
  my $v = shift;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return () unless $t == 0x30;
  my ( $p, $end, @perm, @excl ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $tt, $th, $tl, $tot ) = _tlv( $v, $p );
    last unless $tt;                                       # sentinel -> stop
    my $list = $tt == 0xA0 ? \@perm : $tt == 0xA1 ? \@excl : undef;
    if ($list)
    {
      my ( $q, $qe ) = ( $p + $th, $p + $th + $tl );         # SEQUENCE OF GeneralSubtree
      while ( $q < $qe )
      {
        my ( $gt, $gh, $gl, $gtot ) = _tlv( $v, $q );        # GeneralSubtree SEQUENCE
        last unless $gt;                                     # sentinel -> stop
        push @$list, _general_name( $v, $q + $gh );          # base = first element
        $q += $gtot;
      }
    }
    $p += $tot;
  }
  return ( \@perm, \@excl );
}

# PolicyConstraints value -> (requireExplicitPolicy, inhibitPolicyMapping).
sub _decode_policy_constraints
{
  my $v = shift;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return () unless $t == 0x30;
  my ( $p, $end, $req, $inh ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $tt, $th, $tl, $tot ) = _tlv( $v, $p );
    last unless $tt;                                       # sentinel -> stop
    my $n = _der_int( substr( $v, $p + $th, $tl ) );
    $req = $n if $tt == 0x80;
    $inh = $n if $tt == 0x81;
    $p += $tot;
  }
  return ( $req, $inh );
}

# inhibitAnyPolicy value -> SkipCerts integer (or undef).
sub _decode_inhibit_anypolicy
{
  my $v = shift;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return $t == 0x02 ? _der_int( substr( $v, $hl, $len ) ) : undef;
}

# PolicyMappings value -> list of [issuerPolicyOID, subjectPolicyOID].
sub _decode_policy_mappings
{
  my $v = shift;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return () unless $t == 0x30;
  my ( $p, $end, @pairs ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $st, $sh, $sl, $stot ) = _tlv( $v, $p );
    last unless $st;                                       # sentinel -> stop
    my $q = $p + $sh;
    my ( $t1, $h1, $l1, $tot1 ) = _tlv( $v, $q );
    my $iss = _der_oid( substr( $v, $q + $h1, $l1 ) );
    $q += $tot1;
    my ( $t2, $h2, $l2 ) = _tlv( $v, $q );
    push @pairs, [ $iss, _der_oid( substr( $v, $q + $h2, $l2 ) ) ];
    $p += $stot;
  }
  return @pairs;
}

# QCStatements value -> list of statement OIDs.
sub _decode_qc_statements
{
  my $v = shift;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return () unless $t == 0x30;
  my ( $p, $end, @ids ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $st, $sh, $sl, $stot ) = _tlv( $v, $p );
    last unless $st;                                       # sentinel -> stop
    my ( $ot, $oh, $ol ) = _tlv( $v, $p + $sh );
    push @ids, _der_oid( substr( $v, $p + $sh + $oh, $ol ) );
    $p += $stot;
  }
  return @ids;
}

our %POLICY_OID = (
  '2.5.29.32.0' => 'anyPolicy',
);
sub _policy_name { my $o = shift; return $POLICY_OID{$o} ? "$o ($POLICY_OID{$o})" : $o; }

# UserNotice -> explicitText (a DisplayText), decoded from DER at offset $p.
sub _unotice_text
{
  my ( $v, $p ) = @_;
  my ( $t, $hl, $len ) = _tlv( $v, $p );
  return undef unless $t == 0x30;                 # UserNotice SEQUENCE
  my ( $q, $end ) = ( $p + $hl, $p + $hl + $len );
  while ( $q < $end )
  {
    my ( $et, $eh, $el, $etot ) = _tlv( $v, $q );
    # DisplayText: UTF8String / IA5String / VisibleString / BMPString
    return substr( $v, $q + $eh, $el ) if $et == 0x0C || $et == 0x16 || $et == 0x1A;
    if ( $et == 0x1E ) { my $b = substr( $v, $q + $eh, $el ); $b =~ s/\x00//g; return $b; }
    $q += $etot;                                   # skip noticeRef, etc.
  }
  return undef;
}

# certificatePolicies (2.5.29.32), decoded straight from the extension value DER
# into readable lines - Crypt::X509's CertificatePolicies returns unusable
# stringified structures ("policyQualifiers=ARRAY(0x..)").
sub _decode_cert_policies
{
  my $v = shift;
  my @lines;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return () unless $t == 0x30;                      # SEQUENCE OF PolicyInformation
  my ( $p, $end ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $pt, $ph, $pl, $ptot ) = _tlv( $v, $p );   # PolicyInformation SEQUENCE
    last unless $pt == 0x30;
    my $pend = $p + $ph + $pl;
    my $q = $p + $ph;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $v, $q );   # policyIdentifier OID
    push @lines, 'Policy: '
        . ( $ot == 0x06 ? _policy_name( _der_oid( substr( $v, $q + $oh, $ol ) ) ) : '?' );
    $q += $otot;
    if ( $q < $pend )                               # optional policyQualifiers
    {
      my ( $qt, $qh, $ql ) = _tlv( $v, $q );
      if ( $qt == 0x30 )
      {
        my ( $r, $rend ) = ( $q + $qh, $q + $qh + $ql );
        while ( $r < $rend )
        {
          my ( $it, $ih, $il, $itot ) = _tlv( $v, $r );   # PolicyQualifierInfo SEQ
          last unless $it == 0x30;
          my $s = $r + $ih;
          my ( $qot, $qoh, $qol, $qotot ) = _tlv( $v, $s );
          my $qoid = $qot == 0x06 ? _der_oid( substr( $v, $s + $qoh, $qol ) ) : '';
          $s += $qotot;
          if ( $qoid eq '1.3.6.1.5.5.7.2.1' )             # id-qt-cps -> IA5String URI
          {
            my ( $ut, $uh, $ul ) = _tlv( $v, $s );
            push @lines, '  CPS: ' . substr( $v, $s + $uh, $ul );
          }
          elsif ( $qoid eq '1.3.6.1.5.5.7.2.2' )          # id-qt-unotice
          {
            my $txt = _unotice_text( $v, $s );
            push @lines, '  User notice: ' . $txt
                if defined $txt && length $txt;
          }
          else
          {
            push @lines, '  Qualifier: ' . $qoid;
          }
          $r += $itot;
        }
      }
    }
    $p += $ptot;
  }
  return @lines;
}

our %QC_OID = (
  '1.3.6.1.5.5.7.11.1' => 'id-qcs-pkixQCSyntax-v1',
  '1.3.6.1.5.5.7.11.2' => 'id-qcs-pkixQCSyntax-v2',
  '0.4.0.1862.1.1' => 'QcCompliance',  '0.4.0.1862.1.2' => 'QcLimitValue',
  '0.4.0.1862.1.3' => 'QcRetentionPeriod', '0.4.0.1862.1.4' => 'QcSSCD',
  '0.4.0.1862.1.5' => 'QcPDS', '0.4.0.1862.1.6' => 'QcType',
  '0.4.0.1862.1.6.1' => 'QcType-esign', '0.4.0.1862.1.6.2' => 'QcType-eseal',
  '0.4.0.1862.1.6.3' => 'QcType-web',
);
sub _qc_name { my $o = shift; return $QC_OID{$o} ? "$o ($QC_OID{$o})" : $o; }

# Authority Information Access (1.3.6.1.5.5.7.1.1):
#   AuthorityInfoAccessSyntax ::= SEQUENCE OF AccessDescription
#   AccessDescription ::= SEQUENCE { accessMethod OID, accessLocation GeneralName }
# Returns ( \@ocsp, \@caissuers ): the accessLocation of each id-ad-ocsp
# (...48.1) and id-ad-caIssuers (...48.2) entry. A URI GeneralName (the common
# case) is returned as the bare URL; any other name type keeps its _general_name
# label. Order is preserved. $val is the extension value (the SEQUENCE DER).
sub _decode_aia
{
  my $v = shift;
  return ( [], [] ) unless defined $v && length($v) >= 2;
  my ( $t, $hl, $len ) = _tlv( $v, 0 );
  return ( [], [] ) unless defined $t && $t == 0x30;
  my ( $p, $end, @ocsp, @ca ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $at, $ah, $al, $atot ) = _tlv( $v, $p );          # AccessDescription
    last unless $at;                                       # sentinel -> stop
    if ( $at == 0x30 )
    {
      my $q = $p + $ah;
      my ( $ot, $oh, $ol, $otot ) = _tlv( $v, $q );        # accessMethod OID
      my $oid = _der_oid( substr( $v, $q + $oh, $ol ) );
      $q += $otot;
      my ( $gt, $gh, $gl ) = _tlv( $v, $q );               # accessLocation GeneralName
      my $loc = ( defined $gt && $gt == 0x86 )             # [6] uniformResourceIdentifier
              ? substr( $v, $q + $gh, $gl )                # bare URL
              : _general_name( $v, $q );                   # rare: labelled name
      if    ( $oid eq '1.3.6.1.5.5.7.48.1' ) { push @ocsp, $loc; }
      elsif ( $oid eq '1.3.6.1.5.5.7.48.2' ) { push @ca,   $loc; }
    }
    $p += $atot;
  }
  return ( \@ocsp, \@ca );
}

# Convenience: the AIA URL lists straight from a certificate DER, or ( [], [] )
# when the extension is absent. Used by both the decode display and the OCSP /
# caIssuers fetch paths so the AIA is parsed in exactly one place.
sub _aia_urls
{
  my $der = shift;
  my ( $crit, $val ) = _ext_by_oid( $der, '06082B06010505070101' );
  return ( [], [] ) unless defined $val;
  return _decode_aia($val);
}

#==============================================================================#
# CMS / PKCS#7 structure decode (SignedData, EnvelopedData, ...), DER-level via #
# _tlv(). Reports the content type, the digest/signature/encryption algorithms, #
# signers and recipients; the embedded certificates are decoded by the normal   #
# certificate path. No signature verification is attempted (inspection only).   #
#==============================================================================#

our %CMS_TYPE = (
  '1.2.840.113549.1.7.1' => 'Data',          '1.2.840.113549.1.7.2' => 'SignedData',
  '1.2.840.113549.1.7.3' => 'EnvelopedData', '1.2.840.113549.1.7.5' => 'DigestedData',
  '1.2.840.113549.1.7.6' => 'EncryptedData', '1.2.840.113549.1.9.16.1.2' => 'AuthEnvelopedData',
  '1.2.840.113549.1.9.16.1.23' => 'AuthenticatedData',
);
our %ALG_OID = (
  '2.16.840.1.101.3.4.2.1' => 'SHA-256', '2.16.840.1.101.3.4.2.2' => 'SHA-384',
  '2.16.840.1.101.3.4.2.3' => 'SHA-512', '1.3.14.3.2.26' => 'SHA-1', '1.2.840.113549.2.5' => 'MD5',
  '1.2.840.113549.1.1.1'  => 'rsaEncryption',
  '1.2.840.113549.1.1.11' => 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12' => 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13' => 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10' => 'RSASSA-PSS',
  '1.2.840.10045.2.1'     => 'id-ecPublicKey',
  '1.2.840.10040.4.1'     => 'id-dsa',
  '1.2.840.10045.4.3.2'   => 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3' => 'ecdsa-with-SHA384',
  '2.16.840.1.101.3.4.1.2'  => 'AES-128-CBC', '2.16.840.1.101.3.4.1.42' => 'AES-256-CBC',
  '2.16.840.1.101.3.4.1.46' => 'AES-256-GCM', '1.2.840.113549.3.7' => 'DES-EDE3-CBC',
  '1.2.840.113549.1.1.7'  => 'RSAES-OAEP',
);

# signatureAlgorithm OID -> [ signature scheme, hash ]. Crypt::X509's SigEncAlg /
# SigHashAlg only cover the RSA PKCS#1 OIDs; for ECDSA and EdDSA it returns undef,
# which left the "Signature encryption/hashing algorithm" rows blank. This fills
# them in from the OID (the hash is baked into the ECDSA/RSA composite OID).
our %SIG_ALG_PARTS = (
  '1.2.840.113549.1.1.5'  => [ 'RSA', 'SHA-1'   ],
  '1.2.840.113549.1.1.14' => [ 'RSA', 'SHA-224' ],
  '1.2.840.113549.1.1.11' => [ 'RSA', 'SHA-256' ],
  '1.2.840.113549.1.1.12' => [ 'RSA', 'SHA-384' ],
  '1.2.840.113549.1.1.13' => [ 'RSA', 'SHA-512' ],
  '1.2.840.113549.1.1.10' => [ 'RSASSA-PSS', '' ],          # hash is in the PSS params
  '1.2.840.10045.4.1'     => [ 'ECDSA', 'SHA-1'   ],
  '1.2.840.10045.4.3.1'   => [ 'ECDSA', 'SHA-224' ],
  '1.2.840.10045.4.3.2'   => [ 'ECDSA', 'SHA-256' ],
  '1.2.840.10045.4.3.3'   => [ 'ECDSA', 'SHA-384' ],
  '1.2.840.10045.4.3.4'   => [ 'ECDSA', 'SHA-512' ],
  '1.3.101.112'           => [ 'Ed25519', 'SHA-512 (built-in)' ],
  '1.3.101.113'           => [ 'Ed448',   'SHAKE256 (built-in)' ],
  # DSA
  '1.2.840.10040.4.3'        => [ 'DSA', 'SHA-1'   ],
  '2.16.840.1.101.3.4.3.1'   => [ 'DSA', 'SHA-224' ],
  '2.16.840.1.101.3.4.3.2'   => [ 'DSA', 'SHA-256' ],
  '2.16.840.1.101.3.4.3.3'   => [ 'DSA', 'SHA-384' ],
  '2.16.840.1.101.3.4.3.4'   => [ 'DSA', 'SHA-512' ],
  # ECDSA with SHA-3
  '2.16.840.1.101.3.4.3.9'   => [ 'ECDSA', 'SHA3-224' ],
  '2.16.840.1.101.3.4.3.10'  => [ 'ECDSA', 'SHA3-256' ],
  '2.16.840.1.101.3.4.3.11'  => [ 'ECDSA', 'SHA3-384' ],
  '2.16.840.1.101.3.4.3.12'  => [ 'ECDSA', 'SHA3-512' ],
  # RSA with SHA-3
  '2.16.840.1.101.3.4.3.13'  => [ 'RSA', 'SHA3-224' ],
  '2.16.840.1.101.3.4.3.14'  => [ 'RSA', 'SHA3-256' ],
  '2.16.840.1.101.3.4.3.15'  => [ 'RSA', 'SHA3-384' ],
  '2.16.840.1.101.3.4.3.16'  => [ 'RSA', 'SHA3-512' ],
);

# Hash-algorithm OID -> display name (for RSASSA-PSS parameters, where the hash
# is not encoded in the signature OID itself).
our %HASH_OID = (
  '1.3.14.3.2.26'           => 'SHA-1',
  '2.16.840.1.101.3.4.2.4'  => 'SHA-224',
  '2.16.840.1.101.3.4.2.1'  => 'SHA-256',
  '2.16.840.1.101.3.4.2.2'  => 'SHA-384',
  '2.16.840.1.101.3.4.2.3'  => 'SHA-512',
  '2.16.840.1.101.3.4.2.7'  => 'SHA3-224',
  '2.16.840.1.101.3.4.2.8'  => 'SHA3-256',
  '2.16.840.1.101.3.4.2.9'  => 'SHA3-384',
  '2.16.840.1.101.3.4.2.10' => 'SHA3-512',
);

# Normalise a SHA-2 hash name to the hyphenated FIPS 180-4 / RFC 6234 form
# (SHA384 -> SHA-384), so the hash reads consistently whatever the source
# (Crypt::X509 returns "SHA384"; the OID map already uses "SHA-384"). SHA-3 and
# SHAKE names (SHA3-256, SHAKE256) are left untouched.
sub _norm_hash
{
  my $h = shift;
  return $h unless defined $h && length $h;
  $h =~ s/\bSHA-?(1|224|256|384|512)\b/SHA-$1/gi;
  return $h;
}
sub _alg_name { my $o = shift; return $ALG_OID{$o} ? "$ALG_OID{$o} ($o)" : $o; }
sub _cms_ct_name { my $o = shift; return $CMS_TYPE{$o} ? "$CMS_TYPE{$o} ($o)" : $o; }

# The algorithm OID of an AlgorithmIdentifier SEQUENCE at offset $o.
sub _alg_oid
{
  my ( $d, $o ) = @_;
  my ( $t, $hl ) = _tlv( $d, $o );
  my ( $ot, $oh, $ol ) = _tlv( $d, $o + $hl );
  return _der_oid( substr( $d, $o + $hl + $oh, $ol ) );
}

# The outer signatureAlgorithm AlgorithmIdentifier (SEQUENCE) of a Certificate:
# Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }.
sub _cert_sig_algid
{
  my $der = shift;
  my ( $t, $hl, $len ) = _tlv( $der, 0 );
  return undef unless $t == 0x30;                          # Certificate SEQUENCE
  my ( $tt, undef, undef, $ttot ) = _tlv( $der, $hl );     # tbsCertificate
  return undef unless $tt == 0x30;
  my $p = $hl + $ttot;
  my ( $st, undef, undef, $stot ) = _tlv( $der, $p );      # signatureAlgorithm
  return undef unless $st == 0x30;
  return substr( $der, $p, $stot );
}

# RSASSA-PSS: the message-digest hash lives in the algorithm PARAMETERS, not the
# signature OID. Pull it from the AlgorithmIdentifier; RFC 4055 defaults the
# hashAlgorithm to SHA-1 when the [0] field is absent.
sub _pss_hash
{
  my $algid = shift;
  return '' unless defined $algid;
  my ( $t, $hl, $len ) = _tlv( $algid, 0 );
  return '' unless $t == 0x30;
  my ( $ot, undef, undef, $otot ) = _tlv( $algid, $hl );   # algorithm OID
  my $p = $hl + $otot;
  return 'SHA-1' unless $p < $hl + $len;                    # no params -> default
  my ( $pt, $ph, $pl ) = _tlv( $algid, $p );               # RSASSA-PSS-params
  return 'SHA-1' unless $pt == 0x30 && $pl > 0;             # empty -> all defaults
  my ( $q, $qe ) = ( $p + $ph, $p + $ph + $pl );
  while ( $q < $qe )
  {
    my ( $et, $eh, $el, $etot ) = _tlv( $algid, $q );
    last unless $et;
    if ( $et == 0xA0 )                                      # [0] hashAlgorithm
    {
      my $hoid = _alg_oid( $algid, $q + $eh );
      return $HASH_OID{$hoid} || $hoid;
    }
    $q += $etot;
  }
  return 'SHA-1';                                           # [0] absent -> default
}

# signingTime attribute value from a signedAttrs SET at offset $o (or undef).
sub _cms_signing_time
{
  my ( $d, $o ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  my ( $p, $end ) = ( $o + $hl, $o + $hl + $len );
  while ( $p < $end )
  {
    my ( $at, $ah, $al, $atot ) = _tlv( $d, $p );
    my $q = $p + $ah;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $d, $q );
    if ( _der_oid( substr( $d, $q + $oh, $ol ) ) eq '1.2.840.113549.1.9.5' )
    {
      $q += $otot;
      my ( $vt, $vh ) = _tlv( $d, $q );              # SET
      my ( $tt, $th, $tl ) = _tlv( $d, $q + $vh );   # UTCTime / GeneralizedTime
      return substr( $d, $q + $vh + $th, $tl );
    }
    $p += $atot;
  }
  return undef;
}

# issuerAndSerialNumber / subjectKeyIdentifier at offset $o -> \%id.
sub _cms_sid
{
  my ( $d, $o ) = @_;
  my %s;
  my ( $dt, $dh, $dl, $dtot ) = _tlv( $d, $o );
  if ( $dt == 0x30 )
  {
    my $q = $o + $dh;
    my ( $nt, $nh, $nl, $ntot ) = _tlv( $d, $q );
    $s{issuer} = _dn_string( substr( $d, $q, $ntot ) );
    $q += $ntot;
    my ( $srt, $srh, $srl ) = _tlv( $d, $q );
    $s{serial} = '0x' . uc unpack( 'H*', substr( $d, $q + $srh, $srl ) );
  }
  elsif ( $dt == 0x80 ) { $s{ski} = uc unpack( 'H*', substr( $d, $o + $dh, $dl ) ); }
  return ( \%s, $dtot );
}

sub _cms_signer
{
  my ( $d, $o ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  my $p = $o + $hl;
  my ( $vt, $vh, $vl, $vtot ) = _tlv( $d, $p ); $p += $vtot;   # version
  my ( $s, $sidtot ) = _cms_sid( $d, $p ); $p += $sidtot;      # sid
  my ( $g1t, $g1h, $g1l, $g1tot ) = _tlv( $d, $p );
  $s->{digest} = _alg_name( _alg_oid( $d, $p ) ); $p += $g1tot; # digestAlgorithm
  my ( $at, $ah, $al, $atot ) = _tlv( $d, $p );
  if ( $at == 0xA0 ) { $s->{signingtime} = _cms_signing_time( $d, $p ); $p += $atot; }  # signedAttrs
  $s->{sigalg} = _alg_name( _alg_oid( $d, $p ) );              # signatureAlgorithm
  return $s;
}

sub _cms_recipient
{
  my ( $d, $o ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  my $p = $o + $hl;
  my ( $vt, $vh, $vl, $vtot ) = _tlv( $d, $p ); $p += $vtot;   # version
  my ( $s, $sidtot ) = _cms_sid( $d, $p ); $p += $sidtot;      # rid
  $s->{keyalg} = _alg_name( _alg_oid( $d, $p ) );              # keyEncryptionAlgorithm
  return $s;
}

sub _cms_signed
{
  my ( $d, $o, $r ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  return unless $t == 0x30;
  my ( $p, $end ) = ( $o + $hl, $o + $hl + $len );
  my ( $vt, $vh, $vl, $vtot ) = _tlv( $d, $p ); $p += $vtot;   # version
  my ( $st, $sh, $sl, $stot ) = _tlv( $d, $p );                # digestAlgorithms SET
  {
    my ( $q, $qe, @dg ) = ( $p + $sh, $p + $sh + $sl );
    while ( $q < $qe ) { my ( $a, $ah, $al, $atot ) = _tlv( $d, $q ); push @dg, _alg_name( _alg_oid( $d, $q ) ); $q += $atot; }
    $r->{digests} = \@dg;
  }
  $p += $stot;
  my ( $et, $eh, $el, $etot ) = _tlv( $d, $p );                # encapContentInfo
  {
    my $q = $p + $eh;
    my ( $oot, $ooh, $ool, $ootot ) = _tlv( $d, $q );
    $r->{econtent_type} = _cms_ct_name( _der_oid( substr( $d, $q + $ooh, $ool ) ) );
    $q += $ootot;
    $r->{attached} = ( $q < $p + $eh + $el ) ? 1 : 0;
  }
  $p += $etot;
  while ( $p < $end )
  {
    my ( $tt, $th, $tl, $tot ) = _tlv( $d, $p );
    if ( $tt == 0x31 )                                          # signerInfos SET
    {
      my ( $q, $qe, @s ) = ( $p + $th, $p + $th + $tl );
      while ( $q < $qe ) { my ( $it, $ih, $il, $itot ) = _tlv( $d, $q ); push @s, _cms_signer( $d, $q ); $q += $itot; }
      $r->{signers} = \@s;
    }
    $p += $tot;
  }
}

sub _cms_enveloped
{
  my ( $d, $o, $r ) = @_;
  my ( $t, $hl, $len ) = _tlv( $d, $o );
  return unless $t == 0x30;
  my $p = $o + $hl;
  my ( $vt, $vh, $vl, $vtot ) = _tlv( $d, $p ); $p += $vtot;   # version
  my ( $tt, $th, $tl, $tot ) = _tlv( $d, $p );
  if ( $tt == 0xA0 ) { $p += $tot; ( $tt, $th, $tl, $tot ) = _tlv( $d, $p ); }   # [0] originatorInfo
  if ( $tt == 0x31 )                                           # recipientInfos SET
  {
    my ( $q, $qe, @rc ) = ( $p + $th, $p + $th + $tl );
    while ( $q < $qe ) { my ( $rt, $rh, $rl, $rtot ) = _tlv( $d, $q ); push @rc, _cms_recipient( $d, $q ); $q += $rtot; }
    $r->{recipients} = \@rc;
    $p += $tot;
  }
  my ( $ct, $ch, $cl, $ctot ) = _tlv( $d, $p );                # encryptedContentInfo SEQ
  if ( $ct == 0x30 )
  {
    my $q = $p + $ch;
    my ( $o1, $o1h, $o1l, $o1tot ) = _tlv( $d, $q ); $q += $o1tot;   # contentType OID
    $r->{content_enc} = _alg_name( _alg_oid( $d, $q ) );            # contentEncryptionAlgorithm
  }
}

# Decode a CMS/PKCS#7 DER into a summary hashref, or undef if not a ContentInfo.
sub cms_summary
{
  my $der = shift;
  return undef unless defined $der && length($der) >= 2;
  my ( $t, $hl, $len ) = _tlv( $der, 0 );
  return undef unless defined $t && $t == 0x30;
  my $p = $hl;
  my ( $ot, $oh, $ol, $otot ) = _tlv( $der, $p );
  return undef unless $ot == 0x06;
  my %r = ( type_oid => _der_oid( substr( $der, $p + $oh, $ol ) ) );
  $r{type} = $CMS_TYPE{ $r{type_oid} } || 'unknown';
  $p += $otot;
  my ( $cc, $ch, $cl, $ctot ) = _tlv( $der, $p );
  return \%r unless $cc == 0xA0;                               # content [0] EXPLICIT
  my $ci = $p + $ch;
  _cms_signed( $der, $ci, \%r )    if $r{type_oid} eq '1.2.840.113549.1.7.2';
  _cms_enveloped( $der, $ci, \%r ) if $r{type_oid} eq '1.2.840.113549.1.7.3';
  return \%r;
}

# format epoch MILLISECONDS as 'YYYY-MM-DD HH:MM:SS.mmm UTC'
sub _fmt_utc_ms
{
  my $ms  = $_[0];
  my $sec = int( $ms / 1000 );
  my $rem = $ms - $sec * 1000;
  my @t   = gmtime($sec);
  sprintf( '%04d-%02d-%02d %02d:%02d:%02d.%03d UTC',
      $t[5] + 1900, $t[4] + 1, $t[3], $t[2], $t[1], $t[0], $rem );
}

sub cert_spki_sha256
{
  my $cert_pem = shift;
  my ($b64) = $cert_pem =~ /-----BEGIN [^-]+-----(.*?)-----END/s;
  return undef unless defined $b64;
  $b64 =~ s/\s+//g;
  my $der  = MIME::Base64::decode($b64);
  my $spki = _spki_from_cert_der($der);
  return undef unless defined $spki;
  return uc Digest::SHA::sha256_hex($spki);
}

# SubjectPublicKeyInfo bytes out of a PKCS#10 CertificationRequest DER:
#   CertificationRequest SEQ { certificationRequestInfo SEQ { version INTEGER,
#     subject Name SEQ, subjectPKInfo SPKI SEQ, [0] attributes }, sigAlg, sig }
# The SPKI is byte-identical to the one in a certificate for the same key, so its
# SHA-256 can be compared directly against cert_spki_sha256().
sub _spki_from_csr_der
{
  my $d = shift;
  my ( $t, $hl ) = _tlv( $d, 0 );               return undef unless defined $t && $t == 0x30;  # CertificationRequest
  my $o = $hl;
  ( $t, $hl ) = _tlv( $d, $o );                 return undef unless defined $t && $t == 0x30;  # CertificationRequestInfo
  my $p = $o + $hl;
  my ( $tt, $th, $tl, $tv );
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );      return undef unless defined $tt; $p += $tv;    # version INTEGER
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );      return undef unless defined $tt; $p += $tv;    # subject Name SEQUENCE
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );      return undef unless defined $tt && $tt == 0x30;# subjectPKInfo SPKI
  return substr( $d, $p, $tv );
}

# "Key / request match" section for the paste path: given the certificate, CSR
# and private-key blocks found in one submission, report whether they share a
# public key (SPKI). This answers "is this the right key/CSR for this cert?".
# Keys are only read over HTTPS (their SPKI is public, but the key material is
# processed), so key rows are shown only on a secure connection.
sub match_check_section
{
  my ( $blocks, $key_blocks, $https ) = @_;
  require Digest::SHA;
  my ( @certs, @csrs, @keys );
  for my $b ( @$blocks )
  {
    my ( $label, $body ) = @$b;
    next unless defined $body && length $body;
    my $der = eval { MIME::Base64::decode_base64($body) };
    next unless defined $der && length $der;
    if ( $label =~ /REQUEST/ )
    {
      my $s = _spki_from_csr_der($der);
      push @csrs, { spki => ( defined $s ? uc Digest::SHA::sha256_hex($s) : undef ) };
    }
    else
    {
      my $pem = "-----BEGIN CERTIFICATE-----\n$body\n-----END CERTIFICATE-----\n";
      my ($cn) = cert_cn_selfsigned($pem);
      push @certs, { spki => cert_spki_sha256($pem), cn => $cn };
    }
  }
  if ($https)
  {
    push @keys, { spki => key_pem_spki_sha256( $_->[1] ) } for @$key_blocks;
  }

  # need at least two different kinds present to have something to compare
  return '' unless ( @certs && @keys ) || ( @certs && @csrs ) || ( @keys && @csrs );

  my $cert_cn = sub {                            # matched cert CN, or undef
    my $spki = shift;
    return undef unless defined $spki;
    for my $c (@certs)
    { return ( defined $c->{cn} && length $c->{cn} ? $c->{cn} : '(certificate)' )
        if defined $c->{spki} && $c->{spki} eq $spki; }
    return undef;
  };
  my $in = sub {
    my ( $spki, $list ) = @_;
    return 0 unless defined $spki;
    defined $_->{spki} && $_->{spki} eq $spki and return 1 for @$list;
    return 0;
  };

  my @rows;
  if ( @keys && @certs )
  {
    my $i = 0;
    for my $k (@keys)
    {
      $i++;
      my $lbl = ( @keys > 1 ) ? "Private key #$i matches certificate" : 'Private key matches certificate';
      if ( !defined $k->{spki} ) { push @rows, [ $lbl, 'unknown', "could not read the key's public parameters" ]; next; }
      my $cn = $cert_cn->( $k->{spki} );
      push @rows, defined $cn
        ? [ $lbl, 'yes', $cn ]
        : [ $lbl, 'no', ( @certs > 1 ? 'no certificate in the input matches this key' : 'the certificate does not match this key' ) ];
    }
  }
  if ( @csrs && @certs )
  {
    my $i = 0;
    for my $r (@csrs)
    {
      $i++;
      my $lbl = ( @csrs > 1 ) ? "Request #$i matches certificate" : 'Signing request matches certificate';
      my $cn = $cert_cn->( $r->{spki} );
      push @rows, defined $cn ? [ $lbl, 'yes', $cn ] : [ $lbl, 'no', '' ];
    }
  }
  if ( @keys && @csrs )
  {
    my $m = 0;
    for my $k (@keys) { $m = 1 if $in->( $k->{spki}, \@csrs ); }
    push @rows, [ 'Private key matches signing request', ( $m ? 'yes' : 'no' ), '' ];
  }
  return '' unless @rows;
  # plain-text model for the PDF report (report_pdf): [ check, yes|no|unknown ]
  @PDF_MATCH_ROWS = map { [ $_->[0], $_->[1] ] } @rows;

  my $html = qq{<div class="tool-section">\n}
           . qq{<h2 class="tool-section-title">Key / request match</h2>\n}
           . qq{<table class="kv">\n};
  for my $r (@rows)
  {
    my ( $lbl, $verdict, $note ) = @$r;
    my $v = $verdict eq 'yes' ? qq{<span class="st-success">yes</span>}
          : $verdict eq 'no'  ? qq{<span class="st-failed">no</span>}
          :                     qq{<span class="rev-unknown">unknown</span>};
    $v .= ' &ndash; ' . esc($note) if defined $note && length $note;
    $html .= row( $lbl, $v );
  }
  $html .= "</table>\n</div>\n";
  return $html;
}

# HPKP pin value: base64( SHA-256( SubjectPublicKeyInfo ) ), from a cert DER
sub cert_spki_pin
{
  my $der = shift;
  my $spki = _spki_from_cert_der($der);
  return undef unless defined $spki;
  require Digest::SHA;
  return MIME::Base64::encode_base64( Digest::SHA::sha256($spki), '' );
}

# hostname match against a list of DNS names (RFC 6125 single-label wildcard)
sub host_matches
{
  my ( $host, $names ) = @_;
  return 0 unless defined $host && length $host;
  $host = lc $host;
  for my $n (@$names)
  {
    next unless defined $n && length $n;
    my $p = lc $n;
    $p =~ s/\.$//;
    if ( $p =~ /^\*\./ )
    {
      my $suf = substr( $p, 1 );               # ".example.com"
      ( my $hs = $host ) =~ s/^[^.]+//;        # strip the leftmost label
      return 1 if index( $host, '.' ) > 0 && $hs eq $suf;
    }
    else { return 1 if $host eq $p; }
  }
  return 0;
}

# Compare two textual IP addresses by their packed form, so different spellings
# of the same address match (e.g. ::1 == 0:0:0:0:0:0:0:1, 127.0.0.1 forms). An
# IPv4 address never equals an IPv6 one. Returns 1 on match.
sub _ip_eq
{
  my ( $a, $b ) = @_;
  return 0 unless defined $a && defined $b;
  require Socket;
  for my $fam ( Socket::AF_INET(), Socket::AF_INET6() )
  {
    my $pa = eval { Socket::inet_pton( $fam, $a ) };
    my $pb = eval { Socket::inet_pton( $fam, $b ) };
    return 1 if defined $pa && defined $pb && $pa eq $pb;
  }
  return 0;
}

# Raw iPAddress-SAN bytes (4 = IPv4, 16 = IPv6) to canonical text, or undef.
# Crypt::X509 returns the raw bytes; _cert_san keeps them raw, so convert here.
sub _ip_ntop
{
  my $raw = shift;
  return undef unless defined $raw;
  require Socket;
  return eval { Socket::inet_ntop( Socket::AF_INET(),  $raw ) } if length($raw) == 4;
  return eval { Socket::inet_ntop( Socket::AF_INET6(), $raw ) } if length($raw) == 16;
  return undef;
}

# RFC 9525 service-identity match. Returns ( matched, how ) where how is one of
# 'san-ip' | 'san-dns' | 'cn' | 'none'. An IP reference is matched ONLY against
# iPAddress SANs (never DNS, never CN). A DNS reference is matched against
# dNSName SANs (RFC 6125 single-label wildcard), then - unless $strict - the
# subject CN as a legacy fallback (RFC 9525 deprecates CN entirely).
sub identity_match
{
  my ( $host, $dns, $ip, $cn, $strict ) = @_;
  return ( 0, 'none' ) unless defined $host && length $host;
  ( my $h = lc $host ) =~ s/\.$//;
  if ( _looks_like_ip($h) )
  {
    for my $s ( @{ $ip || [] } ) { return ( 1, 'san-ip' ) if _ip_eq( $h, $s ); }
    return ( 0, 'none' );                      # an IP never falls back to DNS/CN
  }
  return ( 1, 'san-dns' ) if host_matches( $h, $dns || [] );
  unless ($strict)
  {
    return ( 1, 'cn' )
        if defined $cn && length $cn && host_matches( $h, [$cn] );
  }
  return ( 0, 'none' );
}

# pull out PEM X.509 CRL blocks from a text blob
sub extract_crl_blocks
{
  my $text = shift;
  return () unless defined $text;
  my @b;
  # F4: linear scan (see extract_blocks) - no lazy /.*?/ backtracking.
  my $end = '-----END X509 CRL-----';
  while ( $text =~ /-----BEGIN X509 CRL-----/g )
  {
    my $begin_at = $-[0];
    my $ei = index( $text, $end, pos($text) );
    last if $ei < 0;
    my $full_end = $ei + length($end);
    push @b, substr( $text, $begin_at, $full_end - $begin_at );
    pos($text) = $full_end;
  }
  return @b;
}

# decode and display a CRL (issuer, update times, revoked count + a sample)
# Strip the Perl "die" location (" at FILE line N.") that Convert::ASN1 / the
# Crypt::X509* modules append to their error strings, so a parse failure reads
# as a message, not a stack trace leaking an internal module path.
sub _clean_err
{
  my $m = shift;
  $m = '' unless defined $m;
  $m =~ s/ at \S+ line \d+(?:, <\S+> line \d+)?\.?//g;
  $m =~ s/[\s.]+\z//;
  return $m;
}

# decode a crl
sub decode_crl
{
  my ( $pem, $n ) = @_;
  return qq{<div class="cert-error">CRL #$n: <code>Crypt::X509::CRL</code> is not installed.</div>\n}
      unless eval { require Crypt::X509::CRL; 1 };
  my $der = pem_body_der($pem);
  return qq{<div class="cert-error">CRL #$n: could not base64-decode the block.</div>\n}
      unless defined $der && length $der;
  my $crl = eval { Crypt::X509::CRL->new( crl => $der ) };
  if ( !$crl || $crl->error )
  {
    my $e = _clean_err( $crl ? $crl->error : ( $@ || 'parse error' ) );
    $e = 'ASN.1 decode failed' if $e eq '' || $e =~ /^decode error$/i;
    return qq{<div class="cert-error">CRL #$n: not a valid CRL &ndash; }
         . esc($e)
         . qq{. The block may be truncated or is not a DER-encoded X.509 CRL.</div>\n};
  }
  # Crypt::X509::CRL accessors: Issuer (arrayref of "type=value"), this/next
  # update (epoch), crl_number, and revocation_list (hashref keyed by the
  # serial number -> { revocationDate (epoch), crlReason, invalidityDate, ... }).
  my $iss = eval { $crl->Issuer };
  my $idn = ( ref $iss eq 'ARRAY' && @$iss ) ? join( ', ', @$iss ) : '';
  my $tu  = eval { $crl->this_update };
  my $nu  = eval { $crl->next_update };
  my $cnum = eval { $crl->crl_number };
  my $rl   = eval { $crl->revocation_list };
  my @serials = ( ref $rl eq 'HASH' ) ? ( sort { $a <=> $b } keys %$rl ) : ();
  my $rn = scalar @serials;

  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title"><span class="cert-index">CRL #$n</span>}
          . qq{<span class="cn">} . esc($idn) . qq{</span></h2>\n<table class="kv">\n};
  $out .= row_text( 'Issuer', $idn ) if length $idn;
  $out .= row_text( 'CRL number', "$cnum" ) if defined $cnum && length "$cnum";
  $out .= row_text( 'This update', defined $tu ? gmtime($tu) . ' GMT' : 'n/a' );
  $out .= row_text( 'Next update', defined $nu ? gmtime($nu) . ' GMT' : 'n/a' );
  if ( defined $nu )
  {
    my $exp = ( $nu < time ) ? 1 : 0;
    $out .= row( 'CRL status', $exp
        ? qq{<span class="st-failed">EXPIRED / superseded</span>}
        : qq{<span class="st-success">current</span>} );
  }
  $out .= row_text( 'Revoked certificates', $rn );
  if ($rn)
  {
    require Math::BigInt;
    my $lim = $rn > 50 ? 50 : $rn;
    my @disp;
    for my $i ( 0 .. $lim - 1 )
    {
      my $ser  = $serials[$i];
      my $hx   = eval { uc( Math::BigInt->new("$ser")->as_hex =~ s/^0x//r ) };
      $hx = "$ser" unless defined $hx && length $hx;
      my $info = $rl->{$ser};
      my @extra;
      if ( ref $info eq 'HASH' )
      {
        push @extra, gmtime( $info->{revocationDate} ) . ' GMT'
            if defined $info->{revocationDate};
        push @extra, $info->{crlReason}
            if defined $info->{crlReason} && length $info->{crlReason};
      }
      my $line = esc("$hx ($ser)");
      $line .= ' &mdash; ' . join( ', ', map { esc($_) } @extra ) if @extra;
      push @disp, $line;
    }
    my $more = $rn > 50 ? " &hellip; (+" . ( $rn - 50 ) . " more)" : '';
    $out .= row( 'Revoked serials' . ( $rn > 50 ? ' (first 50)' : '' ),
        '<span class="v-mono">' . join( '<br>', @disp ) . $more . '</span>' );
  }
  if ( $rn && ( my $csvfp = _crl_spool_der($der) ) )
  {
    $out .= row( 'Full list',
        qq{<a class="btn" href="?crlcsv=$csvfp">&#10515; Download CSV ($rn entries)</a>} );
  }
  $out .= "</table>\n</div>\n";
  return $out;
}

# Minimal RFC 4180 CSV field: quote only when the value contains a comma, quote,
# CR or LF, doubling any embedded quote.
sub _csv_field
{
  my $v = shift;
  $v = '' unless defined $v;
  if ( $v =~ /[",\r\n]/ ) { $v =~ s/"/""/g; return qq{"$v"}; }
  return $v;
}

# Persist a decoded CRL's DER to the spool, content-addressed by SHA-256, so the
# full revoked list can be streamed as CSV on demand without re-uploading the
# CRL. Returns the hex key, or undef when no spool dir is configured/writable.
sub _crl_spool_der
{
  my ($der) = @_;
  return undef unless defined $der && length $der;
  my $spool = _spool_dir();
  return undef unless length $spool;
  my $sub = "$spool/crl";
  unless ( -d $sub )
  {
    require File::Path;
    eval { File::Path::make_path( $sub, { mode => 0700 } ) };
    return undef unless -d $sub;
  }
  require Digest::SHA;
  my $fp = Digest::SHA::sha256_hex($der);
  my $f  = "$sub/$fp.der";
  unless ( -f $f )
  {
    require Fcntl;
    my $nofollow = eval { Fcntl::O_NOFOLLOW() } || 0;
    my $tmp = "$f.$$.tmp";
    if ( sysopen my $sfh, $tmp,
         Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL() | $nofollow, 0600 )
    {
      binmode $sfh; print $sfh $der;
      if ( close $sfh ) { rename $tmp, $f or unlink $tmp; }
      else              { unlink $tmp; }
    }
  }
  return $fp;
}

# Stream the full revoked list of a spooled CRL as CSV. Returns 1 when it handled
# the request (param 'crlcsv' = SHA-256 of a spooled CRL DER), else 0. The list
# is public data, so there is no HTTPS / "Allow conversion" gate; the key is a
# content hash of an already-decoded CRL, not a user-supplied path.
sub crl_csv_download
{
  my $query = shift;
  my $fp = $query->param('crlcsv');
  return 0 unless defined $fp && $fp =~ /^[0-9a-f]{64}$/;
  my $spool = _spool_dir();
  return 0 unless length $spool;
  my $f = "$spool/crl/$fp.der";
  return 0 unless -f $f;
  my $der = do { local $/; open my $rfh, '<', $f or return 0; binmode $rfh; <$rfh> };
  return 0 unless defined $der && length $der;
  return 0 unless eval { require Crypt::X509::CRL; 1 };
  my $crl = eval { Crypt::X509::CRL->new( crl => $der ) };
  return 0 unless $crl && !$crl->error;
  require Math::BigInt; require POSIX;
  my $rl = eval { $crl->revocation_list } || {};
  my $csv = "serial_hex,serial_dec,revocation_date_utc,reason\n";
  for my $ser ( sort { $a <=> $b } keys %$rl )
  {
    my $hx = eval { uc( Math::BigInt->new("$ser")->as_hex =~ s/^0x//r ) };
    $hx = "$ser" unless defined $hx && length $hx;
    my $info = $rl->{$ser};
    my $date = ( ref $info eq 'HASH' && defined $info->{revocationDate} )
             ? POSIX::strftime( '%Y-%m-%dT%H:%M:%SZ', gmtime( $info->{revocationDate} ) ) : '';
    my $reason = ( ref $info eq 'HASH' && defined $info->{crlReason} ) ? $info->{crlReason} : '';
    $csv .= join( ',', _csv_field($hx), _csv_field("$ser"), _csv_field($date), _csv_field($reason) ) . "\n";
  }
  stream_download( $query, 'crl-' . substr( $fp, 0, 16 ) . '.csv',
                   'text/csv; charset=utf-8', $csv );
  return 1;
}

# A config KEY whose VALUE is a secret that must never be shown (passwords, proxy
# auth). A *_FILE key names a path to a secret, not the secret itself, so it is
# shown.
sub _cfg_is_secret
{
  my $k = shift;
  return 0 if $k =~ /_FILE$/;
  return ( $k =~ /(?:PASSWD|PASSWORD|SECRET)/i ) ? 1 : 0;
}
# Redact a secret value to a presence flag.
sub _cfg_redact { my $v = shift; return ( defined $v && length $v ) ? '***' : ''; }
# Strip any user:pass@ userinfo from a proxy URL before display.
sub _cfg_mask_proxy
{
  my ( $k, $v ) = @_;
  return $v unless defined $v && $k eq 'PROXY' && length $v;
  $v =~ s{(://)[^/\@\s]*\@}{${1}***\@};          # user:pass@ -> ***@
  return $v;
}

# Format a list-type (%CFG_TYPE 'm') value for the viewer and the default
# snapshot. Most such lists are flat scalars, but @menu holds [label, url] pairs,
# so an element may itself be a reference. A bare join( ', ', @list ) would then
# print ARRAY(0x..); render a nested arrayref as "[label | url]" (and a hashref
# as "[k=v | ..]") so the structure is readable instead of a ref address.
sub _cfg_fmt_m
{
  my @list = @_;
  return join( ', ', map {
      my $e = $_;
        ref($e) eq 'ARRAY' ? '[' . join( ' | ', map { defined $_ ? $_ : '' } @$e ) . ']'
      : ref($e) eq 'HASH'  ? '[' . join( ' | ', map { "$_=" . ( defined $e->{$_} ? $e->{$_} : '' ) } sort keys %$e ) . ']'
      : ref($e)            ? ref($e)
      : defined($e)        ? $e
      :                      '';
  } @list );
}

# Read-only configuration viewer (?config), gated by $ALLOW_CONFIG_DISPLAY. Lists
# every whitelisted config variable with its current value, compiled-in default,
# type / allowed values and source (config vs default). Secrets are redacted and
# proxy userinfo stripped; nothing here changes any setting.
sub config_page
{
  my $query = shift;
  page_head( $query, no_store => 1 );
  print _tool_topnav( $query, 'config' );
  if ( !$ALLOW_CONFIG_DISPLAY )
  {
    print page_banner( 'info',
        'The configuration viewer is disabled. Set <code>ALLOW_CONFIG_DISPLAY = 1</code> in '
      . esc($CONFIG_FILE) . ' to enable it.' );
    page_foot($query);
    return;
  }
  my $pkg = __PACKAGE__;
  my %typedesc = ( s => 'string', i => 'integer', b => '0 | 1', m => 'list' );
  my $rows = '';
  {
    no strict 'refs';
    for my $k ( sort keys %CFG_TYPE )
    {
      my $t   = $CFG_TYPE{$k};
      my $var = $CFG_VARMAP{$k} || $k;
      my $cur = ( $t eq 'm' ) ? _cfg_fmt_m( @{"${pkg}::$var"} ) : ${"${pkg}::$var"};
      my $def = $CFG_DEFAULT{$k};
      $cur = '' unless defined $cur;
      $def = '' unless defined $def;
      my ( $curd, $defd ) = _cfg_is_secret($k)
          ? ( _cfg_redact($cur), _cfg_redact($def) )
          : ( _cfg_mask_proxy( $k, $cur ), _cfg_mask_proxy( $k, $def ) );
      my $src = ( "$cur" ne "$def" ) ? 'config' : 'default';
      my $cell = sub {
        my $s = shift;
        return ( defined $s && length $s )
            ? '<span class="v-mono">' . esc($s) . '</span>'
            : '<span class="cfg-empty">(empty)</span>';
      };
      $rows .= '<tr><td><span class="v-mono">' . esc($k) . '</span>'
             . '<br><span class="cfg-var">$' . esc($var) . '</span></td>'
             . '<td>' . $cell->($curd)
             . ( $src eq 'config' ? ' <span class="st-success">config</span>' : '' ) . '</td>'
             . '<td>' . $cell->($defd) . '</td>'
             . '<td>' . esc( $typedesc{$t} || $t ) . '</td></tr>' . "\n";
    }
  }
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">Configuration</h2>\n};
  print qq{<p>Read-only view of the effective configuration, loaded from <code>}
       . esc($CONFIG_FILE)
       . qq{</code> (and the image base config, if any). Secret values are redacted and }
       . qq{nothing here can be changed through the web interface.</p>\n};
  print qq{<table class="kv cfg-table">\n}
       . qq{<tr><th>Variable</th><th>Current value</th><th>Default</th><th>Allowed</th></tr>\n}
       . $rows
       . qq{</table>\n</div>\n};
  page_foot($query);
  return;
}

# Favicon as an inline data: URI (CSP img-src allows 'self' data:). The logo is
# tiny and self-contained, so embedding it avoids serving a separate asset - no
# css/decode_cer.svg request, and nothing to deploy or 404. decode_cer.svg stays
# in the package only as the logo master for the e-mail PNGs. Built once.
our $_FAVICON_LINK;
sub _favicon_link
{
  return $_FAVICON_LINK if defined $_FAVICON_LINK;
  my $svg = q{<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 50">}
          . q{<defs><linearGradient id="ctbLogo" x1="0" y1="0" x2="1" y2="1">}
          . q{<stop offset="0" stop-color="#2a6fc4"/><stop offset="1" stop-color="#164a8f"/>}
          . q{</linearGradient></defs>}
          . q{<rect x="1" y="1" width="48" height="48" rx="11" fill="url(#ctbLogo)"/>}
          . q{<path d="M18.5 24 V19 a6.5 6.5 0 0 1 13 0 V24" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round"/>}
          . q{<rect x="14" y="23" width="22" height="16" rx="3.5" fill="#fff"/>}
          . q{<path d="M20.3 31.6 l3 3 l6.2 -7" fill="none" stroke="#1a7f37" stroke-width="2.9" stroke-linecap="round" stroke-linejoin="round"/>}
          . q{</svg>};
  my $b64 = MIME::Base64::encode_base64( $svg, '' );
  return $_FAVICON_LINK =
      qq{<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,$b64">};
}

#------------------------------------------------------------------------------#
# page head                                                                    #
#------------------------------------------------------------------------------#
sub page_head
{
  my ( $query, %opt ) = @_;
  # Fresh per-request CSP nonce. The only inline <script> blocks are mermaid's
  # bootstrap (emitted by render_chain), which carry this nonce; everything else
  # is served from $URL_BASE. Reset each request so it is never reused.
  $CSP_NONCE = conv_rand_token(16);
  
  # Fail closed: without a CSPRNG the nonce (and every download token) would be
  # guessable, so refuse the request rather than serve a weakened page.
  die "decode_cer: no secure randomness available (Crypt::PRNG and /dev/urandom "
    . "both failed); refusing to serve.\n" unless defined $CSP_NONCE;
  $CONTROLS_SHOWN        = 0;
  $POST_CONTROLS_CONTENT = 0;
  %AIA_FETCHED           = ();           # per-request AIA-fetch provenance
  $AIA_FETCH_COUNT       = 0;            # S4: per-request AIA fetch counter
  $REQ_DEADLINE          = ( $REQ_BUDGET && $REQ_BUDGET > 0 ) ? _now() + $REQ_BUDGET : 0;   # S4 budget
  # S4: AIA chasing fetches caIssuers URLs from the certificate, so it is gated
  # on a same-origin POST like the CRL/OCSP fetches ($REQ_WRITE_OK).
  $AIA_WANTED = ( $ENABLE_AIA_FETCH && $REQ_WRITE_OK && $query && $query->param('p_aia') ) ? 1 : 0;
  
  # Defense-in-depth response headers (all certificate-derived text is already
  # HTML-escaped; these harden against sniffing, clickjacking and referrer leak).
  # The CSP caps the blast radius of any future DOM/template-injection bug:
  # scripts run only from 'self' or with this request's nonce. 'unsafe-inline'
  # remains for style only (a couple of inline style="" attributes).
  my $csp = "default-src 'self'; "
          . "script-src 'self' 'nonce-$CSP_NONCE'; "
          . "style-src 'self' 'unsafe-inline'; "
          . "img-src 'self' data:; "
          . "connect-src 'self'; "
          . "object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
  my @hdr = (
      -charset                 => 'UTF-8',
      -X_Content_Type_Options  => 'nosniff',
      -X_Frame_Options         => 'SAMEORIGIN',
      -Referrer_Policy         => 'no-referrer',
      -Content_Security_Policy  => $csp,
  );
  push @hdr, ( '-Cache-Control' => 'no-store', -Pragma => 'no-cache' )
      if $opt{no_store};
  push @hdr, ( '-Strict_Transport_Security' => $HSTS )
      if length $HSTS && is_https($query);          # HTTPS-only (F2)
  print $query->header(@hdr);
  
  # Emit plain HTML (not XHTML) and a standards-mode HTML5 doctype. CGI.pm's
  # start_html always wraps the doctype as PUBLIC "...", so capture its output
  # and rewrite the DOCTYPE to <!DOCTYPE html>, which puts browsers in full
  # standards mode (otherwise Firefox reports "Almost Standards Mode").
  { no warnings 'once'; $CGI::XHTML = 0; }
  my $top = $query->start_html(
    -title    => 'Certificate Toolbox',
    -encoding => 'UTF-8',
    -meta     => { 'viewport' => 'width=device-width, initial-scale=1' },
    -style    => { -src => url_join( $URL_BASE, $CSS_BASE, 'decode_cer.css' )
                          . '?v=' . asset_ver( $CSS_BASE, 'decode_cer.css' ) },
    -head     => _favicon_link()        # inline data: URI - no separate asset
               . font_face_html(),      # local IBM Plex @font-face from FONTS_BASE
  );
  $top =~ s{<!DOCTYPE[^>]*>}{<!DOCTYPE html>}i;
  print $top;

  # build the top-right menu: an optional "Help" link (left-most), then the
  # @menu entries (max 5). A "|" separator sits between Help and the menu,
  # but only when both are present. The whole nav is omitted if it is empty.
  my @items = grep { ref $_ eq 'ARRAY' && defined $_->[0] && defined $_->[1] } @menu;
  @items = @items[ 0 .. 4 ] if @items > 5;

  my @links;
  # Show Help whenever a help location exists. Decoupled from $URL_BASE so the
  # link still appears under the default vhost-root layout ($URL_BASE=''); set
  # BOTH $HELP_BASE and $URL_BASE to '' to omit it.
  push @links, qq{<a href="} . esc( url_join( $URL_BASE, $HELP_BASE, 'README.html' ) )
      . qq{" target="_blank" rel="noopener">Help</a>}
      if length( $HELP_BASE // '' ) || length( $URL_BASE // '' );
  my $have_help = @links ? 1 : 0;
  push @links, qq{<span class="menu-sep">|</span>} if $have_help && @items;
  push @links, qq{<a href="} . esc( $_->[1] ) . qq{">} . esc( $_->[0] ) . qq{</a>}
      for @items;

  my $nav = '';
  if (@links)
  {
    $nav = qq{  <nav class="menu">\n}
         . join( '', map { "    $_\n" } @links )
         . qq{  </nav>\n};
  }

  # Spinner overlay, emitted BEFORE <main> so it is already in the DOM while the
  # slow part of a results page (chain completion + trust / CRL / OCSP) is still
  # streaming in after the leaf. On a POST (a results page) it is shown from the
  # first paint and hidden only on DOMContentLoaded - i.e. once the whole
  # document, including the delayed chain / trust section, has been parsed - so
  # it stays visible for the full load instead of vanishing when the leaf shows.
  # On the initial GET form it starts hidden; the submit handler shows it.
  my $is_post = 0;
  eval { $is_post = ( uc( $query->request_method || '' ) eq 'POST' ) ? 1 : 0; 1 };
  my $spin_cls    = $is_post ? 'spinner-overlay on' : 'spinner-overlay';
  my $spin_hidden = $is_post ? 'false' : 'true';
  my $spinner =
      qq{<div class="$spin_cls" id="decode-spinner" role="status" aria-live="polite" aria-hidden="$spin_hidden">\n}
    . qq{  <div class="spinner-box"><div class="spinner"></div>\n}
    . qq{    <div class="spinner-text">Decoding&hellip;</div>\n}
    . qq{    <div class="spinner-sub">Revocation and issuer lookups (CRL / OCSP / AIA) query the network}
    . ( proxy_active() ? ' through the proxy' : '' )
    . qq{ and may take a moment.</div>\n}
    . qq{    <div class="spinner-sub">The first download of a large CRL (e.g. Sectigo) can take several minutes; it is then cached, so later checks are fast.</div>\n}
    . qq{  </div>\n}
    . qq{</div>\n};
  if ($is_post)
  {
    $spinner .= <<"SPINJS";
<script nonce="$CSP_NONCE">
document.addEventListener('DOMContentLoaded', function () {
  var o = document.getElementById('decode-spinner');
  if (o) { o.classList.remove('on'); o.setAttribute('aria-hidden', 'true'); }
});
</script>
SPINJS
  }

  my $about = about_modal_html();
  print <<"HDR";
<header class="app-titlebar">
  <div class="app-titlebar-brand" id="app-about-open" role="button" tabindex="0" aria-haspopup="dialog" title="About Certificate Toolbox">
    <svg class="app-logo" width="34" height="34" viewBox="0 0 50 50" role="img" aria-label="Certificate Toolbox">
      <defs><linearGradient id="ctbLogo" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0" stop-color="#2a6fc4"/><stop offset="1" stop-color="#164a8f"/>
      </linearGradient></defs>
      <rect x="1" y="1" width="48" height="48" rx="11" fill="url(#ctbLogo)"/>
      <path d="M18.5 24 V19 a6.5 6.5 0 0 1 13 0 V24" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round"/>
      <rect x="14" y="23" width="22" height="16" rx="3.5" fill="#fff"/>
      <path d="M20.3 31.6 l3 3 l6.2 -7" fill="none" stroke="#1a7f37" stroke-width="2.9" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <span class="app-name">Certificate Toolbox</span>
  </div>
  <div class="app-ttl" id="dl-ttl" hidden aria-live="off">Download&nbsp;TTL:&nbsp;<span class="app-ttl-clock" id="dl-ttl-clock">--:--</span></div>
$nav</header>
$about$spinner<main>
HDR
}

# Reveal and run the centered "Download TTL: hh:mm:ss" countdown in the title
# bar. Emitted only by the panels that hold a server-side conversion bundle (a
# cached private key that the reaper really deletes after $CONV_BUNDLE_TTL), so
# the clock reflects how long the download links stay valid. The page is
# rendered in the same request that stored the bundle, so the remaining time is
# the full TTL. At zero it switches to "expired" (the links then land on the
# styled "Download session expired" page).
# Human-readable form of $CONV_BUNDLE_TTL for a notice ("10 minutes",
# "1 minute", "90 seconds"). Whole minutes collapse to minutes; otherwise
# seconds, so a non-default TTL still reads naturally.
sub _conv_ttl_human
{
  my $s = int($CONV_BUNDLE_TTL);
  if ( $s >= 60 && $s % 60 == 0 )
  {
    my $m = $s / 60;
    return $m == 1 ? "1 minute" : "$m minutes";
  }
  return $s == 1 ? "1 second" : "$s seconds";
}

sub ttl_countdown_html
{
  my $sec = int($CONV_BUNDLE_TTL);
  return <<"TTLJS";
<script nonce="$CSP_NONCE">
(function(){
  var box = document.getElementById('dl-ttl');
  var clk = document.getElementById('dl-ttl-clock');
  if (!box || !clk) return;
  var sec = $sec;
  box.hidden = false;
  function p(n){ return (n < 10 ? '0' : '') + n; }
  function fmt(s){ if (s < 0) s = 0;
    var h = Math.floor(s/3600), m = Math.floor((s%3600)/60), x = s%60;
    return (h > 0 ? p(h) + ':' : '') + p(m) + ':' + p(x); }
  var iv;
  function tick(){
    clk.textContent = fmt(sec);
    if (sec <= 0){ box.classList.add('ttl-expired'); clk.textContent = 'expired';
                   clearInterval(iv); return; }
    sec--;
  }
  tick();
  iv = setInterval(tick, 1000);
})();
</script>
TTLJS
}

# The page footer:
#   "decode_cer vX.Y.Z | openssl vX.Y.Z".
# The tool version ($VERSION) comes first and is always shown. The openssl
# segment follows only when the openssl binary is present and its version was
# detected; otherwise it is omitted. (Contact details and the licence now live in
# the About dialog, reached from the title-bar logo.)
sub footer_html
{
  my $sep   = qq{<span class="foot-sep">&#124;</span>};
  my $osver = $HAVE_OPENSSL ? openssl_cap('version') : '';

  my $toolbit = qq{<span class="foot-app">decode_cer v} . esc($VERSION) . qq{</span>};
  my $osslbit = length $osver
      ? $sep . qq{<span class="foot-ossl">openssl v} . esc($osver) . qq{</span>}
      : '';
  return qq{<footer class="app-footer">\n}
       . qq{  <div>$toolbit$osslbit</div>\n}
       . qq{</footer>\n};
}

# Server runtime mode, for the About dialog. Only two modes are supported:
# mod_perl (with its version when the server exposes it) and plain CGI. Detected
# from the environment the web server sets - MOD_PERL or a "...-Perl"
# GATEWAY_INTERFACE marks mod_perl; anything else is reported as plain CGI.
sub _run_mode
{
  if ( exists $ENV{MOD_PERL} || ( $ENV{GATEWAY_INTERFACE} // '' ) =~ /perl/i )
  {
    my $v = ( $ENV{MOD_PERL} // '' ) =~ m{mod_perl/(\S+)} ? " $1" : '';
    return "mod_perl$v";
  }
  return 'plain CGI';
}

# Deployment environment, for the About dialog: whether the tool runs inside a
# container or directly on the host. Podman drops /run/.containerenv and Docker
# drops /.dockerenv inside every container; neither exists on a native (e.g. AIX)
# install. $DECODE_CER_IN_CONTAINER, if set, overrides the probe (the container
# image can export it for certainty).
sub _deploy_env
{
  my $f = $ENV{DECODE_CER_IN_CONTAINER};
  return 'Native'            if defined $f && $f =~ /^(?:0|no|false|)$/i;
  return 'Container (Podman)' if -e '/run/.containerenv';
  return 'Container (Docker)' if -e '/.dockerenv';
  return 'Container'         if defined $f && $f =~ /^(?:1|yes|true)$/i;
  return 'Native';
}

# True when the read-only / permission probe (?rwprobe=1) is enabled: the
# ALLOW_RWPROBE config var (works natively and in a container) OR the legacy
# DECODE_CER_RWPROBE env the container image sets. The request still needs the
# ?rwprobe=1 parameter to actually render it. Used by the dispatch gate and by the
# About-dialog link.
sub _rwprobe_enabled
{
  return 1 if $ALLOW_RWPROBE;
  return 1 if $ENV{DECODE_CER_RWPROBE} && $ENV{DECODE_CER_RWPROBE} ne '0';
  return 0;
}

# The About dialog: reached by clicking the title-bar logo (or pressing
# Enter/Space on it). Shows the tool version, the OpenSSL version, the server run
# mode and the copyright, plus the GPLv3 licence note. Styled like the page's
# other cards; closes on OK, the x, Esc, or a backdrop click (Enter activates the
# focused control, so the optional config link stays keyboard-followable). The
# inline script carries the per-request CSP nonce so it passes the strict policy.
sub about_modal_html
{
  my $ver    = esc($VERSION);
  my $osver  = $HAVE_OPENSSL ? openssl_cap('version') : '';
  my $osdisp = length $osver ? 'OpenSSL ' . esc($osver) : 'not available';
  my $mode   = esc( _run_mode() );
  my $env    = esc( _deploy_env() );
  my $cr     = esc('Copyright (C) 2021-2026 by Rainer Tammer');
  # Link to the read-only config viewer, but only when it is enabled in the
  # config (ALLOW_CONFIG_DISPLAY). Hidden otherwise, so the dialog never hints at
  # a viewer that would just return the "disabled" notice.
  my $cfgrow = '';
  if ($ALLOW_CONFIG_DISPLAY)
  {
    my $curl = '/cgi-bin/' . esc($ProgName) . '?config';
    $cfgrow = qq{      <tr><th>Configuration</th><td><a href="$curl">View all settings</a></td></tr>\n};
  }
  # Link to the permission / RO-FS probe, under the SAME gate the ?rwprobe=1 page
  # uses (ALLOW_RWPROBE, or DECODE_CER_RWPROBE in a container); the request param is
  # added by the link. Hidden when the probe is off.
  my $rwrow = '';
  if ( _rwprobe_enabled() )
  {
    my $rurl = '/cgi-bin/' . esc($ProgName) . '?rwprobe=1';
    $rwrow = qq{      <tr><th>File-system probe</th><td><a href="$rurl">Check RO/RW paths</a></td></tr>\n};
  }
  return <<"ABOUT";
<div id="app-about" class="app-modal" role="dialog" aria-modal="true" aria-labelledby="app-about-title">
  <div class="app-modal-box app-about-box">
    <button type="button" id="app-about-x" class="app-about-close" aria-label="Close">&#215;</button>
    <h2 id="app-about-title" class="app-about-title">About Certificate Toolbox</h2>
    <p class="app-about-lead">A web front-end to decode and check X.509 certificates, CSRs, keys and live TLS servers.</p>
    <table class="app-about-table">
      <tr><th>Version</th><td>decode_cer v$ver</td></tr>
      <tr><th>OpenSSL</th><td>$osdisp</td></tr>
      <tr><th>Run mode</th><td>$mode</td></tr>
      <tr><th>Environment</th><td>$env</td></tr>
$cfgrow$rwrow      <tr><th>Copyright</th><td>$cr</td></tr>
    </table>
    <p class="app-about-license">Licensed under the GNU General Public License,
       version 3 or (at your option) any later version (GPLv3+).</p>
    <div class="app-about-actions">
      <button type="button" id="app-about-ok" class="btn">OK</button>
    </div>
  </div>
</div>
<script nonce="$CSP_NONCE">
(function () {
  var ov = document.getElementById('app-about');
  if (!ov) return;
  var okBtn  = document.getElementById('app-about-ok');
  var xBtn   = document.getElementById('app-about-x');
  var opener = document.getElementById('app-about-open');
  var lastFocus = null;
  function close() {
    ov.classList.remove('on');
    document.removeEventListener('keydown', onKey, true);
    if (lastFocus && lastFocus.focus) { try { lastFocus.focus(); } catch (e) {} }
  }
  function onKey(e) {
    if (!ov.classList.contains('on')) return;
    // Esc closes from anywhere. Enter is left to the focused control so the
    // config link (when shown) can be followed by keyboard; the OK button has
    // focus on open, so Enter still closes in the common case via its own click.
    if (e.key === 'Escape') { e.preventDefault(); close(); }
  }
  function open(e) {
    if (e) e.preventDefault();
    lastFocus = document.activeElement;
    ov.classList.add('on');
    document.addEventListener('keydown', onKey, true);
    if (okBtn && okBtn.focus) { try { okBtn.focus(); } catch (e2) {} }
  }
  if (okBtn) okBtn.addEventListener('click', close);
  if (xBtn)  xBtn.addEventListener('click', close);
  ov.addEventListener('click', function (e) { if (e.target === ov) close(); });
  if (opener) {
    opener.addEventListener('click', open);
    opener.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') open(e);
    });
  }
  })();
(function () {
  // Per-certificate "Structure" dialogs. One delegated handler covers every
  // certificate box (no per-box wiring) and is order-independent: it resolves
  // the target overlay at click time, so the dialogs may appear anywhere below.
  var open = [];
  function closeAll() {
    for (var i = 0; i < open.length; i++) open[i].classList.remove('on');
    open = [];
  }
  document.addEventListener('click', function (e) {
    var t = e.target;
    if (!t || !t.closest) return;
    var opener = t.closest('[data-struct-open]');
    if (opener) {
      e.preventDefault();
      var m = document.getElementById(opener.getAttribute('data-struct-open'));
      if (m) { m.classList.add('on'); if (open.indexOf(m) < 0) open.push(m); }
      return;
    }
    if (t.closest('.struct-close')) { closeAll(); return; }
    if (t.classList && t.classList.contains('struct-modal')) { closeAll(); }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && open.length) { e.preventDefault(); closeAll(); }
  }, true);
  })();
</script>
ABOUT
}

sub page_foot
{
  my ( $query, %opt ) = @_;
  # A "New query" button at the very bottom of a results/error page, so the user
  # can start over without scrolling back up (the top menu and chain controls
  # also offer one). Suppressed on the empty form page, where it would be noise,
  # and when the chain controls already showed a "New query" with nothing
  # rendered after it (a lone CRL / CSR / key) - there it would be a redundant
  # neighbour.
  my $foot_newquery = $opt{new_query}
      && !( $CONTROLS_SHOWN && !$POST_CONTROLS_CONTENT );
  if ($foot_newquery)
  {
    # "New query" reopens the current tool's blank form; "Tools" returns to the
    # tile picker. The tool is inferred from the action param that built this page.
    my $cur = _current_tool($query);
    print qq{<div class="action-row action-row-foot">}
        . qq{<a class="btn" href="} . _tool_url($cur) . qq{">New query</a>}
        . qq{<a class="btn btn-tools" href="} . _tool_url('') . qq{">&#8592; Tools</a>}
        . qq{</div>\n};
  }
  # The spinner overlay is emitted early (in page_head), so it is already present
  # while a results page streams; nothing to emit here but the closing </main>.
  print "</main>\n";
  print footer_html();
  # Floating Top / Bottom jump buttons, shown on every page (the initial form as
  # well as results/error pages). Pinned bottom-right; smooth-scroll via a
  # nonce'd script so it passes the page's strict CSP. No URL hash change, and it
  # degrades to nothing if JS is off. On a page too short to scroll the buttons
  # are harmless (clicking does nothing).
  print <<"NAV";
<div class="page-nav">
  <button type="button" class="btn btn-small" id="page-nav-top" title="Jump to top">&#9650; Top</button>
  <button type="button" class="btn btn-small" id="page-nav-bottom" title="Jump to bottom">&#9660; Bottom</button>
</div>
<script nonce="$CSP_NONCE">
NAV
  print <<'NAVJS';
(function () {
  var t = document.getElementById('page-nav-top');
  var b = document.getElementById('page-nav-bottom');
  function to(y) {
    try { window.scrollTo({ top: y, behavior: 'smooth' }); }
    catch (e) { window.scrollTo(0, y); }   /* older browsers: no smooth option */
  }
  if (t) t.addEventListener('click', function () { to(0); });
  if (b) b.addEventListener('click', function () {
    var h = document.documentElement.scrollHeight || document.body.scrollHeight;
    to(h);
  });
})();
</script>
NAVJS
  # Client-side upload-size guard: as files are chosen, and before any upload
  # form is submitted, sum the selected files and block a request that would
  # exceed $MAX_POST, with an inline message - so an oversize upload is never
  # sent and the user never lands on Apache's bare "413 Request Entity Too Large"
  # page. Runs in the capture phase so a rejected submit also suppresses the
  # spinner/password handler below. Belt-and-braces: the server still enforces
  # the cap (CGI's cgi_error path), this just makes the common case graceful.
  {
    my $maxb = _upload_max_bytes();
    my $lab  = _upload_max_label();
    print qq{<script nonce="$CSP_NONCE">\n};
    print <<"UJS_HEAD";
(function(){
  var MAX = $maxb, LBL = "$lab";
UJS_HEAD
    print <<'UJS';
  function human(b){ var m=b/1048576; return (m>=10?m.toFixed(0):m.toFixed(1))+' MiB'; }
  function totalFor(form){
    var t=0, ins=form.querySelectorAll('input[type=file]'), i, j, fs;
    for(i=0;i<ins.length;i++){ fs=ins[i].files; if(fs){ for(j=0;j<fs.length;j++) t+=fs[j].size; } }
    return t;
  }
  function box(form){
    var m=form.querySelector('.upload-size-error');
    if(!m){
      m=document.createElement('div'); m.className='upload-size-error'; m.setAttribute('role','alert');
      var fi=form.querySelector('input[type=file]');
      if(fi&&fi.parentNode){ fi.parentNode.insertBefore(m, fi.nextSibling); } else { form.appendChild(m); }
    }
    return m;
  }
  function ok(form){
    if(!form || !form.querySelector || !form.querySelector('input[type=file]')) return true;
    var t=totalFor(form), m=box(form);
    if(t>MAX){
      m.textContent='That file is too large ('+human(t)+'). The maximum upload size is '+LBL+'. Choose a smaller file, or decode it from a PEM paste.';
      m.hidden=false;
      return false;
    }
    m.textContent=''; m.hidden=true; return true;
  }
  document.addEventListener('change', function(e){
    var el=e.target; if(el && el.type==='file' && el.form) ok(el.form);
  }, true);
  document.addEventListener('submit', function(e){
    if(!ok(e.target)){ e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);
})();
</script>
UJS
  }
  # Remember the option checkboxes (p_*) across visits, client-side only -
  # localStorage, never a cookie, never sent to the server. A stored value only
  # exists once the user has toggled a box, so server-side defaults (e.g. Validate
  # trust on) are left untouched until then. Disabled boxes are skipped.
  if ($PERSIST_FORM_STATE)
  {
    print qq{<script nonce="$CSP_NONCE">\n};
    print <<'FPJS';
(function(){
  if(!window.localStorage) return;
  function persistable(el){ return el && el.type==='checkbox' && el.name && el.name.indexOf('p_')===0 && !el.disabled; }
  function key(el){ return 'decode_cer:opt:'+el.name; }
  var boxes=document.querySelectorAll('input[type=checkbox]'), i, el, v;
  for(i=0;i<boxes.length;i++){
    el=boxes[i]; if(!persistable(el)) continue;
    try{ v=localStorage.getItem(key(el)); if(v==='1') el.checked=true; else if(v==='0') el.checked=false; }catch(e){}
  }
  document.addEventListener('change', function(e){
    var t=e.target; if(!persistable(t)) return;
    try{ localStorage.setItem(key(t), t.checked?'1':'0'); }catch(e){}
  }, true);
})();
</script>
FPJS
  }
  # Submit handling, by form type:
  #  * Conversion / download form (has cv_token, stays on the page and streams a
  #    file): validate the password for the clicked action inline so a bad value
  #    no longer replaces the whole results page with a plain-text error. Its
  #    password fields are NOT neutralised, so repeated downloads keep working.
  #  * Decode / PFX forms (navigate to a new page): move password values into
  #    hidden fields so the browser does not offer to save them, remember the
  #    original field name, and show the spinner. The pageshow handler restores
  #    the fields and hides the spinner on a bfcache (back-button) restore.
  print qq{<script nonce="$CSP_NONCE">\n};
  print <<'PWJS';
(function(){
  document.addEventListener('submit', function(ev){
    var form = ev.target;
    if (!form || !form.querySelectorAll) return;

    /* conversion / download form: validate inline, keep fields usable */
    if (form.querySelector('[name="cv_token"]')){
      var btn = ev.submitter || document.activeElement;
      var act = (btn && btn.name === 'dl') ? btn.value : '';
      var errEl = form.querySelector('.conv-invalid');
      var fail = function(msg){
        if (errEl){ errEl.textContent = msg; errEl.classList.add('on'); }
        if (btn && btn.focus) btn.focus();
        ev.preventDefault();
      };
      if (errEl) errEl.classList.remove('on');
      if (act === 'jks' || act === 'jks_root'){
        var jp = form.querySelector('[name="out_jkspass"]');
        if (!jp || jp.value.length < 6){
          fail('The Java KeyStore password must be at least 6 characters.');
          return;
        }
      }
      /* an encrypted private key needs a password: catch it inline (the server
         enforces it too) so the user stays on the page instead of navigating to
         a "Password required" result. */
      if (act === 'key_enc' || act === 'key_der_enc'){
        var kp = form.querySelector(act === 'key_enc'
                   ? '[name="out_keypass"]' : '[name="out_derpass"]');
        if (!kp || kp.value.length < 1){
          fail('Enter a password for the encrypted private key.');
          return;
        }
      }
      return;
    }

    /* decode / PFX / JKS forms navigate away: suppress the save prompt + spinner */
    if (form.querySelector('[name="p_cert"], [name="p_pfx"], [name="p_jks"]')){
      var pw = form.querySelectorAll('input.pw-input');
      for (var i = 0; i < pw.length; i++){
        var p = pw[i];
        if (p.disabled || !p.name) continue;
        var h = document.createElement('input');
        h.type = 'hidden'; h.name = p.name; h.value = p.value; h.className = 'pw-mirror';
        form.appendChild(h);
        p.setAttribute('data-pwname', p.name);
        p.removeAttribute('name'); p.value = ''; p.disabled = true;
      }
      var ov = document.getElementById('decode-spinner');
      if (ov){
        var std = ov.querySelector('.spinner-text');
        if (std) std.textContent = 'Decoding…';
        ov.classList.add('on'); ov.setAttribute('aria-hidden', 'false');
      }
    }

    /* online certificate check (field p_host): the TLS fetch + trust/revocation
       checks take a few seconds and the form navigates away, so show the spinner
       at once - otherwise the button press has no feedback until the result page
       arrives. */
    if (form.querySelector('[name="p_host"]')){
      var ovo = document.getElementById('decode-spinner');
      if (ovo){
        var sto = ovo.querySelector('.spinner-text');
        if (sto) sto.textContent = 'Fetching certificate…';
        ovo.classList.add('on'); ovo.setAttribute('aria-hidden', 'false');
      }
    }

    /* SSH key generation / conversion navigate away; RSA-4096 keygen can take
       several seconds, so show the spinner at once with a fitting message. */
    if (form.querySelector('[name="p_sshkey_gen"], [name="p_sshkey_conv"], [name="p_sshkey_decode"]')){
      var msg = form.querySelector('[name="p_sshkey_gen"]') ? 'Generating private key…'
              : form.querySelector('[name="p_sshkey_decode"]') ? 'Decoding key…'
              : 'Converting key…';
      var ovs = document.getElementById('decode-spinner');
      if (ovs){
        var sts = ovs.querySelector('.spinner-text');
        if (sts) sts.textContent = msg;
        ovs.classList.add('on'); ovs.setAttribute('aria-hidden', 'false');
      }
    }
  }, true);

  /* restore the form + hide the spinner on a bfcache (back-button) restore */
  window.addEventListener('pageshow', function(){
    var ov = document.getElementById('decode-spinner');
    if (ov){ ov.classList.remove('on'); ov.setAttribute('aria-hidden', 'true'); }
    var mirrors = document.querySelectorAll('input.pw-mirror');
    for (var i = 0; i < mirrors.length; i++){
      if (mirrors[i].parentNode) mirrors[i].parentNode.removeChild(mirrors[i]);
    }
    var stale = document.querySelectorAll('input[data-pwname]');
    for (var j = 0; j < stale.length; j++){
      var s = stale[j];
      s.disabled = false;
      s.setAttribute('name', s.getAttribute('data-pwname'));
      s.removeAttribute('data-pwname');
    }
  });

  /* copy-to-clipboard: delegated handler for any .copy-btn. Copies the literal
     data-copy value, or the innerText of data-copy-target's element. */
  document.addEventListener('click', function(ev){
    var b = ev.target.closest ? ev.target.closest('.copy-btn') : null;
    if (!b) return;
    var text = b.getAttribute('data-copy');
    if (text === null){
      var id = b.getAttribute('data-copy-target');
      var el = id ? document.getElementById(id) : null;
      text = el ? (el.innerText || el.textContent || '') : '';
    }
    var flash = function(){
      if (b.classList.contains('copied')) return;
      b.classList.add('copied');
      setTimeout(function(){ b.classList.remove('copied'); }, 1000);
    };
    if (navigator.clipboard && navigator.clipboard.writeText){
      navigator.clipboard.writeText(text).then(flash, function(){});
    } else {
      try {
        var ta = document.createElement('textarea');
        ta.value = text; ta.setAttribute('readonly','');
        ta.style.position = 'absolute'; ta.style.left = '-9999px';
        document.body.appendChild(ta); ta.select();
        document.execCommand('copy'); document.body.removeChild(ta); flash();
      } catch(e){}
    }
  }, false);

  /* An info (i) icon inside a checkbox label must NOT toggle the checkbox when
     clicked - preventing the label's default activation does that. */
  var tips = document.querySelectorAll('label.checkbox-label .info-tip');
  for (var ti = 0; ti < tips.length; ti++){
    tips[ti].addEventListener('mousedown', function(e){ e.preventDefault(); });
    tips[ti].addEventListener('click', function(e){ e.preventDefault(); e.stopPropagation(); });
  }

  /* Reveal-while-pressed eye button on every password field: the value is shown
     only as long as the button is held (mouse or keyboard), then re-masked. */
  var EYE = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>';
  var pws = document.querySelectorAll('input[type="password"]');
  for (var pi = 0; pi < pws.length; pi++){ deAutofill(pws[pi]); addReveal(pws[pi]); }
  /* Safety net for a browser that autofills asynchronously after this script:
     once everything has loaded, blank any field the user has not yet touched
     (still read-only). A field the user focused is no longer read-only and is
     left alone. Covers Firefox, Chrome and Edge. */
  window.addEventListener('load', function(){
    for (var j = 0; j < pws.length; j++){
      if (pws[j].hasAttribute('readonly')){ try { pws[j].value = ''; } catch(e){} }
    }
  });
  /* Stop the browser's own password autofill, which ignores autocomplete="off"
     and the manager-ignore hints (that yellow pre-filled box). Discard anything
     already filled and keep the field read-only until the user focuses it:
     browsers skip autofill on a read-only field, so the box stays empty until
     the user types. */
  function deAutofill(inp){
    try { inp.value = ''; } catch(e){}
    inp.setAttribute('readonly', '');
    var unlock = function(){ inp.removeAttribute('readonly'); };
    inp.addEventListener('focus', unlock);
    inp.addEventListener('pointerdown', unlock);
    inp.addEventListener('touchstart', unlock, { passive: true });
  }
  function addReveal(inp){
    if (inp.getAttribute('data-pw-reveal') || !inp.parentNode) return;
    inp.setAttribute('data-pw-reveal', '1');
    var wrap = document.createElement('span');
    wrap.className = 'pw-wrap';
    inp.parentNode.insertBefore(wrap, inp);
    wrap.appendChild(inp);
    var btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'pw-reveal'; btn.tabIndex = -1;
    btn.setAttribute('aria-label', 'Show password while pressed');
    btn.innerHTML = EYE;
    wrap.appendChild(btn);
    var show = function(e){ if (e) e.preventDefault(); if (!inp.disabled) inp.type = 'text'; };
    var hide = function(){ inp.type = 'password'; };
    btn.addEventListener('mousedown', show);
    btn.addEventListener('touchstart', show, { passive: false });
    var evs = ['mouseup', 'mouseleave', 'touchend', 'touchcancel', 'blur'];
    for (var e = 0; e < evs.length; e++){ btn.addEventListener(evs[e], hide); }
    btn.addEventListener('keydown', function(ev){ if (ev.key === ' ' || ev.key === 'Enter'){ ev.preventDefault(); show(); } });
    btn.addEventListener('keyup',   function(ev){ if (ev.key === ' ' || ev.key === 'Enter'){ hide(); } });
  }

  /* Faster tooltips: the native `title` bubble only appears after ~500ms and
     that delay is not adjustable. Move the text to our own bubble and show it
     ~30% sooner (350ms). The accessible name stays on aria-label, so dropping
     `title` loses nothing for screen readers. */
  var TIP_DELAY = 350;
  var tipEl = null, tipTimer = null, tipCur = null;
  function tipEnsure(){
    if (tipEl) return tipEl;
    tipEl = document.createElement('div');
    tipEl.className = 'app-tip';
    tipEl.setAttribute('role', 'tooltip');
    tipEl.style.display = 'none';
    document.body.appendChild(tipEl);
    return tipEl;
  }
  function tipPlace(el){
    var t = tipEnsure();
    t.textContent = el.getAttribute('data-tip') || '';
    t.style.display = 'block';
    var r = el.getBoundingClientRect();
    var sx = window.pageXOffset, sy = window.pageYOffset;
    var left = sx + r.left + r.width / 2 - t.offsetWidth / 2;
    var top  = sy + r.bottom + 6;
    var minL = sx + 4;
    var maxL = sx + document.documentElement.clientWidth - t.offsetWidth - 4;
    if (left < minL) left = minL;
    if (left > maxL) left = maxL;
    t.style.left = left + 'px';
    t.style.top  = top + 'px';
  }
  function tipHide(){
    if (tipTimer){ clearTimeout(tipTimer); tipTimer = null; }
    if (tipEl) tipEl.style.display = 'none';
    tipCur = null;
  }
  function tipArm(el){
    tipHide(); tipCur = el;
    tipTimer = setTimeout(function(){ if (tipCur === el) tipPlace(el); }, TIP_DELAY);
  }
  var tipped = document.querySelectorAll('.info-tip[title]');
  for (var tp = 0; tp < tipped.length; tp++){
    var te = tipped[tp];
    te.setAttribute('data-tip', te.getAttribute('title'));
    te.removeAttribute('title');
    te.addEventListener('mouseenter', function(e){ tipArm(e.currentTarget); });
    te.addEventListener('mouseleave', tipHide);
    te.addEventListener('focus',      function(e){ tipArm(e.currentTarget); });
    te.addEventListener('blur',        tipHide);
    te.addEventListener('click',       tipHide);
  }
  window.addEventListener('scroll', tipHide, true);
})();
</script>
PWJS
  print $query->end_html;
}

#------------------------------------------------------------------------------#
# helper: the CRL + proxy option checkboxes shared by the PEM and PFX          #
#         forms. The proxy checkbox defaults to the configured                 #
#         $enable_proxy (checked when the proxy is the configured              #
#         default); the proxy is only ever used to fetch CRLs.                 #
#------------------------------------------------------------------------------#

#------------------------------------------------------------------------------#
# helper: the "Validate trust" checkbox (default on). When ticked, the results #
# page validates each leaf against EVERY available trust store and shows a     #
# table of verdicts (see trust_section). Rendered only when trust verification #
# is possible (CryptX present AND at least one store primed). The hidden       #
# p_trustseen field lets an un-ticked box read as "off" on submit.             #
#------------------------------------------------------------------------------#

#------------------------------------------------------------------------------#
# Landing tiles + server-side tool selection (?tool=<id>).  Each tool's entry  #
# form is a sub below; _tool_defs lists them with the availability guards that #
# used to wrap the single stacked page, so only the tools a deployment actually#
# has get a tile / are reachable.                                              #
#------------------------------------------------------------------------------#
sub _form_decode { my $query = shift;
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">PEM/DER</h2>\n};
  print qq{<p class="form-intro">Paste one or more X.509 certificates, PKCS#10 }
      . qq{certificate signing requests, CRLs or private keys (RSA / EC / DSA) }
      . qq{below &ndash; or select one or more files (PEM, DER or PKCS#7) &ndash; and press }
      . qq{<strong>Decode</strong>. Uploaded files and pasted text are combined; }
      . qq{each block is decoded separately and any text outside the BEGIN/END }
      . qq{markers is ignored. Private keys are only processed over HTTPS and }
      . qq{only their public parameters are shown.</p>\n};
  print $query->start_multipart_form( -method => 'POST' );
  print qq{<div class="cer-form">\n};
  print qq{<label for="p_cert">PEM input &ndash; certificates, CSRs, CRLs or private keys:</label>\n};
  print $query->textarea(
      -name    => 'p_cert',
      -id      => 'p_cert',
      -rows    => 16,
      -columns => 80,
      -class   => 'cer-input',
      -default => '',
      -placeholder =>
          "-----BEGIN CERTIFICATE-----\n"
        . "MIIE...paste one or more PEM blocks here...\n"
        . "-----END CERTIFICATE-----\n\n"
        . "Certificates, PKCS#10 CSRs, CRLs and RSA/EC/DSA private keys are all accepted.\n"
        . "Text outside the BEGIN/END markers is ignored.",
  );
  print qq{<div class="file-row"><label for="p_pemfiles">&hellip; or select file(s) }
      . qq{&ndash; PEM, binary DER or PKCS#7: </label>\n}
      . qq{<input type="file" name="p_pemfiles" id="p_pemfiles" multiple }
      . qq{accept=".pem,.crt,.cer,.der,.key,.txt,.p7,.p7b,.p7c,.pkcs7,.chain,.tpmdevcrt,.crl"></div>\n};
  print _upload_limit_hint();
  my $hn_val = esc( scalar $query->param('p_hostname') // '' );
  print qq{<div class="file-row"><label for="p_hostname">Check hostname(s) / IP(s) against SAN (optional, comma-separated): </label>\n}
      . qq{<input type="text" name="p_hostname" id="p_hostname" class="pw-input" maxlength="512" }
      . qq{value="$hn_val" placeholder="e.g. www.example.com, 192.0.2.10, ::1" autocapitalize="off" spellcheck="false"></div>\n};
  my $strict_chk = $query->param('p_strict_identity') ? ' checked' : '';
  print qq{<div class="file-row"><label><input type="checkbox" name="p_strict_identity" value="1"$strict_chk> }
      . qq{Strict identity &ndash; match SAN only, no Common-Name fallback (RFC 9525)</label></div>\n};
  my $pur_sel = scalar( $query->param('p_purpose') // '' );
  my @pur_opts = ( [ '', '(any / not checked)' ],
                   [ 'serverAuth',      'TLS server auth (serverAuth)' ],
                   [ 'clientAuth',      'TLS client auth (clientAuth)' ],
                   [ 'codeSigning',     'code signing' ],
                   [ 'emailProtection', 'email protection (S/MIME)' ],
                   [ 'timeStamping',    'time stamping' ],
                   [ 'OCSPSigning',     'OCSP signing' ] );
  my $pur_html = '';
  for my $o (@pur_opts)
  {
    my $s = ( $o->[0] eq $pur_sel ) ? ' selected' : '';
    $pur_html .= qq{<option value="$o->[0]"$s>} . esc( $o->[1] ) . qq{</option>};
  }
  print qq{<div class="file-row"><label for="p_purpose">Validate leaf for purpose (optional): </label>\n}
      . qq{<select name="p_purpose" id="p_purpose">$pur_html</select></div>\n};
  print validate_trust_checkbox();
  print pdf_report_checkbox();
  print qq{</div>\n};
  # passphrase for encrypted private keys - only offered over HTTPS
  if ( is_https($query) )
  {
    if ( $HAVE_PK )
    {
      print qq{<div class="pw-field"><label for="p_pass">Passphrase }
          . qq{<span class="rev-detail">(only for encrypted private keys)</span>: }
          . qq{</label><input type="password" name="p_pass" id="p_pass" maxlength="256" }
          . qq{class="pw-input" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" autocapitalize="off" }
          . qq{autocorrect="off" spellcheck="false" }
          . qq{></div>\n};
    }
  }
  else
  {
    print qq{<p class="rev-detail">Private keys and passphrases are only accepted }
        . qq{over HTTPS; this page is not secure.</p>\n};
  }
  print crl_options_html();
  print allowconv_checkbox($query);
  print qq{<div class="action-row">\n};
  print $query->submit( -name => 'p_query', -value => 'Decode', -class => 'btn' );
  print qq{</div>\n};
  print $query->end_form;
  print qq{</div>\n};
}

sub _form_csr { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">Generate CSR</h2>\n};
    print qq{<p class="rev-detail">Build a new Certificate Signing Request from }
        . qq{scratch &ndash; fill in the subject and SAN, then generate a new key or }
        . qq{paste an existing one. You can also start one pre-filled from any }
        . qq{decoded end-entity certificate via its &ldquo;New CSR&rdquo; button.</p>\n};
    print $query->start_form( -method => 'POST' );
    print qq{<input type="hidden" name="p_csr_new" value="1">\n};
    print qq{<div class="action-row">}
        . qq{<button type="submit" class="btn btn-primary">Generate CSR</button></div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

sub _form_pfx { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">PKCS#12 / PFX file</h2>\n};
    print qq{<p class="rev-detail">Upload a .pfx/.p12 file to decode its }
        . qq{certificate(s) and the public parameters of its key. HTTPS only; }
        . qq{the private key itself is never shown.</p>\n};
    print $query->start_multipart_form( -method => 'POST' );
    print qq{<div class="pw-field"><label for="p_pfx">PFX file: </label>}
        . qq{<input type="file" name="p_pfx" id="p_pfx" accept=".pfx,.p12"></div>\n};
    print _upload_limit_hint();
    print qq{<div class="pw-field"><label for="p_pfx_pass">Password: </label>}
        . qq{<input type="password" name="p_pfx_pass" id="p_pfx_pass" class="pw-input" maxlength="256" }
        . qq{autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" autocapitalize="off" autocorrect="off" }
        . qq{spellcheck="false"></div>\n};
    print validate_trust_checkbox();
    print crl_options_html();
    print pdf_report_checkbox();
    print allowconv_checkbox($query);
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_pfxbtn', -value => 'Decode PFX', -class => 'btn' );
    print qq{</div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

sub _form_jks { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">Java KeyStore (JKS / JCEKS)</h2>\n};
    print qq{<p class="rev-detail">Upload a <code>.jks</code>/<code>.jceks</code> }
        . qq{keystore to list <strong>every certificate</strong> in it &ndash; the }
        . qq{<em>store password</em> alone is enough (certificates carry no password }
        . qq{of their own). To extract a <strong>private key</strong> to PEM/PFX, tick }
        . qq{&ldquo;Allow conversion&rdquo; (HTTPS only) and, if the store holds more }
        . qq{than one key, name the <em>key alias</em>.</p>\n};
    print $query->start_multipart_form( -method => 'POST' );
    print qq{<div class="pw-field"><label for="p_jks">Keystore file: </label>}
        . qq{<input type="file" name="p_jks" id="p_jks" accept=".jks,.jceks,.keystore,.ks"></div>\n};
    print _upload_limit_hint();
    print qq{<div class="pw-field"><label for="p_jks_storepass">Store password: </label>}
        . qq{<input type="password" name="p_jks_storepass" id="p_jks_storepass" class="pw-input" maxlength="256" }
        . qq{autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" autocapitalize="off" autocorrect="off" }
        . qq{spellcheck="false"></div>\n};
    print qq{<div class="pw-field"><label for="p_jks_keypass">Key password }
        . qq{<span class="rev-detail">(if different from the store password)</span>: </label>}
        . qq{<input type="password" name="p_jks_keypass" id="p_jks_keypass" class="pw-input" maxlength="256" }
        . qq{autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" autocapitalize="off" autocorrect="off" }
        . qq{spellcheck="false"></div>\n};
    print qq{<div class="pw-field"><label for="p_jks_alias">Key alias }
        . qq{<span class="rev-detail">(only when extracting one of several keys)</span>: </label>}
        . qq{<input type="text" name="p_jks_alias" id="p_jks_alias" class="pw-input" maxlength="255" }
        . qq{autocapitalize="off" autocorrect="off" spellcheck="false"></div>\n};
    print _jks_engine_checkbox($query);
    print validate_trust_checkbox();
    print crl_options_html();
    print pdf_report_checkbox();
    print allowconv_checkbox($query);
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_jksbtn', -value => 'Import keystore', -class => 'btn' );
    print qq{</div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

sub _form_online { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">Check a live server</h2>\n};
    print qq{<p class="rev-detail">Connect to a <code>host:port</code> and decode the }
        . qq{certificate chain it serves. Non-local targets are routed through the }
        . qq{proxy automatically.</p>\n};
    if ( proxy_active() )
    {
      print qq{<ul class="rev-detail proxy-notes">\n};
      print qq{<li>Non-local outbound lookups (CRL/OCSP revocation and AIA issuer }
          . qq{fetches) use the proxy (<code>} . esc($PROXY) . qq{</code>).</li>\n};
      print qq{<li>Proxy excludes (reached directly): <code>} . esc($LOCAL_NETWORK)
          . qq{</code></li>\n} if length $LOCAL_NETWORK;
      print qq{<li>If a lookup can&rsquo;t connect on that route, it retries once }
          . qq{via the other route (proxy&#8596;direct), within the request budget.</li>\n};
      print qq{</ul>\n};
    }
    # Prefill from the submitted values so a failed check (bad host:port, fetch
    # error) re-renders with the user's input intact instead of a blank form.
    my $host_val = esc( scalar $query->param('p_host') // '' );
    my $stls_val = lc( scalar $query->param('p_starttls') // '' );
    my $sel = sub { ( $stls_val eq $_[0] ) ? ' selected' : '' };
    print $query->start_form( -method => 'POST' );
    print qq{<div class="file-row"><label for="p_host">Host (host or host:port): </label>}
        . qq{<input type="text" name="p_host" id="p_host" class="pw-input" maxlength="255" }
        . qq{value="$host_val" placeholder="e.g. ldap.acme.com:636" autocapitalize="off" }
        . qq{autocorrect="off" spellcheck="false"></div>\n};
    print qq{<div class="file-row"><label for="p_starttls">StartTLS: </label>}
        . qq{<select name="p_starttls" id="p_starttls">}
        . qq{<option value=""}        . $sel->('')     . qq{>none (implicit TLS, e.g. 443/465/636/993)</option>}
        . qq{<option value="smtp"}    . $sel->('smtp') . qq{>SMTP (25/587)</option>}
        . qq{<option value="imap"}    . $sel->('imap') . qq{>IMAP (143)</option>}
        . qq{<option value="pop3"}    . $sel->('pop3') . qq{>POP3 (110)</option>}
        . qq{<option value="ftp"}     . $sel->('ftp')  . qq{>FTP (21)</option>}
        . qq{</select></div>\n};
    # The only routing override: force a direct connection for this target,
    # bypassing the proxy. Shown only when a proxy is active (nothing to disable
    # otherwise). Revocation lookups ignore this and still follow the proxy.
    if ( proxy_active() )
    {
      my $tip = esc( 'Auto follows the configured proxy and LOCAL_NETWORK excludes. '
                   . 'Force direct bypasses the proxy for this target. Force proxy '
                   . 'routes this target via the proxy even if it is in LOCAL_NETWORK '
                   . '(for a split-horizon host the proxy can reach but direct cannot). '
                   . 'Revocation lookups always follow the configured proxy.' );
      my $cur = $query->param('p_proxy_mode');
      $cur = ( $query->param('p_no_proxy') ? 'direct' : 'auto' )
          unless defined $cur && $cur =~ /^(?:auto|direct|proxy)$/;
      print qq{<fieldset class="proxy-mode" style="border:0;margin:0;padding:0;">}
          . qq{<legend style="padding:0;font-weight:600;">Proxy }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></legend>};
      for my $o ( [ 'auto', 'Auto' ], [ 'direct', 'Force direct' ], [ 'proxy', 'Force proxy' ] )
      {
        my ( $val, $lbl ) = @$o;
        my $ck = ( $cur eq $val ) ? ' checked' : '';
        print qq{<label class="radio-label" style="margin-right:1em;">}
            . qq{<input type="radio" name="p_proxy_mode" value="$val"$ck> }
            . esc($lbl) . qq{</label>};
      }
      print qq{</fieldset>\n};
    }
    print validate_trust_checkbox();
    print crl_options_html( no_proxy_note => 1 );
    # TLS protocol/cipher enumeration (opt-in). An inventory, not a security
    # scan - it opens one connection per protocol plus one per cipher found, so
    # it is off by default. Needs the openssl binary (already required here).
    {
      my $tip = esc( 'Offer every TLS version this OpenSSL can speak and list '
                   . 'the cipher suites the server accepts under each. An '
                   . 'inventory only - nothing is rated. Opens several extra '
                   . 'connections.' );
      my $ck = $query->param('p_tlsenum') ? ' checked' : '';
      print qq{<label class="checkbox-label">}
          . qq{<input type="checkbox" name="p_tlsenum" value="1"$ck> }
          . qq{Enumerate supported protocols &amp; ciphers }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></label>\n};
    }
    # Cipher-suite rating (opt-in). Only shown when the feature is enabled; the
    # checkbox is disabled with a warning until the Mozilla policy is primed. It
    # implies the enumeration above (the rating needs the suite list).
    if ($RATE_CIPHERS)
    {
      my $primed = _cipher_policy() ? 1 : 0;
      my $tip = esc( 'Rate the enumerated cipher suites against the Mozilla '
                   . 'Server-Side TLS profiles (modern / intermediate / old). '
                   . 'Display only - never changes the trust verdict. Implies '
                   . 'the enumeration above.' );
      my $ck = ( $primed && $query->param('p_ciphrate') ) ? ' checked' : '';
      my $dis = $primed ? '' : ' disabled';
      print qq{<label class="checkbox-label">}
          . qq{<input type="checkbox" name="p_ciphrate" value="1"$ck$dis> }
          . qq{Rate cipher suites <span class="muted">(Mozilla SST)</span> }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></label>\n};
      if ( !$primed )
      {
        print qq{<p class="online-warn">&#9888; Cipher ratings unavailable - the }
            . qq{Mozilla policy has not been primed yet. Run }
            . qq{<code>prime_trust.pl</code>, then re-scan. }
            . qq{<a href="?tool=refdata">Reference data &rarr;</a></p>\n};
      }
    }
    # Offered-algorithms trace: only when this openssl was built with the tracer
    # (enable-ssl-trace). Hidden otherwise, since the option would do nothing.
    if ( openssl_has_trace() )
    {
      my $tip = esc( 'Runs s_client -trace to list the groups and signature '
                   . 'algorithms this client offered in the handshake.' );
      my $ck = $query->param('p_trace') ? ' checked' : '';
      print qq{<label class="checkbox-label">}
          . qq{<input type="checkbox" name="p_trace" value="1"$ck> }
          . qq{Show offered groups &amp; signature algorithms }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></label>\n};
    }
    print pdf_report_checkbox();
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_onlinebtn', -value => 'Fetch certificate', -class => 'btn' );
    print qq{</div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

#------------------------------------------------------------------------------#
# CMS / PKCS#7 decoder tile.                                                    #
#                                                                              #
# A structural view of a CMS / PKCS#7 ContentInfo: the message type, the       #
# digest / content-encryption algorithms, each SignerInfo (issuer+serial or    #
# SKI, digest, signature algorithm, signing time) and RecipientInfo, and any   #
# certificates carried inside a SignedData. cms_summary() does the ASN.1       #
# decode; embedded certificates are split out with the openssl binary and      #
# handed to decode_one() for the full per-certificate view. Nothing is         #
# verified and no content is decrypted - it is a read-only inspector.          #
#------------------------------------------------------------------------------#

# Format a CMS signingTime (UTCTime 'YYMMDDHHMMSSZ' or GeneralizedTime
# 'YYYYMMDDHHMMSSZ') as 'YYYY-MM-DD HH:MM:SS UTC'; the raw string is returned
# unchanged if it matches neither shape.
sub _cms_fmt_time
{
  my $raw = shift;
  return '' unless defined $raw && length $raw;
  if ( $raw =~ /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/ )
  {
    my $yy   = $1 + 0;
    my $year = $yy >= 50 ? 1900 + $yy : 2000 + $yy;   # RFC 5280 UTCTime pivot
    return sprintf( '%04d-%02d-%02d %02d:%02d:%02d UTC', $year, $2, $3, $4, $5, $6 );
  }
  if ( $raw =~ /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/ )
  {
    return sprintf( '%04d-%02d-%02d %02d:%02d:%02d UTC', $1, $2, $3, $4, $5, $6 );
  }
  return $raw;
}

# The input form fragment (hidden p_cms flag, a file upload and a PEM paste).
# The effective per-request upload limit (bytes) and a human label for it. The
# binding server limit is $MAX_POST (CGI aborts above it); Apache's
# LimitRequestBody is set a little higher, so $MAX_POST is what the forms show
# and the client-side guard enforces, keeping an oversize upload from ever being
# sent (and from hitting the bare Apache "413 Request Entity Too Large" page).
sub _upload_max_bytes { return $MAX_POST; }
sub _upload_max_label
{
  my $mib = $MAX_POST / ( 1024 * 1024 );
  return ( $mib == int $mib ) ? sprintf( '%d MiB', $mib )
                              : sprintf( '%.1f MiB', $mib );
}

# A "Maximum upload size: N MiB" hint plus the (initially empty) container the
# client-side size guard fills in when a too-large file is selected. Drop it in
# after any file <input>; the guard (emitted in page_foot) wires every upload
# form on the page by itself.
sub _upload_limit_hint
{
  my $lab = esc( _upload_max_label() );
  return qq{<div class="file-hint">Maximum upload size: $lab</div>\n}
       . qq{<div class="upload-size-error" role="alert" aria-live="polite" hidden></div>\n};
}

sub _form_cisco { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">Cisco configuration &ndash; certificate extractor</h2>\n};
    print qq{<p class="rev-detail">Paste or upload a Cisco IOS / IOS-XE / ASA }
        . qq{configuration. Every embedded certificate (the hex-DER blocks under }
        . qq{<code>crypto pki/ca certificate chain</code>, between a }
        . qq{<code>certificate &hellip;</code> line and <code>quit</code>) is }
        . qq{extracted and decoded in full below &ndash; exactly like a pasted PEM, }
        . qq{with chain analysis and PEM/DER download. Trust-pool and other config }
        . qq{lines are ignored.</p>\n};
    print $query->start_multipart_form( -method => 'POST' );
    print qq{<input type="hidden" name="p_cisco" value="1">\n};
    # No "accept" filter: Cisco configs come under many names, and the common
    # TFTP dumps are extensionless with a hyphen (router-confg, router-config)
    # rather than a dotted extension - which the HTML accept attribute cannot
    # match. The server identifies certificates by content, not by filename, so
    # leaving the picker unfiltered lets every config be selected directly.
    print qq{<div class="file-row"><label for="p_ciscofiles">Config file(s): </label>}
        . qq{<input type="file" name="p_ciscofiles" id="p_ciscofiles" multiple></div>\n};
    print _upload_limit_hint();
    print qq{<div class="file-row"><label for="p_ciscotext">or paste config: </label>}
        . qq{<textarea name="p_ciscotext" id="p_ciscotext" class="cer-input" rows="14" }
        . qq{placeholder="crypto pki certificate chain TP&#10; certificate ca 01&#10;    30820560 30820348 ...&#10;  quit" }
        . qq{autocapitalize="off" autocorrect="off" spellcheck="false"></textarea></div>\n};
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_ciscobtn', -value => 'Extract and decode', -class => 'btn' );
    print qq{</div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

sub _form_cms { my $query = shift;
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">CMS / PKCS#7 message</h2>\n};
    print qq{<p class="rev-detail">Decode a CMS / PKCS#7 message - a signed }
        . qq{(<code>.p7s</code> / <code>.p7m</code>) or enveloped structure, or a }
        . qq{<code>.p7b</code> certificate bundle. The message type, algorithms, }
        . qq{signers, recipients and any embedded certificates are shown. Nothing }
        . qq{is verified and no content is decrypted - this is a structural view }
        . qq{only.</p>\n};
    print $query->start_multipart_form( -method => 'POST' );
    print qq{<input type="hidden" name="p_cms" value="1">\n};
    print qq{<div class="file-row"><label for="p_cms_file">File (DER or PEM): </label>}
        . qq{<input type="file" name="p_cms_file" id="p_cms_file" }
        . qq{accept=".p7,.p7e,.ecs.p7e,.p7b,.p7c,.p7m,.p7s,.pkcs7,.der,.cms,.pem"></div>\n};
    print _upload_limit_hint();
    print qq{<div class="file-row"><label for="p_cms_text">or paste PEM: </label>}
        . qq{<textarea name="p_cms_text" id="p_cms_text" class="cer-input" rows="10" }
        . qq{placeholder="-----BEGIN PKCS7-----" autocapitalize="off" autocorrect="off" }
        . qq{spellcheck="false"></textarea></div>\n};
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_cmsbtn', -value => 'Decode message', -class => 'btn' );
    print qq{</div>\n};
    print $query->end_form;
    print qq{</div>\n};
}

# Read the submitted message as DER. Returns ( $der, undef ) on success,
# ( undef, '' ) when there is no input yet (just render the form), or
# ( undef, $msg ) on an error worth reporting.
sub _cms_input_der
{
  my $query = shift;
  my $raw = '';
  my $fh  = eval { $query->upload('p_cms_file') };
  if ($fh) { local $/; binmode $fh; my $d = <$fh>; $raw = $d if defined $d; }
  if ( !length $raw )
  {
    my $t = $query->param('p_cms_text');
    $raw = $t if defined $t && length $t;
  }
  return ( undef, '' ) unless defined $raw && $raw =~ /\S/;
  return ( undef, 'The input is too large (limit ' . _upload_max_label() . ').' )
      if length($raw) > _upload_max_bytes();

  if ( $raw =~ /-----BEGIN [^-]+-----/ )
  {
    my $der = pem_body_der($raw);
    return ( undef, 'The PEM block could not be base64-decoded.' )
        unless defined $der && length $der;
    return ( $der, undef );
  }
  return ( $raw, undef );   # raw bytes - treat as DER
}

# Split the certificates carried inside a SignedData out with the openssl
# binary and render each through decode_one(). Empty string when there are
# none (or the binary cannot read the structure, e.g. EnvelopedData).
sub _cms_embedded_certs
{
  my $der = shift;
  my ( $out, $e, $rc ) =
      openssl_capture( [ 'pkcs7', '-inform', 'DER', '-print_certs' ], $der );
  return '' unless defined $out && $rc == 0;
  my @pem = $out =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/sg;
  return '' unless @pem;
  my $html = qq{<div class="tool-section">\n}
           . qq{<h2 class="tool-section-title">Embedded certificates (}
           . scalar(@pem) . qq{)</h2>\n}
           . qq{<p class="rev-detail">Certificates carried inside the message, }
           . qq{decoded in full below.</p>\n</div>\n};
  my $n = 0;
  for my $p (@pem)
  {
    my ($b64) = $p =~ /-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/s;
    next unless defined $b64;
    my ($h) = decode_one( $b64, ++$n, 0, 0, 0 );
    $html .= $h;
  }
  return $html;
}

# Render the cms_summary() hashref as the message / signer / recipient tables,
# followed by any embedded certificates.
# Extract the encapsulated content (eContent) of a SignedData straight from the
# DER, or undef when the content is detached/absent. Walking the DER works even
# when the message carries no signer certificate (where `openssl cms -verify`
# fails with "signer certificate not found"). Handles a primitive OCTET STRING
# and concatenates a constructed one; indefinite-length BER falls back to openssl.
sub _cms_econtent_der
{
  my $d = shift;
  my ( $t, $hl, $len ) = _tlv( $d, 0 );
  return undef unless defined $t && $t == 0x30;
  my $p = $hl;
  my ( $ot, $oh, $ol, $otot ) = _tlv( $d, $p );
  return undef unless defined $ot && $ot == 0x06;
  return undef unless _der_oid( substr( $d, $p + $oh, $ol ) ) eq '1.2.840.113549.1.7.2';
  $p += $otot;
  my ( $ct, $ch, $cl, $ctot ) = _tlv( $d, $p );              # [0] content
  return undef unless defined $ct && $ct == 0xA0;
  my $sp = $p + $ch;
  my ( $st, $sh, $sl ) = _tlv( $d, $sp );                    # SignedData SEQUENCE
  return undef unless defined $st && $st == 0x30;
  my $q = $sp + $sh;
  my ( undef, undef, undef, $vtot ) = _tlv( $d, $q ); $q += $vtot;   # version
  my ( undef, undef, undef, $atot ) = _tlv( $d, $q ); $q += $atot;   # digestAlgorithms
  my ( $et, $eh, $el, $etot ) = _tlv( $d, $q );              # encapContentInfo
  return undef unless defined $et && $et == 0x30;
  my $ep = $q + $eh;
  my $ee = $q + $eh + $el;
  my ( undef, undef, undef, $ytot ) = _tlv( $d, $ep ); $ep += $ytot; # eContentType OID
  return undef if $ep >= $ee;                               # detached: no [0]
  my ( $zt, $zh, $zl ) = _tlv( $d, $ep );                    # eContent [0] EXPLICIT
  return undef unless defined $zt && $zt == 0xA0;
  my $cp = $ep + $zh;
  my ( $bt, $bh, $bl, $btot ) = _tlv( $d, $cp );
  return undef unless defined $bt;
  return substr( $d, $cp + $bh, $bl ) if $bt == 0x04;        # primitive OCTET STRING
  if ( $bt == 0x24 )                                         # constructed OCTET STRING
  {
    my ( $o2, $k, $kend ) = ( '', $cp + $bh, $cp + $bh + $bl );
    while ( $k < $kend )
    {
      my ( $mt, $mh, $ml, $mtot ) = _tlv( $d, $k );
      last unless defined $mt && $mtot;
      $o2 .= substr( $d, $k + $mh, $ml ) if $mt == 0x04;
      $k += $mtot;
    }
    return length $o2 ? $o2 : undef;
  }
  return undef;
}

# Format a byte count for display.
sub _fmt_bytes
{
  my $n = shift || 0;
  return "$n bytes" if $n < 1024;
  return sprintf( '%.1f KiB', $n / 1024 )          if $n < 1024 * 1024;
  return sprintf( '%.1f MiB', $n / ( 1024 * 1024 ) );
}

sub _looks_json
{
  my $b = shift;
  return ( $b =~ /^\s*\{\s*"/ || $b =~ /^\s*\[\s*[\["{0-9tfn\-]/ ) ? 1 : 0;
}

sub _looks_eml
{
  my $head = substr( shift, 0, 2048 );
  return 1 if $head =~ /^(?:Received|Return-Path|Message-ID|MIME-Version|DKIM-Signature):/mi;
  return 1 if $head =~ /^(?:From|To|Subject|Date|Cc|Reply-To):/mi && $head =~ /\r?\n\r?\n/;
  return 0;
}

# Classify an extracted payload with no external tools. Returns a hashref:
# { size, kind (html|xml|json|eml|pem|text|binary), label, textual (0/1),
#   charset (textual only) }.
sub _payload_sniff
{
  my $b = shift;
  my %r = ( size => length $b, kind => 'binary', label => 'binary data', textual => 0 );
  return \%r unless length $b;

  my $head = substr( $b, 0, 256 );
  my @magic = (
    [ qr/^\x25PDF-/,            'PDF document' ],
    [ qr/^\x89PNG\r\n\x1a\n/,   'PNG image' ],
    [ qr/^\xff\xd8\xff/,        'JPEG image' ],
    [ qr/^GIF8[79]a/,           'GIF image' ],
    [ qr/^PK\x03\x04/,          'ZIP archive (or .docx/.xlsx/.jar)' ],
    [ qr/^\x1f\x8b/,            'gzip-compressed data' ],
    [ qr/^BZh/,                 'bzip2-compressed data' ],
    [ qr/^\xfd7zXZ\x00/,        'xz-compressed data' ],
    [ qr/^7z\xbc\xaf\x27\x1c/,  '7-Zip archive' ],
    [ qr/^\x7fELF/,             'ELF executable / object' ],
    [ qr/^MZ/,                  'DOS/PE executable' ],
    [ qr/^\xca\xfe\xba\xbe/,    'Java class / Mach-O fat binary' ],
    [ qr/^\xed\xab\xee\xdb/,    'RPM package' ],
    [ qr/^!<arch>\n/,           'ar archive (.deb / .a)' ],
    [ qr/^\{\\rtf/,             'RTF document' ],
  );
  for my $m (@magic)
  { return { %r, label => $m->[1], magic => $m->[1] } if $head =~ $m->[0]; }

  # binary vs text. A NUL, or a run of C0 control bytes (not tab/CR/LF/FF), is a
  # strong binary signal. Otherwise VALID UTF-8 is text - its high bytes are
  # legitimate - and only a non-UTF-8 payload with many 8-bit bytes is treated as
  # binary rather than Latin-1 text.
  my $sample = substr( $b, 0, 4096 );
  ( my $c0 = $sample ) =~ s/[\t\r\n\f]//g;
  my $ctrl = ( $c0 =~ tr/\x00-\x08\x0b\x0e-\x1f// );
  return \%r if $sample =~ /\x00/
             || ( length($c0) && $ctrl / length($c0) > 0.05 );

  my $bom     = ( $b =~ /^\xef\xbb\xbf/ ) ? 1 : 0;
  my $u       = $b;
  my $is_utf8 = eval { utf8::decode($u) ? 1 : 0 };
  if ( !$is_utf8 )
  {
    my $high = ( $c0 =~ tr/\x7f-\xff// );
    return \%r if length($c0) && $high / length($c0) > 0.30;
  }

  $r{textual} = 1;
  if ( $b =~ /[^\x00-\x7f]/ )
  { $r{charset} = $is_utf8 ? ( $bom ? 'UTF-8 (BOM)' : 'UTF-8' ) : 'Latin-1 / 8-bit'; }
  else { $r{charset} = 'ASCII'; }

  ( my $lead = $head ) =~ s/^[\s\x{feff}]+//;
  if    ( $lead =~ /^<\?xml/i )                   { @r{qw/kind label/} = ( 'xml',  'XML document' ); }
  elsif ( $lead =~ /^<!doctype\s+html/i
          || $lead =~ /^<html[\s>]/i )            { @r{qw/kind label/} = ( 'html', 'HTML document' ); }
  elsif ( $lead =~ /^</
          && $head =~ m{<\/?(?:html|head|body|div|span|table|tr|td|p|a|ul|ol|li|h[1-6]|br|img|meta|link)[\s>/]}i )
                                                   { @r{qw/kind label/} = ( 'html', 'HTML document' ); }
  elsif ( $lead =~ /^-----BEGIN [A-Z0-9 ]+-----/ ) { @r{qw/kind label/} = ( 'pem',  'PEM text' ); }
  elsif ( _looks_json($b) )                        { @r{qw/kind label/} = ( 'json', 'JSON data' ); }
  elsif ( _looks_eml($b) )                         { @r{qw/kind label/} = ( 'eml',  'RFC 822 message (.eml)' ); }
  else                                             { @r{qw/kind label/} = ( 'text', 'plain text' ); }
  return \%r;
}

# A labelled, escaped <pre> preview of textual content, capped at $cap bytes.
sub _payload_pre_block
{
  my ( $text, $cap, $label ) = @_;
  my $total = length $text;
  my $shown = ( $total > $cap ) ? substr( $text, 0, $cap ) : $text;
  my $note  = ( $total > $cap )
      ? " &ndash; showing the first " . _fmt_bytes($cap) . ' of ' . _fmt_bytes($total)
      : '';
  return qq{<p class="rev-detail">} . esc($label) . qq{$note:</p>\n}
       . qq{<pre class="block payload-text">} . esc($shown) . qq{</pre>\n};
}

# A short hex+ASCII dump (offset  hex  ascii).
sub _hexdump
{
  my $b = shift;
  my ( $out, $len ) = ( '', length $b );
  for ( my $i = 0 ; $i < $len ; $i += 16 )
  {
    my $chunk = substr( $b, $i, 16 );
    my $hex = join ' ', map { sprintf '%02x', ord } split //, $chunk;
    ( my $asc = $chunk ) =~ s/[^\x20-\x7e]/./g;
    $out .= sprintf "%08x  %-47s  %s\n", $i, $hex, $asc;
  }
  return $out;
}

our %EML_LABEL = (
  from => 'From', to => 'To', cc => 'Cc', subject => 'Subject',
  date => 'Date', 'message-id' => 'Message-ID', 'mime-version' => 'MIME-Version',
);

# Parse RFC 822 header lines (unfolding continuations) into a lowercased hash.
sub _eml_headers
{
  my $b = shift;
  my ($hblock) = $b =~ /^(.*?)\r?\n\r?\n/s;
  $hblock = substr( $b, 0, 4096 ) unless defined $hblock;
  $hblock =~ s/\r?\n[ \t]+/ /g;                 # unfold
  my %h;
  for my $line ( split /\r?\n/, $hblock )
  {
    if ( $line =~ /^([A-Za-z][A-Za-z0-9\-]*):\s*(.*)$/ )
    { my $k = lc $1; $h{$k} = $2 unless exists $h{$k}; }
  }
  return \%h;
}

# Render the "Signed content" section for an attached SignedData payload.
sub _cms_content_section
{
  my ( $query, $bytes, $r ) = @_;
  my $CAP = 128 * 1024;                          # show content up to 128 KiB
  my $sn  = _payload_sniff($bytes);
  require Digest::SHA;
  my $sha = uc Digest::SHA::sha256_hex($bytes);

  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title">Signed content</h2>\n}
          . qq{<p class="rev-detail">The encapsulated payload was extracted from the }
          . qq{<strong>attached</strong> SignedData. Its CMS signature is <strong>not }
          . qq{validated against any trust store</strong> &ndash; this is a structural }
          . qq{view of the content only.</p>\n}
          . qq{<table class="kv">\n};
  $out .= row( 'Detected type', esc( $sn->{label} ) );
  $out .= row( 'eContentType',  esc( $r->{econtent_type} ) ) if defined $r->{econtent_type};
  $out .= row( 'Size',          _fmt_bytes( $sn->{size} ) );
  $out .= row( 'Charset',       esc( $sn->{charset} ) ) if $sn->{textual} && defined $sn->{charset};
  $out .= row( 'SHA-256',       qq{<span class="v-mono">} . esc($sha) . qq{</span>} );
  $out .= "</table>\n";

  if ( $sn->{kind} eq 'eml' )
  {
    my $h = _eml_headers($bytes);
    my @rows = grep { defined $h->{$_} && length $h->{$_} }
               qw/from to cc subject date message-id mime-version/;
    if (@rows)
    {
      $out .= qq{<table class="kv">\n};
      $out .= row( $EML_LABEL{$_}, esc( $h->{$_} ) ) for @rows;
      $out .= "</table>\n";
    }
    my ($body) = $bytes =~ /\r?\n\r?\n(.*)$/s;
    $out .= _payload_pre_block( ( defined $body ? $body : '' ), $CAP, 'Body (escaped)' );
  }
  elsif ( $sn->{textual} )
  {
    $out .= _payload_pre_block( $bytes, $CAP, 'Content (source, escaped)' );
  }
  else
  {
    my $n = ( $sn->{size} > 512 ) ? 512 : $sn->{size};
    $out .= qq{<p class="rev-detail">Binary payload &ndash; hex preview of the first }
          . qq{$n byte} . ( $n == 1 ? '' : 's' )
          . ( $sn->{size} > 512 ? ' of ' . _fmt_bytes( $sn->{size} ) : '' ) . qq{:</p>\n}
          . qq{<pre class="block payload-hex">}
          . esc( _hexdump( substr( $bytes, 0, 512 ) ) ) . qq{</pre>\n};
  }
  $out .= "</div>\n";
  return $out;
}

sub _render_cms_summary
{
  my ( $query, $r, $der ) = @_;
  my $out = '';

  $out .= qq{<div class="tool-section">\n}
        . qq{<h2 class="tool-section-title">Message</h2>\n}
        . qq{<table class="kv">\n};
  $out .= row( 'Content type', esc( _cms_ct_name( $r->{type_oid} ) ) );
  if ( $r->{type} eq 'SignedData' )
  {
    if ( $r->{digests} && @{ $r->{digests} } )
    {
      $out .= row( 'Digest algorithm' . ( @{ $r->{digests} } > 1 ? 's' : '' ),
                   esc( join( ', ', @{ $r->{digests} } ) ) );
    }
    $out .= row( 'Encapsulated content', esc( $r->{econtent_type} ) )
        if defined $r->{econtent_type};
    $out .= row( 'Content', $r->{attached}
        ? qq{<span class="st-success">attached</span>}
        : qq{<span class="rev-unknown">detached</span> &ndash; signature only} );
    $out .= row( 'Signers', ( $r->{signers} ? scalar @{ $r->{signers} } : 0 ) );
  }
  elsif ( $r->{type} eq 'EnvelopedData' )
  {
    $out .= row( 'Content encryption', esc( $r->{content_enc} ) )
        if defined $r->{content_enc};
    $out .= row( 'Recipients', ( $r->{recipients} ? scalar @{ $r->{recipients} } : 0 ) );
  }
  $out .= "</table>\n</div>\n";

  if ( $r->{signers} && @{ $r->{signers} } )
  {
    my $i = 0;
    for my $s ( @{ $r->{signers} } )
    {
      $i++;
      $out .= qq{<div class="tool-section">\n}
            . qq{<h2 class="tool-section-title">Signer #$i</h2>\n}
            . qq{<table class="kv">\n};
      $out .= row( 'Issuer',              esc( $s->{issuer} ) )              if defined $s->{issuer};
      $out .= row( 'Serial',              esc( $s->{serial} ) )              if defined $s->{serial};
      $out .= row( 'Subject key id',      esc( _fp_colon( $s->{ski} ) ) )    if defined $s->{ski};
      $out .= row( 'Digest algorithm',    esc( $s->{digest} ) )             if defined $s->{digest};
      $out .= row( 'Signature algorithm', esc( $s->{sigalg} ) )             if defined $s->{sigalg};
      $out .= row( 'Signing time',        esc( _cms_fmt_time( $s->{signingtime} ) ) )
          if defined $s->{signingtime};
      $out .= "</table>\n</div>\n";
    }
  }

  if ( $r->{recipients} && @{ $r->{recipients} } )
  {
    my $i = 0;
    for my $s ( @{ $r->{recipients} } )
    {
      $i++;
      $out .= qq{<div class="tool-section">\n}
            . qq{<h2 class="tool-section-title">Recipient #$i</h2>\n}
            . qq{<table class="kv">\n};
      $out .= row( 'Issuer',         esc( $s->{issuer} ) )           if defined $s->{issuer};
      $out .= row( 'Serial',         esc( $s->{serial} ) )           if defined $s->{serial};
      $out .= row( 'Subject key id', esc( _fp_colon( $s->{ski} ) ) ) if defined $s->{ski};
      $out .= row( 'Key encryption', esc( $s->{keyalg} ) )          if defined $s->{keyalg};
      $out .= "</table>\n</div>\n";
    }
  }

  # Signed content: when a SignedData carries attached content, extract and
  # inspect the payload (structural view; the signature is not trust-validated).
  if ( $r->{type} eq 'SignedData' && $r->{attached} )
  {
    my $payload = _cms_econtent_der($der);
    if ( !defined $payload || !length $payload )   # BER/constructed: let openssl try
    {
      my ($o) = openssl_capture( [ 'cms', '-verify', '-noverify', '-inform', 'DER' ], $der );
      $payload = $o if defined $o && length $o;
    }
    $out .= _cms_content_section( $query, $payload, $r )
        if defined $payload && length $payload;
  }

  $out .= _cms_embedded_certs($der);
  return $out;
}

# Full page for the CMS / PKCS#7 tile: the form on its own, or the decoded
# summary when a message was submitted.
sub cms_decode_page
{
  my $query = shift;
  page_head( $query, no_store => 1 );
  print "<h1>CMS / PKCS#7 decoder</h1>\n";
  print _tool_topnav( $query, 'cms' );

  if ( !$HAVE_OPENSSL )
  {
    print page_banner( 'error', '&#9888; The CMS decoder needs the OpenSSL '
        . 'binary, which is not available in this build.' );
    page_foot( $query, new_query => 1 );
    return;
  }

  my ( $der, $err ) = _cms_input_der($query);

  if ( !defined $der )
  {
    if ( defined $err && length $err ) {
      print page_banner( 'error', '&#9888; ' . esc($err) );
    }
    elsif ( defined $query->param('p_cms') ) {
      # a genuine (but empty) submit, not a fresh ?tool=cms form open
      print page_banner( 'warn',
          'No input was provided &ndash; add your input below and try again.' );
    }
    _form_cms($query);
    page_foot( $query, new_query => 0 );
    return;
  }

  my $sum = eval { cms_summary($der) };
  if ( !$sum )
  {
    # BER (indefinite-length) CMS - e.g. an mGuard .ecs.p7e, or any producer that
    # streams indefinite-length output - cannot be walked by the native
    # definite-length parser. OpenSSL re-encodes it to definite-length DER, which
    # cms_summary then reads. Harmless for already-definite input (only runs on a
    # first-parse miss).
    my ( $norm, undef, $rc ) =
        openssl_capture( [ 'cms', '-cmsout', '-inform', 'DER', '-outform', 'DER' ], $der );
    if ( defined $norm && length $norm && defined $rc && $rc == 0 )
    {
      $der = $norm;
      $sum = eval { cms_summary($der) };
    }
  }
  if ( !$sum )
  {
    print page_banner( 'error', '&#9888; This does not look like a CMS / '
        . 'PKCS#7 ContentInfo structure.' );
    _form_cms($query);
    page_foot( $query, new_query => 0 );
    return;
  }

  print _render_cms_summary( $query, $sum, $der );
  page_foot( $query, new_query => 1 );
}

# Catalogue of tools in display order: id (the ?tool= value), tile title, a
# one-line description, an icon id, an availability flag (computed per request -
# HTTPS gates PFX), and the coderef that prints the form.
sub _tool_defs
{
  my ($query) = @_;
  return (
    { id => 'decode', title => 'Decode PEM / DER', icon => 'decode',
      desc  => 'Paste or upload certificates, PKCS#10 CSRs, CRLs or private keys. Chains are built and verified.',
      avail => 1, render => \&_form_decode },
    { id => 'csr', title => 'Generate CSR', icon => 'csr',
      desc  => 'Build a new certificate signing request from scratch - subject, SANs and a fresh or existing key.',
      avail => $HAVE_OPENSSL, render => \&_form_csr },
    { id => 'pfx', title => 'PKCS#12 / PFX', icon => 'pfx',
      desc  => 'Decode a .pfx/.p12 bundle: its certificate chain and the public parameters of its key.',
      avail => ( is_https($query) && $HAVE_PKCS12 ), render => \&_form_pfx },
    { id => 'jks', title => 'Java KeyStore', icon => 'jks',
      desc  => 'List every certificate in a .jks/.jceks keystore, or extract a private key to PEM/PFX.',
      avail => ( is_https($query) && ( $HAVE_KEYTOOL || $HAVE_JKS_PERL ) ), render => \&_form_jks },   # HTTPS only; keytool or pure-Perl engine
    { id => 'online', title => 'Check a live server', icon => 'online',
      desc  => 'Connect to a host:port and inspect the live TLS chain, cipher and key exchange.',
      avail => ( $ENABLE_ONLINE_CHECK && $HAVE_OPENSSL ), render => \&_form_online },
    { id => 'cms', title => 'CMS / PKCS#7', icon => 'cms',
      desc  => 'Inspect a CMS / PKCS#7 message (SignedData / EnvelopedData): type, algorithms, signers, recipients and embedded certificates.',
      avail => $HAVE_OPENSSL, render => \&_form_cms },
    { id => 'cisco', title => 'Cisco config', icon => 'cisco',
      desc  => 'Extract the certificates embedded in a Cisco IOS / IOS-XE / ASA configuration (hex DER) and decode them, with PEM/DER download.',
      avail => 1, render => \&_form_cisco },
    { id => 'sshkey', title => 'SSH Key-tools', icon => 'sshkey',
      desc  => 'Generate or convert SSH keys (RSA / ECDSA / Ed25519) in OpenSSH and PuTTY (.ppk) format, with an optional passphrase. HTTPS only.',
      avail => ( is_https($query) && _ssh_have() ), render => \&_form_sshkey },
    { id => 'sshaudit', title => 'SSH cipher test', icon => 'sshkey',
      desc  => 'Connect to an SSH server and rate the host-key, key-exchange, cipher and MAC algorithms it offers (SSHv2 and SSHv1). HTTPS only.',
      avail => ( is_https($query) && $SSH_AUDIT_ENABLE ), render => \&_form_ssh_audit },
    { id => 'truststore', title => 'Trust Store Viewer', icon => 'truststore',
      desc  => 'Browse the public root stores (Mozilla / Chrome / Microsoft / Apple, incl. distrusted) and your enterprise CAs.',
      avail => 1, render => \&_form_truststore },
    { id => 'cachedca', title => 'Cached CA Viewer', icon => 'cachedca',
      desc  => 'Browse the harvested intermediates and roots used to complete chains.',
      avail => ca_enabled(), render => \&_form_cachedca },
    { id => 'jwk', title => 'JWK / JWKS', icon => 'jwk',
      desc  => 'Inspect a JSON Web Key or key set: type, curve/size, use, kid, RFC 7638 thumbprint, and any embedded x5c certificate chain.',
      avail => $HAVE_JSON, render => \&_form_jwk },
    # Reference-data health: what the prime script has downloaded. Sits just
    # before the glossary.
    { id => 'refdata', title => 'Reference data', icon => 'refdata',
      desc  => 'Health of the reference data the prime script downloads: CT log list, Mozilla TLS policy, trust and distrust stores - what is present, its version, and how fresh it is.',
      avail => 1, render => \&_form_refdata },
    # Glossary is reference content, always available, and must stay LAST.
    { id => 'glossary', title => 'Glossary', icon => 'glossary',
      desc  => 'Plain-language definitions of the abbreviations this tool uses (AIA, CRL, OCSP, SAN, X.509, ...) and the wider PKI/TLS terms.',
      avail => 1, render => \&_form_glossary },
  );
}

# Normalise a raw ?tool= value to a known id, or '' when empty/unknown.
sub _norm_tool
{
  my $raw = shift;
  return '' unless defined $raw;
  $raw =~ s/^\s+|\s+$//g;
  return $raw =~ /^(?:decode|csr|pfx|jks|online|cms|truststore|cachedca|cisco|sshkey|sshaudit|jwk|refdata|glossary)$/ ? $raw : '';
}

# The tool a results/error page belongs to, inferred from the action parameter
# that produced it, so its "New query" button reopens the right form.
sub _current_tool
{
  my $query = shift;
  return 'online' if defined $query->param('p_onlinebtn') || defined $query->param('p_host');
  return 'cms'    if defined $query->param('p_cms');
  return 'jwk'    if defined $query->param('p_jwk');
  return 'pfx'    if defined $query->param('p_pfxbtn');
  return 'jks'    if defined $query->param('p_jksbtn');
  return 'csr'    if defined $query->param('p_csr_go')
                  || defined $query->param('p_csr_cert')
                  || defined $query->param('p_csr_new')
                  || defined $query->param('p_mail')          # the CSR e-mail flow
                  || defined $query->param('p_mail_csr');     #   belongs to the CSR tool
  return 'cisco'  if defined $query->param('p_cisco')
                  || defined $query->param('p_ciscobtn');
  return 'sshkey' if defined $query->param('p_sshkey_gen')
                  || defined $query->param('p_sshkey_conv')
                  || defined $query->param('p_sshkey_decode');
  return 'sshaudit' if defined $query->param('p_sshaudit')
                    || defined $query->param('ssh_ratings');
  return 'decode' if defined $query->param('p_query');
  return _norm_tool( scalar $query->param('tool') );
}

# URL back to this script, optionally selecting a tool.
sub _tool_url
{
  my $id = shift; $id = '' unless defined $id;
  my $base = '/cgi-bin/' . esc($ProgName);
  return length $id ? "$base?tool=" . esc($id) : $base;
}

# A small inline SVG glyph per tool (currentColor; no icon-font dependency).
sub _tile_icon
{
  my $id = shift; $id = '' unless defined $id;
  my %p = (
    decode => '<path d="M14 3v4a1 1 0 0 0 1 1h4"/><path d="M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2z"/><path d="M9 14l2 2 4-4"/>',
    cisco  => '<rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 16.5h.01M11 16.5h.01"/><path d="M12 10V4M9 7l3-3 3 3"/>',
    sshkey => '<circle cx="7.5" cy="15.5" r="4.5"/><path d="M10.8 12.2 20 3"/><path d="M16 7l3 3"/><path d="M13.5 9.5l2.5 2.5"/>',
    csr    => '<path d="M14 3v4a1 1 0 0 0 1 1h4"/><path d="M17 21H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h7l5 5v11a2 2 0 0 1-2 2z"/><path d="M12 11v6M9 14h6"/>',
    pfx    => '<path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/>',
    jks    => '<circle cx="8" cy="15" r="4"/><path d="M10.8 12.2 20 3M17 6l2 2M14.5 8.5l2 2"/>',
    online => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a15 15 0 0 1 0 18 15 15 0 0 1 0-18z"/>',
    cms    => '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 7l9 6 9-6"/><path d="M8.5 14.5l2 2 4-4"/>',
    truststore => '<path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>',
    cachedca   => '<ellipse cx="12" cy="5" rx="7" ry="3"/><path d="M5 5v14c0 1.7 3.1 3 7 3s7-1.3 7-3V5"/><path d="M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3"/>',
    glossary   => '<path d="M12 7v13"/><path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H12v15H6.5A2.5 2.5 0 0 0 4 20.5z"/><path d="M20 5.5A2.5 2.5 0 0 0 17.5 3H12v15h5.5a2.5 2.5 0 0 1 2.5 2.5z"/>',
    refdata    => '<ellipse cx="12" cy="5" rx="7" ry="3"/><path d="M5 5v6c0 1.7 3.1 3 7 3s7-1.3 7-3V5"/><path d="M5 11v6c0 1.7 3.1 3 7 3 1 0 2-.1 3-.3"/><path d="M16 19l2 2 4-4"/>',
    jwk        => '<path d="M15 7a4 4 0 1 0-4 4"/><path d="M11 11l-6 6"/><path d="M8 14l2 2M5 17l2 2"/><circle cx="12" cy="7" r="0.5" fill="currentColor"/>',
  );
  my $d = $p{$id} || $p{decode};
  return qq{<svg class="tile-ic" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">$d</svg>};
}

# The landing screen: a responsive grid of tool tiles. Each tile links to its
# tool via ?tool=<id>; only available tools are passed in.
# Glossary content, in display order (already alphabetical). Each entry is
# [ term_html, definition_html ]; the term may carry <code>. Keep this in step
# with the "Glossary" section of README.md - both are maintained by hand.
sub _glossary_entries
{
  return (
    [ 'ACME', q{Automatic Certificate Management Environment. The protocol (RFC 8555) that automates certificate issuance and renewal, popularised by Let's Encrypt.} ],
    [ 'AIA', q{Authority Information Access. A certificate extension (RFC 5280) that tells a verifier where to find online information about the issuing CA - chiefly the <em>CA Issuers</em> URL (used to fetch a missing intermediate) and the <em>OCSP</em> responder URL.} ],
    [ 'AKI', q{Authority Key Identifier. Identifies the public key of the CA that signed this certificate; pairs with the SKI to link a certificate to its issuer.} ],
    [ 'ASN.1', q{Abstract Syntax Notation One. The structure-definition language X.509 is written in; DER is one way to encode it.} ],
    [ 'BasicConstraints (<code>cA</code>)', q{The extension that marks whether a certificate may act as a CA (<code>cA:TRUE</code>) and, via <code>pathLenConstraint</code>, how many CAs may sit below it in a path.} ],
    [ 'CA', q{Certificate Authority. An entity that issues and signs certificates; a trust anchor is a self-signed root CA.} ],
    [ 'CAA', q{Certification Authority Authorization. A DNS record naming which CAs may issue certificates for a domain.} ],
    [ 'CA/B Forum', q{CA/Browser Forum. The body whose Baseline Requirements govern publicly trusted certificates.} ],
    [ 'CCADB', q{Common CA Database. The shared root-program database behind the Mozilla and Microsoft trust lists.} ],
    [ 'CMS', q{Cryptographic Message Syntax. The IETF successor to PKCS#7 for signed and enveloped data.} ],
    [ 'CN', q{Common Name. The subject's primary name field (for TLS historically the hostname, now carried in the SAN).} ],
    [ 'CRL', q{Certificate Revocation List. A CA-signed, periodically published list of revoked certificate serial numbers. Its location is the <em>CRL distribution point</em> (CRL DP).} ],
    [ 'CSR', q{Certificate Signing Request (PKCS#10). A signed request carrying a public key and subject, submitted to a CA to obtain a certificate.} ],
    [ 'CT', q{Certificate Transparency. Public append-only logs of issued certificates; see SCT.} ],
    [ 'DER', q{Distinguished Encoding Rules. The binary encoding of an X.509 structure; PEM is its base64 wrapping.} ],
    [ 'DN', q{Distinguished Name. The ordered set of RDNs naming a subject or issuer (e.g. <code>CN=..., O=..., C=...</code>).} ],
    [ 'DV / OV / EV', q{Domain-, Organization- and Extended-Validation: the three assurance levels, by how thoroughly the CA verifies the subject.} ],
    [ 'ECDSA / EdDSA', q{Elliptic Curve, and Edwards-curve, Digital Signature Algorithms - the two elliptic-curve signature families (alongside RSA).} ],
    [ 'EKU', q{Extended Key Usage. Restricts the purposes a certificate may serve (e.g. TLS server or client authentication).} ],
    [ 'FQDN', q{Fully Qualified Domain Name. A complete hostname including every domain label (e.g. <code>host.example.com</code>).} ],
    [ 'HSM', q{Hardware Security Module. Tamper-resistant hardware that stores CA private keys and performs the signing.} ],
    [ 'HSTS', q{HTTP Strict Transport Security. A response header (RFC 6797) that tells browsers to reach a site over HTTPS only.} ],
    [ 'HTTPS', q{HTTP over TLS.} ],
    [ 'IETF', q{Internet Engineering Task Force. The body that publishes the RFC standards, including RFC 5280.} ],
    [ 'ITU-T', q{The telecommunication standards body that defines X.509.} ],
    [ 'JWK', q{JSON Web Key (RFC 7517). A key represented as JSON (<code>kty</code>, <code>crv</code>/<code>n</code>, <code>kid</code>, ...), optionally carrying an X.509 chain in <code>x5c</code>.} ],
    [ 'JWKS', q{JSON Web Key Set. A JSON object with a <code>keys</code> array of JWKs, as served at an OIDC/OAuth <code>jwks_uri</code>.} ],
    [ 'JWT', q{JSON Web Token. A signed or encrypted JSON credential (RFC 7519); related to X.509 only in that both carry signed claims.} ],
    [ 'KU', q{Key Usage. The low-level operations a key is permitted (e.g. <code>keyCertSign</code>, <code>digitalSignature</code>, <code>keyEncipherment</code>).} ],
    [ 'MITM', q{Man-in-the-Middle. An attacker who intercepts a connection; trust validation exists to detect exactly this.} ],
    [ 'mTLS', q{Mutual TLS. TLS in which both client and server present certificates.} ],
    [ 'OCSP', q{Online Certificate Status Protocol. A request/response protocol for checking a single certificate's revocation status in real time.} ],
    [ 'OID', q{Object Identifier. The dotted-number namespace (e.g. <code>2.5.29.19</code>) that names X.509 extensions and algorithms.} ],
    [ 'PEM', q{Privacy-Enhanced Mail. The base64 <code>-----BEGIN...-----</code> text encoding of DER.} ],
    [ 'PFX / PKCS#12', q{A password-protected container bundling a certificate (and its chain) with the matching private key.} ],
    [ 'PKCS', q{Public Key Cryptography Standards. The RSA-authored family this tool meets often: #7 (messages), #8 (keys), #10 (CSRs), #12 (bundles).} ],
    [ 'PKCS#7', q{A container for certificates and/or signed data (a chain without private keys).} ],
    [ 'PKCS#8', q{A standard private-key container, optionally encrypted.} ],
    [ 'PKI', q{Public Key Infrastructure. The whole system of CAs, certificates, revocation and trust that lets parties verify each other's keys.} ],
    [ 'PKIX', q{The IETF profile of X.509 for the Internet (the working group behind RFC 5280).} ],
    [ 'RA', q{Registration Authority. The entity that verifies a request before a CA issues; often combined with the CA.} ],
    [ 'RDN', q{Relative Distinguished Name. One component of a DN (e.g. <code>CN=example</code>).} ],
    [ 'RFC', q{Request for Comments. The IETF standards series; X.509 for the Internet is profiled by RFC 5280.} ],
    [ 'RSA / RSASSA-PSS', q{The Rivest-Shamir-Adleman public-key algorithm; PSS is its modern probabilistic signature scheme.} ],
    [ 'SAN', q{Subject Alternative Name. The extension listing the names (DNS, IP, email, URI) a certificate is valid for.} ],
    [ 'SCT', q{Signed Certificate Timestamp. A CT log's signed proof that a certificate was logged; Chrome's <em>SCTNotAfter</em> distrust keys off it.} ],
    [ 'SHA', q{Secure Hash Algorithm (e.g. SHA-256), the digest family used in fingerprints and signatures.} ],
    [ 'SKI', q{Subject Key Identifier. A hash of this certificate's public key; pairs with the AKI.} ],
    [ 'SNI', q{Server Name Indication. The TLS handshake field naming the host, so a server can present the right certificate.} ],
    [ 'SPKI', q{Subject Public Key Info. The public-key structure; its fingerprint links a cross-signed CA to its root.} ],
    [ 'SPKI TLV', q{The standard binary representation of a public key and its algorithm identifier: the SubjectPublicKeyInfo encoded with ASN.1 DER in Tag-Length-Value (TLV) form. The JWK tile builds this from a key to compare it byte-for-byte with a certificate's.} ],
    [ 'SSL', q{Secure Sockets Layer. The deprecated predecessor of TLS; the name persists colloquially.} ],
    [ 'SSRF', q{Server-Side Request Forgery. The attack class the online and revocation fetchers are hardened against.} ],
    [ 'STARTTLS', q{An in-band upgrade from a plaintext protocol (SMTP, IMAP, ...) to TLS on the same port; the live-server check can drive it.} ],
    [ 'TLS', q{Transport Layer Security. The protocol behind HTTPS that the live-server check speaks.} ],
    [ 'URI / URL', q{Uniform Resource Identifier / Locator. The address forms that appear in SAN, AIA and CRL-distribution-point entries.} ],
    [ 'X.509', q{The ITU-T standard for public-key certificates, profiled for the Internet by RFC 5280.} ],
    [ 'x5c', q{X.509 Certificate Chain. An optional JWK parameter (RFC 7517 &sect;4.7) carrying a chain of one or more X.509 certificates that validate the public key the JWK represents; the JWK tile decodes and trust-checks it.} ],
  );
}

# The Glossary tile (?tool=glossary): the abbreviations, grouped by first letter,
# rendered straight onto the page - no form, no submit. Reference content only.
sub _form_glossary
{
  my ($query) = @_;
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">Glossary</h2>\n};
  print qq{<p class="rev-detail">Plain-language definitions of the abbreviations this tool and its output use, plus the wider PKI, TLS and web-security terms that place them in context.</p>\n};
  my $cur = '';
  for my $row ( _glossary_entries() )
  {
    my ( $term, $def ) = @$row;
    ( my $plain = $term ) =~ s/<[^>]+>//g;             # letter from the visible term
    my ($L) = $plain =~ /([A-Za-z])/;
    $L = uc( $L // '#' );
    if ( $L ne $cur )
    {
      print qq{</ul>\n} if length $cur;
      print qq{<h3 class="glossary-letter">$L</h3>\n};
      print qq{<ul class="rev-detail trust-legend glossary-list">\n};
      $cur = $L;
    }
    print qq{<li><strong>$term</strong> &mdash; $def</li>\n};
  }
  print qq{</ul>\n} if length $cur;
  print qq{</div>\n};
}

sub _render_tiles
{
  my ( $query, $tools ) = @_;
  print qq{<h1>Certificate Tools</h1>\n};
  print qq{<p class="tiles-intro">Pick a tool to begin.</p>\n};
  print qq{<div class="tool-tiles">\n};
  for my $t ( @$tools )
  {
    my $url = _tool_url( $t->{id} );
    print qq{<div class="tool-tile">\n}
        . qq{  <div class="tool-tile-head">} . _tile_icon( $t->{icon} )
        . qq{<span>} . esc( $t->{title} ) . qq{</span></div>\n}
        . qq{  <div class="tool-tile-body">} . esc( $t->{desc} ) . qq{</div>\n}
        . qq{  <div class="tool-tile-foot"><a class="btn" href="$url">Run tool</a></div>\n}
        . qq{</div>\n};
  }
  print qq{</div>\n};

  # Security notice below the tiles: a tool that produces a private key holds it
  # server-side, encrypted, for up to $CONV_BUNDLE_TTL so the download buttons
  # keep working. Shown only over HTTPS, since that is the only context in which
  # any key material is ever cached ("Allow conversion" is HTTPS-gated).
  if ( is_https($query) )
  {
    my $ttl = esc( _conv_ttl_human() );
    print qq{<div class="tiles-seznote">\n}
        . qq{  <svg class="warn-ic" viewBox="0 0 24 24" aria-hidden="true">}
        .   qq{<path d="M12 3.2c.63 0 1.2.33 1.52.87l8.1 13.9c.66 1.13-.16 2.53-1.47 2.53H3.85c-1.31 0-2.13-1.4-1.47-2.53l8.1-13.9c.32-.54.9-.87 1.52-.87z" fill="#e0a800"/>}
        .   qq{<rect x="10.8" y="8.2" width="2.4" height="6.4" rx="1.2" fill="#3a2e00"/>}
        .   qq{<circle cx="12" cy="17.2" r="1.35" fill="#3a2e00"/></svg>\n}
        . qq{  <div><strong>Sensitive key material.</strong> When a tool generates or }
        .   qq{extracts a private key (CSR key generation, SSH key generation / conversion, PKCS#12 / Java KeyStore import), }
        .   qq{it is stored on the server <strong>only as ciphertext</strong>, encrypted with a }
        .   qq{SHA-256 keystream cipher (counter mode) under a random 128-bit key that lives only }
        .   qq{in your browser form, never on the server. The key material stays usable for up to }
        .   qq{<span class="ttl">$ttl</span>; after that the key is discarded and the encrypted }
        .   qq{file is deleted on the next request. Nothing secret is written into the page.</div>\n}
        . qq{</div>\n};
  }

  # Reference-data health summary: a light-red box below the tiles when a list an
  # enabled feature relies on is missing or stale. Links to the Reference data
  # page for the full view. Silent when everything an enabled feature needs is
  # present and fresh.
  {
    my $alerts = _primed_data_alerts();
    if ( @$alerts )
    {
      my $n = scalar @$alerts;
      print qq{<div class="refdata-warn">\n}
          . qq{<div class="refdata-warn-head">&#9888; }
          . qq{$n reference dataset} . ( $n == 1 ? '' : 's' )
          . qq{ need priming</div>\n<ul class="refdata-warn-list">\n};
      for my $a (@$alerts)
      {
        ( my $base = $a->{path} ) =~ s{.*/}{};
        my $why = $a->{status} eq 'missing' ? 'missing'
                : ( defined $a->{age_days} ? "$a->{age_days} days old" : 'stale' );
        print qq{<li>} . esc( $a->{label} ) . qq{ &mdash; <span class="v-mono">}
            . esc($base) . qq{</span> } . esc($why)
            . qq{ <span class="rev-detail">(} . esc( $a->{feature} ) . qq{)</span></li>\n};
      }
      print qq{</ul>\n<div class="refdata-warn-foot">Run }
          . qq{<code>prime_trust.pl --config</code> (the nightly timer normally does }
          . qq{this). Affected checks show reduced results until primed. }
          . qq{<a href="?tool=refdata">Reference data &rarr;</a></div>\n</div>\n};
    }
  }

  # >>> RWPROBE: read-only root-FS diagnostic (admin-gated) >>>
  # A container-hardening aid. When enabled it writes a probe file into each path
  # the app uses at runtime - and into a root-FS path that must NOT be writable
  # under a read-only root - and prints the verdict below the tiles, so an admin
  # can confirm which tmpfs/volume mounts a `--read-only` / Quadlet
  # `ReadOnly=true` deployment needs. It discloses only directory writability and
  # the fixed install paths - no secrets, no file contents.
  #
  # GATE - three conditions, ALL required, so the probe is off in production and
  # can never be enabled on a native install:
  #   1. running inside the container image (_deploy_env), AND
  #   2. the master switch DECODE_CER_RWPROBE=1 - default 0, set in
  #      decode_cer.env.container and forwarded to the CGI by httpd `PassEnv`, AND
  #   3. the request carries ?rwprobe=1 (so the tiles page stays clean until an
  #      admin explicitly asks for the probe).
  # With the switch off (ALLOW_RWPROBE=0 and no DECODE_CER_RWPROBE) a visitor's
  # ?rwprobe=1 does nothing. It discloses only directory writability and the
  # configured paths - no secrets, no file contents. It works both in a container
  # (RW tmpfs/volumes vs the RO root FS) and on a native AIX/Linux install (the
  # web user must own/write the caches; the root-seeded trust stores stay read-only
  # to it). See CONTAINER.install.md (Debugging).
  if ( _rwprobe_enabled() && eval { $query && $query->param('rwprobe') } )
  {
    my $in_container = ( _deploy_env() =~ /^Container/ );
    require Errno;   # for the EROFS (read-only mount) vs EACCES (ownership) test

    # Probe $dir as the WEB user. Returns ( result, note, perm, rootwrite ):
    #   result    : 'WRITABLE' | 'READ-ONLY' | 'MISSING' | 'UNSET'
    #   perm      : "owner:group 0mode" from stat (root-owned vs web-owned at a glance)
    #   rootwrite : can *root* (the entrypoint / prime_trust.pl) write here, even
    #               when the web user cannot? A failed web write is EROFS on a
    #               read-only mount (root cannot write either -> 'no') or EACCES on
    #               a root-owned dir on a read-write FS (root CAN write -> 'yes').
    my $probe = sub {
      my ($dir) = @_;
      return ( 'UNSET',   'path not configured', '', '-' ) unless defined $dir && length $dir;
      return ( 'MISSING', 'no such directory',   '', '-' ) unless -d $dir;
      my @st   = stat $dir;
      my $perm = @st
          ? sprintf( '%s:%s %04o',
                     ( scalar getpwuid( $st[4] ) // $st[4] ),
                     ( scalar getgrgid( $st[5] ) // $st[5] ),
                     $st[2] & 07777 )
          : '?';
      my $f = "$dir/.rwprobe.$$";
      if ( open( my $fh, '>', $f ) ) {
        print $fh "x";
        close $fh;
        my $ok = 0;
        if ( open( my $rh, '<', $f ) ) { local $/; my $c = <$rh>; close $rh; $ok = ( defined $c && $c eq 'x' ); }
        unlink $f;
        # the web user wrote it, so root can too
        return $ok ? ( 'WRITABLE', '', $perm, 'yes' )
                   : ( 'READ-ONLY', 'write/read-back mismatch', $perm, 'yes' );
      }
      my $errno = $! + 0;              # capture errno before anything clobbers $!
      my $errstr = "$!";
      my $erofs  = ( $errno == Errno::EROFS() );
      return ( 'READ-ONLY', $errstr, $perm, $erofs ? 'no' : 'yes' );
    };

    # path, purpose, want: 'rw' = the web app writes it at runtime (a tmpfs/volume
    # under a --read-only container, or a web-user-owned dir on a native install),
    # 'ro' = the web user only reads it (root / prime_trust.pl seeds the trust
    # anchors; the store / root FS stays read-only to the web user). The config-
    # derived paths apply everywhere; the fixed container paths are added only in a
    # container (they are meaningless on a native install).
    my @rows = (
      [ $CONV_TMP,                'conversion temp files',                       'rw', 'CONV_TMP' ],
      [ $CA_CACHE,                'fetched CA cache',                            'rw', 'CA_CACHE' ],
      [ $CRL_CACHE,               'fetched CRL cache',                           'rw', 'CRL_CACHE' ],
      [ _spool_dir(),             'mail spool (CSR-mail, if enabled)',           'rw', 'SPOOL_DIR' ],
      [ _ssh_audit_db_dir(),      'SSH ratings table dir (admin-seeded; web reads)', 'ro', 'SSH_AUDIT_DB' ],
      [ $TRUSTED_CA_DIR,          'trusted CA store (root-seeded; web reads)',   'ro', 'TRUSTED_CA_DIR' ],
      [ $CUSTOMER_TRUSTED_CA_DIR, 'customer CA store (admin-seeded; web reads)', 'ro', 'CUSTOMER_TRUSTED_CA_DIR' ],
      [ $ASSET_DIR,               'static docroot (assets)',                     'ro', 'ASSET_DIR' ],
    );
    if ($in_container) {
      unshift @rows, [ '/opt/decode_cer', 'application install (root FS)', 'ro', '(fixed)' ];
      push    @rows,
        [ '/tmp',       'generic tmp (tmpfs)',       'rw', '(fixed)' ],
        [ '/run/httpd', 'Apache runtime (pid/lock)', 'rw', '(fixed)' ];
    }

    my $probe_title = $in_container ? 'Read-only root-FS probe' : 'File-system permission probe';
    my $mode_line   = $in_container
        ? q{Under a <code>--read-only</code> / <code>ReadOnly=true</code> deployment every RW path must be a tmpfs or volume (WRITABLE) and the RO paths — the root FS and the seeded trust stores — must be READ-ONLY. }
        : q{On a native install every RW path (the caches) must be owned by, or writable by, the web user, and the RO paths — the root-seeded trust stores — must stay READ-ONLY to it (root-owned). };
    print qq{<div class="rwprobe" style="margin-top:2em;padding:1em;border:1px dashed #b00;border-radius:6px;">\n};
    print qq{<h2 style="margin-top:0;color:#b00;">$probe_title <small>(admin diagnostic)</small></h2>\n};
    print qq{<p>Writes a probe file into each path <b>as the web user</b> and reports the result. $mode_line<b>Owner</b> is the directory's owner:group and mode; <b>Root&nbsp;write</b> says whether <i>root</i> (the entrypoint / <code>prime_trust.pl</code>) can write it even where the web user cannot — <code>yes</code> on a read-write FS (e.g. a root-owned dir on the cache volume), <code>no</code> on a read-only mount.</p>\n};
    print qq{<table style="border-collapse:collapse;width:100%;">\n};
    print qq{<tr>} . join( '', map { qq{<th style="text-align:left;border-bottom:1px solid #ccc;padding:3px 8px;">$_</th>} }
        'Config var', 'Path', 'Purpose', 'Needs', 'Result', 'Owner', 'Root write', 'Verdict', 'Note' ) . qq{</tr>\n};
    for my $r (@rows) {
      my ( $path, $purpose, $want, $var ) = @$r;
      my ( $res, $note, $perm, $rootw ) = $probe->($path);
      # Verdict: for 'rw' paths OK only if WRITABLE; for 'ro' OK if READ-ONLY/MISSING.
      my $ok = ( $want eq 'rw' ) ? ( $res eq 'WRITABLE' )
                                 : ( $res eq 'READ-ONLY' || $res eq 'MISSING' || $res eq 'UNSET' );
      my $verdict = $ok ? 'OK'
                  : ( $want eq 'rw'
                        ? ( $in_container ? 'NEEDS MOUNT' : 'NOT WRITABLE' )
                        : 'WRITABLE (unexpected)' );
      my $vcol    = $ok ? '#070' : '#b00';
      print qq{<tr>}
          . qq{<td style="padding:3px 8px;font-family:monospace;color:#555;">} . esc( defined $var ? $var : '' ) . qq{</td>}
          . qq{<td style="padding:3px 8px;font-family:monospace;">} . esc( defined $path ? $path : '(unset)' ) . qq{</td>}
          . qq{<td style="padding:3px 8px;">} . esc($purpose) . qq{</td>}
          . qq{<td style="padding:3px 8px;">} . ( $want eq 'rw' ? 'RW' : 'RO' ) . qq{</td>}
          . qq{<td style="padding:3px 8px;">} . esc($res) . qq{</td>}
          . qq{<td style="padding:3px 8px;font-family:monospace;color:#555;">} . esc($perm) . qq{</td>}
          . qq{<td style="padding:3px 8px;">} . esc( $rootw ) . qq{</td>}
          . qq{<td style="padding:3px 8px;color:$vcol;font-weight:bold;">} . esc($verdict) . qq{</td>}
          . qq{<td style="padding:3px 8px;color:#666;">} . esc($note) . qq{</td>}
          . qq{</tr>\n};
    }
    print qq{</table>\n};
    print qq{<p style="color:#666;">Admin diagnostic — shown only when enabled (<code>ALLOW_RWPROBE=1</code> in the config, or <code>DECODE_CER_RWPROBE=1</code> in a container) and only on <code>?rwprobe=1</code>. Off by default; works natively and in a container.</p>\n};
    print qq{</div>\n};
  }
  # <<< RWPROBE <<<
}

# Top nav above a selected tool's form: a "Tools" button back to the picker.
sub _tool_topnav
{
  my ( $query, $tool ) = @_;
  my $tools = _tool_url('');
  return qq{<div class="tool-topnav">}
       . qq{<a class="btn btn-tools" href="$tools">&#8592; Tools</a>}
       . qq{</div>\n};
}

# Top nav for a RESULT page: a blue "New query" (back to the same tool's input
# form) next to "<- Tools" (back to the picker), so both are one click from the
# top of a result as well as the bottom. $cur is the tool that produced this
# result (inferred from the request); it falls back to the picker.
sub _result_topnav
{
  my ($query) = @_;
  my $cur   = _current_tool($query);
  my $tools = _tool_url('');
  return qq{<div class="tool-topnav">}
       . qq{<a class="btn btn-primary" href="} . _tool_url($cur) . qq{">New query</a>}
       . qq{<a class="btn btn-tools" href="$tools">&#8592; Tools</a>}
       . qq{</div>\n};
}

#------------------------------------------------------------------------------#
# Trust Store Viewer & Cached CA Viewer (read-only browse + per-cert PEM).      #
#                                                                              #
# Both reuse decode_one() for the per-certificate detail, so "View" shows the  #
# full decode (fields, extensions, SCTs) rather than a reduced summary. The    #
# list tables carry a compact summary from _viewer_summary(). A certificate is #
# addressed by its SHA-256 fingerprint for both the detail (?view=) and the PEM#
# download (?vpem=), located across the trust stores and the CA cache.         #
#------------------------------------------------------------------------------#

# "RSA 2048" / "EC P-384" / "DSA 1024" from a cert DER (public params only).
sub _viewer_keystr
{
  my $der = shift;
  my ( $pk, $t ) = cert_pubkey($der);
  return 'RSA/EC' unless $pk;
  my $h = eval { $pk->key2hash } || {};
  if ( $t eq 'RSA' )
  {
    my $bits = $h->{size} ? $h->{size} * 8 : ( $h->{N} ? length( $h->{N} ) * 4 : undef );
    return $bits ? "RSA $bits" : 'RSA';
  }
  if ( $t eq 'ECC' )
  {
    my %cn = ( secp256r1 => 'P-256', prime256v1 => 'P-256', nistp256 => 'P-256',
               secp384r1 => 'P-384', nistp384 => 'P-384',
               secp521r1 => 'P-521', nistp521 => 'P-521' );
    my $c = $h->{curve_name} || '';
    return 'EC ' . ( $cn{ lc $c } || $c || '?' );
  }
  return $t;
}

# colon-grouped lower-case SHA-256, and a head.tail abbreviation for the table.
sub _fp_colon { my $x = lc shift; $x =~ s/(..)(?=.)/$1:/g; return $x; }
sub _fp_short
{
  my @p = split /:/, _fp_colon(shift);
  return join( ':', @p ) if @p <= 9;
  return join( ':', @p[ 0 .. 4 ] ) . '&hellip;' . join( ':', @p[ -3 .. -1 ] );
}

# Compact per-certificate summary for a viewer list row (undef on parse error).
sub _viewer_summary
{
  my $der = shift;
  my $d = eval { Crypt::X509->new( cert => $der ) };
  return undef if !$d || $d->error;
  my $cn = eval { $d->subject_cn };
  my ( $o, $icn );
  my $s = eval { $d->Subject } || [];
  for (@$s) { $cn = $1 if ( !defined $cn || !length $cn ) && /^CN=(.+)/i; $o = $1 if !defined $o && /^O=(.+)/i; }
  my $iss = eval { $d->Issuer } || [];
  for (@$iss) { $icn = $1 if !defined $icn && /^CN=(.+)/i; }
  my $na = eval { $d->not_after };
  my $expired = ( defined $na && $na =~ /^\d+$/ && time > $na ) ? 1 : 0;
  my $self = _self_signed($d) ? 1 : 0;
  return {
    der        => $der,
    cn         => ( defined $cn && length $cn ) ? $cn : ( defined $o && length $o ? $o : '(no CN)' ),
    org        => ( defined $o ? $o : '' ),
    issuer_cn  => ( defined $icn ? $icn : '' ),
    expires    => ( defined $na && $na =~ /^\d+$/ ? _ymd($na) : '' ),
    expired    => $expired,
    selfsigned => $self,
    role       => ( $self ? 'Root' : ( cert_is_ca($der) ? 'Intermediate' : 'Leaf' ) ),
    key        => _viewer_keystr($der),
    fp         => lc _fp($der),
  };
}

# URL to this script selecting $tool with one extra key=value (fp is hex-safe).
sub _vurl { my ( $tool, $k, $v ) = @_; return _tool_url($tool) . '&' . $k . '=' . $v; }

# --- summary index -----------------------------------------------------------#
# The list pages would otherwise re-decode every certificate (hundreds) on each
# view. Instead the compact per-row summary is cached: a per-process memo (so a
# mod_perl worker parses once), backed by an on-disk index under the cache
# volume (so even plain CGI and cold workers read instead of decode). Each index
# is keyed on a cheap signature of its sources - the trust-bundle mtimes (change
# only on prime) for the public store, and the cache/customer dir file-set for
# the others - so it rebuilds automatically when, and only when, the source
# changes. Distrust state is NOT cached (it depends on live chrome_distrust data
# and today's date); it is recomputed per view, which needs no certificate parse.
our %VIEWER_MEMO;                                  # per-process: "name\0sig" -> rows
our @VIDX_COLS = qw(fp cn org issuer_cn expires expired selfsigned role key stores);

sub _vidx_clean { my $s = shift; $s = '' unless defined $s; $s =~ s/[\t\r\n]+/ /g; return $s; }
sub _vidx_enc
{
  my $r = shift;
  my $stores = join( ',', sort keys %{ $r->{stores} || {} } );
  return join( "\t", map { _vidx_clean( $_ eq 'stores' ? $stores : $r->{$_} ) } @VIDX_COLS );
}
sub _vidx_dec
{
  my %r;
  @r{@VIDX_COLS} = split /\t/, $_[0], scalar @VIDX_COLS;
  $r{expired}    = $r{expired}    ? 1 : 0;
  $r{selfsigned} = $r{selfsigned} ? 1 : 0;
  $r{stores}     = { map { $_ => 1 } grep { length } split /,/, ( defined $r{stores} ? $r{stores} : '' ) };
  return \%r;
}
sub _vidx_file
{
  my $name = shift;
  return '' unless defined $CA_CACHE && length $CA_CACHE && -d $CA_CACHE && -w $CA_CACHE;
  return "$CA_CACHE/.viewer_$name.idx";
}
# memo -> on-disk index (if its signature still matches) -> build + persist.
sub _vidx
{
  my ( $name, $sig, $build ) = @_;
  my $mk = "$name\0$sig";
  return $VIEWER_MEMO{$mk} if $VIEWER_MEMO{$mk};
  my $path = _vidx_file($name);
  if ( $path && open my $fh, '<', $path )
  {
    my $head = <$fh>;
    if ( defined $head && $head =~ /^\#vidx1\t(.*?)\s*$/ && $1 eq $sig )
    {
      my @rows; while ( my $l = <$fh> ) { chomp $l; push @rows, _vidx_dec($l); }
      close $fh;
      return $VIEWER_MEMO{$mk} = \@rows;
    }
    close $fh;
  }
  my $rows = $build->();
  if ( $path && open my $w, '>', "$path.$$" )      # atomic replace, best-effort
  {
    print {$w} "#vidx1\t$sig\n";
    print {$w} _vidx_enc($_), "\n" for @$rows;
    close $w;
    rename "$path.$$", $path or unlink "$path.$$";
  }
  return $VIEWER_MEMO{$mk} = $rows;
}
# signatures (stat only - no certificate parsing)
sub _vidx_sig_public
{
  my @p;
  for my $st ( trust_stores() )
  {
    next if $st->{key} eq 'customer';
    my @s = stat $st->{path};
    push @p, $st->{key} . '=' . ( @s ? "$s[9]:$s[7]" : '0' );
  }
  return join( ';', @p ) || 'none';
}
sub _vidx_sig_cache
{
  return 'none' unless defined $CA_CACHE && length $CA_CACHE && -d $CA_CACHE;
  my ( $n, $max ) = ( 0, 0 );
  if ( opendir my $dh, $CA_CACHE )
  {
    for my $e ( readdir $dh )
    {
      next unless $e =~ /\.pem$/ && $e !~ /_trust\.pem$/;        # same set as ca_cache_list
      my @s = stat "$CA_CACHE/$e"; next unless @s;
      $n++; $max = $s[9] if $s[9] > $max;
    }
    closedir $dh;
  }
  return "$n:$max";
}
sub _vidx_sig_customer
{
  my $dir = $CUSTOMER_TRUSTED_CA_DIR;
  return 'none' unless defined $dir && length $dir && -d $dir;
  my ( $n, $max ) = ( 0, 0 );
  if ( opendir my $dh, $dir )
  {
    for my $e ( readdir $dh )
    {
      next unless $e =~ /\.(?:pem|crt|cer|cert|der)$/i;
      my @s = stat "$dir/$e"; next unless @s;
      $n++; $max = $s[9] if $s[9] > $max;
    }
    closedir $dh;
  }
  return "$n:$max";
}

# All public trust-store anchors, deduped by fingerprint, tagged with the stores
# that carry them (via the index) and their live browser-distrust state.
sub _public_trust_rows
{
  my $rows = _vidx( 'public', _vidx_sig_public(), \&_build_public_rows );
  $_->{distrust} = _viewer_distrust( $_->{cn}, $_->{fp} ) for @$rows;
  return $rows;
}

# Browser distrust for the viewer. _distrust_info() only flags roots whose CN is
# in the curated %CT_DISTRUST list (to keep the decode flow quiet). The viewer is
# a dedicated trust inspector, so it additionally surfaces EVERY Chrome
# SCTNotAfter distrust from the primed chrome_distrust.tsv (keyed by fingerprint),
# not only the curated ones. A past SCTNotAfter date means Chrome distrusts newly
# issued certs under that root. load_chrome_distrust() must have run first.
sub _viewer_distrust
{
  my ( $cn, $fp ) = @_;
  my $today = _ymd(time);
  my $di = _distrust_info( $cn, $today, undef, $fp );
  return $di if $di->{active};
  # Fully-qualified: these globals are declared further down (distrust section),
  # after this sub, so the lexical `our` alias is not yet in scope here.
  my $ep = $main::CHROME_SCT_NA{ lc $fp };
  if ( defined $ep && $today ge _ymd($ep) )
  {
    my $ver = $main::CHROME_SCT_VER{ lc $fp };
    return {
      active => 1, stores => { chrome => 1 },
      label  => 'Chrome SCTNotAfter' . ( ( defined $ver && length $ver ) ? " ($ver+)" : '' ),
      msg    => qq{"$cn" has a Chrome SCTNotAfter date of } . _ymd($ep) . q{ (chrome_distrust.tsv)},
    };
  }
  return $di;
}
sub _build_public_rows
{
  my %seen;
  for my $st ( trust_stores() )
  {
    next if $st->{key} eq 'customer';          # custom roots have their own tab
    for my $der ( @{ trust_store_ders( $st->{path} ) } )
    {
      my $fp  = lc _fp($der);
      my $row = $seen{$fp};
      if ( !$row )
      {
        my $sum = _viewer_summary($der) or next;
        delete $sum->{der};
        $row = $seen{$fp} = { %$sum, stores => {} };
      }
      $row->{stores}{ $st->{key} } = 1;
    }
  }
  return [ sort { lc $a->{cn} cmp lc $b->{cn} } values %seen ];
}

sub _custom_trust_rows
{
  return _vidx( 'custom', _vidx_sig_customer(), sub {
    my @rows;
    for my $der ( @{ customer_trust_ders() } )
    {
      my $s = _viewer_summary($der) or next;
      delete $s->{der};
      push @rows, $s;
    }
    return [ sort { lc $a->{cn} cmp lc $b->{cn} } @rows ];
  } );
}

sub _cached_rows
{
  return _vidx( 'cache', _vidx_sig_cache(), sub {
    my @rows;
    for my $c ( @{ ca_cache_list() } )
    {
      my $s = _viewer_summary( $c->{der} ) or next;
      delete $s->{der};
      push @rows, $s;
    }
    return [ sort { lc $a->{cn} cmp lc $b->{cn} } @rows ];
  } );
}

# Locate a cert DER by fingerprint across stores + customer + cache.
# Returns ( $der, $cached_flag ) or () .
sub _viewer_find_der
{
  my $want = lc shift;
  return () unless $want =~ /^[0-9a-f]{64}$/;
  for my $st ( trust_stores() )
  {
    for my $der ( @{ trust_store_ders( $st->{path} ) } )
    {
      return ( $der, 0 ) if lc _fp($der) eq $want;
    }
  }
  for my $c ( @{ ca_cache_list() } )
  {
    return ( $c->{der}, 1 ) if lc _fp( $c->{der} ) eq $want;
  }
  return ();
}

# ?vpem=<sha256hex> : stream one anchor/cache cert as PEM. 1 if handled.
sub viewer_pem_download
{
  my $query = shift;
  my $fp = $query->param('vpem');
  return 0 unless defined $fp && $fp =~ /^[0-9a-fA-F]{64}$/;
  my ($der) = _viewer_find_der($fp);
  return 0 unless defined $der;
  my $pem = "-----BEGIN CERTIFICATE-----\n"
          . join( "\n", unpack( '(A64)*', MIME::Base64::encode_base64( $der, '' ) ) )
          . "\n-----END CERTIFICATE-----\n";
  ( my $name = lc $fp ) =~ s/^(.{16}).*/$1/;
  stream_download( $query, "cert-$name.pem", 'application/x-pem-file', $pem );
  return 1;
}

# Per-certificate detail: reuse the full decoder, with back-nav and PEM link.
# $tab (optional) carries the Trust Store Viewer tab the cert was opened from, so
# "Back to list" returns to that tab rather than always the default.
sub _viewer_detail
{
  my ( $query, $tool, $der, $cached, $tab ) = @_;
  my $fp = lc _fp($der);
  my $back = _tool_url($tool) . ( ( defined $tab && length $tab ) ? '&vtab=' . esc($tab) : '' );
  print qq{<div class="tool-topnav">}
      . qq{<a class="btn btn-tools" href="$back">&#8592; Back to list</a> }
      . qq{<a class="btn" href="} . _vurl( $tool, 'vpem', $fp ) . qq{">&#10515; Download PEM</a>}
      . qq{</div>\n};
  my ($html) = decode_one( MIME::Base64::encode_base64( $der, '' ), 1, 0, $cached, 0 );
  print $html;
}

# "Clear filter" button beside a filter box; $for is the tbody id it filters.
sub _ts_clear
{
  my $for = shift;
  return qq{<button type="button" class="btn btn-tools ts-clear" data-for="$for">Clear filter</button>};
}

# Legend under the Public CA roots table: the store letters and the badge colours.
sub _ts_legend
{
  return qq{<div class="ts-legend">}
       . qq{<div class="ts-leg-grp"><span class="ts-leg-h">Stores:</span>}
       . qq{<span><b class="mono">M</b> Mozilla</span>}
       . qq{<span><b class="mono">C</b> Chrome</span>}
       . qq{<span><b class="mono">MS</b> Microsoft</span>}
       . qq{<span><b class="mono">A</b> Apple</span></div>}
       . qq{<div class="ts-leg-grp"><span class="ts-leg-h">Badge:</span>}
       . qq{<span class="ts-leg-item"><span class="sb on">MS</span> in this store (trusted)</span>}
       . qq{<span class="ts-leg-item"><span class="sb">MS</span> not in this store</span>}
       . qq{<span class="ts-leg-item"><span class="sb dis">C</span> distrusted by this store</span></div>}
       . qq{</div>\n};
}

# A viewer list row (shared columns differ slightly per tool; built inline).
sub _trust_row_html
{
  my $r  = shift;
  my $fp = $r->{fp};
  my $di = $r->{distrust} || { active => 0, stores => {} };
  my @sb;
  for my $k (qw(mozilla chrome microsoft apple))
  {
    my $lbl = { mozilla => 'M', chrome => 'C', microsoft => 'MS', apple => 'A' }->{$k};
    my $cls = ( $di->{active} && $di->{stores}{$k} ) ? 'sb dis'
            : ( $r->{stores}{$k} ? 'sb on' : 'sb' );
    push @sb, qq{<span class="$cls">$lbl</span>};
  }
  my $status = $r->{expired}
      ? qq{<span class="pill pill-distrusted">Expired</span>}
      : ( $di->{active}
          ? qq{<span class="pill pill-distrusted">} . esc( $di->{label} || 'Distrusted' ) . qq{</span>}
          : qq{<span class="pill pill-trusted">Trusted</span>} );
  my $dattr = $di->{active} ? ' data-dis="1"' : '';
  my $ff    = esc( lc( $r->{cn} . ' ' . $r->{org} . ' ' . $fp ) );
  return qq{<tr$dattr data-f="$ff">}
       . qq{<td><div class="cn">} . esc( $r->{cn} ) . qq{</div>}
       . ( length $r->{org} ? qq{<div class="org">} . esc( $r->{org} ) . qq{</div>} : '' ) . qq{</td>}
       . qq{<td><span class="store-badges">} . join( '', @sb ) . qq{</span></td>}
       . qq{<td>$status</td><td>} . esc( $r->{key} ) . qq{</td>}
       . qq{<td>} . ( $r->{expired} ? qq{<span class="exp-soon">} . esc( $r->{expires} ) . qq{</span>} : esc( $r->{expires} ) ) . qq{</td>}
       . qq{<td class="fp">} . _fp_short($fp) . qq{</td>}
       . qq{<td class="acts"><a class="btn btn-tools" href="} . _vurl( 'truststore', 'view', $fp ) . qq{">View</a>}
       . qq{<a class="btn" href="} . _vurl( 'truststore', 'vpem', $fp ) . qq{">&#10515; PEM</a></td></tr>\n};
}

# Trust Store Viewer tool page.
sub _form_truststore
{
  my $query = shift;
  load_chrome_distrust();

  # which tab: 'cust' or 'pub' (default); preserved across view/back navigation
  my $rawtab = scalar $query->param('vtab');
  my $vtab = ( defined $rawtab && $rawtab eq 'cust' ) ? 'cust' : 'pub';

  my $view = scalar $query->param('view');
  if ( defined $view && $view =~ /^[0-9a-fA-F]{64}$/ )
  {
    my ( $der, $cached ) = _viewer_find_der($view);
    if ( defined $der ) { _viewer_detail( $query, 'truststore', $der, $cached, $vtab ); return; }
  }

  my $pub  = _public_trust_rows();
  my $cust = _custom_trust_rows();
  my %cnt;
  for my $st ( trust_stores() )
  {
    next if $st->{key} eq 'customer';
    $cnt{ $st->{key} } = scalar @{ trust_store_ders( $st->{path} ) };
  }
  my $disn = grep { $_->{distrust}{active} } @$pub;
  my $cdir = ( defined $CUSTOMER_TRUSTED_CA_DIR && length $CUSTOMER_TRUSTED_CA_DIR )
           ? $CUSTOMER_TRUSTED_CA_DIR : '(not configured)';

  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">Trust Store Viewer</h2>\n};
  print qq{<p class="form-intro">The anchors this tool validates against: the primed public root stores and your own enterprise roots.</p>\n};

  # stat strip (Chrome tile also shows how many of its roots are distrusted)
  my $chrome_dis = grep { $_->{distrust}{active} && $_->{distrust}{stores}{chrome} } @$pub;
  print qq{<div class="ts-stats">\n};
  for my $s ( [ mozilla => 'Mozilla' ], [ chrome => 'Chrome' ], [ microsoft => 'Microsoft' ], [ apple => 'Apple' ] )
  {
    my ( $k, $label ) = @$s;
    my $n = defined $cnt{$k} ? $cnt{$k} : 0;
    my $sub = ( $k eq 'chrome' && $chrome_dis )
            ? qq{ &middot; <span class="sub">$chrome_dis distrusted</span>} : '';
    print qq{<div class="ts-stat"><b>$n</b><span>} . esc($label) . $sub . qq{</span></div>\n};
  }
  print qq{<div class="ts-stat"><b>} . scalar(@$cust) . qq{</b><span>Custom / Enterprise</span></div>\n};
  print qq{</div>\n};

  # tabs (open on $vtab)
  my $pub_on  = $vtab eq 'cust' ? ''        : ' class="on"';
  my $cust_on = $vtab eq 'cust' ? ' class="on"' : '';
  print qq{<div class="sub-section">\n};
  print qq{<div class="ts-tabs">}
      . qq{<button type="button"$pub_on data-tab="pub">Public CA roots (} . scalar(@$pub) . qq{)</button>}
      . qq{<button type="button"$cust_on data-tab="cust">Custom / Enterprise CAs (} . scalar(@$cust) . qq{)</button>}
      . qq{</div>\n};

  # public tab
  print qq{<div id="ts-pub"} . ( $vtab eq 'cust' ? ' hidden' : '' ) . qq{>\n};
  print qq{<div class="ts-toolbar">}
      . qq{<input type="search" class="ts-search" data-for="ts-pub-tb" placeholder="Filter subject / fingerprint&hellip;">}
      . _ts_clear('ts-pub-tb')
      . ( $disn ? qq{<label class="chk"><input type="checkbox" id="ts-showdis"> Show distrusted ($disn)</label>} : '' )
      . qq{<span class="ts-count" id="ts-pub-count"></span></div>\n};
  if (@$pub)
  {
    print qq{<table class="list ts-list"><thead><tr><th>Subject</th><th>Stores</th><th>Status</th><th>Key</th><th>Expires</th><th>SHA-256</th><th>Actions</th></tr></thead><tbody id="ts-pub-tb">\n};
    print _trust_row_html($_) for @$pub;
    print qq{</tbody></table>\n};
  }
  else
  {
    print qq{<p class="muted">No public trust stores are available. Run the trust-store priming (prime_trust.pl) to populate them.</p>\n};
  }
  print _ts_legend() if @$pub;
  print qq{</div>\n};

  # custom tab
  print qq{<div id="ts-cust"} . ( $vtab eq 'cust' ? '' : ' hidden' ) . qq{>\n};
  print qq{<div class="ts-toolbar"><input type="search" class="ts-search" data-for="ts-cust-tb" placeholder="Filter subject / fingerprint&hellip;">}
      . _ts_clear('ts-cust-tb')
      . qq{<span class="ts-count">} . scalar(@$cust) . qq{ enterprise root(s) &middot; <span class="v-mono">} . esc($cdir) . qq{</span></span></div>\n};
  if (@$cust)
  {
    print qq{<table class="list ts-list"><thead><tr><th>Subject</th><th>Status</th><th>Key</th><th>Expires</th><th>SHA-256</th><th>Actions</th></tr></thead><tbody id="ts-cust-tb">\n};
    for my $r (@$cust)
    {
      my $fp = $r->{fp};
      my $st = $r->{expired} ? qq{<span class="pill pill-distrusted">Expired</span>}
                             : qq{<span class="pill pill-enterprise">Enterprise &middot; Trusted</span>};
      print qq{<tr data-f="} . esc( lc( $r->{cn} . ' ' . $fp ) ) . qq{">}
          . qq{<td><div class="cn">} . esc( $r->{cn} ) . qq{</div>}
          . ( length $r->{org} ? qq{<div class="org">} . esc( $r->{org} ) . qq{</div>} : '' ) . qq{</td>}
          . qq{<td>$st</td><td>} . esc( $r->{key} ) . qq{</td>}
          . qq{<td>} . esc( $r->{expires} ) . qq{</td>}
          . qq{<td class="fp">} . _fp_short($fp) . qq{</td>}
          . qq{<td class="acts"><a class="btn btn-tools" href="} . _vurl( 'truststore', 'view', $fp ) . qq{&vtab=cust">View</a>}
          . qq{<a class="btn" href="} . _vurl( 'truststore', 'vpem', $fp ) . qq{">&#10515; PEM</a></td></tr>\n};
    }
    print qq{</tbody></table>\n};
  }
  else
  {
    print qq{<p class="muted">No enterprise roots installed. Drop PEM/CRT/CER/DER roots into } . esc($cdir) . qq{.</p>\n};
  }
  print qq{</div>\n};        # ts-cust
  print qq{</div>\n};        # sub-section
  print qq{</div>\n};        # tool-section
  print _viewer_js();
}

# Cached CA Viewer tool page.
sub _form_cachedca
{
  my $query = shift;

  my $view = scalar $query->param('view');
  if ( defined $view && $view =~ /^[0-9a-fA-F]{64}$/ )
  {
    my ( $der, $cached ) = _viewer_find_der($view);
    if ( defined $der ) { _viewer_detail( $query, 'cachedca', $der, $cached ); return; }
  }

  my $rows = _cached_rows();
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">Cached CA Viewer</h2>\n};
  print qq{<p class="form-intro">Intermediates and roots harvested while decoding, used to complete chains.</p>\n};
  print qq{<div class="ts-note">Caching is <b>not</b> trust. These certificates only fill chain gaps; trust is decided solely by the trust stores. Each entry is a CA certificate harvested from a decoded input; a cached entry is placed in a chain only after its signature over the child certificate is verified, and it never confers trust on its own.</div>\n};

  print qq{<div class="ts-toolbar"><input type="search" class="ts-search" data-for="cc-tb" placeholder="Filter subject / issuer / fingerprint&hellip;">}
      . _ts_clear('cc-tb')
      . qq{<span class="ts-count">} . scalar(@$rows) . qq{ cached CA(s)</span></div>\n};
  if (@$rows)
  {
    print qq{<table class="list ts-list"><thead><tr><th>Subject</th><th>Role</th><th>Issuer</th><th>Key</th><th>Expires</th><th>SHA-256</th><th>Actions</th></tr></thead><tbody id="cc-tb">\n};
    for my $r (@$rows)
    {
      my $fp   = $r->{fp};
      my $pill = $r->{selfsigned} ? 'pill-root' : 'pill-intermediate';
      my $role = $r->{selfsigned} ? 'Root' : 'Intermediate';
      print qq{<tr data-f="} . esc( lc( $r->{cn} . ' ' . $r->{issuer_cn} . ' ' . $fp ) ) . qq{">}
          . qq{<td><div class="cn">} . esc( $r->{cn} ) . qq{</div>}
          . ( length $r->{org} ? qq{<div class="org">} . esc( $r->{org} ) . qq{</div>} : '' ) . qq{</td>}
          . qq{<td><span class="pill $pill">$role</span></td>}
          . qq{<td class="org">} . ( length $r->{issuer_cn} ? esc( $r->{issuer_cn} ) : ( $r->{selfsigned} ? '&mdash; self-signed &mdash;' : '' ) ) . qq{</td>}
          . qq{<td>} . esc( $r->{key} ) . qq{</td>}
          . qq{<td>} . esc( $r->{expires} ) . qq{</td>}
          . qq{<td class="fp">} . _fp_short($fp) . qq{</td>}
          . qq{<td class="acts"><a class="btn btn-tools" href="} . _vurl( 'cachedca', 'view', $fp ) . qq{">View</a>}
          . qq{<a class="btn" href="} . _vurl( 'cachedca', 'vpem', $fp ) . qq{">&#10515; PEM</a></td></tr>\n};
    }
    print qq{</tbody></table>\n};
  }
  else
  {
    print qq{<p class="muted">The CA cache is empty. It fills as certificates with intermediates are decoded, or after priming.</p>\n};
  }
  print qq{</div>\n};        # tool-section
  print _viewer_js();
}

# Small progressive-enhancement JS shared by both viewers: tab switch, the
# distrusted toggle, and a client-side filter box over the rows already in the
# page. Everything works without it (all rows render; the first tab shows).
sub _viewer_js
{
  # Nonce'd so it passes the page's strict CSP; events are wired with
  # addEventListener (inline on* handlers would be blocked by the same policy).
  return qq{<script nonce="$CSP_NONCE">\n} . <<'VJS' . qq{</script>\n};
(function(){
  function applyRow(r){
    var tbl=r.closest('table');
    var q=(tbl&&tbl.dataset.q)||'';
    var hideDis=(r.dataset.dis==='1' && r.dataset.dishide==='1');
    var hideQ=(q && (r.dataset.f||'').indexOf(q)<0);
    r.style.display=(hideDis||hideQ)?'none':'';
  }
  function recount(tbId){
    var tb=document.getElementById(tbId); if(!tb) return;
    var cnt=document.getElementById(tbId.replace(/-tb$/,'-count')); if(!cnt) return;
    var vis=0; tb.querySelectorAll('tr').forEach(function(r){ if(r.style.display!=='none') vis++; });
    cnt.textContent=vis+' shown';
  }
  document.querySelectorAll('.ts-tabs button').forEach(function(btn){
    btn.addEventListener('click',function(){
      var which=btn.dataset.tab;
      btn.parentNode.querySelectorAll('button').forEach(function(b){ b.classList.toggle('on', b===btn); });
      var p=document.getElementById('ts-pub'), c=document.getElementById('ts-cust');
      if(p) p.hidden=(which!=='pub'); if(c) c.hidden=(which!=='cust');
    });
  });
  var dis=document.getElementById('ts-showdis');
  if(dis) dis.addEventListener('change',function(){
    document.querySelectorAll('tr[data-dis="1"]').forEach(function(r){ r.dataset.dishide=dis.checked?'':'1'; applyRow(r); });
  });
  document.querySelectorAll('.ts-search').forEach(function(inp){
    inp.addEventListener('input',function(){
      var tb=document.getElementById(inp.dataset.for); if(!tb) return;
      tb.closest('table').dataset.q=inp.value.trim().toLowerCase();
      tb.querySelectorAll('tr').forEach(applyRow);
      recount(inp.dataset.for);
    });
  });
  document.querySelectorAll('.ts-clear').forEach(function(btn){
    btn.addEventListener('click',function(){
      var inp=document.querySelector('.ts-search[data-for="'+btn.dataset.for+'"]');
      if(inp){ inp.value=''; inp.dispatchEvent(new Event('input',{bubbles:true})); inp.focus(); }
    });
  });
  document.querySelectorAll('tr[data-dis="1"]').forEach(function(r){ r.dataset.dishide='1'; applyRow(r); });
})();
VJS
}

sub validate_trust_checkbox
{
  return '' unless $HAVE_PK;                     # no trust verification without CryptX
  return '' unless trust_stores();               # nothing to validate against
  my $ck = $VALIDATE_TRUST ? ' checked' : '';
  # Render as a bare .checkbox-label (like the CRL/OCSP/conversion checkboxes)
  # so every checkbox in a form shares the same spacing; a .file-row flex
  # wrapper here would space this one differently.
  return qq{<input type="hidden" name="p_trustseen" value="1">}
       . qq{<label class="checkbox-label">}
       . qq{<input type="checkbox" name="p_validatetrust" value="1"$ck> }
       . qq{Validate trust (against all available root stores)</label>\n};
}

# "Generate PDF report" checkbox - shown only when PDF::API2 is installed. The
# p_* name is persisted client-side like the other option checkboxes, so no
# server-side checked state is needed.
sub pdf_report_checkbox
{
  return '' unless $HAVE_PDF;
  return qq{<label class="checkbox-label">}
       . qq{<input type="checkbox" name="p_pdfreport" value="1"> }
       . qq{Generate PDF report</label>\n};
}

# Render the optional PDF report and print its "Export PDF" button. Shared by the
# decode, PFX and JKS result pages so all three produce the same report from the
# same request-scoped rows (@PDF_TRUST_ROWS / @PDF_KEY_ROWS / @PDF_MATCH_ROWS,
# populated while the HTML page was assembled). $metas must be a chain of decoded
# certificates whose entries each carry the cert_fields() model in ->{fields}.
#   host   - online-check host, shown in the report header (decode page)
#   source - one-line provenance note (e.g. "Source: PKCS#12 / PFX container.")
#   detail - caption shown beside the button
sub emit_pdf_report_button
{
  my ( $query, $metas, %o ) = @_;
  return unless $HAVE_PDF && $query->param('p_pdfreport') && $metas && @$metas;
  my $bytes = eval {
      report_pdf( $metas,
          { host         => $o{host},
            source       => $o{source},
            generated    => scalar( gmtime() ) . ' UTC',
            server       => ( @PDF_SERVER_ROWS ? [ @PDF_SERVER_ROWS ] : undef ),
            ciphers      => ( @PDF_CIPHER_ROWS ? [ @PDF_CIPHER_ROWS ] : undef ),
            cipher_rated => ( $PDF_CIPHER_RATED ? 1 : 0 ),
            trust        => ( @PDF_TRUST_ROWS ? [ @PDF_TRUST_ROWS ] : undef ),
            keys         => ( @PDF_KEY_ROWS   ? [ @PDF_KEY_ROWS ]   : undef ),
            match        => ( @PDF_MATCH_ROWS ? [ @PDF_MATCH_ROWS ] : undef ) } );
  };
  return unless defined $bytes && length $bytes;
  conv_tmp_reap();
  my $tok = conv_bundle_store( { pdf => $bytes, cn => $metas->[0]{cn} } );
  return unless defined $tok;
  my $url    = '/cgi-bin/' . esc($ProgName) . '?pdf=' . $tok;
  my $detail = $o{detail} // 'Full report of this decode (all certificates, trust, revocation).';
  print qq{<div class="action-row"><a class="btn btn-primary" href="$url">Export PDF</a> }
      . qq{<span class="rev-detail">} . esc($detail) . qq{</span></div>\n};
}

sub crl_options_html
{
  my %opt = @_;
  my $have_ocsp = ( $HAVE_OPENSSL && eval { require LWP::UserAgent; 1 } ) ? 1 : 0;
  unless ( $HAVE_CRL || $have_ocsp )
  {
    return qq{<p class="rev-detail">Revocation checks unavailable &ndash; install }
         . qq{<code>Crypt::X509::CRL</code> / <code>LWP::UserAgent</code> }
         . qq{(and OpenSSL for OCSP).</p>\n};
  }
  my $out = '';
  $out .= qq{<label class="checkbox-label"><input type="checkbox" name="p_crl" value="1"> }
        . qq{Check revocation via CRL (fetched server-side)</label>\n}
      if $HAVE_CRL;
  $out .= qq{<label class="checkbox-label"><input type="checkbox" name="p_ocsp" value="1"> }
        . qq{Check revocation via OCSP (queried live from the responder)</label>\n}
      if $have_ocsp;
  # AIA chasing (opt-in, admin-gated): fetch a missing issuer CA from the
  # certificate's caIssuers URL to complete the chain. Needs LWP (for the fetch)
  # and the CA cache (where fetched issuers land); hidden otherwise.
  if ( $ENABLE_AIA_FETCH && ca_enabled() && eval { require LWP::UserAgent; 1 } )
  {
    my $tip = esc( 'When an intermediate is missing, fetch the issuing CA from '
                 . 'the certificate\'s AIA caIssuers URL and complete the chain. '
                 . 'Opens outbound connections (same proxy/SSRF rules as CRL/OCSP).' );
    $out .= qq{<label class="checkbox-label"><input type="checkbox" name="p_aia" value="1"> }
          . qq{Fetch missing issuers via AIA (caIssuers) }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></label>\n};
  }
  # Outbound lookups (CRL/OCSP revocation AND AIA issuer fetches) follow the proxy
  # configuration automatically (PROXY + LOCAL_NETWORK); there is no per-request
  # proxy checkbox here. The online-check form states this in its intro, so it
  # passes no_proxy_note to skip it.
  if ( proxy_active() && !$opt{no_proxy_note} )
  {
    $out .= qq{<p class="rev-detail">Non-local outbound lookups (CRL/OCSP }
          . qq{revocation and AIA issuer fetches) use the proxy }
          . qq{(} . esc($PROXY) . qq{), with a one-shot fallback to a direct }
          . qq{connection if the proxy cannot reach a target.</p>\n};
  }
  return $out;
}

#------------------------------------------------------------------------------#
# helper: the "Allow conversion" checkbox (default OFF, HTTPS only).           #
#         When set, the decoded page offers key/cert/PFX conversions.          #
#------------------------------------------------------------------------------#
sub allowconv_checkbox
{
  my $query = shift;
  return '' unless is_https($query);
  return qq{<label class="checkbox-label"><input type="checkbox" name="p_allowconv" value="1"> }
       . qq{Allow conversion (download certificate / private key, build PFX)</label>\n};
}

# "Do not use Java keytool" - tick to parse/build keystores with the built-in
# pure-Perl engine instead of shelling out to keytool. Pre-ticked and sticky
# when keytool is not installed (the Perl engine is then the only option).
sub _jks_engine_checkbox
{
  my $query = shift;
  my $forced  = ! $HAVE_KEYTOOL;
  my $checked = ( $forced || ( $query && $query->param('p_jks_perl') ) ) ? ' checked' : '';
  my $html = qq{<label class="checkbox-label"><input type="checkbox" name="p_jks_perl" value="1"$checked> }
           . qq{Do not use Java <code>keytool</code> (use the built-in pure-Perl engine)</label>\n};
  $html .= qq{<p class="rev-detail">No Java <code>keytool</code> was found, so keystores are }
         . qq{read and written with the pure-Perl engine.</p>\n} if $forced;
  return $html;
}

#------------------------------------------------------------------------------#
# helper: build one key/value row (label is static, value may be HTML)         #
#------------------------------------------------------------------------------#
sub row       # row($label, $escaped_or_html_value)  -> <tr>...</tr>
{
  my ( $label, $value ) = @_;
  return "<tr><th>" . esc($label) . "</th><td>$value</td></tr>\n";
}
sub row_text  # row_text($label, $plain_text) - escapes the value
{
  my ( $label, $text ) = @_;
  return row( $label, '<span class="v-mono">' . esc($text) . '</span>' );
}
sub row_copy  # like row_text, plus a copy-to-clipboard button for the value
{
  my ( $label, $text ) = @_;
  return row_text( $label, $text ) unless defined $text && length $text;
  my $e = esc($text);                            # escapeHTML covers & < > " '
  return row( $label,
      qq{<span class="v-mono">$e</span>}
    . qq{<button type="button" class="copy-btn" data-copy="$e" }
    . qq{title="Copy to clipboard" aria-label="Copy">&#x2398;</button>} );
}

#------------------------------------------------------------------------------#
# helper: split the posted text into every PEM CERTIFICATE or                  #
#         CERTIFICATE REQUEST block, ignoring anything outside the             #
#         markers. Returns a list of [ $label, $base64body ] pairs.            #
#         (non-greedy + /g = one capture per block; /s so the body may         #
#          span newlines; the END label must match the BEGIN label)            #
#------------------------------------------------------------------------------#
sub extract_blocks
{
  my $text = shift;
  return () unless defined $text;
  my @blocks;
  # F4: linear scan - find each BEGIN, then index() forward for its exact END.
  # The old lazy /.*?/ backtracked across the whole remaining text for every
  # unmatched BEGIN (O(n^2): a BEGIN-flood with no END took minutes). index() is
  # a forward search; a missing END means none follows, so we stop.
  while ( $text =~ /-----BEGIN ((?:NEW )?CERTIFICATE(?: REQUEST)?)-----/g )
  {
    my $label = $1;
    my $body_start = pos($text);
    my $end = "-----END $label-----";
    my $ei = index( $text, $end, $body_start );
    last if $ei < 0;
    push @blocks, [ $label, substr( $text, $body_start, $ei - $body_start ) ];
    pos($text) = $ei + length($end);
  }
  return @blocks;
}

#------------------------------------------------------------------------------#
# helper: extract every PEM PRIVATE KEY block, VERBATIM (headers kept, so      #
#         legacy Proc-Type/DEK-Info encrypted keys still parse).               #
#         Returns a list of [ $label, $full_pem_block ] pairs.                 #
#------------------------------------------------------------------------------#
sub extract_key_blocks
{
  my $text = shift;
  return () unless defined $text;
  my @blocks;
  # F4: linear scan (see extract_blocks). Returns [ label, full verbatim PEM ].
  while ( $text =~ /-----BEGIN ((?:RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY)-----/g )
  {
    my $label      = $1;
    my $begin_at   = $-[0];                         # start of the BEGIN marker
    my $body_start = pos($text);
    my $end        = "-----END $label-----";
    my $ei = index( $text, $end, $body_start );
    last if $ei < 0;
    my $full_end = $ei + length($end);
    push @blocks, [ $label, substr( $text, $begin_at, $full_end - $begin_at ) ];
    pos($text) = $full_end;
  }
  return @blocks;
}

# True when the pasted text is an SSH key - an OpenSSH PEM block or a classic
# authorized_keys public line - rather than an X.509 / PKI object. Used only to
# give a tailored "wrong ecosystem" hint; this tool does not decode SSH keys.
sub _looks_like_ssh_key
{
  my $t = shift;
  return 0 unless defined $t;
  return 1 if $t =~ /-----BEGIN OPENSSH (?:PRIVATE|PUBLIC) KEY-----/;
  return 1 if $t =~ /^\s*(?:ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp\d+|sk-ssh-)/m;
  return 0;
}

# True when the pasted text looks like a JWK or JWKS (JSON with a "kty" member
# or a "keys" array). Only a hint trigger - the JWK tile does the real parsing.
sub _looks_like_jwk
{
  my $t = shift;
  return 0 unless defined $t && $t =~ /\{/;
  return 1 if $t =~ /"kty"\s*:/;
  return 1 if $t =~ /"keys"\s*:\s*\[/;
  return 0;
}

#------------------------------------------------------------------------------#
# JWK / JWKS viewer (?tool=jwk).  A JSON Web Key (set) is structural, not a PEM #
# object, so it has its own tile.  Per key: type/size, use, alg, kid, RFC 7638  #
# thumbprint, private/secret detection (never echoed) and - the tie-in - any    #
# embedded X.509 chain (x5c) decoded + trust-checked through the normal path,   #
# with x5t / x5t#S256 verified against it.                                      #
#------------------------------------------------------------------------------#

# base64url <-> bytes (JWK uses base64url without padding).
sub _b64url_decode
{
  my $s = shift;
  return '' unless defined $s;
  $s =~ s/\s+//g;
  $s =~ tr{-_}{+/};
  my $m = length($s) % 4;
  $s .= '=' x ( 4 - $m ) if $m;
  return MIME::Base64::decode_base64($s);
}

sub _b64url_encode
{
  my $b = MIME::Base64::encode_base64( defined $_[0] ? $_[0] : '', '' );
  $b =~ tr{+/}{-_};
  $b =~ s/=+$//;
  return $b;
}

# Exact bit length of a big-endian byte string (leading zero bytes ignored).
sub _int_bits
{
  my $b = shift;
  $b = '' unless defined $b;
  $b =~ s/^\x00+//;
  return 0 unless length $b;
  my $fb   = ord substr( $b, 0, 1 );
  my $hbit = 0;
  $hbit++ while $fb >>= 1;                           # index of the top set bit
  return 8 * ( length($b) - 1 ) + $hbit + 1;
}

# A minimal JSON string literal, for the RFC 7638 canonical form only.
sub _json_qstr
{
  my $s = shift;
  $s = '' unless defined $s;
  $s =~ s/([\\"])/\\$1/g;
  $s =~ s/\x08/\\b/g; $s =~ s/\x09/\\t/g; $s =~ s/\x0a/\\n/g;
  $s =~ s/\x0c/\\f/g; $s =~ s/\x0d/\\r/g;
  $s =~ s/([\x00-\x1f])/sprintf('\\u%04x', ord $1)/ge;
  return '"' . $s . '"';
}

# RFC 7638 JWK thumbprint (SHA-256, base64url). undef for an unknown key type or
# a key missing a required member.
sub _jwk_thumbprint
{
  my $k   = shift;
  my $kty = defined $k->{kty} ? $k->{kty} : '';
  my @req = $kty eq 'RSA' ? qw/e kty n/
          : $kty eq 'EC'  ? qw/crv kty x y/
          : $kty eq 'OKP' ? qw/crv kty x/
          : $kty eq 'oct' ? qw/k kty/
          :                 ();
  return undef unless @req;
  for my $m (@req) { return undef unless defined $k->{$m} && length $k->{$m}; }
  my $json = '{' . join( ',', map { _json_qstr($_) . ':' . _json_qstr( $k->{$_} ) } @req ) . '}';
  require Digest::SHA;
  return _b64url_encode( Digest::SHA::sha256($json) );
}

# Human description of the key type and its size / curve.
sub _jwk_keysize
{
  my $k   = shift;
  my $kty = defined $k->{kty} ? $k->{kty} : '';
  if ( $kty eq 'RSA' )
  {
    my $bits = _int_bits( _b64url_decode( $k->{n} ) );
    return $bits ? "RSA, ${bits}-bit" : 'RSA';
  }
  return 'EC, ' . ( defined $k->{crv} ? $k->{crv} : '?' )  if $kty eq 'EC';
  return 'OKP, ' . ( defined $k->{crv} ? $k->{crv} : '?' ) if $kty eq 'OKP';
  if ( $kty eq 'oct' )
  {
    my $bits = 8 * length( _b64url_decode( $k->{k} ) );
    return $bits ? "oct (symmetric), ${bits}-bit" : 'oct (symmetric)';
  }
  return length $kty ? $kty : 'unknown';
}

# True when a DER blob is a self-contained ASN.1 SEQUENCE: the outer tag is
# SEQUENCE and its declared length matches the bytes present exactly (so a
# truncated certificate is caught without needing an X.509 parser).
sub _der_complete
{
  my $der = shift;
  return 0 unless defined $der && length($der) >= 2;
  return 0 unless ord( substr( $der, 0, 1 ) ) == 0x30;     # SEQUENCE
  my $b = ord substr( $der, 1, 1 );
  my ( $len, $hdr );
  if ( $b < 0x80 ) { $len = $b; $hdr = 2; }
  else
  {
    my $n = $b & 0x7f;
    return 0 if $n == 0 || $n > 4 || length($der) < 2 + $n;
    $len = 0;
    $len = ( $len << 8 ) | ord( substr( $der, 2 + $_, 1 ) ) for 0 .. $n - 1;
    $hdr = 2 + $n;
  }
  return ( $hdr + $len == length($der) ) ? 1 : 0;
}

# Diagnose an x5c entry (whitespace already stripped). Returns a precise HTML
# message naming the defect, or undef when it is well-formed standard-base64 DER
# of a complete certificate structure (decode_one then does the X.509 parse).
sub _x5c_problem
{
  my $s = shift;
  return 'the <code>x5c</code> entry is empty.' unless defined $s && length $s;
  return 'this <code>x5c</code> entry contains base64url characters '
       . '(<code>-</code> / <code>_</code>), but <code>x5c</code> must be '
       . '<strong>standard</strong> base64 of the DER certificate (RFC 7517 '
       . '&sect;4.7). It looks like a base64url value (such as a JWK modulus) was '
       . 'pasted where a certificate belongs.'
      if $s =~ /[-_]/;
  if ( $s =~ m{([^A-Za-z0-9+/=])} )
  {
    return 'this <code>x5c</code> entry contains a character that is not valid '
         . 'base64 (' . sprintf( '0x%02X', ord $1 ) . ').';
  }
  return 'this <code>x5c</code> entry is not a whole number of base64 quartets '
       . '(length ' . length($s) . ').'
      if length($s) % 4;
  my $der = eval { MIME::Base64::decode_base64($s) };
  return 'this <code>x5c</code> entry could not be base64-decoded.'
      unless defined $der && length $der;
  return 'the decoded ' . length($der) . ' bytes are not a complete DER '
       . 'certificate &ndash; the outer SEQUENCE length does not match the data, '
       . 'so the certificate is truncated or malformed.'
      unless _der_complete($der);
  return undef;
}

# DER INTEGER (TLV, hex) from an unsigned big-endian hex string: drop leading
# zero octets, then prepend 00 when the top bit is set so it stays positive.
sub _der_int_hex
{
  my $h = shift;
  $h = '' unless defined $h;
  $h =~ s/^(?:00)+//;
  $h = '00' if $h eq '';
  $h = '00' . $h if hex( substr( $h, 0, 2 ) ) & 0x80;
  return '02' . _der_len( length($h) / 2 ) . $h;
}

# Build the canonical SubjectPublicKeyInfo (DER bytes) for a JWK's PUBLIC key,
# the same encoding a certificate carries, so it can be compared byte-for-byte
# with _spki_from_cert_der. Returns undef for an unknown/unsupported key type.
sub _jwk_spki
{
  my $k   = shift;
  my $kty = defined $k->{kty} ? $k->{kty} : '';
  if ( $kty eq 'RSA' )
  {
    return undef unless defined $k->{n} && defined $k->{e};
    my $body = _der_int_hex( unpack 'H*', _b64url_decode( $k->{n} ) )
             . _der_int_hex( unpack 'H*', _b64url_decode( $k->{e} ) );
    my $rsapub  = '30' . _der_len( length($body) / 2 ) . $body;
    my $algid   = '300D06092A864886F70D0101010500';        # rsaEncryption + NULL
    my $bs_body = '00' . $rsapub;                           # BIT STRING, 0 unused
    my $bitstr  = '03' . _der_len( length($bs_body) / 2 ) . $bs_body;
    my $spki    = $algid . $bitstr;
    return pack 'H*', '30' . _der_len( length($spki) / 2 ) . $spki;
  }
  if ( $kty eq 'EC' )
  {
    my %crv = ( 'P-256' => 'prime256v1', 'P-384' => 'secp384r1',
                'P-521' => 'secp521r1',  'secp256k1' => 'secp256k1' );
    my $cv = $crv{ $k->{crv} // '' } or return undef;
    my $e  = $EC_CURVE{$cv} or return undef;
    my ( $coid, $clen ) = @$e;                              # $coid already a 06-TLV
    my $x = unpack 'H*', _b64url_decode( $k->{x} );
    my $y = unpack 'H*', _b64url_decode( $k->{y} );
    $x = ( '0' x ( $clen * 2 - length $x ) ) . $x if length $x < $clen * 2;
    $y = ( '0' x ( $clen * 2 - length $y ) ) . $y if length $y < $clen * 2;
    return undef if length $x != $clen * 2 || length $y != $clen * 2;
    my $algid_body = '06072A8648CE3D0201' . $coid;          # ecPublicKey + curve
    my $algid  = '30' . _der_len( length($algid_body) / 2 ) . $algid_body;
    my $point  = '0004' . $x . $y;                          # 00 unused | 04 | X | Y
    my $bitstr = '03' . _der_len( length($point) / 2 ) . $point;
    my $spki   = $algid . $bitstr;
    return pack 'H*', '30' . _der_len( length($spki) / 2 ) . $spki;
  }
  if ( $kty eq 'OKP' )
  {
    my %oid = ( Ed25519 => '06032B6570', Ed448 => '06032B6571',
                X25519  => '06032B656E', X448  => '06032B656F' );
    my $o = $oid{ $k->{crv} // '' } or return undef;
    return undef unless defined $k->{x};
    my $algid   = '30' . _der_len( length($o) / 2 ) . $o;   # curve OID, no params
    my $bs_body = '00' . unpack 'H*', _b64url_decode( $k->{x} );
    my $bitstr  = '03' . _der_len( length($bs_body) / 2 ) . $bs_body;
    my $spki    = $algid . $bitstr;
    return pack 'H*', '30' . _der_len( length($spki) / 2 ) . $spki;
  }
  return undef;
}

# Does the JWK's PUBLIC key match the certificate in x5c[0]? A JWK that carries an
# x5c must describe the same key the certificate does (RFC 7517 §4.7); a mismatch
# means the key and certificate were paired wrongly. Compares the JWK's canonical
# SubjectPublicKeyInfo to the certificate's, exactly (so the exponent and curve
# must match too); on a non-exact result it falls back to a raw key-material
# containment test, which still catches a genuinely different key. Returns
# 'exact', 'material', 'mismatch', or undef (cannot tell).
sub _jwk_matches_cert
{
  my ( $k, $der ) = @_;
  my $cert_spki = eval { _spki_from_cert_der($der) };
  return undef unless defined $cert_spki && length $cert_spki;

  my $jwk_spki = _jwk_spki($k);
  return 'exact' if defined $jwk_spki && length $jwk_spki && $jwk_spki eq $cert_spki;

  my $kty = defined $k->{kty} ? $k->{kty} : '';
  my $needle;
  if ( $kty eq 'RSA' ) { ( $needle = _b64url_decode( $k->{n} ) ) =~ s/^\x00+//; }
  elsif ( $kty eq 'EC' )
  {
    my $x = _b64url_decode( $k->{x} );
    my $y = _b64url_decode( $k->{y} );
    $needle = "\x04" . $x . $y if length $x && length $y;
  }
  elsif ( $kty eq 'OKP' ) { $needle = _b64url_decode( $k->{x} ); }
  return undef unless defined $needle && length $needle;
  return ( index( $cert_spki, $needle ) >= 0 ) ? 'material' : 'mismatch';
}

# Read the submitted JWK/JWKS text. ( $raw, undef ) on success, ( undef, '' )
# when there is nothing yet (render the form), ( undef, $msg ) on an error.
sub _jwk_input_text
{
  my $query = shift;
  my $raw   = '';
  my $fh    = eval { $query->upload('p_jwk_file') };
  if ($fh) { local $/; binmode $fh; my $d = <$fh>; $raw = $d if defined $d; }
  if ( !length $raw )
  {
    my $t = $query->param('p_jwk_text');
    $raw = $t if defined $t && length $t;
  }
  return ( undef, '' ) unless defined $raw && $raw =~ /\S/;
  return ( undef, 'The input is too large (limit ' . _upload_max_label() . ').' )
      if length($raw) > _upload_max_bytes();
  return ( $raw, undef );
}

sub _form_jwk
{
  my $query = shift;
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">JWK / JWKS viewer</h2>\n};
  print qq{<p class="rev-detail">Inspect a JSON Web Key or key set (RFC 7517). }
      . qq{Each key's type, curve or size, use, algorithm and <code>kid</code> are }
      . qq{shown, with its RFC 7638 thumbprint. Private and secret members are }
      . qq{detected and never echoed. An embedded certificate chain }
      . qq{(<code>x5c</code>) is decoded and trust-checked like a pasted }
      . qq{certificate, and <code>x5t</code> / <code>x5t#S256</code> are verified }
      . qq{against it.</p>\n};
  print $query->start_multipart_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_jwk" value="1">\n};
  print qq{<div class="file-row"><label for="p_jwk_file">File (.json / .jwk / .jwks): </label>}
      . qq{<input type="file" name="p_jwk_file" id="p_jwk_file" accept=".json,.jwk,.jwks,.txt"></div>\n};
  print _upload_limit_hint();
  print qq{<div class="file-row"><label for="p_jwk_text">or paste JSON: </label>}
      . qq{<textarea name="p_jwk_text" id="p_jwk_text" class="cer-input" rows="12" }
      . qq{placeholder='{ "keys": [ { "kty": "EC", "crv": "P-256", ... } ] }' }
      . qq{autocapitalize="off" autocorrect="off" spellcheck="false"></textarea></div>\n};
  print qq{<div class="action-row">};
  print $query->submit( -name => 'p_jwkbtn', -value => 'Decode JWK', -class => 'btn' );
  print qq{</div>\n};
  print $query->end_form;
  print qq{</div>\n};
}

# Render one key's summary table (no private/secret material).
sub _render_jwk_key
{
  my ( $k, $idx ) = @_;
  my $kty  = defined $k->{kty} ? $k->{kty} : '';
  my $rows = '';
  $rows .= row( 'kid', ( defined $k->{kid} && length $k->{kid} )
      ? '<span class="v-mono">' . esc( $k->{kid} ) . '</span>'
      : '<span class="rev-detail">(none)</span>' );
  $rows .= row( 'Type / size', esc( _jwk_keysize($k) ) );

  # RSA public exponent, as an integer (65537 = F4 is the near-universal value).
  if ( $kty eq 'RSA' && defined $k->{e} && length $k->{e} )
  {
    ( my $eb = _b64url_decode( $k->{e} ) ) =~ s/^\x00+//;
    if ( length($eb) && length($eb) <= 7 )
    {
      my $ev = 0; $ev = $ev * 256 + ord($_) for split //, $eb;
      $rows .= row( 'Exponent (e)', esc($ev) . ( $ev == 65537 ? ' (F4)' : '' ) );
    }
  }

  $rows .= row( 'Use',       esc( $k->{use} ) ) if defined $k->{use} && length $k->{use};
  $rows .= row( 'Algorithm', esc( $k->{alg} ) ) if defined $k->{alg} && length $k->{alg};
  $rows .= row( 'Key ops',   esc( join( ', ', grep { defined } @{ $k->{key_ops} } ) ) )
      if ref $k->{key_ops} eq 'ARRAY' && @{ $k->{key_ops} };

  # RFC 7517 §4.3: "use" and "key_ops" SHOULD NOT be present together.
  $rows .= row( 'Note', '<span class="v-warn">&#9888; both <code>use</code> and '
      . '<code>key_ops</code> are present &ndash; RFC 7517 &sect;4.3 recommends '
      . 'not using them together</span>' )
      if defined $k->{use} && length $k->{use}
      && ref $k->{key_ops} eq 'ARRAY' && @{ $k->{key_ops} };

  my $tp = _jwk_thumbprint($k);
  $rows .= row( 'Thumbprint (RFC 7638)', defined $tp
      ? '<span class="v-mono">' . esc($tp) . '</span> <span class="rev-detail">(SHA-256)</span>'
      : '<span class="rev-detail">n/a for this key type</span>' );

  my %priv = ( RSA => [qw/d p q dp dq qi/], EC => ['d'], OKP => ['d'], oct => ['k'] );
  my $has_priv = 0;
  for my $m ( @{ $priv{$kty} || [] } ) { $has_priv = 1 if defined $k->{$m} && length $k->{$m}; }
  if ( $kty eq 'oct' )
  {
    $rows .= row( 'Visibility', '<span class="st-failed">symmetric secret &ndash; not displayed</span>' );
  }
  elsif ($has_priv)
  {
    $rows .= row( 'Visibility', '<span class="st-failed">PRIVATE key &ndash; private parameters present, not displayed</span>' );
  }
  else
  {
    $rows .= row( 'Visibility', '<span class="st-success">public key</span>' );
  }

  $rows .= row( 'x5u', '<span class="v-mono">' . esc( $k->{x5u} ) . '</span>'
      . ' <span class="rev-detail">(certificate URL - not fetched)</span>' )
      if defined $k->{x5u} && length $k->{x5u};

  # x5c-derived checks - only when x5c[0] is a usable certificate; against a
  # broken x5c a "mismatch" would be misleading.
  if ( ref $k->{x5c} eq 'ARRAY' && @{ $k->{x5c} } )
  {
    ( my $c = defined $k->{x5c}[0] ? $k->{x5c}[0] : '' ) =~ s/\s+//g;
    my $bad = _x5c_problem($c);
    if ($bad)
    {
      $rows .= row( 'Certificate binding', '<span class="rev-detail">cannot check '
          . '&ndash; x5c[0] is not a valid certificate</span>' );
      for my $field ( 'x5t', 'x5t#S256' )             # not qw// - the '#' trips it
      {
        next unless defined $k->{$field} && length $k->{$field};
        $rows .= row( $field, '<span class="rev-detail">cannot verify &ndash; '
            . 'x5c[0] is not a valid certificate</span>' );
      }
    }
    else
    {
      my $der = MIME::Base64::decode_base64($c);

      # the JWK and its certificate must describe the SAME public key
      my $bind = _jwk_matches_cert( $k, $der );
      my %bmsg = (
        exact    => '<span class="st-success">the public key matches x5c[0] '
                  . '(exact SPKI match)</span>',
        material => '<span class="st-success">the public key matches x5c[0]</span>',
        mismatch => '<span class="st-failed">the public key does NOT match x5c[0] '
                  . '&ndash; key and certificate are mismatched</span>',
      );
      $rows .= row( 'Certificate binding', ( defined $bind && $bmsg{$bind} )
          ? $bmsg{$bind}
          : '<span class="rev-detail">could not compare the keys</span>' );

      require Digest::SHA;
      for my $pair ( [ 'x5t', \&Digest::SHA::sha1 ], [ 'x5t#S256', \&Digest::SHA::sha256 ] )
      {
        my ( $field, $fn ) = @$pair;
        next unless defined $k->{$field} && length $k->{$field};
        ( my $got = $k->{$field} ) =~ s/\s+//g;
        my $ok = _b64url_encode( $fn->($der) ) eq $got;
        $rows .= row( $field, $ok
            ? '<span class="st-success">matches x5c[0]</span>'
            : '<span class="st-failed">does NOT match x5c[0]</span>' );
      }
    }
  }

  # Each key sits in the standard green result panel, like a decoded certificate.
  my $title = qq{<span class="cert-index">Key #$idx</span>}
      . ( ( defined $k->{kid} && length $k->{kid} )
          ? qq{<span class="cn">} . esc( $k->{kid} ) . qq{</span>} : '' );
  return qq{<div class="tool-section">\n}
       . qq{<h2 class="tool-section-title">$title</h2>\n}
       . qq{<table class="kv">\n$rows</table>\n}
       . qq{</div>\n};
}

sub jwk_decode_page
{
  my $query = shift;
  page_head( $query, no_store => 1 );
  print "<h1>JWK / JWKS viewer</h1>\n";

  if ( !$HAVE_JSON )
  {
    print _tool_topnav( $query, 'jwk' );
    print page_banner( 'error', '&#9888; The JWK viewer needs the JSON::PP '
        . 'module, which is not available in this build.' );
    page_foot( $query, new_query => 1 );
    return;
  }

  my ( $raw, $err ) = _jwk_input_text($query);
  if ( !defined $raw )
  {
    print _tool_topnav( $query, 'jwk' );
    if ( defined $err && length $err ) {
      print page_banner( 'error', '&#9888; ' . esc($err) );
    }
    elsif ( defined $query->param('p_jwk') ) {
      # a genuine (but empty) submit, not a fresh ?tool=jwk form open
      print page_banner( 'warn',
          'No input was provided &ndash; add your input below and try again.' );
    }
    _form_jwk($query);
    page_foot( $query, new_query => 0 );
    return;
  }

  my $data = eval { JSON::PP->new->utf8->decode($raw) };
  if ( $@ || !defined $data )
  {
    print _tool_topnav( $query, 'jwk' );
    print page_banner( 'error', '&#9888; This is not valid JSON.' );
    _form_jwk($query);
    page_foot( $query, new_query => 0 );
    return;
  }

  my @keys;
  if    ( ref $data eq 'HASH' && ref $data->{keys} eq 'ARRAY' ) { @keys = @{ $data->{keys} }; }
  elsif ( ref $data eq 'HASH' && defined $data->{kty} )         { @keys = ($data); }
  else
  {
    print _tool_topnav( $query, 'jwk' );
    print page_banner( 'error', '&#9888; JSON parsed, but it is neither a JWKS '
        . '(a "keys" array) nor a single JWK (a "kty" member).' );
    _form_jwk($query);
    page_foot( $query, new_query => 0 );
    return;
  }

  print _result_topnav($query);                     # New query + Tools (results)
  my $MAXK = 50;
  my $ntot = scalar @keys;
  if ( @keys > $MAXK )
  {
    print qq{<div class="cert-error">The set holds $ntot keys; showing the first }
        . qq{$MAXK.</div>\n};
    @keys = @keys[ 0 .. $MAXK - 1 ];
  }
  print qq{<p class="summary-line">Found $ntot key} . ( $ntot == 1 ? '' : 's' )
      . qq{ in the input.</p>\n};

  my @x5c_meta;
  my $cn  = 0;
  my $idx = 0;
  for my $k (@keys)
  {
    $idx++;
    unless ( ref $k eq 'HASH' )
    {
      print qq{<div class="cert-error">Key #$idx is not a JSON object - skipped.</div>\n};
      next;
    }
    print _render_jwk_key( $k, $idx );

    next unless ref $k->{x5c} eq 'ARRAY' && @{ $k->{x5c} };
    my $xi = 0;
    for my $b64 ( @{ $k->{x5c} } )
    {
      $xi++;
      ( my $clean = defined $b64 ? $b64 : '' ) =~ s/\s+//g;
      my $prob = _x5c_problem($clean);
      if ( defined $prob )
      {
        # Precise, on-screen reason instead of a generic "could not decode".
        print qq{<div class="tool-section">\n}
            . qq{<h2 class="tool-section-title"><span class="cert-index">x5c #$xi</span>}
            . qq{ invalid certificate</h2>\n}
            . qq{<div class="cert-error">&#9888; $prob</div>\n}
            . qq{</div>\n};
        next;
      }
      my $der = MIME::Base64::decode_base64($clean);
      my ( $h, $meta ) = decode_one( MIME::Base64::encode_base64($der), ++$cn, 0, 0 );
      print $h;
      push @x5c_meta, $meta if $meta;
    }
  }

  if (@x5c_meta)
  {
    print intercept_banner( [ map { $_->{der} } grep { $_->{der} } @x5c_meta ] );
    print chain_controls( \@x5c_meta );
  }

  page_foot( $query, new_query => 1 );
}

#------------------------------------------------------------------------------#
# cert_fields() - the single per-certificate extractor.                        #
#                                                                              #
# Parses one certificate's DER into a flat, semantic model (raw values, not    #
# HTML) that every renderer consumes: decode_one() for the result page and     #
# report_pdf() for the PDF export. Keeping extraction here means the PDF can    #
# never disagree with the page, and a new field shows up in both.              #
#                                                                              #
# $decoded = Crypt::X509 object, $x509 = Crypt::OpenSSL::X509 (may be undef).   #
# Returns a hash-ref; callers read $F->{...}. Pure extraction - no network,    #
# no revocation (that is request-scoped and passed in by the caller).          #
#------------------------------------------------------------------------------#
sub cert_fields
{
  my ( $der, $decoded, $x509 ) = @_;
  my %F;

  #--- role / flags ---------------------------------------------------------
  my $subj_dn = eval { my $r = $decoded->Subject; ( $r && @$r ) ? join( ', ', @$r ) : '' } // '';
  my $iss_dn  = eval { my $r = $decoded->Issuer;  ( $r && @$r ) ? join( ', ', @$r ) : '' } // '';
  $F{subject_dn}  = $subj_dn;
  $F{issuer_dn}   = $iss_dn;
  $F{subject_cn}  = $decoded->subject_cn;
  $F{issuer_cn}   = $decoded->issuer_cn;
  $F{selfsigned}  = ( length $subj_dn && $subj_dn eq $iss_dn ) ? 1 : 0;
  $F{is_ca}       = cert_is_ca($der) ? 1 : 0;
  $F{is_root}         = ( $F{selfsigned} && $F{is_ca} ) ? 1 : 0;
  $F{is_intermediate} = ( $F{is_ca} && !$F{selfsigned} ) ? 1 : 0;

  #--- version / serial / validity -----------------------------------------
  $F{version}    = $decoded->version_string;
  $F{serial_dec} = $decoded->serial;
  $F{serial_hex} = eval { $x509 ? $x509->serial() : undef };
  my $nb = $decoded->not_before;
  my $na = $decoded->not_after;
  $F{not_before} = $nb;
  $F{not_after}  = $na;
  {
    my $now = time();
    if    ( defined $nb && $nb > $now ) { $F{validity_state} = 'not_yet'; }
    elsif ( defined $na && $na < $now ) {
      $F{validity_state} = 'expired';
      $F{validity_days}  = int( ( $now - $na ) / 86400 );   # days ago
    }
    else {
      $F{validity_state} = 'valid';
      $F{validity_days}  = defined $na ? int( ( $na - $now ) / 86400 ) : undef;  # days left
    }
  }

  #--- subject / issuer detail (named DN components) ------------------------
  for my $m (qw(subject_country subject_state subject_locality subject_org
                subject_ou subject_email
                issuer_country issuer_state issuer_locality issuer_org issuer_email)) {
    my $v = eval { $decoded->$m };
    $F{$m} = $v if defined $v && length $v;
  }

  #--- SAN ------------------------------------------------------------------
  my @san = _san_display($der);
  @san = @{ $decoded->SubjectAltName } if !@san && $decoded->SubjectAltName;
  $F{san} = \@san;

  #--- public key -----------------------------------------------------------
  my $pk_alg = $decoded->PubKeyAlg;
  $pk_alg = $ALG_OID{ $decoded->pubkey_algorithm // '' }
      if !( defined $pk_alg && length $pk_alg );
  $F{pubkey_alg}  = defined $pk_alg ? $pk_alg : '';
  $F{pubkey_oid}  = $decoded->pubkey_algorithm;
  $F{rsa_bits}    = _rsa_modulus_bits($x509);
  my ( $cname, $cbits ) = _ec_curve_info($der);
  $F{ec_curve}    = $cname;
  $F{ec_bits}     = $cbits;
  $F{spki_bits}   = $decoded->pubkey_size;

  #--- signature ------------------------------------------------------------
  my $sig_oid   = $decoded->sig_algorithm;
  my $sig_parts = ( defined $sig_oid && $SIG_ALG_PARTS{$sig_oid} ) || [ '', '' ];
  my $sig_enc   = $decoded->SigEncAlg;
  $sig_enc = $sig_parts->[0] unless defined $sig_enc && length $sig_enc;
  my $sig_hash  = $decoded->SigHashAlg;
  $sig_hash = $sig_parts->[1] unless defined $sig_hash && length $sig_hash;
  if ( defined $sig_oid && $sig_oid eq '1.2.840.113549.1.1.10'
       && !( defined $sig_hash && length $sig_hash ) ) {
    $sig_hash = _pss_hash( _cert_sig_algid($der) );
  }
  $F{sig_oid}  = $sig_oid;
  $F{sig_enc}  = $sig_enc;
  $F{sig_hash} = $sig_hash;
  $F{sig_name} = eval { $x509 ? $x509->sig_alg_name : undef };

  #--- Merkle Tree Certificate (MTC) ---------------------------------------
  # Detected purely from the signatureAlgorithm OID. The outer X.509 decodes
  # normally; the MTC-specific detail lives in the serialNumber (log/index) and
  # in the TLS-encoded MTCProof carried by the signatureValue, which the
  # Structure view parses on demand (not here).
  $F{is_mtc} = ( defined $sig_oid && $sig_oid eq $MTC_PROOF_OID ) ? 1 : 0;
  if ( $F{is_mtc} )
  {
    my ( $log, $idx ) = _mtc_serial_split($der);
    $F{mtc_log}   = $log if defined $log;
    $F{mtc_index} = $idx if defined $idx;
    # id-pe-mtcCertificationAuthority-SHA256 marks a CA's own MTC certificate.
    $F{mtc_ca} = defined( ( _ext_by_oid( $der, '06082B06010505070126' ) )[1] ) ? 1 : 0;
  }

  #--- key usage / EKU ------------------------------------------------------
  if ( defined $decoded->KeyUsage && @{ $decoded->KeyUsage } ) {
    my @ku = grep { !/^critical$/i } @{ $decoded->KeyUsage };
    $F{ku}      = \@ku;
    $F{ku_crit} = ( @{ $decoded->KeyUsage } != @ku ) ? 1 : 0;
  }
  $F{eku} = ( defined $decoded->ExtKeyUsage && @{ $decoded->ExtKeyUsage } )
          ? [ @{ $decoded->ExtKeyUsage } ] : undef;

  #--- basic constraints, SKI, AKI -----------------------------------------
  $F{bc_is_ca} = _bc_is_ca($der) ? 1 : 0;
  $F{ski}      = defined $decoded->subject_keyidentifier
               ? hex_id( $decoded->subject_keyidentifier ) : undef;
  $F{aki}      = defined $decoded->key_identifier
               ? hex_id( $decoded->key_identifier ) : undef;

  #--- AIA / CDP / SIA ------------------------------------------------------
  my ( $ocsp, $caiss ) = _aia_urls($der);
  $F{aia_ocsp} = $ocsp;
  $F{aia_ca}   = $caiss;
  if ( defined $decoded->CRLDistributionPoints2 ) {
    my %CRL = $decoded->CRLDistributionPoints2;
    $F{cdp} = \%CRL if keys %CRL;
  }
  if ( defined $decoded->SubjectInfoAccess ) {
    my %SIA = $decoded->SubjectInfoAccess;
    $F{sia} = \%SIA if keys %SIA;
  }

  #--- policies & related v3 extensions (decoded from DER) ------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D20' );
    if ( defined $val ) { my @pl = _decode_cert_policies($val);
      $F{cert_policies} = { crit => ($crit?1:0), list => \@pl } if @pl; }
  }
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D1E' );
    if ( defined $val ) { my ( $perm, $excl ) = _decode_name_constraints($val);
      $F{name_constraints} = { crit => ($crit?1:0), permitted => $perm, excluded => $excl }
        if ( $perm && @$perm ) || ( $excl && @$excl ); }
  }
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D36' );
    if ( defined $val ) { my $skip = _decode_inhibit_anypolicy($val);
      $F{inhibit_anypolicy} = { crit => ($crit?1:0), skip => $skip } if defined $skip; }
  }
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '06082B06010505070103' );
    if ( defined $val ) { my @ids = _decode_qc_statements($val);
      $F{qc_statements} = { crit => ($crit?1:0), ids => \@ids } if @ids; }
  }

  #--- SCTs (embedded CT) ---------------------------------------------------
  {
    my @e = sort { $a->{timestamp} <=> $b->{timestamp} } _sct_entries_of($der);
    $F{sct} = \@e if @e;
  }

  #--- fingerprints ---------------------------------------------------------
  if ($x509) {
    $F{fp_md5}    = eval { $x509->fingerprint_md5()    };
    $F{fp_sha1}   = eval { $x509->fingerprint_sha1()   };
    $F{fp_sha256} = eval { $x509->fingerprint_sha256() };
  }
  $F{spki_pin} = cert_spki_pin($der);

  return \%F;
}

#------------------------------------------------------------------------------#
# Merkle Tree Certificate helpers (display only - never a trust verdict).       #
#------------------------------------------------------------------------------#

# big-endian bytes -> integer (used for <= 8-byte fields: uint24/uint48, serial)
sub _mtc_be_int
{
  my ($b) = @_;
  my $v = 0;
  $v = $v * 256 + $_ for unpack( 'C*', ( defined $b ? $b : '' ) );
  return $v;
}

# serialNumber of an MTC is (log_number << 48) | leaf_index. Read the INTEGER
# bytes straight from the DER and split. Returns (log_number, leaf_index) or ().
sub _mtc_serial_split
{
  my ($der) = @_;
  my ( $t, $hl ) = _tlv( $der, 0 );                 # Certificate SEQUENCE
  return () unless defined $t && $t == 0x30;
  my ( $t2, $hl2 ) = _tlv( $der, $hl );             # tbsCertificate SEQUENCE
  return () unless defined $t2 && $t2 == 0x30;
  my $q = $hl + $hl2;                               # into tbsCertificate
  my ( $vt, undef, undef, $vtot ) = _tlv( $der, $q );
  return () unless defined $vt;
  $q += $vtot if $vt == 0xA0;                       # skip optional [0] version
  my ( $st, $sh, $sl ) = _tlv( $der, $q );          # serialNumber INTEGER
  return () unless defined $st && $st == 0x02 && $sl > 0;
  my $bytes = substr( $der, $q + $sh, $sl );
  $bytes =~ s/^\x00// if length($bytes) > 1;        # drop a leading sign-pad byte
  my $len = length $bytes;
  my $idx = ( $len >= 6 ) ? substr( $bytes, -6 )          : $bytes;
  my $log = ( $len >  6 ) ? substr( $bytes, 0, $len - 6 ) : '';
  return ( _mtc_be_int($log), _mtc_be_int($idx) );
}

# The signatureValue BIT STRING content (unused-bits octet dropped). For a
# classic certificate this is the raw signature; for an MTC it is the MTCProof.
sub _cert_sigvalue
{
  my ($der) = @_;
  my ( $t, $hl ) = _tlv( $der, 0 );                 # Certificate SEQUENCE
  return undef unless defined $t && $t == 0x30;
  my $p = $hl;
  my ( undef, undef, undef, $tbstot ) = _tlv( $der, $p ); $p += $tbstot;  # tbsCertificate
  my ( undef, undef, undef, $algtot ) = _tlv( $der, $p ); $p += $algtot;  # signatureAlgorithm
  my ( $bt, $bh, $bl ) = _tlv( $der, $p );                                # signatureValue
  return undef unless defined $bt && $bt == 0x03 && $bl >= 1;
  return substr( $der, $p + $bh + 1, $bl - 1 );     # skip the unused-bits octet
}

# Parse the TLS-encoded MTCProof (draft-ietf-plants-merkle-tree-certs-09):
#   struct { Extension extensions<0..2^16-1>; uint48 start; uint48 end;
#            opaque inclusion_proof<0..2^16-1>;
#            Cosignature signatures<0..2^24-1>; }
# where Cosignature = { opaque cosigner_id<1..2^8-1>; opaque signature<0..2^16-1> }.
# Display only; the widths live here so a draft bump is a one-spot edit.
sub _mtc_proof_parse
{
  my ($der) = @_;
  my $pf = _cert_sigvalue($der);
  return undef unless defined $pf;
  my %P = ( ok => 0 );
  my $n = length $pf;
  my $o = 0;
  my $need = sub { $o + $_[0] <= $n };

  return \%P unless $need->(2);
  my $elen = unpack( 'n', substr( $pf, $o, 2 ) ); $o += 2;
  return \%P unless $need->($elen); $o += $elen;
  $P{ext_len} = $elen;

  return \%P unless $need->(12);
  $P{start} = _mtc_be_int( substr( $pf, $o, 6 ) ); $o += 6;
  $P{end}   = _mtc_be_int( substr( $pf, $o, 6 ) ); $o += 6;

  return \%P unless $need->(2);
  my $iplen = unpack( 'n', substr( $pf, $o, 2 ) ); $o += 2;
  return \%P unless $need->($iplen);
  my $ip = substr( $pf, $o, $iplen ); $o += $iplen;
  $P{hashes} = [ map { unpack( 'H*', $_ ) } unpack( "(a$MTC_HASH_SIZE)*", $ip ) ];
  $P{ip_ragged} = ( $iplen % $MTC_HASH_SIZE ) ? 1 : 0;

  return \%P unless $need->(3);
  my $slen = _mtc_be_int( substr( $pf, $o, 3 ) ); $o += 3;
  return \%P unless $need->($slen);
  my $sigs = substr( $pf, $o, $slen );

  my @co; my $q = 0; my $sn = length $sigs;
  while ( $q + 1 <= $sn )
  {
    my $idl = unpack( 'C', substr( $sigs, $q, 1 ) ); $q += 1;
    last if $q + $idl + 2 > $sn;
    my $id  = substr( $sigs, $q, $idl ); $q += $idl;
    my $svl = unpack( 'n', substr( $sigs, $q, 2 ) ); $q += 2;
    last if $q + $svl > $sn;
    $q += $svl;
    push @co, { id => unpack( 'H*', $id ), idlen => $idl, siglen => $svl };
  }
  $P{cosigners} = \@co;
  $P{ok} = 1;
  return \%P;
}

#------------------------------------------------------------------------------#
# Structure view: a modal dialog showing the certificate's field tree. Generic  #
# for every certificate; for an MTC the signatureValue branch expands into the  #
# MTCProof. Browser only - it is never fed to report_pdf().                     #
#------------------------------------------------------------------------------#
sub cert_structure_html
{
  my ( $F, $der, $n, $cn ) = @_;
  my $mtc = $F->{is_mtc} ? 1 : 0;

  # box-drawing twigs (numeric entities + ASCII spaces keep one cell per glyph)
  my $T  = '&#9500;&#9472;';   # |-
  my $L  = '&#9492;&#9472;';   # `-
  my $C  = '&#9474;&nbsp;&nbsp;';  # vertical continuation (| plus two cells)
  my $S  = '&nbsp;&nbsp;&nbsp;';   # three blank cells

  my $k  = sub { qq{<span class="k">}  . $_[0]                . qq{</span>} };
  my $v  = sub { qq{<span class="v">}  . esc( defined $_[0] ? $_[0] : '' ) . qq{</span>} };
  my $mu = sub { qq{<span class="muted">} . esc( $_[0] )      . qq{</span>} };
  my $mc = sub { qq{<span class="mtc">}   . esc( $_[0] )      . qq{</span>} };

  my $t  = '';
  my $line = sub { my ( $twig, $html ) = @_; $t .= qq{<span class="tw">$twig</span> $html\n}; };

  # --- values ---------------------------------------------------------------
  my $serial = defined $F->{serial_hex}
      ? ( $F->{serial_hex} =~ /^0x/i ? $F->{serial_hex} : '0x' . $F->{serial_hex} )
      : ( defined $F->{serial_dec} ? $F->{serial_dec} : '?' );
  my $nb = defined $F->{not_before} ? ( gmtime( $F->{not_before} ) . ' GMT' ) : '';
  my $na = defined $F->{not_after}  ? ( gmtime( $F->{not_after} )  . ' GMT' ) : '';
  my $spki = $F->{pubkey_alg} || 'public key';
  if    ( defined $F->{ec_curve} && length $F->{ec_curve} ) { $spki .= " ($F->{ec_curve})"; }
  elsif ( $F->{rsa_bits} )  { $spki .= " ($F->{rsa_bits} bit)"; }
  elsif ( $F->{spki_bits} ) { $spki .= " ($F->{spki_bits} bit)"; }

  # --- tree -----------------------------------------------------------------
  $t .= $k->('Certificate') . ' ' . $mu->('(X.509 v3 wrapper)') . "\n";
  $line->( $T, $k->('TBSCertificate') . ' ' . $mu->('(to-be-signed content, signed by the Signature Value below)') );
  $line->( "$C$T", $k->('Version:') . ' ' . $v->( $F->{version} ) );

  my $serial_html = $k->('Serial Number:') . ' ' . $v->($serial);
  if ( $mtc ) {
    my $ann = '&#8594; Log ' . esc( defined $F->{mtc_log}   ? $F->{mtc_log}   : '?' )
            . ' &middot; leaf index ' . esc( defined $F->{mtc_index} ? $F->{mtc_index} : '?' );
    $serial_html .= '   ' . qq{<span class="mtc">$ann</span>};
  }
  $line->( "$C$T", $serial_html );

  my $sigalg = $mtc
      ? ( $mc->('id-alg-mtcProof') . ' ' . qq{<span class="badge">MTC</span>} )
      : $v->( ( defined $F->{sig_enc} && length $F->{sig_enc} ? $F->{sig_enc} . ' ' : '' )
              . '(' . ( $F->{sig_oid} // '' ) . ')' );
  $line->( "$C$T", $k->('Signature Algorithm:') . ' ' . $sigalg );
  $line->( "$C$T", $k->('Issuer:')  . ' ' . $v->( $F->{issuer_dn}  || $F->{issuer_cn}  || '' ) );
  $line->( "$C$T", $k->('Validity:') . ' ' . $v->( $nb ) . ' ' . $mu->('to') . ' ' . $v->( $na ) );
  $line->( "$C$T", $k->('Subject:') . ' ' . $v->( $F->{subject_dn} || $F->{subject_cn} || '(no common name)' ) );
  $line->( "$C$T", $k->('Subject Public Key Info:') . ' ' . $v->( $spki ) );

  # extensions (collected so the last gets the corner twig)
  my @ext;
  if ( $F->{san} && @{ $F->{san} } ) {
    push @ext, [ 'Subject Alternative Name:', $v->( join( ', ', @{ $F->{san} } ) ) ];
  }
  if ( $F->{ku} && @{ $F->{ku} } ) {
    push @ext, [ 'Key Usage:', $v->( join( ', ', @{ $F->{ku} } ) ) . ( $F->{ku_crit} ? ' ' . $mu->('(critical)') : '' ) ];
  }
  if ( $F->{eku} && @{ $F->{eku} } ) {
    push @ext, [ 'Extended Key Usage:', $v->( join( ', ', @{ $F->{eku} } ) ) ];
  }
  push @ext, [ 'Basic Constraints:', $v->( $F->{is_ca} ? 'CA:TRUE' : 'CA:FALSE' ) ];
  push @ext, [ 'Subject Key Identifier:',  $v->( $F->{ski} ) ] if defined $F->{ski};
  push @ext, [ 'Authority Key Identifier:', $v->( $F->{aki} ) ] if defined $F->{aki};
  push @ext, [ 'MTC Certification Authority', $mu->('(critical)') ] if $mtc && $F->{mtc_ca};

  $line->( "$C$L", $k->('Extensions:') );
  for my $i ( 0 .. $#ext ) {
    my $tw = ( $i == $#ext ) ? "$C$S$L" : "$C$S$T";
    $line->( $tw, $k->( $ext[$i][0] ) . ' ' . $ext[$i][1] );
  }

  $line->( $T, $k->('Signature Algorithm:') . ' ' .
      ( $mtc ? $mc->('id-alg-mtcProof') : $v->( '(' . ( $F->{sig_oid} // '' ) . ')' ) ) );

  if ( !$mtc )
  {
    my $sv = _cert_sigvalue($der);
    my $blen = defined $sv ? length($sv) : 0;
    my $desc = 'raw signature';
    $desc .= ' (' . join( '/', grep { length } ( $F->{sig_enc} // '', _norm_hash( $F->{sig_hash} // '' ) ) ) . ')'
        if ( ( $F->{sig_enc} // '' ) ne '' || ( $F->{sig_hash} // '' ) ne '' );
    $line->( $L, $k->('Signature Value:') . ' ' . $v->( $desc ) . ' ' . $mu->("$blen bytes") );
  }
  else
  {
    $line->( $L, $k->('Signature Value:') . ' ' . $mc->('MTCProof')
             . ' ' . $mu->('(TLS-encoded, no ASN.1 wrapper)') );
    my $P = _mtc_proof_parse($der);
    if ( $P && $P->{ok} )
    {
      $line->( "$S$T", $k->('Subtree Range:') . ' ' . $v->( 'start ' . $P->{start} ) . ' ' . $mu->('to') . ' ' . $v->( 'end ' . $P->{end} ) );
      my @h = @{ $P->{hashes} || [] };
      $line->( "$S$T", $k->('Inclusion Proof') . ' ' . $mu->( '(' . scalar(@h) . ' sibling SHA-256 hash' . ( @h == 1 ? '' : 'es' ) . '):' ) );
      my $show = @h > 3 ? 3 : scalar @h;
      for my $i ( 0 .. $show - 1 ) {
        my $last_hash = ( $i == $show - 1 && @h <= 3 );
        my $tw = $last_hash ? "$S$C$L" : "$S$C$T";
        $t .= qq{<span class="tw">$tw</span> } . $mu->("[$i]") . ' ' . qq{<span class="hash">} . esc( $h[$i] ) . qq{</span>} . "\n";
      }
      if ( @h > 3 ) {
        $line->( "$S$C$L", $mu->( '... ' . ( @h - 3 ) . ' more (1 hash per tree level)' ) );
      }
      my @co = @{ $P->{cosigners} || [] };
      if ( !@co ) {
        $line->( "$S$L", $k->('Cosignatures:') . ' ' . $mu->('none (landmark-relative mode)') );
      }
      else {
        $line->( "$S$L", $k->('Cosignatures:') . ' ' . $mu->( '(' . scalar(@co) . ')' ) );
        for my $i ( 0 .. $#co ) {
          my $tw = ( $i == $#co ) ? "$S$S$L" : "$S$S$T";
          $line->( $tw, $v->( 'cosigner 0x' . $co[$i]{id} ) . ' ' . $mu->( $co[$i]{siglen} . '-byte signature' ) );
        }
      }
    }
    else {
      $line->( "$S$L", $mu->('MTCProof present but could not be parsed') );
    }
  }

  # --- modal wrapper --------------------------------------------------------
  my $badge = $mtc ? qq{ &middot; <span class="struct-mtc-tag">Merkle Tree Certificate</span>} : '';
  my $id = "struct-$n";
  return <<"STRUCT";
<div id="$id" class="app-modal struct-modal" role="dialog" aria-modal="true" aria-label="Certificate structure">
  <div class="app-modal-box struct-box">
    <button type="button" class="app-about-close struct-close" aria-label="Close">&#215;</button>
    <h2 class="struct-title">Certificate Structure</h2>
    <p class="struct-sub"><span class="cn">@{[ esc($cn) ]}</span> &middot; #$n$badge</p>
    <div class="struct-tree">$t</div>
    <div class="struct-foot">
      <div class="struct-note">Browser view only &middot; <b>not included in the PDF report</b>.</div>
      <div class="struct-actions"><button type="button" class="btn struct-close">Close</button></div>
    </div>
  </div>
</div>
STRUCT
}

#------------------------------------------------------------------------------#
# decode and render a single certificate -> returns an HTML fragment           #
#------------------------------------------------------------------------------#
sub decode_one
{
  my ( $b64raw, $n, $do_crl, $cached, $served, $from_aia ) = @_;
  my $rev_state;    # revocation status for chain colouring

  # keep only the base64 payload
  ( my $b64 = $b64raw ) =~ s/\s+//g;

  if ( $b64 eq '' )
  {
    return qq{<div class="cert-error">Certificate #$n: empty PEM block.</div>\n};
  }

  my $der = MIME::Base64::decode($b64);
  if ( !defined $der || length($der) == 0 )
  {
    return qq{<div class="cert-error">Certificate #$n: could not base64-decode the PEM block.</div>\n};
  }

  my $decoded = Crypt::X509->new( cert => $der );
  if ( $decoded->error )
  {
    return qq{<div class="cert-error">Certificate #$n: error parsing certificate: }
         . esc( _clean_err( $decoded->error ) ) . qq{</div>\n};
  }

  # rebuild a clean PEM (64-column body) for Crypt::OpenSSL::X509
  my $pem = "-----BEGIN CERTIFICATE-----\n"
          . join( "\n", unpack( '(A64)*', $b64 ) )
          . "\n-----END CERTIFICATE-----\n";
  my $x509 = eval {
      Crypt::OpenSSL::X509->new_from_string( $pem, Crypt::OpenSSL::X509::FORMAT_PEM() );
  };

  # Single-source-of-truth model for this certificate. decode_one renders the
  # HTML below; report_pdf() renders the PDF from the same hash.
  my $F = cert_fields( $der, $decoded, $x509 );

  my $cn = $decoded->subject_cn;
  $cn = '(no common name)' unless defined $cn && length $cn;

  #--- CA / role detection --------------------------------------------------
  # cert_is_ca() reads the authoritative basicConstraints cA BOOLEAN from the
  # DER. basicConstraints is required for a v3 CA (RFC 5280) and is present even
  # when KeyUsage is absent, so a root that carries CA:TRUE but no KeyUsage is
  # still detected (and harvested); a certificate with keyCertSign but no
  # cA:TRUE is NOT a CA (S5). A root CA is additionally self-signed
  # (Subject == Issuer); a CA that is not self-signed is an intermediate.
  my $subj_dn = eval { my $r = $decoded->Subject; ( $r && @$r ) ? join( ', ', @$r ) : '' } // '';
  my $iss_dn  = eval { my $r = $decoded->Issuer;  ( $r && @$r ) ? join( ', ', @$r ) : '' } // '';
  my $selfsigned = ( length $subj_dn && $subj_dn eq $iss_dn ) ? 1 : 0;
  my $is_ca = cert_is_ca($der);
  my $is_root = ( $selfsigned && $is_ca ) ? 1 : 0;
  my $is_intermediate = ( $is_ca && !$selfsigned ) ? 1 : 0;
  ca_cache_harvest($der) if $is_ca;                # store CA certs for chain completion

  # "New CSR" button (right-aligned in the header) for end-entity certificates:
  # it posts this certificate's PEM to the CSR form, primed from its Subject/SAN.
  # Shown only when the openssl binary can actually build a request.
  my $csr_btn = ( !$is_ca && $HAVE_OPENSSL )
      ? qq{<form class="csr-new-form" method="POST" action="/cgi-bin/} . esc($ProgName) . qq{">}
        . qq{<input type="hidden" name="p_csr_cert" value="} . esc($pem) . qq{">}
        . qq{<button type="submit" class="btn btn-primary btn-small">New CSR</button></form>}
      : '';

  # "Open in decoder" button (right-aligned in the header): posts this
  # certificate's PEM back into the main decode flow with trust validation
  # enabled. Shown on certificates surfaced by the other tiles (CMS, live
  # server, PFX/JKS, cached CA, AIA) where a full decode + trust check is a
  # click away; suppressed in the decoder itself, where it would be redundant.
  my $open_btn = ( length $pem && $REQ_TOOL ne 'decode' )
      ? qq{<form class="cert-open-form" method="POST" action="/cgi-bin/} . esc($ProgName) . qq{">}
        . qq{<input type="hidden" name="p_cert" value="} . esc($pem) . qq{">}
        . qq{<input type="hidden" name="p_query" value="1">}
        . qq{<input type="hidden" name="p_validatetrust" value="1">}
        . qq{<button type="submit" class="btn btn-small">Open in decoder</button></form>}
      : '';

  # "Structure" button (right-aligned): opens this certificate's structure
  # dialog (the field tree). Shown for every certificate - leaf, intermediate
  # and root - as a read-only visual aid. Placed last in the header so, with the
  # buttons floated right, it sits to the left of "New CSR". The button is
  # wrapped in the SAME floated <form> element as "New CSR" (it never submits -
  # the button is type=button): matching the element type is what keeps the two
  # vertically aligned; a bare button or a <span> wrapper renders a few pixels high.
  my $struct_btn =
        qq{<form class="csr-new-form struct-form">}
      . qq{<button type="button" class="btn btn-small struct-open-btn" data-struct-open="struct-$n" title="Show certificate structure">}
      . qq{<svg class="struct-ic" viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">}
      . qq{<rect x="6" y="1.5" width="4" height="3.2" rx="0.6"></rect><rect x="1.5" y="11.3" width="4" height="3.2" rx="0.6"></rect>}
      . qq{<rect x="10.5" y="11.3" width="4" height="3.2" rx="0.6"></rect><path d="M8 4.7V9.2M3.5 9.2H12.5M3.5 9.2V11.3M12.5 9.2V11.3"></path></svg>}
      . qq{ Structure</button></form>};

  # "PEM" / "DER" export buttons (right-aligned): download this one certificate
  # as PEM or DER. Shown for the Cisco config extractor, where saving each
  # extracted certificate to a file is the point of the tool. These are public
  # certificates (no private-key material), so the download needs none of the
  # HTTPS/"Allow conversion" gating the key-bearing conversion flow uses: the
  # bytes are embedded in a data: URI and saved client-side via the download
  # attribute (CSP already allows data:). Wrapped in the same floated <form> as
  # the other header buttons so they line up.
  my $exp_btns = '';
  if ( $REQ_TOOL eq 'cisco' && length $der )
  {
    my $base = defined $cn ? safe_name($cn) : '';
    $base = "certificate-$n" unless length $base;
    my $pem_b64 = MIME::Base64::encode_base64( $pem, '' );
    my $der_b64 = MIME::Base64::encode_base64( $der, '' );
    # Each button is its own floated <form class="csr-new-form struct-form">, the
    # same element and spacing as Structure, so all header buttons sit an even
    # 0.5em apart. Floated-right items stack right-to-left in source order, so
    # DER is emitted before PEM to render as "PEM DER" left-to-right.
    my $der_form =
        qq{<form class="csr-new-form struct-form">}
      . qq{<a class="btn btn-small" download="$base.der" }
      .   qq{href="data:application/pkix-cert;base64,$der_b64" }
      .   qq{title="Download this certificate as DER">DER</a></form>};
    my $pem_form =
        qq{<form class="csr-new-form struct-form">}
      . qq{<a class="btn btn-small" download="$base.pem" }
      .   qq{href="data:application/x-pem-file;base64,$pem_b64" }
      .   qq{title="Download this certificate as PEM">PEM</a></form>};
    $exp_btns = $der_form . $pem_form;
  }

  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title"><span class="cert-index">Certificate #$n</span>}
          . ( $is_root ? qq{<span class="cert-index pill-root">Root-CA</span>} : '' )
          . ( $is_intermediate ? qq{<span class="cert-index pill-intermediate">Intermediate-CA</span>} : '' )
          . ( $from_aia ? qq{<span class="cert-index pill-aia">Fetched via AIA</span>}
              : $cached ? qq{<span class="cert-index pill-cached">Cached</span>} : '' )
          . ( $served ? qq{<span class="cert-index pill-served">Delivered by server</span>} : '' )
          . ( $F->{is_mtc} ? qq{<span class="cert-index pill-mtc" title="Merkle Tree Certificate (signatureAlgorithm id-alg-mtcProof)">MTC</span>} : '' )
          . qq{<span class="cn">} . esc($cn) . qq{</span>} . $open_btn . $csr_btn . $struct_btn . $exp_btns . qq{</h2>\n}
          . qq{<table class="kv">\n};

  #--- Subject --------------------------------------------------------------
  my $subj = $decoded->Subject;
  $out .= row_text( 'Certificate DN', join( ', ', @{$subj} ) )
      if $subj && @{$subj};
  $out .= row_text( 'Subject CN', $decoded->subject_cn )
      if defined $decoded->subject_cn && length $decoded->subject_cn;

  # SAN rendered from the DER so iPAddress, directoryName and otherName show
  # properly (Crypt::X509 leaves IP raw and dirName/otherName as HASH(0x..)).
  my @san_disp = _san_display($der);
  @san_disp = @{ $decoded->SubjectAltName } if !@san_disp && $decoded->SubjectAltName;
  if (@san_disp)
  {
    $out .= row( 'Subject alternate names',
        '<span class="v-mono">'
        . join( '<br>', map { esc($_) } @san_disp )
        . '</span>' );
  }

  # optional service-identity (RFC 9525) match - only meaningful for an
  # end-entity (leaf) certificate, so it is suppressed for CA certificates. The
  # field may hold several comma-separated DNS names or IP addresses; each is
  # checked against the SAN (dNSName / iPAddress) and reported with the basis of
  # the match. In strict mode the legacy Common-Name fallback is disabled.
  if ( defined $CHECK_HOST && length $CHECK_HOST && !$is_ca )
  {
    # SAN decoded from the DER (Crypt::X509 renders iPAddress as raw bytes, so use
    # _cert_san which keeps them raw, then convert IPs to canonical text here).
    my $san = _cert_san($der);
    my @dns = @{ $san->{dns} };
    my @ip  = grep { defined } map { _ip_ntop($_) } @{ $san->{ip} };
    my $cn  = $decoded->subject_cn;
    my $has_san = ( @dns || @ip ) ? 1 : 0;

    my @hosts = grep { length } map { s/^\s+|\s+$//gr } split /,/, $CHECK_HOST;
    my @lines;
    for my $h (@hosts)
    {
      my ( $ok, $how ) = identity_match( $h, \@dns, \@ip, $cn, $IDENTITY_STRICT );
      my $basis = $how eq 'san-ip'  ? ' (IP SAN)'
                : $how eq 'san-dns' ? ' (DNS SAN)'
                : $how eq 'cn'      ? ' (legacy CN match &ndash; not valid under RFC 9525)'
                :                     '';
      push @lines, $ok
          ? qq{<span class="st-success">} . esc($h) . qq{ &#10003; matches$basis</span>}
          : qq{<span class="st-failed">}  . esc($h) . qq{ does NOT match</span>};
    }
    if (@lines)
    {
      my $note = $IDENTITY_STRICT
          ? ' <span class="rev-detail">(strict: SAN only, no CN fallback)</span>'
          : ( !$has_san
                ? ' <span class="rev-detail">(no SAN &ndash; CN fallback used; modern clients would reject)</span>'
                : '' );
      $out .= row( 'Identity match', join( '<br>', @lines ) . $note );
    }
  }

  # optional purpose-aware validation of the leaf (request-scoped $CHECK_PURPOSE).
  # A leaf-level verdict: is the certificate suitable for the requested use, by
  # EKU (does the leaf assert it) and KeyUsage (is it compatible)? EKU nesting
  # through a full chain is reported separately in the path-validation panel.
  if ( !$is_ca && $CHECK_PURPOSE && $PURPOSE_OID{$CHECK_PURPOSE} )
  {
    my $leaf_eku = _cert_eku_set($der);
    my ( $pok, $pdetail ) =
        _purpose_verdict( $leaf_eku, $leaf_eku, _cert_ku_bits($der), $CHECK_PURPOSE );
    $out .= row( "Suitable for $CHECK_PURPOSE",
        qq{<span class="} . ( $pok ? 'st-success">&#10003; ' : 'st-failed">&#10007; ' )
      . $pdetail . qq{</span>} );
  }

  #--- Version / serial / validity -----------------------------------------
  $out .= row_text( 'Version', $decoded->version_string );

  my $serial_hex = eval { $x509 ? $x509->serial() : undef };
  if ( defined $serial_hex )
  {
    $out .= row_text( 'Serial', $serial_hex . ' (' . $decoded->serial . ')' );
  }
  else
  {
    $out .= row_text( 'Serial', $decoded->serial );
  }

  # Merkle Tree Certificate: surface the basic values inline (the full field
  # tree, including the MTCProof, is one click away in the Structure dialog).
  if ( $F->{is_mtc} )
  {
    my $note = 'Merkle Tree Certificate';
    $note .= ' &middot; Log ' . esc( $F->{mtc_log} )
           . ', leaf index ' . esc( $F->{mtc_index} )
        if defined $F->{mtc_log} && defined $F->{mtc_index};
    $note .= ' &middot; proof not validated (display only)';
    $out .= row( 'MTC', qq{<span class="mtc-note">$note</span>} );
  }

  my $nb = $decoded->not_before;
  my $na = $decoded->not_after;
  $out .= row_text( 'Do not use before', gmtime($nb) . ' GMT' );
  $out .= row_text( 'Do not use after',  gmtime($na) . ' GMT' );

  # validity status (coloured) with an expiry countdown
  my $now = time();
  my ( $vtxt, $vcls );
  if    ( $nb > $now ) { $vtxt = 'not yet valid'; $vcls = 'st-failed';  }
  elsif ( $na < $now )
  {
    my $ago = int( ( $now - $na ) / 86400 );
    $vtxt = "EXPIRED ($ago day" . ( $ago == 1 ? '' : 's' ) . ' ago)';
    $vcls = 'st-failed';
  }
  else
  {
    my $days = int( ( $na - $now ) / 86400 );
    $vtxt = "valid (expires in $days day" . ( $days == 1 ? '' : 's' ) . ')';
    $vcls = ( $days <= 30 ) ? 'rev-unknown' : 'st-success';   # amber within 30 days
  }
  $out .= row( 'Validity status', qq{<span class="$vcls">$vtxt</span>} );

  #--- Certificate Transparency SCTs (present on CT-logged leaf certs) -------
  {
    my @e = sort { $a->{timestamp} <=> $b->{timestamp} } _sct_entries_of($der);
    if (@e)
    {
      # Verify each SCT's signature (RFC 6962) only when a CT log list is present
      # (prime_trust.pl writes it); otherwise show timestamps only, as before.
      # DISPLAY ONLY - this never changes the trust verdict.
      my $verify = $VERIFY_SCT && $HAVE_PK && %{ _ct_logs() };
      # Resolve the issuer from THIS submission's certs first (a pasted/uploaded
      # chain), then the CA cache + customer roots inside find_issuer_der. Without
      # the submission set a precert SCT could not be verified from a cold cache
      # (fresh container) or when the harvest write was gated off ($REQ_WRITE_OK).
      my $issuer = $verify ? find_issuer_der( $der, \@REQ_CERT_DERS ) : undef;
      my @lines;
      my @results;                            # { e => $e, v => <verify verdict> } for the policy check
      for my $e (@e)
      {
        my $when = qq{<span class="v-mono">} . esc( _fmt_utc_ms( $e->{timestamp} ) ) . qq{</span>};
        if ($verify)
        {
          my $vres = _sct_verify( $e, $der, $issuer );
          push @results, { e => $e, v => $vres };
          my ( $cls, $lbl ) = _sct_badge( $vres );
          my $log  = _ct_logs()->{ $e->{log_id_hex} };
          my $desc = ( $log && length $log->{desc} ) ? ' <span class="rev-detail">&ndash; '
                   . esc( $log->{desc} ) . '</span>' : '';
          push @lines, qq{$when <span class="$cls">$lbl</span>$desc};
        }
        else { push @results, { e => $e, v => 'off' }; push @lines, $when; }
      }
      my $n = scalar @e;
      $out .= row( 'SCT timestamps',
          join( '<br>', @lines )
        . qq{ <span class="rev-detail">($n embedded; earliest }
        . esc( _fmt_utc_ms( $e[0]{timestamp} ) ) . qq{)</span>} );

      # CT policy compliance (count by lifetime + operator diversity + log
      # qualification). Leaf-only, display-only. Shown only for an end-entity.
      unless ($is_ca)
      {
        my ( $nb, $na ) = ( $decoded->not_before, $decoded->not_after );
        my $life = ( defined $nb && defined $na && $na > $nb ) ? ( $na - $nb ) / 86400 : undef;
        my $cv = ct_policy_verdict( \@results, $life );
        my ( $ccls, $clbl ) = _ct_policy_badge( $cv->{verdict} );
        $out .= row( 'CT policy',
            qq{<span class="$ccls">$clbl</span> }
          . qq{<span class="rev-detail">} . esc( $cv->{detail} ) . qq{</span>} );
      }
    }
  }

  #--- Security warnings ----------------------------------------------------
  {
    my @warn;
    my $sh    = uc( $decoded->SigHashAlg // '' );
    # Weak-key check on the TRUE modulus, not the SPKI bit-string length (which
    # is ~112 bits larger, so a 1940-2047-bit modulus would slip past < 2048).
    my $pk_oid_w = $decoded->pubkey_algorithm // '';
    if ( $pk_oid_w eq '1.2.840.113549.1.1.1' )            # RSA
    {
      my $mbits = _rsa_modulus_bits($x509);
      push @warn, "weak RSA key ($mbits bits < 2048)"
          if defined $mbits && $mbits < 2048;
    }
    push @warn, 'MD5 signature (broken)'          if $sh =~ /^MD5$/;
    # SHA-1 is position-aware: a SHA-1-signed leaf or intermediate is hard-rejected
    # by modern browsers, but a SHA-1 self-signed ROOT is fine (the signature is not
    # checked - the root is trusted by key), which is also why AMT firmware once
    # accepted SHA-1 roots. Flag the rejecting case specifically.
    if ( $sh =~ /^SHA-?1$/ )
    {
      push @warn, $selfsigned
          ? 'SHA-1 self-signature (acceptable only because this is a self-signed root; not valid for a leaf or intermediate)'
          : 'SHA-1 signature - rejected by modern browsers (SHA-1 is not accepted on a leaf or intermediate certificate)';
    }
    push @warn, 'self-signed end-entity certificate' if $selfsigned && !$is_ca;
    # No SubjectAltName on an end-entity cert: modern browsers match the hostname
    # against the SAN only and ignore the CN, so a CN-only leaf is rejected.
    if ( !$is_ca )
    {
      my $san = $decoded->SubjectAltName;
      push @warn, 'no SubjectAltName - rejected by modern browsers (the CN is not used for hostname matching)'
          unless $san && grep { /^(?:dNSName|iPAddress)=/i } @$san;
    }
    # TLS-server leaf hygiene: KeyUsage suitability for TLS, the
    # dataEncipherment-without-keyEncipherment misconfiguration, nonRepudiation
    # on a server cert, and internal / reserved identifiers in the SAN.
    push @warn, _tls_leaf_hygiene($der) if !$is_ca;
    # CA / root hygiene: no keyCertSign, a multi-purpose root (application EKUs),
    # and a SAN on a CA certificate.
    push @warn, _ca_hygiene( $der, $selfsigned ) if $is_ca;
    # Chrome CT count policy: a publicly-trusted leaf needs enough SCTs from
    # qualified logs for its lifetime (2 for <=180 days, otherwise 3). We only flag
    # a cert that WAS CT-logged (>=1 embedded SCT) but carries too few - a cert with
    # none may be internal, or may receive SCTs via OCSP stapling / the TLS handshake.
    if ( !$is_ca && defined $nb && defined $na && $na > $nb )
    {
      my $nsct = scalar _sct_entries_of($der);
      my $life = int( ( $na - $nb ) / 86400 );
      my $need = ( $life <= 180 ) ? 2 : 3;
      push @warn, "only $nsct embedded SCT(s); Chrome's CT policy expects $need for a "
                . "$life-day certificate (unless more are delivered via OCSP stapling or the TLS handshake)"
          if $nsct >= 1 && $nsct < $need;
    }
    # OCSP must-staple (RFC 7633): the cert hard-requires a stapled OCSP response.
    # Shown here as a property; the online check cross-checks actual stapling.
    push @warn, 'OCSP must-staple set (RFC 7633): the server must staple a valid OCSP response or enforcing clients fail the connection'
        if !$is_ca && _must_staple($der);
    # Over-length validity: the cap depends on the issue date (VALIDITY_PERIODE).
    # When trust validation will run (stores present), the check moves to the
    # trust section, which also knows whether the cert is publicly anchored and
    # so can skip the cap for internal certificates. Here we only emit it as a
    # fallback when the trust section will not run.
    if ( !$is_ca && defined $nb && defined $na && $na > $nb
         && !( $HAVE_PK && $VALIDATE_TRUST && trust_stores() ) )
    {
      my $span = int( ( $na - $nb ) / 86400 );
      my ( $cap, $win ) = validity_cap_for($nb);
      push @warn, _validity_msg( $span, $cap, $win )
          if defined $cap && $span > $cap;
    }
    push @warn, 'certificate has EXPIRED'         if defined $na && $na < $now;
    push @warn, 'certificate is not yet valid'    if defined $nb && $nb > $now;
    push @warn, 'issued by an intercepting proxy CA (TLS inspection)'
        if _ic_match_cn( $decoded->issuer_cn );
    if (@warn)
    {
      $out .= row( 'Security warnings',
          '<span class="st-failed">&#9888; '
          . join( '<br>&#9888; ', map { esc($_) } @warn )
          . '</span>' );
    }
    # Hand the same warning list to the model so report_pdf() shows it too (the
    # HTML page and the PDF then never disagree).
    $F->{warnings} = [ @warn ];
  }

  #--- Revocation (optional CRL check) -------------------------------------
  if ( $do_crl )
  {
    # Give OCSP the request budget before the (possibly large/slow) CRL fetch,
    # so a multi-MB CRL cannot starve the small OCSP requests. Primes once, using
    # the submission's certificate set; the OCSP section re-reads the memo.
    _ocsp_prime_once();
    my @urls = crl_urls_of($decoded);
    _crl_manifest_add(@urls) if length $CRL_URL_MANIFEST;   # feed the priming manifest
    my $t0 = _now();
    # F3: locate the issuer (from the chain + CA cache) so the CRL signature can
    # be verified before its contents are trusted.
    my $crl_issuer = find_issuer_der( $der, \@REQ_CERT_DERS );
    my ( $rstate, $rdetail ) = crl_status( $crl_issuer, $decoded->serial, @urls );
    $CRL_TIME += _now() - $t0;
    $CRL_COUNT++ if @urls;
    $rev_state = $rstate;
    my %cls = ( good => 'st-success', revoked => 'st-failed', unknown => 'rev-unknown' );
    my %lbl = ( good => 'good (not revoked)', revoked => 'REVOKED', unknown => 'unknown' );
    $out .= row( 'Revocation (CRL)',
        qq{<span class="$cls{$rstate}">$lbl{$rstate}</span> }
        . qq{<span class="rev-detail">} . esc($rdetail) . qq{</span>} );
  }

  #--- Public key -----------------------------------------------------------
  # Crypt::X509::PubKeyAlg is blank for DSA (and some others); fall back to the
  # OID-name map so the algorithm is never shown as an empty string.
  my $pk_alg_name = $decoded->PubKeyAlg;
  $pk_alg_name = $ALG_OID{ $decoded->pubkey_algorithm // '' }
      if !( defined $pk_alg_name && length $pk_alg_name );
  $pk_alg_name = '' unless defined $pk_alg_name;
  $out .= row_text( 'Public key algorithm',
      $pk_alg_name . ' (' . $decoded->pubkey_algorithm . ')' );

  # Key size. Crypt::X509::pubkey_size reports the SubjectPublicKeyInfo bit
  # string length (the DER-wrapped modulus + exponent, e.g. 2160 for a 2048-bit
  # RSA key), which is not the key strength admins read off. For RSA, lead with
  # the true modulus size computed from $x509->modulus; keep the raw SPKI figure
  # as a parenthetical so the two are never confused.
  my $size = $decoded->pubkey_size;
  my $rsa_bits = _rsa_modulus_bits($x509);
  my $pk_oid = $decoded->pubkey_algorithm // '';
  my ( $cname, $cbits ) = _ec_curve_info($der);
  my $size_txt;
  if ( $pk_oid eq '1.2.840.113549.1.1.1' && defined $rsa_bits && $rsa_bits > 0 )
  {
    # RSA: lead with the true modulus size, keep the raw SPKI figure as a note.
    $size_txt = "$rsa_bits bits (RSA modulus)";
    $size_txt .= " [SPKI bit string: $size]"
        if defined $size && $size =~ /^\d+$/ && $size != $rsa_bits;
  }
  elsif ( defined $cbits )
  {
    # EC: report the curve's field size (NOT the SPKI point length, which
    # $x509->modulus returns and which would otherwise read as an RSA modulus).
    $size_txt = "$cbits bits (EC $cname)";
    $size_txt .= " [SPKI bit string: $size]"
        if defined $size && $size =~ /^\d+$/;
  }
  elsif ( $pk_oid eq '1.3.101.112' ) { $size_txt = '256 bits (Ed25519)'; }
  elsif ( $pk_oid eq '1.3.101.113' ) { $size_txt = '456 bits (Ed448)'; }
  elsif ( $pk_oid eq '1.2.840.10040.4.1' )            # DSA
  {
    my $db = _dsa_key_bits($der);
    $size_txt = defined $db ? "$db bits (DSA)" : $size;
    $size_txt .= " [SPKI bit string: $size]"
        if defined $db && defined $size && $size =~ /^\d+$/ && $size != $db;
  }
  else
  {
    # RSA whose modulus was unreadable, or an unknown algorithm: fall back to the
    # known SPKI-bit-string-to-modulus mappings for RSA, else the raw figure.
    $size_txt = $size;
    if    ( $size == 4208 ) { $size_txt .= ' (RSA modulus: 4096 bits)'; }
    elsif ( $size == 2160 ) { $size_txt .= ' (RSA modulus: 2048 bits)'; }
    elsif ( $size == 1136 ) { $size_txt .= ' (RSA modulus: 1024 bits)'; }
  }
  $out .= row_text( 'Public key size', $size_txt );

  #--- Signature ------------------------------------------------------------
  # Crypt::X509 returns undef for both parts on ECDSA/EdDSA (it only knows the
  # RSA PKCS#1 OIDs); fall back to the OID itself, where the ECDSA/RSA composite
  # algorithm encodes the hash.
  my $sig_oid   = $decoded->sig_algorithm;
  my $sig_parts = ( defined $sig_oid && $SIG_ALG_PARTS{$sig_oid} ) || [ '', '' ];
  my $sig_enc   = $decoded->SigEncAlg;
  $sig_enc = $sig_parts->[0] unless defined $sig_enc && length $sig_enc;
  my $sig_hash  = $decoded->SigHashAlg;
  $sig_hash = $sig_parts->[1] unless defined $sig_hash && length $sig_hash;
  # RSASSA-PSS carries the hash in its parameters, not the OID - read it there.
  if ( defined $sig_oid && $sig_oid eq '1.2.840.113549.1.1.10'
       && !( defined $sig_hash && length $sig_hash ) )
  {
    $sig_hash = _pss_hash( _cert_sig_algid($der) );
  }
  if ( $F->{is_mtc} )
  {
    $out .= row( 'Signature encryption algorithm',
        qq{<span class="mtc-note">id-alg-mtcProof</span> }
      . esc( '(' . ( defined $sig_oid ? $sig_oid : '' ) . ') - MTCProof carried in the signatureValue' ) );
  }
  else
  {
    $out .= row_text( 'Signature encryption algorithm',
        ( defined $sig_enc ? $sig_enc : '' ) . ' (' . ( defined $sig_oid ? $sig_oid : '' ) . ')' );
  }
  $out .= row_text( 'Signature hashing algorithm', _norm_hash($sig_hash) )
      if !$F->{is_mtc};
  my $sig_name = eval { $x509 ? $x509->sig_alg_name : undef };
  $out .= row_text( 'Signature algorithm (OpenSSL)', $sig_name )
      if defined $sig_name && length $sig_name;

  #--- Subject detail -------------------------------------------------------
  for my $f (
      [ 'Subject country',  'subject_country'  ],
      [ 'Subject state',    'subject_state'    ],
      [ 'Subject locality', 'subject_locality' ],
      [ 'Subject org',      'subject_org'      ],
      [ 'Subject ou',       'subject_ou'       ],
      [ 'Subject email',    'subject_email'    ],
    )
  {
    my $m = $f->[1];
    my $v = $decoded->$m;
    $out .= row_text( $f->[0], $v ) if defined $v && length $v;
  }

  #--- Issuer ---------------------------------------------------------------
  my $iss = $decoded->Issuer;
  $out .= row_text( 'Issuer', join( ', ', @{$iss} ) ) if $iss && @{$iss};
  for my $f (
      [ 'Issuer CN',       'issuer_cn'       ],
      [ 'Issuer country',  'issuer_country'  ],
      [ 'Issuer state',    'issuer_state'    ],
      [ 'Issuer locality', 'issuer_locality' ],
      [ 'Issuer org',      'issuer_org'      ],
      [ 'Issuer email',    'issuer_email'    ],
    )
  {
    my $m = $f->[1];
    my $v = $decoded->$m;
    $out .= row_text( $f->[0], $v ) if defined $v && length $v;
  }

  #--- Key usage ------------------------------------------------------------
  if ( defined $decoded->KeyUsage && @{ $decoded->KeyUsage } )
  {
    # Crypt::X509 prepends a literal 'critical' to the usage list; it is the
    # extension's critical flag, not a usage - move it to the row label.
    my @ku   = grep { !/^critical$/i } @{ $decoded->KeyUsage };
    my $crit = @{ $decoded->KeyUsage } != @ku;
    $out .= row( 'Allowed usages (KeyUsage)' . ( $crit ? ' (critical)' : '' ),
        '<span class="v-mono">'
        . join( '<br>', map { ku_label($_) } @ku )
        . '</span>' ) if @ku;
  }
  if ( defined $decoded->ExtKeyUsage && @{ $decoded->ExtKeyUsage } )
  {
    $out .= row( 'Extended key usage (ExtKeyUsage)',
        '<span class="v-mono">'
        . join( '<br>', map { eku_label($_) } @{ $decoded->ExtKeyUsage } )
        . '</span>' );
  }

  #--- Authority (issuer) key info -----------------------------------------
  if ( defined $decoded->authorityCertIssuer
       && @{ $decoded->authorityCertIssuer } )
  {
    $out .= row_text( 'Authorised by (authorityCertIssuer)',
        join( ', ', @{ $decoded->authorityCertIssuer } ) );
  }
  # L3: authority_serial dies on a certificate without an Authority Key
  # Identifier under Crypt::X509 0.55, which would truncate the whole page.
  my $auth_serial = eval { $decoded->authority_serial };
  $out .= row_text( 'Authority serial', $auth_serial )
      if defined $auth_serial;
  $out .= row_text( 'Authority key identifier', hex_id( $decoded->key_identifier ) )
      if defined $decoded->key_identifier;
  for my $f (
      [ 'Authority CN',       'authority_cn'       ],
      [ 'Authority country',  'authority_country'  ],
      [ 'Authority state',    'authority_state'    ],
      [ 'Authority locality', 'authority_locality' ],
      [ 'Authority org',      'authority_org'      ],
      [ 'Authority email',    'authority_email'    ],
    )
  {
    my $m = $f->[1];
    my $v = $decoded->$m;
    $out .= row_text( $f->[0], $v ) if defined $v && length $v;
  }

  #--- CRL distribution points ---------------------------------------------
  if ( defined $decoded->CRLDistributionPoints2 )
  {
    my %CRL = $decoded->CRLDistributionPoints2;
    if ( keys %CRL )
    {
      my @lines;
      for my $key ( sort keys %CRL )
      {
        push @lines, esc($key) . ':';
        push @lines, map { '&nbsp;&nbsp;' . esc($_) } @{ $CRL{$key} };
      }
      $out .= row( 'CRL distribution points',
          '<pre class="block">' . join( "\n", @lines ) . '</pre>' );
    }
  }

  #--- Authority information access  (1.3.6.1.5.5.7.1.1) -------------------
  # OCSP responder + CA Issuers URLs, parsed straight from $der. The OCSP URL
  # here is the same one the revocation check uses; CA Issuers is where the
  # issuing CA certificate can be fetched (AIA chasing, opt-in).
  {
    my ( $ocsp, $ca ) = _aia_urls($der);
    if ( @$ocsp || @$ca )
    {
      my @lines;
      if (@$ocsp)
      {
        push @lines, 'OCSP:';
        push @lines, map { '&nbsp;&nbsp;' . esc($_) } @$ocsp;
      }
      if (@$ca)
      {
        push @lines, 'CA Issuers:';
        push @lines, map { '&nbsp;&nbsp;' . esc($_) } @$ca;
      }
      $out .= row( 'Authority info access',
          '<pre class="block">' . join( "\n", @lines ) . '</pre>' );
    }
  }

  #--- Certificate policies  (2.5.29.32) -----------------------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D20' );
    if ( defined $val )
    {
      my @pl = _decode_cert_policies($val);
      $out .= row( 'Certificate policies' . ( $crit ? ' (critical)' : '' ),
          '<pre class="block">' . join( "\n", map { esc($_) } @pl ) . '</pre>' )
          if @pl;
    }
  }

  # The extra v3 extensions below are decoded straight from $der. _ext_by_oid
  # takes the OID's FULL DER (06 LL + content), as the SCT lookup does.

  #--- Name constraints  (2.5.29.30) ---------------------------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D1E' );
    if ( defined $val )
    {
      my ( $perm, $excl ) = _decode_name_constraints($val);
      my @l;
      push @l, 'Permitted: ' . join( ', ', map { esc($_) } @$perm ) if $perm && @$perm;
      push @l, 'Excluded: '  . join( ', ', map { esc($_) } @$excl ) if $excl && @$excl;
      $out .= row( 'Name constraints' . ( $crit ? ' (critical)' : '' ),
          '<pre class="block">' . join( "\n", @l ) . '</pre>' ) if @l;
    }
  }

  #--- Policy constraints  (2.5.29.36) -------------------------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D24' );
    if ( defined $val )
    {
      my ( $req, $inh ) = _decode_policy_constraints($val);
      my @l;
      push @l, "require explicit policy after $req certificate(s)" if defined $req;
      push @l, "inhibit policy mapping after $inh certificate(s)"  if defined $inh;
      $out .= row( 'Policy constraints' . ( $crit ? ' (critical)' : '' ),
          esc( join( '; ', @l ) ) ) if @l;
    }
  }

  #--- Inhibit anyPolicy  (2.5.29.54) --------------------------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D36' );
    if ( defined $val )
    {
      my $skip = _decode_inhibit_anypolicy($val);
      $out .= row( 'Inhibit anyPolicy' . ( $crit ? ' (critical)' : '' ),
          esc("anyPolicy inhibited after $skip certificate(s)") ) if defined $skip;
    }
  }

  #--- Policy mappings  (2.5.29.33) ----------------------------------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '0603551D21' );
    if ( defined $val )
    {
      my @p = _decode_policy_mappings($val);
      $out .= row( 'Policy mappings' . ( $crit ? ' (critical)' : '' ),
          '<pre class="block">'
          . join( "\n", map { esc( _policy_name( $_->[0] ) . ' -> ' . _policy_name( $_->[1] ) ) } @p )
          . '</pre>' ) if @p;
    }
  }

  #--- Qualified certificate statements  (1.3.6.1.5.5.7.1.3) ---------------
  {
    my ( $crit, $val ) = _ext_by_oid( $der, '06082B06010505070103' );
    if ( defined $val )
    {
      my @ids = _decode_qc_statements($val);
      $out .= row( 'Qualified cert statements' . ( $crit ? ' (critical)' : '' ),
          '<pre class="block">' . join( "\n", map { esc( _qc_name($_) ) } @ids ) . '</pre>' ) if @ids;
    }
  }

  #--- Basic constraints ----------------------------------------------------
  if ( defined $decoded->BasicConstraints
       && @{ $decoded->BasicConstraints } )
  {
    # Same 'critical' leak as KeyUsage; and a critical cA:FALSE leaves Crypt::X509
    # with only 'critical', so state the cA boolean explicitly from the DER.
    my @bc   = grep { !/^critical$/i } @{ $decoded->BasicConstraints };
    my $crit = @{ $decoded->BasicConstraints } != @bc;
    # Crypt::X509 renders the cA BOOLEAN as "cA = 1" / "cA = 0"; show TRUE/FALSE.
    for (@bc)
    {
        s/^(\s*cA\s*=\s*)1\s*$/${1}TRUE/i;
        s/^(\s*cA\s*=\s*)0\s*$/${1}FALSE/i;
    }
    # Crypt::X509 returns the components in hash-key order, which Perl randomises
    # per hash instance (PERL_PERTURB_KEYS) - so the SAME certificate could render
    # "cA = .., pathLenConstraint = .." or the reverse (plainly visible when a
    # PKCS#12 carries a cert twice). Canonicalise to the DER/RFC 5280 SEQUENCE
    # order: cA first, then pathLenConstraint, then anything else.
    @bc = _bc_canonical_order(@bc);
    @bc = ( _bc_is_ca($der) ? 'cA = TRUE' : 'cA = FALSE' ) unless @bc;
    $out .= row_text( 'BasicConstraints' . ( $crit ? ' (critical)' : '' ),
        join( ', ', @bc ) );
  }

  #--- Subject key identifier ----------------------------------------------
  if ( defined $decoded->subject_keyidentifier )
  {
    $out .= row_text( 'Subject key identifier',
        hex_id( $decoded->subject_keyidentifier ) );
  }

  #--- Subject info access --------------------------------------------------
  if ( defined $decoded->SubjectInfoAccess )
  {
    my %SIA = $decoded->SubjectInfoAccess;
    if ( keys %SIA )
    {
      my @lines;
      for my $key ( sort keys %SIA )
      {
        push @lines, esc($key) . ':';
        push @lines, map { '&nbsp;&nbsp;' . esc($_) } @{ $SIA{$key} };
      }
      $out .= row( 'Subject info access',
          '<pre class="block">' . join( "\n", @lines ) . '</pre>' );
    }
  }

  #--- PGP extension --------------------------------------------------------
  if ( defined $decoded->PGPExtension )
  {
    my $ct = $decoded->PGPExtension;
    $out .= row_text( 'OpenPGP creation time',
        scalar( localtime $ct ) );
  }

  #--- Fingerprints ---------------------------------------------------------
  if ($x509)
  {
    $out .= row_copy( 'Fingerprint MD5',    $x509->fingerprint_md5() );
    $out .= row_copy( 'Fingerprint SHA1',   $x509->fingerprint_sha1() );
    $out .= row_copy( 'Fingerprint SHA256', $x509->fingerprint_sha256() );
  }
  # HPKP / key-pinning value: base64( SHA-256( SubjectPublicKeyInfo ) )
  my $pin = cert_spki_pin($der);
  $out .= row_copy( 'SPKI pin (pin-sha256)', $pin ) if defined $pin;

  $out .= "</table>\n</div>\n";

  # Structure dialog (field tree) for this certificate. HTML only; it is never
  # part of the cert_fields() model, so it does not reach report_pdf().
  $out .= cert_structure_html( $F, $der, $n, $cn );

  # metadata for chain analysis
  my $meta = {
    idx        => $n,
    cn         => $cn,
    subject    => $subj_dn,
    issuer     => $iss_dn,
    issuer_cn  => $decoded->issuer_cn,
    selfsigned => $selfsigned,
    is_ca      => $is_ca,
    not_before => $nb,
    not_after  => $na,
    revocation => $rev_state,
    from_cache => ( $cached ? 1 : 0 ),
    from_aia   => ( $from_aia ? 1 : 0 ),
    der        => $der,
    fields     => $F,            # the cert_fields() model, for report_pdf()
  };

  return ( $out, $meta, $F );
}

#------------------------------------------------------------------------------#
# report_pdf() - render a decode result as a single PDF, anchored on the first  #
# certificate. Consumes the cert_fields() model (same data as the page) plus    #
# request context. Pure PDF::API2 + base-14 fonts (no font files); returns the  #
# PDF bytes, or undef when PDF::API2 is absent.                                  #
#                                                                              #
#   $metas = [ decode_one meta, ... ] (each ->{fields} is the model)            #
#   $ctx   = { host => $CHECK_HOST, trust => [[store,result],..],               #
#              generated => 'YYYY-MM-DD HH:MM UTC' }                            #
#------------------------------------------------------------------------------#
sub report_pdf
{
  my ( $metas, $ctx ) = @_;
  return undef unless $HAVE_PDF && $metas && @$metas;
  $ctx ||= {};
  my $m0 = $metas->[0];
  my $F  = $m0->{fields} or return undef;

  my $pdf = PDF::API2->new;
  my $FN  = $pdf->corefont('Helvetica');
  my $FB  = $pdf->corefont('Helvetica-Bold');
  my $FM  = $pdf->corefont('Courier');

  my ( $PW, $PH, $ML, $MR, $MT, $MB ) = ( 595.28, 841.89, 54, 54, 70, 54 );
  my $CW = $PW - $ML - $MR;
  my %C = ( brand=>'#164a8f', band=>'#2a6fc4', ok=>'#1a7f37', warn=>'#b06a00',
            bad=>'#b00020', rule=>'#d0d7e2', soft=>'#555555', label=>'#334155', head=>'#eef2f8' );

  my $cn   = ( defined $F->{subject_cn} && length $F->{subject_cn} ) ? $F->{subject_cn} : '(no common name)';
  my $when = $ctx->{generated} || ( gmtime() . ' UTC' );
  my ( $page, $gfx, $txt, $y, $np ) = ( undef, undef, undef, 0, 0 );

  my $new_page = sub {
    $np++;
    $page = $pdf->page; $page->mediabox( $PW, $PH );
    $gfx = $page->graphics; $txt = $page->text;
    $gfx->fillcolor($C{brand}); $gfx->rect(0, $PH-46, $PW, 46); $gfx->fill;
    $txt->font($FB,15); $txt->fillcolor('#ffffff');
    $txt->translate($ML,$PH-30); $txt->text('Certificate Toolbox');
    $txt->font($FN,10); $txt->translate($PW-$MR,$PH-30); $txt->text_right('Certificate check report');
    $gfx->fillcolor($C{rule}); $gfx->rect($ML,$MB-8,$CW,0.8); $gfx->fill;
    $txt->font($FN,8); $txt->fillcolor($C{soft});
    $txt->translate($ML,$MB-20);
    $txt->text("decode_cer v$VERSION  |  generated $when");
    $txt->translate($PW-$MR,$MB-20); $txt->text_right("$cn  -  page $np");
    $y = $PH - $MT;
  };
  my $need = sub { my $h = shift; $new_page->() if $y - $h < $MB; };

  my $fits = sub { my ($s,$f,$sz,$w)=@_; $txt->advancewidth($s, font=>$f, fontsize=>$sz) <= $w };
  my $wrap = sub {
    my ($s,$f,$sz,$w) = @_;
    return ('') unless defined $s && length $s;
    my @out; my $line='';
    for my $word (split /\s+/, $s) {
      while ( ! $fits->($word,$f,$sz,$w) ) {
        my $fit='';
        for my $ch (split //,$word) { last unless $fits->($fit.$ch,$f,$sz,$w); $fit.=$ch; }
        last unless length $fit;
        if ($fit=~/:/ && $fit!~/:$/ && length($fit)<length($word)) { (my $t=$fit)=~s/[^:]*$//; $fit=$t if length $t; }
        push @out, length $line ? "$line $fit" : $fit; $line=''; $word=substr($word,length $fit);
      }
      my $try = length $line ? "$line $word" : $word;
      if ($fits->($try,$f,$sz,$w)) { $line=$try; } else { push @out,$line if length $line; $line=$word; }
    }
    push @out,$line if length $line;
    @out ? @out : ('');
  };
  my $fit1 = sub {
    my ($s,$f,$sz,$w)=@_; $s='' unless defined $s;
    return $s if $fits->($s,$f,$sz,$w);
    my $o=''; for my $ch (split //,$s){ last if ! $fits->($o.$ch.'.',$f,$sz,$w); $o.=$ch; } return "$o.";
  };

  my $section = sub {
    my ($title)=@_; $need->(34); $y-=8;
    $txt->font($FB,11.5); $txt->fillcolor($C{brand}); $txt->translate($ML,$y); $txt->text($title);
    $y-=5; $gfx->fillcolor($C{band}); $gfx->rect($ML,$y,$CW,1.2); $gfx->fill; $y-=14;
  };
  my $kv = sub {
    my ($rows,%o)=@_; my $lw=$o{label_w}//130; my $vf=$o{mono}?$FM:$FN; my $vs=$o{mono}?8.5:9.5;
    for my $r (@$rows) {
      my ($k,$v)=@$r; $v='' unless defined $v;
      my @vl=$wrap->($v,$vf,$vs,$CW-$lw-8); $need->(12*@vl+2);
      $txt->font($FN,9.5); $txt->fillcolor($C{label}); $txt->translate($ML,$y); $txt->text($k);
      $txt->font($vf,$vs); $txt->fillcolor('#111111');
      for my $ln (@vl){ $txt->translate($ML+$lw,$y); $txt->text($ln); $y-=12; }
      $y-=1;
    }
    $y-=4;
  };
  my $para = sub {
    my ($s,%o)=@_; my $c=$o{color}||'#111111'; my $sz=$o{size}||9.5;
    for my $ln ($wrap->($s,$FN,$sz,$CW)){ $need->($sz+2.5); $txt->font($FN,$sz); $txt->fillcolor($c);
      $txt->translate($ML,$y); $txt->text($ln); $y-=($sz+2.5); }
    $y-=3;
  };
  my $grid = sub {
    my ($hd,$rows,$w,%o)=@_; my $sc=$o{state_col}; my $rh=13; $need->($rh*(1+@$rows)+6);
    $gfx->fillcolor($C{head}); $gfx->rect($ML,$y-3,$CW,$rh); $gfx->fill;
    my $x=$ML+4; $txt->font($FB,8.5); $txt->fillcolor($C{label});
    for my $i (0..$#$hd){ $txt->translate($x,$y); $txt->text($fit1->($hd->[$i],$FB,8.5,$w->[$i]-6)); $x+=$w->[$i]; }
    $y-=$rh;
    for my $r (@$rows){ $need->($rh); $x=$ML+4;
      for my $i (0..$#$r){ my $col='#111111'; my $bold=0;
        if (defined $sc && $i==$sc){ $bold=1; my $v=lc($r->[$i]//'');
          # bad patterns first: 'distrusted'/'untrusted' contain 'trusted', and
          # 'no match' contains 'no', so the ok test must not pre-empt them.
          $col = $v=~/bad|fail|revoked|untrust|distrust|reject|expired|not yet|no match|^no$/ ? $C{bad}
               : $v=~/warn|weak|legacy|unknown|caution/                                        ? $C{warn}
               : $v=~/ok|good|trusted|verified|strong|valid|yes|\bmatch/                       ? $C{ok}
               : $C{soft}; }
        my $f=$bold?$FB:$FN; $txt->font($f,8.5); $txt->fillcolor($col);
        $txt->translate($x,$y); $txt->text($fit1->($r->[$i]//'',$f,8.5,$w->[$i]-6)); $x+=$w->[$i]; }
      # separator rule sits in the gap between rows (just under the row just
      # drawn), not at $y+2 which cut through the next row's text.
      $y-=$rh; $gfx->fillcolor($C{rule}); $gfx->rect($ML,$y+$rh-4,$CW,0.4); $gfx->fill;
    }
    $y-=6;
  };
  my $badge = sub {
    my ($label,$state)=@_; my $col=$C{$state}||$C{soft};
    my $w=$txt->advancewidth($label,font=>$FB,fontsize=>8)+14;
    $gfx->fillcolor($col); $gfx->rect($ML,$y-2,$w,14); $gfx->fill;
    $txt->font($FB,8); $txt->fillcolor('#ffffff'); $txt->translate($ML+7,$y+1.5); $txt->text($label);
    return $w;
  };

  # ---- plain-text label helpers (ku_label/eku_label return HTML) -----------
  my $ku_txt = sub { my $v=shift; (my $k=lc $v)=~s/\s+//g;
                     ( exists $KU_BIT{$k} ) ? $KU_BIT{$k}[0] : $v; };
  my $eku_txt = sub { my $v=shift;
                      my $o = exists $EKU_NAME{$v} ? $v : $EKU_BY_NAME{ lc $v };
                      defined $o ? $EKU_NAME{$o}[0] : $v; };
  my $keysize_of = sub {
    my $f = shift;
    if ( ($f->{pubkey_oid}//'') eq '1.2.840.113549.1.1.1' && $f->{rsa_bits} ) { return "$f->{rsa_bits} bit (RSA)"; }
    return "$f->{ec_bits} bit (EC $f->{ec_curve})" if defined $f->{ec_bits};
    return 'Ed25519' if ($f->{pubkey_oid}//'') eq '1.3.101.112';
    return 'Ed448'   if ($f->{pubkey_oid}//'') eq '1.3.101.113';
    return defined $f->{spki_bits} ? "$f->{spki_bits} (SPKI bit string)" : '-';
  };
  my $vtext_of = sub {
    my $f = shift;
    return 'NOT YET VALID' if $f->{validity_state} eq 'not_yet';
    return "EXPIRED ($f->{validity_days} days ago)" if $f->{validity_state} eq 'expired';
    return 'VALID' . ( defined $f->{validity_days} ? " - $f->{validity_days} days remaining" : '' );
  };
  my $role_of = sub { my $f=shift;
    $f->{is_root} ? 'Root CA' : $f->{is_intermediate} ? 'Intermediate CA' : 'Leaf certificate'; };

  # a bold white-on-blue band. Used both for each certificate in the chain and
  # for the top-level document sections that follow it, so those sections are
  # never mistaken for a sub-section of the final certificate block.
  my $band = sub {
    my ($label) = @_; $need->(28); $y-=6;
    $gfx->fillcolor($C{brand}); $gfx->rect($ML,$y-4,$CW,18); $gfx->fill;
    $txt->font($FB,10.5); $txt->fillcolor('#ffffff'); $txt->translate($ML+6,$y+1); $txt->text($label);
    $y-=24;
  };

  # ---- render one certificate's full detail from its model ----------------
  my $cert_block = sub {
    my ( $mm, $num, $total ) = @_;
    my $f = $mm->{fields} || {};
    my $ccn = ( defined $f->{subject_cn} && length $f->{subject_cn} ) ? $f->{subject_cn} : ( $mm->{cn} // '(cert)' );
    $band->( "Certificate $num of $total  -  " . $role_of->($f) . "  -  $ccn" );

    { my @r = ( [ 'Distinguished name', $f->{subject_dn} ] );
      push @r, [ 'Common name', $f->{subject_cn} ] if defined $f->{subject_cn} && length $f->{subject_cn};
      for my $p ([qw(subject_org Organisation)],[qw(subject_ou Org.\ unit)],[qw(subject_locality Locality)],
                 [qw(subject_state State)],[qw(subject_country Country)],[qw(subject_email Email)]) {
        push @r, [ $p->[1], $f->{$p->[0]} ] if defined $f->{$p->[0]}; }
      $section->('Subject'); $kv->(\@r, label_w=>120); }

    { my @r = ( [ 'Distinguished name', $f->{issuer_dn} ] );
      push @r, [ 'Common name', $f->{issuer_cn} ] if defined $f->{issuer_cn} && length $f->{issuer_cn};
      $section->('Issuer'); $kv->(\@r, label_w=>120); }

    { my $serial = defined $f->{serial_hex} ? "$f->{serial_hex} ($f->{serial_dec})" : $f->{serial_dec};
      $section->('Identity');
      my @idrows = ( [ 'Version', $f->{version} ], [ 'Serial', $serial ],
                     [ 'Self-signed', $f->{selfsigned} ? 'yes' : 'no' ],
                     [ 'Type', $role_of->($f) ] );
      # Merkle Tree Certificate: basic note in the PDF (the field tree / MTCProof
      # breakdown is a browser-only Structure view, deliberately not in the PDF).
      if ( $f->{is_mtc} )
      {
        my $mt = 'Merkle Tree Certificate (id-alg-mtcProof)';
        $mt .= ", Log $f->{mtc_log}, leaf index $f->{mtc_index}"
            if defined $f->{mtc_log} && defined $f->{mtc_index};
        $mt .= '; proof not validated (display only)';
        push @idrows, [ 'MTC', $mt ];
      }
      $kv->( \@idrows, label_w=>100 ); }

    $section->('Validity');
    $kv->( [ [ 'Not before', defined $f->{not_before} ? gmtime($f->{not_before}).' UTC' : '-' ],
             [ 'Not after',  defined $f->{not_after}  ? gmtime($f->{not_after}).' UTC'  : '-' ],
             [ 'Status', $vtext_of->($f) ] ] );

    # Security warnings: the exact same list the HTML page shows (captured into
    # the shared cert_fields() model by decode_one), so page and PDF agree.
    if ( $f->{warnings} && @{ $f->{warnings} } )
    {
      $section->('Security warnings');
      $para->( "- $_", color => $C{warn} ) for @{ $f->{warnings} };
    }

    { my $sig = ( defined $f->{sig_enc} ? $f->{sig_enc} : '' );
      $sig .= defined $f->{sig_hash} && length $f->{sig_hash} ? " / $f->{sig_hash}" : '';
      $sig = $f->{sig_name} if (!length $sig) && defined $f->{sig_name};
      $section->('Public key & signature');
      $kv->( [ [ 'Algorithm', $f->{pubkey_alg} ], [ 'Key size', $keysize_of->($f) ],
               [ 'Signature', $sig ] ], label_w=>90 ); }

    { my @r;
      push @r, [ 'SHA-256', $f->{fp_sha256} ] if defined $f->{fp_sha256};
      push @r, [ 'SHA-1',   $f->{fp_sha1}   ] if defined $f->{fp_sha1};
      push @r, [ 'MD5',     $f->{fp_md5}    ] if defined $f->{fp_md5};
      push @r, [ 'SPKI pin',$f->{spki_pin}  ] if defined $f->{spki_pin};
      $section->('Fingerprints'); $kv->(\@r, mono=>1, label_w=>75) if @r; }

    if ( $f->{san} && @{$f->{san}} ) {
      $section->('Subject alternative names');
      # one entry per line; wrap only a single over-long name, indenting its
      # continuation so it stays visually attached to its "- " marker.
      for my $e ( @{ $f->{san} } ) {
        my @lines = $wrap->( "- $e", $FN, 9.5, $CW );
        for my $i ( 0 .. $#lines ) {
          $need->(12); $txt->font($FN,9.5); $txt->fillcolor('#111111');
          $txt->translate( $i ? $ML+10 : $ML, $y ); $txt->text( $lines[$i] ); $y-=12;
        }
      }
      $y-=3;
    }

    { my @r;
      push @r, [ 'Key usage', join(', ', map { $ku_txt->($_) } @{$f->{ku}}) . ($f->{ku_crit}?' (critical)':'') ]
        if $f->{ku} && @{$f->{ku}};
      push @r, [ 'Extended key usage', join(', ', map { $eku_txt->($_) } @{$f->{eku}}) ] if $f->{eku} && @{$f->{eku}};
      push @r, [ 'Basic constraints', $f->{bc_is_ca} ? 'CA:TRUE' : 'CA:FALSE' ];
      push @r, [ 'Subject key id', $f->{ski} ] if defined $f->{ski};
      push @r, [ 'Authority key id', $f->{aki} ] if defined $f->{aki};
      $section->('Key usage & constraints'); $kv->(\@r, label_w=>130); }

    { my @r;
      push @r, [ 'Certificate policies', join(', ', @{$f->{cert_policies}{list}}) ] if $f->{cert_policies};
      if ($f->{name_constraints}) {
        my $nc = $f->{name_constraints}; my @p;
        push @p, 'permitted: '.join(', ',@{$nc->{permitted}}) if $nc->{permitted} && @{$nc->{permitted}};
        push @p, 'excluded: '.join(', ',@{$nc->{excluded}})  if $nc->{excluded}  && @{$nc->{excluded}};
        push @r, [ 'Name constraints', join('; ',@p) ] if @p; }
      push @r, [ 'Inhibit anyPolicy', "after $f->{inhibit_anypolicy}{skip} cert(s)" ] if $f->{inhibit_anypolicy};
      push @r, [ 'Qualified statements', join(', ', map { _qc_name($_) } @{$f->{qc_statements}{ids}}) ] if $f->{qc_statements};
      if (@r) { $section->('Policies'); $kv->(\@r, label_w=>150); } }

    { my @r;
      push @r, [ 'OCSP', join('  ', @{$f->{aia_ocsp}}) ] if $f->{aia_ocsp} && @{$f->{aia_ocsp}};
      push @r, [ 'CA Issuers', join('  ', @{$f->{aia_ca}}) ] if $f->{aia_ca} && @{$f->{aia_ca}};
      if ($f->{cdp}) { my @u; push @u, @{$f->{cdp}{$_}} for sort keys %{$f->{cdp}}; push @r, [ 'CRL', join('  ',@u) ] if @u; }
      if (@r) { $section->('Endpoints (AIA / CDP)'); $kv->(\@r, mono=>1, label_w=>90); } }

    if ( $f->{sct} && @{$f->{sct}} ) {
      $section->('Certificate Transparency');
      my @rows = map { [ ( $_->{log_id_hex} ? substr($_->{log_id_hex},0,16).'..' : 'SCT' ),
                         _fmt_utc_ms($_->{timestamp}), 'embedded' ] } @{$f->{sct}};
      $grid->( ['Log id','Timestamp','Status'], \@rows, [200,200,$CW-400] );
    }

    if ( defined $mm->{revocation} ) {
      my %lbl = ( good=>'not revoked', revoked=>'REVOKED', unknown=>'unknown' );
      my $st  = $mm->{revocation} eq 'good' ? 'ok' : $mm->{revocation} eq 'revoked' ? 'bad' : 'warn';
      $section->('Revocation');
      $need->(12); $txt->font($FB,9); $txt->fillcolor($C{$st});
      $txt->translate($ML,$y); $txt->text('CRL / OCSP: '.($lbl{$mm->{revocation}}//$mm->{revocation})); $y-=14;
    }
  };

  # ---- compose ------------------------------------------------------------
  my $rev0    = $m0->{revocation};
  my $vstate  = ( $F->{validity_state} ne 'valid' || ($rev0//'') eq 'revoked' ) ? 'bad'
              : ( ($rev0//'') eq 'unknown' ) ? 'warn' : 'ok';
  my $verdict = $vstate eq 'bad' ? 'FAILED' : $vstate eq 'warn' ? 'CHECK' : 'VALID';

  $new_page->();
  $need->(40);
  my $bw = $badge->($verdict,$vstate);
  $txt->font($FB,13); $txt->fillcolor('#111111'); $txt->translate($ML+$bw+12,$y+1); $txt->text($cn);
  $y-=20;
  my $total = scalar @$metas;
  $para->( $role_of->($F) . ".  "
           . ( $ctx->{host} ? "Checked against: $ctx->{host}.  " : '' )
           . "Validity: " . lc($vtext_of->($F)) . ".  "
           . "$total certificate" . ($total==1?'':'s') . " in this decode.",
           color=>$C{soft}, size=>9.5 );
  $para->( $ctx->{source}, color=>$C{soft}, size=>9.5 )
      if defined $ctx->{source} && length $ctx->{source};

  # ---- online check: Server box -------------------------------------------
  if ( $ctx->{server} && @{ $ctx->{server} } ) {
    $band->('Server');
    my %scol = ( warn => $C{warn}, bad => $C{bad} );
    my $lw = 190;
    for my $r ( @{ $ctx->{server} } ) {
      my ( $k, $v, $st ) = @$r; $v = '' unless defined $v;
      my $vc = ( $st && $scol{$st} ) ? $scol{$st} : '#111111';
      my @vl = $wrap->( $v, $FN, 9, $CW - $lw - 8 ); $need->( 12 * @vl + 2 );
      $txt->font($FN,9); $txt->fillcolor($C{label});
      $txt->translate($ML,$y); $txt->text( $fit1->( $k, $FN, 9, $lw - 6 ) );
      $txt->font($FN,9); $txt->fillcolor($vc);
      for my $ln (@vl) { $txt->translate($ML+$lw,$y); $txt->text($ln); $y-=12; }
      $y-=1;
    }
    $y-=4;
  }

  # ---- online check: protocols & ciphers ----------------------------------
  if ( $ctx->{ciphers} && @{ $ctx->{ciphers} } ) {
    $band->('Supported protocols & ciphers');
    my $pol  = $ctx->{cipher_rated} ? _cipher_policy() : undef;
    my %vcol = ( recommended=>$C{ok}, acceptable=>$C{ok},
                 legacy=>$C{warn}, deprecated=>$C{warn}, forbidden=>$C{bad} );
    # Rate each accepted suite once; the summary counts and the per-suite list
    # below both read from this map instead of calling _rate_suite again.
    my %rated;
    if ( $pol ) {
      for my $r ( @{ $ctx->{ciphers} } ) {
        next unless $r->{status} eq 'accepted';
        $rated{$_} ||= _rate_suite( $_, $pol ) for @{ $r->{ciphers} || [] };
      }
    }
    if ( $pol ) {
      my %n = ( recommended=>0, acceptable=>0, legacy=>0, deprecated=>0, forbidden=>0 );
      my ( $tot, $pfs ) = ( 0, 0 );
      for my $r ( @{ $ctx->{ciphers} } ) {
        next unless $r->{status} eq 'accepted';
        for my $s ( @{ $r->{ciphers} || [] } ) {
          $n{ $rated{$s}{verdict} }++;
          my %fl = map { $_ => 1 } _cipher_attrs($s);
          $pfs++ unless $fl{'no forward secrecy'}; $tot++;
        }
      }
      if ( $tot ) {
        my $match = _matched_profile( $ctx->{ciphers}, $pol );
        my $close = $match ? '' : _closest_profile( $ctx->{ciphers}, $pol );
        my %pl = ( modern=>'Modern', intermediate=>'Intermediate', old=>'Old' );
        my $prof = $match ? $pl{$match} : $close ? "none - closest $pl{$close}" : 'none';
        $kv->( [ [ 'Mozilla profile', $prof ],
                 [ 'Forward secrecy', "$pfs / $tot suites" ],
                 [ 'Ratings', "recommended $n{recommended}, acceptable $n{acceptable}, "
                     . "legacy $n{legacy}, forbidden $n{forbidden}"
                     . ( $n{deprecated} ? ", deprecated $n{deprecated}" : '' ) ] ],
               label_w => 120 );
      }
    }
    for my $r ( @{ $ctx->{ciphers} } ) {
      my $label = $r->{label} // '';
      if ( $r->{status} eq 'accepted' ) {
        my @c = @{ $r->{ciphers} || [] };
        $need->( @c ? 24 : 13 );   # keep the header with at least its first cipher
        $txt->font($FB,9.5); $txt->fillcolor($C{ok}); $txt->translate($ML,$y);
        $txt->text( "$label - accepted" . ( @c ? '' : ' (no cipher enumerated)' ) ); $y-=13;
        for my $s (@c) {
          my $pbefore = $np;
          $need->(11);
          if ( $np != $pbefore ) {   # the list spilled to a new page: repeat the header
            $txt->font($FB,9.5); $txt->fillcolor($C{ok}); $txt->translate($ML,$y);
            $txt->text("$label (continued)"); $y-=13;
          }
          my $x = $ML + 14;
          $txt->font($FM,8); $txt->fillcolor('#111111');
          $txt->translate($x,$y); $txt->text($s);
          $x += $txt->advancewidth( $s, font=>$FM, fontsize=>8 ) + 8;
          if ( $pol ) {
            my $rt = $rated{$s};
            my $vc = $vcol{ $rt->{verdict} } || $C{soft};
            $txt->font($FB,8); $txt->fillcolor($vc);
            $txt->translate($x,$y); $txt->text( $rt->{verdict} );
            $x += $txt->advancewidth( $rt->{verdict}, font=>$FB, fontsize=>8 ) + 6;
            if ( length( $rt->{reason} // '' ) && $x < $ML + $CW - 40 ) {
              $txt->font($FN,7.5); $txt->fillcolor($C{soft});
              $txt->translate($x,$y);
              $txt->text( $fit1->( $rt->{reason}, $FN, 7.5, $ML + $CW - $x ) );
            }
          }
          $y-=11;
        }
        $y-=3;
      }
      else {
        my $msg = $r->{status} eq 'refused' ? 'not offered by the server'
                : 'not compiled into this OpenSSL build';
        $need->(13); $txt->font($FB,9.5); $txt->fillcolor($C{soft});
        $txt->translate($ML,$y); $txt->text("$label - $msg"); $y-=13;
      }
    }
    $y-=4;
  }

  # every certificate in the chain (leaf, intermediate(s), root), full detail
  for my $i (0 .. $#$metas) { $cert_block->( $metas->[$i], $i+1, $total ); }

  # ---- document-level sections --------------------------------------------
  # these use the white-on-blue band (not $section), so they read as top-level
  # sections rather than sub-sections of the last certificate block.
  $band->('Certification path');
  # Indent each certificate by its real depth in the issuer chain, NOT by its
  # position in the list. A cert's level is its number of descendants within the
  # set (certs whose issuer-chain climbs through it): a leaf is 0, its CA 1, the
  # root 2, and so on. A bundle of independent self-signed roots (a truststore
  # such as Java cacerts) then has every root at level 0 - all lined up on the
  # left - instead of a staircase running off the page.
  my @plevel = (0) x scalar @$metas;
  {
    my %subj2i;                                   # subject DN -> index (first CA wins)
    for my $i ( 0 .. $#$metas ) {
      my $sd = ( $metas->[$i]{fields} || {} )->{subject_dn};
      next unless defined $sd && length $sd;
      $subj2i{$sd} = $i unless exists $subj2i{$sd};
    }
    my @parent;                                   # parent[i] = issuer's index, if in set
    for my $i ( 0 .. $#$metas ) {
      my $f = $metas->[$i]{fields} || {};
      next if $f->{selfsigned};
      my $id = $f->{issuer_dn};
      next unless defined $id && length $id;
      my $j = $subj2i{$id};
      $parent[$i] = $j if defined $j && $j != $i;
    }
    for my $i ( 0 .. $#$metas ) {                 # count descendants onto each ancestor
      my %seen; my $cur = $parent[$i];
      while ( defined $cur && !$seen{$cur}++ ) { $plevel[$cur]++; $cur = $parent[$cur]; }
    }
  }
  for my $i (0..$#$metas) {
    my $mm = $metas->[$i]; my $mf = $mm->{fields} || {};
    my $nm = ( defined $mf->{subject_cn} && length $mf->{subject_cn} ) ? $mf->{subject_cn} : ($mm->{cn}//'(cert)');
    my $rl = $mf->{is_root} ? 'root' : $mf->{is_intermediate} ? 'intermediate' : 'leaf';
    my $st = ( ($mm->{revocation}//'') eq 'revoked' ) ? 'bad' : 'ok';
    my $lvl = $plevel[$i]; $lvl = 12 if $lvl > 12;   # cap indent so deep chains still fit
    $need->(15); my $ind=$ML+$lvl*16;
    $gfx->fillcolor($C{$st}); $gfx->circle($ind+3,$y+3,3); $gfx->fill;
    $txt->font($FB,9.5); $txt->fillcolor('#111111'); $txt->translate($ind+12,$y); $txt->text($nm);
    $txt->font($FN,9); $txt->fillcolor($C{soft});
    $txt->translate($ind+12+$txt->advancewidth($nm,font=>$FB,fontsize=>9.5)+8,$y); $txt->text("- $rl");
    $y-=15;
  }
  $y-=4;

  if ( $ctx->{trust} && @{$ctx->{trust}} ) {
    $band->('Trust verification');
    $grid->( ['Trust store','Result'], $ctx->{trust}, [220,$CW-220], state_col=>1 );
  }

  if ( $ctx->{keys} && @{$ctx->{keys}} ) {
    $band->('Private keys');
    for my $k ( @{$ctx->{keys}} ) {
      my @r = ( [ 'Type', $k->{type} ] );
      push @r, [ 'Size', $k->{size} ]      if defined $k->{size};
      push @r, [ 'Public key', $k->{match} ] if defined $k->{match};
      push @r, [ 'Status', $k->{note} ]    if defined $k->{note};
      $kv->(\@r, label_w=>110);
    }
  }

  if ( $ctx->{match} && @{$ctx->{match}} ) {
    $band->('Key / request match');
    $grid->( ['Check','Result'], $ctx->{match}, [$CW-170,170], state_col=>1 );
  }

  return $pdf->stringify;
}

#------------------------------------------------------------------------------#
# decode and render a CSR                                                      #
#------------------------------------------------------------------------------#
sub decode_csr
{
  my ( $b64raw, $n ) = @_;

  ( my $b64 = $b64raw ) =~ s/\s+//g;

  if ( $b64 eq '' )
  {
    return qq{<div class="cert-error">Request #$n: empty PEM block.</div>\n};
  }
  if ( !$HAVE_PKCS10 )
  {
    return qq{<div class="cert-error">Request #$n: Perl module }
         . qq{<code>Crypt::PKCS10</code> is not installed &ndash; cannot decode }
         . qq{certificate signing requests.</div>\n};
  }

  my $der = MIME::Base64::decode($b64);
  if ( !defined $der || length($der) == 0 )
  {
    return qq{<div class="cert-error">Request #$n: could not base64-decode the PEM block.</div>\n};
  }

  my $csr = eval {
      Crypt::PKCS10->new( $der, acceptPEM => 0, verifySignature => 0 );
  };
  if ( !$csr )
  {
    my $e = _clean_err( Crypt::PKCS10->error );
    $e = 'could not parse PKCS#10 request' unless length $e;
    return qq{<div class="cert-error">Request #$n: }
         . esc($e) . qq{</div>\n};
  }

  my $cn = eval { scalar $csr->commonName };
  $cn = '(no common name)' unless defined $cn && length $cn;

  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title"><span class="cert-index">Request #$n</span>}
          . qq{<span class="cn">} . esc($cn) . qq{</span></h2>\n}
          . qq{<table class="kv">\n};

  $out .= row( 'Type', '<span class="v-mono">PKCS#10 certificate signing request</span>' );

  #--- Subject --------------------------------------------------------------
  my $subj = eval { scalar $csr->subject };
  $out .= row_text( 'Subject DN', $subj ) if defined $subj && length $subj;

  for my $f (
      [ 'Subject CN',       'commonName'               ],
      [ 'Subject org',      'organizationName'         ],
      [ 'Subject ou',       'organizationalUnitName'   ],
      [ 'Subject locality', 'localityName'             ],
      [ 'Subject state',    'stateOrProvinceName'      ],
      [ 'Subject country',  'countryName'              ],
      [ 'Subject email',    'emailAddress'             ],
    )
  {
    my $m = $f->[1];
    my $v = eval { flat( scalar $csr->$m ) };
    $out .= row_text( $f->[0], $v ) if defined $v && length $v;
  }

  #--- Version --------------------------------------------------------------
  my $ver = eval { $csr->version };
  if ( defined $ver )
  {
    # Crypt::PKCS10 may return the raw integer (0 => v1) or an already-formatted
    # string ("v1"); handle both without a non-numeric warning.
    my $vtext = ( $ver =~ /^\d+$/ ) ? 'v' . ( $ver + 1 ) . " ($ver)" : $ver;
    $out .= row_text( 'Version', $vtext );
  }

  #--- Public key -----------------------------------------------------------
  my $pkalg = eval { $csr->pkAlgorithm };
  $out .= row_text( 'Public key algorithm', $pkalg )
      if defined $pkalg && length $pkalg;

  my $kp = eval { $csr->subjectPublicKeyParams };
  if ( ref $kp eq 'HASH' )
  {
    my $kt  = $kp->{keytype};
    my $len = $kp->{keylen};
    my @p;
    push @p, $kt                  if defined $kt  && length $kt;
    push @p, "$len bits"          if defined $len && $len;
    $out .= row_text( 'Public key size', join( ', ', @p ) ) if @p;
  }

  #--- Signature ------------------------------------------------------------
  my $sigalg = eval { $csr->signatureAlgorithm };
  $out .= row_text( 'Signature algorithm', $sigalg )
      if defined $sigalg && length $sigalg;

  #--- Requested extensions -------------------------------------------------
  # SAN decoded from the CSR DER so iPAddress/directoryName/otherName render
  # properly; fall back to Crypt::PKCS10's string if the DER walk finds nothing.
  my @csr_san = _csr_san_display($der);
  if (@csr_san)
  {
    $out .= row( 'Subject alternate names',
        '<span class="v-mono">' . join( '<br>', map { esc($_) } @csr_san ) . '</span>' );
  }
  else
  {
    my $san = eval { scalar $csr->subjectAltName };
    $out .= row( 'Subject alternate names',
        '<span class="v-mono">' . esc($san) . '</span>' )
        if defined $san && length $san;
  }

  for my $f (
      [ 'Key usage',          'keyUsage'         ],
      [ 'Extended key usage', 'extKeyUsage'      ],
      [ 'Basic constraints',  'basicConstraints' ],
    )
  {
    my $v = eval { flat( $csr->extensionValue( $f->[1] ) ) };
    $out .= row_text( $f->[0], $v ) if defined $v && length $v;
  }

  my $exts = eval { join( ', ', $csr->extensions ) };
  $out .= row_text( 'Requested extensions', $exts )
      if defined $exts && length $exts;

  #--- Self-signature -------------------------------------------------------
  my $sig_ok = eval { $csr->checkSignature };
  if ( defined $sig_ok )
  {
    my ( $t, $c ) = $sig_ok
        ? ( 'valid',   'st-success' )
        : ( 'INVALID', 'st-failed'  );
    $out .= row( 'Self-signature', qq{<span class="$c">$t</span>} );
  }

  $out .= "</table>\n</div>\n";
  return $out;
}

#------------------------------------------------------------------------------#
# decode and render a single PEM private key (RSA / EC / DSA) via CryptX. Shows#
# type, size and PUBLIC parameters only - never the private scalar.            #
#------------------------------------------------------------------------------#
sub decode_key
{
  my ( $pem, $label, $n, $password ) = @_;

  if ( !$HAVE_PK )
  {
    return qq{<div class="cert-error">Private key #$n: Perl module }
         . qq{<code>CryptX</code> (Crypt::PK::*) is not installed &ndash; }
         . qq{cannot decode private keys.</div>\n};
  }

  my $encrypted =
      ( $label =~ /ENCRYPTED/ || $pem =~ /Proc-Type:\s*4,\s*ENCRYPTED/i ) ? 1 : 0;

  # candidate classes: narrow by label, else try all three
  my @try =
        $label =~ /^RSA/ ? ('Crypt::PK::RSA')
      : $label =~ /^EC/  ? ('Crypt::PK::ECC')
      : $label =~ /^DSA/ ? ('Crypt::PK::DSA')
      :   ( 'Crypt::PK::RSA', 'Crypt::PK::ECC', 'Crypt::PK::DSA' );

  my @args = ( \$pem );
  push @args, $password if defined $password && length $password;

  my ( $pk, $cls );
  for my $c (@try)
  {
    my $try = eval { $c->new(@args) };
    if ( $try && !$@ ) { $pk = $try; $cls = $c; last; }
  }

  if ( !$pk )
  {
    my $msg =
        $encrypted
        ? ( ( defined $password && length $password )
            ? 'wrong passphrase, or unsupported encryption'
            : 'encrypted key &ndash; passphrase required' )
        : 'could not parse private key';
    return qq{<div class="cert-error">Private key #$n: $msg.</div>\n};
  }

  my $type = $cls eq 'Crypt::PK::RSA' ? 'RSA'
           : $cls eq 'Crypt::PK::ECC' ? 'EC'
           :                            'DSA';
  my $h = eval { $pk->key2hash } || {};

  # headline (type + size/curve)
  my $bits;
  my $headline = $type;
  if ( $type eq 'RSA' )
  {
    $bits = $h->{size} ? $h->{size} * 8 : ( $h->{N} ? length( $h->{N} ) * 4 : undef );
    $headline .= " ${bits}-bit" if $bits;
  }
  elsif ( $type eq 'EC' )
  {
    $bits = $h->{curve_bits} || ( $h->{size} ? $h->{size} * 8 : undef );
    $headline .= ' ' . ( $h->{curve_name} || 'unknown curve' );
  }
  elsif ( $type eq 'DSA' )
  {
    $bits = $h->{p} ? length( $h->{p} ) * 4 : undef;
    $headline .= " ${bits}-bit" if $bits;
  }

  # summary for the PDF report (report_pdf): type + size/curve headline
  push @PDF_KEY_ROWS, { type => $headline };

  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title"><span class="cert-index">Private key #$n</span>}
          . qq{<span class="cn">} . esc($headline) . qq{</span></h2>\n}
          . qq{<table class="kv">\n};

  $out .= row_text( 'Type', "$type private key" );
  $out .= row( 'Stored encrypted',
      $encrypted
      ? qq{<span class="st-failed">yes</span> }
        . qq{<span class="rev-detail">(decrypted with the supplied passphrase)</span>}
      : qq{<span class="st-success">no</span>} );

  if ( $type eq 'RSA' )
  {
    $out .= row_text( 'Key size', "$bits bits" ) if $bits;
    if ( $h->{e} )
    {
      my $edec = ( $h->{e} =~ /^[0-9A-Fa-f]+$/ && length $h->{e} <= 15 )
               ? ' (' . hex( $h->{e} ) . ')' : '';
      $out .= row_text( 'Public exponent', '0x' . $h->{e} . $edec );
    }
    $out .= row( 'Modulus (public)',
        '<span class="v-mono">' . esc( lc $h->{N} ) . '</span>' ) if $h->{N};
  }
  elsif ( $type eq 'EC' )
  {
    $out .= row_text( 'Curve', $h->{curve_name} ) if $h->{curve_name};
    $out .= row_text( 'Field size', "$bits bits" ) if $bits;
    $out .= row( 'Public point X', '<span class="v-mono">' . esc( lc $h->{pub_x} ) . '</span>' ) if $h->{pub_x};
    $out .= row( 'Public point Y', '<span class="v-mono">' . esc( lc $h->{pub_y} ) . '</span>' ) if $h->{pub_y};
  }
  elsif ( $type eq 'DSA' )
  {
    $out .= row_text( 'Prime size', "$bits bits" ) if $bits;
    for my $f ( [ 'Prime p', 'p' ], [ 'Subprime q', 'q' ],
                [ 'Generator g', 'g' ], [ 'Public value y', 'y' ] )
    {
      $out .= row( $f->[0], '<span class="v-mono">' . esc( lc $h->{ $f->[1] } ) . '</span>' )
          if $h->{ $f->[1] };
    }
  }

  # standard SubjectPublicKeyInfo SHA-256 (matches `openssl ... -pubout | sha256`)
  my $fp = pk_spki_sha256($pk);
  $out .= row_text( 'SPKI SHA-256', $fp ) if defined $fp;

  $out .= "</table>\n</div>\n";
  return $out;
}

#------------------------------------------------------------------------------#
# helper: sanitise a CN/DN for use as a Mermaid node label                     #
#         (whitelist only - prevents breaking out of the diagram or the        #
#          surrounding <pre>, and avoids Mermaid metacharacters)               #
#------------------------------------------------------------------------------#
sub chain_label
{
  my $s = shift;
  $s = '' unless defined $s;
  $s =~ s/[^A-Za-z0-9 ._*@\-]/ /g;
  $s =~ s/\s+/ /g;
  $s =~ s/^\s+|\s+$//g;
  return $s eq '' ? '(no CN)' : $s;
}

# Normalise a DN string for issuer==subject matching in the chain diagram.
# Different code paths build DN strings with different separators (", " vs
# ","), so compare on a canonical form: spaces around ',' and '=' removed,
# runs of whitespace collapsed, case folded. RDN semantics ignore exactly
# this whitespace, so normalising cannot merge two genuinely different DNs.
#------------------------------------------------------------------------------#
# VALIDITY_PERIODE: maximum-leaf-validity schedule keyed on notBefore.         #
#------------------------------------------------------------------------------#
our @VP_TABLE;                 # sorted [ epoch, maxdays ] breakpoints
our $VP_SRC = "\0unparsed";    # the $VALIDITY_PERIODE value @VP_TABLE was built from

# days since the epoch for a YYYY-MM-DD date (UTC), or undef.
sub _ymd_to_epoch
{
  my ( $y, $m, $d ) = @_;
  require Time::Local;
  my $t = eval { Time::Local::timegm( 0, 0, 0, $d, $m - 1, $y - 1900 ) };
  return ( defined $t ? $t : undef );
}

sub _vp_parse
{
  my $src = defined $VALIDITY_PERIODE ? $VALIDITY_PERIODE : '';
  return if $VP_SRC eq $src;
  @VP_TABLE = (); $VP_SRC = $src;
  for my $raw ( split /;/, $src )
  {
    ( my $e = $raw ) =~ s/^\s+//; $e =~ s/\s+$//;
    next unless length $e;
    my ( $y, $m, $d, $days ) = $e =~ m{^(\d{4})-(\d{2})-(\d{2})/(\d+)$} or do {
      warn "decode_cer: bad VALIDITY_PERIODE entry '$e' (want YYYY-MM-DD/days)\n";
      next;
    };
    my $ep = _ymd_to_epoch( $y, $m, $d );
    next unless defined $ep;
    push @VP_TABLE, [ $ep, $days + 0 ];
  }
  @VP_TABLE = sort { $a->[0] <=> $b->[0] } @VP_TABLE;
}

# Max allowed validity (days) and the window-start label for a notBefore epoch.
# Returns ( $maxdays, 'YYYY-MM-DD' ) or () when no breakpoint applies (notBefore
# precedes the earliest entry -> no over-length warning). Falls back to a single
# 398-day cap when the schedule is empty/unparseable.
sub validity_cap_for
{
  my $nb = shift;
  _vp_parse();
  unless (@VP_TABLE)
  {
    return ( 398, '' );                          # safe default, no window label
  }
  return () unless defined $nb;
  my $hit;
  for my $e (@VP_TABLE)
  {
    last if $e->[0] > $nb;                        # table is sorted ascending
    $hit = $e;
  }
  return () unless $hit;                          # older than the earliest entry
  my @g = gmtime( $hit->[0] );
  my $label = sprintf( '%04d-%02d-%02d', $g[5] + 1900, $g[4] + 1, $g[3] );
  return ( $hit->[1], $label );
}

# Human-readable over-length message.
sub _validity_msg
{
  my ( $span, $cap, $win ) = @_;
  my $m = "validity of $span days exceeds the $cap-day maximum";
  $m .= " for certificates issued on/after $win" if defined $win && length $win;
  return $m;
}

sub _dnkey
{
  my $s = shift;
  return '' unless defined $s && length $s;
  $s =~ s/\s*([,=])\s*/$1/g;      # drop spaces around separators
  $s =~ s/\s+/ /g;                # collapse any remaining whitespace runs
  $s =~ s/^\s+|\s+$//g;
  return lc $s;
}

#------------------------------------------------------------------------------#
# build the chain section (hidden until "Analyze chain" is pressed). Links are #
# matched by Issuer DN == Subject DN. No revocation check. Returns '' for fewer#
# than two certificates.                                                       #
#------------------------------------------------------------------------------#
sub render_chain
{
  my $metas = shift;
  my @c = grep { defined } @{$metas};
  # Collapse byte-identical duplicates (a PKCS#12 often carries the same CA cert
  # more than once - an ELSTER .pfx repeats SoftCA/RootCA): the chain is about
  # unique certificates, so each appears once, keeping its first index. Distinct
  # certs that merely share a Subject DN (cross-signs, or ELSTER's two same-CN
  # signing/encryption leaves) have different fingerprints and are kept.
  { my %seen; @c = grep { !$seen{ lc _fp( $_->{der} ) }++ } @c; }
  return '' if @c < 2;

  # Subject DN -> index (first wins); index -> meta.  Match on a normalised DN
  # key so certificates whose DN strings use different separators still link.
  my %subj2idx;
  for my $m (@c)
  {
    my $k = _dnkey( $m->{subject} );
    $subj2idx{$k} //= $m->{idx} if length $k;
  }
  my %byidx = map { $_->{idx} => $_ } @c;

  # issuer link per certificate
  my %parent;          # idx -> issuer idx that is present in the set
  my %missing_issuer;  # idx -> issuer CN (issuer not in the set, not self-signed)
  for my $m (@c)
  {
    next if $m->{selfsigned};
    my $iss = _dnkey( $m->{issuer} );
    next unless length $iss;
    if ( exists $subj2idx{$iss} && $subj2idx{$iss} != $m->{idx} )
    {
      $parent{ $m->{idx} } = $subj2idx{$iss};
    }
    else
    {
      $missing_issuer{ $m->{idx} } = $m->{issuer_cn};
    }
  }
  my %is_parent;
  $is_parent{$_}++ for values %parent;

  # A certificate is "linked" when it takes part in a real chain within this
  # set: it has an issuer present here, it is some other certificate's issuer,
  # or its issuer is referenced but missing. A self-signed root that is neither
  # a parent nor a child of anything here is independent (a trust-store entry)
  # and is listed on its own rather than drawn as a lone, disconnected node.
  my %linked;
  $linked{$_}++ for keys %parent;            # has an issuer present in the set
  $linked{$_}++ for keys %is_parent;         # is some certificate's issuer
  $linked{$_}++ for keys %missing_issuer;    # issuer referenced but absent
  my $linked_n = scalar keys %linked;

  #--- Mermaid graph (plain text, single-line labels, no '<' or '#') -------
  # For the per-root browser-distrust badge: the leaf's earliest SCT is what
  # Chrome's SCTNotAfter comparison keys off. With a cross-signed fork (one path
  # to a trusted modern root, one to a distrusted legacy root) this marks each
  # terminal root with its own status, so "both chains" read at a glance.
  my $today = _ymd( time );
  my $leaf_sct;
  {
    my ($leaf) = grep { $_->{der} && !$_->{selfsigned} && !cert_is_ca( $_->{der} ) } @c;
    if ($leaf)
    {
      my @s = sort { $a <=> $b } _sct_timestamps( $leaf->{der} );
      $leaf_sct = int( $s[0] / 1000 ) if @s;
    }
  }
  load_chrome_distrust();                            # authoritative dates if primed

  my ( @nodes, @edges, @roots, @leaves_id, @miss, @cache_id, @dis_id );
  for my $m (@c)
  {
    my $idx = $m->{idx};
    next unless $linked{$idx};    # independent roots are listed, not graphed
    # Classify by the certificate's own basicConstraints (is_ca), not by whether
    # something in this set happens to be issued by it - so a CA cert with no
    # children here is still shown as a CA, never as an "end-entity".
    my $tag = $m->{selfsigned} ? 'root (self-signed)'
            : ( $m->{is_ca}    ? 'intermediate CA' : 'end-entity' );
    $tag .= $m->{from_aia} ? ', fetched via AIA'
          : $m->{from_cache} ? ', from cache' : '';
    # Terminal-root distrust badge: this anchor's own status (Chrome SCTNotAfter /
    # full distrust), judged with the leaf's SCT. Only shown when distrusted.
    if ( $m->{selfsigned} && $m->{der} )
    {
      my $di = _distrust_info( $m->{cn}, $today, $leaf_sct, _fp( $m->{der} ) );
      if ( $di->{active} )
      {
        my %stores = %{ $di->{stores} || {} };
        # Reconcile a full-distrust ('off') claim with the live primed stores so
        # the diagram cannot contradict the authoritative Trust verification
        # table: a store that still holds THIS root as a TLS anchor (present in
        # its primed "Websites"/TLS bundle) does not distrust it, so drop it.
        # SCTNotAfter ('sct') distrust applies while the root is still present,
        # so it is left untouched. Only reconcile when stores are primed; with
        # none primed the curated set is all there is to go on.
        if ( ( $di->{kind} // '' ) eq 'off' )
        {
          my @stdefs = grep { $_->{key} =~ /^(?:mozilla|chrome|microsoft|apple)$/ }
                       trust_stores();
          if (@stdefs)
          {
            my $rfp = _fp( $m->{der} );
            for my $st (@stdefs)
            {
              delete $stores{ $st->{key} }
                if grep { _fp($_) eq $rfp } @{ trust_store_ders( $st->{path} ) };
            }
          }
        }
        my @br = sort keys %stores;
        if (@br)
        {
          my $who = join( '/', map { ucfirst } @br );
          $tag .= ", distrusted $who";
          push @dis_id, "c$idx";
        }
      }
    }
    push @nodes, sprintf( '  c%d("%d: %s (%s)")',   # ( ) = rounded node corners
        $idx, $idx, chain_label( $m->{cn} ), $tag );
    push @roots,     "c$idx" if $m->{selfsigned};
    push @leaves_id, "c$idx" if !$m->{selfsigned} && !$is_parent{$idx};
    push @cache_id,  "c$idx" if $m->{from_cache};
  }
  for my $idx ( sort { $a <=> $b } keys %missing_issuer )
  {
    push @nodes, sprintf( '  m%d("issuer not provided: %s")',   # rounded corners
        $idx, chain_label( $missing_issuer{$idx} ) );
    push @miss, "m$idx";
  }
  for my $m (@c)
  {
    my $idx = $m->{idx};
    if ( exists $parent{$idx} )
    {
      push @edges, "  c$idx -->|issued by| c$parent{$idx}";
    }
    elsif ( exists $missing_issuer{$idx} )
    {
      push @edges, "  c$idx -.->|issued by| m$idx";
    }
  }

  # Each connected chain is rendered as its OWN top-down ("graph TD") diagram,
  # and the diagrams are stacked vertically on the page. A single combined graph
  # would let Mermaid pack unrelated chains side by side (scroll sideways); one
  # block per chain keeps every chain top-down and the page scrolls downward.
  # Independent roots never reach here - they were filtered out above and are
  # listed on their own below.
  my %node_line;                                   # node id -> its definition line
  for my $ln (@nodes) { $node_line{$1} = $ln if $ln =~ /^\s*([cm]\d+)[\[(]/; }
  my @edge_ends;                                   # [ from_id, to_id, line ]
  for my $ln (@edges) {
    push @edge_ends, [ $1, $2, $ln ] if $ln =~ /^\s*(c\d+)\s+-\.?->.*?\s([cm]\d+)\s*$/;
  }
  my %uf;                                          # union-find over node ids
  $uf{$_} //= $_ for keys %node_line;
  my $find = sub { my $x = shift; $uf{$x} //= $x; my $r = $x; $r = $uf{$r} while $uf{$r} ne $r; $uf{$x} = $r; return $r; };
  for my $e (@edge_ends) { my ( $ra, $rb ) = ( $find->( $e->[0] ), $find->( $e->[1] ) ); $uf{$ra} = $rb if $ra ne $rb; }
  my ( @comp_order, %comp_nodes, %comp_edges );    # components, in low-index-first order
  for my $id ( sort { ( $a =~ /(\d+)/ )[0] <=> ( $b =~ /(\d+)/ )[0] } keys %node_line ) {
    my $r = $find->($id);
    push @comp_order, $r unless exists $comp_nodes{$r};
    push @{ $comp_nodes{$r} }, $id;
  }
  push @{ $comp_edges{ $find->( $_->[0] ) } }, $_->[2] for @edge_ends;

  my @classdefs = (
    '  classDef root fill:#e6ffec,stroke:#1a7f37,color:#16232e;',
    '  classDef leaf fill:#eaf2fb,stroke:#1a5fb4,color:#16232e;',
    '  classDef missing fill:#ffddd6,stroke:#c0362c,color:#7a1c14;',
    '  classDef distrust fill:#ffddd6,stroke:#c0362c,color:#7a1c14;',
    '  classDef cache fill:#fff8e6,stroke:#9a6700,stroke-dasharray:4 3,color:#16232e;',
    '  classDef revoked fill:#ffddd6,stroke:#c0362c,color:#7a1c14,stroke-width:3px;',
  );
  my @revoked_id = map { "c$_->{idx}" } grep { ( $_->{revocation} // '' ) eq 'revoked' } @c;
  my %class_of;                                    # id -> ordered class list (later wins)
  push @{ $class_of{$_} }, 'root'     for @roots;
  push @{ $class_of{$_} }, 'leaf'     for @leaves_id;
  push @{ $class_of{$_} }, 'missing'  for @miss;
  push @{ $class_of{$_} }, 'distrust' for @dis_id;
  push @{ $class_of{$_} }, 'cache'    for @cache_id;
  push @{ $class_of{$_} }, 'revoked'  for @revoked_id;

  my @mermaid_blocks;
  for my $cr (@comp_order) {
    my @blk = ( 'graph TD' );
    push @blk, $node_line{$_} for @{ $comp_nodes{$cr} };
    push @blk, @{ $comp_edges{$cr} } if $comp_edges{$cr};
    push @blk, @classdefs;
    for my $id ( @{ $comp_nodes{$cr} } ) {
      push @blk, "  class $id $_;" for @{ $class_of{$id} || [] };
    }
    push @mermaid_blocks, join( "\n", @blk );
  }
  # Draw the graph only when something is actually linked. A pure trust store
  # (e.g. Java cacerts: 90+ independent roots, no chains) has nothing to draw,
  # so the certificates are printed independently in the list below instead. A
  # cap also guards the rare case of an unusually large linked graph.
  my $diagram_n  = scalar @c;
  my $diagram_ok = ( $linked_n > 0 && $linked_n <= 40 ) ? 1 : 0;

  #--- textual analysis (explicit result + no-JS fallback) ------------------
  # Each "start" is the bottom of a path: a certificate that is nobody's issuer
  # here. That is every true leaf AND every independent root (a self-signed root
  # that issues nothing in the set), so a trust store lists every root on its
  # own line, and a mixed store lists its chain and its stray roots alike.
  my @leaves = grep { !$is_parent{ $_->{idx} } } @c;
  @leaves = @c unless @leaves;
  my @lines;
  for my $leaf (@leaves)
  {
    my ( @path, %seen );
    my $cur = $leaf->{idx};
    my $status = 'loop detected';
    while ( defined $cur && !$seen{$cur}++ )
    {
      my $m = $byidx{$cur};
      push @path, "#$cur " . chain_label( $m->{cn} );
      if ( $m->{selfsigned} )
      {
        $status = 'complete -> self-signed root';
        last;
      }
      if ( exists $parent{$cur} ) { $cur = $parent{$cur}; next; }
      $status = 'incomplete -> issuer not provided: '
              . chain_label( $missing_issuer{$cur} );
      last;
    }
    push @lines, join( ' -> ', @path ) . "  [$status]";
  }

  # The dashed-node caption belongs INSIDE the chain box and only when the graph
  # actually has cache-completed (dashed) nodes - it explains that styling, so it
  # is meaningless on a page with no chain diagram or no dashed nodes.
  my $cache_note = @cache_id
      ? qq{<p class="rev-detail">Dashed nodes were completed from the local CA }
        . qq{cache (the cached CA was verified to have signed the child). This }
        . qq{fills chain gaps; it is not a trust validation.</p>\n}
      : '';

  #--- HTML -----------------------------------------------------------------
  my $html = qq{<div id="cert-chain-section" style="display:none">\n}
           . qq{<div class="tool-section">\n}
           . qq{<h2 class="tool-section-title">Certificate chain</h2>\n}
           . qq{<p class="summary-line">Links matched by Issuer DN = Subject DN }
           . qq{(no revocation check). Each certificate points to its issuer; }
           . qq{the root / last certificate is at the bottom.</p>\n}
           . ( $diagram_ok
               ? join( '', map { qq{<pre class="mermaid">\n$_\n</pre>\n} } @mermaid_blocks )
               : qq{<p class="rev-detail">These $diagram_n certificates are independent }
                 . qq{roots with no chain between them (for example a trust store of root }
                 . qq{CAs), so each is listed on its own below rather than drawn as a }
                 . qq{diagram.</p>\n} )
           . $cache_note
           . qq{<div class="chain-text"><p class="summary-line">Chain (text):</p>\n<ul>\n}
           . join( '', map { '<li><span class="v-mono">' . esc($_) . "</span></li>\n" } @lines )
           . qq{</ul></div>\n}
           . qq{</div>\n</div>\n};

  $html .= qq{<script src="} . esc( url_join( $URL_BASE, $JS_BASE, 'mermaid.min.js' )
           . '?v=' . asset_ver( $JS_BASE, 'mermaid.min.js' ) )
         . qq{" nonce="$CSP_NONCE"></script>\n};
  # Inline bootstrap carries the per-request CSP nonce (F-03). Mermaid runs in
  # 'strict' mode with htmlLabels:false: our node labels are already plain,
  # single-line text (chain_label strips all markup), so this changes nothing
  # visible while disabling Mermaid's HTML-in-label path entirely.
  $html .= qq{<script nonce="$CSP_NONCE">\n};
  $html .= <<'JS';
(function(){
  try { if (window.mermaid && typeof mermaid.initialize === 'function')
          mermaid.initialize({ startOnLoad:false, securityLevel:'strict',
                               flowchart:{ htmlLabels:false, wrappingWidth:400, useMaxWidth:true },
                               themeVariables:{ edgeLabelBackground:'#ffffff' } }); } catch(e){}
  var btn = document.getElementById('analyze-chain-btn');
  var sec = document.getElementById('cert-chain-section');
  if (!btn || !sec) return;
  var rendered = false;
  btn.addEventListener('click', function(){
    sec.style.display = 'block';
    if (!rendered) {
      rendered = true;
      try {
        if (window.mermaid && typeof mermaid.run === 'function')
          mermaid.run({ querySelector: '#cert-chain-section .mermaid' });
        else if (window.mermaid && typeof mermaid.init === 'function')
          mermaid.init(undefined, sec.querySelectorAll('.mermaid'));
        else throw new Error('mermaid not available');
      } catch(e) {
        var pe = sec.querySelector('.mermaid'); if (pe) pe.style.display = 'none';
      }
    }
    sec.scrollIntoView({ behavior:'smooth', block:'start' });
  });
})();
</script>
JS
  return $html;
}

#------------------------------------------------------------------------------#
# CRL helpers                                                                  #
#------------------------------------------------------------------------------#
sub crl_host
{
    my $u = shift;
    return ( defined $u && $u =~ m{^https?://([^/]+)} ) ? $1 : ( $u // '' );
}

#------------------------------------------------------------------------------#
# SSRF guard (F-02). CRL / OCSP URLs come from the submitted certificate, so an#
# attacker could point them at loopback or intranet hosts. Before every        #
# outbound request we require an http(s) scheme, reject embedded credentials,  #
# and block any target that is - or resolves to - a loopback / private /       #
# link-local / ULA / multicast / reserved address. When a host name cannot be  #
# resolved locally we fail OPEN: on this host direct egress is unresolvable and#
# simply fails, while through the forward proxy the proxy resolves it and      #
# enforces its own egress policy - so blocking there would break legitimate    #
# public CRLs the server itself cannot resolve.                                #
#------------------------------------------------------------------------------#
sub _ip_is_blocked
{
    my ( $ip, $allow_internal ) = @_;
    # $allow_internal (set when the caller allows private ranges - i.e. the
    # target is covered by LOCAL_NETWORK): permit RFC1918 / ULA / CGNAT private
    # ranges, but NEVER loopback, link-local, multicast, reserved or unspecified
    # - those are the dangerous SSRF targets.
    return 0 unless defined $ip && length $ip;
    require Socket;
    # IPv4 literal
    my $p4 = eval { Socket::inet_pton( Socket::AF_INET(), $ip ) };
    if ( defined $p4 && length $p4 == 4 )
    {
        my $n = unpack( 'N', $p4 );
        return 1 if ( $n & 0xFF000000 ) == 0x00000000;   # 0.0.0.0/8
        return 1 if ( $n & 0xFF000000 ) == 0x7F000000;   # 127.0.0.0/8 loopback
        return 1 if ( $n & 0xFFFF0000 ) == 0xA9FE0000;   # 169.254.0.0/16 link-local
        return 1 if ( $n & 0xF0000000 ) == 0xE0000000;   # 224.0.0.0/4 multicast
        return 1 if ( $n & 0xF0000000 ) == 0xF0000000;   # 240.0.0.0/4 reserved
        return 1 if ( $n & 0xFFFFFF00 ) == 0xC0000000;   # 192.0.0.0/24 IETF protocol (F5)
        return 1 if ( $n & 0xFFFE0000 ) == 0xC6120000;   # 198.18.0.0/15 benchmarking (F5)
        unless ($allow_internal)
        {
            return 1 if ( $n & 0xFF000000 ) == 0x0A000000;   # 10.0.0.0/8
            return 1 if ( $n & 0xFFF00000 ) == 0xAC100000;   # 172.16.0.0/12
            return 1 if ( $n & 0xFFFF0000 ) == 0xC0A80000;   # 192.168.0.0/16
            return 1 if ( $n & 0xFFC00000 ) == 0x64400000;   # 100.64.0.0/10 CGNAT
        }
        return 0;
    }
    # IPv6 literal
    my $p6 = eval { Socket::inet_pton( Socket::AF_INET6(), $ip ) };
    if ( defined $p6 && length $p6 == 16 )
    {
        my @b = unpack( 'C16', $p6);
        my $zero15 = !grep { $_ } @b[ 0 .. 14 ];
        return 1 if $zero15 && $b[15] == 1;              # ::1 loopback
        return 1 if !grep { $_ } @b;                     # :: unspecified
        return 1 if $b[0] == 0xFE && ( $b[1] & 0xC0 ) == 0x80;   # fe80::/10
        return 1 if $b[0] == 0xFF;                       # ff00::/8 multicast
        return 1 if ( ( $b[0] & 0xFE ) == 0xFC ) && !$allow_internal;   # fc00::/7 ULA
        return 1 if $b[0] == 0x20 && $b[1] == 0x02;                     # 2002::/16 6to4 (F5)
        return 1 if $b[0] == 0xFE && ( $b[1] & 0xC0 ) == 0xC0;          # fec0::/10 site-local (F5)
        return 1 if $b[0] == 0x00 && $b[1] == 0x64 && $b[2] == 0xFF && $b[3] == 0x9B
                    && !grep { $_ } @b[ 4 .. 11 ];                      # 64:ff9b::/96 NAT64 (F5)
        # IPv4-mapped ::ffff:a.b.c.d -> check the embedded v4
        my $v4mapped = ( !grep { $_ } @b[ 0 .. 9 ] ) && $b[10] == 0xFF && $b[11] == 0xFF;
        return _ip_is_blocked( join( '.', @b[ 12 .. 15 ] ), $allow_internal ) if $v4mapped;
        # ::a.b.c.d IPv4-compatible (deprecated, e.g. ::127.0.0.1) -> embedded v4 (F5)
        my $v4compat = ( !grep { $_ } @b[ 0 .. 11 ] ) && grep { $_ } @b[ 12 .. 15 ];
        return _ip_is_blocked( join( '.', @b[ 12 .. 15 ] ), $allow_internal ) if $v4compat;
        return 0;
    }
    return 0;    # not an IP literal
}

sub _looks_like_ip
{
    my $h = shift;
    require Socket;
    return 1 if defined eval { Socket::inet_pton( Socket::AF_INET(),  $h ) };
    return 1 if defined eval { Socket::inet_pton( Socket::AF_INET6(), $h ) };
    return 0;
}

sub _resolve_ips
{
    my $host = shift;
    my @ips;
    eval {
        require Socket;
        my ( $err, @res ) =
            Socket::getaddrinfo( $host, undef,
            { socktype => Socket::SOCK_STREAM() } );
        return if $err;
        for my $ai (@res)
        {
            my ( $e, $addr ) =
                Socket::getnameinfo( $ai->{addr}, Socket::NI_NUMERICHOST(),
                Socket::NIx_NOSERV() );
            push @ips, $addr if !$e && defined $addr;
        }
        1;
    };
    return @ips;
}

#------------------------------------------------------------------------------#
# LOCAL_NETWORK: the admin's list of internal hosts/subnets. Parsed once into  #
# hostname globs and IP/CIDR nets; used both to route targets DIRECT (never via#
# the proxy) and to decide which private addresses may be reached directly.    #
#------------------------------------------------------------------------------#
our @LN_GLOBS;                 # compiled hostname globs (qr//)
our @LN_NETS;                  # [ family, packed-network, prefixlen ]
our $LN_SRC = "\0unparsed";    # the $LOCAL_NETWORK value @LN_* were built from

sub _ln_pack
{
  my $ip = shift;
  require Socket;
  my $p4 = eval { Socket::inet_pton( Socket::AF_INET(), $ip ) };
  return ( Socket::AF_INET(), $p4 ) if defined $p4 && length $p4 == 4;
  my $p6 = eval { Socket::inet_pton( Socket::AF_INET6(), $ip ) };
  return ( Socket::AF_INET6(), $p6 ) if defined $p6 && length $p6 == 16;
  return ();
}

sub _ln_parse
{
  my $src = defined $LOCAL_NETWORK ? $LOCAL_NETWORK : '';
  return if $LN_SRC eq $src;                       # already parsed this value
  @LN_GLOBS = (); @LN_NETS = (); $LN_SRC = $src;
  require Socket;
  for my $raw ( split /[;,]/, $src )
  {
    ( my $e = $raw ) =~ s/^\s+//; $e =~ s/\s+$//;
    next unless length $e;
    if ( $e =~ m{^([0-9A-Fa-f:.]+)/(\d+)$} )        # CIDR
    {
      my ( $addr, $plen ) = ( $1, $2 );
      my ( $fam, $pk ) = _ln_pack($addr);
      next unless defined $pk;
      my $max = ( $fam == Socket::AF_INET() ) ? 32 : 128;
      next if $plen > $max;
      push @LN_NETS, [ $fam, $pk, $plen ];
    }
    elsif ( _looks_like_ip($e) )                    # single IP -> /32 or /128
    {
      my ( $fam, $pk ) = _ln_pack($e);
      next unless defined $pk;
      push @LN_NETS, [ $fam, $pk, ( $fam == Socket::AF_INET() ? 32 : 128 ) ];
    }
    else                                            # hostname glob (case-insensitive)
    {
      my $re = quotemeta lc $e;
      $re =~ s/\\\*/.*/g;                           # * -> .*
      $re =~ s/\\\?/./g;                            # ? -> .
      push @LN_GLOBS, qr/\A$re\z/;
    }
  }
}

sub _net_match
{
  my ( $a, $net, $plen ) = @_;
  my $full = int( $plen / 8 );
  my $rem  = $plen % 8;
  return 0 if $full && substr( $a, 0, $full ) ne substr( $net, 0, $full );
  return 1 if $rem == 0;
  my $mask = 0xFF & ( 0xFF << ( 8 - $rem ) );
  return ( ord( substr( $a, $full, 1 ) ) & $mask )
      == ( ord( substr( $net, $full, 1 ) ) & $mask );
}

sub _ip_in_local
{
  my $ip = shift;
  _ln_parse();
  return 0 unless @LN_NETS;
  my ( $fam, $pk ) = _ln_pack($ip);
  return 0 unless defined $pk;
  for my $n (@LN_NETS)
  {
    next unless $n->[0] == $fam;
    return 1 if _net_match( $pk, $n->[1], $n->[2] );
  }
  return 0;
}

sub _host_glob_match
{
  my $h = lc shift;
  _ln_parse();
  for my $re (@LN_GLOBS) { return 1 if $h =~ $re; }
  return 0;
}

# Is the target considered local? $ips = resolved addresses (arrayref, optional).
sub host_is_local
{
  my ( $host, $ips ) = @_;
  return 0 unless defined $host && length $host;
  ( my $h = $host ) =~ s/^\[//; $h =~ s/\]$//;
  return 1 if _host_glob_match($h);
  return 1 if _looks_like_ip($h) && _ip_in_local($h);
  for my $ip ( @{ $ips || [] } ) { return 1 if _ip_in_local($ip); }
  return 0;
}

# Is a forward proxy actually in effect?
sub proxy_active
{
  return ( $ENABLE_PROXY && defined $PROXY && length $PROXY ) ? 1 : 0;
}

# Routing decision for a target host. Returns ( 'proxy', $phost, $pport ) or
# ( 'direct' ). Two mutually-exclusive per-request overrides (the online-check
# proxy radio): $no_proxy forces direct even for a host that would be proxied;
# $force_proxy forces the proxy even for a host in LOCAL_NETWORK. no_proxy wins
# if both are somehow set. Revocation lookups pass neither and follow the
# configured proxy/excludes (with an automatic fallback, see safe_lwp_get_routed).
sub route_for_host
{
  my ( $host, $no_proxy, $ips, $force_proxy ) = @_;
  return ('direct') unless proxy_active();
  return ('direct') if $no_proxy;
  return ( 'proxy', _proxy_parts() ) if $force_proxy;   # override LOCAL_NETWORK excludes
  return ('direct') if host_is_local( $host, $ips );
  return ( 'proxy', _proxy_parts() );
}

# Point an LWP::UserAgent at the proxy iff routing for $host says so, else force
# a direct connection. Credentials (if any) are URL-encoded into the proxy URL.
sub apply_proxy_to_ua
{
  my ( $ua, $host, $no_proxy, $ips, $force_proxy ) = @_;
  my ( $route, $ph, $pp ) = route_for_host( $host, $no_proxy, $ips, $force_proxy );
  if ( $route eq 'proxy' )
  {
    my $p = $PROXY;
    if ( length $PROXY_USER )
    {
      my ( $u, $pw ) = map {
          my $s = $_; $s =~ s/([^A-Za-z0-9._~-])/sprintf('%%%02X',ord $1)/ge; $s
      } ( $PROXY_USER, $PROXY_PASSWD );
      $p =~ s{^(https?://)}{$1$u:$pw\@};
    }
    $ua->proxy( [ 'http', 'https' ] => $p );
  }
  else
  {
    $ua->no_proxy();                               # ensure a direct connection
  }
  return $route;                                   # caller uses it to decide IP-pinning (F1)
}

#------------------------------------------------------------------------------#
# INTERCEPT_CA: detect certificates minted by a TLS-intercepting proxy.        #
#------------------------------------------------------------------------------#
our @IC_NAMES;                 # configured CA names, lower-cased
our $IC_SRC = "\0unparsed";    # the $INTERCEPT_CA value @IC_NAMES was built from

sub _ic_parse
{
  my $src = defined $INTERCEPT_CA ? $INTERCEPT_CA : '';
  return if $IC_SRC eq $src;
  @IC_NAMES = (); $IC_SRC = $src;
  for my $raw ( split /;/, $src )
  {
    ( my $e = $raw ) =~ s/^\s+//; $e =~ s/\s+$//;
    $e =~ s/^(["'])(.*)\1$/$2/;                     # strip surrounding quotes
    $e =~ s/^\s+//; $e =~ s/\s+$//;
    next unless length $e;
    push @IC_NAMES, lc $e;
  }
}

# Does this CN exactly match a configured interception CA (case-insensitive)?
sub _ic_match_cn
{
  my $cn = shift;
  return 0 unless defined $cn && length $cn;
  _ic_parse();
  return 0 unless @IC_NAMES;
  my $lc = lc $cn;
  for my $n (@IC_NAMES) { return 1 if $lc eq $n; }
  return 0;
}

# Is this DER issued by (or is it) a configured interception CA? Matches the
# Issuer CN (the intercepted leaf) or the Subject CN (the proxy CA itself).
sub cert_is_intercepted
{
  my $der = shift;
  _ic_parse();
  return 0 unless @IC_NAMES;
  return 0 unless defined $der && length $der;
  my $x = eval { Crypt::X509->new( cert => $der ) };
  return 0 unless $x && !$x->error;
  return 1 if _ic_match_cn( $x->issuer_cn );
  return _ic_match_cn( $x->subject_cn ) ? 1 : 0;
}

# Red page banner when any DER in the list is an interception certificate.
sub intercept_banner
{
  my $ders = shift;
  _ic_parse();
  return '' unless @IC_NAMES && $ders && @$ders;
  for my $d (@$ders)
  {
    return qq{<div class="intercept-banner" role="alert">}
         . qq{&#9888; WARNING: Certificate generated by intercepting proxy.}
         . qq{</div>\n}
        if cert_is_intercepted($d);
  }
  return '';
}

# A notice banner shown below the title bar. $level is warn | error | info.
# Banners are plain stacked block elements, so several (e.g. an interception
# warning and a duplicate-certificate warning) sit one under the other.
sub page_banner
{
  my ( $level, $html ) = @_;
  my %cls = ( warn    => 'page-banner--warn',
              error   => 'page-banner--error',
              ok      => 'page-banner--success',
              success => 'page-banner--success',
              info    => 'page-banner--info' );
  my $c = $cls{ $level // '' } || 'page-banner--info';
  return qq{<div class="page-banner $c" role="alert">$html</div>\n};
}

# Warn when the decoded set contains the SAME certificate more than once (common
# in a PKCS#12 bag that carries the leaf twice). The display stays faithful - it
# still shows every copy - but the banner flags the redundancy. Returns '' when
# there are no duplicates.
sub dup_cert_banner
{
  my ($meta) = @_;
  return '' unless $meta && ref $meta eq 'ARRAY';
  my ( %seen, $dups );
  for my $m (@$meta)
  {
    next unless $m && defined $m->{der};
    $dups++ if $seen{ _fp( $m->{der} ) }++;
  }
  return '' unless $dups;
  my $what = $dups == 1 ? 'a duplicate certificate'
                        : "$dups duplicate certificates";
  return page_banner( 'warn',
      '&#9888; This container holds ' . $what
    . ' &ndash; the same certificate appears more than once.' );
}

# Returns ( $ok, $reason ).
sub url_is_safe
{
    my $url = shift;
    return ( 0, 'empty URL' ) unless defined $url && length $url;
    require URI;
    my $u = eval { URI->new($url) };
    return ( 0, 'unparseable URL' ) unless $u && $u->can('scheme');
    my $scheme = lc( $u->scheme // '' );
    return ( 0, "scheme not allowed: $scheme" )
        unless $scheme eq 'http' || $scheme eq 'https';
    if ( $u->can('userinfo') && defined $u->userinfo && length $u->userinfo )
    {
        return ( 0, 'embedded credentials not allowed' );
    }
    my $host = $u->can('host') ? $u->host : '';
    return ( 0, 'no host' ) unless defined $host && length $host;
    $host =~ s/^\[//; $host =~ s/\]$//;     # strip IPv6 brackets
    $host =~ s/\.+$//;                       # F5: strip trailing dot(s) before the name checks
    my $lc = lc $host;
    my $local = _host_glob_match($host);            # named in LOCAL_NETWORK?
    return ( 0, 'internal host name' )
        if !$local
        && ( $lc eq 'localhost'
             || $lc =~ /\.(?:localhost|local|internal|intranet|corp|home)\z/ );
    if ( _looks_like_ip($host) )
    {
        # a private literal is allowed only if LOCAL_NETWORK covers it
        return ( 0, "blocked address: $host" )
            if _ip_is_blocked( $host, $local || _ip_in_local($host) );
        return ( 1, 'ok', [$host] );
    }
    my @ips = _resolve_ips($host);
    if (@ips)
    {
        my $allow = $local || host_is_local( $host, \@ips );
        for my $ip (@ips)
        {
            return ( 0, "resolves to blocked address: $ip" )
                if _ip_is_blocked( $ip, $allow );
        }
        # Every resolved address passed. Return them so the caller can PIN the
        # connection to a vetted IP (F1), closing the resolve-then-connect
        # (DNS-rebinding) window - the fetch must not re-resolve the name.
        return ( 1, 'ok', \@ips );
    }
    # Not locally resolvable. On the DIRECT route (no proxy) we cannot vet an
    # address, and a resolver that answers NXDOMAIN-then-loopback would slip past
    # a later re-resolve, so fail CLOSED (F5). Only when a proxy is configured do
    # we fail open - the proxy resolves the name and enforces its own egress.
    return ( 0, 'host does not resolve (direct egress cannot be vetted)', [] )
        unless proxy_active();
    return ( 1, 'ok (not locally resolvable; proxy resolves)', [] );
}

# Pin an http request to a vetted IP (F1). On the DIRECT path, rewrite the URL
# host to the IP url_is_safe validated and carry the original name in Host:, so
# the fetch cannot re-resolve to a different (blocked) address between the check
# and the connection. Returns ( $effective_url, $host_header | undef ). Only
# http is pinned - https would then fail certificate/SNI verification, and these
# transports (CRL, OCSP) are http in practice; via the proxy we do NOT pin (the
# proxy is the egress control and resolves the name itself).
sub _pin_request
{
    my ( $url, $ips, $route ) = @_;
    return ( $url, undef ) unless $route && $route eq 'direct';
    return ( $url, undef ) unless $ips && @$ips;
    require URI;
    my $u = eval { URI->new($url) } or return ( $url, undef );
    return ( $url, undef ) unless $u->can('scheme') && lc( $u->scheme // '' ) eq 'http';
    my $h = $u->can('host') ? ( $u->host // '' ) : '';
    ( my $bare = $h ) =~ s/^\[//; $bare =~ s/\]$//;
    return ( $url, undef ) if _looks_like_ip($bare);          # already an IP
    my $port = $u->can('port') ? $u->port : undef;            # default 80 for http
    my $hostport = ( defined $port && $port != 80 ) ? "$bare:$port" : $bare;
    my $ip  = $ips->[0];
    my $pu  = $u->clone;
    $pu->host( $ip =~ /:/ ? "[$ip]" : $ip );
    return ( $pu->as_string, $hostport );
}

# GET with a pre-validated URL and per-hop redirect validation. $ua must have
# max_redirect(0) set; we follow redirects manually, re-checking each target.
# $route ('direct'|'proxy') enables IP-pinning on the direct path (F1).
# Returns ( $response, $error_string ). On a blocked URL $response is undef.
sub safe_lwp_get
{
    my ( $ua, $url, $max_hops, $route ) = @_;
    $max_hops = 5 unless defined $max_hops;
    require URI;
    my $res;
    for ( 0 .. $max_hops )
    {
        my ( $ok, $why, $ips ) = url_is_safe($url);
        return ( undef, "blocked URL ($why)" ) unless $ok;
        my ( $eff, $hosthdr ) = _pin_request( $url, $ips, $route );
        $res = defined $hosthdr ? $ua->get( $eff, 'Host' => $hosthdr ) : $ua->get($eff);
        if ( $res && $res->is_redirect )
        {
            my $loc = $res->header('Location');
            last unless defined $loc && length $loc;
            $url = URI->new_abs( $loc, $url )->as_string;
            next;
        }
        return ( $res, undef );
    }
    return ( $res, 'too many redirects' );
}

# True when LWP could not get a server response at all (timeout, connection
# refused, no route, DNS) - i.e. a routing/reachability failure, NOT an HTTP
# status. LWP marks these with 'Client-Warning: Internal response'. An HTTP
# 404/403/500 FROM a server is a real answer and must never trigger a fallback.
sub _conn_failed
{
    my ($res) = @_;
    return 0 unless $res;
    return ( ( $res->header('Client-Warning') // '' ) eq 'Internal response' ) ? 1 : 0;
}

# safe_lwp_get with an automatic proxy<->direct fallback for revocation/AIA.
# Runs on the route the config picks (or an explicit per-request override, if the
# caller passes $no_proxy/$force - then NO fallback, the choice was deliberate).
# On a connection-level failure (not an HTTP status), with a proxy configured and
# the request budget not spent, it retries once via the OTHER route. safe_lwp_get
# re-runs url_is_safe on the retry, so a direct fallback still blocks loopback /
# private / reserved targets not covered by LOCAL_NETWORK (no new SSRF surface).
# The fallback result is kept only if it reached a server; otherwise the original
# (primary) failure - which is the more informative one - is returned.
sub safe_lwp_get_routed
{
    my ( $ua, $url, $max_hops, $host, $no_proxy, $force_proxy ) = @_;
    my $override = ( $no_proxy || $force_proxy );
    my $route = apply_proxy_to_ua( $ua, $host, $no_proxy, undef, $force_proxy );
    my ( $res, $err ) = safe_lwp_get( $ua, $url, $max_hops, $route );
    return ( $res, $err ) if $override;                       # deliberate choice: no fallback
    return ( $res, $err )
        unless proxy_active() && _conn_failed($res) && !_req_over_budget();
    # Flip the route: proxy -> direct, or direct -> proxy.
    my ( $np2, $fp2 ) = ( $route eq 'proxy' ) ? ( 1, 0 ) : ( 0, 1 );
    my $alt = apply_proxy_to_ua( $ua, $host, $np2, undef, $fp2 );
    return ( $res, $err ) if $alt eq $route;                  # route did not actually change
    my ( $res2, $err2 ) = safe_lwp_get( $ua, $url, $max_hops, $alt );
    return ( $res2, $err2 ) if $res2 && !_conn_failed($res2);  # fallback reached a server
    return ( $res, $err );                                     # else keep the primary failure
}

#------------------------------------------------------------------------------#
# Online certificate check: connect to a live host:port, capture the served    #
# chain with `openssl s_client -showcerts`, and decode it like a pasted chain. #
# Guarded by $ENABLE_ONLINE_CHECK. Internal (RFC1918) targets are allowed by a #
# per-request flag (default on). The proxy path uses a pure-Perl CONNECT tunnel#
# so OpenSSL < 1.1.0 (no s_client -proxy) still works.                         #
#------------------------------------------------------------------------------#

# Parse "host", "host:port" or "[v6]:port" -> ( $host, $port, $err ).
sub _split_host_port
{
  my ( $in, $default_port ) = @_;
  $in = '' unless defined $in;
  $in =~ s/^\s+|\s+$//g;
  return ( undef, undef, 'no host given' ) unless length $in;
  $in =~ s{^[a-z]+://}{}i;                      # tolerate a pasted scheme
  $in =~ s{/.*$}{};                             # and a trailing path
  my ( $host, $port );
  if ( $in =~ /^\[([^\]]+)\](?::(\d+))?$/ )     # [v6] or [v6]:port
  {
    $host = $1; $port = $2;
  }
  elsif ( $in =~ /^([^:]+):(\d+)$/ )            # host:port (v4 / name)
  {
    $host = $1; $port = $2;
  }
  else                                          # bare host / bare v6
  {
    $host = $in;
  }
  # F5: strip a trailing dot ("localhost." / "foo.") so a fully-qualified form
  # cannot bypass the local-name checks here, and is not forwarded to the proxy
  # verbatim as CONNECT. Done at the single parse point so every downstream user
  # (safety gate and the proxy CONNECT) sees the normalised host.
  $host =~ s/\.+$// if defined $host;
  $port = $default_port unless defined $port && length $port;
  return ( undef, undef, 'invalid host' ) unless defined $host && length $host && $host !~ /\s/;
  return ( undef, undef, 'invalid port' ) unless $port =~ /^\d+$/ && $port >= 1 && $port <= 65535;
  return ( $host, $port, undef );
}

# Host-safety gate for the online check. Returns ( $ok, $reason ). Through the
# proxy the proxy resolves and enforces egress, so we fail open there (as the
# CRL fetch does); for a direct connection we resolve and block by range.
# hostname of a URL (IPv6 brackets stripped), '' if unparseable.
sub _url_host
{
  my $url = shift;
  return '' unless defined $url && length $url;
  require URI;
  my $u = eval { URI->new($url) };
  my $h = ( $u && $u->can('host') ) ? ( $u->host // '' ) : '';
  $h =~ s/^\[//; $h =~ s/\]$//;
  return $h;
}

# Raw, untransformed response body or ( undef, reason ). We deliberately avoid
# decoded_content(): max_size() caps the on-the-wire bytes, but decoded_content
# would inflate a gzip/deflate "compression bomb" to its full size in memory
# before any post-hoc length check could fire. The DER bodies we fetch (CRL,
# CA cert via AIA, OCSP response) are never transfer-encoded, so a response that
# carries a Content-Encoding is malformed for our purposes and is refused rather
# than inflated. ->content returns exactly the (size-capped) bytes received.
sub _raw_http_body
{
  my $res = shift;
  my $enc = $res->header('Content-Encoding');
  return ( undef, 'content-encoding' ) if defined $enc && length $enc;
  return ( $res->content, undef );
}

# ( $proxy_host, $proxy_port ) from $PROXY, or () if not configured.
sub _proxy_parts
{
  return () unless defined $PROXY && length $PROXY;
  my $p = $PROXY;
  $p =~ s{^[a-z]+://}{}i;
  $p =~ s{/.*$}{};
  return ( $1, $2 ) if $p =~ /^(.+):(\d+)$/;
  return ( $p, 3128 );                          # bare host -> default proxy port
}

# Proxy-Authorization header line (with CRLF) when proxy credentials are set.
sub _proxy_auth_header
{
  return '' unless length $PROXY_USER;
  require MIME::Base64;
  my $tok = MIME::Base64::encode_base64( "$PROXY_USER:$PROXY_PASSWD", '' );
  return "Proxy-Authorization: Basic $tok\r\n";
}

# Fork a loopback forwarder that CONNECT-tunnels one TCP connection through the
# HTTP proxy to $thost:$tport. openssl s_client then connects to 127.0.0.1:<port>
# and is relayed to the target. Returns ( $lport, $fpid ) or ( undef, undef,
# $err ). Core modules only - no s_client -proxy (OpenSSL < 1.1.0 lacks it).
sub _connect_tunnel_fork
{
  my ( $thost, $tport, $phost, $pport, $timeout ) = @_;
  require IO::Socket::INET;
  require IO::Select;
  require POSIX;
  my $srv = IO::Socket::INET->new(
      LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1,
      Proto => 'tcp', ReuseAddr => 1 );
  return ( undef, undef, "cannot open local tunnel socket: $!" ) unless $srv;
  my $lport = $srv->sockport;

  my $fpid = fork();
  return ( undef, undef, "fork failed: $!" ) unless defined $fpid;
  if ( $fpid == 0 )
  {
    # forwarder child: accept openssl, CONNECT through the proxy, relay bytes.
    $SIG{ALRM} = sub { POSIX::_exit(0) };
    alarm( $timeout + 10 );
    my $cli = eval { $srv->timeout($timeout); $srv->accept() };
    close $srv;
    POSIX::_exit(0) unless $cli;
    my $up = IO::Socket::INET->new( PeerAddr => $phost, PeerPort => $pport,
                                    Proto => 'tcp', Timeout => $timeout );
    POSIX::_exit(0) unless $up;
    print $up "CONNECT $thost:$tport HTTP/1.1\r\n"
            . "Host: $thost:$tport\r\n"
            . _proxy_auth_header()
            . "Proxy-Connection: close\r\n\r\n";
    # read proxy response headers; require a 2xx
    my $ok = 0;
    {
      local $/ = "\n";
      while ( my $line = <$up> )
      {
        $ok = 1 if $line =~ m{^HTTP/\d(?:\.\d)?\s+2\d\d};
        last if $line eq "\r\n" || $line eq "\n";
      }
    }
    POSIX::_exit(0) unless $ok;
    binmode $cli; binmode $up;
    my $sel = IO::Select->new( $cli, $up );
    RELAY: while ( my @ready = $sel->can_read(30) )
    {
      for my $fh (@ready)
      {
        my $buf;
        my $n = sysread( $fh, $buf, 32768 );
        last RELAY if !defined $n || $n == 0;
        my $other = ( $fh == $cli ) ? $up : $cli;
        my $off = 0;
        while ( $off < length $buf )
        {
          my $w = syswrite( $other, $buf, length($buf) - $off, $off );
          last RELAY unless defined $w;
          $off += $w;
        }
      }
    }
    close $cli; close $up;
    POSIX::_exit(0);
  }
  close $srv;                                    # parent does not accept
  return ( $lport, $fpid );
}

# Run openssl s_client with a wall-clock timeout (it otherwise blocks on a dead
# host or a half-open TLS). Returns ( $stdout, $stderr, $rc, $timed_out ).
sub openssl_sclient
{
  my ( $args, $timeout, $env_extra ) = @_;
  return ( '', 'OpenSSL not available', -1, 0 ) unless $HAVE_OPENSSL;
  $timeout = 15 unless $timeout && $timeout > 0;
  my $cenv = _openssl_child_env();               # provider env for the openssl child
  # Per-call env override (the protocol/cipher enumeration passes a permissive
  # OPENSSL_CONF here so its probes - and ONLY its probes - run under a relaxed
  # policy; every other s_client call keeps the strict default config).
  if ( ref $env_extra eq 'HASH' ) { $cenv = { %$cenv, %$env_extra }; }
  require File::Temp; require POSIX;
  my $dir = conv_tmp_dir();
  my ( $ofh, $outf ) = File::Temp::tempfile( 'cvscXXXXXX', DIR => $dir, SUFFIX => '.out', UNLINK => 0 );
  my ( $efh, $errf ) = File::Temp::tempfile( 'cvscXXXXXX', DIR => $dir, SUFFIX => '.err', UNLINK => 0 );
  close $ofh; close $efh;
  my $pid = fork();
  if ( !defined $pid ) { unlink $outf, $errf; return ( '', "fork failed: $!", -1, 0 ); }
  if ( $pid == 0 )
  {
    open my $ci, '<', '/dev/null';
    open my $co, '>', $outf or POSIX::_exit(127);
    open my $ce, '>', $errf or POSIX::_exit(127);
    POSIX::dup2( fileno($ci), 0 );
    POSIX::dup2( fileno($co), 1 );
    POSIX::dup2( fileno($ce), 2 );
    $ENV{$_} = $cenv->{$_} for keys %$cenv;   # provider env, child only (3.x binary)
    { exec( $OPENSSL, @$args ) };
    POSIX::_exit(127);
  }
  my $deadline = time + $timeout;
  my ( $done, $timed_out ) = ( 0, 0 );
  while ( time < $deadline )
  {
    my $r = waitpid( $pid, POSIX::WNOHANG() );
    if ( $r == $pid ) { $done = 1; last; }
    select( undef, undef, undef, 0.2 );
  }
  my $rc;
  if ( !$done )
  {
    $timed_out = 1;
    kill 'TERM', $pid;
    select( undef, undef, undef, 0.5 );
    if ( waitpid( $pid, POSIX::WNOHANG() ) != $pid ) { kill 'KILL', $pid; waitpid( $pid, 0 ); }
    $rc = -1;
  }
  else { $rc = $? >> 8; }
  my ( $out, $e ) = ( '', '' );
  if ( open my $r, '<:raw', $outf ) { local $/; my $d = <$r>; close $r; $out = $d if defined $d; }
  if ( open my $r, '<',     $errf ) { local $/; my $d = <$r>; close $r; $e   = $d if defined $d; }
  unlink $outf, $errf;
  return ( $out, $e, $rc, $timed_out );
}

# Extract the served certificate chain (DER list) from s_client output,
# de-duplicated by fingerprint and kept in first-seen order. With -trace,
# openssl prints every certificate TWICE - once in the -showcerts chain and
# again when the handshake dump pretty-prints the Certificate message as PEM -
# so a plain scrape doubles every cert and inflates "Certificates served" (a
# 3-cert chain scraped as 6). The server sent each certificate once; return it
# once. De-duping here also keeps the chain diagram's input clean.
sub _scrape_cert_ders
{
  my $text = shift;
  my ( @ders, %seen );
  while ( $text =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/sg )
  {
    my $d = cert_der_from_pem($1);
    next unless defined $d && length $d;
    next if $seen{ _fp($d) }++;
    push @ders, $d;
  }
  return @ders;
}

# Fetch and return the served certificate chain (DER list) from $host:$port.
# Returns ( \@ders, $err, \%info ). $starttls is '' or smtp/imap/pop3/ftp.
sub online_fetch_chain
{
  my ( $host, $port, $starttls, $no_proxy, $timeout, $want_trace, $force_proxy ) = @_;
  $timeout = $ONLINE_TIMEOUT unless $timeout;
  return ( undef, 'OpenSSL not available', {} ) unless $HAVE_OPENSSL;

  my ( $connect_host, $connect_port ) = ( $host, $port );
  my ( $fpid, %info );
  $info{host} = $host; $info{port} = $port;
  $info{starttls} = $starttls || '';

  # Resolve once (literal IPs pass through), then let LOCAL_NETWORK decide the
  # route. @ips also drives the direct-path SSRF check and the rebinding guard.
  my @ips = _looks_like_ip($host) ? ($host) : _resolve_ips($host);
  my ( $route, $phost, $pport ) = route_for_host( $host, $no_proxy, \@ips, $force_proxy );
  my $via_proxy = ( $route eq 'proxy' ) ? 1 : 0;
  $info{via_proxy} = $via_proxy ? "$phost:$pport" : '';
  $info{route}     = $via_proxy ? 'proxy' : 'direct';

  # F5: vet the target address on BOTH routes. The proxy path previously sent
  # CONNECT to the raw host:port with no check, so a literal internal/metadata
  # address (127.0.0.1, 169.254.169.254, 10.x) could be reached through the
  # proxy. A literal is checked directly; a resolvable name by its addresses
  # (unless LOCAL_NETWORK covers it). A name we cannot resolve on the direct
  # route is refused below; on the proxy route the proxy enforces its own egress.
  {
    my $local = host_is_local( $host, \@ips );
    if ( _looks_like_ip($host) )
    {
      return ( undef, "target address not allowed: $host", \%info )
          if _ip_is_blocked( $host, $local || _ip_in_local($host) );
    }
    else
    {
      for my $ip (@ips)
      {
        return ( undef, "target address not allowed: $ip"
                   . ( $local ? '' : ' (not in LOCAL_NETWORK)' ), \%info )
            if _ip_is_blocked( $ip, $local );
      }
    }
  }

  if ($via_proxy)
  {
    return ( undef, 'no proxy configured', \%info ) unless defined $phost;
    my ( $lport, $pid, $terr ) = _connect_tunnel_fork( $host, $port, $phost, $pport, $timeout );
    return ( undef, "proxy tunnel failed: $terr", \%info ) unless defined $lport;
    $fpid = $pid;
    ( $connect_host, $connect_port ) = ( '127.0.0.1', $lport );
  }
  else
  {
    # Direct connection: require a resolved address, then pin to a vetted IP (F1)
    # - connect by address, not name, so s_client cannot re-resolve to a
    # different (blocked) host between the check above and the TLS connection.
    # SNI/hostname-match still use the original name.
    return ( undef, "cannot resolve host: $host", \%info ) unless @ips;
    $connect_host = $ips[0];
  }

  my $connect = ( $connect_host =~ /:/ )              # bracket an IPv6 literal
              ? "[$connect_host]:$connect_port" : "$connect_host:$connect_port";
  my @args = ( 's_client', '-connect', $connect, '-showcerts', '-status' );
  push @args, ( '-servername', $host ) unless _looks_like_ip($host);   # SNI (not for IPs)
  # Advertise ALPN so the "ALPN" row reflects a real negotiation. s_client sends
  # no ALPN by default, which would make every server look like it supports
  # none. Harmless to protocols that do not use ALPN (they simply select none).
  push @args, ( '-alpn', 'h2,http/1.1' ) unless $starttls;
  push @args, ( '-starttls', $starttls ) if $starttls;
  # Optional: dump the handshake so the client's offered groups / signature
  # algorithms can be shown. Gated on the tracer being compiled in - passing
  # -trace to an openssl without enable-ssl-trace aborts the whole command.
  my $traced = ( $want_trace && openssl_has_trace() ) ? 1 : 0;
  push @args, '-trace' if $traced;

  my ( $out, $e, $rc, $to ) = openssl_sclient( \@args, $timeout );

  if ( defined $fpid ) { kill 'TERM', $fpid; waitpid( $fpid, 0 ); }   # reap the forwarder

  my $both = "$out\n$e";
  my @ders = _scrape_cert_ders($both);
  if ( !@ders )
  {
    return ( undef, 'connection timed out', \%info ) if $to;
    my $msg = _sclient_err($both);
    return ( undef, $msg, \%info );
  }
  $info{served} = scalar @ders;

  # Negotiated TLS version / cipher and OCSP-stapling status, parsed from the
  # same s_client output (data that was previously discarded).
  my $sess = _parse_sclient_session($both);
  $info{$_} = $sess->{$_} for grep { defined $sess->{$_} } keys %$sess;

  # Offered algorithm lists from the handshake trace, when requested and available.
  if ($traced)
  {
    my $tr = _parse_sclient_trace($both);
    $info{$_} = $tr->{$_} for grep { defined $tr->{$_} } keys %$tr;
    # KEM / PQC-hybrid groups (X25519MLKEM768, ...) print no "Server Temp Key:"
    # summary line, so the session parse leaves tls_group empty. Fall back to the
    # group the server selected in its ServerHello key_share.
    if ( !length( $info{tls_group} // '' ) && length( $tr->{group_selected} // '' ) )
    {
      $info{tls_group} = $tr->{group_selected};
    }
    $info{traced} = 1;
  }

  return ( \@ders, undef, \%info );
}

# Short, safe message from s_client output when no certificate came back.
sub _sclient_err
{
  my $t = shift; $t = '' unless defined $t;
  ( my $f = $t ) =~ s/\s+/ /g; $f =~ s/^\s+|\s+$//g;
  return 'connection refused'                 if $f =~ /connect:errno|Connection refused/i;
  return 'could not resolve the host'         if $f =~ /getaddrinfo|Name or service not known|nodename nor servname/i;
  return 'no route / network unreachable'     if $f =~ /No route to host|Network is unreachable/i;
  # A fatal "handshake failure" alert (40) or "no shared cipher" means the two
  # ends agreed the port speaks TLS but share no protocol, cipher, or key-
  # exchange group - e.g. the client offering only X25519MLKEM768 to a server
  # that lacks it. Distinct from "wrong version number", which usually means the
  # port is not TLS at all.
  return 'TLS handshake failed - the server shares no supported protocol, cipher, or key-exchange group with this client'
                                              if $f =~ /handshake failure|SSL alert number 40|no shared cipher|no cipher(?:s)? available|sslv3 alert handshake failure/i;
  return 'TLS handshake failed (the port may not speak TLS, or needs StartTLS)'
                                              if $f =~ /wrong version number|unknown protocol|ssl handshake|alert/i;
  return 'proxy refused the CONNECT tunnel'   if $f =~ /CONNECT|407|Forbidden/i;
  return 'no certificate was served';
}

# Parse the negotiated TLS parameters and the OCSP-stapling result out of
# s_client (-status) output. Returns a hashref with any of: tls_version,
# tls_cipher, staple ('none' | 'good' | 'revoked' | 'unknown' | 'present').
# The SSL-Session "Protocol:" / "Cipher:" lines are authoritative; a null
# cipher (0000 / (NONE)) means the handshake produced no usable session.
sub _parse_sclient_session
{
  my $t = shift;
  $t = '' unless defined $t;
  my %o;
  if ( $t =~ /^\s*Protocol\s*:\s*(\S.*?)\s*$/m ) { $o{tls_version} = $1; }
  # Cipher: the SSL-Session "Cipher : NAME" line is authoritative, but when that
  # block is absent (e.g. a -trace capture) openssl still prints the short
  # "... Cipher is NAME" summary line - accept that as a fallback.
  if ( $t =~ /^\s*Cipher\s*:\s*(\S+)/m )
  {
    my $c = $1;
    $o{tls_cipher} = $c unless $c =~ /^(?:0000|\(NONE\)|NONE|\(NULL\))$/i;
  }
  elsif ( $t =~ /\bCipher is\s+(\S+)/ )
  {
    my $c = $1;
    $o{tls_cipher} = $c unless $c =~ /^(?:0000|\(NONE\)|NONE|\(NULL\))$/i;
  }
  # Key-exchange group / ephemeral key: "X25519, 253 bits", "DH, 2048 bits",
  # "ECDH, P-256, 256 bits". This carries the group and its strength (TLS 1.2
  # DHE/ECDHE and TLS 1.3) and is what gives forward secrecy - not visible in
  # the cipher name on TLS 1.3. OpenSSL labels this line "Peer Temp Key" on 3.x
  # and "Server Temp Key" on older builds; accept both. Newer OpenSSL also
  # prints "Negotiated TLS1.3 group:"; the Temp Key line is richer, so prefer it.
  if    ( $t =~ /^\s*(?:Server|Peer) Temp Key:\s*(.+?)\s*$/m ) { $o{tls_group} = $1; }
  elsif ( $t =~ /^\s*Negotiated TLS1\.3 group:\s*(\S+)/m )     { $o{tls_group} = $1; }
  # A failed handshake leaves placeholder values ("<NULL>", "(NONE)") - never
  # show those as a real key exchange.
  delete $o{tls_group}
      if defined $o{tls_group} && $o{tls_group} =~ /^(?:<NULL>|\(NONE\)|\(NULL\)|NONE|NULL)$/i;
  # Signature algorithm the server actually used in the handshake
  # (CertificateVerify) - distinct from the certificate's own signature
  # algorithm shown per-cert. "Peer signature type: RSA-PSS".
  if ( $t =~ /^\s*Peer signature type:\s*(\S.*?)\s*$/m )    { $o{peer_sig} = $1; }
  # ALPN protocol negotiated (e.g. h2, http/1.1), or none.
  if    ( $t =~ /^\s*ALPN protocol:\s*(\S+)/m ) { $o{alpn} = $1; }
  elsif ( $t =~ /No ALPN negotiated/ )          { $o{alpn} = 'none'; }
  # TLS hygiene flags from the summary: RFC 5746 secure renegotiation, and (TLS
  # 1.2 only) RFC 7627 extended master secret. TLS 1.3 always has EMS-equivalent
  # security and prints no such line, so absence there is not a finding.
  if    ( $t =~ /Secure Renegotiation IS NOT supported/ ) { $o{secure_reneg} = 'not supported'; }
  elsif ( $t =~ /Secure Renegotiation IS supported/ )     { $o{secure_reneg} = 'supported'; }
  if ( $t =~ /Extended master secret:\s*(yes|no)/i )      { $o{ems} = lc $1; }
  # TLS-level compression. Must be NONE - TLS compression is the CRIME attack
  # vector - so anything else is worth flagging.
  if ( $t =~ /^\s*Compression:\s*(\S+)/m )                 { $o{compression} = $1; }
  if ( $t =~ /OCSP response:\s*no response sent/i ) { $o{staple} = 'none'; }
  elsif ( $t =~ /OCSP Response Status:\s*successful/i )
  {
    my ($cs) = $t =~ /Cert Status:\s*(\w+)/i;
    $o{staple} = defined $cs ? lc($cs) : 'present';
  }
  elsif ( $t =~ /OCSP Response Status:/i ) { $o{staple} = 'present'; }
  return \%o;
}

# Parse `s_client -trace` output for the algorithm lists the CLIENT advertised in
# its ClientHello: the supported_groups and signature_algorithms extensions. The
# server picks from these, so they frame the negotiation (and the selected group
# / signature, parsed separately above, must appear in them). Scoped to the first
# ClientHello so a later CertificateRequest's own signature_algorithms (mutual
# TLS) is not mistaken for the client's. Returns { groups_offered => [...],
# sigalgs_offered => [...] } with only the lists actually found. The names are
# openssl's own labels (e.g. ecdh_x25519, rsa_pss_rsae_sha256); the trailing
# "(NN)"/"(0xNNNN)" code is dropped.
sub _parse_sclient_trace
{
  my $t = shift;
  return {} unless defined $t && length $t;

  # Isolate the first ClientHello block: from "ClientHello, Length=" to the next
  # handshake message header (ServerHello/HelloRetryRequest/...). A lazy regex
  # collapses here, so locate the boundaries by position.
  my $ch;
  if ( $t =~ /ClientHello,\s*Length=/g )
  {
    my $rest = substr( $t, pos($t) );
    if ( $rest =~ /^\s*(?:ServerHello|HelloRetryRequest|EncryptedExtensions|Certificate|CertificateRequest)[,\s]/m )
    {
      $ch = substr( $rest, 0, $-[0] );
    }
    else { $ch = $rest; }
  }
  return {} unless defined $ch && length $ch;

  my %o;
  for my $ext ( [ 'supported_groups',     'groups_offered'  ],
                [ 'signature_algorithms',  'sigalgs_offered' ] )
  {
    my ( $name, $key ) = @$ext;
    # the extension header, then its indented value lines until the next
    # "extension_type=" or the end of the ClientHello block. Non-value lines in
    # the captured body are ignored by the per-line filter below.
    next unless $ch =~ /extension_type=\Q$name\E\(\d+\),[^\n]*\n(.*?)(?=^\s*extension_type=|\z)/ms;
    my $body = $1;
    my @vals;
    for my $ln ( split /\n/, $body )
    {
      # value lines look like "  ecdh_x25519 (29)", "  rsa_pss_rsae_sha256
      # (0x0804)", or "  secp256r1 (P-256) (23)" - a name, an optional
      # parenthetical alias, then the wire code. Capture everything up to that
      # trailing code so the aliased groups are not dropped.
      push @vals, $1 if $ln =~ /^\s+(\S.*?)\s*\((?:0x[0-9A-Fa-f]+|\d+)\)\s*$/;
    }
    $o{$key} = \@vals if @vals;
  }

  # Offered TLS versions: the ClientHello supported_versions extension. Its value
  # labels contain a space ("TLS 1.3 (772)"), so they need their own pattern
  # rather than the no-space one used for the groups/sigalgs lists above.
  if ( $ch =~ /extension_type=supported_versions\(\d+\),[^\n]*\n(.*?)(?=^\s*extension_type=|\z)/ms )
  {
    my $body = $1;
    my @v;
    for my $ln ( split /\n/, $body )
    {
      push @v, $1 if $ln =~ /^\s+((?:TLS|SSL)[ v]*\d+(?:\.\d+)?)\s*\(\d+\)\s*$/;
    }
    $o{versions_offered} = \@v if @v;
  }

  # Server-selected group: the NamedGroup in the ServerHello key_share. This is
  # the only place the chosen group appears for KEM / PQC-hybrid groups (e.g.
  # X25519MLKEM768), which print no "Server Temp Key:" summary line. Use the LAST
  # ServerHello (a HelloRetryRequest is also a ServerHello; the real one follows
  # it) and bound the block so a later message's key_share is not picked up.
  my $sh_pos = -1;
  while ( $t =~ /ServerHello,\s*Length=/g ) { $sh_pos = pos($t); }
  if ( $sh_pos >= 0 )
  {
    my $sh = substr( $t, $sh_pos );
    if ( $sh =~ /^\s*(?:EncryptedExtensions|Certificate|CertificateRequest|CertificateVerify|Finished|NewSessionTicket)[,\s]/m )
    {
      $sh = substr( $sh, 0, $-[0] );
    }
    if ( $sh =~ /key_share\(51\).*?NamedGroup:\s*([A-Za-z][\w+.-]*)/s )
    {
      $o{group_selected} = $1;
    }
    # Negotiated cipher suite with its IANA name and code, e.g.
    # "cipher_suite {0x00, 0x9F} TLS_DHE_RSA_WITH_AES_256_GCM_SHA384". The
    # SSL-Session summary only gives openssl's short name (DHE-RSA-AES256-...),
    # so this adds the canonical name and the wire code.
    if ( $sh =~ /cipher_suite\s*\{0x([0-9A-Fa-f]{2}),\s*0x([0-9A-Fa-f]{2})\}\s*(\S+)/ )
    {
      $o{cipher_code} = '0x' . uc("$1$2");
      $o{cipher_iana} = $3;
    }
  }

  return \%o;
}

#------------------------------------------------------------------------------#
# TLS protocol / cipher ENUMERATION for the online check (opt-in).             #
#                                                                              #
# For each TLS version the configured openssl can speak, attempt a handshake   #
# to discover whether the server accepts it, then enumerate the cipher suites  #
# it will negotiate under that version (the "elimination" method: offer a      #
# broad list, record the suite the server picks, exclude it, repeat until no   #
# handshake succeeds). This is an INVENTORY, not a security assessment - no     #
# suite is graded, marked weak, or tested for any vulnerability. It is opt-in   #
# because it opens one connection per protocol plus one per cipher found.      #
#------------------------------------------------------------------------------#

# The TLS 1.3 suites are a fixed, named set (offered via -ciphersuites); the
# <=1.2 suites are enumerated from a broad -cipher list.
our @TLS13_SUITES = qw(
  TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256
  TLS_AES_128_GCM_SHA256 TLS_AES_128_CCM_SHA256 TLS_AES_128_CCM_8_SHA256 );

# Protocol probe order (newest first): internal id, display label, s_client flag.
our @TLS_ENUM_PROTOS = (
  [ 'tls1_3', 'TLS 1.3', '-tls1_3' ],
  [ 'tls1_2', 'TLS 1.2', '-tls1_2' ],
  [ 'tls1_1', 'TLS 1.1', '-tls1_1' ],
  [ 'tls1',   'TLS 1.0', '-tls1'   ],
  [ 'ssl3',   'SSLv3',   '-ssl3'   ],
);

our $TLS_ENUM_MAX_CIPHERS = 48;     # per-protocol safety cap on the probe loop

# Vet the target once (same SSRF checks as online_fetch_chain) and return a
# connection context, or ( undef, $err ). The context carries either a pinned
# IP (direct) or the proxy coordinates (a fresh tunnel is opened per probe).
sub _tls_enum_vet
{
  my ( $host, $port, $no_proxy, $force_proxy ) = @_;
  my @ips = _looks_like_ip($host) ? ($host) : _resolve_ips($host);
  my ( $route, $phost, $pport ) = route_for_host( $host, $no_proxy, \@ips, $force_proxy );
  my $local = host_is_local( $host, \@ips );
  if ( _looks_like_ip($host) )
  {
    return ( undef, "target address not allowed: $host" )
        if _ip_is_blocked( $host, $local || _ip_in_local($host) );
  }
  else
  {
    for my $ip (@ips)
    {
      return ( undef, "target address not allowed: $ip"
                 . ( $local ? '' : ' (not in LOCAL_NETWORK)' ) )
          if _ip_is_blocked( $ip, $local );
    }
  }
  if ( $route eq 'proxy' )
  {
    return ( undef, 'no proxy configured' ) unless defined $phost;
    return ( { route => 'proxy', host => $host, port => $port,
               phost => $phost, pport => $pport }, undef );
  }
  return ( undef, "cannot resolve host: $host" ) unless @ips;
  return ( { route => 'direct', host => $host, port => $port, ip => $ips[0] }, undef );
}

# The relaxed-policy environment for the probe children: a permissive
# OPENSSL_CONF ($TLS_ENUM_OPENSSL_CONF) applied via the openssl child env, so a
# stock openssl.cnf (MinProtocol=TLSv1.2 / SECLEVEL=2) does not mask legacy
# protocols the build supports. Returns a hashref or undef (nothing to override).
# Only the enumeration probes use this; every other openssl call is untouched.
sub _tls_enum_env
{
  return undef unless defined $TLS_ENUM_OPENSSL_CONF && length $TLS_ENUM_OPENSSL_CONF;
  return undef unless -r $TLS_ENUM_OPENSSL_CONF;
  return { OPENSSL_CONF => $TLS_ENUM_OPENSSL_CONF };
}

# The cipher string for a <=1.2 probe: a broad list at SECLEVEL 0 so the policy
# floor does not drop TLS 1.0/1.1 suites the build can still negotiate. This
# alone unlocks TLS 1.0/1.1 on most modern builds even with no OPENSSL_CONF.
sub _tls_enum_cipher_spec
{
  my $exclude = shift;
  $exclude = '' unless defined $exclude;
  return 'ALL:COMPLEMENTOFALL' . $exclude . ':@SECLEVEL=0';
}

# Is this protocol METHOD compiled into the binary? Tests the library, not a
# handshake or the runtime policy: `openssl ciphers -<id>` exits 0 only when the
# method exists, regardless of MinProtocol / SECLEVEL. Purely local (no network).
# Cached per openssl binary (a build capability never changes within a process),
# so an enumeration run shells out at most once per protocol id - and, under
# mod_perl, once per id for the life of the worker.
sub _tls_proto_compiled
{
  my $id  = shift;
  my $bin = $OPENSSL // '';
  if ( !defined $_TLS_PROTO_FOR || $_TLS_PROTO_FOR ne $bin )
  {
    %_TLS_PROTO_COMPILED = ();                      # binary changed: drop the cache
    $_TLS_PROTO_FOR = $bin;
  }
  return $_TLS_PROTO_COMPILED{$id} if exists $_TLS_PROTO_COMPILED{$id};
  my ( $out, $e, $rc ) = openssl_capture( [ 'ciphers', '-' . $id ] );
  return $_TLS_PROTO_COMPILED{$id} = ( defined $rc && $rc == 0 ) ? 1 : 0;
}

# Run one s_client handshake probe with the given extra args. Returns
# ( \%session, $stderr, $rc ) where %session is _parse_sclient_session output
# ( tls_version / tls_cipher present only on a successful handshake ).
sub _tls_enum_probe
{
  my ( $ctx, $starttls, $extra, $timeout ) = @_;
  my ( $connect, $fpid );
  if ( $ctx->{route} eq 'proxy' )
  {
    my ( $lport, $pid, $terr ) =
        _connect_tunnel_fork( $ctx->{host}, $ctx->{port}, $ctx->{phost}, $ctx->{pport}, $timeout );
    return ( {}, "tunnel failed: $terr", -1 ) unless defined $lport;
    $fpid = $pid;
    $connect = "127.0.0.1:$lport";
  }
  else
  {
    my $ip = $ctx->{ip};
    $connect = ( $ip =~ /:/ ) ? "[$ip]:$ctx->{port}" : "$ip:$ctx->{port}";
  }
  my @args = ( 's_client', '-connect', $connect );
  push @args, ( '-servername', $ctx->{host} ) unless _looks_like_ip( $ctx->{host} );
  push @args, ( '-starttls', $starttls ) if $starttls;
  push @args, @$extra;
  my ( $out, $e, $rc, $to ) = openssl_sclient( \@args, $timeout, _tls_enum_env() );
  waitpid( $fpid, 0 ) if $fpid;
  return ( _parse_sclient_session($out), ( defined $e ? $e : '' ), $rc );
}

# Enumerate the ciphers a server accepts under one <=1.2 protocol flag.
sub _tls_enum_ciphers_legacy
{
  my ( $ctx, $starttls, $flag, $timeout ) = @_;
  my ( @found, %seen, $exclude );
  $exclude = '';
  for ( 1 .. $TLS_ENUM_MAX_CIPHERS )
  {
    last if _req_over_budget();                 # S4: request wall-clock budget
    my ( $s, $e, $rc ) = _tls_enum_probe(
        $ctx, $starttls, [ $flag, '-cipher', _tls_enum_cipher_spec($exclude) ], $timeout );
    my $c = $s->{tls_cipher};
    last unless defined $c && length $c;
    last if $seen{$c}++;                       # defensive: no progress
    push @found, $c;
    $exclude .= ':!' . $c;                      # openssl short name excludes the suite
  }
  return \@found;
}

# Enumerate which fixed TLS 1.3 suites a server accepts.
sub _tls_enum_ciphers_13
{
  my ( $ctx, $starttls, $timeout ) = @_;
  my @found;
  for my $suite (@TLS13_SUITES)
  {
    last if _req_over_budget();                 # S4: request wall-clock budget
    my ( $s, $e, $rc ) =
        _tls_enum_probe( $ctx, $starttls, [ '-tls1_3', '-ciphersuites', $suite ], $timeout );
    push @found, $suite if defined $s->{tls_cipher} && length $s->{tls_cipher};
  }
  return \@found;
}

# Top-level: enumerate every protocol + its ciphers. Returns ( \@rows, $err ).
# Each row: { id, label, status, ciphers=>[...] } with status one of
# 'accepted' (and ciphers listed), 'refused' (compiled in, but the server
# declined that version), or 'unavailable' (the method is not compiled into this
# OpenSSL build). Whether the build can speak a version is decided by a local
# `openssl ciphers -<id>` probe (not a handshake), so a runtime policy floor is
# never mistaken for a missing method; the handshakes then run under the relaxed
# enumeration policy so a compiled-in legacy version is actually reachable.
# Build the ordered rows for the online check's "Server" box, as a model shared
# by the HTML renderer (server_box_html) and the PDF report, so the two never
# disagree. Each row is [ label, value, state, mono ]:
#   state - '' | 'warn' | 'bad'  (HTML v-warn span; PDF cell colour)
#   mono  - 1 when the HTML value is a <span class="v-mono"> (TLS flags)
sub server_report_rows
{
  my ( $info, %o ) = @_;   # host, port, starttls, ders, fetch_time
  my @r;
  push @r, [ 'Target', "$o{host}:$o{port}" ];
  push @r, [ 'StartTLS', $o{starttls} ] if length( $o{starttls} // '' );
  push @r, [ 'Connection',
            $info->{via_proxy} ? "via proxy ($info->{via_proxy})" : 'direct' ];
  push @r, [ 'TLS protocol', $info->{tls_version} ] if length( $info->{tls_version} // '' );
  if ( length( $info->{tls_cipher} // '' ) )
  {
    my $cdisp = $info->{tls_cipher};
    if ( length( $info->{cipher_code} // '' ) )
    {
      $cdisp .= ( length( $info->{cipher_iana} // '' )
                  && $info->{cipher_iana} ne $info->{tls_cipher} )
              ? " ($info->{cipher_code}, $info->{cipher_iana})"
              : " ($info->{cipher_code})";
    }
    push @r, [ 'Cipher', $cdisp ];
  }
  push @r, [ 'Key exchange', $info->{tls_group} ]        if length( $info->{tls_group} // '' );
  push @r, [ 'Handshake signature', $info->{peer_sig} ]  if length( $info->{peer_sig} // '' );
  push @r, [ 'ALPN', ( $info->{alpn} eq 'none' ? 'none negotiated' : $info->{alpn} ) ]
      if length( $info->{alpn} // '' );
  push @r, [ 'Groups offered (client)', join( ', ', @{ $info->{groups_offered} } ) ]
      if $info->{groups_offered} && @{ $info->{groups_offered} };
  push @r, [ 'Signature algorithms offered (client)', join( ', ', @{ $info->{sigalgs_offered} } ) ]
      if $info->{sigalgs_offered} && @{ $info->{sigalgs_offered} };
  push @r, [ 'TLS versions offered (client)', join( ', ', @{ $info->{versions_offered} } ) ]
      if $info->{versions_offered} && @{ $info->{versions_offered} };
  push @r, [ 'Certificates served', $info->{served} ];
  if ( length( $info->{secure_reneg} // '' ) )
  {
    my $bad = $info->{secure_reneg} eq 'not supported';
    push @r, [ 'Secure renegotiation', $info->{secure_reneg}, ( $bad ? 'warn' : '' ), 1 ];
  }
  if ( length( $info->{ems} // '' ) )
  {
    my $no = $info->{ems} eq 'no';
    push @r, [ 'Extended master secret', ( $no ? 'no' : 'yes' ), ( $no ? 'warn' : '' ), 1 ];
  }
  if ( length( $info->{compression} // '' ) )
  {
    my $none = uc( $info->{compression} ) eq 'NONE';
    push @r, [ 'Compression', ( $none ? 'none' : $info->{compression} ), ( $none ? '' : 'warn' ), 1 ];
  }
  if ( defined $info->{staple} )
  {
    my %lab = ( none => 'not stapled', good => 'stapled (status: good)',
                revoked => 'stapled (status: REVOKED)', unknown => 'stapled (status: unknown)',
                present => 'stapled' );
    push @r, [ 'OCSP stapling', $lab{ $info->{staple} } || 'stapled',
               ( $info->{staple} eq 'revoked' ? 'bad' : '' ) ];
    my $ders = $o{ders};
    if ( $info->{staple} eq 'none' && $ders && @$ders && _must_staple( $ders->[0] ) )
    {
      push @r, [ 'Must-staple',
                 'set, but the server stapled no OCSP response '
               . "\x{2013} enforcing clients will fail the connection", 'warn' ];
    }
  }
  push @r, [ 'Handshake + fetch', _fmt_secs( $o{fetch_time} ) ]
      if $o{fetch_time} && $o{fetch_time} > 0;
  return @r;
}

# Render the "Server" box from server_report_rows(). A row with mono or a state
# is wrapped in a styled <span>; a plain row uses row_text (as the box always
# did). OCSP-stapling "REVOKED" keeps its plain text (state is for the PDF only).
sub server_box_html
{
  my ($rows) = @_;
  my $out = qq{<div class="tool-section">\n<h2 class="tool-section-title">Server</h2>\n}
          . qq{<table class="kv">\n};
  for my $r (@$rows)
  {
    my ( $label, $val, $state, $mono ) = @$r;
    $state = '' unless defined $state;
    if ( $mono || $state eq 'warn' )
    {
      my @cls;
      push @cls, 'v-mono' if $mono;
      push @cls, 'v-warn' if $state eq 'warn';
      $out .= row( $label, qq{<span class="} . join( ' ', @cls ) . qq{">} . esc($val) . qq{</span>} );
    }
    else
    {
      $out .= row_text( $label, $val );
    }
  }
  $out .= "</table>\n</div>\n";
  return $out;
}

sub tls_enumerate
{
  my ( $host, $port, $starttls, $no_proxy, $timeout, $force_proxy ) = @_;
  return ( undef, 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  $timeout = 8 unless $timeout && $timeout > 0;
  $timeout = 12 if $timeout > 12;              # keep each probe snappy

  my ( $ctx, $verr ) = _tls_enum_vet( $host, $port, $no_proxy, $force_proxy );
  return ( undef, $verr ) unless $ctx;

  my @rows;
  for my $p (@TLS_ENUM_PROTOS)
  {
    last if _req_over_budget();                 # S4: request wall-clock budget
    my ( $id, $label, $flag ) = @$p;

    # Build capability first (local, no network): a method the binary was not
    # compiled with can never be offered, whatever the server or policy says.
    if ( !_tls_proto_compiled($id) )
    {
      push @rows, { id => $id, label => $label, status => 'unavailable', ciphers => [] };
      next;
    }

    if ( $id eq 'tls1_3' )
    {
      my ( $s ) = _tls_enum_probe( $ctx, $starttls, ['-tls1_3'], $timeout );
      if ( !( defined $s->{tls_cipher} && length $s->{tls_cipher} ) )
      {
        push @rows, { id => $id, label => $label, status => 'refused', ciphers => [] };
        next;
      }
      my $cs = _tls_enum_ciphers_13( $ctx, $starttls, $timeout );
      push @rows, { id => $id, label => $label, status => 'accepted', ciphers => $cs };
      next;
    }

    # <=1.2: enumerate by elimination under the relaxed policy.
    my $cs = _tls_enum_ciphers_legacy( $ctx, $starttls, $flag, $timeout );
    if ( !@$cs )
    {
      push @rows, { id => $id, label => $label, status => 'refused', ciphers => [] };
      next;
    }
    push @rows, { id => $id, label => $label, status => 'accepted', ciphers => $cs };
  }
  return ( \@rows, undef );
}

# Render the enumeration rows as a results section.
sub tls_enum_section
{
  my ( $rows, $elapsed, $rate ) = @_;
  return '' unless $rows && @$rows;
  my $pol = $rate ? _cipher_policy() : undef;
  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title">Supported protocols &amp; ciphers</h2>\n}
          . qq{<p class="rev-detail">Every TLS version the local OpenSSL was built }
          . qq{with was offered to the server under a relaxed probe policy; for each }
          . qq{one the server accepted, the cipher suites it will negotiate are }
          . qq{listed by OpenSSL name, in the order they were negotiated (the }
          . qq{server's own preference order when it enforces one, otherwise the }
          . qq{probe's offer order). A version }
          . qq{marked <em>not compiled</em> is absent from this OpenSSL build, as }
          . qq{opposed to one the server declines. }
          . ( $pol
              ? qq{Each suite is rated against the Mozilla Server-Side TLS }
                . qq{profiles (display only).}
              : qq{This is an inventory only - no suite is rated or flagged.} )
          . qq{</p>\n};
  $out .= _cipher_rating_summary( $rows, $pol ) if $pol;
  $out .= qq{<table class="kv tls-enum">\n};
  for my $r (@$rows)
  {
    my $label = esc( $r->{label} );
    if ( $r->{status} eq 'accepted' )
    {
      my @c = @{ $r->{ciphers} || [] };
      my $v = @c
          ? qq{<span class="st-success">accepted</span><div class="tls-enum-ciphers">}
            . join( '', map {
                my $cell = qq{<span class="v-mono tls-cipher">} . esc($_) . qq{</span>};
                if ( $pol )
                {
                  my $rt = _rate_suite( $_, $pol );
                  $cell .= _suite_badge( $rt->{verdict} );
                  $cell .= qq{<span class="cr-reason">} . esc( $rt->{reason} ) . qq{</span>}
                      if length $rt->{reason};
                }
                qq{<span class="cr-row">$cell</span>};
              } @c )
            . qq{</div>}
          : qq{<span class="st-success">accepted</span> &ndash; no cipher could be enumerated};
      $out .= "<tr><th>$label</th><td>$v</td></tr>\n";
    }
    elsif ( $r->{status} eq 'refused' )
    {
      $out .= "<tr><th>$label</th><td><span class=\"rev-unknown\">not offered by the server</span></td></tr>\n";
    }
    else   # unavailable: the method is not compiled into this OpenSSL build
    {
      $out .= "<tr><th>$label</th><td><span class=\"rev-unknown\">not compiled into this OpenSSL build</span></td></tr>\n";
    }
  }
  $out .= "</table>\n";

  # When one or more versions could not be probed because the method is not in
  # this OpenSSL build, say so explicitly (the check was not run for them - it is
  # not a statement about the server) and name what a build would need.
  my @nc = map { $_->{label} } grep { $_->{status} eq 'unavailable' } @$rows;
  if (@nc)
  {
    my $list = ( @nc == 1 ) ? $nc[0]
             : ( @nc == 2 ) ? "$nc[0] and $nc[1]"
             :                join( ', ', @nc[ 0 .. $#nc - 1 ] ) . ', and ' . $nc[-1];
    my $verb = ( @nc == 1 ) ? 'was' : 'were';
    $out .= qq{<p class="rev-detail tls-enum-note">&#9432; $list }
          . qq{$verb <strong>not checked</strong>: the protocol method is not }
          . qq{compiled into this OpenSSL build (legacy protocols are disabled by }
          . qq{default), so the server could not be probed for }
          . ( ( @nc == 1 ) ? 'it' : 'them' ) . qq{. To enable }
          . qq{the check, point the tool at an OpenSSL built with these methods }
          . qq{(for SSLv3, configured with }
          . qq{<code>enable-ssl3 enable-ssl3-method enable-weak-ssl-ciphers</code>). }
          . qq{This is about this build's capability, not the server.</p>\n};
  }

  # Timing: this enumeration opens one connection per protocol plus one per
  # cipher found, so it is the slowest part of the check - report how long it
  # took and what it found (each listed suite was a successful handshake).
  if ( defined $elapsed && $elapsed > 0 )
  {
    my $protos = grep { $_->{status} eq 'accepted' } @$rows;
    my $suites = 0;
    $suites += ( $_->{ciphers} ? scalar @{ $_->{ciphers} } : 0 ) for @$rows;
    $out .= qq{<p class="rev-timing">Protocol/cipher scan: }
          . esc( _fmt_secs($elapsed) )
          . qq{ ($protos protocol} . ( $protos == 1 ? '' : 's' )
          . qq{, $suites cipher suite} . ( $suites == 1 ? '' : 's' ) . qq{).</p>\n};
  }

  $out .= "</div>\n";
  return $out;
}

# ---- Cipher-suite rating against Mozilla Server-Side TLS --------------------
# Rates the enumerated protocol/cipher inventory against the Mozilla SST
# profiles (modern / intermediate / old). Display only; it never changes the
# trust verdict. The policy JSON is primed by prime_trust.pl; the feature is
# inert (undef policy) unless RATE_CIPHERS is on, JSON::PP is present, and the
# file is there and parses.
our $CIPHER_POLICY_MEM;
our $CIPHER_POLICY_TRIED = 0;

# Per-suite classifier cache. _cipher_attrs() is a pure function of the
# uppercased suite name, but it is called several times per suite per request
# (HTML enumeration + HTML summary + the two report_pdf loops). Memoizing by name
# collapses that to one evaluation per distinct suite; the key space (OpenSSL
# suite names) is naturally bounded, and callers copy the returned list so the
# cached arrayref is never mutated.
our %CIPHER_ATTRS_MEM;

sub _cipher_policy_path
{
    return $CIPHER_POLICY_FILE ne '' ? $CIPHER_POLICY_FILE
                                     : "$TRUSTED_CA_DIR/mozilla-tls.json";
}

sub _cipher_policy
{
    return $CIPHER_POLICY_MEM if $CIPHER_POLICY_TRIED;
    $CIPHER_POLICY_TRIED = 1;
    $CIPHER_POLICY_MEM   = undef;
    return undef unless $RATE_CIPHERS && $HAVE_JSON;
    my $f = _cipher_policy_path();
    return undef unless -f $f;
    my $raw = do { local $/; open my $h, '<', $f or return undef; <$h> };
    return undef unless defined $raw && length $raw;
    my $j = eval { JSON::PP->new->utf8->decode($raw) };
    return undef unless ref $j eq 'HASH';
    my $cfgs = $j->{configurations} || $j->{profiles};
    return undef unless ref $cfgs eq 'HASH';
    my %P;
    for my $name (qw(modern intermediate old))
    {
        my $c = $cfgs->{$name};
        next unless ref $c eq 'HASH';
        my ( %cip, @order );
        for my $k (qw(ciphersuites openssl_ciphersuites openssl_ciphers ciphers))
        {
            my $v = $c->{$k};
            if ( ref $v eq 'ARRAY' )
            {
                for (@$v) { next if ref; next if $cip{$_}++; push @order, $_; }
            }
            elsif ( ref $v eq 'HASH' )
            {
                for my $kk (qw(openssl iana))
                {
                    my $a = $v->{$kk};
                    next unless ref $a eq 'ARRAY';
                    for (@$a) { next if ref; next if $cip{$_}++; push @order, $_; }
                }
            }
        }
        my %ver = map { $_ => 1 } grep { !ref } @{ $c->{tls_versions} || [] };
        my @oc  = grep { !ref } @{ $c->{oldest_clients} || [] };
        $P{$name} = { ciphers => \%cip, order => \@order, versions => \%ver, oldest => \@oc };
    }
    return undef unless %P;
    $CIPHER_POLICY_MEM = { version => $j->{version}, href => $j->{href}, profiles => \%P };
    return $CIPHER_POLICY_MEM;
}

# Classify a suite by name. Returns a list of human reasons it is weak/legacy
# (empty = clean). Works on both OpenSSL (ECDHE-RSA-AES128-GCM-SHA256) and IANA
# (TLS_AES_128_GCM_SHA256) spellings.
sub _cipher_attrs
{
    my $n = uc( $_[0] );
    return @{ $CIPHER_ATTRS_MEM{$n} } if $CIPHER_ATTRS_MEM{$n};
    my @f;
    my $pfs  = ( $n =~ /(?:^|[-_])(?:ECDHE|DHE|EECDH|EDH)(?:[-_])/ ) ? 1 : 0;
    my $aead = ( $n =~ /(?:GCM|CHACHA20|POLY1305|CCM)/ )             ? 1 : 0;
    # TLS 1.3 suites (TLS_*) are always AEAD + ephemeral - never flag them for it.
    my $is13 = ( $n =~ /^TLS_(?:AES|CHACHA)/ ) ? 1 : 0;
    push @f, 'no forward secrecy' if !$pfs && !$is13;
    push @f, 'CBC, not AEAD'      if !$aead && !$is13 && $n =~ /(?:[-_]CBC[-_]|[-_]SHA\d*$)/;
    push @f, 'SHA-1 MAC'          if $n =~ /[-_]SHA$/;
    push @f, '3DES'               if $n =~ /3DES|DES[-_]CBC3/;
    push @f, 'single DES'         if $n =~ /(?:^|[-_])DES[-_]CBC[-_]/ && $n !~ /3DES|DES[-_]CBC3/;
    push @f, 'RC4'                if $n =~ /RC4/;
    push @f, 'export-grade'       if $n =~ /EXP(?:ORT)?/;
    push @f, 'NULL cipher'        if $n =~ /(?:^|[-_])E?NULL(?:[-_]|$)/;
    push @f, 'anonymous (no auth)' if $n =~ /(?:^|[-_])A(?:DH|ECDH|NULL)/;
    push @f, 'MD5'                if $n =~ /MD5/;
    $CIPHER_ATTRS_MEM{$n} = \@f;
    return @f;
}

# True when a suite carries a hard, break-level weakness (vs. merely being legacy
# / suboptimal). These make a suite 'forbidden'; everything else outside the
# Mozilla profiles is 'legacy'. No-PFS and CBC are NOT hard breaks (they rate
# 'legacy') - that may change when a stricter (e.g. BSI) profile is added.
sub _cipher_broken
{
    my %f = map { $_ => 1 } _cipher_attrs( $_[0] );
    return ( $f{'RC4'} || $f{'3DES'} || $f{'single DES'} || $f{'export-grade'}
          || $f{'NULL cipher'} || $f{'anonymous (no auth)'} || $f{'MD5'} ) ? 1 : 0;
}

# Verdict for one suite against the policy.
# Returns { verdict => recommended|acceptable|deprecated|forbidden, reason => }.
sub _rate_suite
{
    my ( $name, $pol ) = @_;
    my $pf = $pol->{profiles};
    my $v  = $pf->{modern}       && $pf->{modern}{ciphers}{$name}       ? 'recommended'
           : $pf->{intermediate} && $pf->{intermediate}{ciphers}{$name} ? 'acceptable'
           : $pf->{old}          && $pf->{old}{ciphers}{$name}          ? 'deprecated'
           : _cipher_broken($name)                                      ? 'forbidden'
           :                                                              'legacy';
    my @flags = _cipher_attrs($name);
    return { verdict => $v, reason => ( @flags ? join( ', ', @flags ) : '' ) };
}

# Strictest Mozilla profile that covers every accepted suite AND permits no
# weaker protocol than the server offers. Returns 'modern'|'intermediate'|'old'|''.
sub _matched_profile
{
    my ( $rows, $pol ) = @_;
    my ( @suites, %protos );
    for my $r (@$rows)
    {
        next unless $r->{status} eq 'accepted';
        $protos{ $r->{id} } = 1;
        push @suites, @{ $r->{ciphers} || [] };
    }
    return '' unless @suites;
    my %pver = ( tls1_3 => 'TLSv1.3', tls1_2 => 'TLSv1.2',
                 tls1_1 => 'TLSv1.1', tls1 => 'TLSv1', ssl3 => 'SSLv3' );
    for my $name (qw(modern intermediate old))
    {
        my $p = $pol->{profiles}{$name} or next;
        my $ok = 1;
        for my $s (@suites) { $ok = 0, last unless $p->{ciphers}{$s}; }
        next unless $ok;
        for my $pid ( keys %protos )
        {
            my $vn = $pver{$pid} or next;
            $ok = 0, last unless $p->{versions}{$vn};
        }
        return $name if $ok;
    }
    return '';
}

# When no single profile cleanly matches (the server also offers suites outside
# Modern/Intermediate), the profile its forward-secret core would reach once the
# non-profile suites are removed. Returns 'modern'|'intermediate'|''.
sub _closest_profile
{
    my ( $rows, $pol ) = @_;
    my ( %protos, $good );
    for my $r (@$rows)
    {
        next unless $r->{status} eq 'accepted';
        $protos{ $r->{id} } = 1;
        for my $s ( @{ $r->{ciphers} || [] } )
        {
            my $v = _rate_suite( $s, $pol )->{verdict};
            $good++ if $v eq 'recommended' || $v eq 'acceptable';
        }
    }
    return '' unless $good;
    # TLS 1.0/1.1/SSLv3 offered -> not a clean modern/intermediate even after a
    # cipher cleanup (the protocols would have to go too).
    return '' if $protos{tls1_1} || $protos{tls1} || $protos{ssl3};
    return 'modern'       if $pol->{profiles}{modern} && !$protos{tls1_2};
    return 'intermediate' if $pol->{profiles}{intermediate};
    return '';
}

# Small coloured verdict pill.
sub _suite_badge
{
    my $v = shift;
    my %c = ( recommended => [ 'cr-rec',  'recommended' ],
              acceptable  => [ 'cr-acc',  'acceptable'  ],
              legacy      => [ 'cr-dep',  'legacy'      ],
              deprecated  => [ 'cr-dep',  'deprecated'  ],
              forbidden   => [ 'cr-forb', 'forbidden'   ] );
    my $d = $c{$v} || $c{forbidden};
    return qq{<span class="cr-badge $d->[0]">$d->[1]</span>};
}

# Rating summary block for the whole enumeration.
sub _cipher_rating_summary
{
    my ( $rows, $pol ) = @_;
    my %n = ( recommended => 0, acceptable => 0, legacy => 0, deprecated => 0, forbidden => 0 );
    my ( $total, $pfs_yes ) = ( 0, 0 );
    for my $r (@$rows)
    {
        next unless $r->{status} eq 'accepted';
        for my $s ( @{ $r->{ciphers} || [] } )
        {
            $n{ _rate_suite( $s, $pol )->{verdict} }++;
            my %fl = map { $_ => 1 } _cipher_attrs($s);
            $pfs_yes++ unless $fl{'no forward secrecy'};
            $total++;
        }
    }
    return '' unless $total;

    my %plabel  = ( modern => 'Modern', intermediate => 'Intermediate', old => 'Old' );
    my $match   = _matched_profile( $rows, $pol );        # clean subset match
    my $close   = $match ? '' : _closest_profile( $rows, $pol );
    my $outside = $total - ( $n{recommended} + $n{acceptable} );

    my @legacy_proto = map { $_->{label} }
                 grep { $_->{status} eq 'accepted'
                        && ( $_->{id} eq 'tls1_1' || $_->{id} eq 'tls1' || $_->{id} eq 'ssl3' ) }
                 @$rows;

    my $tip = esc(
        'Mozilla Server-Side TLS profiles. '
      . 'Modern: TLS 1.3 only, AEAD suites, newest clients. '
      . 'Intermediate: TLS 1.2 + 1.3, forward-secret AEAD only - the general-purpose choice. '
      . 'Old: adds TLS 1.0/1.1 and CBC for very old clients (removed in Mozilla v6). '
      . '"none" = the offered suites are not all contained in one profile.' );

    my $prof_val = $match ? $plabel{$match}
                 : $close ? ( 'none &rarr; ' . $plabel{$close} )
                 :          'none';

    my $ver = defined $pol->{version} ? esc( $pol->{version} ) : '?';
    my $out = qq{<div class="cr-summary">\n<div class="cr-grid">};
    $out .= qq{<div class="cr-card"><div class="cr-k">Mozilla profile }
          . qq{<span class="info-tip" title="$tip" aria-label="$tip">&#9432;</span></div>}
          . qq{<div class="cr-val">$prof_val</div></div>};
    $out .= qq{<div class="cr-card"><div class="cr-k">Forward secrecy</div>}
          . qq{<div class="cr-val">$pfs_yes / $total</div></div>};
    $out .= qq{<div class="cr-card"><div class="cr-k">Legacy</div><div class="cr-val">$n{legacy}</div></div>};
    my $fv = $n{forbidden} ? qq{ style="color:#a32d2d"} : qq{ style="color:#3b6d11"};
    $out .= qq{<div class="cr-card"><div class="cr-k">Forbidden</div><div class="cr-val"$fv>$n{forbidden}</div></div>};
    $out .= qq{</div>\n};

    $out .= qq{<p class="rev-detail">Rated against the Mozilla Server-Side TLS }
          . qq{profiles: <span class="cr-badge cr-rec">recommended</span> $n{recommended}, }
          . qq{<span class="cr-badge cr-acc">acceptable</span> $n{acceptable}, }
          . qq{<span class="cr-badge cr-dep">legacy</span> $n{legacy}, }
          . qq{<span class="cr-badge cr-forb">forbidden</span> $n{forbidden}}
          . ( $n{deprecated} ? qq{, <span class="cr-badge cr-dep">deprecated</span> $n{deprecated}} : '' )
          . qq{. Forward secrecy on $pfs_yes of $total suites.</p>\n};

    $out .= qq{<p class="rev-detail">};
    if ( $n{forbidden} )
    {
        $out .= qq{<strong>&#9888; $n{forbidden} broken suite}
              . ( $n{forbidden} == 1 ? '' : 's' )
              . qq{ offered</strong> (RC4 / 3DES / NULL / export / anon) - remove these first. };
    }
    if ($match)
    {
        $out .= qq{Clean Mozilla $plabel{$match} configuration. };
    }
    elsif ($close)
    {
        $out .= qq{The forward-secret core is <strong>$plabel{$close}</strong>-grade, but no }
              . qq{single profile matches: $outside suite} . ( $outside == 1 ? '' : 's' )
              . qq{ (CBC / non-PFS / legacy) sit outside Modern and Intermediate. A clean }
              . qq{Mozilla $plabel{$close} means dropping them. };
    }
    else
    {
        $out .= qq{The offered suites fall below Mozilla Intermediate - review the configuration. };
    }
    if (@legacy_proto)
    {
        $out .= qq{Legacy protocols offered: } . esc( join( ', ', @legacy_proto ) )
              . qq{ - retire these. };
    }
    my $oprof = $match || $close;
    if ( $oprof && @{ $pol->{profiles}{$oprof}{oldest} } )
    {
        $out .= qq{Oldest compatible clients (Mozilla $plabel{$oprof}): }
              . esc( join( ', ', @{ $pol->{profiles}{$oprof}{oldest} } ) ) . qq{. };
    }
    $out .= qq{</p>\n};

    my @have = map { $plabel{$_} } grep { $pol->{profiles}{$_} } qw(modern intermediate old);
    $out .= qq{<p class="rev-detail cr-src">Ruleset: Mozilla SST v$ver }
          . qq{(profiles: } . esc( join( ', ', @have ) ) . qq{). }
          . qq{Display only - ratings never change the trust verdict, and this is }
          . qq{the inventory the server offered, not an endorsement to connect.</p>\n};
    $out .= qq{</div>\n};
    return $out;
}

# ---- Reference-data health -------------------------------------------------
# Status of the reference data prime_trust.pl downloads. Each row:
#   { key, label, feature, path, needed, alert, present, mtime, age_days,
#     max_age, status } ; status: off|missing|stale|ok.
# 'alert' rows drive the tiles-screen warning box; non-alert rows (root stores)
# are shown on the Reference data page only, so a partial store set is not noisy.
sub _primed_data_status
{
    my $d = sub { my $v = shift; ( defined $v && $v ne '' ) ? $v : "$TRUSTED_CA_DIR/" . shift };
    my @defs = (
        { key => 'mozilla_tls', label => 'Mozilla TLS policy', feature => 'Cipher rating',
          path => _cipher_policy_path(), needed => $RATE_CIPHERS, alert => 1, max => 120 },
        { key => 'ct_logs', label => 'CT log list', feature => 'SCT verification',
          path => $d->( $CT_LOG_LIST, 'ct-logs.tsv' ), needed => $VERIFY_SCT, alert => 1, max => 30 },
        { key => 'chrome_distrust', label => 'Chrome distrust', feature => 'Trust verdict',
          path => $d->( $CHROME_DISTRUST, 'chrome_distrust.tsv' ), needed => 1, alert => 1, max => 90 },
        { key => 'mozilla_ca', label => 'Mozilla root store', feature => 'Trust verdict',
          path => $d->( $MOZILLA_CA, 'mozilla_trust.pem' ), needed => 1, alert => 0, max => 90 },
        { key => 'chrome_ca', label => 'Chrome root store', feature => 'Trust verdict',
          path => $d->( $CHROME_CA, 'chrome_trust.pem' ), needed => 1, alert => 0, max => 90 },
        { key => 'microsoft_ca', label => 'Microsoft root store', feature => 'Trust verdict',
          path => $d->( $MICROSOFT_CA, 'microsoft_trust.pem' ), needed => 1, alert => 0, max => 90 },
        { key => 'apple_ca', label => 'Apple root store', feature => 'Trust verdict',
          path => $d->( $APPLE_CA, 'apple_trust.pem' ), needed => 1, alert => 0, max => 90 },
    );
    my @rows;
    for my $r (@defs)
    {
        my ( $present, $mtime, $age ) = ( 0, 0, undef );
        if ( -f $r->{path} )
        {
            $present = 1;
            $mtime   = ( stat _ )[9] || 0;
            $age     = int( ( time - $mtime ) / 86400 ) if $mtime;
        }
        my $status = !$r->{needed} ? 'off'
                   : !$present     ? 'missing'
                   : ( defined $age && $r->{max} && $age > $r->{max} ) ? 'stale'
                   :                 'ok';
        push @rows, { %$r, present => $present, mtime => $mtime, age_days => $age, status => $status };
    }
    return \@rows;
}

# The alert rows that are currently a problem (missing/stale) for an enabled
# feature - what the tiles-screen warning box lists.
sub _primed_data_alerts
{
    return [ grep { $_->{alert} && ( $_->{status} eq 'missing' || $_->{status} eq 'stale' ) }
             @{ _primed_data_status() } ];
}

# Reference-data page.
sub _form_refdata
{
    my $rows = _primed_data_status();
    print qq{<h2 class="tool-section-title">Reference data &mdash; health</h2>\n};
    print qq{<p class="rev-detail">What the prime script (<code>prime_trust.pl</code>) }
        . qq{downloads and keeps fresh. These feed the trust verdict, SCT }
        . qq{verification and cipher rating. Refresh them with }
        . qq{<code>prime_trust.pl --config</code> (the nightly timer normally does }
        . qq{this). Features stay usable; a missing or stale list only reduces the }
        . qq{affected check.</p>\n};
    print qq{<table class="kv refdata-tbl">\n};
    print qq{<tr><th>Dataset</th><th>Status</th><th>Age</th><th>Feeds</th></tr>\n};
    my %sc = ( ok => [ 'st-success', 'current' ], stale => [ 'st-warn', 'stale' ],
               missing => [ 'st-failed', 'missing' ], off => [ 'rev-unknown', 'feature off' ] );
    for my $r (@$rows)
    {
        my $s   = $sc{ $r->{status} } || $sc{missing};
        my $age = !$r->{present} ? '&ndash;'
                : defined $r->{age_days} ? ( $r->{age_days} . ' day' . ( $r->{age_days} == 1 ? '' : 's' ) )
                : 'unknown';
        ( my $base = $r->{path} ) =~ s{.*/}{};
        print qq{<tr><th>} . esc( $r->{label} )
            . qq{<div class="refdata-file v-mono">} . esc($base) . qq{</div></th>}
            . qq{<td><span class="$s->[0]">$s->[1]</span></td>}
            . qq{<td>$age</td>}
            . qq{<td class="rev-detail">} . esc( $r->{feature} ) . qq{</td></tr>\n};
    }
    print qq{</table>\n};

    # Mozilla policy detail: which profiles the primed file actually contains
    # (Mozilla v6 removed "Old", so a current file has only modern + intermediate).
    if ( $RATE_CIPHERS )
    {
        my $pol = _cipher_policy();
        if ($pol)
        {
            my %pl = ( modern => 'Modern', intermediate => 'Intermediate', old => 'Old' );
            my @have = map { $pl{$_} } grep { $pol->{profiles}{$_} } qw(modern intermediate old);
            my $ver = defined $pol->{version} ? esc( $pol->{version} ) : '?';
            print qq{<p class="rev-detail">Mozilla TLS policy <b>v$ver</b> &mdash; profiles: }
                . esc( join( ', ', @have ) )
                . qq{. (Mozilla v6 removed the <i>Old</i> profile; a suite outside the }
                . qq{remaining profiles that is not cryptographically broken rates }
                . qq{<span class="cr-badge cr-dep">legacy</span> rather than forbidden.)</p>\n};
        }
    }
}

# Decode a list of certificate DERs as a chain (leaf..root), with cache
# completion, harvesting and the per-cert view. Returns ( $html, \@meta,
# \@missing ). @missing lists the NON-self-signed intermediates that had to be
# backfilled from the cache because they were not in @$ders - i.e. for the
# online check, the intermediates the server failed to send. Each entry is
# { cn => subject CN of the missing intermediate, needed_by => comma list of
# the served certs whose issuer it is }. A missing *root* is normal (clients
# ship roots) and is NOT reported here.
sub decode_chain_section
{
  my ( $ders, $do_crl ) = @_;
  my ( @pairs, %seen, @meta );
  for my $d (@$ders)
  {
    next unless defined $d && length $d;
    ca_cache_harvest($d);
    push @REQ_CERT_DERS, $d;      # submission set: issuer source for SCT/CRL checks
    next if $seen{ _fp($d) }++;
    push @pairs, [ $d, 0 ];
  }
  my @served_ders = map { $_->[0] } @pairs;          # exactly what the input gave
  my @filled;                                        # DERs added from the cache
  for my $cp ( cache_completion_ders( \@served_ders ) )
  {
    next if $seen{ _fp( $cp->[0] ) }++;
    push @pairs, $cp;
    push @filled, $cp->[0];
  }
  my $ordered = order_cert_pairs( \@pairs );
  my ( $html, $n ) = ( '', 0 );
  for my $cp (@$ordered)
  {
    # $cp->[1] is the cached flag (1 = completed from the local CA cache). In
    # this online-check path, every other certificate was sent by the host, so
    # mark it "Delivered by server" - the complement of "Cached".
    my ( $h, $m ) = decode_one( MIME::Base64::encode_base64( $cp->[0] ), ++$n, $do_crl,
                                $cp->[1], !$cp->[1], $cp->[2] );
    $html .= $h;
    push @meta, $m if $m;
  }

  my $missing = _missing_intermediates( \@served_ders, \@filled );
  return ( $html, \@meta, $missing );
}

# Classify cache-backfilled certs against what was actually served. Given the
# served DERs and the DERs that had to be filled from the cache, return the
# NON-self-signed fills (missing intermediates) as
# [ { cn, needed_by }, ... ]; a self-signed fill (a missing root) is omitted,
# since clients ship roots and an absent root is not a server misconfiguration.
sub _missing_intermediates
{
  my ( $served, $filled ) = @_;
  # served cert's issuer DN -> subject CN(s) that still need that issuer
  my %served_iss;
  for my $d (@$served)
  {
    my $x = eval { Crypt::X509->new( cert => $d ) };
    next unless $x && !$x->error;
    my $i  = $x->Issuer;
    my $ik = _dnkey( ( $i && @$i ) ? join( ',', @$i ) : '' );
    next unless length $ik;
    push @{ $served_iss{$ik} }, ( _cn_of_der($d) || '(unnamed certificate)' );
  }
  my @missing;
  for my $d (@$filled)
  {
    my $x = eval { Crypt::X509->new( cert => $d ) };
    next unless $x && !$x->error;
    next if _self_signed($x);                         # a missing root is not a misconfig
    my $s  = $x->Subject;
    my $sk = _dnkey( ( $s && @$s ) ? join( ',', @$s ) : '' );
    my $needed_by = ( length $sk && $served_iss{$sk} ) ? join( ', ', @{ $served_iss{$sk} } ) : '';
    push @missing, { cn => ( _cn_of_der($d) || '(unnamed intermediate)' ),
                     needed_by => $needed_by };
  }
  return \@missing;
}

# all http(s) CRL distribution point URLs of a decoded certificate
sub crl_urls_of
{
    my $decoded = shift;
    my @urls;
    return @urls unless defined $decoded->CRLDistributionPoints2;
    my %C = $decoded->CRLDistributionPoints2;
    for my $k ( keys %C )
    {
        for my $v ( @{ $C{$k} } )
        {
            while ( $v =~ m{(https?://\S+)}g ) { push @urls, $1; }
        }
    }
    # de-duplicate, keep order
    my %seen;
    return grep { !$seen{$_}++ } @urls;
}

# Append CRL distribution-point URLs seen on a submitted certificate to the
# priming manifest ($CRL_URL_MANIFEST), one per line, so prime_trust.pl --crl can
# pre-fetch and index them. Best-effort: never dies, stops appending once the
# file passes $CRL_URL_MANIFEST_MAX (the primer de-duplicates on read), and takes
# an exclusive lock so concurrent requests do not interleave lines.
sub _crl_manifest_add
{
  my @urls = grep { defined && m{^https?://} } @_;
  return unless @urls && length $CRL_URL_MANIFEST;
  eval {
    return if -f $CRL_URL_MANIFEST
           && ( stat _ )[7] > ( $CRL_URL_MANIFEST_MAX || 2_000_000 );
    require Fcntl;
    open my $fh, '>>', $CRL_URL_MANIFEST or return;
    eval { flock $fh, Fcntl::LOCK_EX() };
    print $fh "$_\n" for @urls;
    close $fh;
  };
  return;
}

# Reduce a parsed Crypt::X509::CRL to a small, fast-to-reload index:
#   { nu => nextUpdate epoch, list => { decimal-serial => revocationDate|1 } }
sub _crl_to_index
{
    my $crl = shift;
    my %list;
    my $rev = $crl->revocation_list;
    if ( ref $rev eq 'HASH' )
    {
        for my $s ( keys %$rev )
        {
            my $rd = eval { $rev->{$s}{revocationDate} };
            $list{"$s"} = ( defined $rd && $rd =~ /^\d+$/ ) ? $rd : 1;
        }
    }
    return { nu => scalar $crl->next_update, list => \%list };
}

# Normalise a hex serial for comparison: uppercase, no leading zeros (keep one).
sub _hexnorm
{
    my $h = uc( shift // '' );
    $h =~ s/^0+//;
    return length $h ? $h : '0';
}

# A decimal serial (as the decoder carries it) -> normalised hex, to look it up
# in an openssl-built CRL index (whose keys are hex). Done once per certificate.
sub _serial_to_hexnorm
{
    my ($dec) = @_;
    return unless defined $dec && $dec =~ /^\d+$/;
    require Math::BigInt;
    ( my $h = Math::BigInt->new($dec)->as_hex ) =~ s/^-?0x//i;
    return _hexnorm($h);
}

# openssl text date ("MMM D HH:MM:SS YYYY GMT") -> epoch, or undef.
sub _parse_openssl_date
{
    my ($s) = @_;
    return unless defined $s;
    my %mon = ( Jan => 0, Feb => 1, Mar => 2, Apr => 3, May => 4,  Jun => 5,
                Jul => 6, Aug => 7, Sep => 8, Oct => 9, Nov => 10, Dec => 11 );
    return unless $s =~ /(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})\s+(\d{4})\s*GMT/;
    return unless exists $mon{$1};
    require Time::Local;
    return eval { Time::Local::timegm( $5, $4, $3, $2, $mon{$1}, $6 - 1900 ) };
}

# Parse `openssl crl -text` output into the same small index _crl_to_index
# produces, but with HEX serial keys and fmt => 'hex':
#   { nu => nextUpdate epoch, list => { HEX-serial => revDate epoch|1 }, fmt }.
# Serials are kept as hex (openssl prints them that way) so a huge leaf CRL needs
# no per-entry bignum conversion; crl_status converts the one cert serial to hex.
sub _parse_crl_text
{
    my ($text) = @_;
    return unless defined $text;
    my %list;
    my $nu = ( $text =~ /Next Update:\s*([^\n]+)/ ) ? _parse_openssl_date($1) : undef;
    while ( $text =~ /Serial Number:\s*([0-9A-Fa-f]+)[^\n]*\n\s*Revocation Date:\s*([^\n]+)/g )
    {
        my $rd = _parse_openssl_date($2);
        $list{ _hexnorm($1) } = defined $rd ? $rd : 1;
    }
    return { nu => $nu, list => \%list, fmt => 'hex' };
}

# Fallback CRL parse via the openssl binary - robust on the big end-entity CRLs
# that the pure-Perl Crypt::X509::CRL chokes on. Returns the index, or undef.
sub _crl_index_via_openssl
{
    my ($der) = @_;
    return unless $HAVE_OPENSSL && defined $der && length $der;
    my ( $out, undef, $rc ) =
        openssl_exec( [ 'crl', '-inform', 'DER', '-noout', '-text' ], $der );
    return if !defined $out || ( defined $rc && $rc != 0 );
    return _parse_crl_text($out);
}

# Load a CRL as a serial index (fresh cached index, else fetch+parse+cache, else
# stale index). Returns the index hashref, the string 'TOOBIG', or undef. The
# expensive pure-Perl ASN.1 parse happens only on the first fetch; afterwards the
# cached index is reloaded (fast) until the CRL's nextUpdate.
# F3: verify a downloaded CRL is signed by the expected issuer before trusting
# it. CRLs travel over plain HTTP, so without this an on-path party or a spoofed
# DNS answer could forge a CRL (turning revoked into good, or poisoning the
# cache with a far-future nextUpdate). Returns 1 only on a cryptographically
# verified signature from $issuer_der.
sub _crl_verify
{
    my ( $crl_der, $issuer_der ) = @_;
    return 0 unless $HAVE_OPENSSL && defined $issuer_der && length $issuer_der
                 && defined $crl_der && length $crl_der;
    my $dir = conv_tmp_dir();
    require File::Temp;
    my $inform = ( $crl_der =~ /-----BEGIN/ ) ? 'PEM' : 'DER';
    my ( $cfh, $cf )  = eval { File::Temp::tempfile( 'cvcrlXXXXXX', DIR => $dir, SUFFIX => '.crl', UNLINK => 0 ) };
    my ( $ifh, $iff ) = eval { File::Temp::tempfile( 'cvcrlXXXXXX', DIR => $dir, SUFFIX => '.pem', UNLINK => 0 ) };
    return 0 unless $cfh && $ifh;
    binmode $cfh; print $cfh $crl_der; close $cfh;
    print $ifh cert_pem_from_der($issuer_der); close $ifh;
    my ( undef, $err, $rc ) =
        openssl_exec( [ 'crl', '-in', $cf, '-inform', $inform, '-CAfile', $iff, '-noout' ] );
    unlink $cf, $iff;
    my $text = defined $err ? $err : '';
    return ( defined $rc && $rc == 0 && $text =~ /verify OK/i ) ? 1 : 0;
}

sub _crl_load
{
    my ( $url, $issuer_der ) = @_;
    eval { File::Path::make_path( $CRL_CACHE, { mode => 0700 } ) } unless -d $CRL_CACHE;
    my $base = "$CRL_CACHE/" . Digest::MD5::md5_hex($url);
    my $if   = "$base.idx";                                   # parsed serial index (Storable)
    my $bf   = "$base.toobig";                                # negative-cache marker

    # Remembered as oversized recently? Skip the (futile, bandwidth-wasting)
    # re-download until the marker expires.
    if ( $CRL_TOOBIG_TTL > 0 && -f $bf
         && ( time - ( stat $bf )[9] ) < $CRL_TOOBIG_TTL )
    {
        return 'TOOBIG';
    }

    # fast path: a cached parsed index that is still fresh - no re-download and,
    # crucially, no re-parse of the CRL.
    my $stale;
    if ( -f $if )
    {
        my $idx = eval { require Storable; Storable::retrieve($if) };
        if ( ref $idx eq 'HASH' && defined $idx->{nu} )
        {
            # Fast path only for a verified index (older caches lack {v}) that is
            # still within its (TTL-capped) freshness window.
            return $idx if $idx->{v} && time <= ( $idx->{exp} // $idx->{nu} );
            # F3: fall back to a cached index on a failed fetch ONLY if it was
            # signature-verified. A pre-1.0.3 index has no {v}; honouring it could
            # report a revoked certificate as "good" (nothing revoked in the old
            # index) when the distribution point is unreachable.
            $stale = $idx if $idx->{v};
        }
    }

    # fetch (optionally through the proxy); cap the download so a huge CRL can
    # neither stall the transfer nor be parsed
    my $ua = LWP::UserAgent->new( timeout => $CRL_TIMEOUT,
                                  agent   => 'decode_cer-crl/1.0' );
    $ua->max_size($CRL_MAX);
    $ua->max_redirect(0);          # redirects are followed manually and each
                                   # hop re-validated by safe_lwp_get (F-02)
    # route this distribution point through the proxy unless it is local; on a
    # connection-level failure fall back to the other route (handles a split-
    # horizon DP that the proxy/LOCAL_NETWORK config sends the wrong way)
    my ( $res, $ssrf_err ) =
        safe_lwp_get_routed( $ua, $url, undef, _url_host($url), 0, 0 );   # pin IP on direct (F1)
    return 'BLOCKED' if defined $ssrf_err && !$res;    # SSRF guard refused it
    if ( $res && $res->is_success )
    {
        # truncated by max_size, or simply too large -> do not parse. Record a
        # marker so we do not re-download it on the next request.
        if ( $res->header('Client-Aborted') || ( $res->content_length || 0 ) > $CRL_MAX )
        {
            if ( $CRL_TOOBIG_TTL > 0 && open my $m, '>', $bf ) { close $m; }
            return 'TOOBIG';
        }
        my ( $der, $enc_err ) = _raw_http_body($res);
        return 'UNVERIFIED' if $enc_err;      # transfer-encoded -> never inflate
        if ( defined $der && length($der) > $CRL_MAX )
        {
            if ( $CRL_TOOBIG_TTL > 0 && open my $m, '>', $bf ) { close $m; }
            return 'TOOBIG';
        }
        # F3: trust the CRL's contents only if it is signed by the expected
        # issuer. An unverifiable CRL is reported as 'unknown', never cached.
        return 'UNVERIFIED' unless _crl_verify( $der, $issuer_der );
        # Parse: the fast pure-Perl path first, then the openssl binary as a
        # fallback for the big leaf CRLs Crypt::X509::CRL cannot handle (or if it
        # is not installed at all).
        my $idx;
        my $crl = eval { Crypt::X509::CRL->new( crl => $der ) };
        if ( $crl && !$crl->error ) { $idx = _crl_to_index($crl); }
        else                        { $idx = _crl_index_via_openssl($der); }
        if ($idx)
        {
            $idx->{v} = 1;                                     # signature verified
            # F3: cap cache lifetime (min(nextUpdate, now + 7 days)) so a forged
            # far-future nextUpdate cannot pin a bad CRL for everyone.
            my $cap = time + 7 * 86400;
            $idx->{exp} = ( defined $idx->{nu} && $idx->{nu} < $cap ) ? $idx->{nu} : $cap;
            # Serialise to a fresh 0600 temp (O_EXCL, no symlink following) and
            # rename into place, so a reader never sees a half-written index.
            eval {
                require Storable; require Fcntl;
                my $nofollow = eval { Fcntl::O_NOFOLLOW() } || 0;
                my $itmp = "$if.$$.tmp";
                if ( sysopen my $sfh, $itmp,
                     Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL() | $nofollow, 0600 )
                {
                    Storable::store_fd( $idx, $sfh );
                    if ( close $sfh ) { rename $itmp, $if or unlink $itmp; }
                    else              { unlink $itmp; }
                }
            };
            unlink $bf;                                       # no longer oversized
            return $idx;
        }
    }
    return $stale;                                            # stale index, else undef
}

sub crl_get
{
    my ( $url, $issuer_der ) = @_;
    return $CRL_MEM{$url} if exists $CRL_MEM{$url};
    my $crl = eval { _crl_load( $url, $issuer_der ) };
    return $CRL_MEM{$url} = $crl;    # may be undef
}

# ( state, detail ) where state is good | revoked | unknown
sub crl_status
{
    my ( $issuer_der, $serial, @urls ) = @_;
    $serial = "$serial";    # force decimal string (matches CRL list keys)
    return ( 'unknown', 'no CRL distribution point' ) unless @urls;
    # F3: without the issuer we cannot verify the CRL signature, so we must not
    # trust its contents.
    return ( 'unknown', 'CRL not checked - issuer certificate not available to verify the CRL' )
        unless defined $issuer_der && length $issuer_der;
    @urls = @urls[ 0 .. 2 ] if @urls > 3;   # F4: cap distribution points per certificate

    for my $url (@urls)
    {
        last if _req_over_budget();              # S4: request wall-clock budget
        next unless $url =~ m{^https?://};
        my $crl = crl_get( $url, $issuer_der );
        next unless $crl;
        if ( !ref $crl && $crl eq 'TOOBIG' )
        {
            return ( 'unknown', 'CRL not checked - larger than '
                . int( $CRL_MAX / 1_000_000 ) . ' MB (' . crl_host($url) . ')' );
        }
        if ( !ref $crl && $crl eq 'BLOCKED' )
        {
            return ( 'unknown', 'CRL not checked - distribution point blocked by '
                . 'the SSRF guard (' . crl_host($url) . ')' );
        }
        if ( !ref $crl && $crl eq 'UNVERIFIED' )
        {
            return ( 'unknown', 'CRL not checked - its signature could not be verified '
                . 'against the issuer (' . crl_host($url) . ')' );
        }

        my $nu      = $crl->{nu};
        my $expired = ( defined $nu && time > $nu ) ? 1 : 0;
        my $list    = $crl->{list};

        # The openssl-built index keys serials by hex; the pure-Perl one by
        # decimal (no fmt). Convert the cert's serial to match the index at hand.
        my $key = ( ( $crl->{fmt} // '' ) eq 'hex' ) ? _serial_to_hexnorm($serial) : $serial;
        if ( ref $list eq 'HASH' && defined $key && exists $list->{$key} )
        {
            my $rd   = $list->{$key};
            my $when = ( $rd && $rd =~ /^\d+$/ ) ? ' on ' . gmtime($rd) . ' GMT' : '';
            return ( 'revoked',
                'listed in CRL ' . crl_host($url) . $when );
        }

        my $d = 'not listed in CRL ' . crl_host($url)
              . ( defined $nu ? ' (nextUpdate ' . gmtime($nu) . ' GMT)' : '' );
        $d .= ' [CRL EXPIRED]' if $expired;
        return ( $expired ? 'unknown' : 'good', $d );
    }
    return ( 'unknown', 'CRL fetch/parse failed for all distribution points' );
}

#------------------------------------------------------------------------------#
# "New query" + "Analyze chain" controls, plus the (hidden) chain section      #
#------------------------------------------------------------------------------#
sub chain_controls
{
  my $meta = shift;
  my $n    = scalar @{$meta};
  my $buttons = qq{<div class="action-row">\n}
              . qq{<a class="btn" href="} . _tool_url($REQ_TOOL) . qq{">New query</a>\n};
  $buttons .= $n > 1
      ? qq{<button type="button" class="btn" id="analyze-chain-btn">Analyze chain</button>\n}
      : qq{<button type="button" class="btn" disabled }
        . qq{title="Needs more than one decoded certificate">Analyze chain</button>\n};
  # "Tools" (back to the picker) sits rightmost, after the action buttons.
  $buttons .= qq{<a class="btn btn-tools" href="} . _tool_url('') . qq{">&#8592; Tools</a>\n}
            . qq{</div>\n};

  # What the controls render *after* the "New query" button: the chain diagram
  # and the trust table. The chain diagram is hidden (display:none) until the
  # user clicks "Analyze chain", so it is NOT visible content - only the trust
  # table (shown when "Validate trust" is on) counts. If nothing VISIBLE follows
  # (a lone CRL / CSR / key, or a cert whose chain auto-completed but with trust
  # validation off), the foot "New query" would be a redundant neighbour, so
  # record only whether visible content followed.
  my $chain = render_chain($meta);              # hidden until "Analyze chain"
  my $trust = trust_section($meta);             # visible when present

  $CONTROLS_SHOWN = 1;
  $POST_CONTROLS_CONTENT = 1 if $trust =~ /\S/;
  return $buttons . $chain . $trust;
}

#------------------------------------------------------------------------------#
# decode a PKCS#12 / PFX: reuse decode_one for its certificates (+ chain) and  #
# decode_key for the private key (public parameters only). Returns ( $html,    #
# \@cert_meta ).                                                               #
#------------------------------------------------------------------------------#
sub decode_pfx
{
  my ( $der, $pass, $do_crl ) = @_;
  $pass = '' unless defined $pass;
  $do_crl = 0 unless $do_crl;
  my @meta;

  if ( !$HAVE_OPENSSL && !$HAVE_PKCS12 )
  {
    return ( qq{<div class="cert-error">PKCS#12 decoding unavailable &ndash; need the }
           . qq{openssl binary (<code>OPENSSL_BIN</code>) or the Perl module }
           . qq{<code>Crypt::OpenSSL::PKCS12</code>.</div>\n}, \@meta );
  }

  # Prefer the openssl binary (a 3.x build reads modern AES-256/PBKDF2 and legacy
  # RC2-40 containers, as well as IBM keytool p12); fall back to the in-process
  # XS module (system libcrypto) when the binary is absent or cannot read it.
  my ( $leaf, $ca, $key, $mac_ok ) = ( '', '', '', 0 );
  if ( $HAVE_OPENSSL )
  {
    my ( $blocks ) = _pfx_extract_cli( $der, $pass );
    if ( $blocks && @$blocks )
    {
      $mac_ok = 1;                                  # openssl decrypted it -> password/MAC ok
      ( $leaf, $ca, $key ) = _pfx_split_blocks($blocks);
    }
  }
  if ( $leaf eq '' && $key eq '' && $HAVE_PKCS12 )
  {
    utf8::downgrade( $der, 1 );    # the XS parser needs octets, not UTF-8
    my $p12 = eval { Crypt::OpenSSL::PKCS12->new_from_string($der) };
    if ( $p12 )
    {
      $mac_ok = eval { $p12->mac_ok($pass) } ? 1 : 0;
      $leaf = eval { $p12->certificate($pass) };    $leaf = '' unless defined $leaf;
      $ca   = eval { $p12->ca_certificate($pass) }; $ca   = '' unless defined $ca;
      $key  = eval { $p12->private_key($pass) };    $key  = '' unless defined $key;
    }
  }

  if ( $leaf eq '' && $key eq '' )
  {
    # If the only reader was 1.0.2 (XS or a 1.0.2 CLI), a modern container is the
    # likely cause - point the admin at a 3.x binary.
    my $note = openssl_cap('modern_p12') ? '' : _openssl_cap_note('Reading this PKCS#12');
    return ( qq{<div class="cert-error">Could not extract any content &ndash; }
           . qq{wrong password, or unsupported encryption.</div>\n} . $note, \@meta );
  }

  my @blocks = extract_blocks( "$leaf\n$ca" );    # [ label, body ] per CERTIFICATE

  #--- summary --------------------------------------------------------------
  my $out = qq{<div class="tool-section">\n}
          . qq{<h2 class="tool-section-title">PKCS#12 / PFX</h2>\n}
          . qq{<table class="kv">\n};
  $out .= row( 'Password / MAC',
      $mac_ok ? qq{<span class="st-success">verified</span>}
              : qq{<span class="rev-unknown">not verified</span>} );
  $out .= row_text( 'Certificates', scalar @blocks );
  $out .= row_text( 'Private key',  ( $key ne '' ? 'present' : 'none' ) );

  if ( $key ne '' && @blocks )
  {
    my $key_fp = key_pem_spki_sha256($key);
    my $crt_fp = cert_spki_sha256($leaf);
    if ( defined $key_fp && defined $crt_fp )
    {
      my $match = ( $key_fp eq $crt_fp );
      $out .= row( 'Key matches certificate',
          $match ? qq{<span class="st-success">yes</span>}
                 : qq{<span class="st-failed">no</span>} );
      push @PDF_MATCH_ROWS, [ 'Private key matches certificate', ( $match ? 'yes' : 'no' ) ];
    }
  }
  $out .= "</table>\n</div>\n";

  #--- certificates (reuse decode_one; collect chain meta) ------------------
  # Submission set first (issuer source for the SCT/CRL checks inside decode_one).
  for my $b (@blocks)
  {
    my $der = eval { MIME::Base64::decode_base64( $b->[1] ) };
    push @REQ_CERT_DERS, $der if defined $der && length $der;
  }
  my $cert_n = 0;
  for my $b (@blocks)
  {
    my ( $label, $body ) = @{$b};
    my ( $h, $m ) = decode_one( $body, ++$cert_n, $do_crl );
    $out .= $h;
    push @meta, $m if $m;
  }

  #--- private key (metadata only; never shows the key) ---------------------
  if ( $key ne '' )
  {
    my ($klabel) = $key =~ /-----BEGIN (.*?)-----/;
    $out .= decode_key( $key, $klabel || 'PRIVATE KEY', 1, undef );
  }

  return ( $out, \@meta );
}

#------------------------------------------------------------------------------#
# conversion helpers (PEM <-> PFX, key re-encoding)                            #
#   All key material is handled in memory only: OpenSSL is driven through      #
#   stdin/stdout with pass phrases passed via the environment (never argv      #
#   or temp files). Enabled only over HTTPS and with "Allow conversion".       #
#------------------------------------------------------------------------------#

# split a text blob into complete PEM blocks (with BEGIN/END markers)
sub split_pem
{
  my $t = shift;
  return () unless defined $t;
  my @out;
  while ( $t =~ /(-----BEGIN [^-]+-----.*?-----END [^-]+-----)/gs ) { push @out, $1; }
  return @out;
}

# load a private key (any format, optionally encrypted) via CryptX; returns
# ($pk_object, $class) or (undef, undef)
sub load_pk
{
  my ( $pem, $pass ) = @_;
  return ( undef, undef ) unless $HAVE_PK && defined $pem && length $pem;
  for my $cls (qw(Crypt::PK::RSA Crypt::PK::ECC Crypt::PK::DSA))
  {
    my $pk = eval {
      ( defined $pass && length $pass )
        ? $cls->new( \$pem, $pass )
        : $cls->new( \$pem );
    };
    return ( $pk, $cls ) if $pk && eval { $pk->is_private };
  }
  return ( undef, undef );
}

# traditional (PKCS#1 / SEC1) PEM for a loaded key
sub key_traditional { my $pk = shift; return eval { $pk->export_key_pem('private') }; }

# CN and self-signed flag of a certificate PEM
sub cert_cn_selfsigned
{
  my $pem = shift;
  my ($b64) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s;
  return ( undef, 0 ) unless $b64;
  my $der = MIME::Base64::decode_base64($b64);
  my $d   = eval { Crypt::X509->new( cert => $der ) };
  return ( undef, 0 ) if !$d || $d->error;
  my $cn   = $d->subject_cn;
  my $subj = $d->Subject;
  my $iss  = $d->Issuer;
  my $sdn  = ( $subj && @$subj ) ? join( ',', @$subj ) : '';
  my $idn  = ( $iss  && @$iss  ) ? join( ',', @$iss  ) : '';
  my $self = ( length $sdn && $sdn eq $idn ) ? 1 : 0;
  return ( $cn, $self );
}

# safe file-name base from a CN ("*.net.acme.com" -> "wildcard.net.acme.com")
sub safe_name
{
  my $cn = shift;
  $cn = 'certificate' unless defined $cn && length $cn;
  $cn =~ s/\*/wildcard/g;
  $cn =~ s/[^A-Za-z0-9._-]+/_/g;
  $cn =~ s/^[._-]+//;
  $cn =~ s/[._-]+$//;
  $cn = 'certificate' unless length $cn;
  return $cn;
}

# run openssl with stdin -> stdout; returns ($out, $err). Passphrases are never
# passed through the environment (mod_perl does not reliably propagate %ENV to
# the child) - callers use "-pass* file:..." instead (see _pass_arg).
# Run openssl in a mod_perl-safe way: IPC::Open3 dups the parent's STDIN/STDOUT,
# which under ModPerl::Registry are tied to the Apache request (not real OS file
# descriptors), so the child sees empty stdin and its stdout is lost - exactly
# the "unable to load key: no start line" / empty-output failures seen here.
# Instead we fork, point the child's fd 0/1/2 at real temp files via dup2 (raw
# fds, immune to the tie), exec openssl, then read the output back from the
# files. Returns ( stdout, stderr, exit-code ). Works identically under plain
# CGI and mod_perl.
sub openssl_exec
{
  my ( $args, $stdin, $opt ) = @_;
  return ( '', 'OpenSSL not available', -1 ) unless $HAVE_OPENSSL;
  # raw_env (used by the version probe) skips provider-env injection to avoid a
  # detection cycle; every other call gets OPENSSL_CONF/MODULES in the child.
  my $cenv = ( $opt && $opt->{raw_env} ) ? {} : _openssl_child_env();
  require File::Temp;
  require POSIX;
  my $dir = conv_tmp_dir();
  my ( $ifh, $inf )  = File::Temp::tempfile( 'cvxXXXXXX', DIR => $dir, SUFFIX => '.in',  UNLINK => 0 );
  my ( $ofh, $outf ) = File::Temp::tempfile( 'cvxXXXXXX', DIR => $dir, SUFFIX => '.out', UNLINK => 0 );
  my ( $efh, $errf ) = File::Temp::tempfile( 'cvxXXXXXX', DIR => $dir, SUFFIX => '.err', UNLINK => 0 );
  binmode $ifh; print $ifh ( defined $stdin ? $stdin : '' ); close $ifh;
  close $ofh; close $efh;

  my $pid = fork();
  if ( !defined $pid ) { unlink $inf, $outf, $errf; return ( '', "fork failed: $!", -1 ); }
  if ( $pid == 0 )
  {
    open my $ci, '<', $inf  or POSIX::_exit(127);
    open my $co, '>', $outf or POSIX::_exit(127);
    open my $ce, '>', $errf or POSIX::_exit(127);
    POSIX::dup2( fileno($ci), 0 );
    POSIX::dup2( fileno($co), 1 );
    POSIX::dup2( fileno($ce), 2 );
    $ENV{$_} = $cenv->{$_} for keys %$cenv;   # provider env, child only (3.x binary)
    { exec( $OPENSSL, @$args ) };     # block form avoids the "unreachable" warning
    POSIX::_exit(127);                # only reached if exec() fails
  }
  waitpid( $pid, 0 );
  my $rc = $? >> 8;
  my ( $out, $e ) = ( '', '' );
  if ( open my $r, '<:raw', $outf ) { local $/; my $d = <$r>; close $r; $out = $d if defined $d; }
  if ( open my $r, '<',     $errf ) { local $/; my $d = <$r>; close $r; $e   = $d if defined $d; }
  unlink $inf, $outf, $errf;
  return ( $out, $e, $rc );
}

sub openssl_run
{
  my ( $args, $stdin ) = @_;
  my ( $out, $e, $rc ) = openssl_exec( $args, $stdin );
  return ( undef, ( $e || 'conversion failed' ) ) if $rc != 0;
  return ( $out, undef );
}

# Read a PKCS#12 (PFX / keytool p12) with the openssl BINARY and return
# ( \@pem_blocks, undef ) - the key (unencrypted) plus every certificate - or
# ( undef, $err ). The key never leaves the 0600 temp output; only the PEM text
# is read back. On a 3.x binary a first attempt uses the configured providers;
# if that fails it retries with -legacy, which force-loads the legacy provider
# even when OPENSSL_CONF is not set (covers old RC2-40/3DES containers). On
# 1.0.2 the single attempt reads legacy containers natively.
sub _pfx_extract_cli
{
  my ( $der, $pass ) = @_;
  return ( undef, 'OpenSSL not available' )
      unless $HAVE_OPENSSL && defined $der && length $der;
  my $dir = conv_tmp_dir();
  require File::Temp;
  my ( $pfh, $p12 ) =
      eval { File::Temp::tempfile( 'cvpfxXXXXXX', DIR => $dir, SUFFIX => '.p12', UNLINK => 0 ) };
  return ( undef, 'temp file error' ) unless $pfh;
  binmode $pfh; print $pfh $der; close $pfh;
  my ( $passarg, $pwf ) = _pass_arg( defined $pass ? $pass : '', $dir );   # file:PATH

  my @tries = openssl_cap('legacy_flag') ? ( [], [ '-legacy' ] ) : ( [] );
  my ( @blocks, $err );
  for my $extra (@tries)
  {
    my ( $out, $e, $rc ) = openssl_capture(
        [ 'pkcs12', '-in', $p12, '-nodes', '-passin', $passarg, @$extra ] );
    if ( $rc == 0 && defined $out )
    {
      @blocks = ();
      while ( $out =~ /(-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----)/sg )
      { push @blocks, $1; }
      last if @blocks;
    }
    else { $err = $e; }
  }
  unlink grep { defined } ( $p12, $pwf );
  return @blocks ? ( \@blocks, undef ) : ( undef, $err || 'could not read PKCS#12' );
}

# Split the PEM blocks from _pfx_extract_cli into ( $leaf, $ca, $key ): the leaf
# is the certificate whose public key matches the private key (else the first
# certificate), $ca is every other certificate joined, $key is the key PEM ('').
sub _pfx_split_blocks
{
  my $blocks = shift;
  my @certs  = grep { /BEGIN CERTIFICATE-----/ } @$blocks;
  my ($key)  = grep { /PRIVATE KEY-----/ }       @$blocks;
  $key = '' unless defined $key;
  my $leaf = '';
  if ( length $key )
  {
    my $kfp = key_pem_spki_sha256($key);
    if ( defined $kfp )
    {
      for my $i ( 0 .. $#certs )
      {
        my $f = cert_spki_sha256( $certs[$i] );
        if ( defined $f && $f eq $kfp ) { $leaf = splice( @certs, $i, 1 ); last; }
      }
    }
  }
  $leaf = shift @certs if $leaf eq '' && @certs;
  return ( $leaf, join( "\n", @certs ), $key );
}

# A short note shown when a feature needs a capability the configured binary
# lacks (e.g. reading modern AES-256/PBKDF2 PKCS#12 on a 1.0.2 build).
sub _openssl_cap_note
{
  my $what = shift;
  my $v = openssl_cap('version');
  $v = length $v ? "OpenSSL $v" : 'the configured OpenSSL';
  return qq{<div class="info-tip">$what needs OpenSSL&nbsp;3.x with the legacy }
       . qq{provider; this host runs } . esc($v) . qq{. Point <code>OPENSSL_BIN</code> }
       . qq{at a 3.x build (with <code>OPENSSL_CONF</code>/<code>OPENSSL_MODULES</code>) }
       . qq{to enable it.</div>\n};
}

# Run an openssl conversion fully through temp files (-in / -out) - the same
# AIX-proven channel as make_pfx. Feeding the key on stdin via IPC::Open3 is
# unreliable on this host (openssl then sees no input -> "unable to load key:
# no start line"), and AIX has no /dev/stdin, so the input is written to a 0600
# temp file and the result read back from another. $args must NOT contain
# -in/-out (they are appended). Returns ( $bytes, $err ).
sub key_convert_file
{
  my ( $args, $input ) = @_;
  return ( undef, 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  require File::Temp;
  my $dir = conv_tmp_dir();
  my ( $ifh, $inf )  = File::Temp::tempfile( 'cvcnvXXXXXX', DIR => $dir, SUFFIX => '.in',  UNLINK => 0 );
  binmode $ifh; print $ifh $input; close $ifh;
  my ( $ofh, $outf ) = File::Temp::tempfile( 'cvcnvXXXXXX', DIR => $dir, SUFFIX => '.out', UNLINK => 0 );
  close $ofh;
  my ( undef, $err ) = openssl_run( [ @$args, '-in', $inf, '-out', $outf ] );
  my $bytes;
  if ( !defined $err )
  {
    if ( -s $outf && open my $r, '<:raw', $outf ) { local $/; $bytes = <$r>; close $r; }
    else { $err = 'empty output'; }
  }
  unlink $inf, $outf;
  return ( defined $bytes ) ? ( $bytes, undef ) : ( undef, $err || 'conversion failed' );
}

# key format conversions (input: a traditional/pkcs8 PEM), all file-based.
sub key_to_pkcs8 { my $k = shift; return key_convert_file( [qw(pkcs8 -topk8 -nocrypt)], $k ); }
sub key_to_encrypted
{
  my ( $k, $pass ) = @_;
  my ( $passarg, $pwf ) = _pass_arg($pass);       # password via file, not env
  my ( $out, $err ) = key_convert_file(
      [ 'pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-passout', $passarg ], $k );
  unlink $pwf if defined $pwf;
  return ( $out, $err );
}

# PEM chain -> binary PKCS#7 (.p7b). crl2pkcs7 -certfile needs a real file (it
# cannot read certs from stdin), and AIX has no /dev/stdin, so the chain PEM is
# written to a brief 0600 temp file and passed as -certfile.
sub chain_to_p7b_der
{
  my ($pem) = @_;
  return ( undef, 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  require File::Temp;
  my ( $fh, $f ) =
      File::Temp::tempfile( 'cvp7bXXXXXX', DIR => conv_tmp_dir(), SUFFIX => '.pem', UNLINK => 0 );
  binmode $fh; print $fh $pem; close $fh;
  my ( $ofh, $outf ) =
      File::Temp::tempfile( 'cvp7bXXXXXX', DIR => conv_tmp_dir(), SUFFIX => '.p7b', UNLINK => 0 );
  close $ofh;
  my ( undef, $e ) =
      openssl_run( [ 'crl2pkcs7', '-nocrl', '-certfile', $f, '-outform', 'DER', '-out', $outf ] );
  my ( $out, $err ) = ( undef, $e );
  if ( !defined $err )
  {
    if ( -s $outf && open my $r, '<:raw', $outf ) { local $/; $out = <$r>; close $r; }
    else { $err = 'empty output'; }
  }
  unlink $f, $outf;
  return ( $out, $err );
}

# build a PKCS#12 from components (key + leaf + chain), friendlyName = CN.
# openssl pkcs12 -export needs a *seekable* -in (it reads the file twice), so
# a pipe cannot be used: the combined PEM is written to a private 0600 temp
# file (O_EXCL) and unlinked immediately after the one openssl call.
# Write a secret (password) to a transient 0600 file and return its path; the
# caller unlinks it.  Passwords are handed to OpenSSL via "-pass* file:PATH"
# rather than "env:VAR": under mod_perl a localised %ENV does not reliably reach
# the exec'd openssl child (getenv returns NULL -> "Can't read environment
# variable ..."), whereas a file is always readable by the child.
# Directory for all short-lived conversion temp files. '' -> system temp.
our $CONV_TMP_RANDOM;          # cached last-resort fallback dir (F7), per process
sub conv_tmp_dir
{
  require File::Spec;
  return File::Spec->tmpdir unless length $CONV_TMP;
  # A configured CONV_TMP (e.g. a 0700 subdir of the cache dir such as
  # /www/certcache/spool) is created on demand, so every temp writer can rely on
  # it existing - not just the bundle store. 0700: the short-lived key/PFX/
  # password temps inside must never be listable or readable by other local users.
  unless ( -d $CONV_TMP )
  {
    require File::Path;
    eval { File::Path::make_path( $CONV_TMP, { mode => 0700 } ); };
  }
  # F7: refuse to use a temp dir that is not owned by us or is group/world-
  # writable - otherwise another local user could plant a file for us to read
  # (e.g. a forged conversion bundle). Fall back to a private per-uid subdir of
  # the system temp if the configured dir is unsafe.
  my @st = stat $CONV_TMP;
  if ( @st && ( $st[4] != $> || ( $st[2] & 0022 ) ) )
  {
    require File::Spec;
    my $alt = File::Spec->catdir( File::Spec->tmpdir, "decode_cer-$>" );
    # F7: own the fallback. mkdir(0700) creates it when absent and fails if it
    # already exists; a pre-existing dir is used ONLY when it is ours and not
    # group/world-writable - never one another local user may have planted
    # (e.g. mode 0777) to read our short-lived key/password temps. If neither is
    # safe, fall back to a fresh private random dir (persistence across requests
    # is then lost, so a download may need re-decoding, but no secret is ever
    # written into a directory we do not exclusively own).
    return $alt if mkdir $alt, 0700;
    my @as = stat $alt;
    return $alt if @as && -d _ && $as[4] == $> && !( $as[2] & 0022 );
    # Last resort: ONE fresh private random dir, cached for the life of the
    # process. conv_tmp_dir is called separately by the reaper, the bundle
    # store/load and each converter, so it must return the SAME dir every time -
    # a new random dir per call would strand temps where another call cannot
    # find them.
    unless ( defined $CONV_TMP_RANDOM
             && -d $CONV_TMP_RANDOM
             && ( ( stat $CONV_TMP_RANDOM )[4] // -1 ) == $> )
    {
      require File::Temp;
      $CONV_TMP_RANDOM = File::Temp::tempdir( 'decode_cer-XXXXXX',
                                              DIR => File::Spec->tmpdir, CLEANUP => 0 );
    }
    return $CONV_TMP_RANDOM;
  }
  return $CONV_TMP;
}

# Cryptographically strong random hex token. Prefers CryptX's CSPRNG, falls
# back to /dev/urandom, and only as a last resort to a weaker PID/time/rand mix.
sub conv_rand_token
{
  my $n = shift || 16;
  my $bytes;
  # CSPRNG only: Crypt::PRNG (libtomcrypt) then /dev/urandom. There is NO weak
  # fallback - this token gates server-side key retrieval and seeds the CSP
  # nonce, so on an entropy failure we fail CLOSED (return undef) rather than
  # mint a guessable value. Callers treat undef as "no token" (omit the panel);
  # page_head aborts the request.
  eval { require Crypt::PRNG; $bytes = Crypt::PRNG::random_bytes($n); 1 }
    or eval {
      open my $u, '<:raw', '/dev/urandom' or die;
      read( $u, $bytes, $n ) == $n or die;
      close $u; 1;
    }
    or return undef;
  return unpack( 'H*', $bytes );
}

# Best-effort reaper for stranded conversion temp files. The normal flow
# unlinks each temp explicitly; this catches anything a crash (SIGKILL) left
# behind on an earlier request. It only ever touches files this tool creates
# (fixed name prefixes) and only once they are past their TTL, so it is safe
# to call at the top of any conversion request. Password/PFX/signature temps
# use $CONV_TMP_TTL; token bundles their own, longer $CONV_BUNDLE_TTL.
sub conv_tmp_reap
{
  my $dir = conv_tmp_dir();
  return unless -d $dir;
  opendir my $dh, $dir or return;
  my $now = time;
  while ( defined( my $e = readdir $dh ) )
  {
    # L4: include every temp prefix actually created, so a killed request never
    # strands an unencrypted key or password file (cvcsr covers cvcsrk; cvcnf
    # openssl.cnf; cvsc s_client out/err; ktout/kterr keytool out/err).
    next unless $e =~ /^(cvpw|cvpfx|cvp12|cvjks|cvp7b|cvcnv|cvcnf|cvcsr|cvsc|cvx|cvcrl|ktout|kterr|decsig_|cvb_|ocsp_)/;
    my $kind = $1;
    my $p    = "$dir/$e";
    next unless -f $p;
    my $ttl = ( $kind eq 'cvb_' ) ? $CONV_BUNDLE_TTL : $CONV_TMP_TTL;
    my $age = $now - ( ( stat $p )[9] || $now );
    unlink $p if $age > $ttl;
  }
  closedir $dh;
}

# Symmetric keystream cipher for the server-side bundle: SHA-256 in counter mode
# keyed by the token. It is an XOR, so the one routine both encrypts and
# decrypts. The token is a 128-bit random value that lives ONLY in the client's
# form; the on-disk file is named by the token's HASH and holds only ciphertext,
# so a bundle stranded in the temp dir (e.g. a crash before reaping) reveals
# neither the token nor, without it, the private key it protects. Core
# Digest::SHA only (no CryptX dependency), so it works wherever the tool runs.
# Each bundle gets a fresh random token, so a keystream is never reused.
sub _bundle_crypt
{
  my ( $data, $tok ) = @_;
  require Digest::SHA;
  my $out = '';
  my $ctr = 0;
  for ( my $pos = 0 ; $pos < length $data ; $pos += 32, $ctr++ )
  {
    my $ks    = Digest::SHA::sha256( $tok . pack( 'N', $ctr ) );
    my $chunk = substr( $data, $pos, 32 );
    $out .= $chunk ^ substr( $ks, 0, length $chunk );
  }
  return $out;
}

# F-01: keep private-key material server-side. Store the conversion bundle
# (key/cert/inter/root/cn) encrypted in a 0600 file under the temp dir, named by
# the HASH of an unguessable token; the HTML form carries only the token itself.
# Returns the token, or undef on failure (caller then omits the download panel).
sub conv_bundle_store
{
  my ($c) = @_;
  require Storable;
  require Fcntl;
  require Digest::SHA;
  my $dir = conv_tmp_dir();
  unless ( -d $dir )
  {
    require File::Path;
    eval { File::Path::make_path( $dir, { mode => 0700 } ); };
  }
  my %bundle = (
    key   => $c->{key},
    cert  => $c->{cert},
    inter => $c->{inter},
    root  => $c->{root},
    cn    => $c->{cn},
  );
  # Carry rendered PDF report bytes only when present, so a key bundle's on-disk
  # shape is unchanged (and the conv_bundle round-trip test still holds).
  $bundle{pdf} = $c->{pdf} if defined $c->{pdf};
  # SSH Key-tools stash: the three rendered files ({priv,pub,ppk,base}). Added
  # only when present, so existing cert/key bundles keep their on-disk shape.
  $bundle{ssh} = $c->{ssh} if defined $c->{ssh};
  # SSH "Decode -> Convert" hand-off: a normalized unencrypted private key, so the
  # Convert tool can pick up a just-decoded key by token (added only when present).
  $bundle{ssh_src} = $c->{ssh_src} if defined $c->{ssh_src};
  # All-certificates PEM bundle (public certs only, no key) for a keystore
  # export; added only when present, so other bundles keep their on-disk shape.
  $bundle{certs_pem} = $c->{certs_pem} if defined $c->{certs_pem};
  my $frozen = eval { Storable::nfreeze( \%bundle ) };
  return unless defined $frozen;
  for ( 1 .. 5 )    # retry on the (vanishingly unlikely) token collision
  {
    my $tok = conv_rand_token(16) or return;
    my $p = "$dir/cvb_" . Digest::SHA::sha256_hex($tok) . '.dat';
    if ( sysopen my $fh, $p,
         Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600 )
    {
      binmode $fh;
      print $fh _bundle_crypt( $frozen, $tok );
      if ( close $fh ) { return $tok; }
      unlink $p;
      return;
    }
  }
  return;
}

# Load a bundle by token. Validates the token shape, enforces the TTL, and
# returns the thawed hashref (or undef). Not single-use: each download button
# is its own POST, so the bundle must survive repeated reads until its TTL.
sub conv_bundle_load
{
  my ($tok) = @_;
  return unless defined $tok && $tok =~ /\A[a-f0-9]{32}\z/;
  require Digest::SHA;
  my $dir = conv_tmp_dir();
  my $p   = "$dir/cvb_" . Digest::SHA::sha256_hex($tok) . '.dat';
  return unless -f $p;
  # F7: only read a bundle we own, so a file planted by another local user is
  # never thawed (Storable::thaw of attacker data allows object injection).
  my @st = stat $p;
  return unless @st && $st[4] == $> && !( $st[2] & 0022 );
  my $age = time - ( ( stat $p )[9] || 0 );
  if ( $age > $CONV_BUNDLE_TTL ) { unlink $p; return; }
  open my $fh, '<:raw', $p or return;
  local $/;
  my $blob = <$fh>;
  close $fh;
  return unless defined $blob;
  require Storable;
  my $frozen = _bundle_crypt( $blob, $tok );      # token-keyed keystream (XOR)
  my $c = eval { Storable::thaw($frozen) };
  return ( ref $c eq 'HASH' ) ? $c : undef;
}

# Serve a previously-rendered PDF report by token (?pdf=<token>). The bytes were
# stashed in a conv bundle at decode time; this streams them as application/pdf.
# No private-key / p_allowconv gate: the report is only a formatted view of the
# decode result the page already showed.
sub pdf_report_download
{
  my ($query) = @_;
  return 0 unless $HAVE_PDF;
  my $tok = $query->param('pdf');
  return 0 unless defined $tok && $tok =~ /\A[a-f0-9]{32}\z/;
  my $c = conv_bundle_load($tok);
  return 0 unless $c && defined $c->{pdf} && length $c->{pdf};
  my $name = $c->{cn};
  $name = 'certificate' unless defined $name && length $name;
  $name =~ s/[^A-Za-z0-9._-]+/_/g;
  $name = substr( $name, 0, 60 );
  stream_download( $query, "cert-report-$name.pdf", 'application/pdf', $c->{pdf} );
  return 1;
}

# Serve the all-certificates PEM bundle of a keystore by token (?certs=<token>).
# The bytes were stashed in a conv bundle at decode time. No private-key /
# p_allowconv gate: these are the public certificates the page already displayed
# (the same rationale as the PDF report above).
sub emit_all_certs_button
{
  my ( $query, $metas ) = @_;
  my ( @pem, %seen );
  for my $m ( @$metas )
  {
    next unless defined $m->{der} && length $m->{der};
    next if $m->{from_cache} || $m->{from_aia};       # only what is in the store
    next if $seen{ $m->{der} }++;                      # de-duplicate shared CAs
    push @pem, _jks_pem_cert( $m->{der} );
  }
  return unless @pem;
  conv_tmp_reap();
  my $tok = conv_bundle_store( { certs_pem => join( '', @pem ), cn => $metas->[0]{cn} } );
  return unless defined $tok;
  my $url = '/cgi-bin/' . esc($ProgName) . '?certs=' . $tok;
  my $n   = scalar @pem;
  print qq{<div class="tool-section conv-section">\n}
      . qq{<h2 class="tool-section-title">Export all certificates</h2>\n}
      . qq{<div class="action-row"><a class="btn" href="$url">Download all certificates (PEM)</a> }
      . qq{<span class="rev-detail">All $n certificate}
      . ( $n == 1 ? '' : 's' )
      . qq{ in this keystore as a single PEM bundle (public certificates only, no private key).</span></div>\n}
      . qq{</div>\n};
}

sub certs_report_download
{
  my ($query) = @_;
  my $tok = $query->param('certs');
  return 0 unless defined $tok && $tok =~ /\A[a-f0-9]{32}\z/;
  my $c = conv_bundle_load($tok);
  return 0 unless $c && defined $c->{certs_pem} && length $c->{certs_pem};
  my $name = $c->{cn};
  $name = 'keystore' unless defined $name && length $name;
  $name =~ s/[^A-Za-z0-9._-]+/_/g;
  $name = substr( $name, 0, 60 );
  stream_download( $query, "certs-$name.pem", 'application/x-pem-file', $c->{certs_pem} );
  return 1;
}

sub _pw_file
{
  my ( $val, $dir ) = @_;
  $val = '' unless defined $val;
  require File::Temp;
  $dir = conv_tmp_dir() unless defined $dir && length $dir;
  my ( $fh, $p ) = File::Temp::tempfile( 'cvpwXXXXXX',
      DIR => $dir, SUFFIX => '.txt', UNLINK => 0 );
  binmode $fh;
  print $fh $val;
  close $fh;
  chmod 0600, $p;
  return $p;
}

# Choose an OpenSSL "-pass*" argument for a password.
#   non-empty -> file:PATH  (secret kept off the command line; caller unlinks
#                            the path returned as the second value)
#   empty     -> pass:      (empty string on argv is not a secret, and OpenSSL
#                            cannot read a password line from an empty file)
# Returns ( $passarg, $pwfile_or_undef ).
sub _pass_arg
{
  my ( $val, $dir ) = @_;
  if ( defined $val && length $val )
  {
    my $pwf = _pw_file( $val, $dir );
    return ( "file:$pwf", $pwf );
  }
  return ( 'pass:', undef );
}

sub make_pfx
{
  my ( $key, $leaf, $chain, $cn, $pass, $alias ) = @_;
  return ( undef, 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  my $name = _jks_alias( $alias, $cn );          # friendlyName: user alias, else CN
  my $combined = join( "\n", grep { defined && length } ( $key, $leaf, $chain ) ) . "\n";
  require File::Temp;
  require File::Spec;
  my $dir = conv_tmp_dir();      # S7: owner/mode-checked, safe fallback
  my ( $fh, $path ) = eval {
    File::Temp::tempfile( 'cvpfxXXXXXX', DIR => $dir, SUFFIX => '.pem', UNLINK => 0 );
  };
  return ( undef, "temp file error: $@" ) unless $fh;
  # Write the PKCS#12 to a temp file (-out) and read it back, rather than
  # capturing openssl's binary stdout: stdout capture of binary output through
  # IPC::Open3 is unreliable on some platforms (observed: empty result on AIX).
  my ( $ofh, $opath ) = eval {
    File::Temp::tempfile( 'cvp12XXXXXX', DIR => $dir, SUFFIX => '.p12', UNLINK => 0 );
  };
  close $ofh if $ofh;
  my ( $passarg, $pwf ) = _pass_arg( $pass, $dir );   # password via file, not env
  my ( $bytes, $errmsg );
  eval {
    binmode $fh;
    print $fh $combined;
    close $fh;
    # 3.x defaults to AES-256/PBKDF2/SHA256-MAC; PFX_EXPORT_LEGACY emits the old
    # RC2-40/3DES/SHA1 scheme for maximum compatibility (-legacy; 3.x only).
    my @leg = ( $PFX_EXPORT_LEGACY && openssl_cap('legacy_flag') ) ? ( '-legacy' ) : ();
    my ( $out, $err, $rc ) = openssl_capture(
        [ 'pkcs12', '-export', '-in', $path, '-name', $name,
          '-passout', $passarg, '-out', $opath, @leg ] );
    if ( $rc != 0 )
    {
      ( $errmsg = ( defined $err ? $err : '' ) ) =~ s/\s+/ /g;
      $errmsg =~ s/^\s+|\s+$//g;
      $errmsg ||= 'pkcs12 export failed';
    }
    elsif ( defined $opath && -s $opath )
    {
      open my $r, '<:raw', $opath or die "cannot read PKCS#12 output: $!";
      local $/; $bytes = <$r>; close $r;
    }
    else
    {
      ( $errmsg = ( defined $err ? $err : '' ) ) =~ s/\s+/ /g;
      $errmsg =~ s/^\s+|\s+$//g;
      $errmsg ||= 'pkcs12 produced no output';
    }
  };
  my $ex = $@;
  unlink grep { defined } ( $path, $pwf, $opath );  # remove key, password, output
  return ( undef, $ex ) if $ex && !defined $bytes;
  return ( undef, $errmsg ) if defined $errmsg;
  return ( $bytes, undef );
}

# Run keytool and capture ( stdout, stderr, exit-code ). We never rely on
# keytool's stdout for the result (we read the output keystore file); this just
# runs it with no stdin (all passwords are supplied via :file + -noprompt, so
# keytool never blocks on a prompt) and surfaces stderr on failure.
sub keytool_capture
{
  my ($args) = @_;
  return ( '', 'keytool not available', -1 ) unless $HAVE_KEYTOOL;
  require IPC::Open3; require Symbol;
  my ( $wtr, $rdr, $err ) = ( undef, undef, Symbol::gensym() );
  my $pid = eval { IPC::Open3::open3( $wtr, $rdr, $err, $KEYTOOL, @$args ) };
  return ( '', "exec failed: $@", -1 ) unless $pid;
  close $wtr;                      # no stdin: keytool must not wait on a prompt
  local $/;
  my $out = <$rdr>; $out = '' unless defined $out;
  my $e   = <$err>; $e   = '' unless defined $e;
  waitpid( $pid, 0 );
  return ( $out, $e, $? >> 8 );
}

# Build a legacy Java KeyStore (.jks) containing the private key + its
# certificate chain. keytool cannot import loose PEM, so we first build a
# PKCS#12 with openssl (as for the PFX download) and then convert it with
# keytool -importkeystore. The same user-supplied password protects the
# transient p12, the JKS store and the key entry; it is handed to both tools
# only through 0600 files (openssl -pass file:, keytool -*pass:file). Returns
# ( $bytes, undef ) or ( undef, $error ).
# keystore alias: user value, else the leaf CN, else a constant; reduced to a
# safe character set (keytool aliases are case-insensitive; keep it portable).
# True when an alias is safe to hand keytool as an argv value (F1). The JDK
# launcher treats ANY argument beginning with '-' as a flag, wherever it stands
# (e.g. -J-showversion in an option-value position), so an alias read from an
# untrusted keystore that starts with '-' could inject JVM options - code
# execution as the web user. Require a leading alphanumeric and a conservative
# character set that still covers real-world aliases.
sub _alias_safe
{
  my $a = shift;
  return 0 unless defined $a && length $a;
  return ( $a =~ /\A[A-Za-z0-9][A-Za-z0-9._ \@-]*\z/ ) ? 1 : 0;
}

sub _jks_alias
{
  my ( $alias, $cn ) = @_;
  $alias = '' unless defined $alias;
  $cn    = '' unless defined $cn;
  $alias = length $alias ? $alias : ( length $cn ? $cn : 'certificate' );
  $alias =~ s/[^A-Za-z0-9._-]+/_/g;
  $alias =~ s/^[-_.]+//;                          # never start with '-' (keytool flag), '_' or '.'
  $alias =~ s/[-_]+$//;
  $alias = 'certificate' unless length $alias;
  return $alias;
}

#===========================================================================#
# Pure-Perl Java KeyStore (JKS / JCEKS) codec - a CryptX-only alternative to  #
# the external `keytool`. The format is the documented, stable Sun keystore:  #
# a FEEDFEED/CECECECE header, length-prefixed entries, and a trailing SHA-1    #
# store MAC. JKS protects private keys with Sun's SHA-1 keystream; JCEKS with  #
# PBEWithMD5AndTripleDES. Validated byte-for-byte against keytool both ways.   #
#===========================================================================#

# Minimal DER (the only shapes a keystore needs: SEQUENCE, OCTET STRING,       #
# INTEGER, OID, NULL).                                                         #
sub _jks_dlen { my $n = shift; return chr($n) if $n < 0x80; my $b = ''; while ($n) { $b = chr($n & 0xff) . $b; $n >>= 8; } return chr(0x80 | length $b) . $b; }
sub _jks_der  { my ($t,$c) = @_; return chr($t) . _jks_dlen(length $c) . $c; }
sub _jks_dseq { return _jks_der(0x30, join '', @_); }
sub _jks_doct { return _jks_der(0x04, $_[0]); }
sub _jks_dint { my $n = shift; my $b = ''; do { $b = chr($n & 0xff) . $b; $n >>= 8 } while $n; $b = chr(0) . $b if ord(substr($b,0,1)) & 0x80; return _jks_der(0x02, $b); }
# Encode a dotted OID string to its DER value bytes (no tag/length).
sub _jks_oid {
    my @a = split /\./, shift;
    my @o = ( 40 * shift(@a) + shift(@a) );
    for my $n (@a) {
        my @g; my $v = $n;
        do { unshift @g, $v & 0x7f; $v >>= 7 } while $v;
        $g[$_] |= 0x80 for 0 .. $#g - 1;
        push @o, @g;
    }
    return pack 'C*', @o;
}
# Read one TLV at $off -> (tag, content, next-offset).
sub _jks_dtlv {
    my ($buf,$off) = @_;
    my $tag = ord substr($buf,$off,1); $off++;
    my $l = ord substr($buf,$off,1); $off++;
    my $len; if ($l < 0x80) { $len = $l }
    else { my $n = $l & 0x7f; $len = 0; $len = ($len << 8) | ord(substr($buf,$off,1)), $off++ for 1..$n; }
    return ($tag, substr($buf,$off,$len), $off+$len);
}

our $JKS_OID_JKS   = pack('C*', 0x2B,6,1,4,1,0x2A,2,0x11,1,1);   # 1.3.6.1.4.1.42.2.17.1.1
our $JKS_OID_JCEKS = pack('C*', 0x2B,6,1,4,1,0x2A,2,0x13,1);     # 1.3.6.1.4.1.42.2.19.1
our $JKS_OID_RSA   = pack('C*', 0x2A,0x86,0x48,0x86,0xF7,0x0D,1,1,1);   # rsaEncryption
our $JKS_OID_EC    = pack('C*', 0x2A,0x86,0x48,0xCE,0x3D,2,1);         # id-ecPublicKey
our $JKS_MAC_SALT  = 'Mighty Aphrodite';

# Password encodings: UTF-16BE for JKS keystream + the store MAC; 7-bit chars
# for the JCEKS PBE (how SunJCE's PBEKey encodes a password).
sub _jks_pw16 { join '', map { pack 'n', ord $_ } split //, ( defined $_[0] ? $_[0] : '' ); }
sub _jks_pw7  { join '', map { chr( ord($_) & 0x7f ) } split //, ( defined $_[0] ? $_[0] : '' ); }

# Are the CryptX pieces the codec needs present? (All ship with CryptX.)
sub _jks_have {
    return $HAVE_PK && eval {
        require Crypt::Digest::SHA1; require Crypt::Digest::MD5;
        require Crypt::Mode::CBC;    require Crypt::PRNG;  1;
    } ? 1 : 0;
}

# JKS private-key protection: Sun's SHA-1 keystream, salt(20)|XOR|SHA1(pw|plain).
sub _jks_jprotect {
    my ( $plain, $keypass ) = @_;
    require Crypt::Digest::SHA1; require Crypt::PRNG;
    my $salt = Crypt::PRNG::random_bytes(20);
    my $pw = _jks_pw16($keypass);
    my $ks = ''; my $cur = $salt;
    while ( length $ks < length $plain ) { $cur = Crypt::Digest::SHA1::sha1($pw.$cur); $ks .= $cur; }
    my $enc = $plain ^ substr( $ks, 0, length $plain );
    return _jks_dseq( _jks_dseq( _jks_der(0x06,$JKS_OID_JKS), "\x05\x00" ),
                      _jks_doct( $salt . $enc . Crypt::Digest::SHA1::sha1($pw.$plain) ) );
}
sub _jks_junprotect {
    my ( $blob, $keypass ) = @_;
    require Crypt::Digest::SHA1;
    my $salt = substr($blob,0,20); my $dig = substr($blob,-20);
    my $enc  = substr($blob,20,length($blob)-40);
    my $pw = _jks_pw16($keypass);
    my $ks = ''; my $cur = $salt;
    while ( length $ks < length $enc ) { $cur = Crypt::Digest::SHA1::sha1($pw.$cur); $ks .= $cur; }
    my $plain = $enc ^ substr( $ks, 0, length $enc );
    die "wrong key password (JKS integrity check failed)\n"
        unless Crypt::Digest::SHA1::sha1($pw.$plain) eq $dig;
    return $plain;
}

# JCEKS PBEWithMD5AndTripleDES: Sun's MD5 KDF (salt halves, reverse-if-equal)
# -> 24-byte 3DES key + 8-byte IV; DES-EDE-CBC with PKCS#7 padding.
sub _jks_kdf {
    my ( $pw, $salt, $iter ) = @_;
    require Crypt::Digest::MD5;
    my ( $s0, $s1 ) = ( substr($salt,0,4), substr($salt,4,4) );
    $s0 = reverse($s0) if $s0 eq $s1;
    my $d = '';
    for my $half ( $s0, $s1 ) { my $c = $half; $c = Crypt::Digest::MD5::md5($c.$pw) for 1..$iter; $d .= $c; }
    return ( substr($d,0,24), substr($d,24,8) );
}
sub _jks_cprotect {
    my ( $plain, $keypass ) = @_;
    require Crypt::Mode::CBC; require Crypt::PRNG;
    my $salt = Crypt::PRNG::random_bytes(8); my $iter = 200000;
    my ( $key, $iv ) = _jks_kdf( _jks_pw7($keypass), $salt, $iter );
    my $ct = Crypt::Mode::CBC->new('DES_EDE')->encrypt( $plain, $key, $iv );   # PKCS#7 pad
    my $params = _jks_dseq( _jks_doct($salt), _jks_dint($iter) );
    return _jks_dseq( _jks_dseq( _jks_der(0x06,$JKS_OID_JCEKS), $params ), _jks_doct($ct) );
}
sub _jks_cunprotect {
    my ( $enc, $params, $keypass ) = @_;
    require Crypt::Mode::CBC;
    my ( undef, $pseq, undef ) = _jks_dtlv($params,0);
    my ( undef, $salt, $so )   = _jks_dtlv($pseq,0);
    my ( undef, $iterb, undef )= _jks_dtlv($pseq,$so);
    my $iter = 0; $iter = ($iter << 8) | $_ for unpack 'C*', $iterb;
    my ( $key, $iv ) = _jks_kdf( _jks_pw7($keypass), $salt, $iter );
    my $pt = eval { Crypt::Mode::CBC->new('DES_EDE')->decrypt( $enc, $key, $iv ) };  # unpads
    die "wrong key password (JCEKS decrypt failed)\n"
        unless defined $pt && length $pt && substr($pt,0,1) eq "\x30";
    return $pt;
}

# Parse an EncryptedPrivateKeyInfo -> (algorithm OID content, params DER, encData).
sub _jks_epki {
    my ($der) = @_;
    my ( undef, $seq, undef ) = _jks_dtlv($der,0);
    my ( undef, $alg, $o2 )   = _jks_dtlv($seq,0);
    my ( undef, $oid, $o3 )   = _jks_dtlv($alg,0);
    my $params = substr($alg,$o3);
    my ( undef, $enc, undef ) = _jks_dtlv($seq,$o2);
    return ( $oid, $params, $enc );
}

# A CryptX private key -> PKCS#8 PrivateKeyInfo DER (what a keystore stores).
sub _jks_pkcs8 {
    my ($pk) = @_;
    my $ref = ref $pk;
    my $der = $pk->export_key_der('private');
    return $der if $ref =~ /Ed25519|Ed448/;          # CryptX already emits PKCS#8
    if ( $ref =~ /RSA/ ) {                            # PKCS#1 -> PKCS#8
        return _jks_dseq( _jks_dint(0),
            _jks_dseq( _jks_der(0x06,$JKS_OID_RSA), "\x05\x00" ), _jks_doct($der) );
    }
    if ( $ref =~ /ECC/ ) {                            # SEC1 (RFC 5915) -> PKCS#8
        # ECPrivateKey ::= SEQ { version, privateKey OCTET STRING,
        #                        [0] ECParameters OPT, [1] publicKey BIT STRING OPT }
        # The ECParameters (a named-curve OID *or* explicit params - CryptX emits
        # the latter) move up into the AlgorithmIdentifier; the inner key written
        # into the OCTET STRING keeps version+privateKey (+[1] pubkey), minus [0].
        my ( undef, $seq, undef ) = _jks_dtlv($der,0);
        my $o = 0;
        ( undef, my $ver,  $o ) = _jks_dtlv($seq,$o);   # INTEGER version content
        ( undef, my $priv, $o ) = _jks_dtlv($seq,$o);   # OCTET STRING privateKey content
        my ( $params, $pub );
        while ( $o < length $seq ) {
            my ( $tt, $cc, $no ) = _jks_dtlv($seq,$o); $o = $no;
            if    ( $tt == 0xA0 ) { $params = $cc; }     # ECParameters (already a complete TLV)
            elsif ( $tt == 0xA1 ) { $pub = _jks_der(0xA1,$cc); }
        }
        # Prefer the NAMED-curve OID: CryptX emits explicit EC parameters, but
        # Java keystores (and most consumers) accept only named curves. Fall
        # back to whatever the SEC1 [0] carried if the OID is unavailable.
        my $coid = eval { $pk->key2hash->{curve_oid} };
        my $ecparams = ( defined $coid && $coid =~ /\A\d+(?:\.\d+)+\z/ )
            ? _jks_der( 0x06, _jks_oid($coid) )
            : ( defined $params ? $params : "\x05\x00" );
        my $alg   = _jks_dseq( _jks_der(0x06,$JKS_OID_EC), $ecparams );
        my $inner = _jks_dseq( _jks_der(0x02,$ver), _jks_der(0x04,$priv),
                               defined $pub ? $pub : () );
        return _jks_dseq( _jks_dint(0), $alg, _jks_doct($inner) );
    }
    return $der;                                      # DSA / other: best effort
}

# Parse a whole keystore. Returns { type, version, entries=>[{kind,alias,
# der|pkcs8,chain}], mac_ok } or dies on a malformed store.
sub _jks_parse {
    my ( $buf, $storepass, $keypass ) = @_;
    require Crypt::Digest::SHA1;
    $storepass = '' unless defined $storepass;
    $keypass   = $storepass unless defined $keypass && length $keypass;
    my $p = 0;
    my $magic = sprintf '%08x', unpack('N',substr($buf,$p,4)); $p += 4;
    my $type  = $magic eq 'feedfeed' ? 'JKS' : $magic eq 'cececece' ? 'JCEKS'
              : die "not a Java KeyStore (bad magic)\n";
    my $ver = unpack('N',substr($buf,$p,4)); $p += 4;
    die "unsupported keystore version $ver\n" unless $ver == 1 || $ver == 2;
    my $cnt = unpack('N',substr($buf,$p,4)); $p += 4;
    die "keystore entry count looks wrong\n" if $cnt < 0 || $cnt > 100000;
    my @ent;
    for ( 1 .. $cnt ) {
        my $tag = unpack('N',substr($buf,$p,4)); $p += 4;
        my $al  = unpack('n',substr($buf,$p,2)); $p += 2;
        my $alias = substr($buf,$p,$al); $p += $al;
        my ( $dhi, $dlo ) = unpack 'N2', substr($buf,$p,8); $p += 8;   # 8-byte creation date (ms)
        my $created = $dhi * 4294967296 + $dlo;
        if ( $tag == 1 ) {
            my $kl = unpack('N',substr($buf,$p,4)); $p += 4;
            my $prot = substr($buf,$p,$kl); $p += $kl;
            my $nc = unpack('N',substr($buf,$p,4)); $p += 4;
            my @chain;
            for ( 1 .. $nc ) {
                if ( $ver >= 2 ) { my $tl = unpack('n',substr($buf,$p,2)); $p += 2 + $tl; }
                my $cl = unpack('N',substr($buf,$p,4)); $p += 4;
                push @chain, substr($buf,$p,$cl); $p += $cl;
            }
            # Decrypt the key with the key password. A wrong/absent key
            # password must NOT abort the whole parse: the chain certs are
            # stored in clear and listing a store needs only the store
            # password (keytool behaves the same). So capture a per-entry
            # error and leave pkcs8 undef; the extractor reports it, the
            # lister ignores it.
            my ( $oid, $params, $enc ) = _jks_epki($prot);
            my ( $pkcs8, $kerr );
            eval {
                $pkcs8 = $oid eq $JKS_OID_JKS   ? _jks_junprotect($enc,$keypass)
                       : $oid eq $JKS_OID_JCEKS ? _jks_cunprotect($enc,$params,$keypass)
                       : die "unsupported key-protection algorithm in keystore\n";
                1;
            } or do { $kerr = $@; $kerr =~ s/\n.*//s; };
            push @ent, { kind=>'key', alias=>$alias, pkcs8=>$pkcs8, chain=>\@chain, keyerr=>$kerr, created=>$created };
        }
        elsif ( $tag == 2 ) {
            if ( $ver >= 2 ) { my $tl = unpack('n',substr($buf,$p,2)); $p += 2 + $tl; }
            my $cl = unpack('N',substr($buf,$p,4)); $p += 4;
            push @ent, { kind=>'cert', alias=>$alias, der=>substr($buf,$p,$cl), created=>$created }; $p += $cl;
        }
        else { die "unknown keystore entry type $tag\n"; }
    }
    my $mac  = substr($buf,$p,20);
    my $body = substr($buf,0,$p);
    my $ok = Crypt::Digest::SHA1::sha1( _jks_pw16($storepass) . $JKS_MAC_SALT . $body ) eq $mac ? 1 : 0;
    return { type=>$type, version=>$ver, entries=>\@ent, mac_ok=>$ok };
}

# Serialise a keystore. $entries: [{kind=>'key',alias,pkcs8,chain=>[DER..]} |
# {kind=>'cert',alias,der}]. $type: 'JKS' or 'JCEKS'.
sub _jks_build {
    my ( $type, $entries, $storepass, $keypass ) = @_;
    require Crypt::Digest::SHA1;
    $storepass = '' unless defined $storepass;
    $keypass   = $storepass unless defined $keypass && length $keypass;
    my $magic = ( $type && uc $type eq 'JCEKS' ) ? "\xce\xce\xce\xce" : "\xfe\xed\xfe\xed";
    my $jceks = $magic eq "\xce\xce\xce\xce";
    # Entry creation date: Java stores it as a signed 8-byte big-endian count of
    # milliseconds since the epoch. Use "now" (as keytool does) rather than 0,
    # which keytool renders as 01.01.1970. Split into two 32-bit words so it
    # packs correctly on a 32-bit Perl (no 'Q' template needed).
    my $ms    = int( time() ) * 1000;
    my $date  = pack 'N2', int( $ms / 4294967296 ), $ms % 4294967296;
    my $body  = $magic . pack('N',2) . pack('N',scalar @$entries);
    for my $e ( @$entries ) {
        my $alias = $e->{alias}; $alias = '' unless defined $alias;
        if ( $e->{kind} eq 'key' ) {
            my $prot = $jceks ? _jks_cprotect($e->{pkcs8},$keypass) : _jks_jprotect($e->{pkcs8},$keypass);
            $body .= pack('N',1) . pack('n',length $alias) . $alias . $date
                   . pack('N',length $prot) . $prot . pack('N',scalar @{$e->{chain}});
            $body .= pack('n',5) . 'X.509' . pack('N',length $_) . $_ for @{$e->{chain}};
        }
        else {
            $body .= pack('N',2) . pack('n',length $alias) . $alias . $date
                   . pack('n',5) . 'X.509' . pack('N',length $e->{der}) . $e->{der};
        }
    }
    return $body . Crypt::Digest::SHA1::sha1( _jks_pw16($storepass) . $JKS_MAC_SALT . $body );
}

#---------------------------------------------------------------------------#
# Integration glue between the pure-Perl codec and the decode/export paths.  #
#---------------------------------------------------------------------------#

# DER -> PEM (64-column base64 body), for a certificate or a PKCS#8 key.
sub _jks_pem {
    my ( $label, $der ) = @_;
    require MIME::Base64;
    ( my $b64 = MIME::Base64::encode_base64( $der, '' ) ) =~ s/(.{1,64})/$1\n/g;
    return "-----BEGIN $label-----\n$b64-----END $label-----\n";
}
sub _jks_pem_cert { _jks_pem( 'CERTIFICATE', $_[0] ); }
sub _jks_pem_key  { _jks_pem( 'PRIVATE KEY', $_[0] ); }   # PKCS#8

# Which keystore engine to use for this request: an explicit "Do not use Java
# keytool" tick (p_jks_perl) forces pure-Perl; otherwise $JKS_ENGINE decides
# (keytool | perl | auto), and a missing keytool always falls back to Perl.
sub _jks_engine {
    my $query = shift;
    return 'perl' if $query && $query->param('p_jks_perl');
    my $cfg = lc( $JKS_ENGINE // 'keytool' );
    return 'perl'    if $cfg eq 'perl'    && $HAVE_JKS_PERL;
    return 'keytool' if $cfg eq 'keytool' && $HAVE_KEYTOOL;
    return $HAVE_KEYTOOL ? 'keytool' : ( $HAVE_JKS_PERL ? 'perl' : 'keytool' );
}

# Pure-Perl parallel to jks_list(): same 5-tuple contract
# ( \@certs_pem, \@key_aliases, \@all_aliases, $err, $entries ).
sub _jks_list_perl {
    my ( $der, $type, $store_pass, $key_pass ) = @_;
    return ( undef, undef, undef, 'pure-Perl keystore engine needs CryptX' ) unless _jks_have();
    my $st = eval { _jks_parse( $der, $store_pass, $key_pass ) };
    if ( $@ ) { ( my $e = $@ ) =~ s/\n.*//s; return ( undef, undef, undef, $e || 'could not read the keystore' ); }
    return ( undef, undef, undef, 'wrong store password (keystore integrity check failed)' )
        unless $st->{mac_ok};
    my ( @certs, @ka, @all, @entries );
    for my $e ( @{ $st->{entries} } ) {
        push @all, $e->{alias};
        if ( $e->{kind} eq 'key' ) {
            push @ka, $e->{alias};
            my @pem = map { _jks_pem_cert($_) } @{ $e->{chain} };
            push @entries, { alias => $e->{alias}, is_key => 1, certs => \@pem };
            push @certs, @pem;
        }
        else {
            my $pem = _jks_pem_cert( $e->{der} );
            push @entries, { alias => $e->{alias}, is_key => 0, certs => [ $pem ] };
            push @certs, $pem;
        }
    }
    return ( \@certs, \@ka, \@all, undef, \@entries );
}

# Pure-Perl parallel to jks_extract_key()+jks_p12_components(): returns the
# pfx_components()-shaped hashref for one key alias, or ( undef, $error ).
sub _jks_extract_key_perl {
    my ( $der, $store_pass, $key_pass, $alias ) = @_;
    $key_pass = $store_pass unless defined $key_pass && length $key_pass;
    my $st = eval { _jks_parse( $der, $store_pass, $key_pass ) };
    if ( $@ ) { ( my $e = $@ ) =~ s/\n.*//s; return ( undef, $e || 'could not read the keystore' ); }
    my ($ent) = grep { $_->{kind} eq 'key' && $_->{alias} eq $alias } @{ $st->{entries} };
    return ( undef, "no private-key entry for alias '$alias'" ) unless $ent;
    return ( undef, 'Wrong key password for this alias.' ) if $ent->{keyerr} || !defined $ent->{pkcs8};
    my @blocks = ( _jks_pem_key( $ent->{pkcs8} ), map { _jks_pem_cert($_) } @{ $ent->{chain} } );
    my $c = pem_components( \@blocks, undef );
    return $c ? ( $c, undef ) : ( undef, "could not assemble the key for alias '$alias'" );
}

# Pure-Perl parallel to make_jks(): build a JKS (or JCEKS) store from PEM input.
# Same ( $bytes, $error ) contract. $store_type is 'JKS' (default) or 'JCEKS'.
sub make_jks_perl {
    my ( $key, $leaf, $chain, $cn, $pass, $alias, $store_type ) = @_;
    return ( undef, 'pure-Perl keystore engine needs CryptX' ) unless _jks_have();
    my ( $pk ) = load_pk( $key, undef );         # load_pk returns ( $pk, $class )
    return ( undef, 'could not read the private key' ) unless $pk;
    my $pkcs8 = eval { _jks_pkcs8($pk) };
    return ( undef, 'could not encode the private key (PKCS#8)' ) unless defined $pkcs8 && length $pkcs8;
    my @chain_der;
    for my $pem ( extract_blocks( join "\n", grep { defined && length } ( $leaf, $chain ) ) ) {
        my $d = eval { MIME::Base64::decode_base64( $pem->[1] ) };
        push @chain_der, $d if defined $d && length $d;
    }
    return ( undef, 'no leaf certificate to store with the key' ) unless @chain_der;
    my $ent = [ { kind => 'key', alias => _jks_alias( $alias, $cn ),
                  pkcs8 => $pkcs8, chain => \@chain_der } ];
    my $bytes = eval { _jks_build( ( $store_type && uc $store_type eq 'JCEKS' ) ? 'JCEKS' : 'JKS',
                                   $ent, defined $pass ? $pass : '', defined $pass ? $pass : '' ) };
    return ( undef, 'keystore serialisation failed' ) unless defined $bytes && length $bytes;
    return ( $bytes, undef );
}

# Export-path shim: pick the keytool or pure-Perl builder, and pass the chosen
# store format (JKS default, JCEKS). Both builders take $store_type last.
sub _jks_make_dispatch {
    my ( $query, @args ) = @_;
    my $fmt = uc( scalar $query->param('out_jksfmt') // 'JKS' );
    $fmt = 'JKS' unless $fmt eq 'JCEKS';
    push @args, $fmt;
    return _jks_engine($query) eq 'perl' ? make_jks_perl(@args) : make_jks(@args);
}

# File extension for the chosen keystore format.
sub _jks_fmt_ext {
    my $query = shift;
    return ( uc( scalar $query->param('out_jksfmt') // '' ) eq 'JCEKS' ) ? 'jceks' : 'jks';
}

sub make_jks
{
  my ( $key, $leaf, $chain, $cn, $pass, $alias, $store_type ) = @_;
  return ( undef, 'OpenSSL not available' )  unless $HAVE_OPENSSL;
  return ( undef, 'keytool not available (set $KEYTOOL)' ) unless $HAVE_KEYTOOL;
  my $dest = ( $store_type && uc $store_type eq 'JCEKS' ) ? 'JCEKS' : 'JKS';
  $pass = '' unless defined $pass;
  return ( undef, 'A keystore password of at least 6 characters is required (JKS/keytool minimum).' )
      unless length $pass >= 6;

  $alias = _jks_alias( $alias, $cn );

  require File::Temp;
  require File::Spec;
  my $dir = conv_tmp_dir();      # S7: owner/mode-checked, safe fallback
  my $combined = join( "\n", grep { defined && length } ( $key, $leaf, $chain ) ) . "\n";

  my ( $pfh,   $ppath ) = eval { File::Temp::tempfile( 'cvjksXXXXXX', DIR => $dir, SUFFIX => '.pem', UNLINK => 0 ) };
  return ( undef, "temp file error: $@" ) unless $pfh;
  my ( $p12fh, $p12 )   = eval { File::Temp::tempfile( 'cvjksXXXXXX', DIR => $dir, SUFFIX => '.p12', UNLINK => 0 ) };
  close $p12fh if $p12fh;
  my ( $jfh,   $jks )   = eval { File::Temp::tempfile( 'cvjksXXXXXX', DIR => $dir, SUFFIX => '.jks', UNLINK => 0 ) };
  close $jfh if $jfh;

  my ( $passarg, $pwf ) = _pass_arg( $pass, $dir );   # ( "file:PATH", PATH )
  my ( $bytes, $errmsg );
  eval {
    binmode $pfh; print $pfh $combined; close $pfh;

    # 1) PEM -> PKCS#12. This p12 is transient and immediately re-imported by
    #    keytool; on a 3.x openssl, build it with the legacy scheme so IBM SDK
    #    Java 8 keytool can read it (its PKCS#12 support predates PBES2/AES-256).
    my @leg = openssl_cap('legacy_flag') ? ( '-legacy' ) : ();
    my ( undef, $e1, $rc1 ) = openssl_capture(
        [ 'pkcs12', '-export', '-in', $ppath, '-name', $alias,
          '-passout', $passarg, '-out', $p12, @leg ] );
    if ( $rc1 != 0 || !( -s $p12 ) )
    {
      ( $errmsg = ( defined $e1 ? $e1 : '' ) ) =~ s/\s+/ /g;
      $errmsg =~ s/^\s+|\s+$//g;
      $errmsg ||= 'pkcs12 export failed';
      die "pfx\n";
    }

    # 2) PKCS#12 -> JKS. keytool would try to LOAD an existing dest file, so
    #    remove the empty temp first and let keytool create a fresh keystore.
    unlink $jks;
    my ( undef, $e2, $rc2 ) = keytool_capture(
        [ '-importkeystore', '-noprompt',
          '-srckeystore',  $p12, '-srcstoretype',  'PKCS12',
          '-srcstorepass:file', $pwf, '-srckeypass:file',  $pwf,
          '-destkeystore', $jks, '-deststoretype', $dest,
          '-deststorepass:file', $pwf, '-destkeypass:file', $pwf,
          '-alias', $alias ] );
    if ( $rc2 != 0 || !( -s $jks ) )
    {
      ( $errmsg = ( defined $e2 ? $e2 : '' ) ) =~ s/\s+/ /g;
      $errmsg =~ s/^\s+|\s+$//g;
      # keytool's JKS "proprietary format" note is informational, not an error.
      $errmsg =~ s/\bWarning:.*$//;
      $errmsg =~ s/^\s+|\s+$//g;
      $errmsg ||= 'keytool import failed';
      die "jks\n";
    }

    open my $r, '<:raw', $jks or die "cannot read keystore output: $!";
    local $/; $bytes = <$r>; close $r;
  };
  my $ex = $@;
  unlink grep { defined } ( $ppath, $p12, $jks, $pwf );   # key, p12, jks, password
  return ( undef, $errmsg ) if defined $errmsg;
  return ( undef, $ex ) if $ex && !defined $bytes;
  return ( $bytes, undef );
}

# Run keytool capturing its STDOUT and STDERR via temp-file redirection (not an
# IPC::Open3 pipe). Unlike keytool_capture(), this is used where we actually
# consume keytool's STDOUT (the JKS import listing): under mod_perl the standard
# handles are tied to Apache and an Open3 stdout pipe can come back empty, so we
# fork/exec with STDOUT/STDERR redirected to 0600 temp files and read them back.
# Returns ( $stdout, $stderr, $exit_code ).
sub keytool_capture_out
{
  my ($args) = @_;
  return ( '', 'keytool not available', -1 ) unless $HAVE_KEYTOOL;
  require File::Temp;
  require POSIX;
  my $dir = conv_tmp_dir();
  my ( $ofh, $op ) = eval { File::Temp::tempfile( 'ktoutXXXXXX', DIR => $dir, UNLINK => 0 ) };
  my ( $efh, $ep ) = eval { File::Temp::tempfile( 'kterrXXXXXX', DIR => $dir, UNLINK => 0 ) };
  unless ( $ofh && $efh ) { unlink grep { defined } ( $op, $ep ); return ( '', "temp file error: $@", -1 ); }
  chmod 0600, $op, $ep;

  my $pid = fork();
  if ( !defined $pid )
  {
    close $ofh; close $efh; unlink $op, $ep;
    return ( '', "fork failed: $!", -1 );
  }
  if ( $pid == 0 )
  {
    # child: redirect the real OS descriptors 0/1/2 to the temp files, so the
    # exec'd keytool inherits them. Under mod_perl the Perl STD* handles are tied
    # and need not sit on fds 0/1/2, so we dup at the fd level (POSIX::dup2),
    # not via `open STDOUT` - otherwise keytool's stdout would still go to Apache.
    open my $dn, '<', '/dev/null';
    POSIX::dup2( fileno($dn),  0 ) if $dn;
    POSIX::dup2( fileno($ofh), 1 );
    POSIX::dup2( fileno($efh), 2 );
    { exec( $KEYTOOL, @$args ) };      # block form avoids the "unreachable" warning
    POSIX::_exit(127);                 # exec failed; _exit avoids mod_perl END/DESTROY
  }
  close $ofh; close $efh;
  waitpid( $pid, 0 );
  my $rc = $? >> 8;
  my $out = do { local $/; open my $r, '<', $op or return ( '', "read failed: $!", -1 ); my $d = <$r>; close $r; defined $d ? $d : '' };
  my $e   = do { local $/; open my $r, '<', $ep or return ( '', "read failed: $!", -1 ); my $d = <$r>; close $r; defined $d ? $d : '' };
  unlink $op, $ep;
  return ( $out, $e, $rc );
}

#------------------------------------------------------------------------------#
# Java KeyStore (JKS / JCEKS) IMPORT                                           #
#                                                                              #
# There is no OpenSSL / pure-Perl reader for these proprietary Java formats, so#
# import is a keytool bridge:                                                  #
#   Tier A - every certificate, with the STORE password alone:                 #
#            keytool -list -rfc  ->  PEM certs  ->  the normal decode_one path.#
#            In JKS a certificate carries no password (only private keys do),  #
#            so one store password lists a whole truststore.                   #
#   Tier B - one private key BY ALIAS (conversion-gated, HTTPS only):          #
#            keytool -importkeystore -srcalias A  ->  PKCS#12  ->  the existing#
#            PFX component / conversion path. keytool applies ONE -srckeypass  #
#            per run, so a store with several keys under different passwords is#
#            handled one alias at a time (the inventory lists the key aliases).#
# All passwords reach keytool only through 0600 files (:file), never argv/env. #
#------------------------------------------------------------------------------#

# Identify a Java KeyStore by its magic number. Returns 'JKS', 'JCEKS' or undef
# (undef => not a Java keystore we handle; PKCS#12 starts with 0x30 and goes
# through the PFX path instead).
sub jks_detect_type
{
  my ($der) = @_;
  return undef unless defined $der && length $der >= 4;
  my $m = substr( $der, 0, 4 );
  return 'JKS'   if $m eq "\xFE\xED\xFE\xED";
  return 'JCEKS' if $m eq "\xCE\xCE\xCE\xCE";
  return undef;
}

# keytool invocations are locale-forced to English so our parsing of the entry
# listing never depends on the server's JVM locale.
sub _keytool_en
{
  return ( '-J-Duser.language=en', '-J-Duser.country=US' );
}

# Extract every PEM certificate from keytool output. keytool is inconsistent
# about streams (errors on stdout; IBM Java 8 emits -rfc certs on stderr while
# OpenJDK uses stdout), so callers pass stdout and stderr concatenated.
sub _jks_extract_certs
{
  my ($text) = @_;
  $text = '' unless defined $text;
  my @c;
  while ( $text =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/sg )
  { push @c, $1; }
  return \@c;
}

# Parse a plain `keytool -list` listing into ( \@all_aliases, \@key_aliases ).
# Entry-type token varies by vendor: OpenJDK/Oracle say "PrivateKeyEntry",
# IBM Java 8 (IBMJCE) says "keyEntry"; both mean a private-key entry. The alias
# is the first comma-delimited field (date fields contain commas too).
sub _jks_inventory
{
  my ($text) = @_;
  $text = '' unless defined $text;
  my ( @all, @keys );
  for my $ln ( split /\n/, $text )
  {
    next unless $ln =~ /\b(PrivateKeyEntry|keyEntry|trustedCertEntry)\b/;
    my $tok = $1;
    my ($alias) = $ln =~ /^\s*(.+?),\s/;
    $alias = $ln unless defined $alias;
    $alias =~ s/^\s+|\s+$//g;
    next unless length $alias;
    push @all, $alias;
    push @keys, $alias if $tok eq 'PrivateKeyEntry' || $tok eq 'keyEntry';
  }
  return ( \@all, \@keys );
}

# Group `keytool -list -rfc` output into per-alias "slots" so the certificate
# display can be labelled with the alias each cert belongs to - essential when a
# store holds several keys and the user must know which alias (and key password)
# to extract. Returns [ { alias, is_key, certs => [PEM,...] }, ... ] in listing
# order. "Alias name:" is locale-forced to English (see _keytool_en).
sub _jks_entries
{
  my ( $text, $key_set ) = @_;
  $text    = ''  unless defined $text;
  $key_set = {}  unless ref $key_set eq 'HASH';
  my @entries;
  my @parts = split /^Alias name:[ \t]*/m, $text;
  shift @parts;                                  # preamble before the first alias
  for my $p (@parts)
  {
    my ($alias) = $p =~ /\A(.*)/;                 # first line is the alias name
    $alias = '' unless defined $alias;
    $alias =~ s/\s+\z//;
    my @certs;
    while ( $p =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/sg )
    { push @certs, $1; }
    next unless @certs;
    push @entries, { alias => $alias, is_key => ( $key_set->{$alias} ? 1 : 0 ), certs => \@certs };
  }
  return \@entries;
}

# Map a keytool failure (stderr) to a short, safe message.
sub _jks_keytool_err
{
  my ( $e, $default ) = @_;
  $e = '' unless defined $e;
  $e =~ s/^Picked up JAVA_TOOL_OPTIONS:.*$//mg;   # JVM launcher noise, not an error
  ( my $flat = $e ) =~ s/\s+/ /g;
  $flat =~ s/^\s+|\s+$//g;
  return 'Wrong store password, or the keystore integrity check failed.'
      if $flat =~ /password was incorrect|tampered|integrity|HMAC|failed to decrypt safe contents/i;
  return 'Wrong key password for this alias.'
      if $flat =~ /Cannot recover key|Get Key failed|UnrecoverableKey|recover.*key/i;
  $flat =~ s/\bWarning:.*$//;                 # drop keytool's "proprietary format" note
  # Never echo temp paths or launcher internals to the browser (F1): strip our
  # temp-file paths, common filesystem roots and any "Illegal option" / JVM
  # property echo before returning an unmatched message.
  $flat =~ s{\S*/(?:cv\w+|ocsp_\w+|ktout|kterr)\S*}{<temp file>}gi;
  $flat =~ s{/(?:tmp|var|www|home|opt|usr|etc)/\S+}{<path>}gi;
  $flat =~ s{\bIllegal option:.*$}{invalid keytool argument}i;
  $flat =~ s{\b(?:java\.home|user\.(?:name|dir)|os\.version)\s*=\s*\S+}{}gi;
  $flat =~ s/^\s+|\s+$//g;
  return length $flat ? $flat : ( $default || 'keytool failed' );
}

# Tier A: list a keystore with the store password only.
# Returns ( \@cert_pems, \@key_aliases, \@all_aliases, undef, \@entries )  or
#         ( undef, undef, undef, $error ). \@entries groups the certs by alias.
sub jks_list
{
  my ( $jks_path, $type, $store_pass ) = @_;
  return ( undef, undef, undef, 'keytool not available (set $KEYTOOL)' ) unless $HAVE_KEYTOOL;
  my $dir = conv_tmp_dir();
  my $spf = _pw_file( defined $store_pass ? $store_pass : '', $dir );

  my @common = ( '-keystore', $jks_path, '-storetype', $type,
                 '-storepass:file', $spf, _keytool_en() );

  my ( @certs, @key_aliases, @all_aliases, $entries, $err );
  eval {
    # certificates (RFC/PEM) - store password only, no key password needed
    my ( $out, $e, $rc ) = keytool_capture_out( [ '-list', '-rfc', @common ] );
    # keytool is inconsistent about streams (errors on stdout; IBM Java 8 puts
    # -rfc certs on stderr, OpenJDK on stdout), so scan both for certs and errors.
    my $both = "$out\n$e";
    if ( $rc != 0 ) { $err = _jks_keytool_err( $both, 'could not read the keystore' ); die "x\n"; }
    @certs = @{ _jks_extract_certs($both) };

    # entry inventory (plain -list): one line per alias, ending in the entry type.
    my ( $lout, $le, $lrc ) = keytool_capture_out( [ '-list', @common ] );
    if ( $lrc == 0 )
    {
      ( my $all, my $keys ) = _jks_inventory( "$lout\n$le" );
      @all_aliases = @$all;
      @key_aliases = @$keys;
    }
    $entries = _jks_entries( $both, { map { $_ => 1 } @key_aliases } );
  };
  unlink $spf if defined $spf;
  return ( undef, undef, undef, $err ) if defined $err;
  return ( \@certs, \@key_aliases, \@all_aliases, undef, $entries );
}

# Tier B: extract ONE private-key entry (by alias) to an in-memory PKCS#12.
# Returns ( $p12_bytes, $p12_pass, undef ) or ( undef, undef, $error ).
# The destination PKCS#12 password is an ephemeral random token - it never
# leaves the server and is handed straight to pfx_components().
sub jks_extract_key
{
  my ( $jks_path, $type, $store_pass, $key_pass, $alias ) = @_;
  return ( undef, undef, 'keytool not available (set $KEYTOOL)' ) unless $HAVE_KEYTOOL;
  # F1: never pass an option-looking alias to keytool as -srcalias.
  return ( undef, undef, 'alias contains characters that cannot be safely passed to keytool' )
      unless _alias_safe($alias);
  $key_pass = ( defined $key_pass && length $key_pass ) ? $key_pass : $store_pass;
  my $dir  = conv_tmp_dir();
  my $dpw  = conv_rand_token(16);           # ephemeral PKCS#12 password (>=6 for keytool)
  return ( undef, undef, 'no secure randomness available' ) unless defined $dpw;

  my $spf  = _pw_file( defined $store_pass ? $store_pass : '', $dir );
  my $kpf  = _pw_file( defined $key_pass   ? $key_pass   : '', $dir );
  my $dpf  = _pw_file( $dpw, $dir );

  require File::Temp;
  my ( $p12fh, $p12 ) = eval { File::Temp::tempfile( 'cvjksXXXXXX', DIR => $dir, SUFFIX => '.p12', UNLINK => 0 ) };
  close $p12fh if $p12fh;

  my ( $bytes, $err );
  eval {
    unlink $p12;                             # let keytool create a fresh dest
    my ( $out, $e, $rc ) = keytool_capture_out(
        [ '-importkeystore', '-noprompt',
          '-srckeystore',  $jks_path, '-srcstoretype', $type,
          '-srcstorepass:file', $spf, '-srcalias', $alias, '-srckeypass:file', $kpf,
          '-destkeystore', $p12, '-deststoretype', 'PKCS12',
          '-deststorepass:file', $dpf, '-destkeypass:file', $dpf,
          _keytool_en() ] );
    if ( $rc != 0 || !( -s $p12 ) ) { $err = _jks_keytool_err( "$out\n$e", 'key extraction failed' ); die "x\n"; }
    # Some keytool builds exit 0 on a wrong source key password and still create a
    # destination keystore that holds no recoverable private key. Confirm a private
    # key is actually present; if not, report it as a key-password failure so a bad
    # password never yields bytes. The check uses the openssl binary rather than
    # "keytool -list": keytool localizes and varies the entry-type label by vendor
    # (the IBM JDK on AIX does not print "PrivateKeyEntry"), which rejected valid
    # extractions. It is fail-safe: only a clean openssl read (rc 0) that finds no
    # PRIVATE KEY block counts as a failure; if openssl is unavailable or cannot
    # parse the p12, the extraction is trusted (keytool already returned 0).
    if ( $HAVE_OPENSSL )
    {
        my ( $vout, $ve, $vrc ) = openssl_exec(
            [ 'pkcs12', '-in', $p12, '-nocerts', '-nodes',
              '-passin', 'file:' . $dpf ] );
        if ( defined $vrc && $vrc == 0
             && ( !defined $vout
                  || $vout !~ /-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----/ ) )
        {
            $err = 'Wrong key password for this alias.';
            die "x\n";
        }
    }
    open my $r, '<:raw', $p12 or die "cannot read extracted keystore: $!";
    local $/; $bytes = <$r>; close $r;
  };
  unlink grep { defined } ( $spf, $kpf, $dpf, $p12 );
  return ( undef, undef, $err ) if defined $err;
  return ( $bytes, $dpw, undef );
}

# Read key + certificates out of a PKCS#12 using the openssl BINARY (not
# Crypt::OpenSSL::PKCS12). keytool's p12 carries an IBM bag attribute
# (1.3.18.0.2.28.24 = IBM_SDK_JAVA_8_PKCS12) that the Perl XS module chokes on,
# while the openssl command-line reads it fine - and openssl_exec() already
# captures reliably under mod_perl (fork/exec + temp files). Returns the same
# component hashref pfx_components() does, or undef.
sub jks_p12_components
{
  my ( $der, $pass ) = @_;
  return undef unless $HAVE_OPENSSL && defined $der && length $der;
  # _pfx_extract_cli drives the openssl binary (with the 3.x -legacy retry for
  # keytool's older PBE) and returns the key + certificate PEM blocks; the key
  # material only ever lands in its 0600 temp output, never the page.
  my ( $blocks ) = _pfx_extract_cli( $der, $pass );
  return ( $blocks && @$blocks ) ? pem_components( $blocks, undef ) : undef;
}

# Orchestrate a JKS/JCEKS decode. Returns ( $html, \@meta, $conv ) where $conv
# is undef (no key entries), { need_https => 1 } (keys present but connection not
# secure), { error => MSG } (ambiguous/failed extraction) or
# { components => <hashref>, alias => A }. The key is extracted (to show its
# public parameters) whenever the connection is secure, exactly as a PFX decode
# does; the "Allow conversion" checkbox then gates only the download panel.
sub decode_jks
{
  my ( $der, $type, $store_pass, $key_pass, $alias, $do_crl, $https, $engine ) = @_;
  $do_crl    = 0  unless $do_crl;
  $https     = 0  unless $https;
  $alias     = '' unless defined $alias;
  $engine    = 'keytool' unless defined $engine && $engine eq 'perl';
  my @meta;

  require File::Temp;
  my $dir = conv_tmp_dir();
  my ( $kfh, $kpath ) = eval { File::Temp::tempfile( 'cvjksXXXXXX', DIR => $dir, SUFFIX => '.ks', UNLINK => 0 ) };
  return ( qq{<div class="cert-error">Temporary file error.</div>\n}, \@meta, undef )
      unless $kfh;
  binmode $kfh; print $kfh $der; close $kfh;

  my ( $html, $conv );
  {
    my ( $certs, $key_aliases, $all_aliases, $err, $entries ) =
        $engine eq 'perl'
        ? _jks_list_perl( $der, $type, $store_pass, $key_pass )
        : jks_list( $kpath, $type, $store_pass );
    if ( defined $err )
    {
      $html = qq{<div class="cert-error">} . esc($err) . qq{</div>\n};
    }
    else
    {
      my $nkey  = scalar @$key_aliases;
      my $ncert = scalar @$certs;

      $html  = qq{<div class="tool-section">\n}
             . qq{<h2 class="tool-section-title">Java KeyStore</h2>\n}
             . qq{<table class="kv">\n};
      $html .= row_text( 'Store type',  $type );
      $html .= row( 'Store password', qq{<span class="st-success">verified</span>} );
      $html .= row_text( 'Entries',     scalar @$all_aliases ) if @$all_aliases;
      $html .= row_text( 'Certificates', $ncert );
      $html .= row_text( 'Private keys', $nkey );
      if ($nkey)
      {
        $html .= row( 'Key aliases',
            join( ', ', map { qq{<code>} . esc($_) . qq{</code>} } @$key_aliases ) );
      }
      $html .= "</table>\n</div>\n";

      # Tier A: decode every certificate. When we have the per-alias grouping,
      # head each slot with its alias + entry type so a multi-key store makes
      # clear which alias (and key password) holds which certificate. Fall back
      # to a flat list if the grouping could not be parsed.
      my $cert_n = 0;
      my $show_slots = ( $entries && @$entries ) ? 1 : 0;
      # Submission set first (issuer source for the SCT/CRL checks in decode_one).
      {
        my @sub_blocks = $show_slots
          ? map { extract_blocks($_) } map { @{ $_->{certs} } } @$entries
          : extract_blocks( join( "\n", @$certs ) );
        for my $b (@sub_blocks)
        {
          my $der = eval { MIME::Base64::decode_base64( $b->[1] ) };
          push @REQ_CERT_DERS, $der if defined $der && length $der;
        }
      }
      if ($show_slots)
      {
        for my $ent (@$entries)
        {
          my $kind = $ent->{is_key} ? 'private-key entry' : 'trusted certificate';
          $html .= qq{<p class="jks-slot">Alias <code>} . esc( $ent->{alias} )
                 . qq{</code> &mdash; $kind</p>\n};
          for my $pem ( @{ $ent->{certs} } )
          {
            for my $b ( extract_blocks($pem) )
            {
              my ( $label, $body ) = @{$b};
              my ( $h, $m ) = decode_one( $body, ++$cert_n, $do_crl );
              $html .= $h;
              push @meta, $m if $m;
            }
          }
        }
      }
      else
      {
        for my $b ( extract_blocks( join( "\n", @$certs ) ) )
        {
          my ( $label, $body ) = @{$b};
          my ( $h, $m ) = decode_one( $body, ++$cert_n, $do_crl );
          $html .= $h;
          push @meta, $m if $m;
        }
      }

      # Tier B: resolve a key alias and extract it. Key material is only touched
      # over HTTPS (it is written to a 0600 temp file, never the page). The
      # extraction runs regardless of "Allow conversion" so the key's public
      # parameters can be shown like a PFX decode; downloads are gated later.
      if ($nkey)
      {
        if ( !$https )
        {
          $conv = { need_https => 1 };
        }
        else
        {
          my $target;
          if ( length $alias )
          {
            if ( grep { $_ eq $alias } @$key_aliases ) { $target = $alias; }
            else
            {
              $conv = { error => "Alias '$alias' is not a private-key entry. Private-key aliases: "
                               . join( ', ', @$key_aliases ) . '.' };
            }
          }
          elsif ( $nkey == 1 ) { $target = $key_aliases->[0]; }
          else
          {
            $conv = { error => "This keystore holds $nkey private keys ("
                             . join( ', ', @$key_aliases )
                             . '). keytool applies one key password per run, so enter one of these in the "Key alias" field (with its key password) to extract it.' };
          }

          # F1: refuse an option-looking alias before it reaches keytool argv.
          if ( defined $target && !_alias_safe($target) )
          {
            $conv   = { error => "Alias '" . esc($target) . "' contains characters that "
                      . 'cannot be safely passed to keytool and is not supported for extraction.' };
            $target = undef;
          }

          if ( defined $target && $engine eq 'perl' )
          {
            my ( $c, $e2 ) = _jks_extract_key_perl( $der, $store_pass, $key_pass, $target );
            if ( defined $e2 ) { $conv = { error => "Alias '$target': " . $e2 }; }
            else { $conv = { components => $c, alias => $target }; }
          }
          elsif ( defined $target )
          {
            my ( $p12, $p12pass, $e2 ) = jks_extract_key( $kpath, $type, $store_pass, $key_pass, $target );
            if ( defined $e2 ) { $conv = { error => "Alias '$target': " . $e2 }; }
            else
            {
              my $c = jks_p12_components( $p12, $p12pass );
              undef $p12;                    # drop key material from memory asap
              $conv = $c ? { components => $c, alias => $target }
                         : { error => "Could not read the key extracted for alias '$target'." };
            }
          }
        }
      }
    }
  }
  unlink $kpath if defined $kpath;
  return ( $html, \@meta, $conv );
}

# stream a file as a download and stop
sub stream_download
{
  my ( $query, $filename, $mime, $bytes ) = @_;
  my @hdr = (
      -type                   => $mime,
      -attachment             => $filename,
      -X_Content_Type_Options => 'nosniff',
      -'Cache-Control' => 'no-store, no-cache, must-revalidate, private',
      -Pragma         => 'no-cache',
      -Expires        => '0',
      -Content_length => length($bytes),
  );
  push @hdr, ( '-Strict_Transport_Security' => $HSTS )
      if length $HSTS && is_https($query);          # HTTPS-only (F2)
  print $query->header(@hdr);
  binmode STDOUT;
  print $bytes;
}

# tiny helper: base64 decode a posted component field
# normalise an input blob (uploaded file or pasted text) to PEM the decoder
# understands. PEM passes through; PKCS#7 (PEM or DER) and binary DER
# certificates / keys / CSRs are converted via openssl when available; with
# no openssl a binary DER certificate is still wrapped directly. Non-PEM text
# passes through unchanged (so "no PEM block" is still reported for garbage).
# Does a DER blob look like a PKCS#8 EncryptedPrivateKeyInfo?
#   SEQUENCE { AlgorithmIdentifier SEQUENCE { OID, ... }, encryptedData OCTET STRING }
# A certificate's first inner element (tbsCertificate) starts with [0]/INTEGER,
# not an OID, and its second element is a SEQUENCE - so this does not misfire
# on certificates or on unencrypted keys.
sub _is_enc_pkcs8_der
{
  my $b = shift;
  return 0 unless defined $b && length($b) > 8;
  my $ok = eval {
    my ( $t,  $hl )               = _tlv( $b, 0 );        return 0 unless $t  == 0x30;
    my ( $t1, $h1, undef, $tot1 ) = _tlv( $b, $hl );      return 0 unless $t1 == 0x30;  # AlgId
    my ( $ta )                    = _tlv( $b, $hl + $h1 );return 0 unless $ta == 0x06;  # OID first
    my ( $t2 )                    = _tlv( $b, $hl + $tot1 );                             # 2nd element
    return 0 unless defined $t2 && $t2 == 0x04;                                         # OCTET STRING
    1;
  };
  return $ok ? 1 : 0;
}

#------------------------------------------------------------------------------#
# Cisco IOS / IOS-XE / ASA configuration certificate extraction.                #
#                                                                               #
# Such configs embed certificates as a hex dump of the DER, under              #
#   crypto [pki|ca] certificate chain <name>                                    #
#    certificate [ca|self-signed|...] <serial-hex>                              #
#       30820560 30820348 ...   (whitespace-separated hex, the DER bytes)       #
#      quit                                                                     #
# The serial on the "certificate" line is metadata, NOT part of the DER; the    #
# DER starts on the next line. We collect the hex between the certificate line  #
# and "quit", strip everything that is not a hex digit, and pack to DER.        #
#------------------------------------------------------------------------------#
sub _cisco_extract_certs
{
  my ($text) = @_;
  return () unless defined $text;
  my @out;
  my $chain = '';
  my @L = split /\r?\n/, $text;
  my $i = 0;
  while ( $i <= $#L )
  {
    my $ln = $L[$i];
    if ( $ln =~ /^\s*crypto\s+(?:pki|ca)\s+certificate\s+chain\s+(\S+)/i )
    {
      $chain = $1; $i++; next;
    }
    # "certificate [ca|self-signed|rsa|router] <serial-hex>"
    if ( $ln =~ /^\s*certificate\s+(?:(ca|self-signed|rsa|router)\s+)?([0-9A-Fa-f]+)\s*$/i )
    {
      my $kind = defined $1 ? lc $1 : 'identity';
      my $serial = lc $2;
      my $hex = '';
      $i++;
      while ( $i <= $#L && $L[$i] !~ /^\s*quit\s*$/i )
      {
        last if $L[$i] =~ /^\s*certificate\s+/i;      # defensive: next block without quit
        ( my $h = $L[$i] ) =~ s/[^0-9A-Fa-f]//g;
        $hex .= $h;
        $i++;
      }
      $i++ if $i <= $#L && $L[$i] =~ /^\s*quit\s*$/i;  # consume the quit line
      # A real certificate is a DER SEQUENCE with a long-form length (> 127 bytes),
      # i.e. it begins 30 81 / 30 82 / 30 83 / 30 84. This rejects stray hex.
      if ( length($hex) % 2 == 0 && $hex =~ /^30(?:81|82|83|84)/i )
      {
        push @out, { der => pack( 'H*', $hex ), chain => $chain, kind => $kind, serial => $serial };
      }
      next;
    }
    $i++;
  }
  return @out;
}

# Extract every embedded certificate from a Cisco config and return them as a
# concatenated PEM bundle (empty string when none are found), so the result
# flows through the normal decode pipeline (full decode, chain analysis, the
# Structure view, and PEM/DER download).
sub _cisco_to_pem
{
  my ($text) = @_;
  my $out = '';
  for my $c ( _cisco_extract_certs($text) )
  {
    my $b64 = MIME::Base64::encode_base64( $c->{der}, '' );
    $b64 =~ s/(.{64})/$1\n/g;
    $b64 =~ s/\n\z//;
    $out .= "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n";
  }
  return $out;
}

sub normalize_blob
{
  my $b = shift;
  return '' unless defined $b && length $b;
  if ( $b =~ /-----BEGIN PKCS7-----/ )
  {
    my ($o) = openssl_run( [qw(pkcs7 -print_certs)], $b );
    return ( defined $o && $o =~ /BEGIN CERTIFICATE/ ) ? $o : '';
  }
  if ( substr( $b, 0, 1 ) eq "\x30" )            # binary DER (SEQUENCE)
  {
    if ($HAVE_OPENSSL)
    {
      for my $args ( [qw(pkcs7 -inform DER -print_certs)],
                     [qw(x509  -inform DER)],
                     [qw(crl   -inform DER)],
                     [qw(req   -inform DER)],
                     [qw(pkey  -inform DER)] )     # unencrypted key only (no passphrase here)
      {
        my ($o) = openssl_run( $args, $b );
        return $o if defined $o && $o =~ /-----BEGIN /;
      }
    }
    # An encrypted PKCS#8 private key (DER) is not converted above - those
    # attempts have no passphrase. Wrap it verbatim as an ENCRYPTED PRIVATE KEY
    # PEM block; the normal key path decrypts it with the passphrase field,
    # over HTTPS, exactly like a pasted encrypted PEM key.
    return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
         . MIME::Base64::encode_base64($b)
         . "-----END ENCRYPTED PRIVATE KEY-----\n"
        if _is_enc_pkcs8_der($b);
    return '' if $HAVE_OPENSSL;
    my $d = eval { Crypt::X509->new( cert => $b ) };   # fallback: single DER cert
    return ( $d && !$d->error ) ? cert_pem_from_der($b) : '';
  }
  return $b;                                      # text passes through
}

#------------------------------------------------------------------------------#
# conversion download dispatch (must run before any page output)               #
#------------------------------------------------------------------------------#
#------------------------------------------------------------------------------#
# CSR generator ("New CSR"): a separate screen primed from a decoded cert.     #
#   - Subject + SAN are copied from the cert and are editable.                 #
#   - A new key can be generated (RSA/EC + size/curve + digest) OR an existing #
#     private key pasted (same-key renewal).                                   #
#   - The CSR is public (shown + downloadable client-side). A newly generated  #
#     key is secret: HTTPS + "Allow conversion" gated, server-side only, never #
#     placed in the page (downloaded via the same token bundle as conversions).#
#   - SAN values are whitelisted per type and Subject values are passed through#
#     openssl -subj (escaped), so no value can inject openssl.cnf directives.  #
#------------------------------------------------------------------------------#

# Validated CSR select defaults (out-of-range config -> built-in default).
sub _csr_defaults
{
  my %d;
  $d{alg}    = ( lc( $CSR_DEFAULT_KEY_ALG // '' ) eq 'ec' ) ? 'ec' : 'rsa';
  $d{bits}   = ( { 2048 => 1, 3072 => 1, 4096 => 1 }->{ $CSR_DEFAULT_RSA_BITS || 0 } )
             ? ( $CSR_DEFAULT_RSA_BITS + 0 ) : 3072;
  $d{curve}  = ( { 'P-256' => 1, 'P-384' => 1, 'P-521' => 1 }->{ $CSR_DEFAULT_EC_CURVE // '' } )
             ? $CSR_DEFAULT_EC_CURVE : 'P-384';
  $d{digest} = ( { sha256 => 1, sha384 => 1, sha512 => 1 }->{ lc( $CSR_DEFAULT_DIGEST // '' ) } )
             ? lc($CSR_DEFAULT_DIGEST) : 'sha256';
  return \%d;
}

# Pick a submitted value if it is in the allowed set, else the fallback.
sub _csr_pick
{
  my ( $val, $allowed, $fallback ) = @_;
  $val = '' unless defined $val;
  return ( exists $allowed->{$val} ) ? $val : $fallback;
}

# Build a <select> (values HTML-escaped; optional display labels).
sub _csr_select
{
  my ( $name, $opts, $sel, $labels ) = @_;
  $sel = '' unless defined $sel;
  my $h = qq{<select class="csr-in" name="} . esc($name) . qq{">};
  for my $o (@$opts)
  {
    my $lab = ( $labels && defined $labels->{$o} ) ? $labels->{$o} : $o;
    my $s = ( lc("$o") eq lc("$sel") ) ? ' selected' : '';
    $h .= qq{<option value="} . esc($o) . qq{"$s>} . esc($lab) . qq{</option>};
  }
  return $h . qq{</select>};
}

# Sanitise a Subject DN value: drop control chars/newlines, neutralise the
# openssl.cnf variable/escape metacharacters defensively, trim, cap length.
sub _csr_clean_dn
{
  my $v = shift;
  return '' unless defined $v;
  $v = flat($v) if ref $v;                 # Crypt::X509 may return an arrayref
  $v =~ s/[\x00-\x1f\x7f]//g;               # control chars incl CR/LF
  $v =~ s/[\$\\]//g;                         # cnf $-expansion / escape chars
  $v =~ s/^\s+|\s+$//g;
  $v = substr( $v, 0, 256 ) if length $v > 256;
  return $v;
}

# X.509 upper bounds (RFC 5280) for the subject fields we offer, so we never ask
# openssl to build an over-long, invalid request.
our %CSR_DN_MAX = (
  CN => 64, O => 64, OU => 64, ST => 128, L => 128, email => 255,
);
our %CSR_DN_LABEL = (
  CN => 'Common Name (CN)',    O  => 'Organization (O)',
  OU => 'Organizational Unit (OU)', ST => 'State / province (ST)',
  L  => 'Locality (L)',        C  => 'Country (C)', email => 'Email address',
);

# ISO 3166-1 alpha-2 country codes -> English name, for the CSR 'Country (C)'
# dropdown (so only a valid 2-letter code can be submitted) and its validation.
our %CSR_COUNTRY = (
  AD => 'Andorra', AE => 'United Arab Emirates', AF => 'Afghanistan',
  AG => 'Antigua and Barbuda', AI => 'Anguilla', AL => 'Albania',
  AM => 'Armenia', AO => 'Angola', AQ => 'Antarctica',
  AR => 'Argentina', AS => 'American Samoa', AT => 'Austria',
  AU => 'Australia', AW => 'Aruba', AX => 'Aland Islands',
  AZ => 'Azerbaijan', BA => 'Bosnia and Herzegovina', BB => 'Barbados',
  BD => 'Bangladesh', BE => 'Belgium', BF => 'Burkina Faso',
  BG => 'Bulgaria', BH => 'Bahrain', BI => 'Burundi',
  BJ => 'Benin', BL => 'Saint Barthelemy', BM => 'Bermuda',
  BN => 'Brunei Darussalam', BO => 'Bolivia', BQ => 'Bonaire, Sint Eustatius and Saba',
  BR => 'Brazil', BS => 'Bahamas', BT => 'Bhutan',
  BV => 'Bouvet Island', BW => 'Botswana', BY => 'Belarus',
  BZ => 'Belize', CA => 'Canada', CC => 'Cocos (Keeling) Islands',
  CD => 'Congo (Democratic Republic)', CF => 'Central African Republic', CG => 'Congo',
  CH => 'Switzerland', CI => 'Cote d\'Ivoire', CK => 'Cook Islands',
  CL => 'Chile', CM => 'Cameroon', CN => 'China',
  CO => 'Colombia', CR => 'Costa Rica', CU => 'Cuba',
  CV => 'Cabo Verde', CW => 'Curacao', CX => 'Christmas Island',
  CY => 'Cyprus', CZ => 'Czechia', DE => 'Germany',
  DJ => 'Djibouti', DK => 'Denmark', DM => 'Dominica',
  DO => 'Dominican Republic', DZ => 'Algeria', EC => 'Ecuador',
  EE => 'Estonia', EG => 'Egypt', EH => 'Western Sahara',
  ER => 'Eritrea', ES => 'Spain', ET => 'Ethiopia',
  FI => 'Finland', FJ => 'Fiji', FK => 'Falkland Islands',
  FM => 'Micronesia', FO => 'Faroe Islands', FR => 'France',
  GA => 'Gabon', GB => 'United Kingdom', GD => 'Grenada',
  GE => 'Georgia', GF => 'French Guiana', GG => 'Guernsey',
  GH => 'Ghana', GI => 'Gibraltar', GL => 'Greenland',
  GM => 'Gambia', GN => 'Guinea', GP => 'Guadeloupe',
  GQ => 'Equatorial Guinea', GR => 'Greece', GS => 'South Georgia and the South Sandwich Islands',
  GT => 'Guatemala', GU => 'Guam', GW => 'Guinea-Bissau',
  GY => 'Guyana', HK => 'Hong Kong', HM => 'Heard Island and McDonald Islands',
  HN => 'Honduras', HR => 'Croatia', HT => 'Haiti',
  HU => 'Hungary', ID => 'Indonesia', IE => 'Ireland',
  IL => 'Israel', IM => 'Isle of Man', IN => 'India',
  IO => 'British Indian Ocean Territory', IQ => 'Iraq', IR => 'Iran',
  IS => 'Iceland', IT => 'Italy', JE => 'Jersey',
  JM => 'Jamaica', JO => 'Jordan', JP => 'Japan',
  KE => 'Kenya', KG => 'Kyrgyzstan', KH => 'Cambodia',
  KI => 'Kiribati', KM => 'Comoros', KN => 'Saint Kitts and Nevis',
  KP => 'North Korea', KR => 'South Korea', KW => 'Kuwait',
  KY => 'Cayman Islands', KZ => 'Kazakhstan', LA => 'Laos',
  LB => 'Lebanon', LC => 'Saint Lucia', LI => 'Liechtenstein',
  LK => 'Sri Lanka', LR => 'Liberia', LS => 'Lesotho',
  LT => 'Lithuania', LU => 'Luxembourg', LV => 'Latvia',
  LY => 'Libya', MA => 'Morocco', MC => 'Monaco',
  MD => 'Moldova', ME => 'Montenegro', MF => 'Saint Martin (French part)',
  MG => 'Madagascar', MH => 'Marshall Islands', MK => 'North Macedonia',
  ML => 'Mali', MM => 'Myanmar', MN => 'Mongolia',
  MO => 'Macao', MP => 'Northern Mariana Islands', MQ => 'Martinique',
  MR => 'Mauritania', MS => 'Montserrat', MT => 'Malta',
  MU => 'Mauritius', MV => 'Maldives', MW => 'Malawi',
  MX => 'Mexico', MY => 'Malaysia', MZ => 'Mozambique',
  NA => 'Namibia', NC => 'New Caledonia', NE => 'Niger',
  NF => 'Norfolk Island', NG => 'Nigeria', NI => 'Nicaragua',
  NL => 'Netherlands', NO => 'Norway', NP => 'Nepal',
  NR => 'Nauru', NU => 'Niue', NZ => 'New Zealand',
  OM => 'Oman', PA => 'Panama', PE => 'Peru',
  PF => 'French Polynesia', PG => 'Papua New Guinea', PH => 'Philippines',
  PK => 'Pakistan', PL => 'Poland', PM => 'Saint Pierre and Miquelon',
  PN => 'Pitcairn', PR => 'Puerto Rico', PS => 'Palestine',
  PT => 'Portugal', PW => 'Palau', PY => 'Paraguay',
  QA => 'Qatar', RE => 'Reunion', RO => 'Romania',
  RS => 'Serbia', RU => 'Russia', RW => 'Rwanda',
  SA => 'Saudi Arabia', SB => 'Solomon Islands', SC => 'Seychelles',
  SD => 'Sudan', SE => 'Sweden', SG => 'Singapore',
  SH => 'Saint Helena, Ascension and Tristan da Cunha', SI => 'Slovenia', SJ => 'Svalbard and Jan Mayen',
  SK => 'Slovakia', SL => 'Sierra Leone', SM => 'San Marino',
  SN => 'Senegal', SO => 'Somalia', SR => 'Suriname',
  SS => 'South Sudan', ST => 'Sao Tome and Principe', SV => 'El Salvador',
  SX => 'Sint Maarten (Dutch part)', SY => 'Syria', SZ => 'Eswatini',
  TC => 'Turks and Caicos Islands', TD => 'Chad', TF => 'French Southern Territories',
  TG => 'Togo', TH => 'Thailand', TJ => 'Tajikistan',
  TK => 'Tokelau', TL => 'Timor-Leste', TM => 'Turkmenistan',
  TN => 'Tunisia', TO => 'Tonga', TR => 'Turkiye',
  TT => 'Trinidad and Tobago', TV => 'Tuvalu', TW => 'Taiwan',
  TZ => 'Tanzania', UA => 'Ukraine', UG => 'Uganda',
  UM => 'United States Minor Outlying Islands', US => 'United States', UY => 'Uruguay',
  UZ => 'Uzbekistan', VA => 'Holy See (Vatican City State)', VC => 'Saint Vincent and the Grenadines',
  VE => 'Venezuela', VG => 'Virgin Islands (British)', VI => 'Virgin Islands (U.S.)',
  VN => 'Viet Nam', VU => 'Vanuatu', WF => 'Wallis and Futuna',
  WS => 'Samoa', YE => 'Yemen', YT => 'Mayotte',
  ZA => 'South Africa', ZM => 'Zambia', ZW => 'Zimbabwe',
);

# Validate the RAW subject fields the user submitted (before _csr_clean_dn
# neutralises them). Returns an error string naming the offending field, or ''
# when every field is acceptable.
#
# The text fields are restricted to printable ASCII: non-ASCII (accents, umlauts,
# ...) is REJECTED with an explanatory message rather than accepted. OpenSSL
# would encode such input as a UTF8String, but public CAs commonly reject or
# transliterate non-ASCII subjects, and a mis-encoding there silently corrupts
# the request - so we keep CSR subjects to the portable, CA-safe ASCII set and
# tell the user to substitute (e.g. ö -> oe). Control characters and the
# cnf-unsafe '$' / '\\' are likewise rejected. Each field is held to its X.509
# upper bound, the country must be a 2-letter ISO code, and the e-mail must be a
# plausible IA5 address.
sub _csr_dn_check
{
  my $r = shift;
  for my $k (qw/CN O OU ST L/)
  {
    my $v = $r->{$k};
    next unless defined $v;
    $v =~ s/^\s+|\s+$//g;
    next unless length $v;
    return "The $CSR_DN_LABEL{$k} contains non-ASCII characters (accents, umlauts, "
         . '...). A certificate authority may reject or transliterate these, so '
         . 'please use plain ASCII only (for example oe/ue/ae/ss for the German '
         . 'umlauts and sharp s).'
        if $v =~ /[^\x20-\x7e]/;
    return "The $CSR_DN_LABEL{$k} contains characters that are not allowed in a "
         . 'certificate subject ($ or \\).'
        if $v =~ /[\$\\]/;
    return "The $CSR_DN_LABEL{$k} is too long (maximum $CSR_DN_MAX{$k} characters)."
        if length $v > $CSR_DN_MAX{$k};
  }
  if ( defined $r->{C} )
  {
    ( my $c = $r->{C} ) =~ s/^\s+|\s+$//g;
    return 'The Country (C) must be a valid 2-letter ISO 3166-1 country code, e.g. DE.'
        if length $c && ( $c !~ /\A[A-Za-z]{2}\z/ || !exists $CSR_COUNTRY{ uc $c } );
  }
  if ( defined $r->{email} )
  {
    ( my $e = $r->{email} ) =~ s/^\s+|\s+$//g;
    if ( length $e )
    {
      return "The Email address is too long (maximum $CSR_DN_MAX{email} characters)."
          if length $e > $CSR_DN_MAX{email};
      return 'The Email address must be a plausible ASCII address, e.g. user@example.com.'
          if $e =~ /[^\x20-\x7e]/ || $e =~ /[\$\\\s]/ || $e !~ /\A[^\@]+\@[^\@]+\.[^\@]+\z/;
    }
  }
  return '';
}

# Validate one SAN entry. Returns ( CANON_TYPE, CLEAN_VALUE ) or () if invalid.
# The per-type whitelists exclude '$', '\\', whitespace and control chars, so a
# value can never carry an openssl.cnf directive into the generated [san] block.
sub _csr_san_ok
{
  my ( $type, $val ) = @_;
  return () unless defined $val;
  $val =~ s/[\x00-\x1f\x7f]//g;
  $val =~ s/^\s+|\s+$//g;
  return () unless length $val && length $val <= 255;
  $type = lc( $type // 'dns' );
  if ( $type eq 'ip' )
  {
    return () unless _looks_like_ip($val);
    return ( 'IP', $val );
  }
  if ( $type eq 'email' )
  {
    return () unless $val =~ /\A[^\@\s\$\\]+\@[^\@\s\$\\]+\.[^\@\s\$\\]+\z/;
    return ( 'email', $val );
  }
  if ( $type eq 'uri' )
  {
    return () unless $val =~ m{\A[A-Za-z][A-Za-z0-9+.\-]*://[^\s\$\\]+\z};
    return ( 'URI', $val );
  }
  # default: DNS (hostnames and wildcards)
  return () unless $val =~ /\A[A-Za-z0-9*._\-]+\z/ && $val =~ /\./;
  return ( 'DNS', $val );
}

# Subject components primed from a certificate PEM.
sub _csr_subject_from_cert
{
  my $pem = shift;
  my $der = cert_der_from_pem($pem);
  return {} unless defined $der && length $der;
  my $d = eval { Crypt::X509->new( cert => $der ) };
  return {} if !$d || $d->error;
  return {
    CN    => _csr_clean_dn( $d->subject_cn ),
    O     => _csr_clean_dn( $d->subject_org ),
    OU    => _csr_clean_dn( $d->subject_ou ),
    C     => _csr_clean_dn( $d->subject_country ),
    ST    => _csr_clean_dn( $d->subject_state ),
    L     => _csr_clean_dn( $d->subject_locality ),
    email => _csr_clean_dn( $d->subject_email ),
  };
}

# SAN entries primed from a certificate PEM, as [ [ TYPE, VALUE ], ... ].
sub _csr_san_from_cert
{
  my $pem = shift;
  my $der = cert_der_from_pem($pem);
  return [] unless defined $der && length $der;
  my $d = eval { Crypt::X509->new( cert => $der ) };
  return [] if !$d || $d->error || !$d->SubjectAltName;
  my @out;
  for my $s ( @{ $d->SubjectAltName } )
  {
    my ( $t, $v );
    if    ( $s =~ /^dNSName=(.+)/i )                   { ( $t, $v ) = ( 'DNS',   $1 ); }
    elsif ( $s =~ /^iPAddress=(.+)/i )                 { ( $t, $v ) = ( 'IP',    $1 ); }
    elsif ( $s =~ /^rfc822Name=(.+)/i )                { ( $t, $v ) = ( 'email', $1 ); }
    elsif ( $s =~ /^uniformResourceIdentifier=(.+)/i ) { ( $t, $v ) = ( 'URI',   $1 ); }
    else { next; }
    my @ok = _csr_san_ok( $t, $v );
    push @out, [ @ok ] if @ok;
  }
  return \@out;
}

# Write a prompt=no openssl.cnf carrying ONLY the SAN extension (the Subject is
# passed via -subj, which is not subject to cnf variable expansion). Returns
# ( $path, $have_san ).
sub _csr_write_cnf
{
  my ( $san, $dir ) = @_;
  require File::Temp;
  my ( $fh, $path ) =
      File::Temp::tempfile( 'cvcnfXXXXXX', DIR => $dir, SUFFIX => '.cnf', UNLINK => 0 );
  my ( @lines, %ctr );
  for my $e (@$san)
  {
    my ( $type, $val ) = @$e;
    $ctr{$type}++;
    push @lines, "$type.$ctr{$type} = $val";
  }
  my $have = @lines ? 1 : 0;
  # The DN is supplied via -subj, so [ dn ] stays empty. Do NOT set "prompt = no":
  # with -subj OpenSSL never prompts, and prompt=no over an empty [ dn ] makes
  # OpenSSL 1.0.2 fail with "no objects specified in config file". req_extensions
  # / [ v3_req ] are emitted only when there are real SAN entries, so no empty
  # extension section is left dangling either.
  my $txt = "[ req ]\ndistinguished_name = dn\n";
  $txt .= "req_extensions = v3_req\n" if $have;
  $txt .= "[ dn ]\n";
  $txt .= "[ v3_req ]\nsubjectAltName = \@san_sect\n[ san_sect ]\n"
        . join( "\n", @lines ) . "\n" if $have;
  binmode $fh; print $fh $txt; close $fh;
  chmod 0600, $path;
  return ( $path, $have );
}

# Generate a fresh private key file (traditional PEM). Returns ( $path, $err ).
# genrsa / ecparam are used (not genpkey) so this works on OpenSSL 1.0.2 - 3.x.
sub _csr_newkey
{
  my ( $alg, $bits, $curve, $dir ) = @_;
  require File::Temp;
  my ( $kfh, $kf ) =
      File::Temp::tempfile( 'cvcsrkXXXXXX', DIR => $dir, SUFFIX => '.key', UNLINK => 0 );
  close $kfh;
  chmod 0600, $kf;
  my @args;
  if ( $alg eq 'ec' )
  {
    my %c = ( 'P-256' => 'prime256v1', 'P-384' => 'secp384r1', 'P-521' => 'secp521r1' );
    @args = ( 'ecparam', '-name', ( $c{$curve} || 'prime256v1' ), '-genkey', '-noout', '-out', $kf );
  }
  else { @args = ( 'genrsa', '-out', $kf, ( $bits + 0 ) ); }
  my ( undef, $err, $rc ) = openssl_capture( \@args );
  if ( $rc != 0 || !( -s $kf ) ) { unlink $kf; return ( undef, _clean_err($err) || 'key generation failed' ); }
  return ( $kf, undef );
}

# Build the CSR from a key file + subject + SAN + digest. Returns ( $pem, $err ).
# The subject is handed to openssl via -subj (slashes/plus/backslash escaped),
# SAN via the generated cnf; neither path lets a field value inject a directive.
# Ensure the Common Name is also present as a subjectAltName. Modern browsers
# (Chrome 58+) ignore the CN and match the hostname only against the SAN, and the
# CA/Browser Forum Baseline Requirements mandate it - so a CSR whose CN is not in
# the SAN yields a cert Chrome rejects (ERR_CERT_COMMON_NAME_INVALID). The CN is
# added as an IP entry when it is an IP literal, else as a DNS entry when it is a
# valid hostname/wildcard; a CN that is neither (e.g. a human name on a client
# cert) is left out. Deduplicated case-insensitively. Returns a new SAN arrayref.
sub _csr_san_with_cn
{
  my ( $cn, $san ) = @_;
  my @out = @{ $san || [] };
  return \@out unless defined $cn && length $cn;
  for my $e (@out) { return \@out if lc( $e->[1] ) eq lc($cn); }   # already covered
  my @ok = _looks_like_ip($cn) ? _csr_san_ok( 'IP', $cn ) : _csr_san_ok( 'DNS', $cn );
  return \@out unless @ok;                                         # not a name/IP
  unshift @out, [ @ok ];                                          # CN first
  return \@out;
}

sub csr_build
{
  my ( $keyfile, $subj, $san, $digest, $passfile ) = @_;
  return ( undef, 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  my @parts;
  for my $f ( [ 'C', 'C' ], [ 'ST', 'ST' ], [ 'L', 'L' ], [ 'O', 'O' ],
              [ 'OU', 'OU' ], [ 'CN', 'CN' ], [ 'email', 'emailAddress' ] )
  {
    my $v = $subj->{ $f->[0] };
    next unless defined $v && length $v;
    ( my $e = $v ) =~ s{([\\/+])}{\\$1}g;        # escape -subj metacharacters
    push @parts, $f->[1] . '=' . $e;
  }
  return ( undef, 'a Common Name (CN) is required' )
      unless grep { /^CN=/ } @parts;
  my $subjstr = '/' . join( '/', @parts );

  my $dir = conv_tmp_dir();
  # Fold the CN into the SAN set (browser/BR requirement) before writing the cnf.
  my ( $cnf, $have_san ) = _csr_write_cnf( _csr_san_with_cn( $subj->{CN}, $san ), $dir );
  require File::Temp;
  my ( $cfh, $csrf ) =
      File::Temp::tempfile( 'cvcsrXXXXXX', DIR => $dir, SUFFIX => '.csr', UNLINK => 0 );
  close $cfh;

  my @args = ( 'req', '-new', '-key', $keyfile, '-subj', $subjstr,
               "-$digest", '-config', $cnf, '-out', $csrf );
  push @args, '-reqexts', 'v3_req' if $have_san;
  push @args, '-passin', 'file:' . $passfile if defined $passfile && length $passfile;

  my ( undef, $err, $rc ) = openssl_capture( \@args );
  my ( $pem, $e );
  if ( $rc == 0 && -s $csrf && open my $r, '<:raw', $csrf ) { local $/; $pem = <$r>; close $r; }
  else { $e = _clean_err($err) || 'CSR generation failed'; }
  unlink grep { defined } ( $cnf, $csrf );
  return defined $pem ? ( $pem, undef ) : ( undef, $e );
}

# Screen 1: the primed CSR form (reached from the "New CSR" button).
sub csr_form_page
{
  my ( $query, %opt ) = @_;
  my $pem   = $query->param('p_csr_cert');
  $pem = '' unless defined $pem;
  my $subj = _csr_subject_from_cert($pem);
  my $san  = _csr_san_from_cert($pem);
  my $def  = _csr_defaults();

  # Prefer the submitted value for each field over the certificate-derived one.
  # This is what lets csr_generate_page hand control back here with an error so
  # the entry mask returns WITH the user's input - instead of a dead-end error
  # page they can only leave via the browser Back button (which, being a no-store
  # POST result, then shows "Document Expired").
  my $val = sub {
    my ( $param, $fallback ) = @_;
    my $v = scalar $query->param($param);
    return defined $v ? $v : $fallback;
  };

  page_head( $query, no_store => 1 );
  print _tool_topnav( $query, 'csr' );

  unless ($HAVE_OPENSSL)
  {
    print qq{<div class="cert-error">CSR generation needs the openssl binary }
        . qq{(<code>OPENSSL_BIN</code>), which is not available on this host.</div>\n};
    page_foot( $query, new_query => 1 );
    return;
  }

  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_csr_go" value="1">\n};

  # One outer (green) tool-section holds the whole form; its title bar names the
  # tool. The Subject / SAN / Key sub-sections below are inset light-blue panels.
  print qq{<div class="tool-section">}
      . qq{<h2 class="tool-section-title">New Certificate Request (CSR)</h2>\n};

  print qq{<div class="cert-error">} . esc( $opt{error} ) . qq{</div>\n}
      if length( $opt{error} // '' );

  my $cn = $subj->{CN} // '';
  if ( length $pem )
  {
    print qq{<p class="lead">Primed from }
        . ( length $cn ? qq{<span class="v-mono">} . esc($cn) . qq{</span>} : 'the certificate' )
        . qq{ &ndash; review and edit the fields, then generate. Issuer, validity and }
        . qq{serial are not carried over.</p>\n};
  }
  else
  {
    print qq{<p class="lead">Fill in the subject and SAN below, then generate. A new }
        . qq{key is created unless you paste an existing one.</p>\n};
  }

  #--- Subject --------------------------------------------------------------
  print qq{<div class="sub-section"><h2 class="sub-section-title">Subject</h2>\n};
  print qq{<p class="rev-detail">Use <strong>plain ASCII</strong> only. Non-ASCII }
      . qq{characters (umlauts and other accents) are rejected &ndash; a certificate }
      . qq{authority may reject or transliterate them. Substitute, e.g. }
      . qq{<code>&ouml; &rarr; oe</code>, <code>&uuml; &rarr; ue</code>, }
      . qq{<code>&auml; &rarr; ae</code>, <code>&szlig; &rarr; ss</code>.</p>\n};
  print qq{<div class="csr-grid">\n};
  # Per-field maxlength follows the RFC 5280 subject upper bounds (ub-*): CN/O/OU
  # 64, state/locality 128, emailAddress 255 (country is a fixed 2-letter dropdown
  # below). openssl enforces its own limits too; these just give immediate feedback.
  my $field = sub {
    my ( $label, $name, $val, $req, $span, $maxlen ) = @_;
    my $ml = $maxlen ? qq{ maxlength="$maxlen"} : '';
    print qq{<div class="csr-f} . ( $span ? ' csr-span' : '' ) . qq{"><label>} . esc($label)
        . ( $req ? qq{ <span class="req">*</span>} : '' ) . qq{</label>}
        . qq{<input class="csr-in" type="text" name="$name"$ml value="} . esc( $val // '' ) . qq{"></div>\n};
  };
  $field->( 'Common name (CN)',        'p_csr_cn',    $val->('p_csr_cn',    $subj->{CN}), 1, 0, 64 );
  $field->( 'Organization (O)',        'p_csr_o',     $val->('p_csr_o',     $subj->{O}), 0, 0, 64 );
  $field->( 'Organizational unit (OU)','p_csr_ou',    $val->('p_csr_ou',    $subj->{OU}), 0, 0, 64 );
  # Country as a dropdown (ISO 3166-1 alpha-2 + name), so only a valid 2-letter
  # code can be submitted. Sorted by country name; empty = omit the field.
  {
    my $cur    = uc( $val->( 'p_csr_c', $subj->{C} ) // '' );
    my @codes  = sort { $CSR_COUNTRY{$a} cmp $CSR_COUNTRY{$b} } keys %CSR_COUNTRY;
    my %labels = ( '' => '(none)', map { $_ => "$CSR_COUNTRY{$_} ($_)" } @codes );
    print qq{<div class="csr-f"><label>Country (C)</label>}
        . _csr_select( 'p_csr_c', [ '', @codes ], $cur, \%labels )
        . qq{</div>\n};
  }
  $field->( 'State / province (ST)',   'p_csr_st',    $val->('p_csr_st',    $subj->{ST}), 0, 0, 128 );
  $field->( 'Locality (L)',            'p_csr_l',     $val->('p_csr_l',     $subj->{L}), 0, 0, 128 );
  $field->( 'Email address',           'p_csr_email', $val->('p_csr_email', $subj->{email}), 0, 1, 255 );
  print qq{</div></div>\n};

  #--- SAN ------------------------------------------------------------------
  print qq{<div class="sub-section"><h2 class="sub-section-title">Subject alternative names</h2>\n};
  print qq{<div id="csr-san-rows">\n};
  my $sanrow = sub {
    my ( $type, $val ) = @_;
    print qq{<div class="csr-san-row">}
        . _csr_select( 'p_san_type', [ 'DNS', 'IP', 'email', 'URI' ], $type )
        . qq{<input class="csr-in csr-san-val" type="text" name="p_san_val" maxlength="255" value="}
        . esc( $val // '' ) . qq{" placeholder="host.example.com">}
        . qq{<button type="button" class="csr-ic" data-csr-del aria-label="Remove name">&times;</button></div>\n};
  };
  # Submitted SAN rows take precedence (re-render after a failed generate); fall
  # back to the certificate-derived SAN on first load.
  my @post_vals  = $query->multi_param('p_san_val');
  my @post_types = $query->multi_param('p_san_type');
  my @san_rows;
  if (@post_vals) { push @san_rows, [ ( $post_types[$_] // 'DNS' ), $post_vals[$_] ] for 0 .. $#post_vals; }
  else            { @san_rows = @$san; }
  if   (@san_rows) { $sanrow->( $_->[0], $_->[1] ) for @san_rows; }
  else             { $sanrow->( 'DNS', '' ); }
  print qq{</div>\n};
  print qq{<button type="button" class="btn btn-small" id="csr-san-add">+ Add name</button>\n};
  print qq{</div>\n};

  #--- Key & signature ------------------------------------------------------
  print qq{<div class="sub-section"><h2 class="sub-section-title">Key &amp; signature</h2>\n};
  my $keymode = $val->( 'p_csr_keymode', 'new' );
  my $new_ck  = $keymode eq 'existing' ? '' : ' checked';
  my $exi_ck  = $keymode eq 'existing' ? ' checked' : '';
  my $conv_ck = $query->param('p_allowconv') ? ' checked' : '';
  print qq{<label class="csr-radio"><input type="radio" name="p_csr_keymode" value="new"$new_ck> }
      . qq{Generate a new private key</label>\n};
  print qq{<div class="csr-keyrow">\n};
  print qq{<div class="csr-f"><label>Algorithm</label>}
      . _csr_select( 'p_csr_alg', [ 'RSA', 'EC' ], $val->( 'p_csr_alg', $def->{alg} eq 'ec' ? 'EC' : 'RSA' ) ) . qq{</div>\n};
  print qq{<div class="csr-f"><label>RSA size</label>}
      . _csr_select( 'p_csr_bits', [ 2048, 3072, 4096 ], $val->( 'p_csr_bits', $def->{bits} ) ) . qq{</div>\n};
  print qq{<div class="csr-f"><label>EC curve</label>}
      . _csr_select( 'p_csr_curve', [ 'P-256', 'P-384', 'P-521' ], $val->( 'p_csr_curve', $def->{curve} ) ) . qq{</div>\n};
  print qq{<div class="csr-f"><label>Signature digest</label>}
      . _csr_select( 'p_csr_digest', [ 'sha256', 'sha384', 'sha512' ], $val->( 'p_csr_digest', $def->{digest} ),
                     { sha256 => 'SHA-256', sha384 => 'SHA-384', sha512 => 'SHA-512' } ) . qq{</div>\n};
  print qq{</div>\n};
  print qq{<label class="csr-radio"><input type="radio" name="p_csr_keymode" value="existing"$exi_ck> }
      . qq{Use an existing private key &ndash; paste below (for a same-key renewal)</label>\n};
  print qq{<textarea class="cer-input csr-key" name="p_csr_key" rows="6" }
      . qq{placeholder="-----BEGIN PRIVATE KEY-----">} . esc( $val->( 'p_csr_key', '' ) ) . qq{</textarea>\n};
  print qq{<div class="pw-field"><label for="p_csr_keypass">Key password }
      . qq{<span class="rev-detail">(only if the pasted key is encrypted)</span>: </label>}
      . qq{<input type="password" name="p_csr_keypass" id="p_csr_keypass" class="pw-input" maxlength="256" }
      . qq{autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" autocapitalize="off" autocorrect="off" spellcheck="false" }
      . qq{></div>\n};
  print qq{<label class="checkbox-label"><input type="checkbox" name="p_allowconv" value="1"$conv_ck> }
      . qq{Allow download of a newly generated private key (over HTTPS)</label>\n};
  print qq{<div class="note-tip">The CSR is public and downloadable. A newly generated }
      . qq{private key downloads only over HTTPS with the box above ticked, and is never }
      . qq{shown on the page.</div>\n};
  print qq{</div>\n};

  # Buttons: Generate CSR, then a context button, then Tools (back to the picker).
  # The middle button is "Cancel" (return to the decoded certificate) when the
  # form was primed from one, else "Clear" (reset the blank form from the tile).
  #
  # Cancel must NOT navigate back in history: the decoded page it came from is a
  # no-store POST result (e.g. a live-server check), so Back shows Firefox's
  # "Document Expired". Instead it re-POSTs this certificate's PEM to the decoder
  # via a separate form, reproducing the decoded view server-side. The PEM is
  # public (no key, no password), and the button is bound to that form with the
  # HTML5 form= attribute so it need not nest inside the CSR form.
  my $mid = length $pem
      ? qq{<button type="submit" form="csr-cancel-form" class="btn">Cancel</button>}
      : qq{<button type="reset" class="btn">Clear</button>};
  print qq{<div class="action-row">}
      . qq{<button type="submit" class="btn btn-primary">Generate CSR</button> }
      . $mid
      . qq{ <a class="btn btn-tools" href="} . _tool_url('') . qq{">&#8592; Tools</a></div>\n};
  print qq{</div>\n};          # close the outer green tool-section
  print $query->end_form;

  # The Cancel target: a bare decode request for the certificate we were primed
  # from. Emitted outside the CSR form (forms cannot nest); the Cancel button
  # above references it by id.
  if ( length $pem )
  {
    print qq{<form id="csr-cancel-form" method="POST" action="/cgi-bin/}
        . esc($ProgName) . qq{">}
        . qq{<input type="hidden" name="p_cert" value="} . esc($pem) . qq{">}
        . qq{<input type="hidden" name="p_query" value="1">}
        . qq{<input type="hidden" name="p_cancel_return" value="1"></form>\n};
  }

  print qq{<script nonce="$CSP_NONCE">\n};
  print <<'JS';
(function(){
  var rows = document.getElementById('csr-san-rows');
  var add  = document.getElementById('csr-san-add');
  if (add && rows) add.addEventListener('click', function(){
    var first = rows.querySelector('.csr-san-row');
    if (!first) return;
    var clone = first.cloneNode(true);
    var inp = clone.querySelector('input.csr-san-val'); if (inp) inp.value = '';
    rows.appendChild(clone);
  });
  if (rows) rows.addEventListener('click', function(ev){
    var b = ev.target.closest ? ev.target.closest('[data-csr-del]') : null;
    if (!b) return;
    var all = rows.querySelectorAll('.csr-san-row');
    if (all.length > 1) { b.parentNode.remove(); }
    else { var i = b.parentNode.querySelector('input.csr-san-val'); if (i) i.value = ''; }
  });
})();
JS
  print qq{</script>\n};
  page_foot($query);          # buttons live in the form's action row above
}

# Screen 2: generate the CSR and show the result.
sub csr_generate_page
{
  my $query = shift;

  # On any failure, hand control back to the entry form with the error and the
  # user's input preserved, instead of a dead-end error page (a no-store POST
  # result whose browser-Back then shows "Document Expired"). page_head is
  # therefore emitted only on success below; csr_form_page emits its own.
  my $fail = sub { csr_form_page( $query, error => $_[0] ); };

  return $fail->('CSR generation needs the openssl binary, which is not available on this host.')
      unless $HAVE_OPENSSL;
  return $fail->('CSR generation handles private-key material and is only available over HTTPS.')
      unless is_https($query);

  # Validate the user's raw subject input first - reject bad characters and
  # over-long fields with a clear message, instead of silently altering them and
  # possibly building an invalid CSR. _csr_clean_dn below still runs as a
  # belt-and-braces safety net on the accepted values.
  my %raw = (
    CN    => scalar $query->param('p_csr_cn'),
    O     => scalar $query->param('p_csr_o'),
    OU    => scalar $query->param('p_csr_ou'),
    C     => scalar $query->param('p_csr_c'),
    ST    => scalar $query->param('p_csr_st'),
    L     => scalar $query->param('p_csr_l'),
    email => scalar $query->param('p_csr_email'),
  );
  if ( my $e = _csr_dn_check( \%raw ) ) { return $fail->($e); }

  my %subj = map { $_ => _csr_clean_dn( $raw{$_} ) } keys %raw;
  $subj{C} = uc $subj{C} if length $subj{C};   # ISO 3166-1 codes are uppercase
  return $fail->('A Common Name (CN) is required.') unless length $subj{CN};

  my @types = $query->multi_param('p_san_type');
  my @vals  = $query->multi_param('p_san_val');
  my @san;
  for my $i ( 0 .. $#vals )
  {
    my @ok = _csr_san_ok( $types[$i], $vals[$i] );
    push @san, [ @ok ] if @ok;
  }

  my $digest  = _csr_pick( scalar $query->param('p_csr_digest'),
                           { sha256 => 1, sha384 => 1, sha512 => 1 }, 'sha256' );
  my $keymode = ( ( $query->param('p_csr_keymode') // 'new' ) eq 'existing' ) ? 'existing' : 'new';
  my $dir     = conv_tmp_dir();
  my ( $keyfile, $passfile, $genkey, $cn_base );
  $cn_base = safe_name( $subj{CN} );

  if ( $keymode eq 'existing' )
  {
    my $kp = scalar $query->param('p_csr_key');
    $kp = '' unless defined $kp;
    $kp =~ s/\r//g;
    return $fail->('Paste a PEM private key, or choose "Generate a new private key".')
        unless $kp =~ /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
    require File::Temp;
    my ( $kfh, $kf ) =
        File::Temp::tempfile( 'cvcsrkXXXXXX', DIR => $dir, SUFFIX => '.key', UNLINK => 0 );
    binmode $kfh; print $kfh $kp; close $kfh; chmod 0600, $kf;
    $keyfile = $kf;
    my $pass = scalar $query->param('p_csr_keypass');
    $passfile = _pw_file( $pass, $dir ) if defined $pass && length $pass;
  }
  else
  {
    unless ( $query->param('p_allowconv') )
    {
      return $fail->( 'To generate a NEW private key you must tick '
                    . '"Allow download of a newly generated private key" on the form, '
                    . 'so the key can be delivered to you. Nothing was generated.' );
    }
    my $alg   = ( uc( $query->param('p_csr_alg') // '' ) eq 'EC' ) ? 'ec' : 'rsa';
    my $bits  = _csr_pick( scalar $query->param('p_csr_bits'),
                           { 2048 => 1, 3072 => 1, 4096 => 1 }, 2048 );
    my $curve = _csr_pick( scalar $query->param('p_csr_curve'),
                           { 'P-256' => 1, 'P-384' => 1, 'P-521' => 1 }, 'P-256' );
    my $err;
    ( $keyfile, $err ) = _csr_newkey( $alg, $bits, $curve, $dir );
    return $fail->( 'Key generation failed: ' . $err ) if $err;
    $genkey = 1;
  }

  my ( $csr_pem, $cerr ) = csr_build( $keyfile, \%subj, \@san, $digest, $passfile );

  my $key_pem;
  if ( $genkey && defined $keyfile && open my $r, '<:raw', $keyfile )
  { local $/; $key_pem = <$r>; close $r; }
  unlink grep { defined } ( $keyfile, $passfile );

  return $fail->( $cerr || 'CSR generation failed.' ) unless defined $csr_pem;

  # Success: now emit the page and show the generated CSR (and key, if new).
  page_head( $query, no_store => 1 );
  print _result_topnav($query);               # "New query" / "<- Tools", as on every result page
  print "<h1>Certificate signing request</h1>\n";

  #--- the CSR (public) -----------------------------------------------------
  print qq{<div class="tool-section"><h2 class="tool-section-title">Generated CSR</h2>\n};
  print qq{<p class="rev-detail">This request is public &ndash; copy it or download it and }
      . qq{submit it to your CA.</p>\n};
  print qq{<textarea id="csr-pem" class="cer-input" rows="12" readonly>} . esc($csr_pem)
      . qq{</textarea>\n};
  print qq{<div class="action-row"><button type="button" class="btn" id="csr-copy">Copy</button> }
      . qq{<button type="button" class="btn" id="csr-dl" data-fname="} . esc( "$cn_base.csr" )
      . qq{">Download .csr</button></div>\n};
  print qq{</div>\n};

  #--- CSR summary (reuse the PKCS#10 view) ---------------------------------
  if ($HAVE_PKCS10)
  {
    my ($body) = $csr_pem =~ /-----BEGIN[^-]+-----(.*?)-----END/s;
    print decode_csr( $body, 1 ) if defined $body;
  }

  #--- e-mail this request (opt-in; ALLOW_CSR_MAIL) -------------------------
  if ($ALLOW_CSR_MAIL)
  {
    my ( $mok, $mwhy ) = mail_enabled();
    if ($mok) { _mail_compose_form( $query, $csr_pem ); }
    else
    {
      print qq{<div class="tool-section"><h2 class="tool-section-title">Email this request</h2>\n};
      print page_banner( 'warn', '&#9888; E-mail is enabled but not ready: ' . esc($mwhy) );
      print qq{</div>\n};
    }
  }

  #--- the new private key (secret; gated download via the token bundle) ----
  if ( $genkey && defined $key_pem && length $key_pem )
  {
    conv_tmp_reap();
    my $tok = conv_bundle_store( { key => $key_pem, cn => $subj{CN} } );
    if ( defined $tok )
    {
      print qq{<div class="tool-section conv-section"><h2 class="tool-section-title">New private key</h2>\n};
      print qq{<div class="conv-caution">This is the <strong>unencrypted private key</strong> for the }
          . qq{request above. Keep it safe &ndash; it is streamed only to you over this HTTPS }
          . qq{connection (<code>Cache-Control: no-store</code>), built from a 0600 server-side file }
          . qq{that is removed immediately, and is never shown on the page.</div>\n};
      print $query->start_form( -method => 'POST' );
      print qq{<input type="hidden" name="p_allowconv" value="1">\n};
      print qq{<input type="hidden" name="cv_token" value="$tok">\n};
      my $item = sub {
        my ( $val, $label, $desc ) = @_;
        print qq{<div class="conv-item"><button type="submit" name="dl" value="$val" }
            . qq{class="btn conv-btn">$label</button><span class="conv-desc">$desc</span></div>\n};
      };
      $item->( 'key_trad',  'Private key &ndash; traditional', 'Unencrypted PKCS#1 / SEC1 (<code>RSA/EC PRIVATE KEY</code>).' );
      $item->( 'key_pkcs8', 'Private key &ndash; PKCS#8',      'Unencrypted PKCS#8 (<code>PRIVATE KEY</code>).' );
      $item->( 'key_enc',   'Private key &ndash; encrypted',   'AES-256 PKCS#8; set the password at right.' );
      print qq{<div class="pw-field"><label>Password for the encrypted key }
          . qq{<input type="password" name="out_keypass" maxlength="256" }
          . qq{autocomplete="off" data-lpignore="true" data-1p-ignore="true" }
          . qq{data-bwignore="true" data-form-type="other"></label></div>\n};
      print $query->end_form;
      print qq{</div>\n};
      print ttl_countdown_html();        # server-side key bundle: show its TTL
    }
  }

  print qq{<script nonce="$CSP_NONCE">\n};
  print <<'JS';
(function(){
  var ta = document.getElementById('csr-pem');
  var cp = document.getElementById('csr-copy');
  var dl = document.getElementById('csr-dl');
  if (cp && ta) cp.addEventListener('click', function(){
    ta.select(); try { document.execCommand('copy'); } catch(e){}
  });
  if (dl && ta) dl.addEventListener('click', function(){
    try {
      var blob = new Blob([ta.value], { type: 'application/pkcs10' });
      var u = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = u; a.download = dl.getAttribute('data-fname') || 'request.csr';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function(){ URL.revokeObjectURL(u); }, 1000);
    } catch(e){}
  });
})();
JS
  print qq{</script>\n};
  page_foot( $query, new_query => 1 );
}

#==============================================================================#
# E-mail a generated CSR  (opt-in; ALLOW_CSR_MAIL).                            #
#                                                                              #
# A plain mail composer - compose -> preview -> confirm -> send. The decoded    #
# CSR summary goes in the (editable) body and the raw .csr is attached. This    #
# is NOT a request-automation / ticket API; it only composes and sends one      #
# e-mail. The app has no auth of its own, so: the feature is OFF by default;    #
# every user-supplied header value is stripped of CR/LF (header injection);     #
# addresses are format-checked; the attachment is re-parsed from the PEM        #
# server-side (never a client-supplied summary); and every send is logged.      #
# The SMTP_* settings are generic and reusable by any later mail feature.       #
#==============================================================================#

# Resolve host + port with the documented precedence: explicit SMTP_PORT wins
# over a :port in SMTP_SERVER, which wins over the TLS-mode default (25 for
# off/starttls, 465 for ssl). Returns ($host, $port).
sub _smtp_target
{
  my $host = $SMTP_SERVER // '';
  $host =~ s/^\s+|\s+$//g;
  my $hport;
  if ( $host =~ /^(.+):(\d+)$/ ) { $host = $1; $hport = $2; }
  my $port = $SMTP_PORT ? $SMTP_PORT
           : ( defined $hport && $hport >= 1 && $hport <= 65535 ) ? $hport
           : ( $SMTP_TLS eq 'ssl' ? 465 : 25 );
  return ( $host, $port );
}

# Are the TLS modules for the configured mode present? off needs none;
# starttls/ssl need IO::Socket::SSL (+ Net::SSLeay). Returns 1/0.
sub _smtp_tls_ok
{
  return 1 if $SMTP_TLS eq 'off';
  return eval { require IO::Socket::SSL; require Net::SSLeay; 1 } ? 1 : 0;
}

# Pre-flight gate. Returns ($ok, $reason). Drives the UI (show / grey-out with
# reason / hide) and guards the handler. Never "ok" when a mandatory key is
# missing or the TLS modules for the configured mode are absent.
sub mail_enabled
{
  return ( 0, 'disabled' ) unless $ALLOW_CSR_MAIL;
  return ( 0, 'Crypt::PKCS10 is not installed, so a CSR cannot be decoded for the mail.' )
      unless $HAVE_PKCS10;
  my ($host) = _smtp_target();
  return ( 0, 'SMTP_SERVER is not configured.' )        unless length $host;
  return ( 0, 'SMTP_ENVELOPE_FROM is not configured.' ) unless length( $SMTP_ENVELOPE_FROM // '' );
  return ( 0, "SMTP_TLS=$SMTP_TLS needs IO::Socket::SSL and Net::SSLeay, which are not installed." )
      unless _smtp_tls_ok();
  return ( 1, '' );
}

# Strip CR/LF/NUL from a value bound for a single header line - the core defence
# against SMTP/MIME header injection through user input.
sub _hdr_clean
{
  my $v = shift;
  $v = '' unless defined $v;
  $v =~ s/[\r\n\0]+/ /g;
  $v =~ s/^\s+|\s+$//g;
  return $v;
}

# Practical single-address check (not full RFC 5322): no whitespace or header
# metacharacters, one '@', a dotted domain. Enough to reject injection and typos.
sub _addr_ok
{
  my $a = shift;
  return 0 unless defined $a && length $a;
  return 0 if $a =~ /[\s\r\n\0,;<>"]/;
  return ( $a =~ /^[^@]+\@[^@]+\.[^@]+$/ ) ? 1 : 0;
}

# Split a comma/semicolon-separated recipient string and validate every address.
# Returns the cleaned list in list context (empty if ANY address is invalid or
# the field is empty), so one bad entry rejects the whole field.
sub _addr_list_ok
{
  my $s = shift;
  return () unless defined $s;
  my @a = grep { length } map { s/^\s+|\s+$//gr } split /[,;]/, $s;
  return () unless @a;
  _addr_ok($_) or return () for @a;
  return @a;
}

# The AUTH LOGIN password: SMTP_PASSWORD_FILE (0600) wins over inline
# SMTP_PASSWORD. Only a single trailing newline is stripped (the password may
# legitimately contain spaces or other characters).
sub _smtp_password
{
  if ( length( $SMTP_PASSWORD_FILE // '' ) && open my $fh, '<', $SMTP_PASSWORD_FILE )
  {
    local $/;
    my $p = <$fh>;
    close $fh;
    $p = '' unless defined $p;
    $p =~ s/\r?\n\z//;
    return $p;
  }
  return $SMTP_PASSWORD // '';
}

# Decode a CSR PEM into ($summary_text, $subject_dn, $cn, \@rows), where @rows is
# a list of [label, value] pairs. Server-side only - the summary and attachment
# are always derived from the PEM, never trusted from the client. Returns
# ('','','',[]) when the PEM cannot be parsed.
# S3: structural re-parse of the carried PEM - is it really a PKCS#10 request,
# not arbitrary text between BEGIN/END markers? The base64 must decode to a DER
# CertificationRequest: an outer SEQUENCE that spans the whole payload whose
# first element (CertificationRequestInfo) is itself a SEQUENCE. When
# Crypt::PKCS10 is present the full parse must also succeed. _tlv is the bounded
# parser (never over-reads), so a hostile blob cannot stall this check.
sub _csr_pem_parses
{
  my $pem = shift;
  return 0 unless defined $pem;
  my ($b64) = $pem =~ /-----BEGIN[^-]+-----(.*?)-----END/s;
  return 0 unless defined $b64;
  $b64 =~ s/\s+//g;
  return 0 unless length $b64;
  my $der = eval { MIME::Base64::decode($b64) };
  return 0 unless defined $der && length $der > 8;
  my ( $t, $hl, undef, $tot ) = _tlv( $der, 0 );
  return 0 unless $t == 0x30 && $tot == length $der;   # outer CertificationRequest
  my ( $it ) = _tlv( $der, $hl );
  return 0 unless $it == 0x30;                          # CertificationRequestInfo
  if ($HAVE_PKCS10)
  {
    my ( undef, undef, undef, $rows ) = _csr_text_summary($pem);
    return ( ref $rows eq 'ARRAY' && @$rows ) ? 1 : 0;
  }
  return 1;
}

sub _csr_text_summary
{
  my $pem = shift;
  return ( '', '', '', [] ) unless $HAVE_PKCS10 && defined $pem;
  my ($b64) = $pem =~ /-----BEGIN[^-]+-----(.*?)-----END/s;
  return ( '', '', '', [] ) unless defined $b64;
  $b64 =~ s/\s+//g;
  my $der = MIME::Base64::decode($b64);
  return ( '', '', '', [] ) unless defined $der && length $der;
  my $csr = eval { Crypt::PKCS10->new( $der, acceptPEM => 0, verifySignature => 0 ) };
  return ( '', '', '', [] ) unless $csr;

  my $dn = eval { scalar $csr->subject } // '';
  my $cn = eval { scalar $csr->commonName };
  $cn = '' unless defined $cn;

  my @rows;
  push @rows, [ 'Subject DN', $dn ] if length $dn;
  for my $f (
      [ 'Common name',  'commonName'             ],
      [ 'Organization', 'organizationName'       ],
      [ 'Org. unit',    'organizationalUnitName' ],
      [ 'Locality',     'localityName'           ],
      [ 'State',        'stateOrProvinceName'    ],
      [ 'Country',      'countryName'            ],
      [ 'Email',        'emailAddress'           ],
    )
  {
    my $m = $f->[1];
    my $v = eval { flat( scalar $csr->$m ) };
    push @rows, [ $f->[0], $v ] if defined $v && length $v;
  }
  my $pkalg = eval { $csr->pkAlgorithm };
  push @rows, [ 'Key algorithm', $pkalg ] if defined $pkalg && length $pkalg;
  my $kp = eval { $csr->subjectPublicKeyParams };
  if ( ref $kp eq 'HASH' )
  {
    my @p;
    push @p, $kp->{keytype}        if defined $kp->{keytype} && length $kp->{keytype};
    push @p, "$kp->{keylen} bits"  if defined $kp->{keylen}  && $kp->{keylen};
    push @rows, [ 'Key size', join( ', ', @p ) ] if @p;
  }
  my @san = eval { $csr->subjectAltName };
  push @rows, [ 'SAN', join( ', ', @san ) ] if @san;
  my $sig = eval { $csr->signatureAlgorithm };
  push @rows, [ 'Signature', $sig ] if defined $sig && length $sig;

  my $w = 0;
  for (@rows) { $w = length $_->[0] if length $_->[0] > $w; }
  my $text = join( "\n", map { sprintf( '%-*s : %s', $w, $_->[0], $_->[1] ) } @rows );
  return ( $text, $dn, $cn, \@rows );
}

# Default subject + body + attachment filename for a CSR PEM. The body is now the
# cover note only - the decoded "Request details" are rendered separately (as a
# styled table in the HTML part, and listed in the plain-text alternative).
sub _mail_defaults
{
  my $pem = shift;
  my ( undef, $dn, $cn ) = _csr_text_summary($pem);
  my $subject = length $dn ? "Certificate request for $dn" : 'Certificate request';
  my $att     = ( length $cn ? safe_name($cn) : 'request' ) . '.csr';
  my $body    = "Hello,\n\n"
              . "please find attached a PKCS#10 certificate signing request. Kindly "
              . "issue the certificate and return the signed certificate and chain.\n\n"
              . "Thank you.\n";
  return ( $subject, $body, $att );
}

# RFC 2822 date in a locale-independent form (fixed English day/month names).
sub _mail_date
{
  my @g = gmtime(time);
  my @dn = qw(Sun Mon Tue Wed Thu Fri Sat);
  my @mn = qw(Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec);
  return sprintf( '%s, %02d %s %04d %02d:%02d:%02d +0000',
      $dn[ $g[6] ], $g[3], $mn[ $g[4] ], $g[5] + 1900, $g[2], $g[1], $g[0] );
}

sub _mail_hostname
{
  my $h = $ENV{SERVER_NAME};
  return $h if defined $h && length $h && $h =~ /^[\w.-]+$/;
  my $hn = eval { require Sys::Hostname; Sys::Hostname::hostname() };
  return ( defined $hn && $hn =~ /^[\w.-]+$/ ) ? $hn : 'localhost';
}

# Decoded CSR rows as aligned plain text (for the text/plain alternative).
sub _csr_rows_text
{
  my $rows = shift || [];
  return '' unless @$rows;
  my $w = 0;
  for (@$rows) { $w = length $_->[0] if length $_->[0] > $w; }
  return join( "\n", map { sprintf( '%-*s : %s', $w, $_->[0], $_->[1] ) } @$rows );
}

# The plain-text alternative: the cover note, then the decoded request details.
# Returns UTF-8 BYTES. The body arrives as bytes (form input) and the summary as
# characters (decoded from the CSR); each piece is encoded to bytes before being
# joined, so a flag-on piece can never force a latin1 upgrade of a flag-off one.
sub _csr_mail_text
{
  my ($m) = @_;
  ( my $body = $m->{body} // '' ) =~ s/\s+\z//;
  utf8::encode($body) if utf8::is_utf8($body);
  my $rows = _csr_rows_text( $m->{summary_rows} );
  utf8::encode($rows) if utf8::is_utf8($rows);
  my $t = $body;
  $t .= "\n\nRequest details:\n" . $rows if length $rows;
  $t .= "\n\n-- \ndecode_cer $VERSION\n";
  return $t;
}

# RFC 2047 encode a header value that is not pure ASCII (e.g. a Subject with an
# umlaut), as a UTF-8 base64 encoded-word; pure-ASCII values pass through.
sub _mime_hdr_encode
{
  my $s = shift;
  return $s unless defined $s && length $s;
  my $b = $s;
  utf8::encode($b) if utf8::is_utf8($b);
  return $s if $b !~ /[^\x00-\x7f]/;
  return '=?UTF-8?B?' . MIME::Base64::encode( $b, '' ) . '?=';
}

# The branded card (outer bg table + 760px white card), same look as
# prime_trust.pl's summary e-mail. $logo_src is the logo <img src>: a data: URI
# for the in-browser preview, or cid:ctblogo for the sent message.
sub _csr_mail_card
{
  my ( $m, $logo_src ) = @_;
  my $HEAD = '#1f4e79'; my @ZEBRA = ( '#e9ebee', '#d8dce1' );
  my $font = 'font-family: sans-serif; line-height: 130%;';

  my $note = '';
  for my $para ( split /\n{2,}/, ( $m->{body} // '' ) )
  {
    $para =~ s/^\s+|\s+$//g;
    next unless length $para;
    ( my $p = esc($para) ) =~ s/\n/<br>/g;
    $note .= qq{<tr><td style="padding:2px 20px 10px;color:#222;font-size:14px;$font">$p</td></tr>};
  }

  my ( $rows, $i ) = ( '', 0 );
  for my $r ( @{ $m->{summary_rows} || [] } )
  {
    my $bg = $ZEBRA[ $i++ % 2 ];
    $rows .= qq{<tr bgcolor="$bg" style="background-color:$bg;">}
           . qq{<td bgcolor="$bg" style="background-color:$bg;padding:5px 10px;white-space:nowrap;color:#333;$font">}
           . esc( $r->[0] ) . qq{</td>}
           . qq{<td bgcolor="$bg" style="background-color:$bg;padding:5px 10px;color:#111;$font">}
           . qq{<span style="font-family:monospace;">} . esc( $r->[1] ) . qq{</span></td></tr>\n};
  }
  my $table = '';
  if ( length $rows )
  {
    my $th = qq{color:#fff;padding:5px 10px;text-align:left;$font};
    $table = qq{<tr><td style="padding:0 20px 4px;">}
           . qq{<table width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;$font">}
           . qq{<tr><th bgcolor="$HEAD" style="background-color:$HEAD;$th">Field</th>}
           . qq{<th bgcolor="$HEAD" style="background-color:$HEAD;$th">Value</th></tr>\n}
           . $rows . qq{</table></td></tr>};
  }

  require POSIX;                      # not use'd at top: load before strftime
  my $when = POSIX::strftime( '%Y-%m-%d %H:%M:%S %Z', localtime );
  my $att  = esc( $m->{att_name} // '' );

  return qq{<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" }
       . qq{bgcolor="#f4f5f7" style="background-color:#f4f5f7;"><tr>}
       . qq{<td align="center" style="padding:20px 12px;">}
       . qq{<table role="presentation" width="760" cellpadding="0" cellspacing="0" border="0" }
       . qq{bgcolor="#ffffff" style="width:760px;max-width:760px;background-color:#ffffff;}
       . qq{border:1px solid #e1e4e8;border-radius:8px;">}
       . qq{<tr><td style="padding:16px 20px 6px;">}
       . qq{<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>}
       . qq{<td style="vertical-align:middle;"><img src="$logo_src" alt="" width="40" height="40" style="display:block;border-radius:8px;"></td>}
       . qq{<td style="vertical-align:middle;padding-left:12px;">}
       . qq{<span style="$font font-size:18px;font-weight:600;color:#1f4e79;">Certificate Toolbox</span><br>}
       . qq{<span style="$font color:#555;font-size:13px;">certificate request</span></td>}
       . qq{</tr></table></td></tr>}
       . qq{<tr><td style="padding:0 20px 12px;color:#555;font-size:13px;$font">$when</td></tr>}
       . $note
       . $table
       . qq{<tr><td style="padding:10px 20px 4px;color:#333;font-size:13px;$font">}
       . qq{&#128206; Attached: <span style="font-family:monospace;">$att</span></td></tr>}
       . qq{<tr><td style="padding:10px 20px 16px;color:#8a929b;font-size:12px;$font">}
       . qq{decode_cer $VERSION</td></tr>}
       . qq{</table></td></tr></table>};
}

# Full HTML document wrapping the card (for the sent message).
sub _csr_mail_html
{
  my ( $m, $logo_src ) = @_;
  return qq{<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">}
       . qq{<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch>}
       . qq{</o:OfficeDocumentSettings></xml><![endif]--></head>}
       . qq{<body style="margin:0;padding:0;background-color:#f4f5f7;">}
       . _csr_mail_card( $m, $logo_src )
       . qq{</body></html>};
}

# Build the message: multipart/mixed [ multipart/related [ multipart/alternative
# [ text/plain, text/html ], inline logo ], .csr attachment ]. Single CRLF string.
sub _mail_build
{
  my ($m) = @_;
  my $rnd = sub { conv_rand_token(12) || sprintf( '%d%d', time, $$ ) };
  my ( $mix, $rel, $alt ) = ( 'dcbmix-' . $rnd->(), 'dcbrel-' . $rnd->(), 'dcbalt-' . $rnd->() );
  my $mid = '<' . ( conv_rand_token(16) || sprintf( '%d.%d', time, $$ ) )
          . '@' . _mail_hostname() . '>';
  my $to  = ref $m->{to_list} eq 'ARRAY' ? join( ', ', @{ $m->{to_list} } ) : $m->{to};

  my @h = ( "Date: " . _mail_date(), "From: " . $m->{from}, "To: " . $to );
  push @h, "Cc: "       . $m->{cc}      if length( $m->{cc}      // '' );
  push @h, "Reply-To: " . $m->{replyto} if length( $m->{replyto} // '' );
  push @h, "Subject: "  . _mime_hdr_encode( $m->{subject} ),
           "Message-ID: $mid", "MIME-Version: 1.0",
           qq{Content-Type: multipart/mixed; boundary="$mix"}, "X-Mailer: decode_cer";
  my $out = join( "\r\n", @h ) . "\r\n\r\n"
          . "This is a multipart message in MIME format.\r\n";

  # 1) related: alternative (text + html) + the inline logo
  $out .= "--$mix\r\n"
        . qq{Content-Type: multipart/related; boundary="$rel"\r\n\r\n}
        . "--$rel\r\n"
        . qq{Content-Type: multipart/alternative; boundary="$alt"\r\n\r\n};

  ( my $text = _csr_mail_text($m) ) =~ s/\r?\n/\r\n/g;
  $out .= "--$alt\r\n"
        . "Content-Type: text/plain; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: 8bit\r\n\r\n"
        . $text . "\r\n";

  ( my $html64 = MIME::Base64::encode( _csr_mail_html( $m, 'cid:ctblogo' ), '' ) ) =~ s/(.{1,76})/$1\r\n/g;
  $out .= "--$alt\r\n"
        . "Content-Type: text/html; charset=UTF-8\r\n"
        . "Content-Transfer-Encoding: base64\r\n\r\n"
        . $html64
        . "--$alt--\r\n";

  ( my $logo = $LOGO_PNG_BASE64 // '' ) =~ s/\s+//g;
  if ( length $logo )
  {
    ( my $lb = $logo ) =~ s/(.{1,76})/$1\r\n/g;
    $out .= "--$rel\r\n"
          . "Content-Type: image/png\r\n"
          . "Content-Transfer-Encoding: base64\r\n"
          . "Content-ID: <ctblogo>\r\n"
          . qq{Content-Disposition: inline; filename="logo.png"\r\n\r\n}
          . $lb;
  }
  $out .= "--$rel--\r\n";

  # 2) the .csr attachment
  ( my $att64 = MIME::Base64::encode( $m->{att_bytes}, '' ) ) =~ s/(.{1,76})/$1\r\n/g;
  $out .= "--$mix\r\n"
        . qq{Content-Type: application/octet-stream; name="$m->{att_name}"\r\n}
        . "Content-Transfer-Encoding: base64\r\n"
        . qq{Content-Disposition: attachment; filename="$m->{att_name}"\r\n\r\n}
        . $att64
        . "--$mix--\r\n";
  return $out;
}

# Connect per SMTP_TLS. No plaintext fallback: starttls/ssl that cannot be
# established fail the send. Returns ($smtp, $err).
sub _smtp_connect
{
  my ( $host, $port ) = @_;
  require Net::SMTP;
  if ( $SMTP_TLS eq 'ssl' )
  {
    no warnings 'once';
    my $v = $Net::SMTP::VERSION || 0;
    return ( undef, 'implicit TLS (SMTP_TLS=ssl) needs Net::SMTP 3.00+ with SSL support' )
        if $v < 3;
    my $smtp = Net::SMTP->new( $host, Port => $port, Timeout => 30, SSL => 1 );
    return ( undef, "TLS connect to $host:$port failed" ) unless $smtp;
    return ( $smtp, '' );
  }

  my $smtp = Net::SMTP->new( $host, Port => $port, Timeout => 30 );
  return ( undef, "SMTP connect to $host:$port failed" ) unless $smtp;
  if ( $SMTP_TLS eq 'starttls' )
  {
    unless ( $smtp->can('starttls') && $smtp->starttls )
    {
      eval { $smtp->quit };
      return ( undef, 'STARTTLS could not be established; refusing to send in clear (SMTP_TLS=starttls)' );
    }
  }
  return ( $smtp, '' );
}

# Send one assembled message. Returns ($ok, $err). Per-request connection -
# opened and quit here, never cached across mod_perl requests.
sub smtp_send
{
  my ($m) = @_;
  my ( $host, $port ) = _smtp_target();
  my ( $smtp, $err ) = _smtp_connect( $host, $port );
  return ( 0, $err ) unless $smtp;
  my $fail = sub { eval { $smtp->quit }; return ( 0, $_[0] ); };

  if ( length( $SMTP_USER // '' ) )
  {
    return $fail->('SMTP AUTH failed') unless $smtp->auth( $SMTP_USER, _smtp_password() );
  }
  return $fail->('MAIL FROM rejected') unless $smtp->mail( $m->{env_from} );
  my @rcpt = ( ref $m->{to_list} eq 'ARRAY' ? @{ $m->{to_list} }
                                            : grep { length } ( $m->{to} ) );
  push @rcpt, $m->{cc} if length( $m->{cc} // '' );
  return $fail->('RCPT TO rejected') unless @rcpt && $smtp->to(@rcpt);
  return $fail->('DATA rejected')    unless $smtp->data;
  $smtp->datasend( _mail_build($m) );
  return $fail->('message rejected at end of DATA') unless $smtp->dataend;
  eval { $smtp->quit };
  return ( 1, '' );
}

# The mail spool directory: SPOOL_DIR when set, else a 'spool' dir alongside the
# cache dirs (the parent of $CRL_CACHE) - e.g. /www/certcache/spool for the
# default layout, a SIBLING of crl/cache/tmp, not nested under the CRL cache.
# Returns '' when neither is known.
sub _spool_dir
{
  return $SPOOL_DIR if length( $SPOOL_DIR // '' );
  return '' unless length( $CRL_CACHE // '' );
  ( my $root = $CRL_CACHE ) =~ s{/+[^/]+/*$}{};   # parent of the crl dir
  return length $root ? "$root/spool" : "$CRL_CACHE/spool";
}

# Where the send log lives: EMAIL_LOG when set, else <spool>/email.log.
sub _email_log_path
{
  return $EMAIL_LOG if length( $EMAIL_LOG // '' );
  my $spool = _spool_dir();
  return length $spool ? "$spool/email.log" : '';
}

# Append one TSV line per send attempt (path per _email_log_path). Best-effort
# (never blocks a send).
sub email_log
{
  my ( $m, $result, $detail ) = @_;
  my $path = _email_log_path();
  return unless length $path;
  ( my $dir = $path ) =~ s{/[^/]+$}{};
  if ( length $dir && ! -d $dir )
  {
    require File::Path;
    eval { File::Path::make_path( $dir, { mode => 0700 } ) };
  }
  my @g = gmtime(time);
  my $ts = sprintf( '%04d-%02d-%02dT%02d:%02d:%02dZ',
      $g[5] + 1900, $g[4] + 1, $g[3], $g[2], $g[1], $g[0] );
  my @f = ( $ts, ( $ENV{REMOTE_ADDR} // '-' ),
            $m->{env_from}, $m->{from}, $m->{to}, ( $m->{cc} // '' ),
            $m->{subject}, $result, ( $detail // '' ) );
  s/[\t\r\n]+/ /g for @f;
  if ( open my $fh, '>>', $path )
  {
    eval { flock( $fh, 2 ) };
    print $fh join( "\t", @f ), "\n";
    eval { flock( $fh, 8 ) };
    close $fh;
  }
}

# S3 helpers: open-relay controls for the CSR-mail composer. ------------------

# A comma-separated config list -> cleaned, lower-cased entries.
sub _csv_list
{
  my $s = shift;
  return () unless defined $s && length $s;
  return grep { length } map { my $t = lc $_; $t =~ s/^\s+|\s+$//g; $t } split /,/, $s;
}

# The configured sender (From) domains, if any.
sub _csr_mail_sender_domains { return _csv_list($CSR_MAIL_SENDER_DOMAINS); }

# Recipient allow-list test. Empty allow-list -> every address permitted
# (legacy). An entry may be a fixed address (local@domain), a bare domain
# (acme.com) or a leading-@ domain (@acme.com); the address's domain is matched
# for the domain forms, the whole address for the fixed form.
sub _rcpt_allowed
{
  my $addr  = lc( shift // '' );
  my @allow = _csv_list($CSR_MAIL_RECIPIENTS);
  return 1 unless @allow;
  my ($dom) = $addr =~ /\@([^@]+)$/;
  $dom = defined $dom ? $dom : '';
  for my $e (@allow)
  {
    if    ( $e =~ /^@(.+)$/ ) { return 1 if length $dom && $dom eq $1; }   # @domain
    elsif ( $e =~ /\@/ )      { return 1 if $addr eq $e; }                 # local@domain
    else                      { return 1 if length $dom && $dom eq $e; }   # bare domain
  }
  return 0;
}

# Constant-time string compare (equal length hex MACs).
sub _const_eq
{
  my ( $a, $b ) = @_;
  return 0 unless defined $a && defined $b && length $a == length $b;
  my $d = 0;
  $d |= ord( substr $a, $_, 1 ) ^ ord( substr $b, $_, 1 ) for 0 .. length($a) - 1;
  return $d == 0 ? 1 : 0;
}

# Per-install HMAC key for the send token, stored once (0600) in the spool dir
# and cached per process. '' when there is no spool dir or no CSPRNG - in which
# case the send token cannot be issued or verified, so sending is refused.
our $CSR_MAIL_SECRET;
sub _csr_mail_secret
{
  return $CSR_MAIL_SECRET if defined $CSR_MAIL_SECRET;
  my $spool = _spool_dir();
  return ( $CSR_MAIL_SECRET = '' ) unless length $spool;
  my $kf = "$spool/.mail_hmac_key";
  if ( open my $fh, '<', $kf )
  {
    local $/; my $k = <$fh>; close $fh;
    $k = '' unless defined $k; $k =~ s/\s+//g;
    return ( $CSR_MAIL_SECRET = $k ) if $k =~ /^[0-9a-f]{32,}$/;
  }
  unless ( -d $spool )
  {
    require File::Path; eval { File::Path::make_path( $spool, { mode => 0700 } ) };
  }
  my $k = conv_rand_token(32);
  return ( $CSR_MAIL_SECRET = '' ) unless defined $k && length $k;
  if ( open my $fh, '>', $kf ) { chmod 0600, $kf; print $fh $k; close $fh; }
  return ( $CSR_MAIL_SECRET = $k );
}

# SHA-256 over the canonical field tuple a token is bound to.
sub _csr_mail_field_hash
{
  my $f = shift;
  require Digest::SHA;
  my $data = join( "\x00", map { defined $_ ? $_ : '' }
      $f->{from}, $f->{to}, $f->{subject}, $f->{body}, $f->{pem} );
  utf8::encode($data) if utf8::is_utf8($data);
  return Digest::SHA::sha256_hex($data);
}

# Issue a send token bound to the previewed fields: "<issued>:<hmac>". '' when
# no server secret is available.
sub _csr_mail_issue_token
{
  my $f      = shift;
  my $secret = _csr_mail_secret();
  return '' unless length $secret;
  my $issued = time;
  require Digest::SHA;
  my $mac = Digest::SHA::hmac_sha256_hex( "$issued\x00" . _csr_mail_field_hash($f), $secret );
  return "$issued:$mac";
}

# Verify a send token against the submitted fields and claim it (single-use).
# Returns ( 1, '' ) on success or ( 0, reason ).
sub _csr_mail_check_token
{
  my ( $tok, $f ) = @_;
  my $secret = _csr_mail_secret();
  return ( 0, 'the server is not configured to send mail (no spool dir)' )
      unless length $secret;
  return ( 0, 'missing or malformed send token - start again from Compose' )
      unless defined $tok && $tok =~ /^(\d+):([0-9a-f]{64})$/;
  my ( $issued, $mac ) = ( $1, $2 );
  my $ttl = ( $CSR_MAIL_TOKEN_TTL && $CSR_MAIL_TOKEN_TTL > 0 ) ? $CSR_MAIL_TOKEN_TTL : 3600;
  my $now = time;
  return ( 0, 'the preview has expired - open a fresh preview and send again' )
      if $issued > $now + 60 || $now - $issued > $ttl;
  require Digest::SHA;
  my $want = Digest::SHA::hmac_sha256_hex( "$issued\x00" . _csr_mail_field_hash($f), $secret );
  return ( 0, 'the message was changed after preview - preview it again' )
      unless _const_eq( $mac, $want );
  return ( 0, 'this preview was already sent - open a fresh preview to send again' )
      unless _csr_mail_claim_token( $mac, $issued );
  return ( 1, '' );
}

# Atomically claim a token marker so a given preview can be sent only once.
# O_EXCL create succeeds exactly once; a second send finds the marker and fails.
sub _csr_mail_claim_token
{
  my ( $mac, $issued ) = @_;
  my $spool = _spool_dir();
  return 0 unless length $spool;              # no store -> cannot guarantee single-use
  my $dir = "$spool/mailtok";
  unless ( -d $dir )
  {
    require File::Path; eval { File::Path::make_path( $dir, { mode => 0700 } ) };
  }
  _csr_mail_reap_tokens($dir);
  require Fcntl;
  my $mf = "$dir/$mac";
  if ( sysopen my $fh, $mf, Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600 )
  {
    print $fh "$issued\n"; close $fh; return 1;
  }
  return 0;
}

# Drop token markers past the TTL (bounded housekeeping; best-effort).
sub _csr_mail_reap_tokens
{
  my $dir = shift;
  my $ttl = ( $CSR_MAIL_TOKEN_TTL && $CSR_MAIL_TOKEN_TTL > 0 ) ? $CSR_MAIL_TOKEN_TTL : 3600;
  opendir my $dh, $dir or return;
  my $now = time;
  while ( defined( my $e = readdir $dh ) )
  {
    next unless $e =~ /^[0-9a-f]{64}$/;
    my $p = "$dir/$e";
    my $age = $now - ( ( stat $p )[9] || $now );
    unlink $p if $age > $ttl + 60;
  }
  closedir $dh;
}

# Read + validate the carried CSR PEM from the request. Returns the cleaned PEM
# or '' when it is missing / not a PKCS#10 request.
sub _mail_csr_param
{
  my $query = shift;
  my $pem = $query->param('p_mail_csr');
  return '' unless defined $pem && length $pem;
  $pem =~ s/\r//g;
  return '' unless $pem =~ /-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----/;
  return $pem;
}

# Print the compose <form>. Plain POST, CSP-safe (no inline JS). Values come
# from the submitted params when present, else from the per-CSR defaults.
sub _mail_compose_form
{
  my ( $query, $pem, $error ) = @_;
  my ( $d_subj, $d_body, undef ) = _mail_defaults($pem);

  # prefill: From from the CSR's own emailAddress if present; To from CONTACT_EMAIL.
  my ( $csum, undef, undef ) = _csr_text_summary($pem);
  my $csr_email = ( $csum =~ /^Email\s*:\s*(\S+)/m ) ? $1 : '';

  my $v = sub {
    my ( $p, $def ) = @_;
    my $val = $query->param($p);
    return defined $val ? $val : $def;
  };
  my @sdoms = _csr_mail_sender_domains();
  # In sender-domain mode the From prefill contributes only its local part.
  my ( $csr_local, $csr_dom ) = $csr_email =~ /^([^@]+)\@(.+)$/ ? ( $1, lc $2 ) : ( '', '' );
  my $from  = $v->( 'p_mail_from',       $csr_email );
  my $flocal= $v->( 'p_mail_fromlocal',  $csr_local );
  my $fdom  = lc $v->( 'p_mail_fromdomain',
                       ( grep { $_ eq $csr_dom } @sdoms ) ? $csr_dom : ( $sdoms[0] // '' ) );
  my $to   = $v->( 'p_mail_to',      ( $CONTACT_EMAIL // '' ) );
  my $subj = $v->( 'p_mail_subject', $d_subj );
  my $body = $v->( 'p_mail_body',    $d_body );

  print qq{<div class="tool-section"><h2 class="tool-section-title">Email this request</h2>\n};
  print qq{<p class="rev-detail">Send this CSR to your CA / IT team. The decoded }
      . qq{summary goes in the message and the <code>.csr</code> is attached. The }
      . qq{envelope sender is <code>} . esc($SMTP_ENVELOPE_FROM) . qq{</code>; your }
      . qq{address below is used as the <em>From</em> header and copied (Cc) to you. }
      . qq{<em>To</em> may hold several addresses, separated by a comma.</p>\n};
  print page_banner( 'error', '&#9888; ' . esc($error) ) if defined $error && length $error;

  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_mail" value="preview">\n};
  print qq{<input type="hidden" name="p_mail_csr" value="} . esc($pem) . qq{">\n};
  my $row = sub {
    my ( $label, $name, $val, $ph, $maxlen ) = @_;
    $maxlen ||= 255;
    print qq{<div class="file-row"><label for="$name">$label</label>}
        . qq{<input type="text" name="$name" id="$name" class="pw-input" maxlength="$maxlen" }
        . qq{value="} . esc($val) . qq{" placeholder="} . esc( $ph // '' ) . qq{" }
        . qq{autocapitalize="off" autocorrect="off" spellcheck="false"></div>\n};
  };
  if (@sdoms)
  {
    # local-part input + server-controlled domain picker; the domain can only be
    # one of the configured values, so the sender domain is never attacker-set.
    my $opts = join( '', map {
        my $sel = ( $_ eq $fdom ) ? ' selected' : '';
        qq{<option value="} . esc($_) . qq{"$sel>\@} . esc($_) . qq{</option>}
      } @sdoms );
    print qq{<div class="file-row"><label for="p_mail_fromlocal">From (header) *</label>}
        . qq{<span class="mail-from-split">}
        . qq{<input type="text" name="p_mail_fromlocal" id="p_mail_fromlocal" class="pw-input" }
        . qq{maxlength="128" value="} . esc($flocal) . qq{" placeholder="you" }
        . qq{autocapitalize="off" autocorrect="off" spellcheck="false">}
        . qq{<select name="p_mail_fromdomain" id="p_mail_fromdomain" class="pw-input">}
        . $opts . qq{</select></span></div>\n};
  }
  else
  {
    $row->( 'From (header) *', 'p_mail_from',    $from, 'you@acme.com' );
  }
  $row->( 'To *',            'p_mail_to',      $to,   'pki@acme.com, ca@acme.com', 512 );
  $row->( 'Subject',         'p_mail_subject', $subj, '' );
  print qq{<div class="file-row"><label for="p_mail_body">Body</label>}
      . qq{<textarea name="p_mail_body" id="p_mail_body" class="cer-input" rows="12">}
      . esc($body) . qq{</textarea></div>\n};
  print qq{<div class="action-row">}
      . qq{<button type="submit" class="btn btn-primary">Preview email &rarr;</button></div>\n};
  print $query->end_form;
  print qq{</div>\n};
}

# Render the preview ("mockup") with the Confirm send gate. All values ride in
# hidden fields so Confirm/Edit re-post them; nothing is sent until Confirm.
sub _mail_preview_page
{
  my ( $query, $pem, $f ) = @_;   # $f: cleaned {from,to,cc,replyto,subject,body,att}
  print qq{<div class="tool-section"><h2 class="tool-section-title">Preview &ndash; confirm to send</h2>\n};
  print qq{<p class="rev-detail">Nothing is sent until you press <strong>Confirm send</strong>.</p>\n};

  print qq{<table class="kv">\n};
  print row( 'From',    '<span class="v-mono">' . esc( $f->{from} ) . '</span>' );
  print row( 'To',      '<span class="v-mono">' . esc( $f->{to} )   . '</span>' );
  print row( 'Cc',      '<span class="v-mono">' . esc( $f->{cc} )   . '</span>' ) if length $f->{cc};
  print row( 'Reply-To','<span class="v-mono">' . esc( $f->{replyto} ) . '</span>' ) if length $f->{replyto};
  print row( 'Subject', esc( $f->{subject} ) );
  print row( 'Envelope', '<span class="v-mono">' . esc( $f->{env_from} )
           . '</span> via <span class="v-mono">' . esc( join ':', _smtp_target() ) . '</span>' );
  print qq{</table>\n};

  # Render the actual HTML message, exactly as it will be sent. The logo is
  # shown via a data: URI here (cid: only resolves inside a mail client).
  ( my $logo = $LOGO_PNG_BASE64 // '' ) =~ s/\s+//g;
  my $logo_src = length $logo ? "data:image/png;base64,$logo" : 'cid:ctblogo';
  print qq{<p class="rev-detail">This is the message that will be sent:</p>\n};
  print qq{<div class="mail-preview">} . _csr_mail_card( $f, $logo_src ) . qq{</div>\n};
  print qq{<p class="rev-detail">&#128206; Attachment: <code>} . esc( $f->{att} )
      . qq{</code> &ndash; } . length( $f->{att_bytes} ) . qq{ bytes, application/octet-stream</p>\n};

  my $hid = sub {
    my ( $n, $val ) = @_;
    print qq{<input type="hidden" name="$n" value="} . esc($val) . qq{">\n};
  };
  # From hidden fields depend on the mode: in sender-domain mode the send step
  # re-reads the local part and the (allow-listed) domain, so carry those; the
  # free-form field is carried only in legacy mode.
  my @sdoms = _csr_mail_sender_domains();
  my ( $flocal, $fdom ) = $f->{from} =~ /^([^@]+)\@(.+)$/ ? ( $1, $2 ) : ( $f->{from}, '' );

  print $query->start_form( -method => 'POST' );
  $hid->( 'p_mail',         'send' );
  $hid->( 'p_mail_csr',     $pem );
  if (@sdoms) { $hid->( 'p_mail_fromlocal', $flocal ); $hid->( 'p_mail_fromdomain', $fdom ); }
  else        { $hid->( 'p_mail_from',      $f->{from} ); }
  $hid->( 'p_mail_to',      $f->{to} );
  $hid->( 'p_mail_subject', $f->{subject} );
  $hid->( 'p_mail_body',    $f->{body} );
  # Single-use token bound to exactly these previewed fields (S3): the send step
  # refuses without it, so a cross-site POST that never previewed cannot send.
  $hid->( 'p_mail_token',   _csr_mail_issue_token($f) );
  print qq{<div class="action-row">}
      . qq{<button type="submit" class="btn btn-primary">Confirm send</button></div>\n};
  print $query->end_form;

  # "Edit" re-opens the compose form with the same values (separate POST).
  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_mail" value="compose">\n};
  print qq{<input type="hidden" name="p_mail_csr" value="} . esc($pem) . qq{">\n};
  if (@sdoms) { print qq{<input type="hidden" name="p_mail_fromlocal" value="} . esc($flocal)
                    . qq{">\n<input type="hidden" name="p_mail_fromdomain" value="} . esc($fdom) . qq{">\n}; }
  else        { print qq{<input type="hidden" name="p_mail_from" value="} . esc( $f->{from} ) . qq{">\n}; }
  print qq{<input type="hidden" name="p_mail_to" value="} . esc( $f->{to} ) . qq{">\n};
  print qq{<input type="hidden" name="p_mail_subject" value="} . esc( $f->{subject} ) . qq{">\n};
  print qq{<input type="hidden" name="p_mail_body" value="} . esc( $f->{body} ) . qq{">\n};
  print qq{<div class="action-row"><button type="submit" class="btn">&larr; Edit</button></div>\n};
  print $query->end_form;
  print qq{</div>\n};
}

# Collect + validate the compose fields into a message hash. Returns ($f, $err):
# $f is undef when $err is set (re-render compose with the error).
sub _mail_collect
{
  my ( $query, $pem ) = @_;

  # From: in sender-domain mode the domain is chosen from the allow-list and the
  # user supplies only the local part, so the sender domain can never be forged;
  # otherwise the legacy free-form From field is used.
  my @sdoms = _csr_mail_sender_domains();
  my $from;
  if (@sdoms)
  {
    my $local = _hdr_clean( scalar $query->param('p_mail_fromlocal') );
    my $dom   = lc _hdr_clean( scalar $query->param('p_mail_fromdomain') );
    return ( undef, 'Choose a sender domain from the list.' )
        unless length $dom && grep { $_ eq $dom } @sdoms;
    return ( undef, 'Enter the local part of the sender address (before the @).' )
        unless length $local;
    return ( undef, 'The sender local part must not contain spaces or "@".' )
        if $local =~ /[\s\@,;<>"\r\n\0]/;
    $from = "$local\@$dom";
  }
  else
  {
    $from = _hdr_clean( scalar $query->param('p_mail_from') );
  }

  my $to   = _hdr_clean( scalar $query->param('p_mail_to') );
  my $subj = _hdr_clean( scalar $query->param('p_mail_subject') );
  my $body = scalar $query->param('p_mail_body');
  $body = '' unless defined $body;
  $body =~ s/\r//g;

  return ( undef, 'Enter a valid From address.' ) unless _addr_ok($from);
  my @to = _addr_list_ok($to);
  return ( undef, 'Enter one or more valid To addresses (separate several with a comma).' )
      unless @to;

  # Recipient cap and allow-list (open-relay controls).
  my $cap = ( $CSR_MAIL_MAX_RCPT && $CSR_MAIL_MAX_RCPT > 0 ) ? $CSR_MAIL_MAX_RCPT : 5;
  return ( undef, "Too many recipients (at most $cap)." ) if @to > $cap;
  if ( length( $CSR_MAIL_RECIPIENTS // '' ) )
  {
    my @bad = grep { !_rcpt_allowed($_) } @to;
    return ( undef, 'Recipient not permitted: ' . join( ', ', @bad )
           . '. Allowed: ' . $CSR_MAIL_RECIPIENTS . '.' ) if @bad;
  }

  return ( undef, 'The subject must not be empty.' ) unless length $subj;
  return ( undef, 'The message body must not be empty.' ) unless $body =~ /\S/;

  # Server-side re-parse: never attach/send unless the carried PEM really is a
  # PKCS#10 request (not arbitrary text between the BEGIN/END markers).
  return ( undef, 'The attached request is not a valid certificate signing request.' )
      unless _csr_pem_parses($pem);
  my ( undef, undef, $cn, $rows ) = _csr_text_summary($pem);
  my $att = ( length $cn ? safe_name($cn) : 'request' ) . '.csr';
  my $replyto = ( $SMTP_REPLY_TO eq 'envelope' ) ? $SMTP_ENVELOPE_FROM : $from;

  my $f = {
    env_from     => $SMTP_ENVELOPE_FROM,
    from         => $from,
    to           => join( ', ', @to ),  # header + log display
    to_list      => \@to,               # RCPT TO recipients
    cc           => $from,              # the requester is always Cc'd
    replyto      => _hdr_clean($replyto),
    subject      => $subj,
    body         => $body,
    summary_rows => $rows,              # decoded CSR fields (for the table)
    att          => $att,
    att_name     => $att,
    att_bytes    => $pem,
    pem          => $pem,               # bound by the send token's field hash
  };
  return ( $f, '' );
}

# Dispatch for the e-mail flow (reached via the p_mail param). Emits its own
# page_head/page_foot and exits. Gated hard by mail_enabled().
sub csr_mail_page
{
  my $query = shift;
  my $step  = _norm_mail_step( scalar $query->param('p_mail') );

  my ( $ok, $why ) = mail_enabled();
  if ( !$ok )
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    print page_banner( 'error', '&#9888; The e-mail feature is not available: ' . esc($why) );
    page_foot( $query, new_query => 1 );
    return;
  }

  my $pem = _mail_csr_param($query);
  if ( !length $pem )
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    print page_banner( 'error', '&#9888; No certificate signing request was supplied.' );
    page_foot( $query, new_query => 1 );
    return;
  }

  if ( $step eq 'compose' )
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    _mail_compose_form( $query, $pem );
    page_foot( $query, new_query => 1 );
    return;
  }

  if ( $step eq 'preview' )
  {
    my ( $f, $err ) = _mail_collect( $query, $pem );
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    if ($err) { _mail_compose_form( $query, $pem, $err ); }
    else      { _mail_preview_page( $query, $pem, $f ); }
    page_foot( $query, new_query => 1 );
    return;
  }

  # step eq 'send'
  # S3: a send is a state-changing, outbound action, so it runs only for a
  # same-origin POST ($REQ_WRITE_OK). A cross-site POST is bounced back to the
  # composer and never reaches the SMTP sink.
  if ( !$REQ_WRITE_OK )
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    print page_banner( 'error', '&#9888; This request did not originate from the '
        . 'composer on this site, so nothing was sent. Please preview and send again.' );
    _mail_compose_form( $query, $pem );
    page_foot( $query, new_query => 1 );
    return;
  }

  my ( $f, $err ) = _mail_collect( $query, $pem );
  if ($err)
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    _mail_compose_form( $query, $pem, $err );
    page_foot( $query, new_query => 1 );
    return;
  }

  # S3: the send must carry the single-use token the preview issued for exactly
  # these fields. This ties every send to a preview, makes it one-shot, and
  # refuses a replay or any post-preview tampering.
  my ( $tok_ok, $tok_why ) = _csr_mail_check_token( scalar $query->param('p_mail_token'), $f );
  if ( !$tok_ok )
  {
    page_head( $query, no_store => 1 );
    print "<h1>Email a request</h1>\n";
    print page_banner( 'error', '&#9888; The request was not sent: ' . esc($tok_why) . '.' );
    _mail_preview_page( $query, $pem, $f );
    page_foot( $query, new_query => 1 );
    return;
  }

  my ( $sent, $serr ) = smtp_send($f);
  email_log( $f, ( $sent ? 'ok' : 'error' ), $serr );

  page_head( $query, no_store => 1 );
  print "<h1>Email a request</h1>\n";
  if ($sent)
  {
    print page_banner( 'ok', '&#10003; The request was sent to <code>'
        . esc( $f->{to} ) . '</code> (copy to <code>' . esc( $f->{from} ) . '</code>).' );
  }
  else
  {
    print page_banner( 'error', '&#9888; The message could not be sent: ' . esc($serr)
        . '. Nothing was delivered.' );
  }
  page_foot( $query, new_query => 1 );
}

# Whitelist the p_mail step.
sub _norm_mail_step
{
  my $s = shift;
  $s = '' unless defined $s;
  return ( $s =~ /^(compose|preview|send)$/ ) ? $s : 'compose';
}

#==============================================================================#
# SSH Key-tools engine                                                         #
#                                                                              #
# Generate and convert SSH keys in OpenSSH and PuTTY (.ppk) formats using       #
# CryptX only (+ Crypt::Argon2 for PPK v3 encryption) - no ssh-keygen, no       #
# puttygen, no openssl binary. Wire formats are taken from the PuTTY source     #
# (sshpubk.c / sshecc.c) and OpenSSH PROTOCOL.key, and were cross-checked       #
# byte-for-byte against real puttygen 0.84 sample files: RSA/DSA PPK v2,        #
# ECDSA PPK v3 (plain) and ECDSA PPK v3 encrypted (Argon2id + HMAC-SHA-256).    #
#                                                                              #
# PPK v3 (default) uses Argon2id + HMAC-SHA-256 with the IV taken from the KDF  #
# block; PPK v2 uses the SHA-1 KDF/MAC with a zero IV. Key types: rsa, ecdsa    #
# (nistp256/384/521), ed25519.                                                 #
#==============================================================================#

# Lazy capability probes. The CryptX modules are required only on the first call
# while $ENABLE_SSH_KEY is on, so a server with the feature off never loads them.
# Results are memoised for the life of the (possibly persistent) interpreter.
our ($_SSH_HAVE, $_SSH_ARGON2);
sub _ssh_have {
    return 0 unless $ENABLE_SSH_KEY;
    return $_SSH_HAVE if defined $_SSH_HAVE;
    $_SSH_HAVE = eval {
        require Crypt::PK::RSA;    require Crypt::PK::ECC;    require Crypt::PK::Ed25519;
        require Crypt::PK::Ed448;  require Crypt::PK::DSA;
        require Crypt::Mode::CBC;  require Crypt::Mac::HMAC;
        require Crypt::Digest::SHA1; require Crypt::Digest::SHA256; require Crypt::PRNG;
        1;
    } ? 1 : 0;
    return $_SSH_HAVE;
}
# Crypt::Argon2 is needed ONLY to ENCRYPT a PPK v3 (Argon2id KDF). PPK v3
# unencrypted and every PPK v2 (incl. encrypted, SHA-1 KDF) need only CryptX.
sub _ssh_have_argon2 {
    return 0 unless $ENABLE_SSH_KEY;
    return $_SSH_ARGON2 if defined $_SSH_ARGON2;
    $_SSH_ARGON2 = eval { require Crypt::Argon2; 1 } ? 1 : 0;
    return $_SSH_ARGON2;
}

# Argon2id parameters for a freshly ENCRYPTED PPK v3. PuTTY stores these in the
# file and re-derives from them, so the exact values only trade server CPU for
# brute-force cost - they do not affect interoperability.
our ($SSH_A2_MEM, $SSH_A2_PASS, $SSH_A2_PAR) = (8192, 16, 1);   # KiB, passes, lanes

# SSH curve id <-> CryptX curve_name. Kept as self-contained subs (no file-scope
# lexicals) so the test harness can extract the engine subs individually.
sub _ssh_ssh2cx { my %m = ( nistp256=>'secp256r1', nistp384=>'secp384r1', nistp521=>'secp521r1' ); $m{ $_[0] } }
sub _ssh_cx2ssh { my %m = ( secp256r1=>'nistp256', secp384r1=>'nistp384', secp521r1=>'nistp521' ); $m{ $_[0] } }

sub _ssh_rand {                                   # $n CSPRNG bytes, fail-closed
    my $n = shift;
    my $hex = conv_rand_token($n);
    die "entropy unavailable\n" unless defined $hex;
    return pack('H*', $hex);
}
# SSH wire string (RFC 4251)
sub _ssh_str  { pack('N', length $_[0]) . $_[0] }
sub _ssh_mpint {                                  # SSH-2 mpint from big-endian bytes
    my $b = shift;
    $b =~ s/^\x00+//;
    $b = "\x00" . $b if length($b) && ( ord(substr($b,0,1)) & 0x80 );
    _ssh_str($b);
}
sub _ssh_h2b { my $h = shift; $h =~ s/^0x//i; $h = "0$h" if length($h) % 2; pack('H*',$h) }
sub _ssh_bfix {                                   # big-endian hex -> exactly $n bytes
    my ($hx,$n) = @_; my $b = _ssh_h2b($hx);
    $b = ("\x00" x ($n - length $b)) . $b if length($b) < $n;
    $b = substr($b, -$n)                   if length($b) > $n;
    $b;
}
sub _ssh_wrap {                                   # base64, wrapped at $w columns
    my ($bin,$w) = @_; require MIME::Base64;
    my $b = MIME::Base64::encode_base64($bin,''); $b =~ s/(.{$w})/$1\n/g;
    $b .= "\n" unless $b =~ /\n$/; $b;
}
sub _ssh_gs { my ($r,$o)=@_; my $l=unpack('N',substr($$r,$$o,4)); $$o+=4; my $s=substr($$r,$$o,$l); $$o+=$l; $s }
sub _ssh_hx { my $b=shift; $b=~s/^\x00+//; unpack('H*',$b) }

# --- per-type blobs: (alg, pubblob, ppk_priv, openssh_priv_fields) -----------#
sub _ssh_rsa_blobs {
    my ($pk) = @_;
    require Math::BigInt;
    my $h = $pk->key2hash;
    my ($N,$e,$d) = map { Math::BigInt->from_hex($_) } @{$h}{qw/N e d/};
    my ($p,$q)    = map { Math::BigInt->from_hex($_) } @{$h}{qw/p q/};
    ($p,$q) = ($q,$p) if $p < $q;                 # PuTTY wants p = the larger prime
    my $iqmp = $q->copy->bmodinv($p);
    # as_hex (universal) rather than to_hex (Math::BigInt >= 1.9993 only), so this
    # works on the Math::BigInt that ships with older perls, e.g. SLES 15 SP7.
    my $to = sub { ( my $h = $_[0]->as_hex ) =~ s/^0x//; _ssh_mpint(_ssh_h2b($h)) };
    my $pub  = _ssh_str('ssh-rsa') . $to->($e) . $to->($N);
    my $priv = $to->($d) . $to->($p) . $to->($q) . $to->($iqmp);
    return ('ssh-rsa', $pub, $priv,
            $to->($N).$to->($e).$to->($d).$to->($iqmp).$to->($p).$to->($q));
}
sub _ssh_ec_blobs {
    my ($pk, $sshcurve) = @_;
    my $h  = $pk->key2hash;
    my $fb = $h->{curve_bytes};
    my $point = "\x04" . _ssh_bfix($h->{pub_x},$fb) . _ssh_bfix($h->{pub_y},$fb);
    my $d   = _ssh_h2b($h->{k});
    my $alg = "ecdsa-sha2-$sshcurve";
    my $pub = _ssh_str($alg) . _ssh_str($sshcurve) . _ssh_str($point);
    return ($alg, $pub, _ssh_mpint($d),
            _ssh_str($sshcurve) . _ssh_str($point) . _ssh_mpint($d));
}
sub _ssh_ed_blobs {
    my ($pk) = @_;
    # Ed25519 (32-byte) and Ed448 (57-byte) share the EdDSA layout: PuTTY stores
    # the raw seed, OpenSSH stores pub then seed||pub. CryptX key2hash gives both.
    my $alg  = ( ref $pk eq 'Crypt::PK::Ed448' ) ? 'ssh-ed448' : 'ssh-ed25519';
    my $h    = $pk->key2hash;
    my $pub  = pack('H*', $h->{pub});
    my $seed = pack('H*', $h->{priv});
    return ($alg, _ssh_str($alg) . _ssh_str($pub),
            _ssh_str($seed), _ssh_str($pub) . _ssh_str($seed . $pub));
}
# DSA (ssh-dss): public = string(id) + mpint(p,q,g,y); private = mpint(x).
# OpenSSH openssh-key-v1 private fields are p,q,g,y,x. Confirmed against a real
# puttygen ssh-dss sample.
sub _ssh_dsa_blobs {
    my ($pk) = @_;
    my $h = $pk->key2hash;                         # p,q,g,x,y (hex)
    my $to = sub { _ssh_mpint(_ssh_h2b($_[0])) };
    my $pub  = _ssh_str('ssh-dss') . $to->($h->{p}) . $to->($h->{q}) . $to->($h->{g}) . $to->($h->{y});
    return ('ssh-dss', $pub, $to->($h->{x}),
            $to->($h->{p}) . $to->($h->{q}) . $to->($h->{g}) . $to->($h->{y}) . $to->($h->{x}));
}
sub _ssh_blobs_for {
    my ($pk) = @_; my $c = ref $pk;
    return _ssh_rsa_blobs($pk) if $c eq 'Crypt::PK::RSA';
    return _ssh_dsa_blobs($pk) if $c eq 'Crypt::PK::DSA';
    return _ssh_ed_blobs($pk)  if $c eq 'Crypt::PK::Ed25519' || $c eq 'Crypt::PK::Ed448';
    if ($c eq 'Crypt::PK::ECC') {
        my $cn  = $pk->key2hash->{curve_name};
        my $ssh = _ssh_cx2ssh($cn) or die "unsupported EC curve $cn (need nistp256/384/521)\n";
        return _ssh_ec_blobs($pk, $ssh);
    }
    die "unsupported key type\n";
}

# --- OpenSSH public (authorized_keys line) -----------------------------------#
sub _ssh_openssh_pub {
    my ($blob,$c) = @_;
    require MIME::Base64;
    my $alg = substr($blob, 4, unpack('N', substr($blob,0,4)));
    join(' ', $alg, MIME::Base64::encode_base64($blob,''), $c) . "\n";
}
# --- OpenSSH private (openssh-key-v1, unencrypted) ---------------------------#
sub _ssh_openssh_priv {
    my (%a) = @_;
    my $ci  = unpack('N', _ssh_rand(4));
    my $sec = pack('N',$ci).pack('N',$ci) . _ssh_str($a{alg}) . $a{fields} . _ssh_str($a{comment});
    my $i = 1; $sec .= chr($i++) while length($sec) % 8;
    my $blob = "openssh-key-v1\0" . _ssh_str('none') . _ssh_str('none') . _ssh_str('')
             . pack('N',1) . _ssh_str($a{pub}) . _ssh_str($sec);
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n" . _ssh_wrap($blob,70)
         . "-----END OPENSSH PRIVATE KEY-----\n";
}

# --- PPK v2 (SHA-1 KDF, HMAC-SHA-1, zero IV) ---------------------------------#
sub _ssh_ppk_v2 {
    my (%a) = @_;
    require Crypt::Digest::SHA1; require Crypt::Mac::HMAC; require Crypt::Mode::CBC;
    my $enc = ( defined $a{pass} && length $a{pass} ) ? 'aes256-cbc' : 'none';
    my $priv = $a{priv};
    if ($enc eq 'aes256-cbc') { my $pad = (16 - (length($priv)%16))%16; $priv .= _ssh_rand($pad) if $pad; }
    my $mackey  = Crypt::Digest::SHA1::sha1('putty-private-key-file-mac-key' . ($a{pass}//''));
    my $macdata = _ssh_str($a{alg})._ssh_str($enc)._ssh_str($a{comment})._ssh_str($a{pub})._ssh_str($priv);
    my $mac     = unpack('H*', Crypt::Mac::HMAC::hmac('SHA1',$mackey,$macdata));
    my $stored  = $priv;
    if ($enc eq 'aes256-cbc') {
        my $k = substr(Crypt::Digest::SHA1::sha1(pack('N',0).$a{pass}),0,20)
              . substr(Crypt::Digest::SHA1::sha1(pack('N',1).$a{pass}),0,12);
        $stored = Crypt::Mode::CBC->new('AES',0)->encrypt($priv,$k,"\0"x16);
    }
    my $pl = () = _ssh_wrap($a{pub},64) =~ /\n/g;
    my $vl = () = _ssh_wrap($stored,64) =~ /\n/g;
    return "PuTTY-User-Key-File-2: $a{alg}\n" . "Encryption: $enc\n" . "Comment: $a{comment}\n"
         . "Public-Lines: $pl\n"  . _ssh_wrap($a{pub},64)
         . "Private-Lines: $vl\n" . _ssh_wrap($stored,64) . "Private-MAC: $mac\n";
}
# --- PPK v3 (Argon2id KDF, HMAC-SHA-256; IV from the KDF block) ---------------#
sub _ssh_ppk_v3 {
    my (%a) = @_;
    require Crypt::Mac::HMAC; require Crypt::Mode::CBC;
    my $haspass = defined $a{pass} && length $a{pass};
    my $enc = $haspass ? 'aes256-cbc' : 'none';
    my $priv = $a{priv};
    my ($kdf_hdr,$mackey,$ck,$iv) = ('', "\0"x32, undef, undef);
    if ($haspass) {
        die "PPK v3 encryption needs Crypt::Argon2 (not installed)\n" unless _ssh_have_argon2();
        require Crypt::Argon2; Crypt::Argon2->import('argon2id_raw');
        my $pad = (16 - (length($priv)%16))%16; $priv .= _ssh_rand($pad) if $pad;
        my $salt  = _ssh_rand(16);
        my $block = argon2id_raw($a{pass}, $salt, $SSH_A2_PASS, "${SSH_A2_MEM}k", $SSH_A2_PAR, 80);
        ($ck,$iv,$mackey) = (substr($block,0,32),substr($block,32,16),substr($block,48,32));
        $kdf_hdr = "Key-Derivation: Argon2id\n" . "Argon2-Memory: $SSH_A2_MEM\n"
                 . "Argon2-Passes: $SSH_A2_PASS\n" . "Argon2-Parallelism: $SSH_A2_PAR\n"
                 . "Argon2-Salt: " . unpack('H*',$salt) . "\n";
    }
    my $macdata = _ssh_str($a{alg})._ssh_str($enc)._ssh_str($a{comment})._ssh_str($a{pub})._ssh_str($priv);
    my $mac     = unpack('H*', Crypt::Mac::HMAC::hmac('SHA256',$mackey,$macdata));
    my $stored  = $haspass ? Crypt::Mode::CBC->new('AES',0)->encrypt($priv,$ck,$iv) : $priv;
    my $pl = () = _ssh_wrap($a{pub},64) =~ /\n/g;
    my $vl = () = _ssh_wrap($stored,64) =~ /\n/g;
    return "PuTTY-User-Key-File-3: $a{alg}\n" . "Encryption: $enc\n" . "Comment: $a{comment}\n"
         . "Public-Lines: $pl\n" . _ssh_wrap($a{pub},64) . $kdf_hdr
         . "Private-Lines: $vl\n" . _ssh_wrap($stored,64) . "Private-MAC: $mac\n";
}

# --- PPK parsing (v2/v3) -> plaintext blobs, MAC-verified --------------------#
sub _ssh_ppk_fld { my($t,$k)=@_; $t=~/^\Q$k\E:\s*(.*?)\s*$/m; $1 }
sub _ssh_ppk_blk {
    my ($t,$kind,$after) = @_; require MIME::Base64;
    my ($b) = $t =~ /\Q$kind\E-Lines:\s*\d+\n(.*?)$after/s; $b =~ s/\s//g;
    MIME::Base64::decode_base64($b);
}
sub _ssh_parse_ppk {
    my ($text,$pass) = @_;
    require Crypt::Digest::SHA1; require Crypt::Mac::HMAC; require Crypt::Mode::CBC;
    $text =~ s/\r//g;
    my ($ver,$alg) = $text =~ /PuTTY-User-Key-File-(\d):\s*(\S+)/ or die "not a PuTTY .ppk file\n";
    my $enc = _ssh_ppk_fld($text,'Encryption'); my $cmt = _ssh_ppk_fld($text,'Comment');
    my $pub = _ssh_ppk_blk($text,'Public', ($text=~/Key-Derivation/?'Key-Derivation':'Private-Lines'));
    my $stored = _ssh_ppk_blk($text,'Private','Private-MAC');
    my $filemac = _ssh_ppk_fld($text,'Private-MAC');
    my ($ck,$iv,$mackey,$machash);
    if ($ver==2) {
        $machash='SHA1';
        if ($enc eq 'aes256-cbc') {
            $ck=substr(Crypt::Digest::SHA1::sha1(pack('N',0).$pass),0,20).substr(Crypt::Digest::SHA1::sha1(pack('N',1).$pass),0,12); $iv="\0"x16;
        }
        $mackey=Crypt::Digest::SHA1::sha1('putty-private-key-file-mac-key'.($pass//''));
    } elsif ($ver==3) {
        $machash='SHA256'; $mackey="\0"x32;
        if ($enc eq 'aes256-cbc') {
            die "this encrypted PPK v3 needs Crypt::Argon2 (not installed)\n" unless _ssh_have_argon2();
            require Crypt::Argon2; Crypt::Argon2->import('argon2id_raw');
            my $salt = pack('H*', _ssh_ppk_fld($text,'Argon2-Salt'));
            my $blk = argon2id_raw($pass, $salt, _ssh_ppk_fld($text,'Argon2-Passes'),
                                   _ssh_ppk_fld($text,'Argon2-Memory').'k', _ssh_ppk_fld($text,'Argon2-Parallelism'), 80);
            ($ck,$iv,$mackey) = (substr($blk,0,32),substr($blk,32,16),substr($blk,48,32));
        }
    } else { die "unsupported PPK version $ver\n"; }
    my $priv = ($enc eq 'aes256-cbc') ? Crypt::Mode::CBC->new('AES',0)->decrypt($stored,$ck,$iv) : $stored;
    my $md = _ssh_str($alg)._ssh_str($enc)._ssh_str($cmt)._ssh_str($pub)._ssh_str($priv);
    my $mac = unpack('H*', Crypt::Mac::HMAC::hmac($machash,$mackey,$md));
    die "wrong passphrase, or the key file is corrupt\n" if lc($mac) ne lc($filemac//'');
    return ($alg,$pub,$priv,$cmt);
}
sub _ssh_ppk_to_cryptx {
    my ($alg,$pub,$priv) = @_;
    # Rebuild the key as an openssh-key-v1 private blob from the PPK fields and let
    # CryptX import that. Its OpenSSH import is robust for every curve, whereas the
    # component import ({k,pub_x,pub_y} / {N,e,d,p,q}) mishandles leading-zero field
    # elements (e.g. secp521r1 coordinates, whose top byte is 0x00 about half the
    # time). _ssh_gs returns each value as its stored SSH-2 bytes, so _ssh_str (not
    # _ssh_mpint) re-frames them without disturbing the sign byte.
    my ($cls, $fields);
    if ($alg eq 'ssh-rsa') {
        my $o=0; _ssh_gs(\$pub,\$o); my $e=_ssh_gs(\$pub,\$o); my $N=_ssh_gs(\$pub,\$o);
        my $p2=0; my $d=_ssh_gs(\$priv,\$p2); my $p=_ssh_gs(\$priv,\$p2);
        my $q=_ssh_gs(\$priv,\$p2); my $iqmp=_ssh_gs(\$priv,\$p2);
        # OpenSSH RSA private fields: n, e, d, iqmp, p, q
        $fields = _ssh_str($N)._ssh_str($e)._ssh_str($d)._ssh_str($iqmp)._ssh_str($p)._ssh_str($q);
        $cls = 'Crypt::PK::RSA';
    } elsif ($alg =~ /^ecdsa-sha2-nistp\d+$/) {
        my $o=0; _ssh_gs(\$pub,\$o); my $curve=_ssh_gs(\$pub,\$o); my $point=_ssh_gs(\$pub,\$o);
        my $p2=0; my $d=_ssh_gs(\$priv,\$p2);
        # OpenSSH ECDSA private fields: curve, Q (point), d
        $fields = _ssh_str($curve)._ssh_str($point)._ssh_str($d);
        $cls = 'Crypt::PK::ECC';
    } elsif ($alg eq 'ssh-ed25519') {
        my $o=0; _ssh_gs(\$pub,\$o); my $point=_ssh_gs(\$pub,\$o);
        my $p2=0; my $seed=_ssh_gs(\$priv,\$p2);
        # OpenSSH Ed25519 private fields: pub, seed||pub
        $fields = _ssh_str($point)._ssh_str($seed.$point);
        $cls = 'Crypt::PK::Ed25519';
    } elsif ($alg eq 'ssh-dss') {
        # DSA: public mpint(p,q,g,y), private mpint(x). Rebuilt from components
        # (CryptX DSA import has no leading-zero fixed-width issue).
        my $o=0; _ssh_gs(\$pub,\$o); my $p=_ssh_gs(\$pub,\$o); my $q=_ssh_gs(\$pub,\$o);
        my $g=_ssh_gs(\$pub,\$o); my $y=_ssh_gs(\$pub,\$o);
        my $p2=0; my $x=_ssh_gs(\$priv,\$p2);
        my $pk=Crypt::PK::DSA->new;
        $pk->import_key({ p=>_ssh_hx($p), q=>_ssh_hx($q), g=>_ssh_hx($g), x=>_ssh_hx($x), y=>_ssh_hx($y) });
        return $pk;
    } elsif ($alg eq 'ssh-ed448') {
        # Ed448: OpenSSH has no ssh-ed448, so rebuild from the raw seed directly
        # rather than via an openssh-key-v1 blob.
        my $o=0; _ssh_gs(\$pub,\$o); my $point=_ssh_gs(\$pub,\$o);
        my $p2=0; my $seed=_ssh_gs(\$priv,\$p2);
        my $pk=Crypt::PK::Ed448->new; $pk->import_key_raw($seed,'private');
        return $pk;
    } else {
        die "unsupported PPK key type: $alg\n";
    }
    my $ossh = _ssh_openssh_priv( alg=>$alg, pub=>$pub, fields=>$fields, comment=>'' );
    my $pk = $cls->new; $pk->import_key(\$ossh);
    return $pk;
}
# Parse any supported private key (PPK v2/v3, or OpenSSH/PEM) -> (CryptX, comment)
sub _ssh_load_any {
    my ($data,$pass) = @_;
    if ($data =~ /PuTTY-User-Key-File-/) {
        my ($alg,$pub,$priv,$cmt) = _ssh_parse_ppk($data,$pass);
        return (_ssh_ppk_to_cryptx($alg,$pub,$priv), $cmt);
    }
    # OpenSSH (openssh-key-v1, unencrypted) or PEM PKCS#1/PKCS#8 (incl. encrypted
    # PKCS#8); CryptX handles these. Encrypted openssh-key-v1 (bcrypt) is not
    # supported by CryptX and lands in the die below.
    for my $cls (qw(Crypt::PK::Ed25519 Crypt::PK::Ed448 Crypt::PK::ECC Crypt::PK::DSA Crypt::PK::RSA)) {
        my $pk = eval {
            my $x = $cls->new;
            length($pass) ? $x->import_key(\$data,$pass) : $x->import_key(\$data);
            $x->is_private ? $x : undef;
        };
        return ($pk, undef) if $pk;
    }
    die "could not read this key (unsupported format, encrypted OpenSSH key, or wrong passphrase)\n";
}

# Build all three output files from a CryptX key. Returns a hashref suitable for
# a conv bundle: { priv, pub, ppk, base, pubtext, fp }.
sub _ssh_emit {
    my (%a) = @_;    # pk, comment, pass, ppkver
    my $pass = defined $a{pass} ? $a{pass} : '';
    my ($alg,$pub,$ppk_priv,$fields) = _ssh_blobs_for($a{pk});
    my $ppk = $a{ppkver}==2
        ? _ssh_ppk_v2(alg=>$alg,pub=>$pub,priv=>$ppk_priv,comment=>$a{comment},pass=>$pass)
        : _ssh_ppk_v3(alg=>$alg,pub=>$pub,priv=>$ppk_priv,comment=>$a{comment},pass=>$pass);
    my $pubtext = _ssh_openssh_pub($pub,$a{comment});

    # OpenSSH private key. Unencrypted -> openssh-key-v1 (all key types). With a
    # passphrase, encrypt it so the download is not an unprotected key: CryptX
    # can passphrase-encrypt RSA/DSA/ECDSA PEM (OpenSSH loads these), but NOT the
    # EdDSA keys (no password-protected PKCS#8 yet). For an encrypted Ed25519 /
    # Ed448 we therefore withhold the OpenSSH private - the encrypted .ppk still
    # carries it.
    my $cls = ref $a{pk};
    my $is_eddsa = ( $cls eq 'Crypt::PK::Ed25519' || $cls eq 'Crypt::PK::Ed448' );
    my ($priv, $priv_enc, $priv_note, $priv_fmt) = (undef, 0, undef, 'openssh');
    if ( length $pass )
    {
        if ( $is_eddsa )          # CryptX cannot passphrase-encrypt an EdDSA PEM yet
        {
            $priv_note = 'eddsa_no_enc';
        }
        else
        {
            my $pem = eval { $a{pk}->export_key_pem('private', $pass, 'AES-256-CBC') };
            if ( defined $pem && length $pem ) { $priv = $pem; $priv_enc = 1; $priv_fmt = 'pem'; }
            else { $priv_note = 'enc_failed'; }
        }
    }
    elsif ( $cls eq 'Crypt::PK::Ed448' )
    {
        # OpenSSH has no ssh-ed448, so an openssh-key-v1 would be unreadable. Emit a
        # PKCS#8 PEM instead (OpenSSL 1.1.1+/3.x and other libraries read Ed448).
        $priv = eval { $a{pk}->export_key_pem('private') };
        $priv_fmt = 'pem';
        $priv_note = 'ed448_pem' if defined $priv;
    }
    else
    {
        $priv = _ssh_openssh_priv(alg=>$alg,pub=>$pub,fields=>$fields,comment=>$a{comment});
    }

    require Crypt::Digest::SHA256; require MIME::Base64;
    my $fpb = MIME::Base64::encode_base64(Crypt::Digest::SHA256::sha256($pub),''); $fpb =~ s/=+$//;
    return { priv=>$priv, priv_enc=>$priv_enc, priv_note=>$priv_note, priv_fmt=>$priv_fmt,
             pub=>$pubtext, ppk=>$ppk, pubtext=>$pubtext, fp=>"SHA256:$fpb", alg=>$alg };
}

# --- Decode: inspect an SSH key (public or private, OpenSSH or PuTTY) ---------#
# Both fingerprints (SHA256 base64, MD5 hex) from an SSH public blob.
sub _ssh_fp {
    my ($blob) = @_;
    require Crypt::Digest::SHA256; require Crypt::Digest::MD5; require MIME::Base64;
    my $s = MIME::Base64::encode_base64( Crypt::Digest::SHA256::sha256($blob), '' );
    $s =~ s/=+$//;
    my $m = join ':', map { sprintf '%02x', $_ } unpack 'C*', Crypt::Digest::MD5::md5($blob);
    return ( "SHA256:$s", "MD5:$m" );
}

# Nominal key size in bits of a big-endian modulus/prime: byte count (after
# dropping leading zero bytes, incl. the mpint sign byte) * 8. This matches how
# puttygen, ssh-keygen and CryptX report RSA/DSA sizes - a 2048-bit key whose
# modulus happens to have a clear top bit is still "2048-bit", not 2047.
sub _ssh_keybits {
    my $b = shift; $b =~ s/^\x00+//;
    return length($b) * 8;
}

# From an SSH public blob -> (ssh key-type, human "algorithm (size)" label).
sub _ssh_pub_info {
    my ($blob) = @_;
    my $o = 0;
    my $alg = eval { _ssh_gs( \$blob, \$o ) };
    return ( undef, undef ) unless defined $alg && length $alg;
    my $label;
    if ( $alg eq 'ssh-rsa' ) {
        _ssh_gs( \$blob, \$o );                 # e
        my $N = _ssh_gs( \$blob, \$o );
        $label = 'RSA (' . _ssh_keybits($N) . '-bit)';
    }
    elsif ( $alg =~ /^ecdsa-sha2-(nistp(?:256|384|521))$/ ) {
        my %b = ( nistp256 => 256, nistp384 => 384, nistp521 => 521 );
        $label = "ECDSA $1 ($b{$1}-bit)";
    }
    elsif ( $alg eq 'ssh-ed25519' ) { $label = 'Ed25519 (255-bit)'; }
    elsif ( $alg eq 'ssh-ed448' )   { $label = 'Ed448 (448-bit)'; }
    elsif ( $alg eq 'ssh-dss' ) {
        my $p = _ssh_gs( \$blob, \$o );
        $label = 'DSA (' . _ssh_keybits($p) . '-bit)';
    }
    else { $label = $alg; }
    return ( $alg, $label );
}

# Peek inside an openssh-key-v1 PEM without decrypting: (cipher, kdf, publicblob).
# Lets us show the public parameters of an encrypted (bcrypt) OpenSSH key, which
# CryptX cannot import. Returns () if the text is not an openssh-key-v1 blob.
sub _ssh_openssh_v1_pub {
    my ($pem) = @_;
    require MIME::Base64;
    my ($b64) = $pem =~
        /-----BEGIN OPENSSH PRIVATE KEY-----\s*(.*?)\s*-----END OPENSSH PRIVATE KEY-----/s
        or return;
    $b64 =~ s/\s+//g;
    my $blob = MIME::Base64::decode_base64($b64);
    return unless substr( $blob, 0, 15 ) eq "openssh-key-v1\0";
    my $o = 15;
    my $cipher = eval { _ssh_gs( \$blob, \$o ) };
    my $kdf    = eval { _ssh_gs( \$blob, \$o ) };
    eval { _ssh_gs( \$blob, \$o ) };                 # kdf options
    return unless defined $cipher;
    $o += 4;                                          # uint32 number of keys
    my $pub0 = eval { _ssh_gs( \$blob, \$o ) };
    return ( $cipher, $kdf, $pub0 );
}

# Inspect an SSH key given its text and an optional passphrase. Returns a
# metadata hashref (see keys below) or dies with a user-facing message. Public
# SSH key strength rating: key type + size -> (tier, security-bits, note).
# Tiers: 'good' (recommended), 'legacy' (works, plan to replace),
#        'weak' (avoid / effectively broken). Rates the KEY (type + size);
# the signature algorithm (ssh-rsa SHA-1 vs rsa-sha2-*) is judged separately.
# Security bits are the symmetric-equivalent strength (NIST SP 800-57).
sub _ssh_key_rating
{
    my ( $type, $bits ) = @_;          # type: rsa|dsa|ecdsa|ed25519|ed448
    $type = lc( $type // '' );
    $bits ||= 0;

    return ( 'good', 128, 'Modern default; compact and fast' ) if $type eq 'ed25519';
    return ( 'good', 224, 'Strong; client support is thinner' ) if $type eq 'ed448';

    if ( $type eq 'ecdsa' ) {
        return ( 'good', 256, 'NIST P-521' ) if $bits >= 521;
        return ( 'good', 192, 'NIST P-384' ) if $bits >= 384;
        return ( 'good', 128, 'NIST P-256' ) if $bits >= 256;
        return ( 'weak',   0, 'Curve below P-256 / unrecognised' );
    }
    if ( $type eq 'rsa' ) {
        return ( 'good',   256, '' )                               if $bits >= 15360;
        return ( 'good',   192, '' )                               if $bits >= 7680;
        return ( 'good',   128, 'Meets the 128-bit target' )       if $bits >= 3072;
        return ( 'legacy', 112, 'Below 128-bit; plan to replace' ) if $bits >= 2048;
        return ( 'weak',     0, 'Too small' );
    }
    return ( 'weak', 80, 'SHA-1, 1024-bit only; removed in OpenSSH 9.8' ) if $type eq 'dsa';

    return ( 'weak', 0, 'Unrecognised key type' );
}

# Map a decoded key's SSH algorithm id + human size label to _ssh_key_rating.
# The size label (e.g. "RSA (4096-bit)") carries the modulus bits for RSA/DSA;
# EC and Ed sizes come from the algorithm id itself.
sub _ssh_rate_from_meta
{
    my ( $alg, $size ) = @_;
    $alg = lc( $alg // '' );
    my ( $type, $bits );
    if    ( $alg eq 'ssh-ed25519' )           { $type = 'ed25519'; }
    elsif ( $alg eq 'ssh-ed448' )             { $type = 'ed448'; }
    elsif ( $alg =~ /ecdsa-sha2-nistp(\d+)/ ) { $type = 'ecdsa'; $bits = $1; }
    elsif ( $alg eq 'ssh-rsa' || $alg =~ /^rsa-sha2-/ ) { $type = 'rsa'; }
    elsif ( $alg eq 'ssh-dss' )               { $type = 'dsa'; $bits = 1024; }
    else { return; }                          # unknown type -> no rating row
    $bits = $1 if !defined $bits && defined $size && $size =~ /(\d+)\s*-?\s*bit/i;
    return _ssh_key_rating( $type, $bits // 0 );
}

#===========================================================================#
# SSH cipher test (server audit) - connect to an SSH server and rate the      #
# algorithms it offers. Only cleartext protocol data is read (the banner, the  #
# SSHv2 KEXINIT, or the SSHv1 public-key packet); no key exchange, encryption  #
# or authentication is performed. Ratings come from an external table derived  #
# from ssh-audit (see tools/gen_ssh_audit_db.pl and COPYING.md).               #
#===========================================================================#

# Where the ratings table lives: $SSH_AUDIT_DB if set (default
# /www/certcache/ssh_rating/ssh_audit_db.txt), else data/ssh_audit_db.txt beside
# the running script.
sub _ssh_audit_db_path {
    return $SSH_AUDIT_DB if defined $SSH_AUDIT_DB && length $SSH_AUDIT_DB;
    ( my $dir = $0 ) =~ s{/[^/]*$}{}; $dir = '.' if $dir eq '';
    return "$dir/data/ssh_audit_db.txt";
}

# The DIRECTORY the ratings table lives in. The rwprobe checks directories (it
# writes a test file inside), so it must be handed this, not the file path.
sub _ssh_audit_db_dir {
    ( my $d = _ssh_audit_db_path() ) =~ s{/[^/]+$}{};
    return length $d ? $d : '.';
}

# Load and cache the ratings table. Returns ( \%db, \%meta ) where
# $db{category}{algname} = { tier, since, reason } and %meta carries the header
# provenance (generated, source, project).
our ( %_SSH_AUDIT_DB, %_SSH_AUDIT_META, $_SSH_AUDIT_LOADED );
sub _ssh_audit_db {
    return ( \%_SSH_AUDIT_DB, \%_SSH_AUDIT_META ) if $_SSH_AUDIT_LOADED;
    $_SSH_AUDIT_LOADED = 1;
    my $path = _ssh_audit_db_path();
    open my $fh, '<', $path or return ( \%_SSH_AUDIT_DB, \%_SSH_AUDIT_META );
    while ( my $ln = <$fh> ) {
        chomp $ln;
        if ( $ln =~ /^#\s*(generated|source|source-project)\s*:\s*(.+)$/ ) {
            $_SSH_AUDIT_META{$1} = $2; next;
        }
        next if $ln =~ /^\s*#/ || $ln !~ /\S/;
        my ( $cat, $alg, $tier, $since, $reason ) = split /\|/, $ln, 5;
        next unless defined $tier;
        $_SSH_AUDIT_DB{$cat}{$alg} = { tier => $tier, since => $since // '', reason => $reason // '' };
    }
    close $fh;
    return ( \%_SSH_AUDIT_DB, \%_SSH_AUDIT_META );
}

# Is $port allowed by $SSH_AUDIT_PORTS ("22,2200-2299"): exact ports and N-M
# ranges, comma-separated, OR-matched.
sub _ssh_audit_port_ok {
    my $port = shift;
    return 0 unless defined $port && $port =~ /\A\d+\z/ && $port >= 1 && $port <= 65535;
    for my $term ( split /\s*,\s*/, ( $SSH_AUDIT_PORTS // '' ) ) {
        if    ( $term =~ /\A(\d+)-(\d+)\z/ ) { return 1 if $port >= $1 && $port <= $2; }
        elsif ( $term =~ /\A(\d+)\z/ )       { return 1 if $port == $1; }
    }
    return 0;
}

# CIDR membership for an IPv4/IPv6 address given as a packed in_addr/in6_addr.
sub _ssh_in_cidr {
    my ( $packed, $cidr ) = @_;
    my ( $net, $bits ) = split m{/}, $cidr, 2;
    require Socket;
    my $fam = ( $net =~ /:/ ) ? Socket::AF_INET6() : Socket::AF_INET();
    my $np = eval { Socket::inet_pton( $fam, $net ) };
    return 0 unless defined $np && length $np == length $packed;
    $bits = ( $fam == Socket::AF_INET6() ? 128 : 32 ) unless defined $bits && length $bits;
    my $full = int( $bits / 8 );
    my $rem  = $bits % 8;
    return 0 if substr( $packed, 0, $full ) ne substr( $np, 0, $full );
    return 1 if $rem == 0;
    my $mask = ( 0xff << ( 8 - $rem ) ) & 0xff;
    return ( ord( substr( $packed, $full, 1 ) ) & $mask ) == ( ord( substr( $np, $full, 1 ) ) & $mask );
}

# Hardcoded special ranges that are never a legitimate SSH target. RFC1918 and
# IPv6 ULA are deliberately NOT here - on an internal host they are the targets.
my @SSH_AUDIT_BLOCK = qw(
    0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32
    ::/128 ::1/128 fe80::/10 ff00::/8 2001:db8::/32 64:ff9b::/96
);

# Validate a packed address: returns an error string if it must not be probed,
# or undef if allowed.
sub _ssh_audit_ip_blocked {
    my ( $packed, $human ) = @_;
    require Socket;
    # Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d) and re-check against IPv4 rules.
    if ( length $packed == 16 && substr( $packed, 0, 12 ) eq ( "\0" x 10 . "\xff\xff" ) ) {
        $packed = substr( $packed, 12 );
    }
    for my $c ( @SSH_AUDIT_BLOCK, split /\s*,\s*/, ( $SSH_AUDIT_BLOCK_EXTRA // '' ) ) {
        next unless length $c;
        return "address $human is in a blocked range ($c)" if _ssh_in_cidr( $packed, $c );
    }
    # Optional positive allow list: if set, the address must be inside one of them.
    if ( defined $SSH_AUDIT_TARGET_CIDRS && $SSH_AUDIT_TARGET_CIDRS =~ /\S/ ) {
        my $ok = 0;
        for my $c ( split /\s*,\s*/, $SSH_AUDIT_TARGET_CIDRS ) {
            next unless length $c;
            $ok = 1, last if _ssh_in_cidr( $packed, $c );
        }
        return "address $human is not in the permitted target networks" unless $ok;
    }
    return undef;
}

# Resolve a host (FQDN or IP literal) to a single validated, packed address +
# its printable form. Returns ( $packed, $family, $printable, $err ).
sub _ssh_audit_resolve {
    my $host = shift;
    require Socket;
    my ( $err, @res ) = Socket::getaddrinfo( $host, undef,
        { socktype => Socket::SOCK_STREAM() } );
    return ( undef, undef, undef, "cannot resolve '$host'" ) if $err || !@res;
    for my $ai (@res) {
        my ( $e, $ip ) = Socket::getnameinfo( $ai->{addr}, Socket::NI_NUMERICHOST(), Socket::NIx_NOSERV() );
        next if $e;
        my $packed = $ai->{family} == Socket::AF_INET6()
            ? ( Socket::unpack_sockaddr_in6( $ai->{addr} ) )[1]
            : ( Socket::unpack_sockaddr_in( $ai->{addr} ) )[1];
        my $blocked = _ssh_audit_ip_blocked( $packed, $ip );
        return ( undef, undef, $ip, $blocked ) if $blocked;
        return ( $packed, $ai->{family}, $ip, undef );   # first allowed address wins
    }
    return ( undef, undef, undef, "no usable address for '$host'" );
}

# Read exactly $n bytes from $sock before $deadline (epoch seconds). Returns the
# bytes, or undef on timeout/EOF.
sub _ssh_audit_read {
    my ( $sel, $sock, $n, $deadline ) = @_;
    my $buf = '';
    while ( length $buf < $n ) {
        my $left = $deadline - time;
        return undef if $left <= 0;
        return undef unless $sel->can_read($left);
        my $chunk;
        my $got = sysread( $sock, $chunk, $n - length $buf );
        return undef if !defined $got || $got == 0;
        $buf .= $chunk;
    }
    return $buf;
}

# Read the SSH identification line (up to a few preamble lines) before deadline.
sub _ssh_audit_read_banner {
    my ( $sel, $sock, $deadline ) = @_;
    my $line = '';
    for ( 1 .. 50 ) {                          # tolerate a few preamble lines
        $line = '';
        while ( $line !~ /\n/ ) {
            my $b = _ssh_audit_read( $sel, $sock, 1, $deadline );
            return undef unless defined $b;
            $line .= $b;
            return undef if length $line > 500;
        }
        $line =~ s/\r?\n\z//;
        return $line if $line =~ /^SSH-/;
    }
    return undef;
}

# Parse one SSHv2 binary packet (pre-encryption framing). Returns the payload.
sub _ssh_audit_v2_packet {
    my ( $sel, $sock, $deadline ) = @_;
    my $hdr = _ssh_audit_read( $sel, $sock, 4, $deadline ) or return undef;
    my $plen = unpack 'N', $hdr;
    return undef if $plen < 2 || $plen > 65536;
    my $rest = _ssh_audit_read( $sel, $sock, $plen, $deadline ) or return undef;
    my $pad = ord substr( $rest, 0, 1 );
    return substr( $rest, 1, $plen - $pad - 1 );
}

# The probe. Returns a result hashref (see keys below) or { err => ... }.
sub _ssh_audit_probe {
    my ( $packed, $family, $port ) = @_;
    unless ( eval { require IO::Socket::IP; require IO::Select; require Socket; 1 } ) {
        return { err => 'SSH audit needs IO::Socket::IP' };
    }
    my $addr = Socket::inet_ntop( $family, $packed );
    my $sock = IO::Socket::IP->new(
        PeerHost => $addr, PeerPort => $port, Proto => 'tcp',
        Timeout  => ( $SSH_AUDIT_CONNECT_TIMEOUT || 7 ),
    );
    return { err => "cannot connect to $addr:$port" } unless $sock;
    binmode $sock;
    my $sel = IO::Select->new($sock);
    my $deadline = time + ( $SSH_AUDIT_READ_TIMEOUT || 7 );
    my %r = ( addr => $addr, port => $port );

    my $banner = _ssh_audit_read_banner( $sel, $sock, $deadline );
    unless ( defined $banner ) { close $sock; return { err => "no SSH banner from $addr:$port" }; }
    $r{banner} = $banner;
    $r{software} = ( $banner =~ /^SSH-[\d.]+-(.+)$/ ) ? $1 : '';
    my ($pv) = $banner =~ /^SSH-([\d.]+)-/;
    $pv //= '';

    if ( $pv eq '1.5' ) {                       # SSHv1 only
        $r{proto} = '1';
        _ssh_audit_v1( $sock, $sel, $deadline, \%r );
        close $sock; return \%r;
    }
    # SSH-2.0 or SSH-1.99 (offers both) -> audit v2
    $r{proto} = ( $pv eq '1.99' ) ? '1.99' : '2';
    syswrite $sock, "SSH-2.0-decode_cer_audit\r\n";
    my $kex;
    for ( 1 .. 5 ) {                            # skip any pre-KEXINIT packets
        my $p = _ssh_audit_v2_packet( $sel, $sock, $deadline );
        last unless defined $p;
        if ( length $p && ord( substr( $p, 0, 1 ) ) == 20 ) { $kex = $p; last; }
    }
    unless ( defined $kex ) { close $sock; $r{err} = "no KEXINIT from $addr:$port"; return \%r; }
    my $p = _ssh_audit_parse_kexinit($kex);
    %r = ( %r, %$p );
    # Grab the SSHv2 host key (same connection, before close) so its size can be
    # shown. Best-effort: any failure leaves it blank.
    $r{v2_hostkey} = eval { _ssh_audit_v2_hostkey( $sock, $sel, $deadline, $p->{kex}, $p->{hostkey} ) } // '';
    close $sock;

    # A dual-stack SSH-1.99 host also speaks SSHv1 with a SEPARATE cipher set.
    # Probe that on a fresh connection so the result can show which algorithms
    # belong to which protocol version.
    if ( $r{proto} eq '1.99' ) {
        my $s2 = IO::Socket::IP->new(
            PeerHost => $addr, PeerPort => $port, Proto => 'tcp',
            Timeout  => ( $SSH_AUDIT_CONNECT_TIMEOUT || 7 ),
        );
        if ( $s2 ) {
            binmode $s2;
            my $sel2 = IO::Select->new($s2);
            my $dl2  = time + ( $SSH_AUDIT_READ_TIMEOUT || 7 );
            _ssh_audit_v1( $s2, $sel2, $dl2, \%r )
                if defined _ssh_audit_read_banner( $sel2, $s2, $dl2 );
            close $s2;
        }
    }
    return \%r;
}
sub _ssh_audit_uniq { my %s; grep { length && !$s{$_}++ } @_; }

# Parse a KEXINIT payload into { kex, hostkey, enc, mac } name lists. The enc
# and mac lists merge the client->server and server->client directions (a server
# almost always offers the same set both ways) and de-duplicate.
sub _ssh_audit_parse_kexinit {
    my $kex = shift;
    my $o = 17;                                 # skip type(1) + cookie(16)
    my @nl;
    for ( 1 .. 10 ) {
        last if $o + 4 > length $kex;
        my $len = unpack 'N', substr( $kex, $o, 4 ); $o += 4;
        push @nl, substr( $kex, $o, $len ); $o += $len;
    }
    return {
        kex     => [ split /,/, ( $nl[0] // '' ) ],
        hostkey => [ split /,/, ( $nl[1] // '' ) ],
        enc     => [ _ssh_audit_uniq( ( split /,/, ( $nl[2] // '' ) ), ( split /,/, ( $nl[3] // '' ) ) ) ],
        mac     => [ _ssh_audit_uniq( ( split /,/, ( $nl[4] // '' ) ), ( split /,/, ( $nl[5] // '' ) ) ) ],
    };
}

# SSHv1 SMSG_PUBLIC_KEY: pull the supported-cipher mask and host-key size.
sub _ssh_audit_v1 {
    my ( $sock, $sel, $deadline, $r ) = @_;
    syswrite $sock, "SSH-1.5-decode_cer_audit\n";
    my $hdr = _ssh_audit_read( $sel, $sock, 4, $deadline ) or return;
    my $len = unpack 'N', $hdr;
    return if $len < 1 || $len > 65536;
    my $pad = 8 - ( $len % 8 );
    my $body = _ssh_audit_read( $sel, $sock, $pad + $len, $deadline ) or return;
    my $data = substr( $body, $pad );           # drop padding
    my $type = ord substr( $data, 0, 1 );
    return unless $type == 2;                    # SSH_SMSG_PUBLIC_KEY
    my $o = 1 + 8;                               # type + anti-spoofing cookie
    # server_key and host_key: each is bits(u32) + e(mpint) + n(mpint)
    my $read_key = sub {
        my $bits = unpack 'N', substr( $data, $o, 4 ); $o += 4;
        for ( 1 .. 2 ) {                         # e, then n
            my $mb = unpack 'n', substr( $data, $o, 2 ); $o += 2;
            $o += int( ( $mb + 7 ) / 8 );
        }
        return $bits;
    };
    $read_key->();                               # server key (ephemeral)
    $r->{v1_hostbits} = $read_key->();           # host key size
    $o += 4;                                      # protocol_flags
    my $ciphers = unpack 'N', substr( $data, $o, 4 ); $o += 4;
    my %bit = ( 1 => 'idea', 2 => 'des', 3 => '3des', 5 => 'rc4', 6 => 'blowfish' );
    $r->{ssh1_ciphers} = [ map { $bit{$_} } grep { $ciphers & ( 1 << $_ ) } sort { $a <=> $b } keys %bit ];
    return;
}

# --- SSHv2 host-key grab -----------------------------------------------------#
# The KEXINIT only lists host-key ALGORITHMS, not the key, so the key size comes
# from a minimal key exchange driven far enough for the server to send
# KEXDH_REPLY (msg 31), whose first field is the host key K_S - exactly what
# ssh-keyscan reads. No signature is verified and the exchange is never
# completed; we send a throwaway client public value (a random in-range DH 'e', a
# random curve25519 point, or an ephemeral ECDH point) only so the server emits
# the host key. Returns a label like "2048-bit RSA" / "256-bit Ed25519", or ''
# for a KEX method we do not drive.
sub _ssh_wstr { my $s = defined $_[0] ? $_[0] : ''; return pack( 'N', length $s ) . $s; }
sub _ssh_v2_wire {
    my $payload = shift;
    my $pad = 8 - ( ( 5 + length $payload ) % 8 );
    $pad += 8 if $pad < 4;
    my $pktlen = 1 + length($payload) + $pad;
    return pack( 'N', $pktlen ) . chr($pad) . $payload . ( pack 'C*', map { int rand 256 } 1 .. $pad );
}
sub _ssh_mpbits {
    my $mp = shift; $mp =~ s/^\x00+//;
    return 0 unless length $mp;
    my $top = ord substr( $mp, 0, 1 ); my $bits = ( length($mp) - 1 ) * 8;
    while ($top) { $bits++; $top >>= 1; }
    return $bits;
}
sub _ssh_hostkey_label {
    my $ks = shift; my $o = 0;
    my $rd = sub {
        return undef if $o + 4 > length $ks;
        my $l = unpack( 'N', substr( $ks, $o, 4 ) ); $o += 4;
        return undef if $o + $l > length $ks;
        my $s = substr( $ks, $o, $l ); $o += $l; return $s;
    };
    my $type = $rd->(); return '' unless defined $type;
    if ( $type eq 'ssh-rsa' || $type =~ /^rsa-sha2-/ ) {
        $rd->(); my $n = $rd->(); return defined $n ? _ssh_mpbits($n) . '-bit RSA' : 'RSA';
    } elsif ( $type eq 'ssh-dss' ) {
        my $p = $rd->(); return defined $p ? _ssh_mpbits($p) . '-bit DSA' : 'DSA';
    } elsif ( $type =~ /^ecdsa-sha2-(\S+)$/ ) {
        my $c = $rd->() // $1; my %b = ( nistp256 => 256, nistp384 => 384, nistp521 => 521 );
        return ( $b{$c} || '?' ) . "-bit ECDSA ($c)";
    } elsif ( $type eq 'ssh-ed25519' ) { return '256-bit Ed25519'; }
    elsif ( $type eq 'ssh-ed448' ) { return '448-bit Ed448'; }
    return $type;
}
sub _ssh_audit_v2_hostkey {
    my ( $sock, $sel, $deadline, $srv_kex, $srv_hostkey ) = @_;
    return '' unless $srv_kex && @$srv_kex && $srv_hostkey && @$srv_hostkey;
    my @mykex = (
        'curve25519-sha256', 'curve25519-sha256@libssh.org',
        'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
        'diffie-hellman-group14-sha256', 'diffie-hellman-group14-sha1',
        'diffie-hellman-group1-sha1',
    );
    my %srv = map { $_ => 1 } @$srv_kex;
    my ($kex) = grep { $srv{$_} } @mykex;
    return '' unless $kex;
    # our KEXINIT (msg 20): advertise the chosen KEX and echo the server's
    # host-key list so we get its preferred key; the ciphers/MACs are only there
    # to let negotiation succeed (we never encrypt).
    my $enc = 'aes128-ctr,aes256-ctr,aes128-cbc,3des-cbc';
    my $mac = 'hmac-sha2-256,hmac-sha1';
    my $ki  = chr(20) . ( pack 'C*', map { int rand 256 } 1 .. 16 )
        . _ssh_wstr($kex) . _ssh_wstr( join ',', @$srv_hostkey )
        . _ssh_wstr($enc) . _ssh_wstr($enc)
        . _ssh_wstr($mac) . _ssh_wstr($mac)
        . _ssh_wstr('none') . _ssh_wstr('none')
        . _ssh_wstr('') . _ssh_wstr('')
        . chr(0) . pack( 'N', 0 );
    syswrite $sock, _ssh_v2_wire($ki);
    # our KEX init (msg 30) with a throwaway client value.
    my $init;
    if ( $kex =~ /^curve25519/ ) {
        $init = chr(30) . _ssh_wstr( pack 'C*', map { int rand 256 } 1 .. 32 );
    } elsif ( $kex =~ /^ecdh-sha2-(nistp\d+)$/ ) {
        my $curve = $1;
        return '' unless eval { require Crypt::PK::ECC; 1 };
        my $pk = Crypt::PK::ECC->new;
        return '' unless eval { $pk->generate_key($curve); 1 };
        my $pt = eval { $pk->export_key_raw('public') } or return '';
        $init = chr(30) . _ssh_wstr($pt);
    } else {
        # classic DH: a random 'e' one byte shorter than the group prime (so it
        # is positive, in range and has many bits set - OpenSSH accepts it).
        my %plen = (
            'diffie-hellman-group1-sha1'    => 128,
            'diffie-hellman-group14-sha1'   => 256,
            'diffie-hellman-group14-sha256' => 256,
        );
        my $n = $plen{$kex} or return '';
        my $e = pack 'C*', map { 1 + int rand 255 } 1 .. ( $n - 1 );
        substr( $e, 0, 1 ) = chr( 0x40 | ( ord( substr( $e, 0, 1 ) ) & 0x3f ) );
        $init = chr(30) . _ssh_wstr($e);
    }
    syswrite $sock, _ssh_v2_wire($init);
    # read until KEXDH_REPLY / KEX_ECDH_REPLY (msg 31); first field is K_S.
    my $reply;
    for ( 1 .. 6 ) {
        my $pl = _ssh_audit_v2_packet( $sel, $sock, $deadline );
        last unless defined $pl && length $pl;
        my $t = ord substr( $pl, 0, 1 );
        if ( $t == 31 ) { $reply = $pl; last; }
        last if $t == 1;    # DISCONNECT
    }
    return '' unless defined $reply;
    my $o = 1;
    return '' if $o + 4 > length $reply;
    my $kl = unpack( 'N', substr( $reply, $o, 4 ) ); $o += 4;
    return '' if $kl <= 0 || $kl > 100000 || $o + $kl > length $reply;
    return _ssh_hostkey_label( substr( $reply, $o, $kl ) );
}

# Rate a list of algorithm names in a category -> ( \@rows, $worst_tier ).
# Each row: { name, tier, reason }. Unknown names default to good with a note.
sub _ssh_audit_rate {
    my ( $cat, $names ) = @_;
    my ( $db ) = _ssh_audit_db();
    my %rank = ( good => 0, legacy => 1, weak => 2 );
    my ( @rows, $worst ) = ();
    for my $n ( @$names ) {
        my $e = $db->{$cat}{$n};
        my ( $tier, $reason ) = $e ? ( $e->{tier}, $e->{reason} ) : ( 'good', 'not in the ratings table' );
        push @rows, { name => $n, tier => $tier, reason => $reason };
        $worst = $tier if !defined $worst || $rank{$tier} > $rank{ $worst };
    }
    return ( \@rows, $worst // 'good' );
}

# A coloured tier badge (good / legacy / weak), shared by the result page and
# the ratings list.
sub _ssh_audit_badge {
    my $tier = shift;
    my %col = ( good => 'var(--color-success)', legacy => '#9a6700', weak => 'var(--color-danger)' );
    my $c = $col{$tier} // 'var(--muted)';
    return qq{<span style="color:$c;font-weight:600">} . esc($tier) . qq{</span>};
}

# The SSH cipher test input form.
sub _form_ssh_audit {
    my $query = shift;
    print qq{<div class="tool-section">\n<h2 class="tool-section-title">SSH cipher test</h2>\n};
    unless ( is_https($query) ) {
        print qq{<div class="cert-error">This tool is available over HTTPS only.</div></div>\n};
        return;
    }
    print qq{<p class="rev-detail">Connect to an SSH server and rate the host-key, key-exchange, }
        . qq{cipher and MAC algorithms it offers. Only the cleartext handshake is read &ndash; no }
        . qq{login is attempted. SSHv2 and SSHv1 are both detected.</p>\n};
    print qq{<form method="post" action="/cgi-bin/} . esc($ProgName) . qq{" class="tool-form">\n};
    print qq{<div class="conv-row"><label class="checkbox-label" style="margin:0">Host / IP: }
        . qq{<input type="text" name="p_ssh_host" maxlength="255" class="pw-input" style="width:16em" }
        . qq{placeholder="ssh01.rz.intern or 10.0.0.5" autocomplete="off"></label>}
        . qq{ <label class="checkbox-label" style="margin:0">Port: }
        . qq{<input type="text" name="p_ssh_port" maxlength="5" value="22" class="pw-input pw-sm" style="width:5em"></label></div>\n};
    print qq{<p class="rev-detail">Permitted ports: <code>} . esc( $SSH_AUDIT_PORTS // '22' ) . qq{</code>.</p>\n};
    print qq{<div class="action-row">};
    print $query->submit( -name => 'p_sshaudit', -value => 'Run test', -class => 'btn btn-primary' );
    print qq{ <a class="btn" href="/cgi-bin/} . esc($ProgName) . qq{?ssh_ratings=1">View rating list</a></div>\n};
    print qq{</form>\n</div>\n};
}

# Render one rated section (host-key / kex / cipher / MAC) as a table.
sub _ssh_audit_section {
    my ( $title, $cat, $names ) = @_;
    return '' unless $names && @$names;
    my ( $rows ) = _ssh_audit_rate( $cat, $names );
    my $h = qq{<div class="conv-row conv-note" style="font-weight:600;margin-top:10px">} . esc($title) . qq{</div>\n};
    $h .= qq{<table class="kv"><tbody>\n};
    for my $r (@$rows) {
        $h .= qq{<tr><td><code>} . esc( $r->{name} ) . qq{</code></td>}
            . qq{<td style="white-space:nowrap">} . _ssh_audit_badge( $r->{tier} ) . qq{</td>}
            . qq{<td class="muted" style="font-size:12px">} . esc( $r->{reason} ) . qq{</td></tr>\n};
    }
    $h .= qq{</tbody></table>\n};
    return $h;
}

# Run the audit and render the result.
sub ssh_audit_page {
    my $query = shift;
    page_head( $query, no_store => 1 );
    print _result_topnav($query);
    print qq{<div class="tool-section">\n<h2 class="tool-section-title">SSH cipher test</h2>\n};
    my $fail = sub {
        print qq{<div class="cert-error">} . esc( $_[0] ) . qq{</div>\n</div>\n};
        page_foot( $query, new_query => 1 );
    };
    return $fail->('This tool is available over HTTPS only.') unless is_https($query);
    return $fail->('SSH cipher test is disabled.') unless $SSH_AUDIT_ENABLE;

    my $host = $query->param('p_ssh_host'); $host = '' unless defined $host;
    $host =~ s/^\s+|\s+$//g;
    my $port = $query->param('p_ssh_port'); $port = '22' unless defined $port && length $port;
    $port =~ s/\s+//g;
    return $fail->('Please enter a host or IP address.') unless length $host;
    return $fail->("Port '$port' is not permitted (allowed: " . ( $SSH_AUDIT_PORTS // '22' ) . ').')
        unless _ssh_audit_port_ok($port);
    return $fail->('Invalid host.') if $host =~ /[^A-Za-z0-9.:\-\[\]]/;
    $host =~ s/^\[|\]$//g;                         # bare IPv6 brackets

    my ( $packed, $family, $ip, $err ) = _ssh_audit_resolve($host);
    return $fail->($err) if $err;

    my $res = _ssh_audit_probe( $packed, $family, $port );
    if ( $res->{err} && !$res->{banner} ) { return $fail->( $res->{err} ); }

    print qq{<table class="kv"><tbody>\n};
    print qq{<tr><th>Target</th><td><code>} . esc("$host ($ip):$port") . qq{</code></td></tr>\n};
    print qq{<tr><th>Banner</th><td><code>} . esc( $res->{banner} // '' ) . qq{</code></td></tr>\n}
        if defined $res->{banner};
    print qq{<tr><th>Software</th><td>} . esc( $res->{software} // '' ) . qq{</td></tr>\n}
        if defined $res->{software} && length $res->{software};
    my $pv  = $res->{proto} // '';
    my $v2l = 'SSHv2' . ( length( $res->{v2_hostkey} // '' ) ? " ($res->{v2_hostkey})" : '' );
    my $v1l = 'SSHv1' . ( $res->{v1_hostbits} ? " ($res->{v1_hostbits}-bit RSA)" : '' );
    my $vers = $pv eq '1'    ? $v1l
             : $pv eq '1.99' ? "$v2l and $v1l"
             : $pv eq '2'    ? $v2l
             :                 '';
    print qq{<tr><th>Supported SSH versions</th><td>} . esc($vers) . qq{</td></tr>\n}
        if length $vers;
    print qq{</tbody></table>\n};

    if ( ( $res->{proto} // '' ) =~ /^1(\.99)?$/ ) {
        my ( $rows, $tier ) = _ssh_audit_rate( 'ssh1', ['protocol'] );
        print qq{<div class="cert-error" style="margin-top:10px">} . _ssh_audit_badge('weak')
            . qq{ &ndash; } . esc( $rows->[0]{reason} ) . qq{</div>\n};
    }
    my $proto = $res->{proto} // '';
    my $both  = $proto eq '1.99';
    my $subhdr = sub {
        qq{<h3 style="margin:18px 0 2px;font-size:15px;border-bottom:1px solid #ccd3da;padding-bottom:3px">}
            . esc( $_[0] ) . qq{</h3>\n};
    };
    if ( $proto eq '1' ) {
        # SSHv1 only
        print qq{<p class="rev-detail">SSHv1 host key: } . esc( $res->{v1_hostbits} ) . qq{-bit RSA.</p>\n}
            if $res->{v1_hostbits};
        print _ssh_audit_section( 'SSHv1 ciphers', 'ssh1', $res->{ssh1_ciphers} );
    }
    else {
        # SSHv2 (and, for an SSH-1.99 host, SSHv1 too) - split into subsections so
        # it is clear which algorithms and which host key belong to each protocol.
        print $subhdr->('SSHv2') if $both;
        print qq{<p class="rev-detail">SSHv2 host key: } . esc( $res->{v2_hostkey} ) . qq{.</p>\n}
            if length( $res->{v2_hostkey} // '' );
        print _ssh_audit_section( 'Host-key algorithms', 'key', $res->{hostkey} );
        print _ssh_audit_section( 'Key exchange',        'kex', $res->{kex} );
        print _ssh_audit_section( 'Ciphers',             'enc', $res->{enc} );
        print _ssh_audit_section( 'MACs',                'mac', $res->{mac} );
        if ( $both ) {
            print $subhdr->('SSHv1');
            if ( $res->{ssh1_ciphers} && @{ $res->{ssh1_ciphers} } ) {
                print qq{<p class="rev-detail">SSHv1 host key: } . esc( $res->{v1_hostbits} // '?' ) . qq{-bit RSA.</p>\n}
                    if $res->{v1_hostbits};
                print _ssh_audit_section( 'Ciphers', 'ssh1', $res->{ssh1_ciphers} );
            }
            else {
                print qq{<p class="rev-detail">SSHv1 is also offered (see the banner) but its cipher set could not be read.</p>\n};
            }
        }
    }

    # Overall verdict.
    my %rank = ( good => 0, legacy => 1, weak => 2 );
    my $worst = 'good';
    for my $sec ( [ 'key', $res->{hostkey} ], [ 'kex', $res->{kex} ], [ 'enc', $res->{enc} ],
                  [ 'mac', $res->{mac} ], [ 'ssh1', $res->{ssh1_ciphers} ] ) {
        next unless $sec->[1] && @{ $sec->[1] };
        my ( undef, $t ) = _ssh_audit_rate( @$sec );
        $worst = $t if $rank{$t} > $rank{$worst};
    }
    $worst = 'weak' if ( $res->{proto} // '' ) =~ /^1/;    # any v1 availability is weak
    my %label = ( good => 'all algorithms good', legacy => 'legacy algorithms present', weak => 'weak algorithms present' );
    print qq{<p class="conv-row" style="margin-top:12px"><strong>Result:</strong> }
        . _ssh_audit_badge($worst) . qq{ &ndash; } . esc( $label{$worst} ) . qq{</p>\n};

    # Ratings-table provenance footnote.
    my ( undef, $meta ) = _ssh_audit_db();
    if ( $meta->{generated} || $meta->{'source-project'} ) {
        print qq{<p class="rev-detail" style="margin-top:14px;border-top:0.5px solid var(--border);padding-top:8px">}
            . qq{Ratings table: generated } . esc( $meta->{generated} // '?' )
            . ( $meta->{'source-project'} ? ' from ' . esc( $meta->{'source-project'} ) : '' )
            . qq{. <a href="/cgi-bin/} . esc($ProgName) . qq{?ssh_ratings=1">View full list</a>.</p>\n};
    }

    print qq{</div>\n};
    page_foot( $query, new_query => 1 );
}

# The complete ratings list, grouped by category (the "View rating list" button).
sub ssh_audit_ratings_page {
    my $query = shift;
    page_head( $query, no_store => 1 );
    print _result_topnav($query);
    my ( $db, $meta ) = _ssh_audit_db();
    print qq{<div class="tool-section">\n<h2 class="tool-section-title">SSH algorithm rating list</h2>\n};
    unless ( %$db ) {
        print qq{<div class="cert-error">The ratings table is not installed }
            . qq{(expected at <code>} . esc( _ssh_audit_db_path() ) . qq{</code>). }
            . qq{Generate it with <code>tools/gen_ssh_audit_db.pl</code>.</div>\n</div>\n};
        return page_foot( $query, new_query => 1 );
    }
    print qq{<p class="rev-detail">Derived from } . esc( $meta->{'source-project'} // 'ssh-audit' )
        . qq{, generated } . esc( $meta->{generated} // '?' ) . qq{.</p>\n};
    my %title = ( key => 'Host-key algorithms', kex => 'Key exchange', enc => 'Ciphers',
                  mac => 'MACs', ssh1 => 'SSHv1' );
    for my $cat (qw( key kex enc mac ssh1 )) {
        next unless $db->{$cat};
        print qq{<div class="conv-row conv-note" style="font-weight:600;margin-top:12px">} . esc( $title{$cat} ) . qq{</div>\n};
        print qq{<table class="kv"><tbody>\n};
        for my $alg ( sort keys %{ $db->{$cat} } ) {
            my $e = $db->{$cat}{$alg};
            print qq{<tr><td><code>} . esc($alg) . qq{</code></td>}
                . qq{<td style="white-space:nowrap">} . _ssh_audit_badge( $e->{tier} ) . qq{</td>}
                . qq{<td class="muted" style="font-size:12px">} . esc( $e->{reason} ) . qq{</td></tr>\n};
        }
        print qq{</tbody></table>\n};
    }
    print qq{</div>\n};
    page_foot( $query, new_query => 1 );
}

# parameters (type, size, fingerprints, comment) are derived from the always-
# cleartext public blob, so an encrypted key still yields them without the pass;
# the passphrase only verifies the PuTTY MAC and unlocks the private half.
sub _ssh_decode_meta {
    my ( $data, $pass ) = @_;
    $pass = '' unless defined $pass;
    $data =~ s/\A\x{EF}\x{BB}\x{BF}//;               # strip a UTF-8 BOM
    my %m = ( notes => [] );

    # ---- PuTTY .ppk (public block is cleartext; MAC/private need the pass) ----
    if ( $data =~ /PuTTY-User-Key-File-(\d)/ ) {
        my $ver = $1;
        ( my $t = $data ) =~ s/\r//g;
        my ($alg) = $t =~ /PuTTY-User-Key-File-\d:\s*(\S+)/;
        my $enc = _ssh_ppk_fld( $t, 'Encryption' ); $enc = 'none' unless defined $enc;
        my $cmt = _ssh_ppk_fld( $t, 'Comment' );
        my $pub = _ssh_ppk_blk( $t, 'Public',
            ( $t =~ /Key-Derivation/ ? 'Key-Derivation' : 'Private-Lines' ) );
        die "this .ppk has no readable public block\n" unless length $pub;
        my ( $kt, $label ) = _ssh_pub_info($pub);
        my ( $f256, $fmd5 ) = _ssh_fp($pub);
        $m{fmt}     = "PuTTY PPK v$ver";
        $m{enc}     = ( $enc ne 'none' ) ? 1 : 0;
        $m{cipher}  = ( $enc ne 'none' ) ? $enc : undef;
        $m{haspriv} = 1;
        $m{alg}     = $kt;
        $m{size}    = $label;
        $m{comment} = ( defined $cmt && length $cmt ) ? $cmt : undef;
        $m{fp256}   = $f256;
        $m{fpmd5}   = $fmd5;
        $m{pubtext} = _ssh_openssh_pub( $pub, defined $cmt ? $cmt : '' );
        $m{kdf}     = !$m{enc} ? undef
                    : $ver == 2 ? 'SHA-1'
                    : sprintf( 'Argon2id - memory %s KiB, passes %s, parallelism %s',
                               _ssh_ppk_fld( $t, 'Argon2-Memory' )      // '?',
                               _ssh_ppk_fld( $t, 'Argon2-Passes' )      // '?',
                               _ssh_ppk_fld( $t, 'Argon2-Parallelism' ) // '?' );
        # Verify the MAC (and unlock the private half) when we can: an unencrypted
        # .ppk always, an encrypted one only with the passphrase.
        if ( !$m{enc} || length $pass ) {
            my $ok = eval {
                my ( $a2, $pub2, $priv2, $c2 ) = _ssh_parse_ppk( $data, $pass );
                $m{pk} = _ssh_ppk_to_cryptx( $a2, $pub2, $priv2 );
                1;
            };
            if   ($ok) { $m{mac} = 'ok'; }
            else {
                my $e = $@ || 'verification failed';
                if ( $e =~ /Argon2/i ) { $m{mac} = 'unverified';
                    push @{ $m{notes} }, 'Encrypted PPK v3 needs Crypt::Argon2 to verify '
                        . 'and unlock here (not installed); public parameters are shown.'; }
                else { $m{mac} = 'failed'; chomp $e;
                    push @{ $m{notes} }, "Private-MAC check failed: $e"; }
            }
        }
        else { $m{mac} = 'unverified';
            push @{ $m{notes} }, 'Enter the passphrase to verify the Private-MAC and '
                . 'unlock the private key; public parameters are shown without it.'; }
        return \%m;
    }

    # ---- RFC 4716 / SSH2 public key ("---- BEGIN SSH2 PUBLIC KEY ----") ----
    # The wrapped base64 is the same wire blob as an authorized_keys line; the
    # algorithm is inside it. puttygen's "public key for pasting" and ssh.com use
    # this. Headers (Comment, Subject, ...) precede the body; a trailing backslash
    # continues a header line.
    if ( $data =~ /----[ ]*BEGIN SSH2 PUBLIC KEY[ ]*----(.*?)----[ ]*END SSH2 PUBLIC KEY[ ]*----/s ) {
        require MIME::Base64;
        ( my $body = $1 ) =~ s/\r//g;
        $body =~ s/\\\n//g;                        # join continued header lines
        my ( $cmt, @b64 );
        for my $ln ( split /\n/, $body ) {
            next if $ln =~ /^\s*$/;
            if ( $ln =~ /^([A-Za-z][\w-]*):\s*(.*)$/ ) {   # header: tag: value
                if ( lc $1 eq 'comment' ) { ( my $v = $2 ) =~ s/^"(.*)"$/$1/; $cmt = $v; }
                next;
            }
            ( my $t = $ln ) =~ s/\s+//g;
            push @b64, $t if $t =~ /^[A-Za-z0-9+\/=]+$/;
        }
        my $pub = MIME::Base64::decode_base64( join '', @b64 );
        my ( $kt, $label ) = _ssh_pub_info($pub);
        die "could not parse this SSH2 public key\n" unless defined $kt;
        my ( $f256, $fmd5 ) = _ssh_fp($pub);
        $m{fmt}     = 'RFC 4716 / SSH2 public key';
        $m{enc}     = 0;
        $m{haspriv} = 0;
        $m{alg}     = $kt;
        $m{size}    = $label;
        $m{comment} = ( defined $cmt && length $cmt ) ? $cmt : undef;
        $m{fp256}   = $f256;
        $m{fpmd5}   = $fmd5;
        $m{pubtext} = _ssh_openssh_pub( $pub, defined $cmt ? $cmt : '' );
        return \%m;
    }

    # ---- OpenSSH public key line (authorized_keys) ----
    if ( $data =~ /(?:^|\s)((?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+))\s+([A-Za-z0-9+\/]+=*)(?:\s+(\S[^\r\n]*))?/ ) {
        my ( $type, $b64, $cmt ) = ( $1, $2, $3 );
        require MIME::Base64;
        my $pub = MIME::Base64::decode_base64($b64);
        my ( $kt, $label ) = _ssh_pub_info($pub);
        die "could not parse this public key\n" unless defined $kt;
        my ( $f256, $fmd5 ) = _ssh_fp($pub);
        $m{fmt}     = 'OpenSSH public key';
        $m{enc}     = 0;
        $m{haspriv} = 0;
        $m{alg}     = $kt;
        $m{size}    = $label;
        $m{comment} = ( defined $cmt && length $cmt ) ? $cmt : undef;
        $m{fp256}   = $f256;
        $m{fpmd5}   = $fmd5;
        $m{pubtext} = _ssh_openssh_pub( $pub, defined $cmt ? $cmt : '' );
        return \%m;
    }

    # ---- OpenSSH / PEM private key (CryptX reads these) ----
    my ( $pk, $cmt );
    my $loaded = eval { ( $pk, $cmt ) = _ssh_load_any( $data, $pass ); 1 };
    if ( $loaded && $pk ) {
        my ( $alg, $pub ) = _ssh_blobs_for($pk);
        my ( $kt, $label ) = _ssh_pub_info($pub);
        my ( $f256, $fmd5 ) = _ssh_fp($pub);
        my $enc = ( $data =~ /-----BEGIN ENCRYPTED PRIVATE KEY-----/
                 || $data =~ /Proc-Type:\s*4,ENCRYPTED/ ) ? 1 : 0;
        $m{fmt}     = $data =~ /-----BEGIN OPENSSH PRIVATE KEY-----/ ? 'OpenSSH (openssh-key-v1)'
                    : $data =~ /-----BEGIN ENCRYPTED PRIVATE KEY-----/ ? 'PEM (PKCS#8, encrypted)'
                    : $data =~ /-----BEGIN PRIVATE KEY-----/           ? 'PEM (PKCS#8)'
                    : $data =~ /-----BEGIN RSA PRIVATE KEY-----/       ? 'PEM (PKCS#1)'
                    : $data =~ /-----BEGIN EC PRIVATE KEY-----/        ? 'PEM (SEC1)'
                    : $data =~ /-----BEGIN DSA PRIVATE KEY-----/       ? 'PEM (DSA)'
                    :                                                    'private key';
        $m{enc}     = $enc;
        $m{cipher}  = $enc ? 'PEM encryption' : undef;
        $m{haspriv} = 1;
        $m{alg}     = $kt;
        $m{size}    = $label;
        $m{comment} = ( defined $cmt && length $cmt ) ? $cmt : undef;
        $m{fp256}   = $f256;
        $m{fpmd5}   = $fmd5;
        $m{pubtext} = _ssh_openssh_pub( $pub, defined $cmt ? $cmt : '' );
        $m{pk}      = $pk;
        return \%m;
    }

    # ---- Encrypted openssh-key-v1 (bcrypt): CryptX can't import, show public ----
    if ( $data =~ /-----BEGIN OPENSSH PRIVATE KEY-----/ ) {
        my ( $cipher, $kdf, $pub ) = _ssh_openssh_v1_pub($data);
        if ( defined $pub && length $pub ) {
            my ( $kt, $label ) = _ssh_pub_info($pub);
            my ( $f256, $fmd5 ) = _ssh_fp($pub);
            $m{fmt}     = 'OpenSSH (openssh-key-v1)';
            $m{enc}     = ( defined $cipher && $cipher ne 'none' ) ? 1 : 0;
            $m{cipher}  = ( defined $cipher && $cipher ne 'none' ) ? $cipher : undef;
            $m{kdf}     = ( defined $kdf && $kdf ne 'none' ) ? $kdf : undef;
            $m{haspriv} = 1;
            $m{alg}     = $kt;
            $m{size}    = $label;
            $m{fp256}   = $f256;
            $m{fpmd5}   = $fmd5;
            $m{pubtext} = _ssh_openssh_pub( $pub, '' );
            push @{ $m{notes} }, 'Encrypted OpenSSH private key (bcrypt): the public '
                . 'parameters are shown, but CryptX cannot unlock a bcrypt-encrypted '
                . 'openssh-key-v1 key, so the private half is not read. Convert it with '
                . 'ssh-keygen -p to an unencrypted key or a .ppk to work with it here.';
            return \%m;
        }
    }

    chomp( my $why = $@ || '' );
    die "could not read this key (unsupported format, or wrong passphrase)\n";
}

# The SSH Key-tools form (rendered inside the shared tool-page frame).
sub _form_sshkey
{
  my $query = shift;

  unless ( is_https($query) )
  {
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">SSH Key-tools</h2>\n};
    print qq{<div class="conv-caution">}
        . esc( 'SSH Key-tools are available over HTTPS only, because they produce '
             . 'private-key material.' )
        . qq{</div>\n</div>\n};
    return;
  }

  my $no_argon = _ssh_have_argon2() ? 0 : 1;
  my $enc_note = $no_argon
    ? qq{ <span class="rev-detail">(v3 <em>encryption</em> needs <code>Crypt::Argon2</code>, }
      . qq{not installed here &ndash; an encrypted v3 request is written as a }
      . qq{v2-encrypted <code>.ppk</code> instead)</span>}
    : '';

  # ---- Box 1: Decode (inspect an existing key) ----------------------------
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">SSH Key-tools &ndash; Decode key</h2>\n};
  print qq{<p class="rev-detail">Load an OpenSSH or PuTTY key (public or private) and inspect it }
      . qq{&ndash; key type, size, comment, fingerprints and the public key. Encrypted private }
      . qq{keys and PPK v3 need the passphrase; nothing is uploaded or stored.</p>\n};
  print $query->start_multipart_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_sshkey_decode" value="1">\n};
  print qq{<div class="file-row"><label for="p_sshkey_dfile">Key file: </label>}
      . qq{<input type="file" name="p_sshkey_dfile" id="p_sshkey_dfile"></div>\n};
  print _upload_limit_hint();
  print qq{<p class="file-hint">OpenSSH <code>id_*</code> / <code>*.pub</code> / PEM / }
      . qq{<code>openssh-key-v1</code>, a PuTTY <code>.ppk</code> (v2 / v3), or an RFC 4716 }
      . qq{(SSH2) public key. Public or private.</p>\n};
  print qq{<div class="file-row"><label for="p_sshkey_dtext">or paste key: </label>}
      . qq{<textarea name="p_sshkey_dtext" id="p_sshkey_dtext" class="cer-input" rows="6" }
      . qq{autocapitalize="off" autocorrect="off" spellcheck="false"></textarea></div>\n};
  print qq{<div class="file-row"><label for="p_sshkey_dpass">Passphrase: </label>}
      . qq{<input type="password" name="p_sshkey_dpass" id="p_sshkey_dpass" class="pw-input" }
      . qq{autocomplete="off" maxlength="128"> }
      . qq{<span class="rev-detail">(only if the key is encrypted)</span></div>\n};
  print qq{<div class="action-row">};
  print $query->submit( -name => 'p_sshkey_decode', -value => 'Decode key', -class => 'btn' );
  print qq{</div>\n};
  print $query->end_form;
  print qq{</div>\n};

  # ---- Box 2: Generate ----------------------------------------------------
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">SSH Key-tools &ndash; Generate a new key</h2>\n};
  # Dated key-type advisory. Worded neutrally; nothing is publicly broken. Edit
  # $SSH_KEYTYPE_ADVISORY (below the engine) to change the text/date in one place.
  print qq{<div class="ssh-advisory">} . $SSH_KEYTYPE_ADVISORY . qq{</div>\n}
      if defined $SSH_KEYTYPE_ADVISORY && length $SSH_KEYTYPE_ADVISORY;
  print qq{<div class="ssh-note">} . $SSH_DEFAULT_NOTE . qq{</div>\n}
      if defined $SSH_DEFAULT_NOTE && length $SSH_DEFAULT_NOTE;
  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_sshkey_gen" value="1">\n};
  print qq{<div class="file-row"><label for="p_ssh_type">Key type: </label>}
      . qq{<select name="p_ssh_type" id="p_ssh_type">}
      . qq{<option value="rsa">RSA</option>}
      . qq{<option value="eddsa">EdDSA</option>}
      . qq{<option value="ecdsa">ECDSA (NIST)</option>}
      . qq{<option value="dsa">DSA (legacy)</option></select></div>\n};
  # Sub-option per key type (shown by JS to match the key type; all visible without JS).
  print qq{<div class="file-row ssh-subrow" data-for="eddsa" id="ssh-row-eddsa">}
      . qq{<label for="p_ssh_eddsa">EdDSA curve: </label>}
      . qq{<select name="p_ssh_eddsa" id="p_ssh_eddsa">}
      . qq{<option value="ed25519">Ed25519 (255 bits)</option>}
      . qq{<option value="ed448">Ed448 (448 bits)</option></select></div>\n};
  print qq{<div class="file-row ssh-subrow" data-for="ecdsa" id="ssh-row-ecdsa">}
      . qq{<label for="p_ssh_curve">ECDSA curve: </label>}
      . qq{<select name="p_ssh_curve" id="p_ssh_curve">}
      . qq{<option value="nistp256">nistp256</option>}
      . qq{<option value="nistp384">nistp384</option>}
      . qq{<option value="nistp521">nistp521</option></select></div>\n};
  print qq{<div class="file-row ssh-subrow" data-for="rsa" id="ssh-row-rsa">}
      . qq{<label for="p_ssh_bits">RSA size: </label>}
      . qq{<select name="p_ssh_bits" id="p_ssh_bits">}
      . qq{<option value="2048">2048</option>}
      . qq{<option value="3072">3072</option>}
      . qq{<option value="4096" selected>4096</option></select></div>\n};
  # Deprecation / interoperability warnings (revealed by JS for the selected type).
  print qq{<div class="conv-caution ssh-warn" id="ssh-warn-ed448" hidden>}
      . esc( 'Ed448 is a standard SSH key type (RFC 8709) supported by PuTTY / Pageant, '
           . 'but OpenSSH does not implement ssh-ed448 (as of 2026). The .ppk works with '
           . 'PuTTY; the private key is provided as a PKCS#8 PEM for OpenSSL and other '
           . 'libraries that accept Ed448.' ) . qq{</div>\n};
  print qq{<div class="conv-caution ssh-warn" id="ssh-warn-dsa" hidden>}
      . esc( 'DSA (ssh-dss) is obsolete and weak: OpenSSH disabled it by default in '
           . '7.0 (2015) and removed it entirely in 10.0 (2025). It is fixed at 1024 '
           . 'bits. Generate it only for legacy systems that still require ssh-dss.' )
      . qq{</div>\n};
  print qq{<div class="file-row"><label for="p_ssh_comment">Comment: </label>}
      . qq{<input type="text" name="p_ssh_comment" id="p_ssh_comment" class="pw-input" }
      . qq{value="decode_cer" maxlength="120"></div>\n};
  print qq{<div class="file-row"><label for="p_ssh_pass">Passphrase: </label>}
      . qq{<input type="password" name="p_ssh_pass" id="p_ssh_pass" class="pw-input" }
      . qq{autocomplete="off" maxlength="128"> }
      . qq{<span class="rev-detail">(optional; encrypts the private key)</span></div>\n};
  print qq{<div class="file-row"><label for="p_ssh_ppkver">PPK version: </label>}
      . qq{<select name="p_ssh_ppkver" id="p_ssh_ppkver">}
      . qq{<option value="3">3 (modern; Argon2id)</option>}
      . qq{<option value="2">2 (legacy; wide compatibility)</option></select>$enc_note</div>\n};
  print qq{<div class="action-row">};
  print $query->submit( -name => 'p_sshkey_gen', -value => 'Generate key', -class => 'btn' );
  print qq{</div>\n};
  print $query->end_form;

  # Make the sub-option and the warnings follow the chosen key type.
  print qq{<script nonce="$CSP_NONCE">\n};
  print <<'SSHJS';
(function(){
  var t = document.getElementById('p_ssh_type');
  var ed = document.getElementById('p_ssh_eddsa');
  if (!t) return;
  function upd(){
    var v = t.value, rows = document.querySelectorAll('.ssh-subrow'), i;
    for (i = 0; i < rows.length; i++){
      var on = (rows[i].getAttribute('data-for') === v);
      rows[i].classList.toggle('ssh-disabled', !on);     /* gray it out */
      var sel = rows[i].querySelector('select');
      if (sel) sel.disabled = !on;                       /* and skip it on submit */
    }
    var wd = document.getElementById('ssh-warn-dsa');   if (wd) wd.hidden = (v !== 'dsa');
    var we = document.getElementById('ssh-warn-ed448');
    if (we) we.hidden = !(v === 'eddsa' && ed && ed.value === 'ed448');
  }
  t.addEventListener('change', upd);
  if (ed) ed.addEventListener('change', upd);
  if (document.readyState === 'loading')
    document.addEventListener('DOMContentLoaded', upd);
  upd();
  })();
SSHJS
  print qq{</script>\n};
  print qq{</div>\n};

  # ---- Box 3: Convert -----------------------------------------------------
  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title" id="ssh-convert">SSH Key-tools &ndash; Convert an existing key</h2>\n};
  print qq{<p class="rev-detail">Upload or paste a private key &ndash; a PuTTY }
      . qq{<code>.ppk</code> (v2 or v3), or an OpenSSH / PEM private key &ndash; and download it }
      . qq{in the other format. The output passphrase may differ from the input, so this also }
      . qq{sets, changes or removes a passphrase. (Encrypted <code>openssh-key-v1</code> input }
      . qq{is not supported; use an unencrypted OpenSSH key, a PEM, or a <code>.ppk</code>.)</p>\n};
  # Hand-off from "Decode key": a validated token carries the just-decoded private
  # key server-side, so the upload/paste fields may be left empty.
  my $cv_from = $query->param('cv_from');
  $cv_from = ( defined $cv_from && $cv_from =~ /\A[a-f0-9]{32}\z/ ) ? $cv_from : undef;
  my $loaded = defined $cv_from;
  print $query->start_multipart_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_sshkey_conv" value="1">\n};
  if ($loaded)
  {
    print qq{<input type="hidden" name="cv_from" value="$cv_from">\n};
    print qq{<div class="conv-caution"><strong>The key you just decoded is already loaded.</strong> }
        . qq{You do <strong>not</strong> need to enter its passphrase again &ndash; just pick the }
        . qq{output format and set an <em>output</em> passphrase below (leave it blank for an }
        . qq{unencrypted key). To convert a <em>different</em> key instead, upload or paste it below; }
        . qq{the loaded key is kept only briefly.</div>\n};
  }
  print qq{<div class="file-row"><label for="p_sshkey_file">Key file: </label>}
      . qq{<input type="file" name="p_sshkey_file" id="p_sshkey_file">}
      . ( $loaded ? qq{ <span class="rev-detail">(a key is already loaded &ndash; choose a file only to convert a different one)</span>} : '' )
      . qq{</div>\n};
  print _upload_limit_hint();
  my $ta_ph = $loaded
      ? qq{ placeholder="A key is already loaded from your decode. Paste a key here only to convert a different one."}
      : '';
  print qq{<div class="file-row"><label for="p_sshkey_text">or paste key: </label>}
      . qq{<textarea name="p_sshkey_text" id="p_sshkey_text" class="cer-input" rows="8" }
      . qq{autocapitalize="off" autocorrect="off" spellcheck="false"$ta_ph></textarea></div>\n};
  my $inpass_hint = $loaded
      ? '(not needed for the loaded key; only for a different encrypted key you upload or paste above)'
      : '(if the input is encrypted)';
  print qq{<div class="file-row"><label for="p_sshkey_inpass">Input passphrase: </label>}
      . qq{<input type="password" name="p_sshkey_inpass" id="p_sshkey_inpass" class="pw-input" }
      . qq{autocomplete="off" maxlength="128"> <span class="rev-detail">$inpass_hint</span></div>\n};
  print qq{<div class="file-row"><label for="p_ssh_pass2">Output passphrase: </label>}
      . qq{<input type="password" name="p_ssh_pass2" id="p_ssh_pass2" class="pw-input" }
      . qq{autocomplete="off" maxlength="128"> <span class="rev-detail">(optional; blank = unencrypted output)</span></div>\n};
  print qq{<div class="file-row"><label for="p_ssh_ppkver2">Output PPK version: </label>}
      . qq{<select name="p_ssh_ppkver2" id="p_ssh_ppkver2">}
      . qq{<option value="3">3 (modern; Argon2id)</option>}
      . qq{<option value="2">2 (legacy)</option></select>$enc_note</div>\n};
  print qq{<div class="action-row">};
  print $query->submit( -name => 'p_sshkey_conv', -value => 'Convert key', -class => 'btn' );
  print qq{</div>\n};
  print $query->end_form;

  print qq{</div>\n};
}

# A small styled error page for the SSH Key-tools, with a link back to the form.
sub _sshkey_err
{
  my ( $query, $msg ) = @_;
  $msg =~ s/\s+$//;
  page_head( $query, no_store => 1 );
  print "<h1>SSH Key-tools</h1>\n";
  print qq{<div class="tool-section"><div class="cert-error">} . esc($msg) . qq{</div>\n}
      . qq{<p class="rev-detail"><a class="btn" href="} . _tool_url('sshkey')
      . qq{">Back to SSH Key-tools</a></p></div>\n};
  page_foot( $query, new_query => 1 );
}

# Process a generate or convert submission and render the results + download panel.
sub sshkey_result_page
{
  my $query = shift;
  unless ( is_https($query) && _ssh_have() )
  {
    return _sshkey_err( $query,
        $ENABLE_SSH_KEY
          ? 'SSH Key-tools require HTTPS and the CryptX modules, which are not available.'
          : 'SSH Key-tools are disabled on this server ($ENABLE_SSH_KEY is off).' );
  }

  my $is_conv = defined $query->param('p_sshkey_conv');

  my $ppkver = $is_conv ? $query->param('p_ssh_ppkver2') : $query->param('p_ssh_ppkver');
  $ppkver = ( defined $ppkver && $ppkver eq '2' ) ? 2 : 3;
  my $pass = $is_conv ? $query->param('p_ssh_pass2') : $query->param('p_ssh_pass');
  $pass = '' unless defined $pass;
  $pass = substr( $pass, 0, 128 );

  my $comment = $query->param('p_ssh_comment');
  $comment = '' unless defined $comment;
  $comment =~ s/[\x00-\x1f\x7f]+/ /g;
  $comment =~ s/^\s+|\s+$//g;
  $comment = substr( $comment, 0, 120 );

  my ( $pk, $err, @notes );
  if ( $is_conv )
  {
    my $data = '';
    my $fh = eval { $query->upload('p_sshkey_file') };
    if ($fh) { local $/; binmode $fh; my $d = <$fh>; $data = $d if defined $d; }
    unless ( length $data )
    {
      my $txt = $query->param('p_sshkey_text');
      $data = $txt if defined $txt && length $txt;
    }
    # Hand-off from "Decode key": no upload/paste, but a token carrying the
    # just-decoded (unencrypted) private key. Load it from the conv bundle.
    my $from = $query->param('cv_from');
    if ( !length $data && defined $from && $from =~ /\A[a-f0-9]{32}\z/ )
    {
      my $c = conv_bundle_load($from);
      if ( $c && defined $c->{ssh_src} && length $c->{ssh_src} )
      {
        $data = $c->{ssh_src};
        my $cn = $query->param('p_ssh_comment');
        $comment = $c->{cn} if ( !defined $cn || !length $cn ) && defined $c->{cn} && length $c->{cn};
      }
      else { return _sshkey_err( $query, 'The decoded key has expired - decode it again, then convert.' ); }
    }
    unless ( length $data ) { return _sshkey_err( $query, 'No key provided - upload a file or paste a key.' ); }
    my $inpass = $query->param('p_sshkey_inpass'); $inpass = '' unless defined $inpass;
    $inpass = substr( $inpass, 0, 128 );
    my $srccmt;
    eval { ( $pk, $srccmt ) = _ssh_load_any( $data, $inpass ); 1 } or $err = $@;
    _ssh_wipe( $inpass );        # input passphrase no longer needed
    _ssh_wipe( $data );          # uploaded/pasted key bytes (may be an unenc. private key)
    $comment = $srccmt if !length($comment) && defined $srccmt && length $srccmt;
    $comment = 'decode_cer' unless length $comment;
  }
  else
  {
    $comment = 'decode_cer' unless length $comment;
    my $type = lc( $query->param('p_ssh_type') // 'rsa' );
    $type = 'rsa' unless $type =~ /^(rsa|dsa|ecdsa|eddsa)$/;
    eval {
      if ( $type eq 'rsa' )
      {
        my $bits = $query->param('p_ssh_bits');
        $bits = 4096 unless defined $bits && $bits =~ /^(2048|3072|4096)$/;
        $pk = Crypt::PK::RSA->new; $pk->generate_key( $bits / 8, 65537 );
      }
      elsif ( $type eq 'dsa' )
      {
        # ssh-dss is standardised at 1024-bit p / 160-bit q (the only size any
        # SSH implementation ever interoperated on).
        $pk = Crypt::PK::DSA->new; $pk->generate_key( 20, 128 );
      }
      elsif ( $type eq 'ecdsa' )
      {
        my $cv = $query->param('p_ssh_curve');
        $cv = 'nistp256' unless defined $cv && $cv =~ /^nistp(256|384|521)$/;
        $pk = Crypt::PK::ECC->new; $pk->generate_key($cv);
      }
      else   # eddsa: Ed25519 (default) or Ed448
      {
        my $ed = lc( $query->param('p_ssh_eddsa') // 'ed25519' );
        if ( $ed eq 'ed448' ) { $pk = Crypt::PK::Ed448->new;   $pk->generate_key; }
        else                  { $pk = Crypt::PK::Ed25519->new; $pk->generate_key; }
      }
      1;
    } or $err = $@;
  }

  return _sshkey_err( $query, $err ) if $err;
  return _sshkey_err( $query, 'Key generation failed.' ) unless $pk;

  # Graceful degrade: a v3-ENCRYPTED request without Crypt::Argon2 -> v2.
  if ( $ppkver == 3 && length($pass) && !_ssh_have_argon2() )
  {
    $ppkver = 2;
    push @notes, 'PPK v3 encryption needs Crypt::Argon2 (not installed here); '
               . 'produced a v2-encrypted .ppk instead.';
  }

  my $out;
  eval { $out = _ssh_emit( pk => $pk, comment => $comment, pass => $pass, ppkver => $ppkver ); 1 }
    or return _sshkey_err( $query, $@ );

  # Predictable OpenSSH-style filenames from the algorithm.
  my %idn = ( 'ssh-rsa' => 'id_rsa', 'ssh-dss' => 'id_dsa',
              'ssh-ed25519' => 'id_ed25519', 'ssh-ed448' => 'id_ed448' );
  my $base = $idn{ $out->{alg} } || ( $out->{alg} =~ /ecdsa/ ? 'id_ecdsa' : 'id_key' );
  $out->{base} = $base;

  if ( $out->{priv_note} && $out->{priv_note} eq 'eddsa_no_enc' )
  {
    push @notes, 'The OpenSSH private key for an encrypted EdDSA (Ed25519 / Ed448) '
               . 'key is not offered here (CryptX cannot passphrase-encrypt it yet). '
               . 'The encrypted .ppk carries the key; or generate without a passphrase '
               . 'to get an OpenSSH private key.';
  }
  elsif ( $out->{priv_note} && $out->{priv_note} eq 'enc_failed' )
  {
    push @notes, 'Could not passphrase-encrypt the OpenSSH private key on this host; '
               . 'it is not offered. The encrypted .ppk carries the key.';
  }

  # Deprecation / interoperability notes, by algorithm (shown for both generate
  # and convert, since the key type is what matters).
  if ( $out->{alg} eq 'ssh-dss' )
  {
    push @notes, 'DSA (ssh-dss) is obsolete: OpenSSH disabled it by default in 7.0 '
               . '(2015) and removed it entirely in 10.0 (2025). It is fixed at 1024 '
               . 'bits. Use it only for legacy systems that still require ssh-dss.';
  }
  elsif ( $out->{alg} eq 'ssh-ed448' )
  {
    push @notes, 'Ed448 is a standard SSH key type (RFC 8709) supported by PuTTY / '
               . 'Pageant, but OpenSSH does not implement ssh-ed448 (as of 2026). The '
               . '.ppk works with PuTTY; the private key is provided as a PKCS#8 PEM for '
               . 'OpenSSL and other libraries that accept Ed448.';
  }

  # Stash the three files server-side; the browser gets only an opaque token.
  conv_tmp_reap();
  my $tok = conv_bundle_store( {
      ssh => { ppk => $out->{ppk}, priv => $out->{priv}, pub => $out->{pub}, base => $base },
      cn  => $comment,
  } );

  page_head( $query, no_store => 1 );
  print _tool_topnav( $query, 'sshkey' );
  print "<h1>SSH key ready</h1>\n";
  print qq{<div class="tool-section conv-section">\n};
  print qq{<div class="conv-caution">The <strong>private key</strong> files below contain your }
      . qq{key material. They are built on demand and streamed only to you over this HTTPS }
      . qq{connection (<code>Cache-Control: no-store</code>). The key is held server-side }
      . qq{<strong>only as ciphertext</strong> for about } . esc( _conv_ttl_human() )
      . qq{, then discarded.</div>\n};
  for my $n (@notes) { print qq{<p class="rev-detail">} . esc($n) . qq{</p>\n}; }

  print qq{<h2 class="tool-section-title">} . esc( $is_conv ? 'Converted key' : 'New key' )
      . qq{ &ndash; } . esc( $out->{alg} ) . qq{</h2>\n};
  print qq{<p class="rev-detail">Fingerprint: <code>} . esc( $out->{fp} ) . qq{</code></p>\n};
  print qq{<p class="rev-detail">Public key (safe to share):</p>\n};
  print qq{<pre class="ssh-pub">} . esc( $out->{pubtext} ) . qq{</pre>\n};

  unless ( defined $tok )
  {
    print qq{<div class="cert-error">Could not create a secure download session &ndash; }
        . qq{please retry.</div>\n</div>\n};
    page_foot( $query, new_query => 1 );
    return;
  }

  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_allowconv" value="1">\n};
  print qq{<input type="hidden" name="cv_token" value="$tok">\n};
  my $item = sub {
    my ( $val, $label, $desc ) = @_;
    print qq{<div class="conv-item">}
        . qq{<button type="submit" name="dl" value="$val" class="btn conv-btn">} . esc($label) . qq{</button>}
        . qq{<span class="conv-desc">$desc</span></div>\n};
  };
  my $penc = length($pass) ? ', passphrase-protected' : '';
  $item->( 'ssh_ppk', 'PuTTY .ppk', "PuTTY private key (<code>$base.ppk</code>), v$ppkver$penc" );
  if ( defined $out->{priv} )
  {
    my ( $label, $pd );
    if ( $out->{priv_fmt} eq 'pem' && !$out->{priv_enc} )
    {
      $label = 'PEM private';
      $pd = "PKCS#8 PEM private key (<code>$base</code>) &ndash; for OpenSSL / libraries "
          . "(OpenSSH has no ssh-ed448 as of 2026)";
    }
    elsif ( $out->{priv_enc} )
    {
      $label = 'OpenSSH private';
      $pd = "OpenSSH private key (<code>$base</code>), passphrase-protected (encrypted PEM)";
    }
    else
    {
      $label = 'OpenSSH private';
      $pd = "OpenSSH private key (<code>$base</code>)";
    }
    $item->( 'ssh_priv', $label, $pd );
  }
  $item->( 'ssh_pub', 'OpenSSH public', "OpenSSH public key (<code>$base.pub</code>) &ndash; for <code>authorized_keys</code>" );
  print $query->end_form;
  print qq{</div>\n};
  print ttl_countdown_html();            # server-side key bundle: show its TTL

  # Best-effort scrub of the plaintext passphrase and private-key scalars before
  # they leave scope. The at-rest copy in the conv bundle is ciphertext (0600,
  # TTL-reaped); this just shortens how long plaintext lingers in a persistent
  # (mod_perl) interpreter. It is NOT a hard guarantee - Perl may hold copies we
  # cannot reach (CGI param store, copy-on-write, realloc).
  _ssh_wipe( $pass );
  _ssh_wipe( $out->{priv} ) if defined $out->{priv};
  _ssh_wipe( $out->{ppk} );

  page_foot( $query, new_query => 1 );
}

# Process a "Decode key" submission: inspect the uploaded/pasted key and render a
# read-only metadata view (type, size, comment, fingerprints, public key), plus a
# "Convert this key" hand-off when the private half is in hand.
# Render one decoded key as a self-contained result box. $title is the green
# title-bar heading (generic "SSH key decoded"[ #N]); the key type is shown on
# the "Key type" row, not in the title, so multiple keys of differing types read
# cleanly. $idx makes the public-key element id unique for the copy button.
sub _sshkey_result_section
{
  my ( $query, $meta, $tok, $title, $idx ) = @_;
  $idx = 1 unless defined $idx && $idx;
  my $pubid = "ssh-decoded-pub-$idx";

  print qq{<div class="tool-section">\n};
  print qq{<h2 class="tool-section-title">} . esc($title) . qq{</h2>\n};
  for my $n ( @{ $meta->{notes} || [] } ) { print qq{<p class="rev-detail">} . esc($n) . qq{</p>\n}; }

  my @rows;
  my $fmt = $meta->{fmt} // 'SSH key';
  $fmt .= ' (encrypted)' if $meta->{enc};
  push @rows, [ 'Format', esc($fmt) ];
  push @rows, [ 'Key type', '<code>' . esc( $meta->{alg} ) . '</code>' ] if defined $meta->{alg};
  push @rows, [ 'Algorithm / size', esc( $meta->{size} ) ] if defined $meta->{size};
  if ( defined $meta->{alg} )
  {
    my ( $tier, $sbits, $note ) = _ssh_rate_from_meta( $meta->{alg}, $meta->{size} );
    if ( defined $tier )
    {
      my %col = ( good => 'var(--color-success)', legacy => '#9a6700', weak => 'var(--color-danger)' );
      my $txt = qq{<span style="color:$col{$tier};font-weight:600">} . esc($tier) . qq{</span>};
      $txt .= qq{ &ndash; ~${sbits}-bit security} if $sbits;
      $txt .= qq{ <span class="muted">($note)</span>} if defined $note && length $note;
      push @rows, [ 'Rating', $txt ];
    }
  }
  push @rows, [ 'Comment', defined $meta->{comment}
                ? esc( $meta->{comment} ) : '<span class="muted">(none)</span>' ];
  push @rows, [ 'Contains', $meta->{haspriv} ? 'public key + private key' : 'public key only' ];
  push @rows, [ 'Encryption',
                $meta->{enc} ? ( '<code>' . esc( $meta->{cipher} // 'yes' ) . '</code>' ) : 'none' ];
  push @rows, [ 'Key derivation', esc( $meta->{kdf} ) ] if defined $meta->{kdf};
  if ( defined $meta->{mac} )
  {
    my %mt = ( ok         => '<span style="color:var(--color-success)">OK &ndash; verified</span>',
               failed     => '<span style="color:var(--color-danger)">verification failed</span>',
               unverified => '<span class="muted">not verified (passphrase needed)</span>' );
    push @rows, [ 'Private-MAC', $mt{ $meta->{mac} } // esc( $meta->{mac} ) ];
  }
  push @rows, [ 'Fingerprint (SHA256)', '<code>' . esc( $meta->{fp256} ) . '</code>' ] if defined $meta->{fp256};
  push @rows, [ 'Fingerprint (MD5)',    '<code>' . esc( $meta->{fpmd5} ) . '</code>' ] if defined $meta->{fpmd5};

  print qq{<table class="kv"><tbody>\n};
  for my $r (@rows) { print qq{<tr><th>$r->[0]</th><td>$r->[1]</td></tr>\n}; }
  print qq{</tbody></table>\n};

  # The rating above judges the key itself. For an RSA key, add a separate,
  # informational note on the signature algorithm: the key is fine, but the
  # legacy ssh-rsa (SHA-1) signature is deprecated - modern servers sign with
  # rsa-sha2-256/512 using this same key. The key blob does not record which is
  # negotiated, so this is advisory, not a downgrade of the key's rating.
  if ( ( $meta->{alg} // '' ) eq 'ssh-rsa' )
  {
    print qq{<p class="rev-detail">&#9432; The key is RSA (fine). The legacy }
        . qq{<code>ssh-rsa</code> (SHA-1) <em>signature</em> algorithm is deprecated; }
        . qq{modern servers sign with <code>rsa-sha2-256</code>/<code>rsa-sha2-512</code> }
        . qq{using this same key.</p>\n};
  }

  if ( defined $meta->{pubtext} && length $meta->{pubtext} )
  {
    print qq{<p class="rev-detail">Public key (<code>authorized_keys</code>):</p>\n};
    print qq{<pre class="ssh-pub" id="$pubid">} . esc( $meta->{pubtext} ) . qq{</pre>\n};
  }

  # Actions: Convert this key (when the private half is in hand), Copy public key.
  print qq{<div class="action-row">};
  if ( defined $tok )
  {
    print qq{<a class="btn" href="} . _tool_url('sshkey')
        . qq{&cv_from=$tok#ssh-convert">Convert this key &rarr;</a> };
  }
  if ( defined $meta->{pubtext} && length $meta->{pubtext} )
  {
    print qq{<button type="button" class="btn ssh-copy-pub" }
        . qq{data-target="$pubid">Copy public key</button>};
  }
  print qq{</div>\n};
  print qq{</div>\n};
}

sub sshkey_decode_page
{
  my $query = shift;
  unless ( is_https($query) && _ssh_have() )
  {
    return _sshkey_err( $query,
        $ENABLE_SSH_KEY
          ? 'SSH Key-tools require HTTPS and the CryptX modules, which are not available.'
          : 'SSH Key-tools are disabled on this server ($ENABLE_SSH_KEY is off).' );
  }

  my $data = '';
  my $fh = eval { $query->upload('p_sshkey_dfile') };
  if ($fh) { local $/; binmode $fh; my $d = <$fh>; $data = $d if defined $d; }
  unless ( length $data )
  {
    my $txt = $query->param('p_sshkey_dtext');
    $data = $txt if defined $txt && length $txt;
  }
  return _sshkey_err( $query, 'No key provided - upload a file or paste a key.' ) unless length $data;

  my $pass = $query->param('p_sshkey_dpass'); $pass = '' unless defined $pass;
  $pass = substr( $pass, 0, 128 );

  # Split the input into one unit per key. Public-key material (authorized_keys
  # lines and RFC 4716 blocks) may hold several keys at once - decode them all.
  # Single-key formats (PuTTY .ppk, PEM / OpenSSH private) decode as one unit.
  my @chunks;
  if ( $data =~ /PuTTY-User-Key-File-/ || $data =~ /-----BEGIN [^\n]*PRIVATE KEY-----/ )
  {
    @chunks = ( $data );
  }
  else
  {
    my $rest = $data;
    while ( $rest =~ s/(----[ ]*BEGIN SSH2 PUBLIC KEY[ ]*----.*?----[ ]*END SSH2 PUBLIC KEY[ ]*----)//s )
    {
      push @chunks, $1;
    }
    for my $ln ( split /\r?\n/, $rest )
    {
      next if $ln =~ /^\s*$/ || $ln =~ /^\s*#/;
      push @chunks, $ln
        if $ln =~ /(?:^|\s)(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d+)\s+[A-Za-z0-9+\/]+=*/;
    }
    @chunks = ( $data ) unless @chunks;   # let _ssh_decode_meta try the whole blob
  }
  my $single = ( @chunks == 1 );

  my ( @items, @errs );
  for my $chunk ( @chunks )
  {
    my ( $meta, $err );
    eval { $meta = _ssh_decode_meta( $chunk, $pass ); 1 } or $err = $@;
    if ( $meta )
    {
      # If the private half is in hand, stash a normalized unencrypted key so the
      # Convert tool can pick it up by token (the private key never travels in the page).
      my $tok;
      if ( $meta->{pk} )
      {
        my $src = eval {
          my $e = _ssh_emit( pk => $meta->{pk}, comment => ( $meta->{comment} // 'decode_cer' ),
                             pass => '', ppkver => 3 );
          $e->{priv};
        };
        if ( defined $src && length $src )
        {
          conv_tmp_reap();
          $tok = conv_bundle_store( { ssh_src => $src, cn => ( $meta->{comment} // '' ) } );
          _ssh_wipe( $src );
        }
      }
      push @items, { meta => $meta, tok => $tok };
    }
    elsif ( $single )
    {
      _ssh_wipe( $pass ); _ssh_wipe( $data );
      return _sshkey_err( $query, $err || 'Could not decode the key.' );
    }
    else { chomp( my $e = $err // 'could not decode' ); push @errs, $e; }
  }
  _ssh_wipe( $pass );
  _ssh_wipe( $data );
  return _sshkey_err( $query, 'Could not decode any key from the input.' ) unless @items;

  page_head( $query, no_store => 1 );
  print _tool_topnav( $query, 'sshkey' );

  my $multi = ( @items > 1 );
  if ( $multi )
  {
    my $n = scalar @items;
    print qq{<p class="rev-detail">Decoded $n keys}
        . ( @errs ? ' (' . scalar(@errs) . ' input line(s) could not be decoded)' : '' )
        . qq{.</p>\n};
  }

  my $idx = 0;
  for my $it ( @items )
  {
    $idx++;
    my $title = $multi ? "SSH key decoded #$idx" : 'SSH key decoded';
    _sshkey_result_section( $query, $it->{meta}, $it->{tok}, $title, $idx );
  }

  for my $e ( @errs )
  {
    print qq{<p class="rev-detail" style="color:var(--color-danger)">&#9888; } . esc($e) . qq{</p>\n};
  }

  # One copy-public-key handler wires every "Copy public key" button on the page.
  print qq{<script nonce="$CSP_NONCE">\n};
  print <<'COPYJS';
(function(){
  var bs = document.querySelectorAll('button.ssh-copy-pub'); if (!bs.length) return;
  Array.prototype.forEach.call(bs, function(b){
    b.addEventListener('click', function(){
      var el = document.getElementById(b.getAttribute('data-target')); if (!el) return;
      var txt = el.textContent, ok = function(){ var o=b.textContent; b.textContent='Copied'; setTimeout(function(){ b.textContent=o; }, 1200); };
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(txt).then(ok, function(){}); }
      else { var r=document.createRange(); r.selectNodeContents(el); var s=window.getSelection(); s.removeAllRanges(); s.addRange(r); try { document.execCommand('copy'); ok(); } catch(e){} s.removeAllRanges(); }
    });
  });
  })();
COPYJS
  print qq{</script>\n};

  page_foot( $query, new_query => 1 );
}

# Overwrite a scalar's buffer in place with NULs (best-effort; see caller).
sub _ssh_wipe { return unless defined $_[0] && length $_[0]; substr( $_[0], 0 ) = "\0" x length $_[0]; }

sub handle_download
{
  my $query = shift;
  my $act = $query->param('dl');
  return 0 unless defined $act && length $act;

  if ( !is_https($query) || !$query->param('p_allowconv') )
  {
    # Styled page (HTTP 200, see below) rather than a text/plain 403 that Apache
    # would wrap in its own raw ErrorDocument.
    page_head( $query, no_store => 1 );
    print "<h1>Conversion unavailable</h1>\n";
    print qq{<div class="tool-section conv-section">\n}
        . qq{<div class="conv-caution">}
        . esc( 'Conversion and download are only available over HTTPS with '
             . '"Allow conversion" enabled on the input form.' )
        . qq{</div>\n}
        . qq{<p class="rev-detail">Decode the certificate again over HTTPS with }
        . qq{&ldquo;Allow conversion&rdquo; ticked to enable downloads.</p>\n}
        . qq{</div>\n};
    page_foot( $query, new_query => 1 );
    return 1;
  }

  # F-01: key material is held server-side; the form carries only a token.
  conv_tmp_reap();
  my $bundle = conv_bundle_load( scalar $query->param('cv_token') );
  unless ($bundle)
  {
    # Render a proper, styled page (HTTP 200 so Apache does not replace it with
    # its own raw ErrorDocument) instead of a bare text/plain 400. The key is
    # held server-side only briefly (TTL), so an old download link lands here.
    page_head( $query, no_store => 1 );
    print "<h1>Download session expired</h1>\n";
    print qq{<div class="tool-section conv-section">\n}
        . qq{<div class="conv-caution">}
        . esc( 'This download link has expired or is no longer valid. For '
             . 'security, a decoded private key is kept on the server only for '
             . 'a short time, after which the download session ends.' )
        . qq{</div>\n}
        . qq{<p class="rev-detail">Please decode the certificate again (with }
        . qq{&ldquo;Allow conversion&rdquo; enabled) to start a new download }
        . qq{session.</p>\n}
        . qq{</div>\n};
    page_foot( $query, new_query => 1 );
    return 1;
  }

  # SSH Key-tools downloads: the bundle carries an {ssh} sub-hash with the three
  # rendered files. Served here (HTTPS + p_allowconv already enforced above).
  if ( $act =~ /^ssh_(ppk|priv|pub)$/ )
  {
    my $s = $bundle->{ssh};
    unless ( $s && ref $s eq 'HASH' )
    {
      page_head( $query, no_store => 1 );
      print "<h1>Download session expired</h1>\n";
      print qq{<div class="tool-section conv-section"><div class="conv-caution">}
          . esc( 'This download link has expired or is no longer valid. SSH key '
               . 'material is kept on the server only for a short time.' )
          . qq{</div></div>\n};
      page_foot( $query, new_query => 1 );
      return 1;
    }
    my $base = ( defined $s->{base} && length $s->{base} ) ? $s->{base} : 'id_key';
    if ( $act eq 'ssh_ppk' ) {
      stream_download( $query, "$base.ppk", 'application/octet-stream', $s->{ppk} );
    } elsif ( $act eq 'ssh_priv' ) {
      stream_download( $query, $base, 'application/octet-stream', $s->{priv} );
    } else {
      stream_download( $query, "$base.pub", 'text/plain; charset=us-ascii', $s->{pub} );
    }
    return 1;
  }

  my $key   = defined $bundle->{key}   ? $bundle->{key}   : '';
  my $leaf  = defined $bundle->{cert}  ? $bundle->{cert}  : '';
  my $inter = defined $bundle->{inter} ? $bundle->{inter} : '';
  my $root  = defined $bundle->{root}  ? $bundle->{root}  : '';
  my $cn    = defined $bundle->{cn}    ? $bundle->{cn}    : '';
  my $base  = safe_name($cn);

  # An encrypted private-key download needs a password (the field is empty by
  # default). Rather than emit an unusable or unencrypted file, show a styled
  # banner and let the user enter one, then download again.
  if ( $act eq 'key_enc' || $act eq 'key_der_enc' )
  {
    my $pw = ( $act eq 'key_enc' )
           ? $query->param('out_keypass')
           : $query->param('out_derpass');
    unless ( defined $pw && length $pw )
    {
      page_head( $query, no_store => 1 );
      print "<h1>Password required</h1>\n";
      print qq{<div class="tool-section conv-section">\n}
          . qq{<div class="conv-caution">}
          . esc( 'Enter a password for the encrypted private key before '
               . 'downloading it. The key is encrypted with AES-256, so a '
               . 'password is required.' )
          . qq{</div>\n}
          . qq{<p class="rev-detail">Use your browser&rsquo;s Back button, type a }
          . qq{password in &ldquo;Password for the encrypted key&rdquo;, then }
          . qq{download again.</p>\n}
          . qq{</div>\n};
      page_foot( $query, new_query => 1 );
      return 1;
    }
  }

  my $pem_mime = 'application/x-pem-file';
  my ( $bytes, $err, $fname, $mime );

  if ( $act eq 'cert' )        { $bytes = $leaf; $fname = "$base.crt"; $mime = $pem_mime; }
  elsif ( $act eq 'cert_der' ) { $bytes = cert_der_from_pem($leaf); $fname = "$base.der"; $mime = 'application/pkix-cert'; }
  elsif ( $act eq 'key_der_trad' )  { $bytes = pem_body_der($key); $fname = "${base}_key_trad.der"; $mime = 'application/octet-stream'; }
  elsif ( $act eq 'key_der_pkcs8' ) { ( $bytes, $err ) = key_convert_file( [qw(pkcs8 -topk8 -nocrypt -outform DER)], $key ); $fname = "${base}_key_pkcs8.der"; $mime = 'application/octet-stream'; }
  elsif ( $act eq 'key_der_enc' )   { my ( $pa, $pwf ) = _pass_arg( scalar $query->param('out_derpass') ); ( $bytes, $err ) = key_convert_file( [ 'pkcs8', '-topk8', '-v2', 'aes-256-cbc', '-outform', 'DER', '-passout', $pa ], $key ); unlink $pwf if defined $pwf; $fname = "${base}_key_encrypted.der"; $mime = 'application/octet-stream'; }
  elsif ( $act eq 'chain_p7b' )        { ( $bytes, $err ) = chain_to_p7b_der( join( "\n", grep { length } ( $leaf, $inter ) ) ); $fname = "${base}_fullchain.p7b"; $mime = 'application/x-pkcs7-certificates'; }
  elsif ( $act eq 'chain_p7b_root' )   { $err = 'no root certificate available' unless length $root; unless ($err) { ( $bytes, $err ) = chain_to_p7b_der( join( "\n", grep { length } ( $leaf, $inter, $root ) ) ); } $fname = "${base}_fullchain_with_root.p7b"; $mime = 'application/x-pkcs7-certificates'; }
  elsif ( $act eq 'key_trad' ) { $bytes = $key;  $fname = "$base.key"; $mime = $pem_mime; }
  elsif ( $act eq 'key_pkcs8' ){ ( $bytes, $err ) = key_to_pkcs8($key);   $fname = "${base}_pkcs8.key"; $mime = $pem_mime; }
  elsif ( $act eq 'key_enc' )  { ( $bytes, $err ) = key_to_encrypted( $key, scalar $query->param('out_keypass') ); $fname = "${base}_encrypted.key"; $mime = $pem_mime; }
  elsif ( $act eq 'inter' )    { $bytes = $inter; $fname = "${base}_intermediates.pem"; $mime = $pem_mime;
                                 $err = 'no intermediate certificates' unless length $bytes; }
  elsif ( $act eq 'inter_root' ){ $err = 'no root certificate available' unless length $root;
                                  $bytes = join( "\n", grep { length } ( $inter, $root ) ) . "\n";
                                  $fname = "${base}_intermediates_with_root.pem"; $mime = $pem_mime; }
  elsif ( $act eq 'fullchain' ){ $bytes = join( "\n", grep { length } ( $leaf, $inter, $root ) ) . "\n";
                                 $fname = "${base}_fullchain.pem"; $mime = $pem_mime; }
  elsif ( $act eq 'bundle' )   { $bytes = join( "\n", grep { length } ( $key, $leaf, $inter, $root ) ) . "\n";
                                 $fname = "${base}_bundle.pem"; $mime = $pem_mime; }
  elsif ( $act eq 'pfx' )      { ( $bytes, $err ) = make_pfx( $key, $leaf, $inter, $cn, scalar $query->param('out_pfxpass'), scalar $query->param('out_pfxalias') );
                                 $fname = "$base.pfx"; $mime = 'application/x-pkcs12'; }
  elsif ( $act eq 'pfx_root' ) { $err = 'no root certificate available' unless length $root;
                                 unless ($err) { ( $bytes, $err ) = make_pfx( $key, $leaf, join( "\n", grep { length } ( $inter, $root ) ), $cn, scalar $query->param('out_pfxpass'), scalar $query->param('out_pfxalias') ); }
                                 $fname = "${base}_with_root.pfx"; $mime = 'application/x-pkcs12'; }
  elsif ( $act eq 'jks' )      { ( $bytes, $err ) = _jks_make_dispatch( $query, $key, $leaf, $inter, $cn,
                                     scalar $query->param('out_jkspass'), scalar $query->param('out_jksalias') );
                                 $fname = "$base." . _jks_fmt_ext($query); $mime = 'application/octet-stream'; }
  elsif ( $act eq 'jks_root' ) { $err = 'no root certificate available' unless length $root;
                                 unless ($err) { ( $bytes, $err ) = _jks_make_dispatch( $query, $key, $leaf, join( "\n", grep { length } ( $inter, $root ) ), $cn,
                                     scalar $query->param('out_jkspass'), scalar $query->param('out_jksalias') ); }
                                 $fname = "${base}_with_root." . _jks_fmt_ext($query); $mime = 'application/octet-stream'; }
  else { $err = 'unknown action'; }

  if ( defined $err || !defined $bytes || $bytes eq '' )
  {
    # Render a proper, styled error page (HTTP 200 so Apache does not replace
    # it with its own ErrorDocument), rather than a bare text/plain 400.
    page_head( $query, no_store => 1 );
    print "<h1>Conversion failed</h1>\n";
    print qq{<div class="tool-section conv-section">\n}
        . qq{<div class="conv-caution">}
        . esc( 'Conversion failed: ' . ( $err || 'empty output' ) )
        . qq{</div>\n}
        . qq{<p class="rev-detail">Use your browser&rsquo;s Back button to return }
        . qq{to the decoded certificate, then try the download again.</p>\n}
        . qq{</div>\n};
    page_foot( $query, new_query => 1 );
    return 1;
  }

  stream_download( $query, $fname, $mime, $bytes );
  return 1;
}

#------------------------------------------------------------------------------#
# render the conversion / download panel from normalised components            #
#   $c = { key=>traditional PEM, cert=>leaf PEM, inter=>[PEM..],               #
#          root=>PEM|undef, cn=>common name }                                  #
#------------------------------------------------------------------------------#
# Shown on the results page when a private key was decoded over HTTPS but
# "Allow conversion" was not ticked: explain how to enable downloads WITHOUT
# putting the key back into the page (re-exposing it is exactly what F-01
# avoids, so there is no retroactive "enable" button).
sub conv_disabled_notice
{
  $POST_CONTROLS_CONTENT = 1;
  return
      qq{<div class="tool-section conv-section">\n}
    . qq{<h2 class="tool-section-title">Conversion / download</h2>\n}
    . qq{<div class="conv-caution">A private key is present in this input. To }
    . qq{download it or build a PFX / JKS / PEM bundle, tick }
    . qq{<strong>&ldquo;Allow conversion&rdquo;</strong> on the input form and }
    . qq{decode again. For security the key is never written into this results }
    . qq{page, so downloads cannot be enabled afterwards without re-submitting.}
    . qq{</div>\n}
    . qq{</div>\n};
}

sub conversion_panel
{
  my ( $query, $c, $src_alias ) = @_;
  return unless is_https($query) && $query->param('p_allowconv');
  return unless defined $c->{key} && length $c->{key};   # need a private key
  $POST_CONTROLS_CONTENT = 1;                            # a panel will be emitted

  my $inter_pem = join( "\n", @{ $c->{inter} || [] } );
  my $has_root  = ( defined $c->{root} && length $c->{root} ) ? 1 : 0;

  # Sweep any crash-stranded temp files, then stash the key material SERVER-SIDE
  # and hand the browser only an opaque token. The private key never enters the
  # HTML/DOM; downloads re-fetch the bundle by token (F-01).
  conv_tmp_reap();
  my $cv_token = conv_bundle_store(
    {
      key   => $c->{key},
      cert  => $c->{cert},
      inter => $inter_pem,
      root  => $c->{root},
      cn    => $c->{cn},
    }
  );
  unless ( defined $cv_token )
  {
    print qq{<div class="tool-section">\n};
    print qq{<h2 class="tool-section-title">Conversion / download</h2>\n};
    print qq{<div class="cert-error">Conversion is temporarily unavailable }
        . qq{(could not create a secure download session). Please retry.</div>\n};
    print qq{</div>\n};
    return;
  }

  print qq{<div class="tool-section conv-section">\n};
  print qq{<h2 class="tool-section-title">Conversion / download</h2>\n};
  print qq{<div class="conv-caution">Several outputs here contain your }
      . qq{<strong>unencrypted private key</strong> &ndash; not only the PFX / JKS files, }
      . qq{but also the private-key downloads in the PEM and DER blocks. They are built on }
      . qq{demand and streamed only to you over this HTTPS connection }
      . qq{(<code>Cache-Control: no-store</code>). Any temporary server-side files are }
      . qq{private to the web-server account (mode 0600), never logged, and removed }
      . qq{automatically.</div>\n};
  print qq{<p class="rev-detail">Generated PKCS#12 files use the OpenSSL default }
      . qq{algorithms of this host.</p>\n};
  if ( $c->{from_cache} )
  {
    print qq{<p class="rev-detail">Some chain certificates were completed from the }
        . qq{local CA cache (each verified to have signed its child). Downloads below }
        . qq{include them.</p>\n};
  }
  unless ($has_root)
  {
    print qq{<div class="cert-error">No root certificate present &ndash; the chain }
        . qq{cannot be verified, so it is not possible to tell whether an }
        . qq{intermediate certificate is missing.</div>\n};
  }

  print $query->start_form( -method => 'POST' );
  print qq{<input type="hidden" name="p_allowconv" value="1">\n};
  print qq{<input type="hidden" name="cv_token" value="$cv_token">\n};
  print qq{<div class="conv-invalid" role="alert" aria-live="assertive"></div>\n};

  # one export row: [ button ] [ description ]; buttons share a width so they
  # line up vertically, with the explanation to the right.
  my $item = sub {
    my ( $val, $label, $desc ) = @_;
    print qq{<div class="conv-item">}
        . qq{<button type="submit" name="dl" value="$val" class="btn conv-btn">$label</button>}
        . qq{<span class="conv-desc">$desc</span></div>\n};
  };

  #--- PEM block ------------------------------------------------------------
  print qq{<div class="conv-block"><span class="conv-label">PEM</span>\n};
  $item->( 'cert', 'Certificate', 'End-entity certificate (<code>-----BEGIN CERTIFICATE-----</code>, <code>.crt</code>).' )
      if defined $c->{cert} && length $c->{cert};
  $item->( 'key_trad', 'Private key &ndash; traditional', 'Unencrypted PKCS#1 / SEC1 key (<code>-----BEGIN RSA/EC/DSA PRIVATE KEY-----</code>, <code>.key</code>).' );
  $item->( 'key_pkcs8', 'Private key &ndash; PKCS#8', 'Unencrypted PKCS#8 key (<code>-----BEGIN PRIVATE KEY-----</code>, <code>.key</code>).' )
      if $HAVE_OPENSSL;
  $item->( 'fullchain', 'Full chain', 'Leaf + intermediates (+ root), leaf first &ndash; for web servers (<code>.pem</code>).' );
  $item->( 'inter', 'Intermediates', 'CA certificates only, without the root (<code>.pem</code>).' )
      if length $inter_pem;
  $item->( 'inter_root', 'Intermediates + root', 'CA certificates including the root (<code>.pem</code>).' )
      if $has_root;
  $item->( 'bundle', 'Everything bundle', 'Private key + leaf + chain in one file (<code>.pem</code>).' );
  if ($HAVE_OPENSSL)
  {
    print qq{<div class="conv-item">}
        . qq{<button type="submit" name="dl" value="key_enc" class="btn conv-btn">Encrypted key</button>}
        . qq{<span class="conv-desc">Passphrase-protected PKCS#8 (<code>-----BEGIN ENCRYPTED PRIVATE KEY-----</code>, <code>.key</code>), AES-256. Passphrase: }
        . qq{<input type="password" name="out_keypass" maxlength="256" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" class="pw-input pw-sm"></span></div>\n};
  }
  print qq{</div>\n};

  #--- DER block ------------------------------------------------------------
  print qq{<div class="conv-block"><span class="conv-label">DER</span>\n};
  $item->( 'cert_der', 'Certificate', 'Binary X.509 certificate (<code>.der</code>).' )
      if defined $c->{cert} && length $c->{cert};
  $item->( 'key_der_trad', 'Private key &ndash; traditional', 'Binary PKCS#1 / SEC1 key (<code>.der</code>).' );
  $item->( 'key_der_pkcs8', 'Private key &ndash; PKCS#8', 'Binary PKCS#8 key (<code>.der</code>).' )
      if $HAVE_OPENSSL;
  $item->( 'chain_p7b', 'Full chain (PKCS#7, no root)', 'Leaf + intermediates as a binary PKCS#7 bundle (<code>.p7b</code>).' )
      if $HAVE_OPENSSL && defined $c->{cert} && length $c->{cert};
  $item->( 'chain_p7b_root', 'Full chain (PKCS#7, with root)', 'Leaf + intermediates + root as a binary PKCS#7 bundle (<code>.p7b</code>).' )
      if $HAVE_OPENSSL && defined $c->{cert} && length $c->{cert} && $has_root;
  if ($HAVE_OPENSSL)
  {
    print qq{<div class="conv-item">}
        . qq{<button type="submit" name="dl" value="key_der_enc" class="btn conv-btn">Encrypted key</button>}
        . qq{<span class="conv-desc">Passphrase-protected PKCS#8 DER, AES-256. Passphrase: }
        . qq{<input type="password" name="out_derpass" maxlength="256" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" class="pw-input pw-sm"></span></div>\n};
  }
  print qq{</div>\n};

  my $alias_def = esc( defined $c->{cn} ? $c->{cn} : '' );   # alias fields prefill with the CN

  #--- which identity is exported to a store (PKCS#12 / JKS) -----------------
  # A PKCS#12 or Java KeyStore holds exactly one identity: the decoded key, its
  # leaf certificate and the chain shown above. Name it and say so plainly, so a
  # user who imported a multi-entry keystore is not surprised the other entries
  # are not carried across.
  if ( $HAVE_OPENSSL || $HAVE_KEYTOOL || $HAVE_JKS_PERL )
  {
    my $id_cn = ( defined $c->{cn} && length $c->{cn} ) ? $c->{cn} : 'this certificate';
    print qq{<div class="conv-row conv-note"><strong>Store exports below carry one identity:</strong> }
        . esc($id_cn)
        . ( ( defined $src_alias && length $src_alias )
            ? qq{ (source alias <code>} . esc($src_alias) . qq{</code>)} : '' )
        . qq{ &ndash; this private key and its certificate chain. A PKCS#12 or Java KeyStore built here }
        . qq{contains <strong>only this one key and chain</strong>; any other entries in a source }
        . qq{keystore are not included. To keep every certificate, use the all-certificates PEM bundle }
        . qq{on the import result.</div>\n};
  }

  #--- PKCS#12 / PFX block ---------------------------------------------------
  if ($HAVE_OPENSSL)
  {
    print qq{<div class="conv-block"><span class="conv-label">PKCS#12 / PFX</span>\n};
    print qq{<div class="conv-row"><label class="checkbox-label" style="margin:0">PFX password: }
        . qq{<input type="password" name="out_pfxpass" maxlength="256" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" class="pw-input pw-sm"></label>}
        . qq{ <label class="checkbox-label" style="margin:0">Alias: }
        . qq{<input type="text" name="out_pfxalias" maxlength="255" value="$alias_def" class="pw-input pw-sm conv-alias"></label></div>\n};
    $item->( 'pfx', 'Build PFX (no root)', 'PKCS#12 with key + leaf + intermediates, without the root (<code>.pfx</code>).' );
    $item->( 'pfx_root', 'Build PFX (with root)', 'PKCS#12 including the root certificate (<code>.pfx</code>).' )
        if $has_root;
    print qq{</div>\n};
  }

  #--- Java KeyStore (JKS) block --------------------------------------------
  # The keytool builder needs openssl (PEM -> PKCS#12) and keytool
  # (PKCS#12 -> JKS); the pure-Perl builder needs only CryptX, so the block is
  # offered whenever either route is available.
  if ( ( $HAVE_OPENSSL && $HAVE_KEYTOOL ) || $HAVE_JKS_PERL )
  {
    print qq{<div class="conv-block"><span class="conv-label">Java KeyStore</span>\n};
    print qq{<div class="conv-row"><label class="checkbox-label" style="margin:0">Keystore password: }
        . qq{<input type="password" name="out_jkspass" maxlength="256" autocomplete="off" data-lpignore="true" data-1p-ignore="true" data-bwignore="true" data-form-type="other" class="pw-input pw-sm"></label>}
        . qq{ <label class="checkbox-label" style="margin:0">Alias: }
        . qq{<input type="text" name="out_jksalias" maxlength="255" value="$alias_def" class="pw-input pw-sm conv-alias"></label>}
        . qq{ <label class="checkbox-label" style="margin:0">Format: }
        . qq{<select name="out_jksfmt" class="pw-input pw-sm">}
        . qq{<option value="JKS" selected>JKS</option>}
        . qq{<option value="JCEKS">JCEKS</option></select></label></div>\n};
    print qq{<div class="conv-row">} . _jks_engine_checkbox($query) . qq{</div>\n};
    $item->( 'jks', 'Build keystore (no root)', 'Java KeyStore (<code>.jks</code>) or <code>.jceks</code> with key + leaf + intermediates. Password min. 6 chars.' );
    $item->( 'jks_root', 'Build keystore (with root)', 'Keystore including the root certificate.' )
        if $has_root;
    print qq{<div class="conv-row conv-note">Note: <code>.jks</code> and <code>.jceks</code> are the legacy }
        . qq{Sun keystore formats. On Java 8+ the <code>.p12</code> above also loads directly as a keystore }
        . qq{of type <code>PKCS12</code>.</div>\n};
    print qq{</div>\n};
  }

  print $query->end_form;
  print qq{</div>\n};
  print ttl_countdown_html();            # server-side key bundle: show its TTL
}

# gather normalised components from a decoded PFX
sub pfx_components
{
  my ( $der, $pass ) = @_;
  $pass = '' unless defined $pass;

  # Prefer the openssl binary (3.x reads modern + legacy + IBM keytool p12); the
  # XS module (system libcrypto) is the fallback. Both yield the same hashref.
  if ( $HAVE_OPENSSL )
  {
    my ( $blocks ) = _pfx_extract_cli( $der, $pass );
    if ( $blocks && @$blocks )
    {
      my $c = pem_components( $blocks, undef );
      return $c if $c;
    }
  }

  return undef unless $HAVE_PKCS12;
  # Match decode_pfx exactly: the XS parser needs octets (not UTF-8), and
  # new_from_string takes ONLY the DER - the password goes to the accessors.
  # (Passing the password to new_from_string makes the XS call croak, which is
  # why the conversion panel never appeared for a PFX.)
  utf8::downgrade( $der, 1 );
  my $p12  = eval { Crypt::OpenSSL::PKCS12->new_from_string($der) } or return undef;
  my $leaf = eval { $p12->certificate($pass) };
  my $ca   = eval { $p12->ca_certificate($pass) };
  my $key  = eval { $p12->private_key($pass) };
  return undef unless defined $key && length $key;
  my ($pk) = load_pk( $key, undef );
  my $key_trad = $pk ? key_traditional($pk) : $key;
  my ( @inter, $root );
  for my $pem ( split_pem( defined $ca ? $ca : '' ) )
  {
    my ( undef, $self ) = cert_cn_selfsigned($pem);
    if ($self) { $root = $pem; } else { push @inter, $pem; }
  }
  my ($cn) = cert_cn_selfsigned( defined $leaf ? $leaf : '' );
  return cache_complete_components( { key => $key_trad, cert => $leaf, inter => \@inter, root => $root, cn => $cn } );
}

# gather normalised components from pasted PEM blocks (+ passphrase)
sub pem_components
{
  my ( $blocks, $pass ) = @_;      # $blocks: arrayref of full PEM strings
  my ( $key_pem, @certs );
  for my $pem (@$blocks)
  {
    if    ( $pem =~ /PRIVATE KEY-----/ )            { $key_pem = $pem unless defined $key_pem; }
    elsif ( $pem =~ /BEGIN CERTIFICATE-----/ )      { push @certs, $pem; }
  }
  return undef unless defined $key_pem;
  my ($pk) = load_pk( $key_pem, $pass );
  return undef unless $pk;
  my $key_trad = key_traditional($pk);
  my $key_fp   = key_pem_spki_sha256($key_trad);
  my ( $leaf, @rest );
  for my $pem (@certs)
  {
    my $fp = cert_spki_sha256($pem);
    if ( !defined $leaf && defined $key_fp && defined $fp && $fp eq $key_fp )
    { $leaf = $pem; } else { push @rest, $pem; }
  }
  return undef unless defined $leaf;           # need the cert that matches the key
  my ( @inter, $root );
  for my $pem (@rest)
  {
    my ( undef, $self ) = cert_cn_selfsigned($pem);
    if ($self) { $root = $pem; } else { push @inter, $pem; }
  }
  my ($cn) = cert_cn_selfsigned($leaf);
  return cache_complete_components( { key => $key_trad, cert => $leaf, inter => \@inter, root => $root, cn => $cn } );
}

#------------------------------------------------------------------------------#
# CA-certificate cache: harvest uploaded CAs and complete broken chains.       #
#   A cached CA is only ever added to a chain when it is verified to have      #
#   signed the child certificate (CryptX). Signature-verified completion       #
#   is NOT a trust validation - it only fills gaps.                            #
#------------------------------------------------------------------------------#
our @CA_CACHE_CERTS;
our $CA_CACHE_LOADED = 0;

# certificate signature OID (hex of the OID value octets) -> [ key type, hash ]
our %SIGALG = (
  '2A864886F70D010105' => [ 'RSA', 'SHA1'   ],
  '2A864886F70D01010B' => [ 'RSA', 'SHA256' ],
  '2A864886F70D01010C' => [ 'RSA', 'SHA384' ],
  '2A864886F70D01010D' => [ 'RSA', 'SHA512' ],
  '2A8648CE3D040301'   => [ 'ECC', 'SHA1'   ],
  '2A8648CE3D040302'   => [ 'ECC', 'SHA256' ],
  '2A8648CE3D040303'   => [ 'ECC', 'SHA384' ],
  '2A8648CE3D040304'   => [ 'ECC', 'SHA512' ],
);

sub ca_enabled { return ( length $CA_CACHE && $HAVE_PK ) ? 1 : 0; }

sub cert_pem_from_der
{
  my $der = shift;
  return "-----BEGIN CERTIFICATE-----\n" . MIME::Base64::encode_base64($der)
       . "-----END CERTIFICATE-----\n";
}
sub cert_der_from_pem
{
  my $pem = shift;
  my ($b) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s;
  return undef unless $b;
  return MIME::Base64::decode_base64($b);
}
# DER bytes of any single PEM block (used for the traditional key -> DER)
sub pem_body_der
{
  my $pem = shift;
  my ($b) = $pem =~ /-----BEGIN [^-]+-----(.*?)-----END/s;
  return undef unless defined $b;
  return MIME::Base64::decode_base64($b);
}
sub _fp { require Digest::SHA; return Digest::SHA::sha256_hex( $_[0] ); }

sub _self_signed
{
  my $d = shift;
  my $s = $d->Subject; my $i = $d->Issuer;
  my $sdn = ( $s && @$s ) ? join( ',', @$s ) : '';
  my $idn = ( $i && @$i ) ? join( ',', @$i ) : '';
  return ( length $sdn && $sdn eq $idn ) ? 1 : 0;
}

# split a certificate DER into (tbsCertificate DER, sigAlg OID hex, signature)
sub cert_sig_parts
{
  my $d = shift;
  my ( $t, $hl ) = _tlv( $d, 0 );                 return unless $t == 0x30;
  my $o = $hl;
  my ( $t1, $h1, $l1, $v1 ) = _tlv( $d, $o );     return unless $t1 == 0x30;  # tbsCertificate
  my $tbs = substr( $d, $o, $v1 );
  my $p = $o + $v1;
  my ( $t2, $h2, $l2, $v2 ) = _tlv( $d, $p );     return unless $t2 == 0x30;  # sigAlg
  my ( $ot, $oh, $ol )      = _tlv( $d, $p + $h2 );return unless $ot == 0x06;  # OID
  my $oid = uc unpack( 'H*', substr( $d, $p + $h2 + $oh, $ol ) );
  $p += $v2;
  my ( $t3, $h3, $l3 ) = _tlv( $d, $p );          return unless $t3 == 0x03;  # BIT STRING
  my $sig = substr( $d, $p + $h3 + 1, $l3 - 1 );  # drop the "unused bits" byte
  return ( $tbs, $oid, $sig );
}

# CryptX public key + type ('RSA'|'ECC') from a certificate DER
# Import the SPKI as a PEM "PUBLIC KEY" block: older CryptX releases do not
# reliably auto-detect a raw DER SubjectPublicKeyInfo, but handle PEM robustly.
sub cert_pubkey
{
  my $der = shift;
  return ( undef, undef ) unless $HAVE_PK;
  my $spki = _spki_from_cert_der($der);
  return ( undef, undef ) unless defined $spki;
  my $pem = "-----BEGIN PUBLIC KEY-----\n"
          . MIME::Base64::encode_base64($spki)
          . "-----END PUBLIC KEY-----\n";
  for my $cls (qw(Crypt::PK::RSA Crypt::PK::ECC))
  {
    my $pk = eval { $cls->new( \$pem ) };
    return ( $pk, ( $cls =~ /RSA/ ? 'RSA' : 'ECC' ) ) if $pk;
  }
  return ( undef, undef );
}

# verified: did $issuer_der sign $child_der?
# Try the pure-Perl CryptX path first; if it cannot confirm, fall back to an
# openssl signature check (robust across CryptX versions / key encodings).
our %CERT_SIGNED_MEMO;      # (child_fp:issuer_fp) -> 0|1, reset per request (L2/F4)
sub cert_signed_by
{
  my ( $child_der, $issuer_der ) = @_;
  # F4: memoise per (child, issuer) fingerprint. The trust walk and issuer
  # search re-check the same pairs repeatedly, and each miss used to fork
  # openssl twice - the audit timed one case at ~6 minutes.
  my $mk = _fp($child_der) . ':' . _fp($issuer_der);
  return $CERT_SIGNED_MEMO{$mk} if exists $CERT_SIGNED_MEMO{$mk};

  my ( $tbs, $oid, $sig ) = cert_sig_parts($child_der);
  return $CERT_SIGNED_MEMO{$mk} = 0 unless defined $sig;
  my $alg = $SIGALG{$oid};
  return $CERT_SIGNED_MEMO{$mk} = 0 unless $alg;     # unknown algorithm -> do not trust
  my ( $type, $hash ) = @$alg;

  if ($HAVE_PK)
  {
    my ( $pk, $pktype ) = cert_pubkey($issuer_der);
    if ($pk)
    {
      # F4: the signature's key type ($type is RSA or ECC, from the signature
      # OID) must match the issuer key we loaded (cert_pubkey returns RSA or ECC
      # from the same vocabulary). A mismatch means the issuer's key cannot have
      # produced this signature, so it is DEFINITIVELY not the signer - return 0
      # without forking openssl. (The audit timed a 64-cert RSA-key/ECDSA-sig
      # input at 2m30s spent entirely in openssl forks on this path.)
      return $CERT_SIGNED_MEMO{$mk} = 0 unless $pktype eq $type;

      # X.509 RSA signatures are PKCS#1 v1.5; pass the padding EXPLICITLY.
      # CryptX's verify_message default is not reliably v1.5 across versions
      # (CryptX 0.091 rejects a valid signature unless 'v1.5' is given), so a
      # 3-argument call silently fails.  ECDSA takes no padding argument.
      my $ok = eval {
          $type eq 'RSA'
              ? $pk->verify_message( $sig, $tbs, $hash, 'v1.5' )
              : $pk->verify_message( $sig, $tbs, $hash );
      };
      # If CryptX ran without throwing, its answer is definitive - cache it and
      # do NOT fall through to the openssl fork. Only an exception (version
      # quirk) warrants the fallback.
      return $CERT_SIGNED_MEMO{$mk} = ( $ok ? 1 : 0 ) unless $@;
    }
    # $pk could not be loaded, or CryptX threw: fall through to openssl below.
  }

  # fallback: openssl dgst -verify against the issuer's public key. Reached only
  # when CryptX is absent, the issuer key would not load, or CryptX threw on a
  # type-matched pair - never merely because the key type differed.
  return $CERT_SIGNED_MEMO{$mk} =
      cert_signed_by_openssl( $child_der, $issuer_der, $tbs, $sig, $hash );
}

# openssl signature-verification fallback.  Writes the issuer public key (PEM),
# the tbsCertificate bytes and the signature to short-lived 0600 temp files and
# runs `openssl dgst -<hash> -verify pub -signature sig tbs`.  No key material.
sub cert_signed_by_openssl
{
  my ( $child_der, $issuer_der, $tbs, $sig, $hash ) = @_;
  return 0 unless $HAVE_OPENSSL;
  require File::Temp;
  require Fcntl;

  # issuer public key as PEM (via openssl, no temp file needed for this step)
  my ( $pub, $perr, $prc ) =
      openssl_capture( [qw(x509 -pubkey -noout)], cert_pem_from_der($issuer_der) );
  return 0 unless $prc == 0 && $pub =~ /PUBLIC KEY/;

  my $dir = conv_tmp_dir();      # S7: owner/mode-checked, safe fallback
  my @tmp;
  my $ok = 0;
  my $write = sub {
    my ( $suf, $data ) = @_;
    my ( $fh, $pn ) = File::Temp::tempfile(
        "decsig_XXXXXX", DIR => $dir, SUFFIX => $suf, UNLINK => 0 );
    binmode $fh; print $fh $data; close $fh;
    chmod 0600, $pn;
    push @tmp, $pn;
    return $pn;
  };
  eval {
    my $pubf = $write->( '.pem', $pub );
    my $tbsf = $write->( '.bin', $tbs );
    my $sigf = $write->( '.sig', $sig );
    my $dg = lc $hash;                             # sha1 / sha256 / sha384 / sha512
    my ( $out, $err, $rc ) =
        openssl_capture( [ 'dgst', "-$dg", '-verify', $pubf, '-signature', $sigf, $tbsf ] );
    $ok = 1 if $rc == 0 && $out =~ /Verified\s+OK/i;
  };
  unlink @tmp if @tmp;
  return $ok;
}

# Put BasicConstraints display components into a stable, canonical order (the
# DER/RFC 5280 SEQUENCE order: cA, then pathLenConstraint, then anything else).
# Crypt::X509 yields them in hash-key order, which Perl randomises per hash
# instance, so without this the same certificate can render the two fields in
# either order. Stable sort, so same-rank items keep their incoming order.
sub _bc_canonical_order
{
  return map  { $_->[1] }
         sort { $a->[0] <=> $b->[0] }
         map  { [ ( /^\s*cA\b/i ? 0 : /pathlen/i ? 1 : 2 ), $_ ] } @_;
}

# Reliable CA detection from the basicConstraints cA BOOLEAN in the DER. This is
# the authoritative CA marker per RFC 5280 and is present even when KeyUsage is
# absent (many enterprise roots, e.g. "... Root CA", carry CA:TRUE but no
# KeyUsage). Reading the actual cA boolean also avoids the Crypt::X509
# BasicConstraints accessor, which reports truthy even for CA:FALSE leaves.
sub _bc_is_ca
{
  my $der  = shift;
  my $exts = _extensions_der($der);
  return 0 unless defined $exts;
  my $oid = pack( 'H*', '0603551D13' );                # OID 2.5.29.19 basicConstraints
  my ( $p, $elen, $extn ) = ( 0, length $exts, undef );
  while ( $p < $elen )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }  # skip critical
      if ( $ct == 0x04 ) { $extn = substr( $exts, $q + $ch, $cl ); last; }
    }
    $p += $tot;
  }
  return 0 unless defined $extn;
  # extnValue content is SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLen INTEGER OPT }
  my ( $st, $sh, $sl ) = _tlv( $extn, 0 );
  return 0 unless $st == 0x30 && $sl > 0;              # empty SEQUENCE -> cA FALSE
  my ( $bt, $bh, $bl ) = _tlv( $extn, $sh );
  return 0 unless $bt == 0x01 && $bl >= 1;             # first element is the cA BOOLEAN
  return ( ord( substr( $extn, $sh + $bh, 1 ) ) != 0 ) ? 1 : 0;   # cA TRUE?
}

sub cert_is_ca
{
  my $der = shift;
  # S5: a certificate is a CA only when basicConstraints asserts cA:TRUE
  # (RFC 5280 4.2.1.9). KeyUsage keyCertSign WITHOUT cA:TRUE is a mis-issued
  # certificate, not a CA - OpenSSL rejects such a chain ("invalid CA
  # certificate"), and so do we: it is never accepted as an issuer, harvested
  # into the CA cache, or labelled an intermediate on the strength of KeyUsage.
  return _bc_is_ca($der) ? 1 : 0;
}

# Fingerprints of the certificates in the primed trust-store bundles. Those
# <sha256>.pem cache entries were deliberately seeded by prime_trust.pl and must
# NOT count against the harvest flood-cap below (the cap bounds CAs harvested
# from web uploads, so a primed cache can never starve a legitimate harvest -
# e.g. an internal root). Cache filenames are the lower-case SHA-256, so the
# exemption is a filename-vs-fingerprint compare, no file reads. Loaded once per
# process; a cap heuristic only (trust is decided separately against the bundles).
our %CA_BUNDLE_FP;
our $CA_BUNDLE_FP_LOADED = 0;
sub ca_bundle_fps
{
  return \%CA_BUNDLE_FP if $CA_BUNDLE_FP_LOADED;
  $CA_BUNDLE_FP_LOADED = 1;
  %CA_BUNDLE_FP = ();                      # rebuild fresh (bundles may have been re-primed)
  for my $st ( trust_stores() )
  {
    $CA_BUNDLE_FP{ lc _fp($_) } = 1 for @{ trust_store_ders( $st->{path} ) };
  }
  return \%CA_BUNDLE_FP;
}

# store a CA certificate in the cache (deduplicated by SHA-256 fingerprint)
sub ca_cache_harvest
{
  my $der = shift;
  # F6: only a same-origin POST may write the shared CA cache. This stops a
  # cross-origin page (CSRF) or a GET link from poisoning or flooding it; the
  # certificate still decodes and renders, only the persistent write is skipped.
  return unless $REQ_WRITE_OK;
  return unless ca_enabled() && defined $der && length $der;
  return unless cert_is_ca($der);
  eval {
    unless ( -d $CA_CACHE )
    {
      require File::Path;
      File::Path::make_path( $CA_CACHE, { mode => 0700 } );   # dir needs the x bit
    }
    my $f = "$CA_CACHE/" . _fp($der) . '.pem';
    unless ( -e $f )
    {
      # Cap the number of HARVESTED CA files so the cache cannot be flooded with
      # unique self-signed CAs from web uploads. Trust is always bounded to the
      # trust stores, so a full cache only loses the auto-complete convenience,
      # never trust. The primed trust-store roots are exempt (ca_bundle_fps), so
      # seeding all four stores never starves a real harvest. Count once, only
      # when actually about to add a new entry.
      if ( $CA_CACHE_MAX > 0 && opendir my $dh, $CA_CACHE )
      {
        my $fps = ca_bundle_fps();
        my $n = 0;
        while ( defined( my $e = readdir $dh ) )
        {
          next unless $e =~ /\.pem$/;
          next if $e =~ /_trust\.pem$/;                 # a trust bundle, not a cache entry
          ( my $stem = $e ) =~ s/\.pem$//;
          next if $fps->{ lc $stem };                   # a primed trust-store root -> exempt
          $n++;
        }
        closedir $dh;
        return if $n >= $CA_CACHE_MAX;                  # harvest cap reached -> do not persist more
      }
      require Fcntl;
      my $tmp = "$f.$$.tmp";
      # O_EXCL: create a fresh file, never follow a pre-existing symlink at the
      # temp path; 0600; written then atomically renamed into place.
      if ( sysopen my $fh, $tmp,
           Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL(), 0600 )
      {
        print $fh cert_pem_from_der($der);
        if ( close $fh ) { rename $tmp, $f or unlink $tmp; }
        else             { unlink $tmp; }             # short write -> discard
      }
    }
  };
}

# lazily load the cached CA certificates (once per request)
sub ca_cache_list
{
  return \@CA_CACHE_CERTS if $CA_CACHE_LOADED;
  $CA_CACHE_LOADED = 1;
  @CA_CACHE_CERTS = ();
  return \@CA_CACHE_CERTS unless ca_enabled() && -d $CA_CACHE;
  if ( opendir my $dh, $CA_CACHE )
  {
    for my $e ( sort readdir $dh )
    {
      next unless $e =~ /\.pem$/;
      next if $e =~ /_trust\.pem$/;                 # a trust bundle (multi-cert), not a cache entry
      open my $fh, '<', "$CA_CACHE/$e" or next;
      local $/; my $pem = <$fh>; close $fh;
      my $der = cert_der_from_pem($pem) or next;
      my $d = eval { Crypt::X509->new( cert => $der ) };
      next if !$d || $d->error;
      # Keep cached certificates only until they expire: an expired CA cannot
      # usefully complete a chain, so drop the file and skip it.
      my $na = eval { $d->not_after };
      if ( defined $na && $na =~ /^\d+$/ && time > $na )
      {
        unlink "$CA_CACHE/$e";
        next;
      }
      my $s   = $d->Subject;
      my $ski = $d->subject_keyidentifier;
      push @CA_CACHE_CERTS, {
          der     => $der,
          subject => ( $s && @$s ) ? join( ',', @$s ) : '',
          ski     => ( defined $ski ? uc unpack( 'H*', $ski ) : '' ),
      };
    }
    closedir $dh;
  }
  return \@CA_CACHE_CERTS;
}

# find the verified issuer DER of $child_der among @$known, then the cache
# Return ALL certificates in the pool that cryptographically signed the child,
# in pool order. (More than one is the cross-signing case: a self-signed root
# and one or more cross-signed siblings share the same issuing key.)
sub find_issuer_candidates
{
  my ( $child_der, $known ) = @_;
  my $d = eval { Crypt::X509->new( cert => $child_der ) };
  return () if !$d || $d->error;
  return () if _self_signed($d);                   # a root needs no issuer
  my $iss = $d->Issuer;
  my $idn = ( $iss && @$iss ) ? join( ',', @$iss ) : '';
  my $aki = $d->key_identifier;
  my $akihex = defined $aki ? uc unpack( 'H*', $aki ) : '';
  my $child_fp = _fp($child_der);

  my @pool = map { { der => $_ } } @$known;
  push @pool, @{ ca_cache_list() };
  push @pool, map { { der => $_ } } @{ customer_trust_ders() };   # admin-curated roots
  my @matched;                                      # all candidates that sign the child
  for my $cand (@pool)
  {
    next if _fp( $cand->{der} ) eq $child_fp;
    my $csub = $cand->{subject};
    my $cski = $cand->{ski};
    if ( !defined $csub || !defined $cski )
    {
      my $cd = eval { Crypt::X509->new( cert => $cand->{der} ) };
      next if !$cd || $cd->error;
      my $s = $cd->Subject; $csub = ( $s && @$s ) ? join( ',', @$s ) : '';
      my $k = $cd->subject_keyidentifier; $cski = defined $k ? uc unpack( 'H*', $k ) : '';
    }
    my $match = ( length $akihex && length $cski && $akihex eq $cski )
             || ( length $idn && length $csub && $idn eq $csub );
    next unless $match;
    next unless cert_is_ca( $cand->{der} );                   # F2: issuer must be a CA
    next unless cert_signed_by( $child_der, $cand->{der} );   # cryptographic proof
    push @matched, $cand->{der};
  }
  return @matched;
}

# Single best issuer for chain/diagram building (no trust store in play): prefer
# a self-signed root so the chain terminates at an anchor rather than detouring
# up a legacy cross-sign.
sub find_issuer_der
{
  my ( $child_der, $known ) = @_;
  my @matched = find_issuer_candidates( $child_der, $known );
  return undef unless @matched;
  for my $m (@matched)
  {
    my $d = eval { Crypt::X509->new( cert => $m ) };
    return $m if $d && !$d->error && _self_signed($d);
  }
  # S6: when more than one certificate signs the child (e.g. the genuine issuer
  # and a cross-signed look-alike with the same subject+key issued by an
  # unrelated root), prefer the one whose own chain reaches a trust anchor, so
  # the displayed chain follows the path that actually validates. This is a
  # display heuristic only; the authoritative trust decision stays with
  # _trust_climb's full backtracking.
  if ( @matched > 1 )
  {
    for my $m (@matched) { return $m if _issuer_reaches_anchor( $m, $known ); }
  }
  return $matched[0];
}

# S6: bounded upward walk - does following this certificate's issuers reach a
# trust-store anchor? First-issuer at each hop; loop-guarded and depth-capped.
# Used only to order display candidates, never to decide trust.
sub _issuer_reaches_anchor
{
  my ( $der, $known ) = @_;
  my $anchors = ca_bundle_fps();                    # all trust-store fingerprints
  my %seen;
  my $cur = $der;
  for ( 1 .. 12 )
  {
    return 1 if $anchors->{ lc _fp($cur) };
    last if $seen{ _fp($cur) }++;
    my $d = eval { Crypt::X509->new( cert => $cur ) };
    return 0 if !$d || $d->error;
    last if _self_signed($d);                        # self-signed non-anchor: dead end
    my @cand = find_issuer_candidates( $cur, $known );
    return 0 unless @cand;
    for my $c (@cand) { return 1 if $anchors->{ lc _fp($c) }; }
    $cur = $cand[0];
  }
  return 0;
}

# walk from the leaf up, returning (\@ordered_ca_ders, \@is_from_cache)
sub resolve_chain
{
  my ( $leaf_der, $known ) = @_;
  return ( [], [] ) unless ca_enabled();
  my %known_fp = map { _fp($_) => 1 } @$known;
  my ( @chain, @fromcache, %seen );
  my $cur = $leaf_der;
  while (1)
  {
    my $iss = find_issuer_der( $cur, $known );
    last unless defined $iss;
    my $fp = _fp($iss);
    last if $seen{$fp}++;                           # loop guard
    push @chain, $iss;
    push @fromcache, ( $known_fp{$fp} ? 0 : 1 );
    my $d = eval { Crypt::X509->new( cert => $iss ) };
    last if !$d || _self_signed($d);                # reached a root
    $cur = $iss;
  }
  return ( \@chain, \@fromcache );
}

# Parse the bytes returned from a caIssuers URL into a list of certificate DERs.
# The object is usually a single DER certificate or a PKCS#7 ('.p7c') bundle;
# normalize_blob() turns either (and PEM) into certificate PEM, from which the
# DERs are extracted. Returns () on anything unparseable.
sub _aia_parse_certs
{
  my $raw = shift;
  return () unless defined $raw && length $raw;
  my $pem = normalize_blob($raw);
  return () unless defined $pem && length $pem;
  my @ders;
  while ( $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----/sg )
  {
    ( my $b64 = $1 ) =~ s/\s+//g;
    my $d = MIME::Base64::decode($b64);
    push @ders, $d if defined $d && length $d;
  }
  return @ders;
}

# Fetch one caIssuers URL (http/https) and return its certificate DER(s), or ().
# Reuses the CRL/OCSP network path: SSRF vetting + proxy routing + the CRL
# timeout and size cap. Redirects are followed manually and re-validated.
sub _aia_fetch_one
{
  my ( $url, $no_proxy ) = @_;
  return () unless defined $url && $url =~ m{^https?://};
  return () unless eval { require LWP::UserAgent; 1 };
  my $ua = LWP::UserAgent->new( timeout => $CRL_TIMEOUT, agent => 'decode_cer-aia/1.0' );
  $ua->max_size($CRL_MAX);
  $ua->max_redirect(0);
  # follow the config route (AIA runs auto, $no_proxy is 0) with a connection-
  # failure fallback to the other route, so a split-horizon issuer URL still resolves
  my ( $res, $ssrf_err ) =
      safe_lwp_get_routed( $ua, $url, undef, _url_host($url), $no_proxy, 0 );   # pin IP on direct
  return () unless $res && $res->is_success;
  return () if $res->header('Client-Aborted');
  my ( $body, $enc_err ) = _raw_http_body($res);
  return () if $enc_err;                 # transfer-encoded -> never inflate
  return () unless defined $body && length $body;
  return () if length($body) > $CRL_MAX;
  return _aia_parse_certs($body);
}

# AIA chasing: walk from $leaf_der toward a root and, wherever the issuer is not
# already available (served or in the CA cache), fetch it from the current
# certificate's caIssuers URL, harvest it into the CA cache, and record it as
# AIA-fetched (%AIA_FETCHED) so the chain view can mark its provenance. The
# subsequent complete_meta_with_cache() then resolves the now-cached issuers.
# Bounded by a hop cap and a loop guard; a no-op unless the feature is enabled.
sub aia_fetch_chain
{
  my ( $leaf_der, $known, $no_proxy ) = @_;
  return unless $ENABLE_AIA_FETCH && ca_enabled();
  return unless eval { require LWP::UserAgent; 1 };
  $known ||= [];
  my %seen;
  my $cur = $leaf_der;                              # (a hash in a list assignment
                                                    #  slurps the rest, so keep these
                                                    #  two declarations separate)
  for ( 1 .. 10 )                                   # hop cap (defends AIA loops)
  {
    last if _req_over_budget();                      # S4: request wall-clock budget
    my $d = eval { Crypt::X509->new( cert => $cur ) };
    last if !$d || $d->error || _self_signed($d);   # reached a root
    last if $seen{ _fp($cur) }++;
    my $iss = find_issuer_der( $cur, $known );
    if ( !defined $iss )
    {
      my ( undef, $ca ) = _aia_urls($cur);
      # S4: try at most $AIA_MAX_URLS caIssuers URLs for this certificate, and
      # never exceed $AIA_MAX_FETCHES outbound AIA fetches across the request,
      # so a certificate advertising many slow URLs cannot pin a worker.
      my $max_urls    = ( $AIA_MAX_URLS    && $AIA_MAX_URLS    > 0 ) ? $AIA_MAX_URLS    : 3;
      my $max_fetches = ( $AIA_MAX_FETCHES && $AIA_MAX_FETCHES > 0 ) ? $AIA_MAX_FETCHES : 10;
      my @urls = @{ $ca || [] };
      @urls = @urls[ 0 .. $max_urls - 1 ] if @urls > $max_urls;
      my @fetched;
      for my $url (@urls)
      {
        last if _req_over_budget();
        last if $AIA_FETCH_COUNT >= $max_fetches;
        $AIA_FETCH_COUNT++;
        @fetched = _aia_fetch_one( $url, $no_proxy );
        last if @fetched;
      }
      last unless @fetched;                          # issuer could not be fetched
      for my $c (@fetched)
      {
        ca_cache_harvest($c);                        # make it available to chain building
        $AIA_FETCHED{ _fp($c) } = 1;                 # mark provenance
        push @$known, $c;
      }
      $iss = find_issuer_der( $cur, $known );
      last unless defined $iss;
    }
    $cur = $iss;
  }
}

# Opt-in pre-pass for both chain-completion paths: AIA-chase each served leaf so
# the issuing CA certificates are harvested into the cache before the cache-based
# resolution runs. A no-op unless the feature is enabled and requested this
# request. Routing follows PROXY/LOCAL_NETWORK (no per-target proxy override).
sub aia_complete_into_cache
{
  my $leaves = shift;
  return unless $ENABLE_AIA_FETCH && $AIA_WANTED && ca_enabled();
  my @served = grep { defined } @$leaves;
  for my $d (@served) { aia_fetch_chain( $d, [@served], 0 ); }
}

# extend chain metadata with cache-completed CA certificates (for the diagram)
sub complete_meta_with_cache
{
  my $metas = shift;
  return $metas unless ca_enabled();
  my @known = grep { defined } map { $_->{der} } @$metas;
  my %have  = map { _fp($_) => 1 } @known;
  my $maxidx = 0;
  $_->{idx} && $_->{idx} > $maxidx and $maxidx = $_->{idx} for @$metas;
  my @add;
  # Same gap-filling backfill the live-fetch path uses (cache_completion_ders):
  # fill only issuers that were not provided, climbing to a single anchor. No
  # per-CA special-casing, and no alternate trust anchor is surfaced from the
  # cache for an issuer that was already delivered - the diagram shows an
  # alternate / cross-signed path only when it was actually in the input.
  for my $cp ( cache_completion_ders( \@known ) )
  {
    my ( $der, $fc, $aia ) = @$cp;
    my $fp = _fp($der);
    next if $have{$fp}++;
    my $d = eval { Crypt::X509->new( cert => $der ) };
    next if !$d || $d->error;
    my $s = $d->Subject; my $iss = $d->Issuer;
    push @add, {
        idx        => ++$maxidx,
        cn         => $d->subject_cn,
        subject    => ( $s   && @$s   ) ? join( ',', @$s   ) : '',
        issuer     => ( $iss && @$iss ) ? join( ',', @$iss ) : '',
        issuer_cn  => $d->issuer_cn,
        selfsigned => _self_signed($d),
        is_ca      => ( cert_is_ca($der) ? 1 : 0 ),
        der        => $der,
        from_cache => ( $fc  ? 1 : 0 ),
        from_aia   => ( $aia ? 1 : 0 ),
    };
  }
  return [ @$metas, @add ];
}

# Given a list of certificate DERs, return the EXTRA CA DERs from the cache that
# complete their chains, each as [ der, 1 ] (1 = came from cache).  The input
# DERs themselves are not returned.  Used to decode certificates in chain order.
sub cache_completion_ders
{
  my $known = shift;                               # arrayref of DER
  my @add;
  return @add unless ca_enabled();
  aia_complete_into_cache($known);                 # opt-in AIA chasing (harvests first)
  my %have = map { _fp($_) => 1 } @$known;
  my @pool = @$known;

  # Subjects (normalised DN) already present in the served set. This is how we
  # distinguish a genuine GAP (an issuer nobody served) from an issuer that was
  # served - we fill only the former. We must never pull an alternate trust
  # anchor the cache happens to hold for an issuer that was already delivered:
  # e.g. when a leaf's intermediate is served and its issuer is the cross-signed
  # form of a CA, we do not surface that CA's self-signed twin from cache just
  # because find_issuer_der() prefers self-signed roots. Cache fills gaps toward
  # one anchor; it does not invent parallel paths. (No per-CA special-casing.)
  my %have_subj;
  for my $d (@$known)
  {
    my $x = eval { Crypt::X509->new( cert => $d ) };
    next unless $x && !$x->error;
    my $s  = $x->Subject;
    my $sk = _dnkey( ( $s && @$s ) ? join( ',', @$s ) : '' );
    $have_subj{$sk} = 1 if length $sk;
  }

  # Walk upward from each served certificate, but stop at the first issuer that
  # is already present (gap filled) or at a self-signed anchor. Only issuers
  # that are genuinely missing get pulled from the cache / AIA harvest.
  for my $der (@$known)
  {
    my $cur = $der;
    my %seen_fp;                                   # loop guard for this walk
    while ( defined $cur && !$seen_fp{ _fp($cur) }++ )
    {
      my $cx = eval { Crypt::X509->new( cert => $cur ) };
      last if !$cx || $cx->error;
      last if _self_signed($cx);                   # reached an anchor
      my $is = $cx->Issuer;
      my $ik = _dnkey( ( $is && @$is ) ? join( ',', @$is ) : '' );
      last unless length $ik;
      last if $have_subj{$ik};                     # issuer already served -> gap filled
      my $iss = find_issuer_der( $cur, \@pool );   # signature-verified best issuer
      last unless defined $iss;                    # issuer not in cache either
      my $fp = _fp($iss);
      last if $have{$fp}++;                         # already known / added (loop guard)
      push @add, [ $iss, 1, ( $AIA_FETCHED{$fp} ? 1 : 0 ) ];   # 1 = came from cache
      push @pool, $iss;
      my $ix = eval { Crypt::X509->new( cert => $iss ) };
      if ( $ix && !$ix->error )
      {
        my $s  = $ix->Subject;
        my $sk = _dnkey( ( $s && @$s ) ? join( ',', @$s ) : '' );
        $have_subj{$sk} = 1 if length $sk;
      }
      $cur = $iss;
    }
  }
  return @add;
}

# Order [ der, cached ] pairs as a chain: leaf -> intermediate(s) -> root.
# Certificates that are not part of any chain keep their original relative
# order and follow the chain(s).  Matching uses the normalised DN key so
# different DN-string formats still link.
sub order_cert_pairs
{
  my $pairs = shift;                               # arrayref of [ der, cached ]
  my @info;
  for my $p (@$pairs)
  {
    my $d = eval { Crypt::X509->new( cert => $p->[0] ) };
    my ( $sk, $ik, $ss ) = ( '', '', 0 );
    if ( $d && !$d->error )
    {
      my $s = $d->Subject; my $i = $d->Issuer;
      $sk = _dnkey( ( $s && @$s ) ? join( ',', @$s ) : '' );
      $ik = _dnkey( ( $i && @$i ) ? join( ',', @$i ) : '' );
      $ss = _self_signed($d) ? 1 : 0;
    }
    push @info, { der => $p->[0], cached => $p->[1],
                  subj => $sk, iss => $ik, self => $ss, fp => _fp( $p->[0] ) };
  }
  my %bysubj;
  for my $x (@info) { $bysubj{ $x->{subj} } //= $x if length $x->{subj}; }
  my %is_issuer;                                   # subjects that issue someone
  for my $x (@info) { next if $x->{self}; $is_issuer{ $x->{iss} }++ if length $x->{iss}; }
  # leaves: not self-signed and nobody's issuer (true end-entities first)
  my @leaves = grep { !$_->{self} && !$is_issuer{ $_->{subj} } } @info;

  my ( @ordered, %used );
  my $emit = sub {
    my $x = shift;
    while ( $x && !$used{ $x->{fp} }++ )
    {
      push @ordered, $x;
      last if $x->{self};                          # reached a root
      last if $x->{iss} eq $x->{subj};             # self-issued without the flag
      $x = $bysubj{ $x->{iss} };                   # climb to the issuer
    }
  };
  $emit->($_) for @leaves;
  # append anything not yet emitted (strays / extra roots) in original order
  for my $x (@info) { push @ordered, $x unless $used{ $x->{fp} }++; }

  return [ map { [ $_->{der}, $_->{cached} ] } @ordered ];
}

# complete a conversion component set (key/cert/inter/root) from the cache;
# sets ->{from_cache} when any intermediate or root came from the cache
sub cache_complete_components
{
  my $c = shift;
  return $c unless ca_enabled() && defined $c->{cert};
  my $leaf_der = cert_der_from_pem( $c->{cert} );
  return $c unless defined $leaf_der;
  my @known = grep { defined } map { cert_der_from_pem($_) }
      ( @{ $c->{inter} || [] }, ( defined $c->{root} ? ( $c->{root} ) : () ) );
  my ( $chain, $fc ) = resolve_chain( $leaf_der, \@known );
  return $c unless $chain && @$chain;
  my ( @ni, $nr, $used );
  for my $i ( 0 .. $#$chain )
  {
    my $d = eval { Crypt::X509->new( cert => $chain->[$i] ) };
    next if !$d || $d->error;
    my $pem = cert_pem_from_der( $chain->[$i] );
    if ( _self_signed($d) ) { $nr = $pem; } else { push @ni, $pem; }
    $used = 1 if $fc->[$i];
  }
  $c->{inter} = \@ni;
  $c->{root}  = $nr if defined $nr;
  $c->{from_cache} = $used ? 1 : 0;
  return $c;
}

# run openssl capturing stdout, stderr and exit code (optional stdin).
# Delegates to openssl_exec so it is mod_perl-safe (see openssl_exec).
sub openssl_capture
{
  my ( $args, $stdin ) = @_;
  return openssl_exec( $args, $stdin );
}

# an LWP::UserAgent honouring the proxy settings (for the OCSP POST)
sub proxied_ua
{
  require LWP::UserAgent;
  my ( $host, $no_proxy, $force_proxy ) = @_;
  my $ua = LWP::UserAgent->new( timeout => $CRL_TIMEOUT, agent => 'decode_cer-ocsp/1.0' );
  $ua->max_size($CRL_MAX);       # F4: bound the OCSP response size
  $ua->max_redirect(0);          # do not auto-follow responder redirects (F-02)
  my $route = apply_proxy_to_ua( $ua, ( defined $host ? $host : '' ),
                                 $no_proxy, undef, $force_proxy );
  return wantarray ? ( $ua, $route ) : $ua;
}

# OCSP check for a certificate DER -> (status, detail)
#   status: good | revoked | unknown | none (no responder) | error
# Is an OCSP attempt outcome worth a single retry? Transient only: the responder
# was unreachable, or answered with a soft status (tryLater / internalError). A
# signature/verify failure or a hard status (unauthorized/...) will not change.
sub _ocsp_transient
{
  my ( $kind, $info ) = @_;
  return 1 if $kind eq 'transport';
  return 1 if $kind eq 'respstatus' && ( $info eq 'trylater' || $info eq 'internalerror' );
  return 0;
}

# Map an attempt outcome ( $kind, $info ) to the ( status, detail ) the renderer
# shows. Transient conditions that still fail after the retry are a 'warning'
# (amber), distinct from a 'verify' failure (which stays 'unknown').
sub _ocsp_outcome
{
  my ( $kind, $info, $retried ) = @_;
  my $again = $retried ? ' (after a retry)' : '';
  return ( 'good',    $info ) if $kind eq 'good';
  return ( 'revoked', $info ) if $kind eq 'revoked';
  return ( 'unknown', $info ) if $kind eq 'unknown';
  return ( 'warning', "responder could not be reached$again - try again later" )
      if $kind eq 'transport';
  if ( $kind eq 'respstatus' )
  {
    my %soft = ( trylater => 'responder busy (tryLater)',
                 internalerror => 'responder internal error' );
    return ( 'warning', "$soft{$info}$again - try again later" ) if $soft{$info};
    my %hard = ( unauthorized     => 'responder returned unauthorized',
                 malformedrequest => 'responder rejected the request (malformed)',
                 sigrequired      => 'responder requires a signed request' );
    return ( 'unknown', $hard{$info} || "responder returned $info" );
  }
  return ( 'unknown', $info );   # verify / anything else
}

# Memoising wrapper: OCSP is primed before CRL and then re-read by the OCSP
# section, so each certificate is queried at most once per request.
sub ocsp_check
{
  my ( $cert_der, $known ) = @_;
  my $fp = eval { _fp($cert_der) };
  return @{ $OCSP_MEM{$fp} } if $fp && $OCSP_MEM{$fp};
  my @r = _ocsp_do( $cert_der, $known );
  $OCSP_MEM{$fp} = [@r] if $fp;
  return @r;
}

sub _ocsp_do
{
  my ( $cert_der, $known ) = @_;
  return ( 'error', 'OpenSSL not available' ) unless $HAVE_OPENSSL;
  return ( 'error', 'LWP not available' )     unless eval { require LWP::UserAgent; 1 };
  return ( 'unknown', 'OCSP not checked - request time budget exceeded' )
      if _req_over_budget();                   # S4: request wall-clock budget
  my $cert_pem = cert_pem_from_der($cert_der);

  # The responder URL comes from the certificate's AIA. Parse it straight from
  # the DER (one place, no extra process); fall back to `openssl x509 -ocsp_uri`
  # only if the parse finds nothing (e.g. an unusual GeneralName encoding).
  my $uri;
  {
    my ( $ocsp ) = _aia_urls($cert_der);
    ($uri) = grep { defined && m{^https?://} } @$ocsp;
  }
  if ( !defined $uri || $uri eq '' )
  {
    my ( $u ) = openssl_capture( [qw(x509 -ocsp_uri -noout)], $cert_pem );
    ( $u ) = split /\s+/, ( defined $u ? $u : '' );
    $uri = defined $u ? $u : '';
  }
  return ( 'none', '' ) unless defined $uri && $uri =~ m{^https?://};

  # SSRF guard (F-02): the responder URL comes from the certificate's AIA.
  my ( $ok, $why, $ips ) = url_is_safe($uri);
  return ( 'unknown', "OCSP responder blocked ($why)" ) unless $ok;

  my $issuer_der = find_issuer_der( $cert_der, $known );
  return ( 'unknown', 'issuer certificate not available' ) unless defined $issuer_der;
  my $issuer_pem = cert_pem_from_der($issuer_der);

  require File::Temp; require File::Spec;
  my $dir = conv_tmp_dir();      # S7: owner/mode-checked, safe fallback
  my @tmp;
  my $mk = sub {
    my ( $fh, $p ) = File::Temp::tempfile( 'ocsp_XXXXXXXX', DIR => $dir, SUFFIX => '.tmp', UNLINK => 0 );
    binmode $fh; print $fh $_[0]; close $fh; push @tmp, $p; return $p;
  };
  my ( $status, $detail );
  my $retried = 0;
  eval {
    my $cp = $mk->($cert_pem);
    my $ip = $mk->($issuer_pem);

    # Verification trust bundle: the immediate issuer PLUS every CA above it up
    # to (and including) a self-signed root, taken from the chain/cache. OpenSSL
    # validates the OCSP response signer's certificate to a self-signed anchor
    # (no partial-chain), so a responder whose signer chains above the immediate
    # issuer - e.g. a shared responder, or the issuer's own key under a non-root
    # issuer like Sectigo's - yields "signer certificate not found / unable to
    # get local issuer certificate" and a false UNKNOWN when only the immediate
    # issuer is trusted. -issuer stays the immediate issuer, so the delegated
    # responder authorization (RFC 6960) is still enforced; the wider -CAfile
    # only lets the signer's chain reach an anchor.
    my @chain = ($issuer_der);
    {
      my %seen = ( _fp($issuer_der) => 1 );
      my $cur  = $issuer_der;
      for ( 1 .. 12 )
      {
        my $x = eval { Crypt::X509->new( cert => $cur ) };
        last if !$x || $x->error || _self_signed($x);
        my $up = find_issuer_der( $cur, $known );
        last unless defined $up && !$seen{ _fp($up) }++;
        push @chain, $up;
        $cur = $up;
      }
    }
    my $caf = $mk->( join( '', map { cert_pem_from_der($_) } @chain ) );

    # Build the (nonce-less, idempotent) request once; reuse it for a retry.
    my ( $rfh, $reqp ) = File::Temp::tempfile( 'ocsp_XXXXXXXX', DIR => $dir, SUFFIX => '.ocsp', UNLINK => 0 );
    close $rfh; push @tmp, $reqp;
    my ( undef, undef, $rc1 ) =
        openssl_capture( [ 'ocsp', '-issuer', $ip, '-cert', $cp, '-reqout', $reqp, '-no_nonce' ] );
    die "could not build OCSP request\n" if $rc1 != 0;
    open my $rf, '<:raw', $reqp or die "req read\n";
    local $/; my $req = <$rf>; close $rf;
    die "empty OCSP request\n" unless defined $req && length $req;

    # One fetch+verify attempt. Returns ( $kind, $info ) where $kind is one of
    # good | revoked | unknown | verify | respstatus | transport.
    # $last_connfail records whether the LAST attempt failed because the responder
    # could not be REACHED (a routing problem, worth a proxy<->direct retry) vs
    # reached-but-bad (an HTTP status or a verify failure, which flipping the
    # route would not change). Reset at the top of each attempt.
    my $last_connfail = 0;
    my $attempt = sub {
      my ( $np, $fp ) = @_;                                         # per-attempt route override
      $last_connfail = 0;
      my ( $ua, $route ) = proxied_ua( _url_host($uri), $np, $fp );
      my ( $eff, $hosthdr ) = _pin_request( $uri, $ips, $route );   # pin IP on direct (F1)
      my $resp = eval {
        defined $hosthdr
          ? $ua->post( $eff, 'Host' => $hosthdr,
                       'Content-Type' => 'application/ocsp-request', Content => $req )
          : $ua->post( $eff,
                       'Content-Type' => 'application/ocsp-request', Content => $req );
      };
      if ( $@ || !$resp ) { $last_connfail = 1; return ( 'transport', 'responder unreachable' ); }
      unless ( $resp->is_success ) {
        $last_connfail = _conn_failed($resp) ? 1 : 0;   # LWP internal (unreachable) vs HTTP status
        return ( 'transport', 'responder: ' . $resp->status_line );
      }
      my ( $respder, $enc_err ) = _raw_http_body($resp);
      return ( 'transport', 'responder used a content-encoding' ) if $enc_err;
      return ( 'transport', 'empty response from responder' )
          unless defined $respder && length $respder;

      my $respp = $mk->($respder);
      my ( $out, $e2, $rc ) =
          openssl_capture( [ 'ocsp', '-respin', $respp, '-issuer', $ip, '-cert', $cp,
                             '-CAfile', $caf, '-resp_text', '-no_nonce' ] );
      my $text = ( defined $out ? $out : '' ) . ( defined $e2 ? $e2 : '' );

      # responseStatus: only "successful" carries cert statuses. The rest are
      # responder-side conditions (tryLater / internalError are transient).
      my ($rstat) = $text =~ /OCSP Response Status:\s*(\w+)/i;
      $rstat = lc( defined $rstat ? $rstat : '' );
      return ( 'respstatus', $rstat ) if length $rstat && $rstat ne 'successful';

      # F3: trust the answer only if openssl verified the signature within a
      # valid time window (else a response signed by an unrelated key, or a stale
      # one, could still leak 'good' from the Cert-Status text).
      return ( 'verify', 'responder signature or validity could not be verified' )
          if ( defined $rc && $rc != 0 )
          || $text !~ /Response verify OK/i
          || $text =~ /Status times invalid/i;

      # Read the status bound to THIS certificate's file line, not the first
      # "Cert Status:" in the dump (which could belong to a replayed response).
      if ( $text =~ /\Q$cp\E:\s*(good|revoked|unknown)/i )
      {
        my $s = lc $1;
        return ( 'good', 'not revoked' ) if $s eq 'good';
        if ( $s eq 'revoked' )
        {
          my ($rt) = $text =~ /Revocation Time:\s*(.+)/i;
          return ( 'revoked', 'REVOKED' . ( $rt ? " ($rt)" : '' ) );
        }
        return ( 'unknown', 'responder returned unknown' );
      }
      return ( 'verify', 'verified response did not state this certificate status' );
    };

    my ( $cur_np, $cur_fp ) = ( 0, 0 );            # route override in effect (config by default)
    my ( $kind, $info ) = $attempt->( $cur_np, $cur_fp );

    # Proxy<->direct fallback: if the responder could not be REACHED on the route
    # the config picked, retry once via the OTHER route (the split-horizon fix, as
    # for CRL/AIA). Only on a connection failure, with a proxy configured and the
    # budget not spent; the alternate's result is adopted only if it actually
    # reached the responder. _pin_request re-pins to the already-vetted IPs, so the
    # direct fallback adds no SSRF surface.
    if ( $last_connfail && proxy_active() && !_req_over_budget() )
    {
      my $r0 = ( route_for_host( _url_host($uri), 0, undef, 0 ) )[0];
      my ( $np, $fp ) = ( $r0 eq 'proxy' ) ? ( 1, 0 ) : ( 0, 1 );
      my ( $k2, $i2 ) = $attempt->( $np, $fp );
      if ( !$last_connfail )                       # the alternate route reached the responder
      {
        ( $kind, $info )       = ( $k2, $i2 );
        ( $cur_np, $cur_fp )   = ( $np, $fp );     # stay on the working route for any retry below
      }
    }

    # Retry once, after a short pause, on a transient failure - but not once the
    # request's wall-clock budget is spent (S4). Uses whichever route is in effect.
    if ( $OCSP_RETRY_DELAY > 0 && _ocsp_transient( $kind, $info ) && !_req_over_budget() )
    {
      $retried = 1;
      select( undef, undef, undef, $OCSP_RETRY_DELAY );   # single blocking pause
      ( $kind, $info ) = $attempt->( $cur_np, $cur_fp );
    }
    ( $status, $detail ) = _ocsp_outcome( $kind, $info, $retried );
  };
  my $ex = $@;
  unlink @tmp;
  return ( $status, $detail ) if defined $status;
  ( $detail = ( $ex || 'OCSP error' ) ) =~ s/\s+/ /g;
  $detail =~ s/^\s+|\s+$//g;
  return ( 'error', $detail );
}

# render an "OCSP revocation" section for the non-root certs in the chain
# Pre-run OCSP for the chain's non-root certs, populating %OCSP_MEM, so the small
# OCSP requests get the request budget before CRL (which runs inside decode_one
# and can be slow/large). The OCSP section then re-reads the memo. Real OCSP time
# is accounted here; the section's reads are memo hits.
sub ocsp_prime
{
  my ($ders) = @_;
  return unless $HAVE_OPENSSL && eval { require LWP::UserAgent; 1 };
  my @known = grep { defined && length } @$ders;
  return unless @known;
  for my $der (@known)
  {
    last if _req_over_budget();
    my $d = eval { Crypt::X509->new( cert => $der ) };
    next if !$d || $d->error || _self_signed($d);
    my $t0 = _now();
    ocsp_check( $der, \@known );     # populates %OCSP_MEM
    $OCSP_TIME += _now() - $t0;
  }
}

# Prime OCSP once per request, before the first CRL check, when OCSP is wanted.
sub _ocsp_prime_once
{
  return if $OCSP_PRIMED || !$OCSP_PRIME_WANTED;
  $OCSP_PRIMED = 1;
  ocsp_prime( \@REQ_CERT_DERS );
}

sub ocsp_section
{
  my $meta = shift;
  return '' unless $HAVE_OPENSSL && eval { require LWP::UserAgent; 1 };
  my @c = grep { defined && defined $_->{der} } @$meta;
  return '' unless @c;
  my @known = map { $_->{der} } @c;
  my %cls = ( good => 'st-success', revoked => 'st-failed',
              unknown => 'rev-unknown', warning => 'st-warn', error => 'rev-detail' );
  my ( $rows, $any ) = ( '', 0 );
  for my $m (@c)
  {
    my $d = eval { Crypt::X509->new( cert => $m->{der} ) };
    next if !$d || $d->error || _self_signed($d);
    my $t0 = _now();
    my ( $st, $detail ) = ocsp_check( $m->{der}, \@known );
    $OCSP_TIME += _now() - $t0;
    next if $st eq 'none';
    $OCSP_COUNT++;
    $any = 1;
    my $cl = $cls{$st} || 'rev-detail';
    $rows .= row( chain_label( $m->{cn} ) || 'certificate',
        qq{<span class="$cl">} . esc( uc $st ) . qq{</span> }
      . qq{<span class="rev-detail">} . esc($detail) . qq{</span>} );
  }
  return '' unless $any;
  $POST_CONTROLS_CONTENT = 1;
  # The combined CRL+OCSP timing line is shown INSIDE this box (both checks have
  # run by now); the flag stops the standalone caller from repeating it.
  my $timing = revocation_timing_html();
  return qq{<div class="tool-section">\n}
       . qq{<h2 class="tool-section-title">OCSP revocation</h2>\n}
       . qq{<table class="kv">\n$rows</table>\n}
       . qq{<p class="rev-detail">Queried live from each certificate's OCSP responder}
       . ( proxy_active() ? ' (via the proxy)' : '' )
       . qq{. The responder signature is verified against the issuer's chain to a }
       . qq{trusted root; a responder that is unreachable or temporarily refuses }
       . qq{(tryLater) is retried once and then shown as a warning.</p>\n}
       . $timing
       . qq{</div>\n};
}

# render a small timing summary for the revocation checks performed this
# request. Returns '' when neither a CRL nor an OCSP check actually ran.
sub revocation_timing_html
{
  return '' unless $CRL_COUNT || $OCSP_COUNT;
  return '' if $REV_TIMING_SHOWN;       # already emitted inside the OCSP box
  $REV_TIMING_SHOWN = 1;
  $POST_CONTROLS_CONTENT = 1;
  my @parts;
  push @parts, sprintf( 'CRL: %s for %d certificate%s',
      _fmt_secs($CRL_TIME), $CRL_COUNT, ( $CRL_COUNT == 1 ? '' : 's' ) )
      if $CRL_COUNT;
  push @parts, sprintf( 'OCSP: %s for %d certificate%s',
      _fmt_secs($OCSP_TIME), $OCSP_COUNT, ( $OCSP_COUNT == 1 ? '' : 's' ) )
      if $OCSP_COUNT;
  my $total = _fmt_secs( $CRL_TIME + $OCSP_TIME );
  return qq{<p class="rev-timing">Revocation checks: }
       . join( ' &middot; ', map { esc($_) } @parts )
       . qq{ &middot; total } . esc($total) . qq{</p>\n};
}

sub _fmt_secs
{
  my $s = shift || 0;
  return sprintf( '%.0f ms', $s * 1000 ) if $s < 1;
  return sprintf( '%.2f s', $s );
}

# trust-verify a leaf against ($TRUST_CA + cache roots), chain as -untrusted
# The trust stores available for "Trust verification", in preference order.
# Each is { key, label, path } and only listed when its PEM file is readable:
#   configured  $TRUST_CA                              (optional extra admin store)
#   mozilla     $MOZILLA_CA or $TRUSTED_CA_DIR/mozilla_trust.pem   (prime_trust.pl)
#   chrome      $CHROME_CA  or $TRUSTED_CA_DIR/chrome_trust.pem    (prime_trust.pl)
#   (microsoft / apple follow the same pattern under $TRUSTED_CA_DIR)
# The first readable entry is the default. When two or more exist the form
# offers a "Validate trust against" selector.
# L1: a trust anchor must live where the web user cannot write it, or an
# attacker with a web-user write primitive could plant a root and defeat the
# whole trust model. Refuse (and warn once per worker) to load anchors from a
# directory that is owned-and-writable by us or group/world-writable - which is
# exactly the symptom of a wrong migration (trust dir left web-owned).
our %TRUST_DIR_WARNED;
sub _trust_path_safe
{
  my $path = shift;
  return 0 unless defined $path && length $path;
  require File::Basename;
  my $d = ( -d $path ) ? $path : File::Basename::dirname($path);
  my @s = stat $d;
  return 1 unless @s;                              # cannot stat: -r checks decide
  # Group- or world-writable: ANY local user can plant a trust anchor. This is
  # unambiguously unsafe, so fail closed (the store is simply not loaded).
  if ( $s[2] & 0022 )
  {
    warn "decode_cer: trust-anchor directory $d is group/world-writable; "
       . "refusing to trust its contents (L1). Make it 0755 root:root.\n"
        unless $TRUST_DIR_WARNED{$d}++;
    return 0;
  }
  # Owned-and-writable by the user we run as: the classic wrong-migration symptom
  # (trust dir left owned by the web user instead of root). A write primitive in
  # the app could then plant an anchor. Warn loudly so it gets fixed, but do not
  # fail closed - a legitimate single-user/dev deployment runs the app as the
  # directory's owner, and refusing would break trust verification entirely.
  if ( $s[4] == $> && ( $s[2] & 0200 ) )
  {
    warn "decode_cer: trust-anchor directory $d is writable by the web user "
       . "($>). For the L1 guarantee make it root-owned and read-only to the web "
       . "user, and run prime_trust.pl as root.\n"
        unless $TRUST_DIR_WARNED{"w:$d"}++;
  }
  return 1;
}

sub trust_stores
{
  my @s;
  # Optional extra admin bundle (not the Mozilla store).
  push @s, { key => 'configured', label => 'Configured store', path => $TRUST_CA }
      if defined $TRUST_CA && length $TRUST_CA && -r $TRUST_CA && _trust_path_safe($TRUST_CA);
  # Vendor stores: $<X>_CA if set, else $TRUSTED_CA_DIR/<name>_trust.pem (primed).
  for my $st ( [ 'mozilla',   $MOZILLA_CA,   'mozilla',   'Mozilla (CCADB)'   ],
               [ 'chrome',    $CHROME_CA,    'chrome',    'Chrome Root Store' ],
               [ 'microsoft', $MICROSOFT_CA, 'microsoft', 'Microsoft (CCADB)' ],
               [ 'apple',     $APPLE_CA,     'apple',     'Apple (CCADB)'     ] )
  {
    my ( $key, $cfg, $file, $label ) = @$st;
    my $path = ( defined $cfg && length $cfg )
             ? $cfg
             : ( length $TRUSTED_CA_DIR ? "$TRUSTED_CA_DIR/${file}_trust.pem" : '' );
    push @s, { key => $key, label => $label, path => $path }
        if length $path && -r $path && _trust_path_safe($path);
  }
  # Customer / enterprise trust anchors: a drop-in directory of *.pem roots.
  # Listed last; included only when the dir exists, is readable, and holds at
  # least one *.pem (an empty dir is not a store).
  if ( defined $CUSTOMER_TRUSTED_CA_DIR && length $CUSTOMER_TRUSTED_CA_DIR
       && -d $CUSTOMER_TRUSTED_CA_DIR && -r _ && _trust_path_safe($CUSTOMER_TRUSTED_CA_DIR) )
  {
    push @s, { key => 'customer', label => 'Customer / Enterprise',
               path => $CUSTOMER_TRUSTED_CA_DIR, dir => 1 }
        if @{ trust_store_ders($CUSTOMER_TRUSTED_CA_DIR) };
  }
  return @s;
}

# Trust anchors of one store as a list of DER, memoised by path for the request
# (each store is read once however many leaves are verified against it).
our %TRUST_DER_CACHE;
sub trust_store_ders
{
  my $path = shift;
  return $TRUST_DER_CACHE{$path} if defined $path && exists $TRUST_DER_CACHE{$path};
  my @d;
  if ( defined $path && length $path && -d $path )
  {
    # a drop-in directory: concatenate every *.pem (customer trust anchors),
    # sorted for a stable order; each file may hold one or more PEM blocks.
    if ( opendir my $dh, $path )
    {
      # Accept the common CA-cert extensions, PEM or DER. Each file is parsed as
      # PEM (one or more blocks); a file with no PEM block whose bytes are a DER
      # SEQUENCE is taken as a single DER cert. So an internal root dropped in as
      # .crt / .cer / .der (not only .pem) is still picked up.
      for my $e ( sort grep { /\.(?:pem|crt|cer|cert|der)$/i } readdir $dh )
      {
        my $f = "$path/$e";
        next unless -f $f && -r $f && open my $fh, '<', $f;
        binmode $fh;
        local $/; my $b = <$fh>; close $fh;
        my @ders = grep { defined && length } map { cert_der_from_pem($_) } split_pem($b);
        @ders = ($b) if !@ders && $b =~ /\A\x30\x82/;      # DER fallback
        push @d, @ders;
      }
      closedir $dh;
    }
  }
  elsif ( defined $path && length $path && -r $path && open my $f, '<', $path )
  {
    local $/; my $b = <$f>; close $f;
    @d = grep { defined && length } map { cert_der_from_pem($_) } split_pem($b);
  }
  $TRUST_DER_CACHE{$path} = \@d if defined $path;
  return \@d;
}

# Anchor DERs of the customer trust dir (empty list ref when unconfigured). Used
# both as a trust store and as an extra chain-completion source, so an uploaded
# chain ending at a customer root completes to that root in the diagram.
sub customer_trust_ders
{
  return []
    unless defined $CUSTOMER_TRUSTED_CA_DIR && length $CUSTOMER_TRUSTED_CA_DIR
        && -d $CUSTOMER_TRUSTED_CA_DIR;
  return trust_store_ders($CUSTOMER_TRUSTED_CA_DIR);
}

#------------------------------------------------------------------------------#
# Browser distrust constraints on legacy roots.                                #
#                                                                              #
# These live in the browser root programs (Chrome Root Store "SCTNotAfter",    #
# Mozilla "DistrustAfter"), NOT in the certificate - so a chain can be TRUSTED #
# by the configured store yet already be rejected by Chrome for newly issued   #
# certificates. This is a curated list keyed by the anchor's CN; review the    #
# dates periodically. Dates are YYYY-MM-DD (UTC):                              #
#   sct = Chrome SCTNotAfter (a leaf's earliest SCT must be before this date)  #
#   off = full TLS distrust  (every certificate under the root then fails)     #
# The 'sct' dates are the values Chrome ACTUALLY set in its Root Store         #
# (root_store.textproto, sct_not_after_sec, gated to Chrome 153+), confirmed   #
# 2026-11: all four multi-purpose Sectigo roots = 2026-09-30 (Sectigo's own    #
# table had forecast 2026-06-15; Chrome revised it). COMODO CA and AAA are     #
# already removed from the Chrome store (their 'off' dates have passed). Prefer#
# the primed Chrome store (prime_trust.pl writes chrome_distrust.tsv) over     #
# this curated table when you want authoritative, self-updating dates.         #
#------------------------------------------------------------------------------#
our %CT_DISTRUST = (
  'USERTrust RSA Certification Authority' => { sct => '2026-09-30', off => '2027-04-15' },
  'USERTrust ECC Certification Authority' => { sct => '2026-09-30', off => '2027-04-15' },
  'COMODO RSA Certification Authority'    => { sct => '2026-09-30', off => '2027-04-15' },
  'COMODO ECC Certification Authority'    => { sct => '2026-09-30', off => '2027-04-15' },
  'COMODO Certification Authority'        => { off => '2026-04-15' },
  'AAA Certificate Services'              => { off => '2025-04-15' },
);

# Last manual review of the built-in dates above. Surfaced in the distrust note
# when a verdict relies on this curated fallback rather than the primed
# chrome_distrust.tsv, so a stale built-in date cannot silently mislabel a cert.
our $CT_DISTRUST_ASOF = '2026-11';

sub _ymd { my @t = gmtime( $_[0] ); sprintf( '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] ) }

# Authoritative Chrome SCTNotAfter data (sha256_hex -> epoch seconds, and the
# Chrome min_version that gates the constraint), primed by prime_trust.pl. Loaded
# once per process; when present, the dates override the hard-coded %CT_DISTRUST
# 'sct' dates for the roots we flag (so a Chrome-store change like 2026-06-15 ->
# 2026-09-30 needs no code edit), and the min_version drives the "Chrome NNN+"
# label instead of a hard-coded version. The TSV is fp<TAB>epoch<TAB>min_version;
# an older two-column file (no version) is still read.
our %CHROME_SCT_NA;
our %CHROME_SCT_VER;                      # fp -> major version string, e.g. '153'
our $CHROME_SCT_LOADED = 0;
sub _chrome_distrust_file
{
  return $CHROME_DISTRUST if defined $CHROME_DISTRUST && length $CHROME_DISTRUST;
  return "$TRUSTED_CA_DIR/chrome_distrust.tsv" if length $TRUSTED_CA_DIR;
  return '';
}
sub load_chrome_distrust
{
  return if $CHROME_SCT_LOADED;          # once per mod_perl process
  $CHROME_SCT_LOADED = 1;
  my $f = _chrome_distrust_file();
  return unless length $f && -r $f;
  open my $fh, '<', $f or return;
  while ( my $line = <$fh> )
  {
    $line =~ s/\r?\n\z//;
    next if $line eq '' || $line =~ /^#/;
    my ( $fp, $ep, $ver ) = split /\t/, $line;
    next unless defined $fp && defined $ep
             && $fp =~ /^[0-9a-fA-F]{64}$/ && $ep =~ /^\d+$/;
    $CHROME_SCT_NA{ lc $fp } = $ep + 0;
    $CHROME_SCT_VER{ lc $fp } = $1 if defined $ver && $ver =~ /^(\d+)/;  # major only
  }
  close $fh;
}

# Effective distrust entry for an anchor: the curated %CT_DISTRUST{$cn} record,
# but with its 'sct' (SCTNotAfter) date replaced by the authoritative primed
# value when this anchor's fingerprint is in chrome_distrust.tsv. The curated
# CN list still gates WHICH roots we warn about (so routine lifecycle
# constraints on healthy roots are not surfaced as noise).
sub _distrust_entry
{
  my ( $cn, $fp ) = @_;
  return undef unless defined $cn && length $cn;
  my $cur = $CT_DISTRUST{$cn};
  return undef unless $cur;
  my %e = %$cur;
  $e{sct_src} = 'builtin' if defined $e{sct};        # provenance: curated fallback
  if ( defined $fp && length $fp )
  {
    my $ep = $CHROME_SCT_NA{ lc $fp };
    if ( defined $ep ) { $e{sct} = _ymd($ep); $e{sct_src} = 'primed'; }   # authoritative, self-updating
    my $v = $CHROME_SCT_VER{ lc $fp };
    $e{sct_ver} = $v if defined $v && length $v;   # Chrome major version gating it
  }
  return \%e;
}

# ( CN, today 'YYYY-MM-DD', leaf earliest SCT epoch?, anchor fp? ) -> a hashref
# classifying the browser distrust of a chain anchor:
#   msg     prose note ('' if not constrained)
#   active  1 if THIS certificate is actually distrusted now (not just a warning)
#   stores  { <store key> => 1 } the stores the active distrust applies to
#           (SCTNotAfter is Chrome-only; a reached full-distrust date is
#           Chrome + Mozilla). Empty unless active.
#   label   cell label for an affected store, e.g. 'DISTRUSTED (Chrome 153+)'
# The SCTNotAfter constraint is gated to Chrome 153+, hence that label suffix.
sub _distrust_info
{
  my ( $cn, $today, $sct_epoch, $fp ) = @_;
  my $none = { msg => '', active => 0, stores => {} };
  my $e = _distrust_entry( $cn, $fp );
  return $none unless $e;

  # Full TLS distrust already in force -> every current browser (Chrome+Mozilla).
  if ( $e->{off} && $today ge $e->{off} )
  {
    return {
      active => 1, kind => 'off', label => 'DISTRUSTED', stores => { chrome => 1, mozilla => 1 },
      msg => qq{"$cn" is distrusted for TLS in Chrome/Mozilla as of $e->{off} - chains through it fail in current browsers},
    };
  }
  if ( $e->{sct} )
  {
    my $cut  = $e->{sct};
    my $offs = $e->{off} ? qq{; full distrust $e->{off}} : '';
    my $base = qq{"$cn" has a Chrome SCTNotAfter date of $cut};
    # Version that gates the constraint: the primed min_version ("Chrome 153+")
    # when chrome_distrust.tsv carries it, else generic.
    my $vmaj  = ( defined $e->{sct_ver} && length $e->{sct_ver} ) ? $e->{sct_ver} : '';
    my $clabel = $vmaj ? "Chrome $vmaj+" : 'newer Chrome';   # cell label suffix
    my $cnote  = $vmaj ? "Chrome $vmaj+" : 'Chrome';         # note phrasing (no doubling)
    my $bi = ( ( $e->{sct_src} // '' ) eq 'builtin' ) ? 1 : 0;   # fallback date in use
    if ( defined $sct_epoch )            # precise: compare this cert's earliest SCT
    {
      my $sd = _ymd($sct_epoch);
      return ( $sd gt $cut )
        ? { active => 1, label => "DISTRUSTED ($clabel)", stores => { chrome => 1 }, builtin => $bi,
            msg => qq{$base; this certificate's earliest SCT ($sd) is after it, so it is distrusted in $cnote$offs} }
        : { active => 0, stores => {}, builtin => $bi,
            msg => qq{$base; this certificate's earliest SCT ($sd) is before it, so it is still accepted in Chrome$offs} };
    }
    return ( $today ge $cut )            # no SCT seen: date-based heuristic
      ? { active => 1, label => "DISTRUSTED? ($clabel)", stores => { chrome => 1 }, builtin => $bi,
          msg => qq{$base: TLS certificates whose earliest SCT is after that date are distrusted in $cnote$offs} }
      : { active => 0, stores => {}, builtin => $bi, msg => qq{$base$offs} };
  }
  return { active => 0, stores => {}, msg => qq{"$cn" is scheduled for full TLS distrust on $e->{off}} }
      if $e->{off};
  return $none;
}

# backward-compatible string form
# subject CN of a certificate DER (for the distrust lookup)
sub _cn_of_der
{
  my $der = shift;
  my $d = eval { Crypt::X509->new( cert => $der ) };
  return '' unless $d && !$d->error;
  my $cn = eval { $d->subject_cn };
  return $cn if defined $cn && length $cn;
  my $s = eval { $d->Subject };
  if ( $s && @$s ) { for (@$s) { return $1 if /^CN=(.+)/i; } }
  return '';
}

# distrust classification for the first constrained anchor in the built chain
# (hashref as _distrust_info; the all-clear hashref when none is constrained)
sub chain_distrust_info
{
  my ( $chain, $sct_epoch ) = @_;
  load_chrome_distrust();                 # pull authoritative SCTNotAfter dates if primed
  my $today = _ymd( time );
  for my $der (@$chain)
  {
    my $i = _distrust_info( _cn_of_der($der), $today, $sct_epoch, _fp($der) );
    return $i if length $i->{msg};
  }
  return { msg => '', active => 0, stores => {} };
}

# backward-compatible string form (first distrust note in the chain, or '')
# Build the trust chain from $leaf_der toward an anchor in ONE store and decide
# membership. $trusted_der is that store's anchor list (from trust_store_ders).
# Returns ( reached_bool, \@chain ). Issuer selection prefers a trusted candidate,
# then a cross-sign that keeps climbing, over a self-signed dead-end (the
# USERTrust and Let's Encrypt "Root YR" cases). Pure Perl - no "openssl verify".
# F6: depth-first climb from $cur toward a trust anchor, trying EVERY signing
# candidate and backtracking when a path dead-ends. This is what makes a planted
# look-alike issuer harmless: a CA with the real intermediate's subject+key but
# issued by an unrelated root signs the same child, so it is a candidate, but its
# path ends at an untrusted root; the genuine candidate's path still reaches the
# real anchor, so the walk returns reached=1. $seen prevents loops within a path.
# $allow_spki is false for the leaf (a cert merely carrying an anchor's key is not
# trusted) and true for issuers, which are only reached through a verified sig.
# Returns (reached_bool, \@chain_from_cur_up).
sub _trust_climb
{
  my ( $cur, $pool, $trusted_fp, $trusted_spki, $self_signed_der, $seen, $depth, $allow_spki, $budget, $below, $accept ) = @_;
  my $here = $trusted_fp->{ _fp($cur) }
      || ( $allow_spki && do { my $s = _spki_fp($cur); length $s && $trusted_spki->{$s} } );
  # Anchor reached: the ordered leaf..anchor chain is $below followed by $cur.
  # $accept (RFC 5280 path validation) decides whether this path is acceptable;
  # a rejected path returns not-reached so the caller backtracks to another one.
  if ($here)
  {
    return ( 1, [$cur] ) unless $accept;
    my @full = ( ( ref $below ? @$below : () ), $cur );
    return $accept->( \@full ) ? ( 1, [$cur] ) : ( 0, [$cur] );
  }
  return ( 0, [$cur] ) if $depth <= 0 || $self_signed_der->($cur);
  # Overall node-expansion budget: with backtracking, a crafted input of up to
  # MAX_BLOCKS mutually-signing CAs could otherwise fan out into an exponential
  # number of paths. A legitimate chain expands only a handful of nodes; when the
  # budget runs out we stop exploring and report not-reached (fail closed).
  return ( 0, [$cur] ) if ref $budget && --$$budget < 0;
  my @cand = find_issuer_candidates( $cur, $pool );
  return ( 0, [$cur] ) unless @cand;
  # try anchors/anchor-reaching paths first for a quick exit, but correctness
  # does not depend on the order - every candidate is explored until one reaches.
  my @ordered = ( ( grep {   $trusted_fp->{ _fp($_) } } @cand ),
                  ( grep { ! $trusted_fp->{ _fp($_) } } @cand ) );
  my $fallback;
  for my $iss (@ordered)
  {
    my $fp = _fp($iss);
    next if $seen->{$fp};
    local $seen->{$fp} = 1;
    my ( $ok, $sub ) =
        _trust_climb( $iss, $pool, $trusted_fp, $trusted_spki, $self_signed_der, $seen, $depth - 1, 1, $budget,
                      [ ( ref $below ? @$below : () ), $cur ], $accept );
    $fallback //= [ $cur, @$sub ];
    return ( 1, [ $cur, @$sub ] ) if $ok;
  }
  return ( 0, $fallback // [$cur] );
}

#------------------------------------------------------------------------------#
# RFC 5280 path validation: name constraints, path length, CA key usage.        #
#                                                                              #
# Applied to a fully-built leaf..anchor chain as the acceptance test inside the #
# trust walk - a signature path that reaches an anchor but violates one of      #
# these is rejected, and the walk backtracks to try another path. Membership    #
# and validity dates are judged elsewhere; this adds the §6.1 processing the    #
# bare "does a signature path reach an anchor" check omitted. Pure Perl on the  #
# _tlv() reader, same as the extension decoders above.                          #
#------------------------------------------------------------------------------#

# tbsCertificate issuer + subject Name SEQUENCE bytes (raw DER), or ().
sub _tbs_names
{
  my $d = shift;
  my ( $t, $hl ) = _tlv( $d, 0 );  return () unless $t == 0x30;      # Certificate
  my $o = $hl;
  ( $t, $hl ) = _tlv( $d, $o );    return () unless $t == 0x30;      # tbsCertificate
  my $p = $o + $hl;
  my ( $tt, $th, $tl, $tv ) = _tlv( $d, $p );
  $p += $tv if $tt == 0xA0;                                          # [0] version (opt)
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv;                # serialNumber
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv;                # signature
  my $issuer = substr( $d, $p, ( _tlv( $d, $p ) )[3] );              # issuer Name
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv;                #   (skip it)
  ( $tt, $th, $tl, $tv ) = _tlv( $d, $p ); $p += $tv;                # validity
  my $subject = substr( $d, $p, ( _tlv( $d, $p ) )[3] );             # subject Name
  return ( $issuer, $subject );
}

# A Name SEQUENCE (raw DER) -> ordered, normalised RDN strings for subtree
# comparison. Reuses _dn_string so a constraint base and a subject format alike.
sub _dn_rdns
{
  # S5: canonical RDN list taken from the DER RDNSequence, NOT from the printed
  # DN string. Splitting the printed form on commas let a comma inside an
  # attribute value (O="Acme, OU=Internal") forge extra RDNs and spoof a
  # directoryName name-constraint prefix. Here each RDN is parsed structurally,
  # its attributes keyed by OID and whitespace/case-folded, so a value's bytes
  # can never create an RDN boundary.
  my $name_der = shift;
  return () unless defined $name_der && length $name_der;
  my ( $t, $hl, $len ) = _tlv( $name_der, 0 );
  return () unless $t == 0x30;                              # RDNSequence SEQUENCE
  my ( $p, $end, @rdns ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $st, $sh, $sl, $stot ) = _tlv( $name_der, $p );    # RelativeDistinguishedName SET
    last unless $st;                                        # sentinel -> stop
    if ( $st == 0x31 )
    {
      my ( $q, $qe, @attrs ) = ( $p + $sh, $p + $sh + $sl );
      while ( $q < $qe )
      {
        my ( $at, $ah, undef, $atot ) = _tlv( $name_der, $q );   # AttributeTypeAndValue SEQ
        last unless $at;
        if ( $at == 0x30 )
        {
          my $qq = $q + $ah;
          my ( $ot, $oh, $ol, $otot ) = _tlv( $name_der, $qq );  # type OID
          my $oid = ( $ot == 0x06 ) ? _der_oid( substr( $name_der, $qq + $oh, $ol ) ) : '';
          $qq += $otot;
          my ( undef, $vh, $vl ) = _tlv( $name_der, $qq );       # value (DirectoryString)
          my $val = substr( $name_der, $qq + $vh, $vl );
          $val = lc $val; $val =~ s/\s+/ /g; $val =~ s/^\s+|\s+$//g;
          push @attrs, "$oid=$val";
        }
        $q += $atot;
      }
      push @rdns, join( '+', sort @attrs );                 # multi-valued RDN: order-free
    }
    $p += $stot;
  }
  return @rdns;
}

# subject==issuer (a self-issued cert is exempt from the path-length count).
sub _cert_self_issued
{
  my $der = shift;
  my ( $iss, $subj ) = _tbs_names($der);
  return 0 unless defined $iss && defined $subj;
  return ( _dn_string($iss) eq _dn_string($subj) ) ? 1 : 0;
}

# subjectAltName names grouped by type (2.5.29.17). dns/email/uri lower-cased,
# ip raw bytes (4 or 16), dn as RDN lists.
sub _cert_san
{
  my ( $der, $keepcase ) = @_;   # $keepcase: leave dns/email/uri in their original case
  my %n = ( dns => [], email => [], uri => [], ip => [], dn => [] );
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D11' );
  return \%n unless defined $val;
  my ( $t, $hl, $len ) = _tlv( $val, 0 );
  return \%n unless $t == 0x30;
  my ( $p, $end ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $gt, $gh, $gl, $gtot ) = _tlv( $val, $p );
    my $c = substr( $val, $p + $gh, $gl );
    push @{ $n{dns} },   ( $keepcase ? $c : lc $c ) if $gt == 0x82;
    push @{ $n{email} }, ( $keepcase ? $c : lc $c ) if $gt == 0x81;
    push @{ $n{uri} },   ( $keepcase ? $c : lc $c ) if $gt == 0x86;
    push @{ $n{ip} },    $c                         if $gt == 0x87;   # raw 4/16
    push @{ $n{dn} },    [ _dn_rdns( substr( $val, $p + $gh ) ) ] if $gt == 0xA4;
    $p += $gtot;
  }
  return \%n;
}

# subjectAltName (2.5.29.17) -> list of human-readable display strings, decoded
# straight from the DER. Crypt::X509 renders iPAddress as its raw 4/16 bytes and
# directoryName/otherName as "HASH(0x..)"; here every GeneralName type is
# formatted properly (IP as dotted/colon text, directoryName as a DN string,
# a Microsoft UPN otherName as "UPN:<principal>"). _tlv is bounded (S1).
sub _san_display
{
  my $der = shift;
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D11' );
  return () unless defined $val;
  return _general_names_display($val);
}

# The subjectAltName of a PKCS#10 CSR, decoded from the DER (so iPAddress,
# directoryName and otherName render properly here too - Crypt::PKCS10 has the
# same raw-IP / HASH() limitation as Crypt::X509). The SAN lives in the
# extensionRequest attribute (1.2.840.113549.1.9.14) of certificationRequestInfo.
sub _csr_san_display
{
  my $der  = shift;
  my $exts = _csr_extensions_der($der);
  return () unless defined $exts;
  my $val = _ext_value_in( $exts, '0603551D11' );
  return () unless defined $val;
  return _general_names_display($val);
}

# GeneralNames (SEQUENCE OF GeneralName) DER -> list of display strings.
sub _general_names_display
{
  my $val = shift;
  my ( $t, $hl, $len ) = _tlv( $val, 0 );
  return () unless $t == 0x30;                              # GeneralNames SEQUENCE
  my ( $p, $end, @out ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $gt, $gh, $gl, $gtot ) = _tlv( $val, $p );
    last unless $gt;                                        # sentinel -> stop
    my $c = substr( $val, $p + $gh, $gl );
    if    ( $gt == 0x82 ) { push @out, 'DNS:' . $c; }
    elsif ( $gt == 0x81 ) { push @out, 'email:' . $c; }
    elsif ( $gt == 0x86 ) { push @out, 'URI:' . $c; }
    elsif ( $gt == 0x87 ) { push @out, 'IP:' . _nc_ip_disp($c); }        # 4 or 16 raw bytes
    elsif ( $gt == 0x88 ) { push @out, 'registeredID:' . _der_oid($c); }
    elsif ( $gt == 0xA4 ) { push @out, 'DirName:' . _dn_string($c); }    # [4] Name
    elsif ( $gt == 0xA0 ) { push @out, _othername_display($c); }         # [0] otherName
    else                  { push @out, sprintf( 'name[tag 0x%02x]', $gt ); }
    $p += $gtot;
  }
  return @out;
}

# OtherName content ( SEQUENCE { type-id OID, [0] EXPLICIT value } ) -> a label.
# A Microsoft UPN (1.3.6.1.4.1.311.20.2.3) is shown as "UPN:<principal>"; any
# other otherName as "otherName(<oid>):<value>".
sub _othername_display
{
  my $d = shift;
  my ( $ot, $oh, $ol, $otot ) = _tlv( $d, 0 );
  return 'otherName' unless $ot == 0x06;
  my $oid = _der_oid( substr( $d, $oh, $ol ) );
  my ( $wt, $wh, $wl ) = _tlv( $d, $otot );                 # [0] EXPLICIT wrapper
  return "otherName($oid)" unless $wt;                      # malformed -> name only
  my $inner = substr( $d, $otot + $wh, $wl );
  my ( $st, $sh, $sl ) = _tlv( $inner, 0 );                 # the wrapped value
  my $sval = $st ? substr( $inner, $sh, $sl ) : '';
  return 'UPN:' . $sval if $oid eq '1.3.6.1.4.1.311.20.2.3';
  return length $sval ? "otherName($oid):$sval" : "otherName($oid)";
}

# extnValue (OCTET STRING content) of the extension whose OID DER hex is
# $oid_hex, searched within an Extensions SEQUENCE body (the concatenated
# Extension SEQUENCEs). Returns undef when absent. The critical flag is skipped.
sub _ext_value_in
{
  my ( $exts, $oid_hex ) = @_;
  return undef unless defined $exts;
  my $oid = pack( 'H*', $oid_hex );
  my $p = 0;
  while ( $p < length $exts )
  {
    my ( $t, $hl, $len, $tot ) = _tlv( $exts, $p );
    last unless $t == 0x30;
    my $ec = $p + $hl;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $exts, $ec );
    if ( $ot == 0x06 && substr( $exts, $ec, $otot ) eq $oid )
    {
      my $q = $ec + $otot;
      my ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q );
      if ( $ct == 0x01 ) { $q += $ctot; ( $ct, $ch, $cl, $ctot ) = _tlv( $exts, $q ); }  # skip critical
      return substr( $exts, $q + $ch, $cl ) if $ct == 0x04;
    }
    $p += $tot;
  }
  return undef;
}

# The Extensions SEQUENCE body carried in a CSR's extensionRequest attribute
# (1.2.840.113549.1.9.14), navigated straight from the DER. Returns undef when
# the CSR has no such attribute. _tlv is bounded (S1), so a malformed CSR cannot
# over-read here.
sub _csr_extensions_der
{
  my $der = shift;
  return undef unless defined $der && length $der;
  my ( $t, $hl ) = _tlv( $der, 0 );                         # CertificationRequest
  return undef unless $t == 0x30;
  my ( $ct, $ch, $cl ) = _tlv( $der, $hl );                 # certificationRequestInfo
  return undef unless $ct == 0x30;
  my ( $p, $end ) = ( $hl + $ch, $hl + $ch + $cl );
  for ( 1 .. 3 )                                            # skip version, subject, SPKI
  {
    return undef unless $p < $end;
    my ( $xt, undef, undef, $xtot ) = _tlv( $der, $p );
    return undef unless $xt;
    $p += $xtot;
  }
  return undef unless $p < $end;
  my ( $at, $ah, $al ) = _tlv( $der, $p );                  # attributes [0] IMPLICIT SET
  return undef unless $at == 0xA0;
  my ( $q, $qe ) = ( $p + $ah, $p + $ah + $al );
  while ( $q < $qe )
  {
    my ( $att, $ath, undef, $attot ) = _tlv( $der, $q );    # Attribute SEQUENCE
    last unless $att == 0x30;
    my $ai = $q + $ath;
    my ( $ot, $oh, $ol, $otot ) = _tlv( $der, $ai );        # type OID
    if ( $ot == 0x06
         && _der_oid( substr( $der, $ai + $oh, $ol ) ) eq '1.2.840.113549.1.9.14' )
    {
      my $vi = $ai + $otot;
      my ( $vt, $vh ) = _tlv( $der, $vi );                  # values SET
      return undef unless $vt == 0x31;
      my ( $et, $eh, $el ) = _tlv( $der, $vi + $vh );        # Extensions SEQUENCE
      return undef unless $et == 0x30;
      return substr( $der, $vi + $vh + $eh, $el );           # Extensions body
    }
    $q += $attot;
  }
  return undef;
}

# iPAddress constraint bytes (addr+mask) -> [ network, mask ].
sub _nc_ip_pair
{
  my $d = shift;
  my $n = length $d;
  return [ substr( $d, 0, 4 ),  substr( $d, 4, 4 )   ] if $n == 8;
  return [ substr( $d, 0, 16 ), substr( $d, 16, 16 ) ] if $n == 32;
  return [ $d, '' ];
}

# NameConstraints (2.5.29.30) -> { present, cn, permitted=>{dns,email,uri,ip,dn},
# excluded=>{...} } with comparable bases (ip = [net,mask], dn = RDN list).
sub _nc_struct
{
  my ( $der, $cn ) = @_;
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D1E' );
  return { present => 0 } unless defined $val;
  my %r = ( present => 1, cn => $cn,
            permitted => { dns=>[], email=>[], uri=>[], ip=>[], dn=>[] },
            excluded  => { dns=>[], email=>[], uri=>[], ip=>[], dn=>[] } );
  my ( $t, $hl, $len ) = _tlv( $val, 0 );
  return { %r, malformed => 1 } unless $t == 0x30;        # value is not a SEQUENCE
  my ( $p, $end ) = ( $hl, $hl + $len );
  while ( $p < $end )
  {
    my ( $tt, $th, $tl, $tot ) = _tlv( $val, $p );
    my $dst = $tt == 0xA0 ? $r{permitted} : $tt == 0xA1 ? $r{excluded} : undef;
    if ($dst)
    {
      my ( $q, $qe ) = ( $p + $th, $p + $th + $tl );
      while ( $q < $qe )
      {
        my ( $gt, $gh, $gl, $gtot ) = _tlv( $val, $q );             # GeneralSubtree
        my ( $bt, $bh, $bl )        = _tlv( $val, $q + $gh );       # base GeneralName
        my $bc = substr( $val, $q + $gh + $bh, $bl );
        push @{ $dst->{dns} },   lc $bc                             if $bt == 0x82;
        push @{ $dst->{email} }, lc $bc                             if $bt == 0x81;
        push @{ $dst->{uri} },   lc $bc                             if $bt == 0x86;
        push @{ $dst->{ip} },    _nc_ip_pair($bc)                   if $bt == 0x87;
        push @{ $dst->{dn} },    [ _dn_rdns( substr( $val, $q + $gh + $bh ) ) ]
            if $bt == 0xA4;
        $q += $gtot;
      }
    }
    $p += $tot;
  }
  # RFC 5280: a nameConstraints MUST carry at least one of permitted/excluded; a
  # present extension that yields neither could not be processed.
  $r{malformed} = 1 unless _nc_nonempty( $r{permitted} ) || _nc_nonempty( $r{excluded} );
  return \%r;
}

sub _nc_nonempty
{
  my $h = shift;
  for (qw/dns email uri ip dn/) { return 1 if @{ $h->{$_} }; }
  return 0;
}

# keyUsage (2.5.29.15) must decode to a non-empty BIT STRING. Returns 1 when the
# extension is present but its value is not one, so a malformed critical keyUsage
# is treated as unprocessable (6.1.3(f)) instead of silently as "KeyUsage absent"
# - which would otherwise drop the keyCertSign requirement on a CA certificate.
sub _ku_malformed
{
  my $der = shift;
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D0F' );
  return 0 unless defined $val;                          # absent -> not malformed
  my ( $t, $hl, $len ) = _tlv( $val, 0 );
  return ( $t == 0x03 && $len >= 2 ) ? 0 : 1;            # BIT STRING: unused-bits + data
}

# basicConstraints pathLenConstraint INTEGER (2.5.29.19), or undef.
sub _bc_pathlen
{
  my $der = shift;
  my ( undef, $val ) = _ext_by_oid( $der, '0603551D13' );
  return undef unless defined $val;
  my ( $st, $sh, $sl ) = _tlv( $val, 0 );
  return undef unless $st == 0x30 && $sl > 0;
  my $p = $sh;
  my ( $bt, $bh, $bl, $btot ) = _tlv( $val, $p );
  $p += $btot if $bt == 0x01;                           # skip cA BOOLEAN
  return undef if $p >= $sh + $sl;
  my ( $it, $ih, $il ) = _tlv( $val, $p );
  return undef unless $it == 0x02;                       # pathLenConstraint
  return _der_int( substr( $val, $p + $ih, $il ) );
}

#--- GeneralName subtree matchers --------------------------------------------#
sub _nc_host_match                                        # hostname under a base?
{
  my ( $h, $b ) = @_;
  $h = lc $h; $b = lc $b; $b =~ s/^\.//;                  # ".x" and "x" alike
  return 1 if $b eq '';                                   # empty base = whole type
  return 1 if $h eq $b;
  return ( length($h) > length($b) && substr( $h, -( length($b) + 1 ) ) eq ".$b" );
}
sub _nc_email_match
{
  my ( $e, $b ) = @_;
  $e = lc $e; $b = lc $b;
  return ( $e eq $b ) if $b =~ /\@/;                      # full mailbox base
  my ($host) = $e =~ /\@(.+)\z/; return 0 unless defined $host;
  return _nc_host_match( $host, $b );
}
sub _nc_uri_match
{
  my ( $u, $b ) = @_;
  my ($host) = lc($u) =~ m{^[a-z][a-z0-9+.\-]*://([^/:?#]+)};
  $host = lc $u unless defined $host;
  return _nc_host_match( $host, $b );
}
sub _nc_dn_prefix                                         # base RDNs prefix subject?
{
  my ( $subj, $base ) = @_;
  return 0 if @$base > @$subj;
  for my $i ( 0 .. $#$base ) { return 0 unless $subj->[$i] eq $base->[$i]; }
  return 1;
}
sub _nc_ip_match
{
  my ( $ip, $pair ) = @_;
  my ( $net, $mask ) = @$pair;
  return 0 unless length($ip) == length($net) && length($mask) == length($net);
  for my $i ( 0 .. length($ip) - 1 )
  {
    my $m = ord substr( $mask, $i, 1 );
    return 0 if ( ord( substr( $ip, $i, 1 ) ) & $m ) != ( ord( substr( $net, $i, 1 ) ) & $m );
  }
  return 1;
}
sub _nc_ip_disp
{
  my $b = shift;
  return join( '.', unpack( 'C4', $b ) ) if length $b == 4;
  if ( length $b == 16 )
  {
    my @g = unpack( 'n8', $b );
    # RFC 5952: compress the longest run of >=2 consecutive zero groups to "::".
    my ( $best_i, $best_len, $cur_i, $cur_len ) = ( -1, 0, -1, 0 );
    for my $i ( 0 .. 7 )
    {
      if ( $g[$i] == 0 )
      {
        $cur_i = $i if $cur_len == 0;
        $cur_len++;
        if ( $cur_len > $best_len ) { $best_len = $cur_len; $best_i = $cur_i; }
      }
      else { $cur_len = 0; }
    }
    return join( ':', map { sprintf '%x', $_ } @g ) if $best_len < 2;
    my @pre  = @g[ 0 .. $best_i - 1 ];
    my @post = @g[ $best_i + $best_len .. 7 ];
    return join( ':', map { sprintf '%x', $_ } @pre ) . '::'
         . join( ':', map { sprintf '%x', $_ } @post );
  }
  return unpack( 'H*', $b );
}
sub _nc_name_disp
{
  my ( $T, $nm ) = @_;
  return 'DNS:' . $nm              if $T eq 'dns';
  return 'email:' . $nm            if $T eq 'email';
  return 'URI:' . $nm              if $T eq 'uri';
  return 'IP:' . _nc_ip_disp($nm)  if $T eq 'ip';
  return 'DirName:' . join( ', ', @$nm ) if $T eq 'dn';
  return $nm;
}
sub _nc_base_disp
{
  my ( $T, $b ) = @_;
  return 'IP:' . _nc_ip_disp( $b->[0] ) . '/' . _nc_mask_bits( $b->[1] ) if $T eq 'ip';
  return _nc_name_disp( $T, $b );
}
sub _nc_mask_bits { return unpack( '%32b*', $_[0] ); }

# Validate a leaf..anchor chain ([0]=leaf, [-1]=anchor). Returns
# { ok, checks => [...] }. Never dies; a parse hiccup in a NON-critical input
# leaves that check "ok", but a *critical* extension that cannot be processed
# (unknown OID, or a known one whose value did not parse) fails closed via the
# critical-extensions check (caution by default, REJECT under STRICT_CRITICAL_EXT).
sub rfc5280_validate
{
  my $chain = shift;
  my $n     = scalar @$chain;
  my %match = (
    dns => \&_nc_host_match, email => \&_nc_email_match, uri => \&_nc_uri_match,
    ip  => \&_nc_ip_match,   dn    => \&_nc_dn_prefix,
  );

  #--- name constraints (top-down state) ------------------------------------
  my ( @perm_groups, @excluded, $nc_seen, $nc_fail );
  my @perm_dns_summary;
  for ( my $i = $n - 1; $i >= 0; $i-- )
  {
    my $der = $chain->[$i];
    if ( $i < $n - 1 && !$nc_fail )                       # anchor itself is unchecked
    {
      my ( undef, $subj ) = _tbs_names($der);
      my $san = _cert_san($der);
      my %names = (
        dns   => $san->{dns},  email => $san->{email}, uri => $san->{uri},
        ip    => $san->{ip},
        dn    => [ ( defined $subj ? ( [ _dn_rdns($subj) ] ) : () ), @{ $san->{dn} } ],
      );
      TYPE: for my $T (qw/dns email uri ip dn/)
      {
        for my $nm ( @{ $names{$T} } )
        {
          for my $ex (@excluded)
          {
            for my $b ( @{ $ex->{$T} } )
            {
              if ( $match{$T}->( $nm, $b ) )
              {
                $nc_fail = esc( _nc_name_disp( $T, $nm ) ) . ' is excluded by &laquo;'
                         . esc( $ex->{cn} || 'a CA' ) . '&raquo;';
                last TYPE;
              }
            }
          }
          for my $g (@perm_groups)
          {
            next unless @{ $g->{$T} };
            my $ok = 0;
            for my $b ( @{ $g->{$T} } ) { $ok = 1, last if $match{$T}->( $nm, $b ); }
            unless ($ok)
            {
              my @bl = map { esc( _nc_base_disp( $T, $_ ) ) } @{ $g->{$T} };
              @bl = ( @bl[ 0 .. 2 ], '&hellip;' ) if @bl > 3;
              $nc_fail = esc( _nc_name_disp( $T, $nm ) ) . ' is outside the permitted subtree '
                       . join( ', ', @bl ) . ' imposed by &laquo;' . esc( $g->{cn} || 'a CA' )
                       . '&raquo;';
              last TYPE;
            }
          }
        }
      }
    }
    my $nc = _nc_struct( $der, _cn_of_der($der) );
    if ( $nc->{present} )
    {
      $nc_seen = 1;
      if ( _nc_nonempty( $nc->{permitted} ) )
      {
        push @perm_groups, { %{ $nc->{permitted} }, cn => $nc->{cn} };
        push @perm_dns_summary, map { 'DNS:' . esc($_) } @{ $nc->{permitted}{dns} };
      }
      push @excluded, { %{ $nc->{excluded} }, cn => $nc->{cn} }
          if _nc_nonempty( $nc->{excluded} );
    }
  }

  #--- path length ----------------------------------------------------------
  my @self = map { _cert_self_issued( $chain->[$_] ) } 0 .. $n - 1;
  my ( $pl_fail, $tightest );
  for my $i ( 1 .. $n - 1 )
  {
    my $pl = _bc_pathlen( $chain->[$i] );
    next unless defined $pl;
    my $below = 0; $below++ for grep { !$self[$_] } 1 .. $i - 1;
    $tightest = $pl if !defined $tightest || $pl < $tightest;
    if ( $below > $pl )
    {
      $pl_fail = '&laquo;' . esc( _cn_of_der( $chain->[$i] ) ) . "&raquo; sets pathlen:$pl but "
               . "$below non-self-issued intermediate" . ( $below == 1 ? '' : 's' )
               . ' sit below it';
      last;
    }
  }

  #--- CA certificate: basicConstraints cA:TRUE + keyCertSign ----------------
  # S5: every issuing certificate must assert basicConstraints cA:TRUE (RFC 5280
  # 4.2.1.9); keyCertSign alone is not a CA. When KeyUsage is present it must
  # also include keyCertSign. This matches OpenSSL's "invalid CA certificate".
  my $ku_fail;
  for my $i ( 1 .. $n - 1 )                                # every issuing cert
  {
    unless ( _bc_is_ca( $chain->[$i] ) )
    {
      $ku_fail = '&laquo;' . esc( _cn_of_der( $chain->[$i] ) )
               . '&raquo; is not a CA (basicConstraints cA:TRUE absent)';
      last;
    }
    my $cd = eval { Crypt::X509->new( cert => $chain->[$i] ) };
    next if !$cd || $cd->error;
    my $ku = eval { $cd->KeyUsage };
    next unless $ku && @$ku;                               # KU absent -> not required
    unless ( grep { /keyCertSign/i } @$ku )
    {
      $ku_fail = '&laquo;' . esc( _cn_of_der( $chain->[$i] ) )
               . '&raquo; KeyUsage is missing keyCertSign';
      last;
    }
  }

  #--- unprocessed critical extensions (RFC 5280 6.1.3(f)) ------------------
  # A *critical* extension the validator cannot process must fail closed - both an
  # extension whose OID we do not handle at all, AND one whose OID we DO handle but
  # whose value did not parse. In particular a malformed critical nameConstraints
  # must NOT be silently treated as "no constraint" (which would drop a real
  # restriction). Leaf + intermediates; the self-signed anchor is trusted by
  # membership and its extensions are the store's business.
  my $uce;
  CERT: for my $i ( 0 .. $n - 2 )
  {
    my $der = $chain->[$i];
    for my $e ( _ext_list($der) )
    {
      next unless $e->{crit};
      if ( !$KNOWN_CRIT_EXT{ $e->{oid} } )                 # OID not handled at all
      {
        $uce = { cn => _cn_of_der($der), oid => $e->{oid} };
        last CERT;
      }
      if ( $e->{oid} eq '2.5.29.30'                        # nameConstraints, but
           && _nc_struct($der)->{malformed} )              #   its value did not parse
      {
        $uce = { cn => _cn_of_der($der), oid => $e->{oid}, why => 'nameConstraints' };
        last CERT;
      }
      if ( $e->{oid} eq '2.5.29.15' && _ku_malformed($der) ) # keyUsage, but unparsable
      {
        $uce = { cn => _cn_of_der($der), oid => $e->{oid}, why => 'keyUsage' };
        last CERT;
      }
    }
  }

  #--- Extended Key Usage nesting (opt-in) ----------------------------------
  # EKU nesting (the Microsoft / CA-Browser-Forum rule, NOT core RFC 5280) applies
  # only to the standard PKIX id-kp purposes - the OID arc 1.3.6.1.5.5.7.3.*
  # (serverAuth, clientAuth, codeSigning, emailProtection, ...). A purpose a
  # constraining CA does not permit is simply not honored - it does not invalidate
  # the certificate - so the path is REJECTED only when EVERY standard purpose the
  # leaf asserts is forbidden up the chain (no usable TLS/PKIX purpose remains); a
  # leaf that keeps a usable standard purpose (e.g. serverAuth) while carrying an
  # extra one its issuer omits stays valid for the survivors (a CAUTION).
  #
  # Vendor / application EKUs outside that arc (Microsoft 1.3.6.1.4.1.311.*, Intel
  # AMT 2.16.840.1.113741.*, ...) are validated by their OWN ecosystem, not by
  # public-chain nesting: an Intel AMT remote-configuration (ACM) cert legitimately
  # carries 2.16.840.1.113741.1.2.3 under a public serverAuth/clientAuth CA that
  # never enumerates it, and the AMT firmware - not a chain nesting check - decides
  # its validity. Such purposes are therefore exempt here (informational only),
  # never a caution or a reject.
  my ( $eku_fail, $eku_drop, $eku_vnote );
  my $leaf_eku = _cert_eku_set( $chain->[0] );
  if ( $leaf_eku && !$leaf_eku->{'2.5.29.37.0'} )
  {
    my $is_pkix = sub { $_[0] =~ /^1\.3\.6\.1\.5\.5\.7\.3\./ };   # id-kp arc
    my %survive = map { $_ => 1 } grep { $is_pkix->($_) } keys %$leaf_eku;
    my %dropped;                                           # standard OIDs forbidden
    my %vendor;                                            # vendor OIDs a CA omits
    my @restrict;                                          # CAs that forbid a standard purpose
    for my $i ( 1 .. $n - 1 )
    {
      my $ca_eku = _cert_eku_set( $chain->[$i] );
      next unless $ca_eku;                                 # no EKU ext = no limit
      next if $ca_eku->{'2.5.29.37.0'};                    # anyEKU = no limit
      # vendor purposes this constraining CA does not list are exempt (note only)
      $vendor{$_} = 1 for grep { !$is_pkix->($_) && !$ca_eku->{$_} } keys %$leaf_eku;
      my @forbid = grep { !$ca_eku->{$_} } keys %survive;  # standard purposes it forbids
      next unless @forbid;
      delete @survive{@forbid};
      $dropped{$_} = 1 for @forbid;
      push @restrict, '&laquo;' . esc( _cn_of_der( $chain->[$i] ) ) . '&raquo; (allows '
                    . esc( join( ', ', map { _eku_label($_) } sort keys %$ca_eku ) ) . ')';
    }
    if ( keys %dropped )
    {
      my $drop_txt = esc( join( ', ', map { _eku_label($_) } sort keys %dropped ) );
      my $by_txt   = join( '; ', @restrict );
      if ( keys %survive )
      {
        $eku_drop = $drop_txt . ' not permitted by ' . $by_txt
                  . ' &ndash; dropped, but the certificate stays valid for '
                  . esc( join( ', ', map { _eku_label($_) } sort keys %survive ) );
      }
      else
      {
        $eku_fail = '&laquo;' . esc( _cn_of_der( $chain->[0] ) ) . '&raquo; asserts '
                  . $drop_txt . ', none permitted by ' . $by_txt
                  . ' &ndash; no usable TLS/PKIX EKU remains after nesting';
      }
    }
    if ( keys %vendor )
    {
      $eku_vnote = 'vendor/application EKU '
                 . esc( join( ', ', map { _eku_label($_) } sort keys %vendor ) )
                 . ' is not enumerated by the issuing CA (expected &ndash; validated by its '
                 . 'own ecosystem, e.g. Intel AMT firmware, not by chain nesting)';
    }
  }
  my $ce_strict = $STRICT_CRITICAL_EXT ? 1 : 0;

  #--- certificate-policy continuity (display only; RFC 5280 6.1 subset) -----
  # Shows which policy OIDs run contiguously leaf->root (anyPolicy acts as a
  # wildcard at a level). The full policy tree / mappings / constraints are NOT
  # processed - this is informational, never a reject.
  my @pol_sets = map { _cert_policies( $chain->[$_] ) } 0 .. $n - 2;
  my ( $pol_detail, $pol_warn );
  if ( !grep { defined } @pol_sets )
  {
    $pol_detail = 'no certificate policies in the chain';
  }
  else
  {
    my $leaf_pol = $pol_sets[0];
    my @cand = $leaf_pol ? grep { $_ ne '2.5.29.32.0' } keys %$leaf_pol : ();
    my @cont;
    for my $P (@cand)
    {
      my $ok = 1;
      for my $s (@pol_sets) { $ok = 0, last unless $s && ( $s->{$P} || $s->{'2.5.29.32.0'} ); }
      push @cont, $P if $ok;
    }
    if (@cont)
    {
      $pol_detail = 'policy ' . esc( join( ', ', map { _policy_label($_) } sort @cont ) )
                  . ' present leaf&rarr;root';
    }
    elsif ( $leaf_pol && $leaf_pol->{'2.5.29.32.0'} )
    {
      $pol_detail = 'leaf asserts anyPolicy';
    }
    else
    {
      $pol_detail = 'certificate policies present but not continuous to the root '
                  . '(not enforced)';
      $pol_warn = 1;
    }
  }

  my ( $nc_ok, $pl_ok, $ku_ok ) = ( !$nc_fail, !$pl_fail, !$ku_fail );
  my $perm_sum = @perm_dns_summary
      ? ' (' . join( ', ', @perm_dns_summary[ 0 .. ( @perm_dns_summary > 3 ? 2 : $#perm_dns_summary ) ] )
            . ( @perm_dns_summary > 3 ? ', &hellip;' : '' ) . ')'
      : '';
  my @checks = (
    { name => 'Name constraints', ok => $nc_ok,
      detail => $nc_ok ? ( $nc_seen ? "every subject/SAN inside permitted subtrees$perm_sum"
                                    : 'no name constraints in chain' )
                       : $nc_fail },
    { name => 'Path length', ok => $pl_ok,
      detail => $pl_ok ? ( defined $tightest
                            ? "within every pathLenConstraint (tightest pathlen:$tightest)"
                            : 'no path-length constraint in chain' )
                       : $pl_fail },
    { name => 'CA certificate', ok => $ku_ok,
      detail => $ku_ok ? 'every issuer asserts basicConstraints cA:TRUE (and keyCertSign where KeyUsage is present)'
                       : $ku_fail },
    { name => 'Critical extensions',
      ok   => ( $uce && $ce_strict ) ? 0 : 1,
      warn => ( $uce && !$ce_strict ) ? 1 : 0,
      detail => $uce
          ? ( ( $uce->{why}
                  ? 'unparsable critical ' . esc( $uce->{why} ) . ' extension <code>'
                  : 'unprocessed critical extension <code>' )
            . esc( $uce->{oid} ) . '</code> in &laquo;' . esc( $uce->{cn} ) . '&raquo;'
            . ( $ce_strict ? '' : ' &ndash; not enforced (set STRICT_CRITICAL_EXT=1 to reject)' ) )
          : 'every critical extension in the path is recognized' },
    { name => 'Certificate policies', ok => 1, warn => ( $pol_warn ? 1 : 0 ),
      detail => $pol_detail },
  );
  if ($leaf_eku)                                           # only when the leaf has an EKU
  {
    my ( $eok, $ewarn, $edetail );
    if ( $leaf_eku->{'2.5.29.37.0'} )                      # leaf = anyEKU: no nesting limit
    {
      ( $eok, $ewarn, $edetail ) = ( 1, 0, 'leaf asserts anyExtendedKeyUsage (no EKU restriction)' );
    }
    elsif ($eku_fail)                                      # empty intersection -> genuine failure
    {
      $eok     = $ENFORCE_EKU ? 0 : 1;
      $ewarn   = $ENFORCE_EKU ? 0 : 1;
      $edetail = $eku_fail . ( $ENFORCE_EKU ? '' : ' &ndash; not enforced (ENFORCE_EKU is off)' );
    }
    elsif ($eku_drop)                                      # partial drop -> caution, never a reject
    {
      ( $eok, $ewarn, $edetail ) = ( 1, 1, $eku_drop );
    }
    else
    {
      ( $eok, $ewarn, $edetail ) = ( 1, 0, 'leaf EKU is permitted by every constraining CA' );
    }
    $edetail .= '; ' . $eku_vnote if $eku_vnote;           # vendor EKUs: informational
    push @checks, {
      name => 'Extended Key Usage', ok => $eok, warn => $ewarn, detail => $edetail,
    };
  }

  my $overall = $nc_ok && $pl_ok && $ku_ok
      && !( $uce && $ce_strict )
      && !( $eku_fail && $ENFORCE_EKU );
  return { ok => $overall, checks => \@checks };
}

sub verify_trust_store
{
  my ( $leaf_der, $others, $trusted_der ) = @_;
  my %trusted_fp   = map { _fp($_) => 1 } @$trusted_der;
  # Index anchors by public key (SPKI) too: a cross-signed CA shares its key with
  # the self-signed root in the store, so the chain can stop at that CA as
  # trusted instead of being dragged up a legacy cross-sign to a missing anchor.
  my %trusted_spki = map { my $s = _spki_fp($_); length $s ? ( $s => 1 ) : () } @$trusted_der;
  # F2 gap 3: a root is one whose Subject==Issuer AND whose self-signature
  # verifies - not DN equality alone, which an attacker can forge to stop the
  # walk early.
  my $self_signed_der = sub {
    my $der = shift;
    my $cd = eval { Crypt::X509->new( cert => $der ) };
    ( $cd && !$cd->error && _self_signed($cd) && cert_signed_by( $der, $der ) ) ? 1 : 0;
  };
  my @pool = ( @$others, ( map { $_->{der} } @{ ca_cache_list() } ), @$trusted_der );
  # F2 gap 2 + F6: the LEAF is trusted only by an exact fingerprint match against
  # an anchor (the pasted cert IS a trusted root); the SPKI shortcut must NOT
  # apply to the leaf, only to issuers reached through a verified signature. From
  # the leaf, climb with full backtracking so a planted look-alike issuer cannot
  # hide a genuine path to an anchor (see _trust_climb).
  my %seen = ( _fp($leaf_der) => 1 );
  my $budget = 400;               # total node expansions across all branches
  # RFC 5280 acceptance: a signature path that reaches an anchor is accepted only
  # if it also passes name-constraint / path-length / key-usage validation. The
  # first passing path is kept; the first failing one is remembered so the box
  # can explain a rejection when NO path validates. (%report closes over both.)
  my %report;
  my $accept = sub {
    my $full  = shift;
    my $vinfo = eval { rfc5280_validate($full) };
    # S5: fail CLOSED. If the validator dies (or returns nothing), the path is
    # NOT accepted - an unverifiable path is treated as a failed one, never a
    # pass, so a parsing hiccup can never upgrade a chain to TRUSTED.
    unless ( ref $vinfo )
    {
      $vinfo = { ok => 0, checks => [
        { name => 'Path validation', ok => 0,
          detail => 'the chain could not be fully validated (internal error)' } ] };
    }
    if ( $vinfo->{ok} ) { $report{ok} = $vinfo; return 1; }
    $report{fail} //= $vinfo;
    return 0;
  };
  my ( $reached, $chain ) = _trust_climb(
      $leaf_der, \@pool, \%trusted_fp, \%trusted_spki, $self_signed_der, \%seen, 20, 0, \$budget, [], $accept );
  my $vinfo = $reached ? $report{ok} : $report{fail};       # undef if no path at all
  return ( $reached, $chain, $vinfo );
}

# Validity over a set of chain DERs: '', 'expired' or 'not yet valid' (store-
# independent - the dates are a property of the certificates, not the anchors).
sub chain_validity
{
  my $ders = shift;
  for my $c (@$ders)
  {
    my $d = eval { Crypt::X509->new( cert => $c ) };
    next if !$d || $d->error;
    my $na = eval { $d->not_after };
    my $nb = eval { $d->not_before };
    return 'expired'       if defined $na && $na =~ /^\d+$/ && time > $na;
    return 'not yet valid' if defined $nb && $nb =~ /^\d+$/ && time < $nb;
  }
  return '';
}

# render a "Trust verification" section: for each end-entity leaf, a table of
# TRUSTED / UNTRUSTED against EVERY available trust store, plus one validity and
# one browser-distrust note. Gated by the "Validate trust" checkbox.
sub trust_section
{
  my $meta = shift;
  return '' unless $HAVE_PK;
  return '' unless $VALIDATE_TRUST;                 # "Validate trust" unchecked
  my @c = grep { defined && defined $_->{der} } @$meta;
  return '' unless @c;
  # A trust-table "leaf" is an END-ENTITY: the subject whose trust a browser
  # would actually judge. Intermediates and roots are CA certificates and must
  # not get their own row (they are issuers in the chain, not the thing being
  # validated). Select by CA-ness (basicConstraints cA / keyCertSign), which is
  # robust - matching issuer-DN against subject-DN strings fails when a chain
  # cert came from the CA cache and its DN is formatted differently.
  my @leaves = grep { !$_->{selfsigned} && !cert_is_ca( $_->{der} ) } @c;
  # Fallbacks for uploads with no end-entity: an intermediate on its own, then
  # a self-signed root on its own (a membership check - "is my root trusted?").
  @leaves = grep { !$_->{selfsigned} } @c unless @leaves;
  @leaves = @c unless @leaves;
  return '' unless @leaves;

  # Deduplicate leaves by fingerprint. A PKCS#12 bag can legitimately carry the
  # same end-entity certificate twice (keystore leaf + chain copy); the chain
  # graphic shows that faithfully, but the trust table judges a *certificate*,
  # so two identical rows would only repeat the same verdict. Keep first order.
  {
    my ( %seen_leaf, @uniq );
    for my $l (@leaves)
    {
      my $fp = _fp( $l->{der} );
      next if $seen_leaf{$fp}++;
      push @uniq, $l;
    }
    @leaves = @uniq;
  }

  my @stores = trust_stores();
  return '' unless @stores;                         # nothing to validate against

  my %cls = ( trusted => 'st-success', untrusted => 'rev-unknown',
              expired => 'st-failed', 'not yet valid' => 'rev-unknown' );
  my $multi  = ( @leaves > 1 );
  my $blocks = '';
  for my $leaf (@leaves)
  {
    my @others = map { $_->{der} } grep { $_ != $leaf } @c;
    my @leaf_sct = sort { $a <=> $b } _sct_timestamps( $leaf->{der} );   # ms
    my $sct_epoch = @leaf_sct ? int( $leaf_sct[0] / 1000 ) : undef;

    my %allchain;                                   # union of every store's chain (diagram)
    my @results;
    for my $st (@stores)
    {
      my ( $reached, $chain, $vinfo ) =
          verify_trust_store( $leaf->{der}, \@others, trust_store_ders( $st->{path} ) );
      $allchain{ _fp($_) } = $_ for @$chain;
      # Browser distrust is judged against THIS store's OWN built path (its best
      # path to an anchor), never the union of all stores: a store that reaches a
      # trusted modern root must not be marked distrusted because a distrusted
      # legacy root appears only in another store's path or in the cache - the
      # cross-sign case (e.g. a leaf that validates via Sectigo R46 but also has a
      # cross-signed path to USERTrust RSA). SCTNotAfter is Chrome-only and full
      # 'off' distrust hits Chrome+Mozilla; dinfo->{stores} says which, and the row
      # below also checks that THIS store's browser is among them.
      my $sdi = chain_distrust_info( $chain, $sct_epoch );
      # A defined $vinfo with reached=0 means a signature path reached an anchor
      # but RFC 5280 path validation rejected it (REJECTED, not UNTRUSTED).
      push @results, { key => $st->{key}, label => $st->{label}, reached => $reached,
                       rejected => ( !$reached && $vinfo ) ? 1 : 0, vinfo => $vinfo,
                       chain => $chain, dinfo => $sdi };
    }
    my $validity = chain_validity( [ values %allchain ] );
    # The distrust note and the multi-purpose advisory speak for whichever store
    # actually hit a distrust-listed root (if any), so a genuinely-distrusted path
    # is still explained while a cert that validates cleanly everywhere stays quiet.
    my ($da)   = grep { $_->{dinfo}{active} } @results;
    my ($dany) = grep { length( $_->{dinfo}{msg} // '' ) } @results;
    my $dinfo  = $da ? $da->{dinfo} : ( $dany ? $dany->{dinfo} : { active => 0, stores => {}, msg => '' } );
    my $dnote    = $dinfo->{msg};
    # Provenance: when the verdict used the built-in fallback date rather than the
    # primed chrome_distrust.tsv, say so (a stale fallback must not pass silently).
    $dnote .= qq{ (built-in distrust date, as of $CT_DISTRUST_ASOF; prime chrome_distrust.tsv for the authoritative value)}
        if length $dnote && $dinfo->{builtin};
    # Multi-purpose / single-purpose-root advisory for a TLS server leaf.
    my $mpnote   = _multipurpose_eku_note( $leaf->{der}, $dinfo );

    # Cross-sign fork advisory: the stores' paths end at MORE THAN ONE distinct
    # terminal root (leaf..root order, so the last cert is the anchor) and at
    # least one of those roots is distrusted. A client's verdict then depends on
    # which path it builds, so the server should serve the chain that reaches the
    # trusted root. Gated on >=2 distinct roots so a single distrusted-root cert
    # (no trusted alternative, e.g. a USERTrust-only vPro cert) is NOT told to
    # "serve the modern chain" - it has none and must be reissued instead.
    my $forknote = '';
    {
      my %roots_seen;
      for my $r (@results)
      {
        next unless $r->{reached} && $r->{chain} && @{ $r->{chain} };
        $roots_seen{ _fp( $r->{chain}[-1] ) } = 1;
      }
      my $has_distrust_path = grep { length( $_->{dinfo}{msg} // '' ) } @results;
      $forknote = 'This certificate has more than one trust path, ending at '
                . 'different roots (see the chain diagram), and their browser-trust '
                . 'status differs. Which result a client gets depends on the path it '
                . 'builds, so serve the intermediate chain that leads to the trusted '
                . 'root to stop clients falling back to a distrusted path.'
          if !length($validity) && ( keys %roots_seen ) >= 2 && $has_distrust_path;
    }

    my $rows = qq{<tr><th>Trust store</th><th>Result</th></tr>\n};
    for my $r (@results)
    {
      my ( $text, $cl );
      if ( length $validity )                       # global: expired / not yet valid
      {
        ( $text, $cl ) = ( uc $validity, $cls{$validity} || 'rev-detail' );
      }
      elsif ( $r->{rejected} )                       # path reached an anchor, failed §6.1
      {
        ( $text, $cl ) = ( 'REJECTED', 'st-failed' );
      }
      elsif ( !$r->{reached} )                       # chain reaches no anchor here
      {
        ( $text, $cl ) = ( 'UNTRUSTED', $cls{untrusted} );
      }
      elsif ( $r->{dinfo}{active} && $r->{dinfo}{stores}{ $r->{key} } )
      {
        # THIS store's own path reaches an anchor, but this browser distrusts the
        # certificate (e.g. Chrome's SCTNotAfter) - distinct from "not in the
        # store", and judged on this store's path, not the union.
        ( $text, $cl ) = ( $r->{dinfo}{label} || 'DISTRUSTED', 'st-failed' );
      }
      else                                           # reaches an anchor, trusted
      {
        ( $text, $cl ) = ( 'TRUSTED', $cls{trusted} );
      }
      $r->{verdict} = $text;
      my $extra = ( $text eq 'REJECTED' ) ? qq{ <span class="rev-detail">&mdash; path invalid</span>} : '';
      $rows .= row( esc( $r->{label} ),
          qq{<span class="$cl">} . esc($text) . qq{</span>} . $extra );
    }
    # capture a plain-text model of this table for the PDF report (report_pdf)
    @PDF_TRUST_ROWS = map { [ $_->{label}, $_->{verdict} // 'UNKNOWN' ] } @results;
    my $notes = '';
    $notes .= qq{<div class="conv-caution">Chain validity: } . esc($validity) . qq{.</div>}
        if length $validity;
    $notes .= qq{<div class="conv-caution">Browser distrust: } . esc($dnote) . qq{.</div>}
        if length $dnote;
    $notes .= qq{<div class="conv-caution">&#9888; } . esc($mpnote) . qq{</div>}
        if length $mpnote;
    $notes .= qq{<div class="conv-caution">&#9888; } . esc($forknote) . qq{</div>}
        if length $forknote;

    # Path validation (RFC 5280): one panel per leaf over the path that was built.
    # Prefer a failing result (so a rejection is explained); else the passing one.
    unless ( length $validity )
    {
      my ($pv) = map { $_->{vinfo} } grep { $_->{vinfo} && !$_->{vinfo}{ok} } @results;
      $pv ||= ( map { $_->{vinfo} } grep { $_->{vinfo} && $_->{vinfo}{ok} } @results )[0];
      if ($pv)
      {
        my $prows = qq{<tr><th>RFC 5280 check</th><th>Result</th></tr>\n};
        for my $c ( @{ $pv->{checks} } )
        {
          my ( $vt, $vcl ) =
                $c->{warn} ? ( '&#9888; CAUTION', 'rev-unknown' )
              : $c->{ok}   ? ( '&#10003; OK',     'st-success' )
              :              ( '&#10007; FAIL',   'st-failed' );
          $prows .= row( esc( $c->{name} ),
              qq{<span class="$vcl pv-verdict">$vt</span> }
            . qq{<span class="pv-detail">} . $c->{detail} . qq{</span>} );
        }
        $notes .= qq{<div class="pv-title">Path validation }
                . qq{<span class="pv-sub">(RFC 5280)</span></div>}
                . qq{<table class="kv pv-table">\n$prows</table>\n};
        unless ( $pv->{ok} )
        {
          my $any_trusted = grep { ($_->{verdict} || '') eq 'TRUSTED' } @results;
          $notes .= $any_trusted
            ? qq{<div class="rev-detail">A signature path to an anchor exists, but }
              . qq{RFC 5280 path validation rejects this path (see above).</div>}
            : qq{<div class="conv-caution pv-reject">A signature path to the anchor }
              . qq{exists, but RFC 5280 path validation rejects it &ndash; so the }
              . qq{certificate is <strong>not</strong> trusted.</div>};
        }
      }
    }

    # Over-length validity check, anchor-aware. The CA/B caps apply to publicly
    # trusted leaves; an internal certificate (not anchored in any public store)
    # has no fixed maximum, so we skip the cap and say why instead of warning.
    {
      my $pub  = grep { $_->{reached}
                        && $_->{key} =~ /^(?:configured|mozilla|chrome|microsoft|apple)$/
                      } @results;
      my $cust = grep { $_->{reached} && $_->{key} eq 'customer' } @results;
      my ( $nb, $na ) = ( $leaf->{not_before}, $leaf->{not_after} );
      if ( !$leaf->{is_ca} && defined $nb && defined $na && $na > $nb )
      {
        my $span = int( ( $na - $nb ) / 86400 );
        if ($pub)
        {
          my ( $cap, $win ) = validity_cap_for($nb);
          $notes .= qq{<div class="conv-caution">&#9888; }
                  . esc( _validity_msg( $span, $cap, $win ) ) . qq{.</div>}
              if defined $cap && $span > $cap;
        }
        elsif ($cust)
        {
          $notes .= qq{<div class="rev-detail">Anchored only in the customer }
                  . qq{trust store &ndash; treated as internal; }
                  . qq{validity-period check skipped.</div>};
        }
        else
        {
          $notes .= qq{<div class="rev-detail">No CA found in the public trust }
                  . qq{stores &ndash; considered internal; validity-period check }
                  . qq{skipped.</div>};
        }
      }

      # Dual-use EKU: serverAuth + clientAuth on a publicly-anchored leaf. The
      # Chrome Root Program / CA-Browser Forum SC-081 are removing clientAuth from
      # public TLS server certificates - a leaf issued on/after $CLIENTAUTH_SUNSET
      # must be serverAuth-only or Chrome rejects it. Only flagged when publicly
      # anchored: clientAuth on an internal cert (e.g. for mTLS) is legitimate.
      # This is an EKU rule; KeyUsage (digitalSignature/keyEncipherment) is unrelated.
      if ( !$leaf->{is_ca} && $pub )
      {
        my $eset = _cert_eku_set( $leaf->{der} );
        if ( $eset && $eset->{'1.3.6.1.5.5.7.3.1'} && $eset->{'1.3.6.1.5.5.7.3.2'} )
        {
          my $after = ( defined $nb && _ymd($nb) ge $CLIENTAUTH_SUNSET ) ? 1 : 0;
          $notes .= qq{<div class="conv-caution">&#9888; } . esc(
              $after
              ? "Dual-use EKU: this certificate asserts both serverAuth and clientAuth and "
              . "was issued on or after $CLIENTAUTH_SUNSET. The Chrome Root Program (CA/Browser "
              . "Forum SC-081) requires a publicly-trusted TLS server certificate issued on or "
              . "after that date to assert serverAuth only, so Chrome rejects one that still "
              . "carries clientAuth. Reissue it serverAuth-only; use a separate certificate from "
              . "a non-browser hierarchy if you need clientAuth for mutual TLS."
              : "Dual-use EKU: this certificate asserts both serverAuth and clientAuth. clientAuth "
              . "is being removed from publicly-trusted TLS server certificates (CA/Browser Forum "
              . "SC-081 / Chrome Root Program); a leaf issued on or after $CLIENTAUTH_SUNSET must "
              . "be serverAuth-only, so a future reissue will drop clientAuth. Browsers do not use "
              . "clientAuth on a server certificate; if you rely on it for mutual TLS, plan a "
              . "separate certificate from a non-browser hierarchy."
            ) . qq{.</div>};
        }
      }
    }
    my $head = $multi
        ? qq{<p class="rev-detail" style="margin:.7em 0 .2em"><strong>}
          . esc( chain_label( $leaf->{cn} ) || 'certificate' ) . qq{</strong></p>\n}
        : '';
    $blocks .= $head . qq{<table class="kv">\n$rows</table>\n} . $notes;
  }

  return qq{<div class="tool-section">\n}
       . qq{<h2 class="tool-section-title">Trust verification</h2>\n}
       . $blocks
       . qq{<p class="rev-detail">The chain is built with signature-verified }
       . qq{issuer resolution and checked against each available trust store.</p>\n}
       . qq{<ul class="rev-detail trust-legend">\n}
       . qq{<li><span class="st-success">TRUSTED</span> &mdash; a signature-verified }
       . qq{path from this certificate reaches a trust anchor held in this store.</li>\n}
       . qq{<li><span class="rev-unknown">UNTRUSTED</span> &mdash; no path from this }
       . qq{certificate reaches any anchor in this store; the store does not vouch }
       . qq{for it.</li>\n}
       . qq{<li><span class="st-failed">DISTRUSTED</span> &mdash; an anchor for this }
       . qq{chain is present, but the store actively rejects this certificate through }
       . qq{distrust metadata (e.g. Chrome's SCTNotAfter - see the note).</li>\n}
       . qq{<li><span class="st-failed">REJECTED</span> &mdash; a signature path reaches }
       . qq{an anchor, but RFC 5280 path validation fails, so the path is not }
       . qq{accepted.</li>\n}
       . qq{</ul>\n}
       . qq{<p class="rev-detail">The chain is checked for validity dates and for }
       . qq{RFC 5280 name constraints, path length, and CA capability }
       . qq{(<code>basicConstraints cA:TRUE</code> with <code>keyCertSign</code>); }
       . qq{certificate-policy processing and CT-log enforcement are not performed, }
       . qq{so a membership pass is not by itself a browser's verdict.</p>\n}
       . qq{</div>\n};
}

#------------------------------------------------------------------------------#
# main                                                                         #
#------------------------------------------------------------------------------#

# L2: clear the per-request trust-anchor DER cache at the start of every request.
# Under mod_perl the interpreter persists between requests, so without this a
# replaced or removed anchor would stay "trusted" until Apache reloaded.
%TRUST_DER_CACHE = ();
%CERT_SIGNED_MEMO = ();   # F4 signature-verification memo (bounded per request)

# A POST larger than $MAX_POST makes CGI.pm abort parsing and set cgi_error (a
# "413 Request Entity Too Large" string); the request then carries no params.
# Surface that as a proper error page instead of silently falling through to the
# empty landing screen, so the user understands why their upload "did nothing".
if ( my $cgierr = $query->cgi_error )
{
  page_head( $query, no_store => 1 );
  print "<h1>Request too large</h1>\n";
  print _result_topnav($query);
  my $mb = sprintf( '%.1f', $MAX_POST / ( 1024 * 1024 ) );
  print page_banner( 'error',
      '&#9888; ' . esc($cgierr) . ' &ndash; the request exceeds the '
    . "${mb}&nbsp;MiB limit (<code>MAX_POST</code>). Reduce the pasted input or "
    . 'the uploaded file(s) and try again.' );
  page_foot( $query, new_query => 1 );
  %CRL_MEM = ();
  exit 0;
}

if ( handle_download($query) ) { %CRL_MEM = (); exit 0; }
if ( viewer_pem_download($query) ) { %CRL_MEM = (); exit 0; }
if ( crl_csv_download($query) ) { %CRL_MEM = (); exit 0; }
if ( pdf_report_download($query) ) { %CRL_MEM = (); exit 0; }
if ( certs_report_download($query) ) { %CRL_MEM = (); exit 0; }
# Read-only config viewer. Accept both ?config (a bare keyword query, which CGI
# exposes via 'keywords', not as a param named 'config') and ?config=1 / ?tool=config.
# config_page() itself shows a "disabled" notice unless ALLOW_CONFIG_DISPLAY is on.
{
  my $want_config = defined $query->param('config');
  unless ($want_config)
  {
    my @kw = eval { $query->param('keywords') };
    $want_config = grep { defined && $_ eq 'config' } @kw;
  }
  if ($want_config) { config_page($query); %CRL_MEM = (); exit 0; }
}

# CSR generator: a separate screen reached from the per-certificate "New CSR"
# button. p_csr_go marks the generate submission; p_csr_cert (alone) the initial
# primed form. Both fully render and exit before the decode dispatch below.
if ( defined $query->param('p_csr_go') )   { csr_generate_page($query); %CRL_MEM = (); exit 0; }
if ( defined $query->param('p_csr_cert') ) { csr_form_page($query);     %CRL_MEM = (); exit 0; }
# The CSR tile (?tool=csr) opens the real entry mask directly - not the small
# launcher section - so it behaves like the "New CSR" button and p_csr_new.
if ( defined $query->param('p_csr_new')
     || _norm_tool( scalar $query->param('tool') ) eq 'csr' )
{ csr_form_page($query); %CRL_MEM = (); exit 0; }

# E-mail a generated CSR (opt-in; ALLOW_CSR_MAIL). The compose/preview/send
# flow fully renders and exits before the decode dispatch below.
if ( defined $query->param('p_mail') ) { csr_mail_page($query); %CRL_MEM = (); exit 0; }

# CMS / PKCS#7 decoder tile (?tool=cms or a p_cms submission). Renders its own
# page and exits before the certificate decode dispatch below.
if ( defined $query->param('p_cms')
     || _norm_tool( scalar $query->param('tool') ) eq 'cms' )
{ cms_decode_page($query); %CRL_MEM = (); exit 0; }

# JWK / JWKS viewer tile (?tool=jwk or a p_jwk submission). Own page, own exit.
if ( defined $query->param('p_jwk')
     || _norm_tool( scalar $query->param('tool') ) eq 'jwk' )
{ jwk_decode_page($query); %CRL_MEM = (); exit 0; }

# SSH Key-tools: a generate or convert submission renders its own results page
# (with the download panel) and exits. The empty ?tool=sshkey form is rendered
# by the shared tool-page frame via _form_sshkey, like the other tile forms.
if ( defined $query->param('p_sshkey_decode') )
{ sshkey_decode_page($query); %CRL_MEM = (); exit 0; }
if ( defined $query->param('p_sshkey_gen') || defined $query->param('p_sshkey_conv') )
{ sshkey_result_page($query); %CRL_MEM = (); exit 0; }
if ( defined $query->param('p_sshaudit') )
{ ssh_audit_page($query); %CRL_MEM = (); exit 0; }
if ( defined $query->param('ssh_ratings') )
{ ssh_audit_ratings_page($query); %CRL_MEM = (); exit 0; }

# Input may be pasted text and/or uploaded files, each of which may be PEM,
# PKCS#7, or binary DER. normalize_blob() converts everything to PEM text; the
# results are concatenated and any text outside BEGIN/END markers is ignored.
my $cert_in = '';
{
  my @fhs = eval { $query->upload('p_pemfiles') };
  for my $fh (@fhs)
  {
    next unless $fh;
    local $/;
    binmode $fh;
    my $d = <$fh>;
    $cert_in .= "\n" . normalize_blob($d) if defined $d && length $d;
  }
}
{
  my $t = $query->param('p_cert');
  $cert_in .= "\n" . normalize_blob($t) if defined $t && length $t;
}
{
  # Cisco IOS / IOS-XE / ASA configuration: pasted text and/or uploaded file(s)
  # carrying hex-DER certificates. Extract each to PEM so it flows through the
  # normal decode pipeline below. Falls back to normalize_blob() when the input
  # has no Cisco certificate blocks (e.g. the user pasted plain PEM here).
  my $cisco = '';
  my @cfhs = eval { $query->upload('p_ciscofiles') };
  for my $fh (@cfhs)
  {
    next unless $fh;
    local $/;
    binmode $fh;
    my $d = <$fh>;
    $cisco .= "\n" . $d if defined $d && length $d;
  }
  my $ct = $query->param('p_ciscotext');
  $cisco .= "\n" . $ct if defined $ct && length $ct;
  if ( $cisco =~ /\S/ )
  {
    my $pem = _cisco_to_pem($cisco);
    $pem = normalize_blob($cisco) if $pem !~ /\S/;
    $cert_in .= "\n" . $pem if $pem =~ /\S/;
  }
}

# optional hostname to check against each certificate's SAN / CN
$CHECK_HOST = $query->param('p_hostname');
$CHECK_HOST = '' unless defined $CHECK_HOST;
$CHECK_HOST =~ s/^\s+|\s+$//g;

# strict identity (SAN only, no CN fallback) and the optional validation purpose
$IDENTITY_STRICT = $query->param('p_strict_identity') ? 1 : 0;
$CHECK_PURPOSE = $query->param('p_purpose');
$CHECK_PURPOSE = '' unless defined $CHECK_PURPOSE && $PURPOSE_OID{$CHECK_PURPOSE};

# "Validate trust" checkbox (default on). A hidden companion field (p_trustseen)
# marks a real form submission, so an un-ticked box reads as off while a fresh
# page (no companion) keeps the default-on.
if ( defined $query->param('p_trustseen') )
{
  $VALIDATE_TRUST = $query->param('p_validatetrust') ? 1 : 0;
}
else { $VALIDATE_TRUST = 1; }

my $pfx_name = $query->param('p_pfx');

if ( defined $pfx_name && length $pfx_name )
{
  #-----------------------------------------------------------------------#
  # PKCS#12 / PFX decode (HTTPS only - contains a private key)             #
  #-----------------------------------------------------------------------#
  page_head( $query, no_store => 1 );
  print "<h1>PKCS#12 / PFX decode</h1>\n";
  print _result_topnav($query);

  if ( !is_https($query) )
  {
    print qq{<div class="cert-error">PKCS#12 / PFX files are only processed over }
        . qq{HTTPS. This connection is not secure.</div>\n};
    print qq{<p class="action-row"><a class="btn" href="/cgi-bin/}
        . esc($ProgName) . qq{">New query</a></p>\n};
  }
  elsif ( !$HAVE_PKCS12 )
  {
    print qq{<div class="cert-error">PKCS#12 decoding unavailable &ndash; Perl }
        . qq{module <code>Crypt::OpenSSL::PKCS12</code> is not installed.</div>\n};
    print qq{<p class="action-row"><a class="btn" href="/cgi-bin/}
        . esc($ProgName) . qq{">New query</a></p>\n};
  }
  else
  {
    my $pass = $query->param('p_pfx_pass');
    my $fh   = eval { $query->upload('p_pfx') };
    my $der  = '';
    if ($fh) { local $/; binmode $fh; $der = <$fh>; $der = '' unless defined $der; }

    if ( $der eq '' )
    {
      print qq{<div class="cert-error">The uploaded file is empty or could not be }
          . qq{read.</div>\n};
      print qq{<p class="action-row"><a class="btn" href="/cgi-bin/}
          . esc($ProgName) . qq{">New query</a></p>\n};
    }
    else
    {
      my $do_crl = _net_crl_wanted($query);
      _pdf_rows_reset();   # fresh for this PFX
      my ( $h, $meta ) = decode_pfx( $der, $pass, $do_crl );
      print intercept_banner( [ map { $_->{der} } grep { $_->{der} } @{ $meta || [] } ] );
      print dup_cert_banner($meta);
      print $h;
      # @pdf_meta mirrors $meta_full but carries the cert_fields() model on every
      # entry (the cache-completed certs are re-decoded below for display anyway),
      # so report_pdf can render the full chain.
      my $meta_full = complete_meta_with_cache($meta);
      my @pdf_meta  = @{ $meta || [] };
      for my $m ( @$meta_full )
      {
        next unless $m->{from_cache} && defined $m->{der};
        my ( $hc, $mc ) = decode_one( MIME::Base64::encode_base64( $m->{der} ), $m->{idx}, 0, 1, 0, $m->{from_aia} );
        print $hc;
        push @pdf_meta, $mc if $mc;
      }
      print chain_controls( $meta_full );
      emit_pdf_report_button( $query, \@pdf_meta,
          source => 'Source: PKCS#12 / PFX container.',
          detail => 'Full report of this PFX (all certificates, trust, revocation, private key).' );
      print ocsp_section($meta) if _net_ocsp_wanted($query);
      print revocation_timing_html();
      if ( $query->param('p_allowconv') )
      {
        my $c = pfx_components( $der, $pass );
        conversion_panel( $query, $c ) if $c;
      }
      else
      {
        # a PFX always carries a key; explain how to enable re-export
        print conv_disabled_notice();
      }
    }
  }

  page_foot( $query, new_query => 1 );
}
elsif ( length( $query->param('p_jks') // '' ) )
{
  #-----------------------------------------------------------------------#
  # Java KeyStore (JKS / JCEKS) import                                     #
  #   Tier A (all certs) needs only the store password; Tier B reads the   #
  #   key over HTTPS (shows its public parameters like a PFX decode), and  #
  #   the download panel is additionally gated by "Allow conversion".      #
  #-----------------------------------------------------------------------#
  page_head( $query, no_store => 1 );
  print "<h1>Java KeyStore (JKS / JCEKS) import</h1>\n";
  print _result_topnav($query);

  if ( !$HAVE_KEYTOOL && !$HAVE_JKS_PERL )
  {
    print qq{<div class="cert-error">Java KeyStore import is unavailable &ndash; }
        . qq{neither <code>keytool</code> (set <code>\$KEYTOOL</code>) nor the }
        . qq{pure-Perl engine (CryptX) is available.</div>\n};
    print qq{<p class="action-row"><a class="btn" href="/cgi-bin/}
        . esc($ProgName) . qq{">New query</a></p>\n};
  }
  elsif ( !is_https($query) )
  {
    # L5: a keystore and its store password must not be processed over plain
    # HTTP (the PFX path already refuses this).
    print qq{<div class="cert-error">A keystore and its store password must be }
        . qq{sent over HTTPS. This connection is not secure, so the keystore was }
        . qq{not processed.</div>\n};
    print qq{<p class="action-row"><a class="btn" href="/cgi-bin/}
        . esc($ProgName) . qq{">New query</a></p>\n};
  }
  else
  {
    my $fh  = eval { $query->upload('p_jks') };
    my $der = '';
    if ($fh) { local $/; binmode $fh; $der = <$fh>; $der = '' unless defined $der; }

    my $type = jks_detect_type($der);
    if ( $der eq '' )
    {
      print qq{<div class="cert-error">The uploaded file is empty or could not be }
          . qq{read.</div>\n};
    }
    elsif ( !defined $type )
    {
      print qq{<div class="cert-error">This is not a JKS or JCEKS keystore }
          . qq{(bad magic number). }
          . ( substr( $der, 0, 1 ) eq "\x30"
              ? qq{It looks like a PKCS#12 file &ndash; use the PFX upload instead.}
              : qq{BKS/UBER and other provider formats are not supported.} )
          . qq{</div>\n};
    }
    else
    {
      my $do_crl = _net_crl_wanted($query);
      _pdf_rows_reset();   # fresh for this keystore
      my ( $h, $meta, $conv ) = decode_jks(
          $der, $type,
          scalar $query->param('p_jks_storepass'),
          scalar $query->param('p_jks_keypass'),
          scalar $query->param('p_jks_alias'),
          $do_crl, is_https($query), _jks_engine($query) );
      print intercept_banner( [ map { $_->{der} } grep { $_->{der} } @{ $meta || [] } ] );
      print $h;

      # @pdf_meta mirrors $meta_full with the cert_fields() model on every entry
      # (cache-completed certs are re-decoded below for display), for report_pdf.
      my $meta_full = complete_meta_with_cache($meta);
      my @pdf_meta  = @{ $meta || [] };
      for my $m ( @$meta_full )
      {
        next unless $m->{from_cache} && defined $m->{der};
        my ( $hc, $mc ) = decode_one( MIME::Base64::encode_base64( $m->{der} ), $m->{idx}, 0, 1, 0, $m->{from_aia} );
        print $hc;
        push @pdf_meta, $mc if $mc;
      }

      # Decode the extracted private key now (if one was extracted) so its row is
      # in @PDF_KEY_ROWS before the PDF button. The button then sits in the same
      # place as on the PFX page (right after trust, above the OCSP box); the key's
      # HTML is held and printed in the Private-key section further down.
      my $jks_key_html;
      if ( $conv && $conv->{components} )
      {
        my $k = $conv->{components}{key};
        if ( defined $k && length $k )
        {
          my ($klabel) = $k =~ /-----BEGIN (.*?)-----/;
          $jks_key_html = decode_key( $k, $klabel || 'PRIVATE KEY', 1, undef );
        }
      }

      print chain_controls( $meta_full );
      emit_pdf_report_button( $query, \@pdf_meta,
          source => "Source: Java KeyStore ($type).",
          detail => 'Full report of this keystore (all certificates, trust, revocation, private key).' );
      # Every certificate in the keystore as one PEM bundle. Shown for any
      # keystore with certs - including a pure truststore (no private key), the
      # case the single-identity store exports below cannot cover.
      emit_all_certs_button( $query, $meta );
      print ocsp_section($meta) if _net_ocsp_wanted($query);
      print revocation_timing_html();

      if ( $conv )
      {
        $POST_CONTROLS_CONTENT = 1;      # the $conv branch always renders a section
        if ( $conv->{need_https} )
        {
          print qq{<div class="tool-section conv-section">\n}
              . qq{<h2 class="tool-section-title">Private key</h2>\n}
              . qq{<div class="conv-caution">A private key is present in this }
              . qq{keystore. Connect over <strong>HTTPS</strong> to read its }
              . qq{parameters or extract it.</div>\n</div>\n};
        }
        elsif ( $conv->{error} )
        {
          print qq{<div class="tool-section conv-section">\n}
              . qq{<h2 class="tool-section-title">Conversion / download</h2>\n}
              . qq{<div class="conv-caution">} . esc( $conv->{error} ) . qq{</div>\n}
              . qq{</div>\n};
        }
        elsif ( $conv->{components} )
        {
          # show the extracted key's public parameters (never the private key
          # itself), the same view a PFX decode gives. The HTML was built above
          # (so the PDF key row is ready before the export button); print it here,
          # where the section belongs. Then, as for a PFX, the download buttons
          # appear only when "Allow conversion" is ticked.
          print $jks_key_html if defined $jks_key_html;
          if ( $query->param('p_allowconv') ) { conversion_panel( $query, $conv->{components}, $conv->{alias} ); }
          else                                { print conv_disabled_notice(); }
        }
      }
    }
  }

  page_foot( $query, new_query => 1 );
}
elsif ( length( $query->param('p_host') // '' ) )
{
  #-----------------------------------------------------------------------#
  # Online certificate check: fetch and decode a live server's chain.     #
  #-----------------------------------------------------------------------#
  page_head( $query, no_store => 1 );
  print "<h1>Online certificate check</h1>\n";
  print _result_topnav($query);

  if ( !$ENABLE_ONLINE_CHECK )
  {
    print qq{<div class="cert-error">The online certificate check is disabled on }
        . qq{this server (<code>\$ENABLE_ONLINE_CHECK</code> is off).</div>\n};
  }
  elsif ( !$HAVE_OPENSSL )
  {
    print qq{<div class="cert-error">The online check needs the <code>openssl</code> }
        . qq{binary, which was not found.</div>\n};
  }
  elsif ( !_same_origin_post($query) )
  {
    # F6: the online check makes the server open an outbound connection, so it
    # runs only for a same-origin POST (the form submits POST). A cross-origin
    # request, or a GET carrying ?p_host=..., just re-shows the form - the server
    # never connects out on someone else's behalf.
    _form_online($query);
  }
  else
  {
    my $starttls = lc( $query->param('p_starttls') // '' );
    $starttls = '' unless $starttls =~ /^(?:smtp|imap|pop3|ftp)$/;   # 1.0.2u set
    my %defport = ( '' => 443, smtp => 587, imap => 143, pop3 => 110, ftp => 21 );
    my ( $host, $port, $perr ) =
        _split_host_port( scalar $query->param('p_host'), $defport{$starttls} );

    # Routing follows the proxy config + LOCAL_NETWORK automatically. The online
    # check offers a per-request override (p_proxy_mode): 'direct' forces a direct
    # connection even for a host that would be proxied; 'proxy' forces the proxy
    # even for a host in LOCAL_NETWORK (reaches a split-horizon internal host the
    # proxy can see but direct cannot). 'auto' (default) follows the config. The
    # legacy p_no_proxy=1 still maps to 'direct'. Revocation lookups ignore this
    # and follow the configured proxy/excludes (with an automatic fallback).
    my $pmode = $query->param('p_proxy_mode');
    $pmode = ( $query->param('p_no_proxy') ? 'direct' : 'auto' )
        unless defined $pmode && $pmode =~ /^(?:auto|direct|proxy)$/;
    my $no_proxy    = ( proxy_active() && $pmode eq 'direct' ) ? 1 : 0;
    my $force_proxy = ( proxy_active() && $pmode eq 'proxy'  ) ? 1 : 0;
    my $do_crl     = _net_crl_wanted($query);
    my $want_trace = ( $query->param('p_trace') && openssl_has_trace() ) ? 1 : 0;

    if ( defined $perr )
    {
      print qq{<div class="cert-error">} . esc($perr) . qq{</div>\n};
      _form_online($query);   # re-show the form, prefilled, so input isn't lost
    }
    else
    {
      my $t_fetch = _now();
      my ( $ders, $err, $info ) =
          online_fetch_chain( $host, $port, $starttls, $no_proxy, $ONLINE_TIMEOUT, $want_trace, $force_proxy );
      $ONLINE_FETCH_TIME = _now() - $t_fetch;
      if ( defined $err )
      {
        print qq{<div class="cert-error">}
            . esc("Could not fetch $host:$port") . qq{ &ndash; } . esc($err) . qq{</div>\n};
        _form_online($query);   # re-show the form, prefilled, so input isn't lost
      }
      else
      {
        print intercept_banner($ders);           # red banner if a proxy-minted cert
        $CHECK_HOST = $host;                     # drive the per-cert hostname match
        _pdf_rows_reset();                       # fresh for this online check
        my @srv = server_report_rows( $info,
            host => $host, port => $port, starttls => $starttls,
            ders => $ders, fetch_time => $ONLINE_FETCH_TIME );
        print server_box_html( \@srv );
        @PDF_SERVER_ROWS = @srv;                 # captured for the optional PDF report

        # Opt-in protocol/cipher inventory. Reuses the same target/routing that
        # fetched the chain above, so it is subject to the same SSRF vetting.
        # "Rate cipher suites" (p_ciphrate) implies the enumeration and adds the
        # Mozilla verdicts; it only rates when the feature is on and primed.
        my $want_rate = $RATE_CIPHERS && $query->param('p_ciphrate') && _cipher_policy();
        if ( $query->param('p_tlsenum') || $want_rate )
        {
          my $t_enum = _now();
          my ( $erows, $eerr ) =
              tls_enumerate( $host, $port, $starttls, $no_proxy, $ONLINE_TIMEOUT, $force_proxy );
          $TLS_ENUM_TIME = _now() - $t_enum;
          if ( defined $eerr )
          {
            print page_banner( 'warn', '&#9888; Protocol/cipher enumeration could '
                . 'not run: ' . esc($eerr) );
          }
          else
          {
            print tls_enum_section( $erows, $TLS_ENUM_TIME, $want_rate ? 1 : 0 );
            @PDF_CIPHER_ROWS  = @$erows;          # captured for the optional PDF report
            $PDF_CIPHER_RATED = $want_rate ? 1 : 0;
          }
        }

        my ( $h, $meta, $missing ) = decode_chain_section( $ders, $do_crl );

        # The server's job is to send the full chain minus the root. If an
        # intermediate had to be backfilled from the cache, the server is
        # misconfigured - say so loudly and name the missing cert, rather than
        # quietly presenting a chain the server did not actually serve.
        if ( $missing && @$missing )
        {
          print qq{<div class="chain-warn" role="alert">\n};
          print qq{<strong>&#9888; Incomplete chain &ndash; the server is misconfigured.</strong> }
              . qq{It did not send }
              . ( @$missing == 1 ? qq{this intermediate certificate}
                                 : qq{these intermediate certificates} )
              . qq{, which a TLS client needs to build a path to a trusted root:\n};
          print qq{<ul>\n};
          for my $m (@$missing)
          {
            my $li = qq{<span class="v-mono">} . esc( $m->{cn} ) . qq{</span>};
            $li .= qq{ &mdash; issuer of } . esc( $m->{needed_by} ) if length $m->{needed_by};
            print qq{<li>$li</li>\n};
          }
          print qq{</ul>\n};
          print qq{Clients that do not already cache the missing intermediate(s) may fail to }
              . qq{validate this server (the common &ldquo;works in one browser, fails in another&rdquo; }
              . qq{symptom). The certificates below marked <em>Cached</em> were filled in from this }
              . qq{tool&#39;s local CA cache for analysis &ndash; they are <strong>not</strong> what the }
              . qq{server sent. Fix the server to present the full chain (leaf + all intermediates).\n};
          print qq{</div>\n};
        }

        print $h;
        print chain_controls( $meta );
        emit_pdf_report_button( $query, $meta,
            host   => "$host:$port",
            source => "Source: live TLS connection to $host:$port.",
            detail => 'Full report of this check (server, protocols & ciphers, certificates, trust).' );
        print ocsp_section($meta) if _net_ocsp_wanted($query);
        print revocation_timing_html();
      }
    }
  }

  page_foot( $query, new_query => 1 );
}
elsif ( defined $cert_in && length $cert_in )
{
  #-----------------------------------------------------------------------#
  # decode page                                                           #
  #-----------------------------------------------------------------------#
  my $do_crl     = _net_crl_wanted($query);
  my $password   = $query->param('p_pass');
  my $https      = is_https($query);
  my @blocks     = extract_blocks($cert_in);       # certificates + CSRs
  my @key_blocks = extract_key_blocks($cert_in);   # private keys
  my @crl_blocks = extract_crl_blocks($cert_in);   # X.509 CRLs

  # no-store header whenever private-key material is involved
  page_head( $query, no_store => ( @key_blocks ? 1 : 0 ) );
  print( $REQ_TOOL eq 'cisco'
       ? "<h1>Cisco configuration &ndash; extracted certificates</h1>\n"
       : "<h1>PEM CER Decode &ndash; Public Key</h1>\n" );
  print _result_topnav($query);

  # Arrived here from "Cancel" on the New CSR screen: only the certificate was
  # carried back, so flag that any private key / password-protected material of
  # the original source (a PFX bag, a keystore) is deliberately not re-shown.
  if ( $query->param('p_cancel_return') )
  {
    print page_banner( 'info',
        '&#9432; Returned the certificate only. Any private key or '
      . 'password-protected contents from the original source '
      . '(e.g. a PKCS#12/PFX or Java keystore) were not carried back by '
      . 'Cancel &ndash; reopen that file to see them again.' );
  }

  # Bound the number of PEM blocks per request (independent of the byte cap):
  # thousands of tiny blocks would each cost a parse + fingerprint + O(N^2)
  # chain sort. Refuse the whole request rather than decode a flood.
  my $too_many = 0;
  {
    my $n = scalar(@blocks) + scalar(@key_blocks) + scalar(@crl_blocks);
    if ( $MAX_BLOCKS > 0 && $n > $MAX_BLOCKS )
    {
      $too_many = 1;
      @blocks = @key_blocks = @crl_blocks = ();
      print qq{<div class="cert-error">Too many PEM blocks in the input }
          . qq{($n found; the limit is $MAX_BLOCKS per request). Please split }
          . qq{the input and submit fewer certificates at a time.</div>\n};
    }
  }

  if ( !$too_many && !@blocks && !@key_blocks && !@crl_blocks )
  {
    # Friendly hint for the common "wrong ecosystem" paste: an OpenSSH key is not
    # X.509, so it never matches a PEM/DER extractor and would otherwise get only
    # the generic "no PEM block" notice.
    if ( _looks_like_ssh_key($cert_in) )
    {
      print qq{<div class="login-notice">This looks like an }
          . qq{<strong>OpenSSH</strong> key, which this tool does not decode. It }
          . qq{handles X.509 / PKI formats &ndash; certificates, PKCS#10 CSRs, }
          . qq{X.509 CRLs and PKCS#1/PKCS#8 private keys &ndash; not SSH keys. If }
          . qq{you need the key in a PKCS#8 / PEM form, convert it first with }
          . qq{<code>ssh-keygen</code>.</div>\n};
    }
    elsif ( $HAVE_JSON && _looks_like_jwk($cert_in) )
    {
      print qq{<div class="login-notice">This looks like a }
          . qq{<strong>JWK / JWKS</strong> (JSON Web Key). Use the }
          . qq{<a href="} . _tool_url('jwk') . qq{">JWK / JWKS viewer</a> tile to }
          . qq{inspect it &ndash; this box decodes PEM/DER X.509 objects.</div>\n};
    }
    else
    {
      print qq{<div class="login-notice">No PEM block found in the input. }
          . qq{A block must be delimited by }
          . qq{<code>-----BEGIN CERTIFICATE-----</code>, }
          . qq{<code>-----BEGIN CERTIFICATE REQUEST-----</code>, }
          . qq{<code>-----BEGIN X509 CRL-----</code> or }
          . qq{<code>-----BEGIN PRIVATE KEY-----</code> and the matching }
          . qq{<code>END</code> marker.</div>\n};
    }
  }
  my @cert_meta;
  _pdf_rows_reset();   # fresh for this decode
  if ( @blocks || @key_blocks || @crl_blocks )
  {
    my $count = scalar(@blocks) + scalar(@key_blocks) + scalar(@crl_blocks);
    if ( $REQ_TOOL eq 'cisco' )
    {
      my $nc = scalar(@blocks);
      print qq{<p class="summary-line">Extracted $nc certificate}
          . ( $nc == 1 ? '' : 's' )
          . qq{ from the Cisco configuration. Each is decoded and checked below}
          . qq{; use the PEM / DER buttons on a certificate to save it.</p>\n};
    }
    else
    {
      print qq{<p class="summary-line">Found $count PEM block}
          . ( $count == 1 ? '' : 's' )
          . qq{ in the input. Any text outside the BEGIN/END markers was ignored.</p>\n};
    }

    # Harvest every CA certificate up front, before any per-certificate CRL or
    # OCSP lookup runs.  Otherwise a slow revocation check on one certificate
    # could abort the request before a later CA cert is reached and cached.
    # ca_cache_harvest() is a no-op for non-CA certs and deduplicates by digest.
    for my $b ( @blocks )
    {
      my ( $label, $body ) = @{$b};
      next if $label =~ /REQUEST/;
      my $der = eval { MIME::Base64::decode_base64($body) };
      next unless defined $der && length $der;
      ca_cache_harvest($der);
      push @REQ_CERT_DERS, $der;      # submission set: issuer source for SCT/CRL checks
    }

    # --- certificates: decode in CHAIN order (leaf -> intermediate -> root) ---
    # Collect the input certificates, add any cache-completed CAs, order the
    # whole set leaf..root, then decode - so the displayed boxes and their
    # numbers follow the chain regardless of upload / paste order.  CSRs are
    # not part of a chain and are shown afterwards.
    my @csr_blocks;
    my @cert_pairs;                                # [ der, cached ]
    my %seen_fp;
    for my $b ( @blocks )
    {
      if ( $b->[0] =~ /REQUEST/ ) { push @csr_blocks, $b; next; }
      my $der = eval { MIME::Base64::decode_base64( $b->[1] ) };
      next unless defined $der && length $der;
      next if $seen_fp{ _fp($der) }++;
      push @cert_pairs, [ $der, 0 ];
    }
    for my $cp ( cache_completion_ders( [ map { $_->[0] } @cert_pairs ] ) )
    {
      next if $seen_fp{ _fp( $cp->[0] ) }++;
      push @cert_pairs, $cp;
    }
    my $ordered = order_cert_pairs( \@cert_pairs );

    print intercept_banner( [ map { $_->[0] } @$ordered ] );

    my $cert_n = 0;
    for my $cp ( @$ordered )
    {
      my ( $h, $meta ) = decode_one(
          MIME::Base64::encode_base64( $cp->[0] ), ++$cert_n, $do_crl, $cp->[1] );
      print $h;
      push @cert_meta, $meta if $meta;
    }
    my $csr_n = 0;
    for my $b ( @csr_blocks )
    {
      my ($h) = decode_csr( $b->[1], ++$csr_n );
      print $h;
    }

    # --- private keys (HTTPS only) ---
    my $key_n = 0;
    for my $k ( @key_blocks )
    {
      my ( $label, $pem ) = @{$k};
      $key_n++;
      if ( !$https )
      {
        print qq{<div class="cert-error">Private key #$key_n: private keys are }
            . qq{only processed over HTTPS. This connection is not secure, so the }
            . qq{key was not decoded.</div>\n};
      }
      else
      {
        print decode_key( $pem, $label, $key_n, $password );
      }
    }

    # --- CRLs ---
    my $crl_n = 0;
    for my $cpem ( @crl_blocks )
    {
      print decode_crl( $cpem, ++$crl_n );
    }
  }

  # Key / request match: do the pasted certificate, key and/or CSR share a
  # public key? (Shown only when at least two of those kinds are present.)
  print match_check_section( \@blocks, \@key_blocks, $https ) unless $too_many;

  # @cert_meta already holds the input + cache-completed certificates in chain
  # order (decoded above), so no second completion pass is needed here.
  my $meta_full = \@cert_meta;
  print chain_controls( $meta_full );    # also computes trust (populates @PDF_TRUST_ROWS)

  # Optional PDF report: render once from the decoded chain plus the trust, key
  # and match results computed above (match + keys earlier, trust via
  # chain_controls just now), stash the bytes under a short-lived token, and
  # offer a download button. Gated on PDF::API2 ($HAVE_PDF) and the form checkbox.
  emit_pdf_report_button( $query, \@cert_meta, host => $CHECK_HOST );
  print ocsp_section( \@cert_meta ) if _net_ocsp_wanted($query);
  print revocation_timing_html();

  if ( $https && $query->param('p_allowconv') )
  {
    my $c = pem_components( [ split_pem($cert_in) ], $password );
    if ($c) { conversion_panel( $query, $c ); }
    else
    {
      $POST_CONTROLS_CONTENT = 1;
      print qq{<div class="login-notice">To build a PFX or re-encode a key, paste }
          . qq{the private key together with its matching certificate (and any }
          . qq{chain) in one go.</div>\n};
    }
  }
  elsif ( $https && @key_blocks )
  {
    # key decoded, HTTPS, but downloads not enabled -> explain how to enable
    print conv_disabled_notice();
  }

  page_foot( $query, new_query => 1 );
}
else
{
  #-----------------------------------------------------------------------#
  # initial input form                                                    #
  #-----------------------------------------------------------------------#
  page_head($query);
  my @avail = grep { $_->{avail} } _tool_defs($query);
  my %by_id = map { ( $_->{id} => $_ ) } @avail;

  # Which view to show: an explicit ?tool=, or - when an action button was
  # clicked but produced no usable input (empty Decode / Import keystore / Fetch
  # ...) - that tool's own form again, so the user lands back on the input they
  # were filling in, not the tile picker.
  my $tool = _norm_tool( scalar $query->param('tool') );
  my $empty_submit = 0;
  if ( !length($tool) && length($REQ_TOOL) && $by_id{$REQ_TOOL} )
  {
    $tool = $REQ_TOOL;
    $empty_submit = 1;
  }
  $tool = '' unless $by_id{$tool};

  if ( length $tool )
  {
    print _tool_topnav( $query, $tool );
    print page_banner( 'warn',
        'No input was provided &ndash; add your input below and try again.' )
        if $empty_submit;
    $by_id{$tool}{render}->($query);
  }
  else
  {
    _render_tiles( $query, \@avail );
  }
  page_foot($query);
}

# request-scoped CRL memo: drop all cached CRL objects now so no XS
# Crypt::X509::CRL object survives the request in a persistent interpreter
%CRL_MEM = ();

exit(0);

#------------------------------------------------------------------------------#
# --- eof ---                                                                  #
#------------------------------------------------------------------------------#

#------------------------------------------------------------------------------#
# Test certs
#------------------------------------------------------------------------------#

#-----BEGIN CERTIFICATE-----
#MIIE1DCCA7ygAwIBAgIJALgXOesqWwlAMA0GCSqGSIb3DQEBDQUAMGsxCzAJBgNV
#BAYTAlVTMREwDwYDVQQKEwhGYWtlIE9yZzEkMCIGA1UECxMbRGlnaXRhbCBDZXJ0
#aWZpY2F0ZSBTaWduaW5nMSMwIQYDVQQDExpGYWtlIENlcnRpZmljYXRlIEF1dGhv
#cml0eTAeFw0xMDEyMjEwNTA0MTNaFw0yMDEyMjgwNTA0MTNaMGsxCzAJBgNVBAYT
#AlVTMREwDwYDVQQKEwhGYWtlIE9yZzEkMCIGA1UECxMbRGlnaXRhbCBDZXJ0aWZp
#Y2F0ZSBTaWduaW5nMSMwIQYDVQQDExpGYWtlIENlcnRpZmljYXRlIEF1dGhvcml0
#eTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALgaiXC+DB50YOKcqAcH
#3KGniKWwlQy+uFHmwx9ja1lCh1DoY7bN6jSNgKBGPtnP8enrbrRKO+c/OBvE72wf
#e1FYWbacnash+qvtRY3Jgg11zo/7J068oxKIFoaAVH7GliYKbg5t7XCveuO+ZFDW
#3VqCcAGkPTW0BkYVpo6mLU/LfbtDZQ1dj0R0H1680bK2K57Zs4q0ZYUBpg/TZyiz
#HeqvJYtDSz/n300Arbsw35TM7WGvrFiEPFszpebowm+Rx/1o0AZaeWsN8UBibzz9
#mFstQ7xp27BiflC3UooqzU5pwxDngqVkMbSYJJfz6WrntgbSdNGwV72s09MLphct
#ZQcCAwEAAaOCAXkwggF1MB0GA1UdDgQWBBQo0MyabPyHM7PZRzKyU3nMJhBaJzCB
#nQYDVR0jBIGVMIGSgBQo0MyabPyHM7PZRzKyU3nMJhBaJ6FvpG0wazELMAkGA1UE
#BhMCVVMxETAPBgNVBAoTCEZha2UgT3JnMSQwIgYDVQQLExtEaWdpdGFsIENlcnRp
#ZmljYXRlIFNpZ25pbmcxIzAhBgNVBAMTGkZha2UgQ2VydGlmaWNhdGUgQXV0aG9y
#aXR5ggkAuBc56ypbCUAwDAYDVR0TBAUwAwEB/zALBgNVHQ8EBAMCAQYwEQYJYIZI
#AYb4QgEBBAQDAgAHMCQGCisGAQQBmkkIAQEEFjAUAgEAGA8yMDEwMTIyMTA1MDQx
#MlowYAYDVR0fBFkwVzAloCOgIYYfaHR0cDovL2NhLm1heWZpcnN0Lm9yZy9tZnBs
#LmNybDAuoCygKoYoaHR0cHM6Ly9tZW1iZXJzLm1heWZpcnN0Lm9yZy9jYS9tZnBs
#LmNybDANBgkqhkiG9w0BAQ0FAAOCAQEApw2R/cSexmO6oXe/N85xGUtIoWAbhoRv
#Z13xzgQJVRxKK1/GPRr5FUdQ8yQjouot4ohpTo9SPRiYR6QV0Sp3zPJ9vsOAIu7b
#BHV9HNdPvT3CsMe9+iqtVot8YoenwPiuDKp8iL6SWwa10Sf3gP5vQuh4WlWhe8/p
#p+hqugUpGoryb3VLyv486u2s+QL55Hn12EscOctS5hGfJzWV3bl0DQgLdQy+hjeO
#RXS3mCa/p7pcXdwCCa/gM5TZlMWv34K4J6bytvPGAhTBHhms7rFvpRa4Xj0M01DO
#tdFlHUEbReRNxT0Es4fK2Le2PLpi6pVyWLkYDsAJV1kTr2Mbjd8zBQ==
#-----END CERTIFICATE-----

#-----BEGIN CERTIFICATE-----
#MIICUzCCAb+gAwIBAgIEL66avTAKBgYrJAMDAQIFADBPMQswCQYDVQQGEwJERTEc
#MBoGA1UEChQTRGV1dHNjaGUgVGVsZWtvbSBBRzEiMAwGBwKCBgEKBxQTATEwEgYD
#VQQDFAtOS1MgQ0EgNjpQTjAiGA8yMDAyMDMyNjA4MzYwMFoYDzIwMDUwMzI2MDgz
#NjAwWjAxMQswCQYDVQQGEwJERTEiMAwGBwKCBgEKBxQTATIwEgYDVQQDFAtTY2hl
#ZmUsIEphbjCBoTANBgkqhkiG9w0BAQEFAAOBjwAwgYsCgYEAhBvwtSFblyKUcguX
#buvxdEhoUu/+8vB2MT9uP6HQgQW6fALzuxUmZLQnSUhmnlpRh85tp9fEY0olGbQr
#9V1eMIo0F4BiSravo5NZZIt5sXyY3UTE0CNjBpolyyMNtTp1KvpKyVUA/NoxtPiY
#KMx393wKePSLsThmkmBm7pUkXdECBQDAAAABo1owWDAOBgNVHQ8BAf8EBAMCBDAw
#RgYDVR0RBD8wPaAeBgcCggYBCgMAoBMwETEPMA0GA1UEBBQGU2NoZWZloBsGBwKC
#BgEKAwCgEDAOMQwwCgYDVQQqFANKYW4wCgYGKyQDAwECBQADgYEAT2I1LLcNPUo3
#xJv1ZQ1AgdpHvGCmLLV4emN/CIStG+c+4PWT6vUZDdF5+wEVVBc0JRMkG5/HnLiF
#OdRuKP0FaVo4mQXgyMT1lcwsBG/9w8+2nuvUoUmjbHZ9FtRkevmM7n3aM1M9ui7x
#xCBGu81Gbojl7VMy0kTJcw0M6RbbsGU=
#-----END CERTIFICATE-----
