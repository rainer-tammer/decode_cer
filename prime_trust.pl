#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : prime_trust.pl                                                      #
# Purpose: - prime the decode_cer.mpl trust stores (Mozilla, Chrome,           #
#            Microsoft, Apple) and the chain-completion CA cache               #
#          - refresh the CT log list, the Mozilla TLS policy and the CRL cache #
#          - optionally e-mail a summary of the run                            #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

# prime_trust.pl - one script to prime every decode_cer.mpl trust store and the
# chain-completion CA cache. Merges the former prime_cacache.pl (Mozilla roots +
# CA cache), prime_chrome.pl (Chrome Root Store + SCTNotAfter table) and
# prime_store.pl (Microsoft / Apple) into a single nightly job, with a shared
# proxy fetch (retry/backoff on transient 429/5xx) and an optional e-mail
# summary (fetchconfig-style).
#
# For each selected store it fetches the source, extracts every PEM certificate
# (so a CCADB CSV that carries PEM in a quoted column works as well as a plain
# PEM bundle), de-duplicates by SHA-256 and writes the trust-anchor bundles to
# <trust-dir>/<name>_trust.pem (0644):
#   mozilla    -> mozilla_trust.pem
#   chrome     -> chrome_trust.pem   (+ chrome_distrust.tsv: fp<TAB>epoch<TAB>minver)
#   microsoft  -> microsoft_trust.pem
#   apple      -> apple_trust.pem
#
# Every store's roots ALSO feed the per-cert <sha256>.pem CA cache in <dir>
# (unless --no-cache), de-duplicated by fingerprint, so chain auto-completion
# covers a root that only one program ships. The cache is completion-only -
# trust is checked separately against the <name>_trust.pem bundles. The bundle
# dir (<trust-dir>) is root-owned and read-only to the web user; the cache dir
# (<dir>) is web-user owned. Run prime_trust as root to write both.
#
# The target host usually has no direct Internet route, so the download goes
# through the forward proxy. Pass --proxy or set http_proxy / https_proxy; or
# prime from local copies with  --file name=PATH.
#
# Run it AS THE WEB USER so the files are owned by the serving process, e.g.
# nightly from cron:
#
#   37 2 * * *  su -s /bin/sh nobody -c 'CERTCACHE_SMTP_PASSWORD=... \
#       /usr/bin/perl /path/prime_trust.pl --run \
#       --email "from=certcache@acme.com,to=rz@acme.com,smtp=mail.acme.com[,user=..]"'
#   (paths and proxy come from the auto-discovered /etc/decode_cer.cfg; do NOT
#    pass --dir=/www/certcache - that is the cache PARENT, not CA_CACHE, and an
#    explicit --dir overrides the config, splitting the cache from the web app)
# With user=, pass the password via $CERTCACHE_SMTP_PASSWORD or passwordfile=
# (never inline on the command line, where 'ps' would expose it); STARTTLS is
# used automatically when the server offers it.

use strict;
use warnings;
use Getopt::Long;
use MIME::Base64 ();
use MIME::QuotedPrint qw(encode_qp);
use Digest::SHA ();
use File::Path ();
use POSIX ();

our $VERSION = '1.2';   # 1.2: --crl pre-fetch/verify/index CRLs into CRL_CACHE
                        # 1.1: --config shares CA_CACHE + proxy with decode_cer.cfg

# ---- embedded logo (100x100 PNG of decode_cer.svg) -------------------------
# Referenced as cid:ctblogo in the e-mail summary (multipart/related), so the
# primer needs no external image asset. To regenerate after changing the icon:
#   rsvg-convert -w 100 -h 100 decode_cer.svg -o decode_cer-100.png
#   imageconvert.pl decode_cer-100.png - LOGO_PNG_BASE64   # paste the block below
my $LOGO_PNG_BASE64 = do {
    local $/;
    my $raw = <<'B64';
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
KVOmfKH/A54jQpbS7Kf3AAAAAElFTkSuQmCC
B64
    $raw =~ s/\s+//g;
    $raw;
};

# ---- store catalogue -------------------------------------------------------
my %STORE = (
  mozilla => {
    label => q{Trust Store Mozilla (CCADB)}, out => 'mozilla_trust.pem', cache => 1,
    url => 'https://ccadb.my.salesforce-sites.com/mozilla/IncludedRootsPEMTxt?TrustBitsInclude=Websites',
  },
  chrome => {
    label => q{Trust Store Chrome Root Store}, out => 'chrome_trust.pem',
    url => 'https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.certs?format=TEXT',
    distrust_url => 'https://chromium.googlesource.com/chromium/src/+/main/net/data/ssl/chrome_root_store/root_store.textproto?format=TEXT',
  },
  microsoft => {
    label => q{Trust Store Microsoft (CCADB)}, out => 'microsoft_trust.pem',
    url => 'https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=MicrosoftTLSServerAuthenticationCSV',
  },
  apple => {
    label => q{Trust Store Apple (CCADB)}, out => 'apple_trust.pem',
    url => 'https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=AppleTLSServerAuthenticationCSV',
  },
);
my @ORDER = qw(mozilla chrome microsoft apple);

# ---- options ---------------------------------------------------------------
my $dir       = '/www/certcache/cache';         # CA completion cache (web-user owned)
my $trust_dir = '/www/certcache/trusted-ca.d';  # trust-anchor bundles (root-owned)
my $proxy    = $ENV{https_proxy} || $ENV{HTTPS_PROXY}
             || $ENV{http_proxy}  || $ENV{HTTP_PROXY} || '';
my $proxy_exclude = '';                # --proxy-exclude; merged with cfg LOCAL_NETWORK (direct, no proxy)
my $only     = '';
my $do_cache = 1;
my $do_dist  = 1;
my $do_ct    = 1;                      # also fetch + process the CT log list
my $ct_refresh_key = 0;                # force a re-download of the pinned CT signing key
my %CTCFG;                             # CT_LOG_* keys read from --config
my $do_ciphers = 1;                    # also fetch the Mozilla TLS policy (cipher rating)
my %CPCFG;                             # CIPHER_POLICY_* / RATE_CIPHERS keys from --config
my $do_crl;                            # CRL priming: undef=cfg (PRIME_CRL) default, 0/1 = --crl/--no-crl
my $force_crl = 0;                     # re-fetch even a still-fresh cached CRL index
my $crl_cache = '';                    # CRL cache dir (CRL_CACHE); '' -> cfg, else derive from --dir
my $openssl   = '';                    # openssl binary (OPENSSL_BIN / --openssl); used for CRL verify+index
my %CRLCFG;                            # CRL_CACHE / CRL_URL_MANIFEST / PRIME_CRL* / OPENSSL_BIN from --config
my %SMTPCFG;                           # SMTP_* keys from --config: fallback for --email from=/smtp=/auth
our ( @PX_GLOBS, @PX_NETS );           # proxy-exclude: compiled hostname globs + [fam, net, prefixlen]
our $PX_SRC = "\0";                    # the string @PX_* were parsed from (re-parse only on change)
our $PX_EXCLUDE = '';                  # resolved exclude source (cfg LOCAL_NETWORK + --proxy-exclude)
my $web_owner = '';                    # --owner=USER[:GROUP]; else WEB_USER/WEB_GROUP from --config
my ( $web_uid, $web_gid );             # resolved web-server owner for cache files the root prime writes
my $email;                             # undef = --email absent; '' = bare (to/from/smtp from config)
my $timeout  = 60;
my $run      = 0;                      # --run: actually fetch + write (required to do work)
my $dry      = 0;
my $help     = 0;
my $show_ver = 0;
my ( %url_override, %file_override );
my $config   = '';

# --config=FILE pre-pass: share the keys prime_trust has in common with the web
# app (CA_CACHE -> --dir, and the forward proxy) by reading them from
# decode_cer.cfg, so the nightly downloader and decode_cer.mpl can never drift
# onto a different cache dir or proxy. Explicit flags below still override. Only
# these shared keys are read; the rest of decode_cer.cfg is web config of no use
# to the downloader, so it is deliberately ignored (no coupling to CSP, CSR
# defaults, menus, ...).
for ( my $i = 0 ; $i < @ARGV ; $i++ )
{
    if    ( $ARGV[$i] =~ /^--config=(.*)/s ) { $config = $1; }
    elsif ( $ARGV[$i] eq '--config' && $i + 1 < @ARGV ) { $config = $ARGV[ $i + 1 ]; }
}
# Auto-discover the admin config when --config was not given, so the proxy,
# CA_CACHE and CT settings are picked up by default (the same file the CGI reads:
# $DECODE_CER_CFG, then /etc/decode_cer.cfg). This is why a bare `prime_trust.pl`
# can reach the network on a proxy-only host without an explicit --config. CLI
# flags (--proxy, --dir, ...) still override, and --config='' opts out.
my $config_auto = 0;
if ( !length $config && !grep { /^--config(=|$)/ } @ARGV )
{
    for my $cand ( ( $ENV{DECODE_CER_CFG} // '' ), '/etc/decode_cer.cfg' )
    {
        next unless length $cand && -r $cand;
        $config = $cand; $config_auto = 1; last;
    }
}
if ( length $config )
{
    my %c = _read_cfg($config);
    $dir       = $c{CA_CACHE}       if defined $c{CA_CACHE}       && length $c{CA_CACHE};
    $trust_dir = $c{TRUSTED_CA_DIR} if defined $c{TRUSTED_CA_DIR} && length $c{TRUSTED_CA_DIR};
    for my $k (qw/CT_LOG_LIST CT_LOG_LIST_URL CT_LOG_SIG_URL CT_LOG_SIG_ALG
                  CT_LOG_LIST_URL_APPLE CT_LOG_PUBKEY CT_LOG_PUBKEY_URL VERIFY_SCT/) {
        $CTCFG{$k} = $c{$k} if defined $c{$k} && length $c{$k};
    }
    for my $k (qw/CIPHER_POLICY_FILE CIPHER_POLICY_URL RATE_CIPHERS/) {
        $CPCFG{$k} = $c{$k} if defined $c{$k} && length $c{$k};
    }
    if ( defined $c{ENABLE_PROXY} && $c{ENABLE_PROXY} =~ /^(?:0|off|false|no)$/i )
    {
        $proxy = '';                                   # proxy disabled in cfg
    }
    elsif ( defined $c{PROXY} && length $c{PROXY} )
    {
        my $p = $c{PROXY};
        if ( length( $c{PROXY_USER} // '' ) )          # fold proxy auth into URL
        {
            my ( $u, $pw ) = ( $c{PROXY_USER}, $c{PROXY_PASSWD} // '' );
            $p =~ s{^(\w+://)}{$1$u:$pw\@};
        }
        $proxy = $p;
    }
}
warn "prime_trust: using auto-discovered config $config (pass --config to override, --config='' to skip)\n"
    if $config_auto;

GetOptions(
    'dir=s'       => \$dir,
    'trust-dir=s' => \$trust_dir,
    'proxy=s'        => \$proxy,
    'proxy-exclude=s' => \$proxy_exclude,   # hosts/subnets reached DIRECT (adds to LOCAL_NETWORK)
    'config=s'   => \$config,
    'only=s'     => \$only,
    'url=s%'     => \%url_override,     # --url chrome=URL      (per store)
    'file=s%'    => \%file_override,    # --file mozilla=PATH   (per store; offline)
    'cache!'     => \$do_cache,
    'distrust!'  => \$do_dist,
    'ct!'        => \$do_ct,
    'ct-refresh-key' => \$ct_refresh_key,
    'ciphers!'   => \$do_ciphers,
    'crl!'       => \$do_crl,
    'force-crl'  => \$force_crl,
    'crl-cache=s'=> \$crl_cache,
    'openssl=s'  => \$openssl,
    'owner=s'    => \$web_owner,
    'email:s'    => \$email,           # optional value: bare --email uses the config's SMTP_* + PRIMER_EMAIL_TO
    'timeout=i'  => \$timeout,
    'run'        => \$run,
    'dry-run'    => \$dry,
    'version|V'  => \$show_ver,
    'help|h'     => \$help,
) or die "Try --help\n";

if ($show_ver)
{
    print "prime_trust.pl $VERSION\n";
    exit 0;
}

# Require an explicit action: --run (fetch + write) or --dry-run (fetch + verify,
# write nothing). A bare invocation, or --help/-h, prints the version banner and
# the help screen - so an accidental run never hits the network or the cache. The
# cron line is `prime_trust.pl --run` (add --email to also mail a summary). All
# paths and the proxy come from the auto-discovered config, so no other flag is
# needed.
if ( $help || ( !$run && !$dry ) )
{
    print <<"USAGE";
prime_trust.pl $VERSION - prime decode_cer.mpl trust stores + CA cache

Usage: perl $0 [options]
  --dir=PATH        CA completion-cache dir, web-user owned (default: $dir)
  --trust-dir=PATH  trust-anchor bundle dir, root-owned (default: $trust_dir).
                    The <name>_trust.pem bundles + chrome_distrust.tsv go here;
                    only the per-cert completion cache goes in --dir. Run this
                    tool as root so it can write the root-owned --trust-dir.
  --proxy=URL       forward proxy, e.g. http://proxy.acme.com:3128
  --proxy-exclude=LIST
                    hosts/subnets reached DIRECTLY (never via the proxy), comma or
                    semicolon separated: hostname globs, single IPs or CIDRs, e.g.
                    "*.acme.com,10.0.0.0/8;192.168.0.0/16". Added to LOCAL_NETWORK
                    from --config, so the primer reaches the same internal hosts
                    the web app does (e.g. an internal CA's CRL). No effect without
                    a proxy.
  --config=FILE     read CA_CACHE (-> --dir), TRUSTED_CA_DIR (-> --trust-dir),
                    the proxy and the CT_LOG_* settings from decode_cer.cfg so the
                    downloader shares them with the web app; explicit flags still
                    override. When omitted, \$DECODE_CER_CFG then /etc/decode_cer.cfg
                    are auto-discovered (so the proxy works without --config);
                    pass --config='' to skip that.
  --only=LIST       comma-separated subset of: @ORDER (default: all)
  --url name=URL    override a store's source URL (repeatable)
  --file name=PATH  prime a store from a local file instead of fetching
                    (name 'chrome-distrust' feeds the Chrome textproto)
  --no-cache        skip the per-cert CA-cache entries (all stores)
  --no-distrust     skip chrome_distrust.tsv
  --no-ct           skip the CT log list (ct-logs.tsv for SCT verification)
  --no-ciphers      skip the Mozilla TLS policy (mozilla-tls.json for cipher rating)
  --ct-refresh-key  force a re-download of the pinned CT log-list signing key
                    (removes \$TRUSTED_CA_DIR/ct-log-pubkey.pem, then re-bootstraps)
  --email [to=..[,from=..,smtp=..,user=..,tls=auto|require|off]]
                    e-mail a summary table (fetchconfig style); omit the whole flag
                    to print only. The value is optional: a bare --email takes
                    everything from the config - to= <- PRIMER_EMAIL_TO, from= <-
                    SMTP_ENVELOPE_FROM, smtp= <- SMTP_SERVER[:SMTP_PORT], tls= <-
                    SMTP_TLS, user= <- SMTP_USER - so the nightly job can be just
                    `prime_trust.pl --run --email`. Anything given on --email wins.
                    With user=, the password comes from passwordfile=PATH, then
                    \$CERTCACHE_SMTP_PASSWORD, then the config's SMTP_PASSWORD_FILE /
                    SMTP_PASSWORD (keeps it out of 'ps'); inline password= still
                    works but is discouraged. STARTTLS is used automatically when
                    offered; tls=require forces it.
  --crl / --no-crl  pre-fetch, verify and index CRLs into CRL_CACHE so the web
                    tool never pays the cold-fetch + first-parse cost. URLs come
                    from the CDPs of the cached CA certs (intermediates), the
                    CRL_URL_MANIFEST of URLs seen on submitted certs, and the
                    PRIME_CRL_URLS static list. Default: PRIME_CRL from --config,
                    else off. Honors nextUpdate for cache validity.
  --crl-cache=DIR   CRL cache dir (default: CRL_CACHE from --config, else
                    /www/certcache/crl - must match decode_cer.mpl's CRL_CACHE)
  --force-crl       re-fetch a CRL even if its cached index is still fresh
  --openssl=PATH    openssl binary for CRL verify + index (default: OPENSSL_BIN
                    from --config, else /usr/local/openssl/bin/openssl, else PATH)
  --owner=USER[:GRP] chown the cache files/dirs this (root) prime writes to the web
                    server's user[:group] so the web app can update them (default:
                    WEB_USER / WEB_GROUP from --config; else inherit the dir owner)
  --timeout=SEC     HTTP timeout (default: $timeout)
  --run             perform the fetch and update the caches. Required to do any
                    work - a bare invocation just prints this help, so an
                    accidental run never touches the network or the cache.
  --dry-run         fetch and verify but write nothing (a safe preview; with
                    --email, print the HTML instead of sending it)
  --version, -V     print the version and exit
  --help, -h        this text

Example - override the source URL of every list in one run (any store you do
not name keeps its built-in default; 'chrome-distrust' is the Chrome textproto
feed that drives chrome_distrust.tsv):

  perl $0 --run --proxy=http://proxy.acme.com:3128 \\
      --url mozilla=https://mirror.example/mozilla_roots.pem \\
      --url chrome=https://mirror.example/chrome_root_store.certs \\
      --url chrome-distrust=https://mirror.example/chrome_root_store.textproto \\
      --url microsoft=https://mirror.example/microsoft_roots.csv \\
      --url apple=https://mirror.example/apple_roots.csv

(--file name=PATH takes the same per-list names, for offline priming.)
USAGE
    exit 0;
}

#------------------------------------------------------------------------------#
# function name: _read_cfg()                                                   #
#                                                                              #
# Minimal reader for the handful of decode_cer.cfg keys the downloader shares  #
# with the web app. Not the app's full loader on purpose: self-contained so    #
# prime_trust stays runnable on its own (e.g. from host cron on AIX).          #
#------------------------------------------------------------------------------#
sub _read_cfg
{
    my ($path) = @_;
    my %c;
    open my $fh, '<', $path or do { warn "config $path: $!\n"; return (); };
    while ( my $line = <$fh> )
    {
        next if $line =~ /^\s*#/;
        next unless $line =~ /^\s*([A-Za-z_]\w*)\s*=\s*(.*?)\s*$/;
        my ( $k, $v ) = ( $1, $2 );
        $v =~ s/\s+#.*$//    unless $v =~ /^['"]/;     # strip trailing comment
        $v =~ s/^(['"])(.*)\1$/$2/;                    # strip surrounding quotes
        $c{$k} = $v;
    }
    close $fh;
    return %c;
}

# ---- CRL priming settings (resolved after GetOptions, so an explicit --config,
# which the auto-discovery pre-pass skips, is still honoured for these keys) ----
if ( length $config )
{
    my %c = _read_cfg($config);
    for my $k (qw/CRL_CACHE CRL_URL_MANIFEST PRIME_CRL PRIME_CRL_URLS OPENSSL_BIN
                  WEB_USER WEB_GROUP LOCAL_NETWORK/)
    {
        $CRLCFG{$k} = $c{$k} if defined $c{$k} && length $c{$k} && !exists $CRLCFG{$k};
    }
    # SMTP settings shared with the web app's CSR mailer, so --email can carry just
    # to= and take the server, envelope-from and auth from the config.
    for my $k (qw/SMTP_ENVELOPE_FROM SMTP_SERVER SMTP_PORT SMTP_TLS SMTP_USER
                  SMTP_PASSWORD SMTP_PASSWORD_FILE SMTP_REPLY_TO PRIMER_EMAIL_TO
                  PRIMER_EMAIL_FROM/)
    {
        $SMTPCFG{$k} = $c{$k} if defined $c{$k} && length $c{$k};
    }
}
# Web-server owner for the cache files/dirs this (root) prime writes, so the web
# app can update them. --owner=USER[:GROUP] wins, else WEB_USER / WEB_GROUP from the
# shared config. When unset, each cache file is chowned to its directory's owner
# (so a dir pre-created with the right owner still works); this makes it explicit
# and also fixes ownership of any dir the prime has to create itself. The files
# of the trust-anchor directory are not part of this: they stay with root.
{
    my ( $u, $g );
    if ( length $web_owner ) { ( $u, $g ) = split /:/, $web_owner, 2; }
    else { ( $u, $g ) = ( $CRLCFG{WEB_USER}, $CRLCFG{WEB_GROUP} ); }
    if ( defined $u && length $u )
    {
        $web_uid = ( $u =~ /^\d+$/ ) ? $u + 0 : ( getpwnam $u )[2];
        if ( !defined $web_uid ) { warn "owner: user '$u' not found; cache files stay root-owned\n"; }
        elsif ( defined $g && length $g ) { $web_gid = ( $g =~ /^\d+$/ ) ? $g + 0 : ( getgrnam $g )[2]; }
        else { $web_gid = ( getpwuid $web_uid )[3]; }   # the user's primary group
    }
}
# enable: CLI --crl/--no-crl wins; else PRIME_CRL from cfg; else off.
if ( !defined $do_crl )
{
    $do_crl = ( defined $CRLCFG{PRIME_CRL}
                && $CRLCFG{PRIME_CRL} =~ /^(?:1|on|true|yes)$/i ) ? 1 : 0;
}
# openssl binary: --openssl wins, else OPENSSL_BIN, else common install, else PATH.
$openssl = $CRLCFG{OPENSSL_BIN} if !length $openssl && defined $CRLCFG{OPENSSL_BIN};
if ( !length $openssl || !-x $openssl )
{
    for my $cand ( $openssl, '/usr/local/openssl/bin/openssl', '/usr/bin/openssl' )
    {
        if ( length $cand && -x $cand ) { $openssl = $cand; last; }
    }
    if ( !length $openssl || !-x $openssl )     # last resort: search PATH
    {
        for my $p ( split /:/, ( $ENV{PATH} || '' ) )
        {
            if ( length $p && -x "$p/openssl" ) { $openssl = "$p/openssl"; last; }
        }
    }
}
# CRL cache dir: --crl-cache wins, else CRL_CACHE from the shared config, else the
# web tool's OWN default. It must match decode_cer.mpl's $CRL_CACHE, or the web app
# never sees the primed indices. It is deliberately NOT derived from --dir: --dir is
# the CA cache, whose parent is not necessarily the CRL cache's parent (e.g.
# --dir=/www/certcache derives /www/crl, but the web app uses /www/certcache/crl).
# With CRL_CACHE set in the shared config, both read the same value and agree.
$crl_cache = $CRLCFG{CRL_CACHE} if !length $crl_cache && defined $CRLCFG{CRL_CACHE};
$crl_cache = '/www/certcache/crl' if !length $crl_cache;   # == decode_cer.mpl $CRL_CACHE default

# Proxy-exclude: hosts/subnets reached DIRECTLY instead of through $proxy. Merge
# the shared config's LOCAL_NETWORK (so the primer honours the same excludes as
# the web app) with the CLI --proxy-exclude (additive). Parsed once; both fetch
# sites consult it per URL. No effect when $proxy is empty (all fetches direct).
$PX_EXCLUDE = join( ',', grep { defined && length } $CRLCFG{LOCAL_NETWORK}, $proxy_exclude );
_px_parse($PX_EXCLUDE);

my @sel = $only ? ( grep { $STORE{$_} } split /\s*,\s*/, lc $only ) : @ORDER;
die "no valid store selected (want: @ORDER)\n" unless @sel;
# The CA completion cache ($dir) is web-user-writable (0700); the trust-anchor
# bundle dir ($trust_dir) is root-owned and world-readable (0755). prime_trust
# runs as root, so a dir it must create here gets the right mode; pre-creating
# them at install time (correct owners) is still recommended.
unless ( -d $dir )       { File::Path::make_path( $dir, { mode => 0700 } ) unless $dry; _web_chown($dir); }
unless ( -d $trust_dir ) { File::Path::make_path( $trust_dir, { mode => 0755 } ) unless $dry; }   # trust dir stays root-owned

# ---- shared helpers --------------------------------------------------------

#------------------------------------------------------------------------------#
# function name: fetch()                                                       #
#                                                                              #
# Return the body of $url, or of the local file $file when one is given.       #
# Downloaded with LWP through _apply_proxy and retried up to four times on     #
# HTTP 429 and 5xx with exponential back-off; dies on failure. A googlesource  #
# ?format=TEXT body (the whole file base64-encoded) is decoded.                #
#------------------------------------------------------------------------------#
sub fetch
{
    my ( $url, $file ) = @_;
    my $body;
    if ( defined $file && length $file )
    {
        open my $fh, '<', $file or die "cannot read $file: $!\n";
        local $/; $body = <$fh>; close $fh;
    }
    else
    {
        require LWP::UserAgent;
        my $ua = LWP::UserAgent->new( timeout => $timeout, agent => "prime_trust/$VERSION" );
        _apply_proxy( $ua, $url );
        my $resp;
        for my $try ( 1 .. 4 )                        # retry transient 429/5xx
        {
            $resp = $ua->get($url);
            last if $resp->is_success;
            my $code = $resp->code // 0;
            last unless $code == 429 || $code == 500 || $code == 502
                     || $code == 503 || $code == 504;
            last if $try == 4;
            sleep 2 ** $try;
        }
        die 'HTTP ' . $resp->status_line . "\n" unless $resp->is_success;
        $body = $resp->decoded_content;
    }
    # googlesource ?format=TEXT returns the whole file base64-encoded
    if ( $body !~ /-----BEGIN CERTIFICATE-----/ && $body !~ /trust_anchors/
         && $body =~ m{\A[A-Za-z0-9+/=\s]+\z} )
    {
        my $d = MIME::Base64::decode_base64($body);
        $body = $d if defined $d && length $d;
    }
    return $body;
}

#------------------------------------------------------------------------------#
# function name: extract_ders()                                                #
#                                                                              #
# Extract the CERTIFICATE blocks of a PEM body. Returns ( \@der, bad_count ):  #
# the DERs, de-duplicated by SHA-256, and the number of blocks that do not     #
# decode to a DER SEQUENCE.                                                    #
#------------------------------------------------------------------------------#
sub extract_ders
{
    my $body = shift;
    my @blk = $body =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----)/gs;
    my ( @der, %seen, $bad );
    for my $pem (@blk)
    {
        my ($b64) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s;
        ( my $c = $b64 ) =~ s/\s+//g;
        my $der = MIME::Base64::decode_base64($c);
        unless ( defined $der && length $der && substr( $der, 0, 1 ) eq "\x30" )
        { $bad++; next; }
        my $fp = Digest::SHA::sha256_hex($der);
        next if $seen{$fp}++;
        push @der, $der;
    }
    return ( \@der, $bad || 0 );
}

#------------------------------------------------------------------------------#
# function name: norm_pem()                                                    #
#                                                                              #
# Certificate DER -> PEM.                                                      #
#------------------------------------------------------------------------------#
sub norm_pem
{
    "-----BEGIN CERTIFICATE-----\n"
  . MIME::Base64::encode_base64( $_[0] )
  . "-----END CERTIFICATE-----\n";
}

#------------------------------------------------------------------------------#
# function name: _rand_hex()                                                   #
#                                                                              #
# Random hex for an unpredictable temp-file name (collision/DoS avoidance      #
# only; the real protection is O_EXCL|O_NOFOLLOW below). Prefers /dev/urandom. #
#------------------------------------------------------------------------------#
sub _rand_hex
{
    my $n = shift || 16;
    my $b;
    if ( open my $u, '<:raw', '/dev/urandom' ) { read $u, $b, $n; close $u; }
    $b = pack( 'C*', map { int rand 256 } 1 .. $n ) if !defined $b || length $b < $n;
    return unpack 'H*', $b;
}

#------------------------------------------------------------------------------#
# function name: _web_chown()                                                  #
#                                                                              #
# Chown a path or open filehandle to the configured web-server owner, when the #
# prime runs as root and an owner was resolved (--owner /                      #
# WEB_USER[:WEB_GROUP]). No-op otherwise, so behaviour is unchanged unless an  #
# owner is configured.                                                         #
#------------------------------------------------------------------------------#
sub _web_chown
{
    my ($t) = @_;
    return 0 unless $> == 0 && defined $web_uid;
    return chown $web_uid, ( defined $web_gid ? $web_gid : -1 ), $t;
}

#------------------------------------------------------------------------------#
# function name: write_file()                                                  #
#                                                                              #
# Atomic write of $content to $path. Returns 1 when the new content differs    #
# from what is on disk. The temp file is created with O_EXCL|O_NOFOLLOW under  #
# an unpredictable name in the target directory and renamed over $path; $mode  #
# sets its permissions. With --dry-run nothing is written.                     #
# $hand_over says who owns the file when the primer runs as root. True (the    #
# web-writable CA cache): the file is handed to the web user, or to the owner  #
# of the target directory when no web user is configured. False (everything    #
# in the trust-anchor directory): the file stays with root. A trust anchor     #
# that the web user owns could be rewritten by anything running as that        #
# user, whatever the mode of the directory.                                    #
#------------------------------------------------------------------------------#
sub write_file
{
    my ( $path, $content, $mode, $hand_over ) = @_;
    my $old = '';
    if ( open my $f, '<', $path ) { local $/; $old = <$f>; close $f; }
    my $changed = ( $old ne $content ) ? 1 : 0;
    return $changed if $dry;

    require Fcntl;
    require File::Basename;
    my $d = File::Basename::dirname($path);

    # N1: this primer runs as root but writes the per-certificate completion
    # files into CA_CACHE, which the web user owns. A previous version opened a
    # predictable "$path.$$.tmp" with '>' - a symlink planted there by the web
    # user would redirect the root write onto an arbitrary file. Create the temp
    # with O_EXCL|O_NOFOLLOW under an unpredictable name so a planted symlink or
    # file can neither redirect nor pre-empt the write; the atomic rename below
    # does not follow a symlink at the destination either.
    my $NOFOLLOW = eval { Fcntl::O_NOFOLLOW() } || 0;
    my $flags    = Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL() | $NOFOLLOW;
    my ( $tmp, $fh );
    for ( 1 .. 8 )
    {
        $tmp = sprintf '%s/.pt-%s.tmp', $d, _rand_hex(16);
        last if sysopen( $fh, $tmp, $flags, $mode );
        undef $fh;
    }
    die "cannot create a temp file in $d: $!\n" unless $fh;
    binmode $fh;

    print {$fh} $content or do { my $e = $!; close $fh; unlink $tmp; die "write $tmp failed: $e\n"; };
    # fchmod/fchown act on the descriptor we just created, never on a path that
    # could be a symlink.
    chmod $mode, $fh;
    # Running as root into the web-writable cache ($hand_over): hand the new file
    # to the web user so it is born correctly owned - the web app can later
    # update it, and no root-owned file is left behind, so no recursive chown
    # (which could follow a symlink) is needed. A file for the trust-anchor
    # directory is never handed over: it stays with root.
    if ( $> == 0 && $hand_over )
    {
        if ( defined $web_uid ) { _web_chown($fh); }         # explicit web owner
        else { my @ds = stat $d;                             # else inherit the dir owner
               chown $ds[4], $ds[5], $fh if @ds && ( $ds[4] != 0 || $ds[5] != 0 ); }
    }
    close $fh          or do { my $e = $!; unlink $tmp; die "close $tmp failed: $e\n"; };
    rename $tmp, $path or do { my $e = $!; unlink $tmp; die "rename to $path failed: $e\n"; };
    return $changed;
}

#------------------------------------------------------------------------------#
# function name: trust_owner_repair()                                          #
#                                                                              #
# Hand the files of the trust-anchor directory back to root. Versions up to    #
# 1.4.9 gave every file the primer wrote to the web user as soon as WEB_USER   #
# or --owner was set, the trust bundles included. Such a file can be           #
# rewritten by anything that runs as the web user. Running as root, every      #
# regular file in $td that is not owned by root, or that group or others can   #
# write, is given to root (with root's group), loses those write bits and      #
# stays readable for all. The change is made on the opened file and a link     #
# is never followed. With --dry-run nothing is changed. Returns ( \@fixed,     #
# \@failed ), the names of the files that were (or would be) corrected and     #
# of those that could not be. Does nothing unless run as root.                 #
#------------------------------------------------------------------------------#
sub trust_owner_repair
{
    my ($td) = @_;
    my ( @fixed, @failed );
    return ( \@fixed, \@failed ) unless $> == 0 && defined $td && -d $td;
    require Fcntl;
    my $NOFOLLOW = eval { Fcntl::O_NOFOLLOW() } || 0;
    my $rgid = ( getpwuid 0 )[3];
    $rgid = 0 unless defined $rgid;
    opendir my $dh, $td or return ( \@fixed, \@failed );
    for my $e ( sort readdir $dh )
    {
        next if $e eq '.' || $e eq '..';
        my $p = "$td/$e";
        my @l = lstat $p;
        next unless @l && -f _;                          # regular files only; never through a link
        my $owner = $l[4] != 0     ? 1 : 0;
        my $loose = ( $l[2] & 0022 ) ? 1 : 0;
        next unless $owner || $loose;
        if ($dry) { push @fixed, $e; next; }
        my $ok = 0;
        if ( sysopen my $fh, $p, Fcntl::O_RDONLY() | $NOFOLLOW )
        {
            my @s = stat $fh;
            # the file that was opened is the one that was examined
            if ( @s && -f _ && $s[0] == $l[0] && $s[1] == $l[1] )
            {
                $ok = 1;
                $ok = 0 if $owner && !chown( 0, $rgid, $fh );
                # no write bit for group or others; readable for all, because
                # the web user is no longer the owner and still has to read it
                $ok = 0 unless chmod( ( ( $s[2] & 07777 ) & ~0022 ) | 0444, $fh );
            }
            close $fh;
        }
        push @{ $ok ? \@fixed : \@failed }, $e;
    }
    closedir $dh;
    return ( \@fixed, \@failed );
}

#------------------------------------------------------------------------------#
# function name: chrome_distrust_rows()                                        #
#                                                                              #
# Chrome textproto -> rows "fp<TAB>epoch<TAB>min_version"; takes the active    #
# (min_version-gated) sct_not_after_sec, latest if several.                    #
#------------------------------------------------------------------------------#
sub chrome_distrust_rows
{
    my $proto = shift;
    my @rows;
    for my $blk ( split /trust_anchors\s*\{/, $proto )
    {
        my ($fp) = $blk =~ /sha256_hex:\s*"([0-9a-fA-F]+)"/;
        next unless $fp;
        my ( $best, $bestver );
        while ( $blk =~ /constraints:\s*\{(.*?)\}/gs )
        {
            my $c = $1;
            next unless $c =~ /min_version:\s*"([^"]+)"/;
            my $ver = $1;
            if ( $c =~ /sct_not_after_sec:\s*(\d+)/ )
            {
                my $e = $1 + 0;
                if ( !defined $best || $e > $best ) { $best = $e; $bestver = $ver; }
            }
        }
        push @rows, lc($fp) . "\t" . $best . "\t" . ( $bestver // '' ) if defined $best;
    }
    return @rows;
}

# ---- per-store run ---------------------------------------------------------
my @report;   # { name, label, status, roots, changed, extra, error }
my %cache_seen;   # fingerprints already placed in the completion cache this run

# Trust-anchor files that belong to another user than root (left by versions up
# to 1.4.9, see trust_owner_repair) are handed back before anything is written,
# so that a store which is not refreshed in this run is corrected as well.
{
    my ( $fixed, $failed ) = trust_owner_repair($trust_dir);
    if ( @$fixed || @$failed )
    {
        push @report, {
            name => 'trust-owner', label => 'Trust file ownership', unit => 'files',
            status => ( @$failed ? 'FAILED' : 'ok' ), roots => scalar @$fixed, changed => 1,
            extra => ( $dry ? 'would be handed back to root: ' : 'handed back to root: ' ) . join( ', ', @$fixed ),
            error => 'could not be handed back to root: ' . join( ', ', @$failed )
                   . ( @$fixed ? '; corrected: ' . join( ', ', @$fixed ) : '' ) };
    }
}

for my $name (@sel)
{
    my $s = $STORE{$name};
    my $url  = $url_override{$name}  || $s->{url};
    my $file = $file_override{$name};
    my $rec  = { name => $name, label => $s->{label}, status => 'ok',
                 roots => 0, changed => 0, extra => '', error => '' };
    eval {
        my ( $ders, $bad ) = extract_ders( fetch( $url, $file ) );
        die "no PEM certificates in the source (fingerprint-only report?)\n" unless @$ders;
        $rec->{roots} = scalar @$ders;
        my @extra;

        # combined trust bundle (this is what Trust verification checks against)
        my $bundle = join '', map { norm_pem($_) } @$ders;
        $rec->{changed} = write_file( "$trust_dir/$s->{out}", $bundle, 0644 );

        # Completion cache: EVERY store's roots feed the <sha256>.pem cache, so
        # chain auto-completion can reach a root that only one program ships.
        # De-duplicated by fingerprint across stores (and against existing
        # files). This is completion-only - never a trust anchor; trust is
        # checked separately against the bundles above.
        if ($do_cache)
        {
            my ( $new, $skip ) = ( 0, 0 );
            for my $der (@$ders)
            {
                my $fp = Digest::SHA::sha256_hex($der);
                my $f  = "$dir/$fp.pem";
                if ( $cache_seen{$fp}++ || -e $f ) { $skip++; next; }
                write_file( $f, norm_pem($der), 0600, 1 ) unless $dry;      # cache file: hand over
                $new++;
            }
            push @extra, "cache +$new/$skip";
        }

        # Chrome: authoritative SCTNotAfter table (with min_version)
        if ( $name eq 'chrome' && $do_dist )
        {
            my $pu = $url_override{'chrome-distrust'} || $s->{distrust_url};
            my $pf = $file_override{'chrome-distrust'};
            sleep 2 unless defined $pf;                # space the 2nd googlesource fetch
            my @rows = chrome_distrust_rows( fetch( $pu, $pf ) );
            if (@rows)
            {
                my $tsv = "# sha256_hex\\tsct_not_after_epoch\\tmin_version  (Chrome Root Store)\n"
                        . join( '', map { "$_\n" } sort @rows );
                write_file( "$trust_dir/chrome_distrust.tsv", $tsv, 0644 );
            }
            push @extra, scalar(@rows) . ' distrust';
        }

        push @extra, "$bad unparseable" if $bad;
        $rec->{extra} = join ', ', @extra;
    };
    if ($@) { chomp( my $e = $@ ); $rec->{status} = 'failed'; $rec->{error} = $e; }
    push @report, $rec;
}

# ---- Certificate Transparency log list (for SCT signature verification) ----
# Fetch the CT log list, optionally verify its detached signature, and write the
# processed  log_id(hex) -> key  table the decoder reads. Display-only feature;
# a failure here never affects the trust bundles above.
if ($do_ct)
{
    my $ct = prime_ct_logs($trust_dir);
    if ( $ct->{status} eq 'ok' )
    {
        push @report, {
            name => 'ct-logs', status => 'ok', label => 'CT log list', unit => 'logs',
            roots => $ct->{count}, changed => $ct->{changed},
            extra => $ct->{note} };
    }
    else
    {
        push @report, { name => 'ct-logs', status => 'FAILED', label => 'CT log list', roots => 0,
                        error => $ct->{error} };
    }
}

# Fetch the Mozilla Server-Side TLS policy (the cipher-rating reference). Stored
# as-is (JSON); the decoder parses it. Display-only; a failure never affects the
# trust bundles. Skipped when RATE_CIPHERS is 0 in the config.
my $rate_off = defined $CPCFG{RATE_CIPHERS}
             && $CPCFG{RATE_CIPHERS} =~ /^(?:0|off|false|no)$/i;
if ( $do_ciphers && !$rate_off )
{
    my $cp = prime_cipher_policy($trust_dir);
    if ( $cp->{status} eq 'ok' )
    {
        push @report, {
            name => 'mozilla-tls', status => 'ok', label => 'Mozilla TLS policy', unit => 'profiles',
            roots => $cp->{count}, changed => $cp->{changed}, extra => $cp->{note} };
    }
    else
    {
        push @report, { name => 'mozilla-tls', status => 'FAILED', label => 'Mozilla TLS policy', roots => 0,
                        error => $cp->{error} };
    }
}

# Pre-fetch + verify + index CRLs so the web tool's revocation check never pays
# the cold-fetch / first-parse cost. Opt-in (PRIME_CRL / --crl). Display-and-
# performance only: a failure here never affects the trust bundles above.
if ($do_crl)
{
    my $cr = prime_crls();
    if ( $cr->{status} eq 'ok' )
    {
        push @report, {
            name => 'crl-cache', status => 'ok', label => 'CRL cache', unit => 'CRLs',
            roots => $cr->{count}, changed => $cr->{changed}, extra => $cr->{note} };
    }
    else
    {
        push @report, { name => 'crl-cache', status => 'FAILED', label => 'CRL cache', roots => 0,
                        error => $cr->{error} };
    }
}

# ---- console summary -------------------------------------------------------
for my $r (@report)
{
    printf "%s%-10s %-20s %s\n", ( $dry ? '[dry-run] ' : '' ), $r->{name},
        ( $r->{status} eq 'ok'
            ? "$r->{roots} " . ( $r->{unit} // 'roots' ) . ( $r->{changed} ? ' (changed)' : ' (unchanged)' )
            : 'FAILED' ),
        ( $r->{status} eq 'ok' ? $r->{extra} : $r->{error} );
}
# Always show a CRL line so its absence is never a mystery: when priming is off
# (the default), say so and how to switch it on, without touching the report
# table / e-mail / exit status.
printf "%s%-10s %-20s %s\n", ( $dry ? '[dry-run] ' : '' ),
    'crl-cache', 'off', 'disabled (set PRIME_CRL=1 in the config, or pass --crl)'
    unless $do_crl;
my $n_fail = grep { $_->{status} ne 'ok' } @report;

# ---- optional e-mail summary ----------------------------------------------
if ( defined $email )
{
    my %cfg;
    for ( split /\s*,\s*/, $email )
    {
        $cfg{$1} = $2 if /^([^=]+)=(.*)$/;
    }
    _merge_smtp_cfg( \%cfg );           # fill to/from/smtp/port/tls/user from the config's SMTP_* + PRIMER_EMAIL_TO
    # L8: keep the SMTP password out of argv (where `ps` would expose it). With a
    # user set but no inline password=, take it from passwordfile=, then
    # $CERTCACHE_SMTP_PASSWORD, then the config's SMTP_PASSWORD_FILE / SMTP_PASSWORD.
    # An inline password= still works for compatibility but is discouraged.
    if ( defined $cfg{user} && length $cfg{user} && !length( $cfg{password} // '' ) )
    {
        my $pwfile = length( $cfg{passwordfile} // '' ) ? $cfg{passwordfile}
                   : $SMTPCFG{SMTP_PASSWORD_FILE};
        if ( length( $pwfile // '' ) && open my $pf, '<', $pwfile )
        {
            my $p = do { local $/; <$pf> }; close $pf;
            $p =~ s/\s+\z//; $cfg{password} = $p;
        }
        elsif ( length( $ENV{CERTCACHE_SMTP_PASSWORD} // '' ) )
        {
            $cfg{password} = $ENV{CERTCACHE_SMTP_PASSWORD};
        }
        elsif ( length( $SMTPCFG{SMTP_PASSWORD} // '' ) )
        {
            $cfg{password} = $SMTPCFG{SMTP_PASSWORD};
        }
    }
    my $html = email_html( \@report );
    # the same prefix as the other notification of the package (gen_ssh_audit_db.pl),
    # so one mail rule catches both
    my $subj = sprintf( '[decode_cer] reference data: %s (%d set%s%s)',
        ( $n_fail ? "$n_fail FAILED" : 'OK' ),
        scalar @report, ( @report == 1 ? '' : 's' ),
        ( $dry ? ', dry-run' : '' ) );
    if ($dry)
    {
        print "\n----- e-mail ($subj) -----\n$html\n";
    }
    elsif ( $cfg{to} && $cfg{from} && $cfg{smtp} )
    {
        eval { send_mail( \%cfg, $subj, $html ); 1 }
            or warn "e-mail summary failed: $@";
    }
    else { warn "e-mail not sent: need to=, plus from= and smtp= (these two may come "
             . "from the config's SMTP_ENVELOPE_FROM / SMTP_SERVER)\n"; }
}

exit( $n_fail ? 1 : 0 );

# ---- e-mail rendering (fetchconfig-style inline-styled HTML) ---------------

#------------------------------------------------------------------------------#
# function name: esc_html()                                                    #
#                                                                              #
# HTML-escape &, < and > for the summary e-mail.                               #
#------------------------------------------------------------------------------#
sub esc_html
{
    my $s = shift; $s = '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s;
}

#------------------------------------------------------------------------------#
# function name: _merge_smtp_cfg()                                             #
#                                                                              #
# Fill missing --email fields from the shared config's SMTP_* keys (the web    #
# app's CSR-mailer keys) and PRIMER_EMAIL_TO, so a scheduled run can be a bare #
# `--email`: to= <- PRIMER_EMAIL_TO, from= <- SMTP_ENVELOPE_FROM, smtp= <-     #
# SMTP_SERVER[:SMTP_PORT], tls= <- SMTP_TLS, user= <- SMTP_USER. Values given  #
# on --email always win.                                                       #
#------------------------------------------------------------------------------#
sub _merge_smtp_cfg
{
    my ($cfg) = @_;
    $cfg->{to}   = $SMTPCFG{PRIMER_EMAIL_TO}
        if !length( $cfg->{to}   // '' ) && length( $SMTPCFG{PRIMER_EMAIL_TO}    // '' );
    $cfg->{from} = $SMTPCFG{SMTP_ENVELOPE_FROM}
        if !length( $cfg->{from} // '' ) && length( $SMTPCFG{SMTP_ENVELOPE_FROM} // '' );
    # Optional distinct From: header; the envelope sender stays {from}.
    $cfg->{header_from} = $SMTPCFG{PRIMER_EMAIL_FROM}
        if !length( $cfg->{header_from} // '' ) && length( $SMTPCFG{PRIMER_EMAIL_FROM} // '' );
    if ( !length( $cfg->{smtp} // '' ) && length( $SMTPCFG{SMTP_SERVER} // '' ) )
    {
        $cfg->{smtp} = $SMTPCFG{SMTP_SERVER};
        $cfg->{smtp} .= ':' . $SMTPCFG{SMTP_PORT}
            if length( $SMTPCFG{SMTP_PORT} // '' ) && $cfg->{smtp} !~ /:\d+$/;
    }
    $cfg->{tls}  = $SMTPCFG{SMTP_TLS}  if !length( $cfg->{tls}  // '' ) && length( $SMTPCFG{SMTP_TLS}  // '' );
    $cfg->{user} = $SMTPCFG{SMTP_USER} if !length( $cfg->{user} // '' ) && length( $SMTPCFG{SMTP_USER} // '' );
    return $cfg;
}

#------------------------------------------------------------------------------#
# function name: email_html()                                                  #
#                                                                              #
# HTML body of the summary e-mail: a fixed-width card with the logo header and #
# a table with one row per data set, inline-styled so that mail clients render #
# it the same way.                                                             #
#------------------------------------------------------------------------------#
sub email_html
{
    my $rows = shift;
    my $HEAD = '#1f4e79'; my @ZEBRA = ( '#e9ebee', '#d8dce1' );
    my $RED = '#c0272d'; my $BLUE = '#2451c4'; my $GREEN = '#2e7d32';
    my $font = 'font-family: sans-serif; line-height: 100%;';
    my $th = sub {
        my $k = 0;
        join '', map {                               # first column (Data set): no wrap
          my $nw = $k++ == 0 ? ' nowrap' : '';
          qq{<th$nw bgcolor="$HEAD" style="background-color:$HEAD;color:#fff;}
          . ( $nw ? 'white-space:nowrap;' : '' )
          . qq{padding:5px 10px;text-align:left;$font">} . esc_html($_) . '</th>' } @_;
    };
    my $i = 0;
    my $body = '';
    for my $r (@$rows)
    {
        my $bg = $ZEBRA[ $i++ % 2 ];
        my ( $state, $col ) =
            $r->{status} eq 'ok'
            ? ( ( $r->{changed} ? 'changed' : 'unchanged' ),
                ( $r->{changed} ? $BLUE : '' ) )
            : ( 'FAILED', $RED );
        my $statecell = $col ? qq{<span style="color:$col;">} . esc_html($state) . '</span>'
                             : esc_html($state);
        my $detail = $r->{status} eq 'ok' ? $r->{extra} : $r->{error};
        my @cells = ( esc_html( $r->{label} ),
                      ( $r->{status} eq 'ok' ? $r->{roots} : '-' ),
                      $statecell, esc_html($detail) );
        my $k = 0;
        $body .= qq{<tr bgcolor="$bg" style="background-color:$bg;">}
               . join( '', map {                     # first column (Data set): no wrap
                   my $nw = $k++ == 0 ? ' nowrap' : '';
                   qq{<td$nw bgcolor="$bg" style="background-color:$bg;padding:5px 10px;}
                   . ( $nw ? 'white-space:nowrap;' : '' ) . qq{$font">$_</td>} } @cells )
               . "</tr>\n";
    }
    my $when = POSIX::strftime( '%Y-%m-%d %H:%M:%S %Z', localtime );
    # Table-based card with a FIXED pixel width centred by the outer table.
    # Outlook (Word engine) ignores max-width / border-radius and mishandles a
    # <div> background - it respects table width= and bgcolor= attributes, so a
    # fixed-width table renders the same contained card Thunderbird shows,
    # instead of a full-width white box. Keep bgcolor= alongside the styles and
    # avoid bare <p> blocks inside the card (put text in <td>s).
    return qq{<html><head><meta http-equiv="Content-Type" content="text/html; charset=UTF-8">}
         . qq{<!--[if mso]><xml><o:OfficeDocumentSettings><o:PixelsPerInch>96</o:PixelsPerInch>}
         . qq{</o:OfficeDocumentSettings></xml><![endif]--></head>}
         . qq{<body style="margin:0;padding:0;background-color:#f4f5f7;">}
         . qq{<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" }
         . qq{bgcolor="#f4f5f7" style="background-color:#f4f5f7;"><tr>}
         . qq{<td align="center" style="padding:20px 12px;">}
         . qq{<table role="presentation" width="860" cellpadding="0" cellspacing="0" border="0" }
         . qq{bgcolor="#ffffff" style="width:860px;max-width:860px;background-color:#ffffff;}
         . qq{border:1px solid #e1e4e8;border-radius:8px;">}
         # --- header (logo + title) ---
         . qq{<tr><td style="padding:16px 20px 6px;">}
         . qq{<table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>}
         . qq{<td style="vertical-align:middle;"><img src="cid:ctblogo" alt="" width="40" height="40" style="display:block;border-radius:8px;"></td>}
         . qq{<td style="vertical-align:middle;padding-left:12px;">}
         . qq{<span style="$font font-size:18px;font-weight:600;color:#1f4e79;">Certificate Toolbox</span><br>}
         . qq{<span style="$font color:#555;font-size:13px;">trust-store priming</span></td>}
         . qq{</tr></table></td></tr>}
         # --- timestamp ---
         . qq{<tr><td style="padding:0 20px 12px;color:#555;font-size:13px;$font">$when</td></tr>}
         # --- results table ---
         . qq{<tr><td style="padding:0 20px 4px;">}
         . qq{<table width="100%" cellspacing="0" cellpadding="0" border="0" style="border-collapse:collapse;$font">}
         . '<tr>' . $th->( 'Data set', 'Roots', 'State', 'Detail' ) . "</tr>\n"
         . $body
         . qq{</table></td></tr>}
         # --- footer ---
         . qq{<tr><td style="padding:10px 20px 16px;color:#8a929b;font-size:12px;$font">}
         . qq{prime_trust.pl $VERSION &middot; decode_cer</td></tr>}
         . qq{</table></td></tr></table></body></html>};
}

#------------------------------------------------------------------------------#
# function name: send_mail()                                                   #
#                                                                              #
# Send the summary e-mail through $cfg->{smtp}: STARTTLS before authentication #
# when the server offers it (tls=require forces it, tls=off disables it), SMTP #
# AUTH when a user is set, and a multipart/related message carrying the        #
# plain-text fallback (email_text), the HTML body and the inline logo. Dies on #
# an SMTP error.                                                               #
#------------------------------------------------------------------------------#
sub send_mail
{
    my ( $cfg, $subject, $html ) = @_;
    require Net::SMTP;
    my $smtp = Net::SMTP->new( $cfg->{smtp}, Timeout => 30 )
        or die "SMTP connect to $cfg->{smtp} failed\n";
    # L8: upgrade to TLS before authenticating so the credentials never cross
    # the wire in clear. Opportunistic: used when the server advertises
    # STARTTLS and Net::SMTP supports it; tls=require forces it (fail if the
    # server will not, or IO::Socket::SSL is missing), tls=off disables it.
    my $tls = lc( $cfg->{tls} // 'auto' );
    if ( $tls ne 'off' && $smtp->can('starttls') && ( $smtp->supports('STARTTLS') || $tls eq 'require' ) )
    {
        unless ( $smtp->starttls )
        {
            die "STARTTLS failed (tls=require)\n" if $tls eq 'require';
            warn "STARTTLS not established; continuing without TLS\n";
        }
    }
    elsif ( $tls eq 'require' )
    {
        die "tls=require but this Net::SMTP has no STARTTLS support\n";
    }
    if ( defined $cfg->{user} && length $cfg->{user} )
    {
        $smtp->auth( $cfg->{user}, $cfg->{password} )
            or die "SMTP auth failed\n";
    }
    $smtp->mail( $cfg->{from} ) or die "MAIL FROM rejected\n";
    my @to = split /\s*[;, ]\s*/, $cfg->{to};
    $smtp->to(@to) or die "RCPT TO rejected\n";
    $smtp->data;
    # MIME requires CRLF in headers and at boundaries; bare "\n" breaks
    # multipart parsing in many clients, which then fail to show the inline
    # cid: image. Use "\r\n" throughout. This structure (multipart/related
    # wrapping multipart/alternative + a Content-ID logo, boundary folded onto
    # a continuation line, HTML as quoted-printable) is the one proven to
    # render the inline logo in fetchconfig / fetchconfig-web - do not retidy.
    # From: header may differ from the envelope sender (PRIMER_EMAIL_FROM).
    my $hfrom = length( $cfg->{header_from} // '' ) ? $cfg->{header_from} : $cfg->{from};
    $smtp->datasend("From: $hfrom\r\n");
    $smtp->datasend( "To: " . join( ', ', @to ) . "\r\n" );
    $smtp->datasend("Subject: $subject\r\n");
    $smtp->datasend("MIME-Version: 1.0\r\n");

    ( my $logo = defined $LOGO_PNG_BASE64 ? $LOGO_PNG_BASE64 : '' ) =~ s/\s+//g;
    if ( length $logo )
    {
        my $rand12 = sub {
            my $b = '';
            if ( open my $rf, '<:raw', '/dev/urandom' )
            {
                while ( length($b) < 12 ) { my $g = read( $rf, my $c, 12 - length $b ); last if !$g; $b .= $c; }
                close $rf;
            }
            $b .= pack( 'N', int( rand(0xffffffff) ) ) while length($b) < 12;
            return unpack( 'H*', substr( $b, 0, 12 ) );
        };
        my $rb = 'ctbR-' . $rand12->();
        my $ab = 'ctbA-' . $rand12->();

        ( my $text = email_text($subject) ) =~ s/\r?\n/\r\n/g;

        $smtp->datasend(qq{Content-Type: multipart/related;\r\n\tboundary="$rb"\r\n});
        $smtp->datasend("\r\n");
        # 1) multipart/alternative (text + HTML)
        $smtp->datasend("--$rb\r\n");
        $smtp->datasend(qq{Content-Type: multipart/alternative;\r\n\tboundary="$ab"\r\n\r\n});
        $smtp->datasend("--$ab\r\n");
        $smtp->datasend("Content-Type: text/plain; charset=UTF-8\r\n");
        $smtp->datasend("Content-Transfer-Encoding: 8bit\r\n\r\n");
        $smtp->datasend( $text . "\r\n" );
        $smtp->datasend("--$ab\r\n");
        # HTML as quoted-printable: long table rows past the 998-octet SMTP
        # limit would otherwise be folded mid-tag by an MTA and corrupt the HTML.
        $smtp->datasend("Content-Type: text/html; charset=UTF-8\r\n");
        $smtp->datasend("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        $smtp->datasend( encode_qp( $html, "\r\n" ) . "\r\n" );
        $smtp->datasend("--$ab--\r\n");
        # 2) the inline logo (base64 PNG, Content-ID matches cid:ctblogo)
        $smtp->datasend("--$rb\r\n");
        $smtp->datasend("Content-Type: image/png\r\n");
        $smtp->datasend("Content-Transfer-Encoding: base64\r\n");
        $smtp->datasend("Content-ID: <ctblogo>\r\n");
        $smtp->datasend("Content-Disposition: inline; filename=\"logo.png\"\r\n\r\n");
        ( my $b64 = $logo ) =~ s/(.{1,76})/$1\r\n/g;
        $smtp->datasend($b64);
        $smtp->datasend("--$rb--\r\n");
    }
    else
    {
        $smtp->datasend("Content-Type: text/html; charset=UTF-8\r\n");
        $smtp->datasend("Content-Transfer-Encoding: quoted-printable\r\n\r\n");
        $smtp->datasend( encode_qp( $html, "\r\n" ) );
    }

    $smtp->dataend;
    $smtp->quit;
}

#------------------------------------------------------------------------------#
# function name: email_text()                                                  #
#                                                                              #
# Short plain-text fallback for the multipart/alternative part.                #
#------------------------------------------------------------------------------#
sub email_text
{
    my $subject = shift;
    my $when = POSIX::strftime( '%Y-%m-%d %H:%M:%S %Z', localtime );
    return "Certificate Toolbox - trust-store priming\r\n"
         . "$when\r\n\r\n"
         . "$subject\r\n\r\n"
         . "This is an HTML message; please view it in an HTML-capable mail client.\r\n";
}

# ---- Certificate Transparency log list ------------------------------------
# For the decoder's SCT signature verification: fetch the CT log list, optionally
# verify its detached signature, and write a processed  log_id(hex) -> key  table.

#------------------------------------------------------------------------------#
# function name: _ct_resolve_pubkey()                                          #
#                                                                              #
# Resolve the Google log-list signing key (trust anchor). Order: explicit      #
# CT_LOG_PUBKEY, a key bundled with the package, a key pinned by a previous    #
# bootstrap, else bootstrap-fetch it ONCE from the official URL and pin it     #
# under the (root-owned) trust dir. Returns ( path, note ); the note is set    #
# only on a fresh bootstrap so the summary can tell the admin to verify its    #
# fingerprint.                                                                 #
#------------------------------------------------------------------------------#
sub _ct_resolve_pubkey
{
    return ( $CTCFG{CT_LOG_PUBKEY}, '' )
        if defined $CTCFG{CT_LOG_PUBKEY} && length $CTCFG{CT_LOG_PUBKEY} && -r $CTCFG{CT_LOG_PUBKEY};
    my $bundled = File::Basename::dirname($0) . '/ct-logs/google-log-list-pubkey.pem';
    return ( $bundled, '' ) if -r $bundled;
    my $pinned = "$trust_dir/ct-log-pubkey.pem";
    return ( $pinned, '' ) if -r $pinned;                 # pinned by a prior run
    my $url = ( defined $CTCFG{CT_LOG_PUBKEY_URL} && length $CTCFG{CT_LOG_PUBKEY_URL} )
            ? $CTCFG{CT_LOG_PUBKEY_URL}
            : 'https://www.gstatic.com/ct/log_list/v3/log_list_pubkey.pem';
    return ( '', '' ) unless length $url;
    my $pem = eval { fetch($url) };
    return ( '', '' ) if $@ || !defined $pem || $pem !~ /-----BEGIN [A-Z ]*PUBLIC KEY-----/;
    return ( '', '' ) if $dry;                            # dry-run: never write
    write_file( $pinned, $pem, 0644 );
    return ( $pinned, "key bootstrap-fetched from $url to $pinned - VERIFY its fingerprint out-of-band" );
}

#------------------------------------------------------------------------------#
# function name: _ct_json_to_tsv()                                             #
#                                                                              #
# Parse a Google v3 CT log list (JSON) into TSV lines:                         #
#   logid_hex \t base64-SPKI-key \t state \t description \t operator           #
# The 5th column (operator) is additive - a decoder reading only the first     #
# four columns is unaffected; it drives the CT-policy operator-diversity       #
# check.                                                                       #
#------------------------------------------------------------------------------#
sub _ct_json_to_tsv
{
    my ($json) = @_;
    require JSON::PP;
    require MIME::Base64;
    my $data = JSON::PP->new->utf8->decode($json);
    my ( @lines, %seen );
    for my $op ( @{ $data->{operators} || [] } )
    {
        ( my $opname = $op->{name} // '' ) =~ s/[\t\r\n]+/ /g;
        # RFC 6962 logs AND Static-CT-API "tiled" logs - both carry key + log_id
        # and their SCTs verify identically.
        for my $log ( @{ $op->{logs} || [] }, @{ $op->{tiled_logs} || [] } )
        {
            my $lid = $log->{log_id};
            ( my $key = $log->{key} // '' ) =~ s/\s+//g;
            next unless defined $lid && length $lid && length $key;
            my $raw = MIME::Base64::decode_base64($lid);
            next unless length($raw) == 32;                       # log_id = SHA-256(key)
            my $hex = unpack( 'H*', $raw );
            next if $seen{$hex}++;
            my $state = ref $log->{state} eq 'HASH' ? ( ( sort keys %{ $log->{state} } )[0] // '' ) : '';
            ( my $desc = $log->{description} // '' ) =~ s/[\t\r\n]+/ /g;
            push @lines, join( "\t", $hex, $key, $state, $desc, $opname );
        }
    }
    return @lines;
}

#------------------------------------------------------------------------------#
# function name: _ct_pubkey_fingerprint()                                      #
#                                                                              #
# SHA-256 of a PEM public key's SubjectPublicKeyInfo DER - identical to        #
#   openssl pkey -pubin -in KEY.pem -outform DER | openssl dgst -sha256        #
# (the "PUBLIC KEY" PEM body IS the base64 of the SPKI DER). Lets the summary  #
# / e-mail carry the signing-key fingerprint so the admin can spot a key       #
# change.                                                                      #
#------------------------------------------------------------------------------#
sub _ct_pubkey_fingerprint
{
    my $path = shift;
    return '' unless defined $path && length $path && -r $path;
    open my $fh, '<', $path or return '';
    local $/; my $pem = <$fh>; close $fh;
    return '' unless $pem =~ /-----BEGIN [A-Z ]*PUBLIC KEY-----(.+?)-----END/s;
    require MIME::Base64; require Digest::SHA;
    return Digest::SHA::sha256_hex( MIME::Base64::decode_base64($1) );
}

#------------------------------------------------------------------------------#
# function name: _ct_verify_sig_with_key()                                     #
#                                                                              #
# Verify a detached signature over $data with the PEM public key at $pub. The  #
# algorithm follows CT_LOG_SIG_ALG: 'auto' (default) detects RSA vs ECDSA from #
# the key (Google's current key is RSA, verified with SHA-256 as `openssl dgst #
# -sha256 -verify` does); 'rsa[-sha256]' / 'ecdsa[-sha256]' pin it. Returns 1  #
# (verified), 0 (loaded but signature invalid / wrong pinned type).            #
#------------------------------------------------------------------------------#
sub _ct_verify_sig_with_key
{
    my ( $pub, $sig, $data ) = @_;
    my $alg = lc( $CTCFG{CT_LOG_SIG_ALG} // 'auto' );
    $alg = 'auto' unless length $alg;
    my $try_rsa = sub {
        eval { require Crypt::PK::RSA; 1 } or return undef;
        my $k = eval { Crypt::PK::RSA->new($pub) };
        return undef unless $k;                       # not an RSA key
        my $ok = eval { $k->verify_message( $sig, $data, 'SHA256', 'v1.5' ) };
        return $@ ? 0 : ( $ok ? 1 : 0 );
    };
    my $try_ecc = sub {
        eval { require Crypt::PK::ECC; 1 } or return undef;
        my $k = eval { Crypt::PK::ECC->new($pub) };
        return undef unless $k;                       # not an EC key
        my $ok = eval { $k->verify_message( $sig, $data, 'SHA256' ) };
        return $@ ? 0 : ( $ok ? 1 : 0 );
    };
    if    ( $alg =~ /^rsa/ )   { my $r = $try_rsa->(); return defined $r ? $r : 0; }
    elsif ( $alg =~ /^ec/ )    { my $r = $try_ecc->(); return defined $r ? $r : 0; }
    else {                                            # auto: whichever class loads the key
        my $r = $try_rsa->();  return $r if defined $r;
        my $e = $try_ecc->();  return defined $e ? $e : 0;
    }
}

#------------------------------------------------------------------------------#
# function name: _ct_verify_list_sig()                                         #
#                                                                              #
# Verify the detached signature over the raw list bytes with the Google key.   #
# Returns ( checked, ok, note ).                                               #
#                                                                              #
# The signature is fetched from CT_LOG_SIG_URL. checked is 0 when the          #
# signature could not be checked (no URL, no CryptX, no signing key, fetch     #
# failed); checked 1 with ok 0 means the signature is invalid.                 #
#------------------------------------------------------------------------------#
sub _ct_verify_list_sig
{
    my ($jsonref) = @_;
    my $sigurl = exists $CTCFG{CT_LOG_SIG_URL} ? $CTCFG{CT_LOG_SIG_URL}
               : 'https://www.gstatic.com/ct/log_list/v3/all_logs_list.sig';
    return ( 0, 0, 'list signature not checked (CT_LOG_SIG_URL empty)' ) unless length $sigurl;
    return ( 0, 0, 'list signature not checked (CryptX not installed)' )
        unless eval { require Crypt::PK::ECC; 1 };
    my ( $pub, $keynote ) = _ct_resolve_pubkey();
    return ( 0, 0, 'list signature not checked (no signing key; set CT_LOG_PUBKEY)' )
        unless length $pub && -r $pub;
    my $sig = eval { fetch($sigurl) };
    return ( 0, 0, 'list signature not checked (signature fetch failed)' )
        if $@ || !defined $sig || !length $sig;
    # Verify over the EXACT file bytes: downgrade a decoded (utf8-flagged) string
    # back to its byte form so the SHA-256 matches what Google signed.
    my $data = ${$jsonref}; utf8::encode($data) if utf8::is_utf8($data);
    my $ok = _ct_verify_sig_with_key( $pub, $sig, $data );
    return ( 1, 0, 'list SIGNATURE INVALID - list rejected' ) unless $ok;
    my $fp = _ct_pubkey_fingerprint($pub);
    return ( 1, 1, 'list signature verified'
                 . ( length $fp ? "; signing-key SHA-256=$fp" : '' )
                 . ( length $keynote ? " ($keynote)" : '' ) );
}

#------------------------------------------------------------------------------#
# function name: prime_ct_logs()                                               #
#                                                                              #
# Fetch the Google v3 CT log list (CT_LOG_LIST_URL), verify its signature, and #
# write it as ct-logs.tsv into $outdir; with CT_LOG_LIST_URL_APPLE set, the    #
# logs of Apple's list that Google's lacks are added. A list with an invalid   #
# signature or without logs is rejected and the existing file is kept. Returns #
# { status => 'ok', count, changed, note } or { status => 'FAILED', error }.   #
#------------------------------------------------------------------------------#
sub prime_ct_logs
{
    my ($outdir) = @_;
    my $url = ( defined $CTCFG{CT_LOG_LIST_URL} && length $CTCFG{CT_LOG_LIST_URL} )
            ? $CTCFG{CT_LOG_LIST_URL}
            : 'https://www.gstatic.com/ct/log_list/v3/all_logs_list.json';
    my $out = ( defined $CTCFG{CT_LOG_LIST} && length $CTCFG{CT_LOG_LIST} )
            ? $CTCFG{CT_LOG_LIST} : "$outdir/ct-logs.tsv";

    # --ct-refresh-key: drop the pinned signing key so it is bootstrap-fetched anew
    unlink "$trust_dir/ct-log-pubkey.pem" if $ct_refresh_key && !$dry;

    my $json = eval { fetch($url) };
    return { status => 'FAILED', error => "fetch $url: " . ( $@ || 'empty' ) }
        if $@ || !defined $json || !length $json;

    my ( $checked, $sigok, $signote ) = _ct_verify_list_sig( \$json );
    return { status => 'FAILED', error => $signote } if $checked && !$sigok;

    my @lines = eval { _ct_json_to_tsv($json) };
    return { status => 'FAILED', error => "parse log list: $@" } if $@;
    return { status => 'FAILED', error => 'log list parsed to 0 logs' } unless @lines;

    my $applied = 0;                                           # optional Apple union
    my $apple = $CTCFG{CT_LOG_LIST_URL_APPLE} // '';
    if ( length $apple )
    {
        my $aj = eval { fetch($apple) };
        if ( !$@ && defined $aj && length $aj )
        {
            my %have = map { ( split /\t/, $_ )[0] => 1 } @lines;
            for my $ln ( eval { _ct_json_to_tsv($aj) } )
            {
                my $id = ( split /\t/, $ln )[0];
                next if $have{$id}++;
                push @lines, $ln; $applied++;
            }
        }
    }

    my $content = join( "\n", @lines ) . "\n";
    my $changed = $dry ? 0 : write_file( $out, $content, 0644 );
    my $note = $signote . ( $applied ? "; +$applied Apple" : '' ) . " -> $out";
    return { status => 'ok', count => scalar @lines, changed => $changed, note => $note };
}

#------------------------------------------------------------------------------#
# function name: _ver_lt()                                                     #
#                                                                              #
# True when dotted version $a is strictly older than $b (per-component integer #
# compare, so 5.10 > 5.7).                                                     #
#------------------------------------------------------------------------------#
sub _ver_lt
{
    my ( $a, $b ) = @_;
    my @A = map { $_ + 0 } split /\./, ( defined $a ? $a : '0' );
    my @B = map { $_ + 0 } split /\./, ( defined $b ? $b : '0' );
    my $n = @A > @B ? $#A : $#B;
    for my $i ( 0 .. $n )
    {
        my $x = $A[$i] // 0;
        my $y = $B[$i] // 0;
        return 1 if $x < $y;
        return 0 if $x > $y;
    }
    return 0;
}

#------------------------------------------------------------------------------#
# function name: prime_cipher_policy()                                         #
#                                                                              #
# Fetch the Mozilla Server-Side TLS policy JSON and store it as-is (the        #
# decoder parses it). Validates that it is JSON with usable profiles and       #
# refuses a version older than the pinned copy. Display-only; failure never    #
# affects the trust bundles.                                                   #
#------------------------------------------------------------------------------#
sub prime_cipher_policy
{
    my ($trust_dir) = @_;
    my $url = ( defined $CPCFG{CIPHER_POLICY_URL} && length $CPCFG{CIPHER_POLICY_URL} )
            ? $CPCFG{CIPHER_POLICY_URL}
            : 'https://ssl-config.mozilla.org/guidelines/latest.json';
    my $out = ( defined $CPCFG{CIPHER_POLICY_FILE} && length $CPCFG{CIPHER_POLICY_FILE} )
            ? $CPCFG{CIPHER_POLICY_FILE}
            : "$trust_dir/mozilla-tls.json";

    my $json = eval { fetch( $url, undef ) };
    return { status => 'FAILED', error => "fetch $url: " . ( $@ || 'empty' ) }
        if $@ || !defined $json || !length $json;

    require JSON::PP;
    my $data = eval { JSON::PP->new->utf8->decode($json) };
    return { status => 'FAILED', error => "parse policy: $@" }
        if $@ || ref $data ne 'HASH';
    my $cfgs = $data->{configurations} || $data->{profiles};
    return { status => 'FAILED', error => 'policy has no configurations' }
        unless ref $cfgs eq 'HASH';
    my @profs = grep { ref $cfgs->{$_} eq 'HASH' } qw(modern intermediate old);
    return { status => 'FAILED', error => 'policy has no usable profiles' }
        unless @profs;

    my $newv = $data->{version};
    if ( defined $newv && -f $out )
    {
        my $oldraw = do { local $/; open my $h, '<', $out or undef; $h ? <$h> : '' };
        my $old = ( defined $oldraw && length $oldraw )
                ? eval { JSON::PP->new->utf8->decode($oldraw) } : undef;
        if ( ref $old eq 'HASH' && defined $old->{version}
             && _ver_lt( $newv, $old->{version} ) )
        {
            return { status => 'FAILED',
                     error => "downloaded version $newv is older than pinned $old->{version}" };
        }
    }

    my $changed = write_file( $out, $json, 0644 );
    my $note = sprintf 'v%s, %d profiles -> %s',
               ( defined $newv ? $newv : '?' ), scalar @profs, $out;
    return { status => 'ok', count => scalar @profs, changed => $changed, note => $note };
}

# ===========================================================================
# CRL priming (--crl).  Pre-fetch, verify and index the CRLs the web tool will
# need, writing the EXACT Storable index decode_cer.mpl's _crl_load() consumes:
#
#   $CRL_CACHE/<md5(url)>.idx = { nu  => nextUpdate epoch,
#                                 list=> { HEXSERIAL => revDate epoch | 1 },
#                                 fmt => 'hex', v => 1,
#                                 exp => min(nextUpdate, now + 7d) }
#
# so a request never pays the cold-fetch + first-parse cost of a large list.
# openssl (the configured binary) does the signature verify (crl -CAfile) and the
# -text dump we parse; no CryptX dependency here.  A .toobig marker left by the
# request path is cleared when we write an index, so the primer can even warm
# CRLs the request path skips as oversized.
# ===========================================================================

#------------------------------------------------------------------------------#
# function name: _ossl()                                                       #
#                                                                              #
# Run the configured openssl, capturing (stdout, stderr, exit-code). stderr is #
# always tiny for the sub-commands used here (verify banner / errors), so      #
# reading stdout to completion first cannot deadlock.                          #
#------------------------------------------------------------------------------#
sub _ossl
{
    my @args = @_;
    return ( undef, undef, -1 ) unless length $openssl && -x $openssl;
    require IPC::Open3; require Symbol;
    my $eh = Symbol::gensym();
    my ( $out, $err ) = ( '', '' );
    my ( $in, $oh );
    my $pid = eval { IPC::Open3::open3( $in, $oh, $eh, $openssl, @args ) };
    return ( undef, undef, -1 ) unless $pid;
    close $in;
    { local $/; $out = <$oh> // ''; $err = <$eh> // ''; }
    waitpid $pid, 0;
    return ( $out, $err, $? >> 8 );
}

#------------------------------------------------------------------------------#
# function name: _crl_build_cafile()                                           #
#                                                                              #
# Concatenate every CA-cache cert and trust-bundle cert into one temp CAfile,  #
# so openssl can find each CRL's issuer when verifying.  Returns the path or   #
# undef.                                                                       #
#------------------------------------------------------------------------------#
sub _crl_build_cafile
{
    require File::Temp;
    my ( $fh, $path ) =
        eval { File::Temp::tempfile( 'ptcrlca-XXXXXX', TMPDIR => 1, SUFFIX => '.pem' ) };
    return undef unless $fh;
    binmode $fh;
    my $n = 0;
    for my $d ( $dir, $trust_dir )
    {
        next unless length $d && -d $d;
        opendir my $dh, $d or next;
        for my $e ( sort readdir $dh )
        {
            next if $e =~ /^\./;
            next unless $e =~ /\.(pem|crt|cer)$/i;
            open my $cf, '<', "$d/$e" or next;
            local $/; my $c = <$cf>; close $cf;
            if ( defined $c && $c =~ /-----BEGIN CERTIFICATE-----/ ) { print $fh $c, "\n"; $n++; }
        }
        closedir $dh;
    }
    close $fh;
    return $n ? $path : do { unlink $path; undef };
}

#------------------------------------------------------------------------------#
# function name: _crl_harvest_urls()                                           #
#                                                                              #
# Collect the CRL distribution-point URLs to prime, de-duplicated, from:       #
#   (a) the CDPs of the cached CA certs (intermediates),                       #
#   (b) the CRL_URL_MANIFEST of URLs seen on submitted certs,                  #
#   (c) the PRIME_CRL_URLS static list.                                        #
#------------------------------------------------------------------------------#
sub _crl_harvest_urls
{
    my ( @urls, %seen );
    my $add = sub {
        for my $raw (@_)
        {
            next unless defined $raw && length $raw;
            ( my $u = $raw ) =~ s/^\s+//;    # copy: never mutate the caller's
            $u =~ s/\s+\z//;                 # value (e.g. a read-only $1 capture)
            next unless length $u && $u =~ m{^https?://}i;
            push @urls, $u unless $seen{$u}++;
        }
    };

    if ( length $dir && -d $dir )
    {
        opendir my $dh, $dir or return ();
        for my $e ( sort readdir $dh )
        {
            next if $e =~ /^\./;
            next unless $e =~ /\.(pem|crt|cer)$/i;
            my ($out) = _ossl( 'x509', '-in', "$dir/$e", '-noout',
                               '-ext', 'crlDistributionPoints' );
            next unless defined $out;
            while ( $out =~ m{URI:\s*(https?://\S+)}g ) { $add->($1); }
        }
        closedir $dh;
    }

    my $man = $CRLCFG{CRL_URL_MANIFEST};
    if ( defined $man && length $man && -r $man )
    {
        if ( open my $mh, '<', $man )
        {
            while ( my $l = <$mh> ) { chomp $l; $add->($l); }
            close $mh;
        }
    }

    $add->( split /[\s,]+/, $CRLCFG{PRIME_CRL_URLS} )
        if defined $CRLCFG{PRIME_CRL_URLS} && length $CRLCFG{PRIME_CRL_URLS};

    return @urls;
}

# ---- proxy-exclude / LOCAL_NETWORK routing ---------------------------------
# A compact port of decode_cer.mpl's LOCAL_NETWORK matcher, so the primer reaches
# the SAME internal hosts directly that the web app does. Entries (comma OR
# semicolon separated) are hostname globs (*,?), single IPs, or CIDRs (v4/v6).

#------------------------------------------------------------------------------#
# function name: _px_pack()                                                    #
#                                                                              #
# Pack a textual IP address: ( address family, packed bytes ), or () when it   #
# is not an IP literal.                                                        #
#------------------------------------------------------------------------------#
sub _px_pack
{
    my $ip = shift;
    require Socket;
    my $p4 = eval { Socket::inet_pton( Socket::AF_INET(), $ip ) };
    return ( Socket::AF_INET(), $p4 ) if defined $p4 && length $p4 == 4;
    my $p6 = eval { Socket::inet_pton( Socket::AF_INET6(), $ip ) };
    return ( Socket::AF_INET6(), $p6 ) if defined $p6 && length $p6 == 16;
    return ();
}

#------------------------------------------------------------------------------#
# function name: _px_looks_like_ip()                                           #
#                                                                              #
# True when the argument looks like an IPv4 literal (digits and dots only) or  #
# contains a colon (IPv6).                                                     #
#------------------------------------------------------------------------------#
sub _px_looks_like_ip { defined $_[0] && ( $_[0] =~ /\A[0-9.]+\z/ || $_[0] =~ /:/ ) }

#------------------------------------------------------------------------------#
# function name: _px_parse()                                                   #
#                                                                              #
# Parse the proxy-exclude list (comma or semicolon separated) into host-name   #
# globs (@PX_GLOBS) and CIDR networks (@PX_NETS). Re-parsed only when the      #
# value changes.                                                               #
#------------------------------------------------------------------------------#
sub _px_parse
{
    my $src = defined $_[0] ? $_[0] : '';
    return if $PX_SRC eq $src;                        # already parsed this value
    @PX_GLOBS = (); @PX_NETS = (); $PX_SRC = $src;
    require Socket;
    for my $raw ( split /[;,]/, $src )
    {
        ( my $e = $raw ) =~ s/^\s+//; $e =~ s/\s+\z//;
        next unless length $e;
        if ( $e =~ m{^([0-9A-Fa-f:.]+)/(\d+)$} )      # CIDR
        {
            my ( $addr, $plen ) = ( $1, $2 );
            my ( $fam, $pk ) = _px_pack($addr);
            next unless defined $pk;
            my $max = ( $fam == Socket::AF_INET() ) ? 32 : 128;
            next if $plen > $max;
            push @PX_NETS, [ $fam, $pk, $plen ];
        }
        elsif ( _px_looks_like_ip($e) )               # single IP -> /32 or /128
        {
            my ( $fam, $pk ) = _px_pack($e);
            next unless defined $pk;
            push @PX_NETS, [ $fam, $pk, ( $fam == Socket::AF_INET() ? 32 : 128 ) ];
        }
        else                                          # hostname glob (case-insensitive)
        {
            my $re = quotemeta lc $e;
            $re =~ s/\\\*/.*/g;                        # * -> .*
            $re =~ s/\\\?/./g;                         # ? -> .
            push @PX_GLOBS, qr/\A$re\z/;
        }
    }
}

#------------------------------------------------------------------------------#
# function name: _px_net_match()                                               #
#                                                                              #
# True when the packed address $a lies inside the network $net/$plen.          #
#------------------------------------------------------------------------------#
sub _px_net_match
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

#------------------------------------------------------------------------------#
# function name: _px_ip_in_nets()                                              #
#                                                                              #
# True when a textual IP address lies inside one of the parsed CIDR networks.  #
#------------------------------------------------------------------------------#
sub _px_ip_in_nets
{
    my $ip = shift;
    return 0 unless @PX_NETS;
    my ( $fam, $pk ) = _px_pack($ip);
    return 0 unless defined $pk;
    for my $n (@PX_NETS)
    {
        next unless $n->[0] == $fam;
        return 1 if _px_net_match( $pk, $n->[1], $n->[2] );
    }
    return 0;
}

#------------------------------------------------------------------------------#
# function name: _url_host()                                                   #
#                                                                              #
# Extract the host from an http(s) URL (strips userinfo, port, IPv6 brackets). #
#------------------------------------------------------------------------------#
sub _url_host
{
    my ($u) = @_;
    return '' unless defined $u;
    return lc $1 if $u =~ m{^[a-zA-Z][\w+.-]*://(?:[^/\@]*\@)?\[([^\]]+)\]};  # [IPv6]
    return lc $1 if $u =~ m{^[a-zA-Z][\w+.-]*://(?:[^/\@]*\@)?([^/:\s]+)};
    return '';
}

#------------------------------------------------------------------------------#
# function name: _px_host_is_local()                                           #
#                                                                              #
# True if $host should bypass the proxy. Hostname globs match the name;        #
# CIDR/IP entries match a literal-IP host, else the host is resolved and its   #
# addresses are checked. DNS is consulted only when a CIDR exists and the name #
# matched no glob.                                                             #
#------------------------------------------------------------------------------#
sub _px_host_is_local
{
    my ($host) = @_;
    return 0 unless defined $host && length $host;
    ( my $h = lc $host ) =~ s/^\[//; $h =~ s/\]$//;
    for my $re (@PX_GLOBS) { return 1 if $h =~ $re; }
    return 0 unless @PX_NETS;
    return 1 if _px_looks_like_ip($h) && _px_ip_in_nets($h);
    my @ips;
    eval {
        require Socket;
        my ( $err, @res ) =
            Socket::getaddrinfo( $h, '', { socktype => Socket::SOCK_STREAM() } );
        unless ($err)
        {
            for my $ai (@res)
            {
                my ( $e2, $ipstr ) = Socket::getnameinfo(
                    $ai->{addr}, Socket::NI_NUMERICHOST(), Socket::NIx_NOSERV() );
                push @ips, $ipstr unless $e2;
            }
        }
        1;
    };
    for my $ip (@ips) { return 1 if _px_ip_in_nets($ip); }
    return 0;
}

#------------------------------------------------------------------------------#
# function name: _apply_proxy()                                                #
#                                                                              #
# Point an LWP UA at the proxy iff one is configured AND the target is not in  #
# the proxy-exclude set; an excluded (internal) host is fetched directly. With #
# no proxy configured, honour the environment's proxy vars as before.          #
#------------------------------------------------------------------------------#
sub _apply_proxy
{
    my ( $ua, $url ) = @_;
    if ( !length $proxy ) { $ua->env_proxy; return 'env'; }
    my $host = _url_host($url);
    return 'direct' if length $host && _px_host_is_local($host);   # internal -> no proxy
    $ua->proxy( [ 'http', 'https' ], $proxy );
    return 'proxy';
}

#------------------------------------------------------------------------------#
# function name: _crl_fetch_der()                                              #
#                                                                              #
# Fetch one CRL as raw bytes (proxy-aware, binary - NOT fetch(), which base64- #
# mangles binary).  Primer size cap is generous (the point is to warm the big  #
# lists the request path skips).  Returns the DER/PEM body or undef.           #
#------------------------------------------------------------------------------#
sub _crl_fetch_der
{
    my ($url) = @_;
    require LWP::UserAgent;
    my $ua = LWP::UserAgent->new( timeout => $timeout,
                                  agent   => "prime_trust/$VERSION crl" );
    _apply_proxy( $ua, $url );
    $ua->max_size( 25_000_000 );
    my $resp = eval { $ua->get($url) };
    return undef unless $resp && $resp->is_success;
    return undef if $resp->header('Client-Aborted');     # truncated -> never cache
    my $body = $resp->content;
    return undef unless defined $body && length $body;
    if ( $body =~ /-----BEGIN X509 CRL-----(.+?)-----END X509 CRL-----/s )
    {
        my $d = MIME::Base64::decode_base64($1);
        return ( defined $d && length $d ) ? $d : undef;
    }
    return $body;                                         # assume DER
}

#------------------------------------------------------------------------------#
# function name: _crl_verify_der()                                             #
#                                                                              #
# Verify a CRL's signature against the CA bundle (openssl crl -CAfile ...      #
# prints "verify OK").  Returns 1 on success.                                  #
#------------------------------------------------------------------------------#
sub _crl_verify_der
{
    my ( $der, $bundle ) = @_;
    return 0 unless defined $bundle && -s $bundle;
    require File::Temp;
    my ( $fh, $tmp ) =
        eval { File::Temp::tempfile( 'ptcrl-XXXXXX', TMPDIR => 1, SUFFIX => '.crl' ) };
    return 0 unless $fh;
    binmode $fh; print $fh $der; close $fh;
    my $inform = ( $der =~ /-----BEGIN/ ) ? 'PEM' : 'DER';
    my ( undef, $err, $rc ) =
        _ossl( 'crl', '-in', $tmp, '-inform', $inform, '-CAfile', $bundle, '-noout' );
    unlink $tmp;
    my $txt = defined $err ? $err : '';
    return ( defined $rc && $rc == 0 && $txt =~ /verify OK/i ) ? 1 : 0;
}

#------------------------------------------------------------------------------#
# function name: _crl_date_epoch()                                             #
#                                                                              #
# openssl text date ("MMM D HH:MM:SS YYYY GMT") -> epoch, or undef. The month  #
# map is built per call on purpose: a file-scope "our %H = (...)" would be     #
# assigned only when execution reaches it, which is AFTER the main passes that #
# call this.                                                                   #
#------------------------------------------------------------------------------#
sub _crl_date_epoch
{
    my ($s) = @_;
    return undef unless defined $s
        && $s =~ /(\w{3})\s+(\d{1,2})\s+(\d{1,2}):(\d{2}):(\d{2})\s+(\d{4})\s*GMT/;
    my %mon = ( Jan => 0, Feb => 1, Mar => 2, Apr => 3, May => 4, Jun => 5,
                Jul => 6, Aug => 7, Sep => 8, Oct => 9, Nov => 10, Dec => 11 );
    return undef unless exists $mon{$1};
    require Time::Local;
    return eval { Time::Local::timegm( $5, $4, $3, $2, $mon{$1}, $6 - 1900 ) };
}

#------------------------------------------------------------------------------#
# function name: _crl_index_der()                                              #
#                                                                              #
# Parse "openssl crl -text" into decode_cer's hex-keyed index. HEXSERIAL       #
# matches decode_cer _hexnorm(): uppercase, leading zeros stripped ('0' if it  #
# empties).                                                                    #
#------------------------------------------------------------------------------#
sub _crl_index_der
{
    my ($der) = @_;
    require File::Temp;
    my ( $fh, $tmp ) =
        eval { File::Temp::tempfile( 'ptcrl-XXXXXX', TMPDIR => 1, SUFFIX => '.crl' ) };
    return undef unless $fh;
    binmode $fh; print $fh $der; close $fh;
    my $inform = ( $der =~ /-----BEGIN/ ) ? 'PEM' : 'DER';
    my ( $out, undef, $rc ) =
        _ossl( 'crl', '-in', $tmp, '-inform', $inform, '-noout', '-text' );
    unlink $tmp;
    return undef unless defined $out && ( !defined $rc || $rc == 0 );

    my %list;
    my $nu = ( $out =~ /Next Update:\s*([^\n]+)/ ) ? _crl_date_epoch($1) : undef;
    while ( $out =~ /Serial Number:\s*([0-9A-Fa-f]+)[^\n]*\n\s*Revocation Date:\s*([^\n]+)/g )
    {
        my ( $ser, $rd ) = ( uc $1, _crl_date_epoch($2) );
        $ser =~ s/^0+//; $ser = '0' unless length $ser;    # == decode_cer _hexnorm
        $list{$ser} = defined $rd ? $rd : 1;
    }
    return { nu => $nu, list => \%list, fmt => 'hex' };
}

#------------------------------------------------------------------------------#
# function name: _crl_store_idx()                                              #
#                                                                              #
# Atomically write the Storable index (O_EXCL|O_NOFOLLOW temp -> rename),      #
# handing ownership to the cache dir's owner when running as root (the web     #
# user reads it).                                                              #
#------------------------------------------------------------------------------#
sub _crl_store_idx
{
    my ( $path, $idx ) = @_;
    require Storable; require Fcntl; require File::Basename;
    my $d = File::Basename::dirname($path);
    my $NOFOLLOW = eval { Fcntl::O_NOFOLLOW() } || 0;
    my $flags = Fcntl::O_WRONLY() | Fcntl::O_CREAT() | Fcntl::O_EXCL() | $NOFOLLOW;
    my ( $tmp, $fh );
    for ( 1 .. 8 )
    {
        $tmp = sprintf '%s/.ptcrl-%s.tmp', $d, _rand_hex(16);
        last if sysopen( $fh, $tmp, $flags, 0644 );
        undef $fh;
    }
    return 0 unless $fh;
    binmode $fh;
    my $ok = eval { Storable::nstore_fd( $idx, $fh ); 1 };
    if ( defined $web_uid ) { _web_chown($fh); }                 # explicit web owner
    elsif ( $> == 0 ) { my @ds = stat $d;                        # else inherit the dir owner
            chown $ds[4], $ds[5], $fh if @ds && ( $ds[4] || $ds[5] ); }
    unless ( $ok && close $fh ) { unlink $tmp; return 0; }
    rename $tmp, $path or do { unlink $tmp; return 0; };
    return 1;
}

#------------------------------------------------------------------------------#
# function name: prime_crls()                                                  #
#                                                                              #
# Warm the CRL cache with the lists the web app's request path skips: harvest  #
# the distribution-point URLs (_crl_harvest_urls), fetch each CRL, verify its  #
# signature against the CA bundle and store the parsed index. Returns a status #
# hashref with the counts (urls, fetched, written, fresh, unverified, failed), #
# or { status => 'FAILED', error }.                                            #
#------------------------------------------------------------------------------#
sub prime_crls
{
    my %st = ( urls => 0, fetched => 0, written => 0, fresh => 0,
               unverified => 0, failed => 0 );

    return { status => 'FAILED',
             error => 'openssl not found (set OPENSSL_BIN or --openssl)' }
        unless length $openssl && -x $openssl;
    return { status => 'FAILED',
             error => 'no CRL cache dir (set CRL_CACHE or --crl-cache)' }
        unless length $crl_cache;
    if ( !$dry && !-d $crl_cache )
    {
        File::Path::make_path( $crl_cache, { mode => 0700 } );
        _web_chown($crl_cache);          # a freshly-created cache dir must be web-writable
        # Creating the dir almost always means the path is wrong: the web app's CRL
        # cache already exists. Warn loudly so a mismatch is caught at once.
        warn "crl-cache: CREATED $crl_cache - it did not exist, which usually means it "
           . "is NOT the directory the web app reads (CRL_CACHE). Point both at the same "
           . "path: set CRL_CACHE in the shared config and remove any --crl-cache / --dir "
           . "override from the prime command, then make the dir owned by the web user "
           . "(set WEB_USER / --owner, or pre-create it).\n";
    }
    elsif ( $> == 0 && !defined $web_uid )
    {
        my @ds = stat $crl_cache;        # existing dir owned by root -> web app locked out
        warn "crl-cache: $crl_cache is owned by root; the web app will not be able to "
           . "update the indexes. chown it to the web user, or set WEB_USER / --owner.\n"
            if @ds && $ds[4] == 0;
    }

    my @urls = _crl_harvest_urls();
    $st{urls} = scalar @urls;
    return { status => 'ok', count => 0, changed => 0,
             note => "no CRL URLs to prime -> $crl_cache" } unless @urls;

    my $bundle = _crl_build_cafile();
    return { status => 'FAILED', error => 'could not build a CA verification bundle' }
        unless defined $bundle;

    require Digest::MD5;
    for my $url (@urls)
    {
        next unless defined $url && length $url;        # belt-and-suspenders
        my $base = "$crl_cache/" . Digest::MD5::md5_hex($url);
        my $idxf = "$base.idx";
        if ( !$force_crl && -f $idxf )
        {
            my $old = eval { require Storable; Storable::retrieve($idxf) };
            if ( ref $old eq 'HASH' && $old->{v}
                 && time <= ( $old->{exp} // $old->{nu} // 0 ) )
            {
                $st{fresh}++; next;                    # cached index still fresh
            }
        }
        my $der = _crl_fetch_der($url);
        if ( !defined $der ) { $st{failed}++; warn "crl-cache: fetch failed: $url\n"; next; }
        $st{fetched}++;
        if ( !_crl_verify_der( $der, $bundle ) )
        {
            $st{unverified}++;
            warn "crl-cache: signature not verified (issuer not in CA cache / trust bundle?): $url\n";
            next;
        }
        my $idx = _crl_index_der($der);
        if ( !$idx || !defined $idx->{nu} )
        {
            $st{failed}++;
            warn "crl-cache: could not parse/index (openssl crl -text): $url\n";
            next;
        }
        $idx->{v}   = 1;
        my $cap = time + 7 * 86400;                    # match _crl_load's 7-day cap
        $idx->{exp} = ( defined $idx->{nu} && $idx->{nu} < $cap ) ? $idx->{nu} : $cap;
        next if $dry;
        if ( _crl_store_idx( $idxf, $idx ) )
        {
            unlink "$base.toobig";                     # let the web tool use this index
            $st{written}++;
        }
        else { $st{failed}++; warn "crl-cache: could not write index $idxf\n"; }
    }
    unlink $bundle if defined $bundle && -f $bundle;

    return {
        status  => 'ok',
        count   => $st{written},
        changed => ( $st{written} ? 1 : 0 ),
        note    => sprintf(
            '%d URLs: %d written, %d fresh, %d unverified, %d failed -> %s',
            @st{qw/urls written fresh unverified failed/}, $crl_cache ),
    };
}
