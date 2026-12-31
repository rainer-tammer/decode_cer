#
# t/04-security.t - unit tests for the hardening added for the security audit:
#   F-02  SSRF guard  (_ip_is_blocked / _looks_like_ip / url_is_safe)
#   F-01  server-side conversion bundle (conv_rand_token / store / load)
#   F-03  chain diagram: label whitelist (chain_label) and the Mermaid switches
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# Globals the extracted subs reference.
our $CONV_TMP        = '';
our $CONV_TMP_TTL    = 300;
our $CONV_BUNDLE_TTL = 600;
our $HAVE_JSON       = eval { require JSON::PP; 1 } ? 1 : 0;
# LOCAL_NETWORK state consulted by url_is_safe (empty here: nothing internal is
# limited; t/145-internal-hosts.t has the rule in full).
# _ln_parse() reads $LOCAL_NETWORK; "\0unparsed" forces it to (re)parse to empty.
our ( $LOCAL_NETWORK, @LN_GLOBS, @LN_NETS, $LN_SRC, $PRIVATE_NETWORK, @PN_NETS, $PN_SRC );
$LOCAL_NETWORK = ''; $LN_SRC = "\0unparsed"; $PRIVATE_NETWORK = ''; $PN_SRC = "\0unparsed";

main::load_decls(
    'sub _ip_is_blocked', 'sub _internal_rule', 'sub _not_listed',
    'sub _looks_like_ip',
    'sub _resolve_ips',
    'sub _ln_pack', 'sub _ln_parse', 'sub _net_match',
    'sub _ip_in_local', 'sub _ip_in_private_net',
    'sub _host_glob_match',
    'sub host_is_local',
    'sub url_is_safe',
    'sub conv_tmp_dir',
    'sub conv_rand_token',
    'sub _bundle_crypt',
    'sub _bundle_pack', 'sub _bundle_unpack',
    'sub conv_bundle_store',
    'sub conv_bundle_load',
);

#--- F-02: url_is_safe's LOCAL_NETWORK chain must be fully loaded ----------
# url_is_safe -> _host_glob_match / _ip_in_local -> _ln_parse / _ln_pack /
# _net_match. These run even when URI is absent (so the SKIP block below does
# not), catching a missing helper here instead of only on hosts that have URI.
is( _host_glob_match('example.com'), 0, '_host_glob_match reachable (empty LOCAL_NETWORK)' );
is( _ip_in_local('10.0.0.1'),        0, '_ip_in_local reachable (empty LOCAL_NETWORK)' );

#--- F-02: _ip_is_blocked -------------------------------------------------
# Addresses that MUST be refused (loopback / private / link-local / ULA /
# CGNAT / multicast / reserved / v4-mapped loopback).
for my $ip (
    '127.0.0.1', '10.1.2.3', '172.16.5.5', '172.31.255.255',
    '192.168.0.1', '169.254.169.254', '100.64.0.1', '224.0.0.1',
    '0.0.0.0', '::1', 'fe80::1', 'fc00::1', '::ffff:127.0.0.1',
  )
{
    ok( _ip_is_blocked($ip), "_ip_is_blocked blocks $ip" );
}

# Public addresses that MUST be allowed (just outside the blocked ranges, or
# genuinely global).
for my $ip (
    '8.8.8.8', '1.1.1.1', '172.32.0.1', '192.169.0.1',
    '2606:4700:4700::1111', '::ffff:8.8.8.8',
  )
{
    ok( !_ip_is_blocked($ip), "_ip_is_blocked allows $ip" );
}

#--- N1: PRIVATE_NETWORK, internal ranges that are not private by the standards ---
# (the examples are documentation ranges, which the guard does not refuse by itself)
is( _ip_in_private_net('203.0.113.5'), 0, 'PRIVATE_NETWORK empty: nothing is in it' );
ok( !_ip_is_blocked('203.0.113.5'), '... and 203.0.113.5 counts as public' );
$PRIVATE_NETWORK = ' 203.0.113.0/24 ; 198.51.100.7, 2001:db8:100::/48 , not-a-net, 10.0.0.0/33, example.acme.com ';
ok( _ip_is_blocked('203.0.113.5'),   'PRIVATE_NETWORK 203.0.113.0/24: 203.0.113.5 is refused like 10.0.0.0/8' );
ok( !_ip_is_blocked('203.0.114.1'),  '... the next network is not' );
ok( _ip_is_blocked('198.51.100.7'),  '... a single address counts as /32' );
ok( !_ip_is_blocked('198.51.100.8'), '... its neighbour does not' );
ok( _ip_is_blocked('2001:db8:100::1'),  '... IPv6 ranges work the same' );
ok( !_ip_is_blocked('2001:db8:101::1'), '... outside the /48: public' );
ok( _ip_is_blocked('::ffff:203.0.113.5'), '... also written as an IPv4-mapped IPv6 address' );
is( scalar @PN_NETS, 3, '... entries that are no IP or CIDR (a name, a prefix above 32) are left out' );
ok( !_ip_is_blocked( '203.0.113.5', 1 ), '... reached when LOCAL_NETWORK covers the target' );
ok( _ip_is_blocked( '203.0.113.5', 2 ),  '... and not when LOCAL_NETWORK is empty: PRIVATE_NETWORK is a limit of its own' );
ok( !_ip_is_blocked( '10.1.2.3', 2 ),    '... while 10.1.2.3 is not limited then' );
ok( _ip_is_blocked( '127.0.0.1', 1 ),    'loopback stays refused, PRIVATE_NETWORK or not' );
$PRIVATE_NETWORK = '203.0.113.0/25';
ok( _ip_is_blocked('203.0.113.5') && !_ip_is_blocked('203.0.113.200'), 'a changed value is parsed again' );
$PRIVATE_NETWORK = '';
ok( !_ip_is_blocked('203.0.113.5'), 'emptied again: public again' );

#--- F-02: _looks_like_ip -------------------------------------------------
ok( _looks_like_ip('127.0.0.1'),  '_looks_like_ip: IPv4 literal' );
ok( _looks_like_ip('::1'),        '_looks_like_ip: IPv6 literal' );
ok( !_looks_like_ip('example.com'), '_looks_like_ip: host name is not an IP' );

#--- F-02: url_is_safe (needs URI) ----------------------------------------
SKIP: {
    skip 'URI not installed', 14 unless eval { require URI; 1 };

    my @blocked = (
        [ 'http://127.0.0.1/a.crl',      'loopback literal' ],
        [ 'ftp://example.com/a',         'disallowed scheme' ],
        [ 'http://user:pass@8.8.8.8/a',  'embedded credentials' ],
        [ 'http://localhost/a',          'localhost name' ],
        [ 'http://169.254.169.254/a',    'link-local literal' ],
        [ 'http://[::1]/a',              'IPv6 loopback literal' ],
    );
    for my $t (@blocked)
    {
        my ($ok) = url_is_safe( $t->[0] );
        ok( !$ok, "url_is_safe refuses $t->[1]" );
    }
    my ($ok) = url_is_safe('http://8.8.8.8/crl.crl');
    ok( $ok, 'url_is_safe allows a public IP literal' );

    # a private address: limited only when LOCAL_NETWORK is set
    ok( ( url_is_safe('https://10.0.0.5/x') )[0], 'url_is_safe allows a private literal, LOCAL_NETWORK is empty' );
    {
        local $LOCAL_NETWORK = '192.168.0.0/16'; local $LN_SRC = "\0unparsed";
        is( ( url_is_safe('https://10.0.0.5/x') )[1], 'blocked address: 10.0.0.5 (not in LOCAL_NETWORK)', '... and refuses it when a list is set that does not cover it' );
        is( ( url_is_safe('http://host.internal/a') )[1], 'internal host name (not in LOCAL_NETWORK)', '... a name of an internal domain too' );
    }

    # PRIVATE_NETWORK: limited without a list
    local $PRIVATE_NETWORK = '203.0.113.0/24';
    my ( $pok, $pwhy ) = url_is_safe('http://203.0.113.9/a.crl');
    ok( !$pok, 'url_is_safe refuses an address in PRIVATE_NETWORK' );
    is( $pwhy, 'blocked address: 203.0.113.9 (not in LOCAL_NETWORK)', '... and says what would allow it' );
    {
        local $LOCAL_NETWORK = '203.0.113.0/24'; local $LN_SRC = "\0unparsed";
        ($pok) = url_is_safe('http://203.0.113.9/a.crl');
        ok( $pok, '... and allows it when LOCAL_NETWORK covers it' );
    }
}

#--- F-01: conv_rand_token ------------------------------------------------
my $t1 = conv_rand_token(16);
like( $t1, qr/\A[a-f0-9]{32}\z/, 'conv_rand_token: 16 bytes -> 32 hex chars' );
isnt( conv_rand_token(16), $t1, 'conv_rand_token: successive tokens differ' );

#--- F-01: conv_bundle_store / load round-trip ----------------------------
SKIP: {
    skip 'JSON::PP not installed', 9 unless $HAVE_JSON;      # the bundle format since 1.4.11
    require File::Temp;
    local $CONV_TMP = File::Temp::tempdir( CLEANUP => 1 );

    my %bundle = (
        key   => "-----BEGIN PRIVATE KEY-----\nAAA\n-----END PRIVATE KEY-----\n",
        cert  => "-----BEGIN CERTIFICATE-----\nBBB\n-----END CERTIFICATE-----\n",
        inter => "inter-pem",
        root  => "root-pem",
        cn    => "host.acme.com",
    );
    my $tok = conv_bundle_store( \%bundle );
    like( $tok, qr/\A[a-f0-9]{32}\z/, 'conv_bundle_store: returns a 32-hex token' );

    require Digest::SHA;
    my $f = "$CONV_TMP/cvb_" . Digest::SHA::sha256_hex($tok) . ".dat";
    ok( -f $f, 'conv_bundle_store: bundle file created (named by the token hash)' );
    my $mode = ( stat $f )[2] & 0777;
    is( $mode & 077, 0, 'conv_bundle_store: no group/other permissions (0600)' );

    # a stranded file must leak neither the key (encrypted) nor the token (hashed)
    my $raw = do { open my $r, '<:raw', $f or die $!; local $/; <$r> };
    unlike( $raw, qr/PRIVATE KEY/, 'bundle on disk is encrypted (no plaintext key)' );
    unlike( $raw, qr/\Q$tok\E/,    'the token itself is not written into the file' );

    my $got = conv_bundle_load($tok);
    is_deeply( $got, \%bundle, 'conv_bundle_load: round-trips the bundle' );
    like( _bundle_crypt( $raw, $tok ), qr/\A\{"cert":"b:[A-Za-z0-9+\/=]+",/,
          'behind the encryption the bundle is JSON text (details in t/129-bundle-json.t)' );

    is( conv_bundle_load('nope'), undef,
        'conv_bundle_load: malformed token -> undef' );
    is( conv_bundle_load( 'f' x 32 ), undef,
        'conv_bundle_load: unknown token -> undef' );
}

#--- F-03: what a certificate name can put into the chain diagram ------------
# The diagram source is built from certificate names. chain_label reduces a
# name to letters, digits, space and . _ * @ - so that no Mermaid syntax and
# no markup survives; the bootstrap also turns Mermaid's HTML labels off.
main::load_decls('sub chain_label');
{
  for my $n ( '<svg/onload=x>', '"]); click c1 call alert(1)',
              '%%{init:{"securityLevel":"loose"}}%%', "a\nc1-->c2", 'x|y|', 'a`b#quot;c',
              '[[x]] {{y}} ((z))', "\x{fc}ml\x{e4}ut &amp; <b>", "tab\there;semi" )
  {
    my $l = chain_label($n);
    like( $l, qr/\A[A-Za-z0-9 ._*\@\-]+\z/, 'chain_label keeps only harmless characters: ' . $l );
  }
  is( chain_label('www.acme.com'),   'www.acme.com',  'chain_label: host name unchanged' );
  is( chain_label('*.acme.com'),     '*.acme.com',    'chain_label: wildcard name unchanged' );
  is( chain_label('Acme Root CA - G2'), 'Acme Root CA - G2', 'chain_label: CA name unchanged' );
  is( chain_label(undef),            '(no CN)',       'chain_label: undef' );
  is( chain_label('<>"'),            '(no CN)',       'chain_label: nothing left' );

  my $src  = main::tool_src();
  my ($init) = $src =~ /(mermaid\.initialize\(\{.*?\}\);)/s;
  ok( defined $init, 'chain diagram bootstrap found' );
  like( $init, qr/securityLevel:'strict'/, 'Mermaid runs in strict mode' );
  # mermaid 11+ reads the global key; with only flowchart.htmlLabels set it
  # draws node labels as HTML inside a <foreignObject>.
  like( $init, qr/securityLevel:'strict',\s*htmlLabels:false/, 'HTML labels off (global key, mermaid 11+)' );
  like( $init, qr/flowchart:\{\s*htmlLabels:false/,            'HTML labels off (flowchart key, older releases)' );
  like( $init, qr/startOnLoad:false/, 'diagram is drawn on request only' );

  # Mermaid gives the outermost <g> of a flowchart the class "root". A node
  # class of that name styles the whole diagram (a curved edge gets filled).
  unlike( $src, qr/classDef root\b/,          'no node class named "root"' );
  unlike( $src, qr/'root'\s+for \@roots/,     'root certificates do not get the class "root"' );
  like(   $src, qr/classDef rootca fill:/,    'root certificates have the class "rootca"' );
  like(   $src, qr/classDef default fill:/,   'intermediate CAs are styled explicitly' );
  like(   $src, qr/linkStyle default stroke:#1a7f37,fill:none;/, 'edges are styled explicitly and not filled' );
}

done_testing();
