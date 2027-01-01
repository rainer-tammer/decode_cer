#
# t/145-internal-hosts.t - which internal hosts the lookups of the web tool may
# reach (CRL, OCSP, AIA and the live server check):
#   LOCAL_NETWORK empty     nothing internal is limited (no RFC 1918 block);
#                           loopback, link-local, multicast and reserved
#                           addresses are refused
#   LOCAL_NETWORK set       internal addresses only where the list covers the host
#   PRIVATE_NETWORK set     its ranges only where LOCAL_NETWORK covers the host
# The nightly primer has the same rule; both are compared address by address.
# With a proxy, an internal host the proxy does not deliver is asked directly.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $LOCAL_NETWORK, @LN_GLOBS, @LN_NETS, $LN_SRC, $PRIVATE_NETWORK, @PN_NETS, $PN_SRC );
our ( $ENABLE_PROXY, $PROXY, $PROXY_USER, $PROXY_PASSWD ) = ( 1, '', '', '' );
( $LOCAL_NETWORK, $LN_SRC, $PRIVATE_NETWORK, $PN_SRC ) = ( '', "\0u", '', "\0u" );
our ( $HAVE_OPENSSL, $ONLINE_TIMEOUT ) = ( 1, 5 );

main::load_decls( map { "sub $_" } qw(
    _ip_is_blocked _internal_rule _not_listed _all_internal _looks_like_ip _host_ips
    _ln_pack _ln_parse _net_match _ip_in_local _ip_in_private_net _host_glob_match host_is_local
    proxy_active _proxy_parts route_for_host url_is_safe online_fetch_chain _tls_enum_vet _tls_pq_groups
    _conn_failed safe_lwp_get_routed apply_proxy_to_ua ) );

sub openssl_cap { return 0 }                  # no quantum-safe groups to add

our %DNS;
{ no warnings 'redefine'; *main::_resolve_ips = sub { @{ $DNS{ $_[0] } || [] } }; }

my @FLOOR = qw( 127.0.0.1 127.9.9.9 0.0.0.0 169.254.169.254 224.0.0.1 239.1.1.1 240.0.0.1 255.255.255.255
                192.0.0.8 198.18.0.1 198.19.255.254 ::1 :: fe80::1 fec0::1 ff02::1 2002:7f00:1:: 64:ff9b::7f00:1
                ::ffff:127.0.0.1 ::ffff:169.254.169.254 );
my @INTERNAL = qw( 10.0.0.1 10.255.255.254 172.16.0.1 172.31.255.254 192.168.0.1 192.168.255.254
                   100.64.0.1 100.127.255.254 fc00::1 fd12:3456::1 ::ffff:10.1.2.3 );
my @PUBLIC   = qw( 8.8.8.8 172.15.255.255 172.32.0.1 192.167.1.1 100.128.0.1 11.0.0.1 2606:4700::1 );

#--- 1. the primer's guard, to compare with ---------------------------------------
my $psrc = do { open my $f, '<', "$FindBin::Bin/../prime_trust.pl" or die "prime_trust.pl: $!"; local $/; <$f> };
{
    package Primer;
    our ( @PX_GLOBS, @PX_NETS, @PN_NETS, %CRLCFG );
    our ( $PX_SRC, $PN_SRC ) = ( "\0", "\0" );
    my $code = '';
    for my $n (qw( _px_pack _px_looks_like_ip _px_parse _px_net_match _px_ip_in_nets _url_host _px_host_is_local
                   _pn_in _crl_addr_kind _crl_url_refused ))
    {
        if    ( $psrc =~ /^(sub \Q$n\E\b[^\n]*\})[ \t]*$/m ) { $code .= "$1\n" }
        elsif ( $psrc =~ /^sub \Q$n\E\b.*?^\}/sm )           { $code .= "$&\n" }
        else  { die "sub $n not found in prime_trust.pl" }
    }
    eval "no strict 'vars';\n$code; 1" or die $@;
    sub _crl_host_ips { my ($h) = @_; $h =~ s/^\[//; $h =~ s/\]$//;
                        return _px_pack($h) ? ($h) : @{ $main::DNS{$h} || [] } }
}

# set both programs to the same configuration
sub config
{
    my ( $local, $private ) = @_;
    ( $LOCAL_NETWORK, $PRIVATE_NETWORK ) = ( $local, $private );
    ( $LN_SRC, $PN_SRC ) = ( "\0u", "\0u" );
    $Primer::CRLCFG{PRIVATE_NETWORK} = $private;
    ( $Primer::PX_SRC, $Primer::PN_SRC ) = ( "\0", "\0" );
    Primer::_px_parse($local);
}
sub url_of { my ($a) = @_; return 'http://' . ( $a =~ /:/ ? "[$a]" : $a ) . '/ca.crl' }

#--- 2. addresses against configurations ------------------------------------------
# [ LOCAL_NETWORK, PRIVATE_NETWORK, name, addresses that pass, addresses that do not ]
my $have_uri = eval { require URI; 1 };
my @CONF = (
    [ '', '', 'nothing set',
      [ @INTERNAL, @PUBLIC, '203.0.113.5' ], [@FLOOR] ],
    [ ' , ; ', '', 'LOCAL_NETWORK of blanks and separators is empty',
      [ @INTERNAL, @PUBLIC ], [@FLOOR] ],
    [ '10.0.0.0/8', '', 'LOCAL_NETWORK 10.0.0.0/8',
      [ '10.0.0.1', '10.255.255.254', @PUBLIC, '203.0.113.5' ],
      [ '192.168.0.1', '172.16.0.1', '100.64.0.1', 'fc00::1', @FLOOR ] ],
    [ '*.acme.com', '', 'LOCAL_NETWORK with names only limits as well',
      [@PUBLIC], [ @INTERNAL, @FLOOR ] ],
    [ '10.0.0.0/99', '', 'LOCAL_NETWORK that cannot be read counts as set',
      [@PUBLIC], [ '10.0.0.1', '192.168.0.1', @FLOOR ] ],
    [ '127.0.0.0/8, 169.254.0.0/16, ::1', '', 'LOCAL_NETWORK that names loopback opens nothing',
      [@PUBLIC], [ '10.0.0.1', @FLOOR ] ],
    [ '', '203.0.113.0/24, 2001:db8:100::/48', 'PRIVATE_NETWORK alone limits its ranges, and nothing else',
      [ @INTERNAL, @PUBLIC, '203.0.114.1' ], [ '203.0.113.5', '2001:db8:100::1', '::ffff:203.0.113.5', @FLOOR ] ],
    [ '', '10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16; 100.64.0.0/10; fc00::/7', 'PRIVATE_NETWORK with all private ranges closes them',
      [@PUBLIC], [ @INTERNAL, @FLOOR ] ],
    [ '203.0.113.0/25', '203.0.113.0/24', 'LOCAL_NETWORK covers half of PRIVATE_NETWORK',
      [ '203.0.113.5', @PUBLIC ], [ '203.0.113.200', '10.0.0.1', @FLOOR ] ],
);
for my $c (@CONF)
{
    my ( $ln, $pn, $name, $pass, $refuse ) = @$c;
    config( $ln, $pn );
    my ( @bad, @diff );
    for my $t ( ( map { [ $_, 1 ] } @$pass ), ( map { [ $_, 0 ] } @$refuse ) )
    {
        my ( $ip, $want ) = @$t;
        my $web = _ip_is_blocked( $ip, _internal_rule($ip) ) ? 0 : 1;
        push @bad, "$ip: " . ( $web ? 'passes' : 'refused' ) if $web != $want;
        my $primer = length( ( Primer::_crl_url_refused( url_of($ip) ) )[0] ) ? 0 : 1;
        push @diff, "$ip: web $web, primer $primer" if $web != $primer;
        # the live check and the cipher enumeration decide the same
        my $enum = ( _tls_enum_vet( $ip, 443, 0, 0 ) )[1] // '';
        push @bad, "$ip in _tls_enum_vet: $enum" if ( $enum =~ /not allowed/ ? 0 : 1 ) != $want;
        next unless $have_uri;
        my $u = ( url_is_safe( url_of($ip) ) )[0] ? 1 : 0;
        push @bad, "$ip in url_is_safe: $u" if $u != $want;
    }
    is( join( "\n", @bad ),  '', "$name: " . @$pass . ' addresses pass, ' . @$refuse . ' are refused' );
    is( join( "\n", @diff ), '', '... and the primer decides the same' );
}

#--- 3. host names ----------------------------------------------------------------
SKIP: {
    skip 'URI not installed', 17 unless $have_uri;
    %DNS = ( 'crl.acme.corp'  => ['10.1.2.3'],            'crl.acme.local' => [ '192.168.7.7', 'fd00::7' ],
             'pki.acme.com'   => ['172.16.9.9'],          'rebind.acme.com' => [ '8.8.8.8', '127.0.0.1' ],
             'www.acme.com'   => ['8.8.8.8'],             'mixed.acme.com' => [ '10.1.2.3', '8.8.8.8' ],
             'localhost'      => ['127.0.0.1'],           'x.localhost'    => ['10.1.2.3'] );
    my $why = sub { my @r = url_is_safe("http://$_[0]/ca.crl"); $r[0] ? 'ok' : $r[1] };

    config( '', '' );
    is( $why->('crl.acme.corp'),  'ok', 'nothing set: an internal host of a .corp domain passes' );
    is( $why->('crl.acme.local'), 'ok', '... of a .local domain too' );
    is( $why->('pki.acme.com'),   'ok', '... and an internal host of any other name' );
    is( $why->('mixed.acme.com'), 'ok', '... one with an internal and a public address' );
    is( $why->('rebind.acme.com'), 'resolves to blocked address: 127.0.0.1', 'one loopback address among several: refused, and no entry would help' );
    is( $why->('localhost'),   'internal host name', 'localhost is refused by name' );
    is( $why->('x.localhost'), 'internal host name', '... and every name below it' );
    like( $why->('none.acme.corp'), qr/does not resolve/, 'a name that does not resolve, without a proxy' );
    is_deeply( ( url_is_safe('http://crl.acme.corp/ca.crl') )[2], ['10.1.2.3'], 'the address that was judged is returned for the pin' );

    config( '10.0.0.0/8', '' );
    is( $why->('crl.acme.corp'),  'ok', 'LOCAL_NETWORK 10.0.0.0/8: a .corp host with an address in it passes' );
    is( $why->('crl.acme.local'), 'internal host name (not in LOCAL_NETWORK)', '... a .local host outside it does not' );
    is( $why->('pki.acme.com'),   'resolves to blocked address: 172.16.9.9 (not in LOCAL_NETWORK)', '... the reason names what is missing' );
    is( $why->('www.acme.com'),   'ok', '... a public host passes' );
    is( $why->('localhost'),      'internal host name', '... localhost does not' );
    config( '*.acme.local, localhost', '' );
    is( $why->('crl.acme.local'), 'ok', 'LOCAL_NETWORK *.acme.local: the host passes by its name' );
    is( $why->('localhost'),      'internal host name', 'localhost in LOCAL_NETWORK: still refused' );
    config( '', '172.16.0.0/12' );
    is( $why->('pki.acme.com'),   'resolves to blocked address: 172.16.9.9 (not in LOCAL_NETWORK)', 'PRIVATE_NETWORK alone: its range is limited' );
}

#--- 4. _all_internal ---------------------------------------------------------------
config( '', '203.0.113.0/24' );
is( _all_internal('10.1.2.3'),                1, 'a private address is internal' );
is( _all_internal( '10.1.2.3', '203.0.113.5' ), 1, '... one of PRIVATE_NETWORK too' );
is( _all_internal( '10.1.2.3', '8.8.8.8' ),   0, 'one public address: not an internal host' );
is( _all_internal( '10.1.2.3', '127.0.0.1' ), 0, 'one that is never allowed: no' );
is( _all_internal(),                          0, 'no address: no' );

#--- 5. a proxy that does not deliver an internal host (CRL, AIA) ---------------------
{
    package FakeResp;
    sub new { my ( $c, %h ) = @_; bless {%h}, $c }
    sub header     { $_[0]{ $_[1] } }
    sub is_success { ( $_[0]{code} // 0 ) =~ /^2/ ? 1 : 0 }
}
{
    our ( @TRIED, @ANSWERS );
    no warnings 'redefine', 'once';
    local *main::apply_proxy_to_ua = sub { my ( $ua, $h, $np, $ips, $fp ) = @_; my ($r) = route_for_host( $h, $np, [ _host_ips($h) ], $fp ); push @TRIED, $r; $r };
    local *main::safe_lwp_get      = sub { @{ shift @ANSWERS } };
    local *main::_req_over_budget  = sub { 0 };
    my $http = sub { [ FakeResp->new( code => $_[0], 'Client-Peer' => '192.0.2.7:3128' ), undef ] };
    my $run  = sub { my ( $host, @a ) = @_; @TRIED = (); @ANSWERS = @a;
                     my ($r) = safe_lwp_get_routed( 'ua', "http://$host/ca.crl", undef, $host, 0, 0 );
                     join( ' ', @TRIED ) . ' ' . $r->{code} };
    config( '', '' );
    $PROXY = 'http://proxy.acme.com:3128';
    %DNS = ( 'crl.acme.corp' => ['10.1.2.3'], 'crl.example.com' => ['8.8.8.8'] );
    is( $run->( 'crl.acme.corp', $http->(503), $http->(200) ), 'proxy direct 200', 'internal host, the proxy answers 503: asked directly' );
    is( $run->( 'crl.acme.corp', $http->(403), $http->(200) ), 'proxy direct 200', '... the same with 403' );
    is( $run->( '10.1.2.3',      $http->(502), $http->(200) ), 'proxy direct 200', '... and for an address instead of a name' );
    is( $run->( 'crl.acme.corp', $http->(200) ),               'proxy 200',        '... the proxy delivers it: no second request' );
    is( $run->( 'crl.acme.corp', $http->(503), [ FakeResp->new( code => 500, 'Client-Warning' => 'Internal response' ), undef ] ),
        'proxy direct 503', '... the host cannot be reached directly either: the answer of the proxy stands' );
    is( $run->( 'crl.example.com', $http->(503) ),             'proxy 503',        'public host: the status is the answer, no second request' );
    is( $run->( 'nowhere.acme.com', $http->(503) ),            'proxy 503',        'a name that does not resolve here: the same' );
    config( '10.0.0.0/8', '' );
    is( $run->( 'crl.acme.corp', $http->(404) ),               'direct 404',       'host in LOCAL_NETWORK: asked directly, and its 404 is the answer' );
    $PROXY = '';
}

# the direct attempt has to leave the proxy out: both use the same user agent
SKIP: {
    skip 'LWP::UserAgent not installed', 3 unless eval { require LWP::UserAgent; 1 };
    my @used;
    no warnings 'redefine', 'once';
    local *main::safe_lwp_get     = sub { my ($ua) = @_; push @used, $ua->proxy('http') // 'none';
                                          ( FakeResp->new( code => @used == 1 ? 503 : 200, 'Client-Peer' => '192.0.2.7:80' ), undef ) };
    local *main::_req_over_budget = sub { 0 };
    config( '', '' );
    $PROXY = 'http://proxy.acme.com:3128';
    my $ua = LWP::UserAgent->new;
    my ($r) = safe_lwp_get_routed( $ua, 'http://10.1.2.3/ca.crl', undef, '10.1.2.3', 0, 0 );
    is( join( ' ', @used ), 'http://proxy.acme.com:3128 none', 'the first request has the proxy set, the direct one has none' );
    is( $r->{code}, 200, '... and its answer is used' );
    is( $ua->proxy('https') // 'none', 'none', '... https the same' );
    $PROXY = '';
}

#--- 6. the live server check -----------------------------------------------------------
{
    our ( @RUNS, %DELIVERS );
    no warnings 'redefine', 'once';
    local *main::_req_over_budget      = sub { 0 };
    local *main::_now                  = sub { 0 };
    local *main::_connect_tunnel_fork  = sub { push @RUNS, "CONNECT $_[0]:$_[1]"; ( 4711, undef ) };
    local *main::openssl_sclient       = sub { my ($a) = @_; my ($c) = map { $a->[ $_ + 1 ] } grep { $a->[$_] eq '-connect' } 0 .. $#$a;
                                               my $by = $c eq '127.0.0.1:4711' ? 'proxy' : 'direct';
                                               push @RUNS, $c unless $by eq 'proxy';
                                               ( $DELIVERS{$by} ? 'CHAIN' : 'nothing', '', 0, 0 ) };
    local *main::_sclient_summary      = sub { $_[0] eq 'CHAIN' ? { chain => 'CHAIN', session => '' } : undef };
    local *main::_scrape_cert_ders     = sub { ('DER') };
    local *main::_parse_sclient_session = sub { {} };
    local *main::_parse_sclient_staple = sub { {} };
    local *main::openssl_has_trace     = sub { 0 };
    local *main::_sclient_err          = sub { 'the server closed the connection' };
    my $check = sub {
        my ( $host, $np, $fp, %d ) = @_; @RUNS = (); %DELIVERS = %d;
        my ( $ders, $err, $info ) = online_fetch_chain( $host, 443, '', $np, 5, 0, $fp );
        return ( $ders ? "chain, $info->{route}" : "error: $err" ) . ' [' . join( ' ', @RUNS ) . ']';
    };
    %DNS = ( 'ldap.acme.corp' => ['10.1.2.3'], 'www.example.com' => ['8.8.8.8'] );

    config( '', '' );
    is( $check->( 'ldap.acme.corp', 0, 0, direct => 1 ), 'chain, direct [10.1.2.3:443 10.1.2.3:443]', 'nothing set, no proxy: an internal server is checked' );
    is( $check->( '10.1.2.3', 0, 0, direct => 1 ),       'chain, direct [10.1.2.3:443 10.1.2.3:443]', '... by its address too' );
    is( $check->( '127.0.0.1', 0, 0, direct => 1 ),      'error: target address not allowed: 127.0.0.1 []', '... this host itself is not' );
    is( $check->( '169.254.169.254', 0, 0, direct => 1 ), 'error: target address not allowed: 169.254.169.254 []', '... nor a link-local address' );
    config( '192.168.0.0/16', '' );
    is( $check->( 'ldap.acme.corp', 0, 0, direct => 1 ), 'error: target address not allowed: 10.1.2.3 (not in LOCAL_NETWORK) []', 'a list that does not cover it: refused, with the reason' );

    config( '', '' );
    $PROXY = 'http://proxy.acme.com:3128';
    is( $check->( 'ldap.acme.corp', 0, 0, proxy => 1 ), 'chain, proxy [CONNECT ldap.acme.corp:443 CONNECT ldap.acme.corp:443]', 'with a proxy that delivers it: through the proxy' );
    is( $check->( 'ldap.acme.corp', 0, 0, direct => 1 ), 'chain, direct [CONNECT ldap.acme.corp:443 10.1.2.3:443 10.1.2.3:443]', '... that does not: directly, and the second handshake as well' );
    is( $check->( 'ldap.acme.corp', 0, 0 ), 'error: through the proxy: the server closed the connection; directly: the server closed the connection [CONNECT ldap.acme.corp:443 10.1.2.3:443]',
        '... neither way: both reasons' );
    is( $check->( 'ldap.acme.corp', 0, 1, direct => 1 ), 'error: the server closed the connection [CONNECT ldap.acme.corp:443]', '"Force proxy": no direct attempt' );
    is( $check->( 'www.example.com', 0, 0, direct => 1 ), 'error: the server closed the connection [CONNECT www.example.com:443]', 'a public server: no direct attempt' );
    is( $check->( '127.0.0.1', 0, 1, proxy => 1 ), 'error: target address not allowed: 127.0.0.1 []', 'loopback through the proxy: refused as well' );
    $PROXY = '';
}

done_testing();
