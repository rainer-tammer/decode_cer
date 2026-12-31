#
# t/20-online.t - online certificate check plumbing:
#   _split_host_port( $in, $default_port )
#   _ip_is_blocked( $ip, $allow )
#   LOCAL_NETWORK matching: host_is_local / _ip_in_local / _host_glob_match
#   route_for_host / proxy_active
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# Globals the extracted subs read.
our ( $ENABLE_PROXY, $PROXY, $PROXY_USER, $PROXY_PASSWD, $LOCAL_NETWORK );
our ( @LN_GLOBS, @LN_NETS, $LN_SRC );
# PRIVATE_NETWORK state read by _ip_in_private_net (empty here: nothing listed)
our ( $PRIVATE_NETWORK, @PN_NETS, $PN_SRC ) = ('');
$PN_SRC = "\0unparsed";
$ENABLE_PROXY = 1; $PROXY = ''; $PROXY_USER = ''; $PROXY_PASSWD = '';
$LOCAL_NETWORK = ''; $LN_SRC = "\0unparsed";

main::load_decls( main::limit_decls() );
main::load_decls(
    'sub _split_host_port',
    'sub _looks_like_ip',
    'sub _ip_is_blocked',
    'sub _ln_pack', 'sub _ln_parse', 'sub _net_match', 'sub _ip_in_private_net',
    'sub _ip_in_local', 'sub _host_glob_match', 'sub host_is_local',
    'sub proxy_active', 'sub _proxy_parts', 'sub route_for_host',
);

sub reparse { $LN_SRC = "\0unparsed"; _ln_parse(); }

#--- _split_host_port -----------------------------------------------------
{
    my @ok = (
        [ 'h.example',        443, 'h.example',  443 ],
        [ 'h.example:636',    443, 'h.example',  636 ],
        [ '[2001:db8::1]:993',443, '2001:db8::1',993 ],
        [ '2001:db8::1',      443, '2001:db8::1',443 ],
    );
    for my $t (@ok)
    {
        my ( $h, $p, $e ) = _split_host_port( $t->[0], $t->[1] );
        is( $e, undef, "split ok: $t->[0]" );
        is( "$h:$p", "$t->[2]:$t->[3]", "split parts: $t->[0]" );
    }
    ok( defined( ( _split_host_port( 'h:0', 443 ) )[2] ),     'reject port 0' );
    ok( defined( ( _split_host_port( '', 443 ) )[2] ),        'reject empty' );
}

#--- _ip_is_blocked hard floor vs $allow ----------------------------------
for my $ip ( '127.0.0.1', '169.254.0.1', '224.0.0.1', '::1', 'fe80::1' )
{
    ok( _ip_is_blocked( $ip, 1 ), "hard floor still blocks $ip" );
    ok( _ip_is_blocked( $ip, 2 ), "... with an empty LOCAL_NETWORK too" );
}
for my $ip ( '10.1.2.3', '192.168.9.9', '172.16.0.1', '100.64.0.1', 'fc00::5' )
{
    ok(  _ip_is_blocked( $ip, 0 ), "private blocked without allow: $ip" );
    ok( !_ip_is_blocked( $ip, 1 ), "private allowed with allow: $ip" );
    ok( !_ip_is_blocked( $ip, 2 ), "... and with an empty LOCAL_NETWORK" );
}
ok( !_ip_is_blocked( '8.8.8.8', 0 ), 'public allowed' );

#--- LOCAL_NETWORK matching ----------------------------------------------
{
    $LOCAL_NETWORK = '*.acme.com, 192.168.0.0/16 ; 10.0.0.0/8, 203.0.113.7, fc00::/7';
    reparse();

    ok(  _host_glob_match('ldap.acme.com'),  'glob matches subdomain' );
    ok(  _host_glob_match('LDAP.ACME.COM'),  'glob is case-insensitive' );
    ok( !_host_glob_match('acme.com'),       'bare apex not matched by *.acme.com' );
    ok( !_host_glob_match('evil-acme.com'),  'glob anchored (no substring match)' );

    ok(  _ip_in_local('192.168.5.9'),  'IP in /16' );
    ok(  _ip_in_local('10.255.1.1'),   'IP in /8' );
    ok( !_ip_in_local('172.16.0.1'),   'IP outside listed nets' );
    ok(  _ip_in_local('203.0.113.7'),  'single IP /32 match' );
    ok( !_ip_in_local('203.0.113.8'),  'single IP /32 non-match' );
    ok(  _ip_in_local('fc00::1234'),   'IPv6 ULA in fc00::/7' );
    ok( !_ip_in_local('2606:4700::1'), 'public IPv6 not local' );

    ok(  host_is_local('host.acme.com'),              'host_is_local by name' );
    ok(  host_is_local('x', ['192.168.1.1']),           'host_is_local by resolved IP' );
    ok( !host_is_local('example.com', ['8.8.8.8']),     'host_is_local false for public' );
    ok(  host_is_local('192.168.1.1'),                  'host_is_local for local IP literal' );
}

#--- empty LOCAL_NETWORK --------------------------------------------------
{
    $LOCAL_NETWORK = ''; reparse();
    ok( !host_is_local('anything.acme.com'), 'nothing local when list empty' );
    ok( !_ip_in_local('192.168.1.1'),          'no nets when list empty' );
}

#--- route_for_host + proxy_active ---------------------------------------
{
    # no proxy -> always direct
    $ENABLE_PROXY = 1; $PROXY = ''; $LOCAL_NETWORK = '*.acme.com'; reparse();
    ok( !proxy_active(), 'proxy inactive when PROXY empty' );
    is( ( route_for_host( 'host.acme.com', 0 ) )[0], 'direct', 'no proxy -> direct (local)' );
    is( ( route_for_host( 'www.example.com', 0 ) )[0], 'direct', 'no proxy -> direct (public)' );

    # proxy active
    $PROXY = 'http://proxy.acme.com:3128'; reparse();
    ok( proxy_active(), 'proxy active when ENABLE_PROXY and PROXY set' );
    is( ( route_for_host( 'www.example.com', 0 ) )[0], 'proxy',  'public -> proxy' );
    is( ( route_for_host( 'host.acme.com', 0 ) )[0], 'direct', 'local -> direct' );
    is( ( route_for_host( 'www.example.com', 1 ) )[0], 'direct', 'no_proxy forces direct (public)' );
    is( ( route_for_host( 'host.acme.com', 1 ) )[0],   'direct', 'no_proxy forces direct (local)' );

    # master switch off
    $ENABLE_PROXY = 0;
    ok( !proxy_active(), 'ENABLE_PROXY=0 disables a configured proxy' );
    is( ( route_for_host( 'www.example.com', 0 ) )[0], 'direct', 'disabled proxy -> direct' );
}

done_testing();
