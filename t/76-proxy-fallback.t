#
# t/76-proxy-fallback.t - the online-check proxy override (force_proxy) in
# route_for_host, and the CRL/AIA proxy<->direct connection-failure fallback in
# safe_lwp_get_routed. The real routing + fallback logic is loaded from the
# tool; its network collaborators are stubbed so the decisions are testable
# without a live proxy.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

load_decls( 'sub route_for_host', 'sub _conn_failed', 'sub safe_lwp_get_routed',
            'sub proxied_ua' );

our ( $PROXY_ON, $HOST_LOCAL, $BUDGET_OVER );
no warnings 'redefine', 'once';
*proxy_active     = sub { $PROXY_ON    ? 1 : 0 };
*host_is_local    = sub { $HOST_LOCAL  ? 1 : 0 };
*_proxy_parts     = sub { ( 'proxy.example', 8080 ) };
*_req_over_budget = sub { $BUDGET_OVER ? 1 : 0 };

# a minimal HTTP::Response stand-in: header('Client-Warning') is what
# _conn_failed keys on ('Internal response' == LWP could not reach a server).
{ package FakeResp; sub new { bless { h => $_[1] }, $_[0] } sub header { $_[0]{h} } }
sub conn   { FakeResp->new('Internal response') }   # a connection-level failure
sub okresp { FakeResp->new(undef) }                 # a real server response

#--- route_for_host: the force_proxy override ---------------------------------
$PROXY_ON = 1; $HOST_LOCAL = 0;
is( ( route_for_host( 'h', 0, undef, 0 ) )[0], 'proxy',
    'non-local host, auto -> proxy' );
$HOST_LOCAL = 1;
is( ( route_for_host( 'h', 0, undef, 0 ) )[0], 'direct',
    'host in LOCAL_NETWORK, auto -> direct' );
is( ( route_for_host( 'h', 0, undef, 1 ) )[0], 'proxy',
    'force_proxy overrides the LOCAL_NETWORK exclude' );
is( ( route_for_host( 'h', 1, undef, 1 ) )[0], 'direct',
    'no_proxy wins when both overrides are set' );
$PROXY_ON = 0;
is( ( route_for_host( 'h', 0, undef, 1 ) )[0], 'direct',
    'no proxy configured -> direct even with force_proxy' );

#--- _conn_failed -------------------------------------------------------------
ok(  _conn_failed( conn() ),   'Internal response -> connection failure' );
ok( !_conn_failed( okresp() ), 'a real server response -> not a connection failure' );
ok( !_conn_failed( undef ),    'undef (e.g. SSRF-blocked) -> not a connection failure' );

#--- safe_lwp_get_routed: fallback behaviour ----------------------------------
our ( @APPLIED, @RESULTS );
*apply_proxy_to_ua = sub {
    my ( $ua, $host, $no_proxy, $ips, $force ) = @_;
    my $r = !$PROXY_ON ? 'direct'
          : $no_proxy  ? 'direct'
          : $force     ? 'proxy'
          : $HOST_LOCAL ? 'direct'
          :               'proxy';
    push @APPLIED, $r;
    return $r;
};
*safe_lwp_get = sub { my $r = shift @RESULTS; return @$r; };

# primary route proxy (non-local); proxy fails -> fall back to direct, succeeds.
$PROXY_ON = 1; $HOST_LOCAL = 0; $BUDGET_OVER = 0;
@APPLIED = (); @RESULTS = ( [ conn(), undef ], [ okresp(), undef ] );
my ( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 0, 0 );
ok( !_conn_failed($res), 'proxy->direct fallback returns the successful result' );
is_deeply( \@APPLIED, [ 'proxy', 'direct' ], 'tried proxy, then flipped to direct' );

# primary route direct (host in LOCAL_NETWORK); direct fails -> fall back to
# proxy (the split-horizon case).
$HOST_LOCAL = 1;
@APPLIED = (); @RESULTS = ( [ conn(), undef ], [ okresp(), undef ] );
( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 0, 0 );
ok( !_conn_failed($res), 'direct->proxy fallback (split-horizon host) returns the result' );
is_deeply( \@APPLIED, [ 'direct', 'proxy' ], 'tried direct, then flipped to proxy' );

# both routes fail -> keep the PRIMARY failure (more informative).
@APPLIED = (); @RESULTS = ( [ conn(), undef ], [ conn(), undef ] );
( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 0, 0 );
ok( _conn_failed($res), 'both routes fail -> the primary failure is returned' );
is( scalar @APPLIED, 2, 'both routes were attempted' );

# a real HTTP status (e.g. 404) is not a connection failure -> no fallback.
$HOST_LOCAL = 0;
@APPLIED = (); @RESULTS = ( [ okresp(), undef ] );
( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 0, 0 );
is( scalar @APPLIED, 1, 'an HTTP status reply does not trigger a fallback' );

# an explicit per-request override (no_proxy) is deliberate -> no fallback.
@APPLIED = (); @RESULTS = ( [ conn(), undef ] );
( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 1, 0 );
is( scalar @APPLIED, 1, 'an explicit override does not fall back on a conn failure' );

# budget spent -> no fallback.
$BUDGET_OVER = 1;
@APPLIED = (); @RESULTS = ( [ conn(), undef ] );
( $res ) = safe_lwp_get_routed( 'ua', 'http://x/', undef, 'host', 0, 0 );
is( scalar @APPLIED, 1, 'no fallback once the request budget is spent' );

#--- proxied_ua: the OCSP UA builder carries the force_proxy override ----------
# OCSP's attempt closure flips routes by calling proxied_ua(host, $np, $fp); make
# sure that $fp reaches apply_proxy_to_ua (a stubbed minimal LWP::UserAgent so no
# network is touched). $CRL_TIMEOUT/$CRL_MAX are undef here, which is harmless.
our @OCSP_APPLIED;
{ package LWP::UserAgent;
  sub new { bless {}, shift } sub max_size { } sub max_redirect { } }
$INC{'LWP/UserAgent.pm'} = 1;   # satisfy proxied_ua's `require` without the real module
no warnings 'redefine';
*apply_proxy_to_ua = sub {
    my ( $ua, $host, $no_proxy, $ips, $force ) = @_;
    push @OCSP_APPLIED, [ $host, $no_proxy ? 1 : 0, $force ? 1 : 0 ];
    return 'r';
};
@OCSP_APPLIED = (); proxied_ua( 'ocsp.host', 0, 0 );
is_deeply( $OCSP_APPLIED[0], [ 'ocsp.host', 0, 0 ],
           'proxied_ua(host,0,0) -> configured route (no override)' );
@OCSP_APPLIED = (); proxied_ua( 'ocsp.host', 0, 1 );
is_deeply( $OCSP_APPLIED[0], [ 'ocsp.host', 0, 1 ],
           'proxied_ua(host,0,1) -> force_proxy reaches the UA (direct->proxy flip)' );
@OCSP_APPLIED = (); proxied_ua( 'ocsp.host', 1, 0 );
is_deeply( $OCSP_APPLIED[0], [ 'ocsp.host', 1, 0 ],
           'proxied_ua(host,1,0) -> no_proxy reaches the UA (proxy->direct flip)' );

done_testing();
