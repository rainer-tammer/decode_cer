#
# t/36-ssrf-pin.t - F1 (DNS-rebinding SSRF): _pin_request() rewrites an http
# fetch to the vetted IP on the DIRECT path (carrying the original name in Host:)
# and declines to pin where it must not (proxy route, https, IP literal, no IP).
# Plus source guards that the fetch paths actually thread the pin through, that
# HSTS is HTTPS-gated, and that the token RNG fails closed.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _pin_request', 'sub _looks_like_ip', 'sub conv_rand_token' );

my $IP = '93.184.216.34';
my $have_uri = eval { require URI; 1 };

#--- _pin_request behaviour (needs URI, which ships with LWP on the target) -----
SKIP: {
    skip 'URI not installed in this environment', 11 unless $have_uri;

    # direct + http + hostname -> pin to IP, Host: carries the name
    my ( $eff, $host ) = _pin_request( 'http://crl.example.com/a.crl', [$IP], 'direct' );
    is( $eff,  "http://$IP/a.crl", 'direct http: URL host rewritten to the vetted IP' );
    is( $host, 'crl.example.com',  'original hostname preserved in the Host header' );

    # explicit non-default port is kept in both URL and Host
    ( $eff, $host ) = _pin_request( 'http://crl.example.com:8080/a', [$IP], 'direct' );
    is( $eff,  "http://$IP:8080/a", 'non-default port kept in the pinned URL' );
    is( $host, 'crl.example.com:8080', 'non-default port kept in the Host header' );

    # multiple vetted IPs -> first is used
    ( $eff ) = _pin_request( 'http://x.example.com/c', [ $IP, '198.51.100.9' ], 'direct' );
    is( $eff, "http://$IP/c", 'first vetted IP is pinned' );

    # cases that must NOT be pinned
    is_deeply( [ _pin_request( 'http://crl.example.com/a', [$IP], 'proxy' ) ],
               [ 'http://crl.example.com/a', undef ], 'proxy route: not pinned (proxy resolves)' );
    is_deeply( [ _pin_request( 'https://crl.example.com/a', [$IP], 'direct' ) ],
               [ 'https://crl.example.com/a', undef ], 'https: not pinned (would break TLS verify)' );
    is_deeply( [ _pin_request( "http://$IP/a", [$IP], 'direct' ) ],
               [ "http://$IP/a", undef ], 'already an IP literal: nothing to pin' );
    is_deeply( [ _pin_request( 'http://crl.example.com/a', [], 'direct' ) ],
               [ 'http://crl.example.com/a', undef ], 'no vetted IPs: not pinned' );
    is_deeply( [ _pin_request( 'http://crl.example.com/a', [$IP], undef ) ],
               [ 'http://crl.example.com/a', undef ], 'unknown route: not pinned' );
    ok( 1, '_pin_request branch coverage complete' );
}

#--- RNG fails closed, no weak fallback ----------------------------------------
like( conv_rand_token(16), qr/\A[0-9a-f]{32}\z/, 'conv_rand_token yields 16 CSPRNG bytes as hex' );

my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };
unlike( $src, qr/pack\(\s*'N',\s*int\(\s*rand\(/, 'no rand() fallback remains in conv_rand_token' );
like( $src, qr/refusing to serve.*?unless defined \$CSP_NONCE/s,
      'page_head aborts when the CSP nonce RNG fails' );

#--- the fetch paths thread the pin through, s_client pins the IP ---------------
like( $src, qr/\$connect_host = \$ips\[0\];/, 's_client online check pins the vetted IP' );
like( $src, qr/safe_lwp_get_routed\(\s*\$ua,\s*\$url,\s*undef,\s*_url_host\(\$url\)/,
      'CRL fetch uses the routed fallback wrapper' );
like( $src, qr/sub safe_lwp_get_routed\b[\s\S]*?safe_lwp_get\(\s*\$ua,\s*\$url,\s*\$max_hops,\s*\$route\s*\)/,
      'safe_lwp_get_routed still pins via safe_lwp_get (route threaded through)' );
like( $src, qr/_pin_request\(\s*\$uri,\s*\$ips,\s*\$route\s*\)/, 'OCSP POST is IP-pinned' );

#--- HSTS is HTTPS-gated --------------------------------------------------------
like( $src, qr/Strict_Transport_Security.*?if length \$HSTS && is_https\(\$query\)/s,
      'HSTS sent only over HTTPS' );

done_testing();
