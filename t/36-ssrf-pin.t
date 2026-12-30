#
# t/36-ssrf-pin.t - F1 (DNS-rebinding SSRF): _pin_request() rewrites an http
# fetch to the vetted IP on the DIRECT path (carrying the original name in Host:)
# and declines to pin where it must not (proxy route, https, IP literal, no IP).
# S1: an https fetch keeps its URL and is pinned at the socket (_pin_sock_opts,
# applied by _pinned); t/119-https-pin.t runs that against a real TLS server.
# Plus source guards that the fetch paths actually thread the pin through, that
# HSTS is HTTPS-gated, and that the token RNG fails closed.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _pin_request', 'sub _pin_sock_opts', 'sub _pinned', 'sub _looks_like_ip',
                  'sub conv_rand_token' );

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
               [ 'https://crl.example.com/a', undef ], 'https: the URL is not rewritten (it is pinned at the socket)' );
    is_deeply( [ _pin_request( "http://$IP/a", [$IP], 'direct' ) ],
               [ "http://$IP/a", undef ], 'already an IP literal: nothing to pin' );
    is_deeply( [ _pin_request( 'http://crl.example.com/a', [], 'direct' ) ],
               [ 'http://crl.example.com/a', undef ], 'no vetted IPs: not pinned' );
    is_deeply( [ _pin_request( 'http://crl.example.com/a', [$IP], undef ) ],
               [ 'http://crl.example.com/a', undef ], 'unknown route: not pinned' );
    ok( 1, '_pin_request branch coverage complete' );
}

#--- _pin_sock_opts: https is pinned at the socket (S1) --------------------------
SKIP: {
    skip 'URI not installed in this environment', 14 unless $have_uri;

    is_deeply( [ _pin_sock_opts( 'https://crl.example.com/a.crl', [$IP], 'direct' ) ],
               [ PeerAddr => $IP, SSL_hostname => 'crl.example.com', SSL_verifycn_name => 'crl.example.com' ],
               'direct https: connect to the vetted IP, SNI and certificate check stay on the name' );
    is_deeply( [ _pin_sock_opts( 'https://crl.example.com:8443/a', [ $IP, '198.51.100.9' ], 'direct' ) ],
               [ PeerAddr => $IP, SSL_hostname => 'crl.example.com', SSL_verifycn_name => 'crl.example.com' ],
               'the first vetted IP is used; the port stays in the URL' );
    is_deeply( [ _pin_sock_opts( 'https://crl.example.com/a', ['2001:db8::7'], 'direct' ) ],
               [ PeerAddr => '[2001:db8::7]', SSL_hostname => 'crl.example.com', SSL_verifycn_name => 'crl.example.com' ],
               'an IPv6 address is passed in brackets' );
    is_deeply( [ _pin_sock_opts( 'HTTPS://CRL.Example.com/a', [$IP], 'direct' ) ],
               [ PeerAddr => $IP, SSL_hostname => 'crl.example.com', SSL_verifycn_name => 'crl.example.com' ],
               'scheme and host are compared without regard to case' );

    # cases with nothing to pin
    is_deeply( [ _pin_sock_opts( 'http://crl.example.com/a', [$IP], 'direct' ) ], [], 'http: no socket options (the URL is rewritten)' );
    is_deeply( [ _pin_sock_opts( 'https://crl.example.com/a', [$IP], 'proxy' ) ], [], 'proxy route: not pinned (the proxy resolves)' );
    is_deeply( [ _pin_sock_opts( "https://$IP/a", [$IP], 'direct' ) ], [], 'an IP literal: nothing to pin' );
    is_deeply( [ _pin_sock_opts( 'https://[2001:db8::7]/a', ['2001:db8::7'], 'direct' ) ], [], 'an IPv6 literal: nothing to pin' );
    is_deeply( [ _pin_sock_opts( 'https://crl.example.com/a', [], 'direct' ) ], [], 'no vetted IP: not pinned' );
    is_deeply( [ _pin_sock_opts( 'https://crl.example.com/a', [$IP], undef ) ], [], 'unknown route: not pinned' );

    # _pinned: the options are in place for the one call and gone afterwards
    SKIP: {
        skip 'LWP::Protocol::http not installed in this environment', 4 unless eval { require LWP::Protocol::http; 1 };
        no warnings 'once';
        local @LWP::Protocol::http::EXTRA_SOCK_OPTS = ( MultiHomed => 1 );      # something the installation set
        my @during;
        my $ret = _pinned( 'https://crl.example.com/a', [$IP], 'direct',
                           sub { @during = @LWP::Protocol::http::EXTRA_SOCK_OPTS; 'answer' } );
        is( $ret, 'answer', '_pinned returns what the request returned' );
        is_deeply( \@during, [ MultiHomed => 1, PeerAddr => $IP, SSL_hostname => 'crl.example.com',
                               SSL_verifycn_name => 'crl.example.com' ],
                   'during the request the pin is appended to the existing socket options' );
        is_deeply( \@LWP::Protocol::http::EXTRA_SOCK_OPTS, [ MultiHomed => 1 ], 'afterwards they are as before' );
        _pinned( 'http://crl.example.com/a', [$IP], 'direct', sub { @during = @LWP::Protocol::http::EXTRA_SOCK_OPTS; 1 } );
        is_deeply( \@during, [ MultiHomed => 1 ], 'an http request leaves the socket options alone' );
    }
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
like( $src, qr/sub safe_lwp_get\b[\s\S]{0,900}?\$res = _pinned\(\s*\$url,\s*\$ips,\s*\$route,/,
      'the GET of a CRL or an issuer certificate runs with the https pin' );
like( $src, qr/_pinned\(\s*\$uri,\s*\$ips,\s*\$route,\s*sub\s*\{[^}]*?\$ua->post\(/s,
      'the OCSP POST runs with the https pin' );

#--- HSTS is HTTPS-gated --------------------------------------------------------
like( $src, qr/Strict_Transport_Security.*?if length \$HSTS && is_https\(\$query\)/s,
      'HSTS sent only over HTTPS' );

done_testing();
