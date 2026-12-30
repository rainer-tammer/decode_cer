#!/usr/bin/env perl
#
# t/119-https-pin.t - S1: an https lookup on the direct route connects to the
# address that passed the SSRF check, with the installed LWP / IO::Socket::SSL.
#
# A CRL, OCSP or issuer-certificate URL is checked (url_is_safe) and then
# fetched. For https the fetch is pinned at the socket (_pin_sock_opts, applied
# by _pinned): LWP connects to the checked address, sends the name as SNI and
# checks the certificate against the name. This test proves the three parts on
# this host's module stack, against a TLS server started here:
#
#   - the URL names a host under the reserved top-level domain .invalid, which
#     no resolver answers, so a 200 means the pinned address was used;
#   - the server presents the certificate for that name only when it receives
#     the name as SNI, and a second certificate otherwise;
#   - a URL for another name gets that second certificate and is refused.
#
# Nothing leaves the machine and no name is looked up.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require LWP::UserAgent; require LWP::Protocol::http; require LWP::Protocol::https;
           require IO::Socket::SSL; require Net::SSLeay; require URI; 1 }
        or plan skip_all => 'LWP::UserAgent, LWP::Protocol::https and IO::Socket::SSL are needed for https lookups';
}
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

my $NAME  = 'pin.decode-cer.invalid';          # the name in the URL: never resolves
my $OTHER = 'other.decode-cer.invalid';        # a name the server has no certificate for
note sprintf 'libwww-perl %s, LWP::Protocol::https %s, IO::Socket::SSL %s, Net::SSLeay %s',
     map { defined $_ ? $_ : '?' } $LWP::VERSION, $LWP::Protocol::https::VERSION,
                                   $IO::Socket::SSL::VERSION, $Net::SSLeay::VERSION;

#--- two certificates: one for $NAME, one the server shows to everybody else -------
my $d = File::Temp::tempdir( CLEANUP => 1 );
for my $c ( [ 'pin', $NAME ], [ 'def', 'default.decode-cer.invalid' ] )
{
    my ( $f, $cn ) = @$c;
    open my $cf, '>', "$d/$f.cnf" or die;
    print $cf "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=v3\n[dn]\nCN=$cn\n"
            . "[v3]\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:$cn\n";
    close $cf;
    system( "$openssl req -x509 -newkey rsa:2048 -nodes -keyout \Q$d\E/$f.key -out \Q$d\E/$f.pem "
          . "-days 3 -config \Q$d\E/$f.cnf >/dev/null 2>&1" );
}
plan skip_all => 'openssl could not create the test certificates' unless -s "$d/pin.pem" && -s "$d/def.pem";
{
    # the client trusts both, so only the NAME decides whether a certificate is accepted
    open my $o, '>', "$d/ca.pem" or die;
    for my $f (qw(pin def))
    {
        open my $i, '<', "$d/$f.pem" or die;
        my $pem = do { local $/; readline $i };
        close $i;
        print $o $pem;
    }
    close $o;
}

#--- a TLS server on the loopback address (and on ::1 where there is IPv6) ----------
# It answers every request with the SNI name it received.
my @kids;
sub serve
{
    my $addr = shift;
    my $srv = IO::Socket::SSL->new(
        LocalAddr => $addr, LocalPort => 0, Listen => 8, ReuseAddr => 1,
        SSL_cert_file => { $NAME => "$d/pin.pem", '' => "$d/def.pem" },
        SSL_key_file  => { $NAME => "$d/pin.key", '' => "$d/def.key" },
    ) or return;
    my $port = $srv->sockport;
    my $pid  = fork();
    return unless defined $pid;
    if ( !$pid )
    {
        $SIG{ALRM} = sub { exit 0 };
        alarm 60;                                  # never outlive the test
        while (1)
        {
            my $c = $srv->accept or next;          # a refused handshake is not the end
            my $sni = $c->get_servername; $sni = '(none)' unless defined $sni && length $sni;
            my $req = '';
            while ( defined( my $l = <$c> ) ) { $req .= $l; last if $l =~ /^\r?\n$/; }
            my ($clen) = $req =~ /^Content-Length:\s*(\d+)/mi;
            read( $c, my $body, $clen ) if $clen;
            my ($method) = $req =~ /^(\w+)/;
            my $msg = "sni=$sni method=" . ( defined $method ? $method : '?' ) . "\n";
            print $c "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " . length($msg)
                   . "\r\nConnection: close\r\n\r\n$msg";
            close $c;
        }
        exit 0;
    }
    push @kids, $pid;
    close $srv;                                    # the child keeps listening
    return $port;
}
END { kill 'TERM', @kids if @kids; }

my $port = serve('127.0.0.1');
plan skip_all => 'could not start a TLS server on 127.0.0.1' unless $port;

#--- the tool's own fetch routine, with the SSRF check answered by the test ---------
main::load_decls( 'sub safe_lwp_get', 'sub _pin_request', 'sub _pin_sock_opts', 'sub _pinned', 'sub _looks_like_ip', 'sub _conn_failed' );
our @VETTED = ('127.0.0.1');
{ no warnings 'redefine'; sub url_is_safe { return ( 1, 'ok', [@VETTED] ) } }

sub ua
{
    local $ENV{PERL_LWP_ENV_PROXY} = 0;
    my $ua = LWP::UserAgent->new( timeout => 15, ssl_opts => { SSL_ca_file => "$d/ca.pem", verify_hostname => 1 } );
    $ua->proxy( [qw(http https)], undef );         # this test is about the direct route
    $ua->max_redirect(0);
    return $ua;
}
sub line { my $r = shift; my $s = $r ? $r->status_line : 'no response'; $s =~ s/\s+/ /g; return $s }

# 1. the pinned GET: reaches the server although the name does not resolve
my ( $res, $err ) = safe_lwp_get( ua(), "https://$NAME:$port/a.crl", 0, 'direct' );
ok( $res && $res->is_success, 'direct https GET: answered by the server at the vetted address' )
    or diag line($res);
like( ( $res ? $res->decoded_content : '' ), qr/^sni=\Q$NAME\E method=GET$/m, '... the server received the name as SNI' );
is( $err, undef, '... and no error is reported' );
is( ( $res ? $res->request->uri->host : '' ), $NAME, '... the URL (and with it the Host header) still names the host' );

# 2. the certificate is checked against the name, not waved through
( $res, $err ) = safe_lwp_get( ua(), "https://$OTHER:$port/a.crl", 0, 'direct' );
ok( $res && !$res->is_success, 'a URL whose name the certificate does not cover is refused' );
like( line($res), qr/certificate verify failed|hostname verification failed|SSL connect attempt failed|Can't connect/i,
      '... as a failed TLS connection' ) or diag line($res);
# LWP 6.45 and later mark such an answer "Internal response"; earlier ones
# overwrite the mark when max_redirect is 0 (as here, and in the tool), so the
# tool's own test is asked: _conn_failed.
ok( _conn_failed($res), '... which no server answered (LWP ' . $LWP::UserAgent::VERSION . ')' )
    or diag 'Client-Warning: ' . ( ( $res && $res->header('Client-Warning') ) // '-' );
ok( !defined( $res && $res->header('Client-Peer') ), '... no peer address is recorded for it' );

# 3. the options are gone after the request
{ no warnings 'once'; is( scalar @LWP::Protocol::http::EXTRA_SOCK_OPTS, 0, 'no socket option is left behind after the request' ); }

# 4. the OCSP path: a POST under the same pin
$res = _pinned( "https://$NAME:$port/ocsp", ['127.0.0.1'], 'direct',
                sub { ua()->post( "https://$NAME:$port/ocsp", 'Content-Type' => 'application/ocsp-request', Content => "\x30\x03\x0a\x01\x00" ) } );
ok( $res && $res->is_success, 'direct https POST (OCSP): answered by the server at the vetted address' ) or diag line($res);
like( ( $res ? $res->decoded_content : '' ), qr/^sni=\Q$NAME\E method=POST$/m, '... with the name as SNI' );

# 5. the same over IPv6, where this host has it
SKIP: {
    my $p6 = eval { serve('::1') };
    skip 'no TLS server on ::1 (no IPv6 loopback here)', 2 unless $p6;
    local @VETTED = ('::1');
    ( $res, $err ) = safe_lwp_get( ua(), "https://$NAME:$p6/a.crl", 0, 'direct' );
    ok( $res && $res->is_success, 'direct https GET pinned to an IPv6 address' ) or diag line($res);
    like( ( $res ? $res->decoded_content : '' ), qr/^sni=\Q$NAME\E method=GET$/m, '... with the name as SNI' );
}

done_testing();
