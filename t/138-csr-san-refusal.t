#!/usr/bin/env perl
#
# t/138-csr-san-refusal.t - "Generate CSR" names a subject alternative name it
# cannot use.
#
# A SAN row that is not valid for its type (an IP address that is none, a DNS
# name with a blank, an e-mail address without a domain, a URI without a
# scheme) used to be left out of the request without a word: the request came
# out, signed, with fewer names than were entered, and that was noticed at the
# CA at the earliest. Now such a row stops the generation and the page says
# which entry it is and what is wrong with it. An empty row is still no entry.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
main::load_decls( main::limit_decls(), 'sub _looks_like_ip', 'sub _csr_san_ok', 'sub _csr_san_problem' );

#--- 1. the sentence, by type ---------------------------------------------------------------------
my $TAIL = qr/ Correct or remove the entry\. Nothing was generated\.\z/;
my @bad = (
    [ 'IP',    '10.0.0.300',        qr/\ASubject alternative name "10\.0\.0\.300": not an IP address\. Use an IPv4 address such as 192\.0\.2\.10, or an IPv6 address\./ ],
    [ 'ip',    'www.acme.com',      qr/"www\.acme\.com": not an IP address\./ ],
    [ 'IP',    '10.0.0.0/24',       qr/not an IP address\./ ],
    [ 'DNS',   'www acme.com',      qr/"www acme\.com": not a DNS name\. Allowed are letters, digits, hyphens and dots, with at least one dot; a wildcard is written \*\.example\.com\./ ],
    [ 'DNS',   'localhost',         qr/"localhost": not a DNS name\./ ],
    [ 'DNS',   'https://acme.com',  qr/not a DNS name\./ ],
    [ undef,   'a b.acme.com',      qr/not a DNS name\./ ],                     # no type: treated as DNS
    [ 'email', 'pki.acme.com',      qr/"pki\.acme\.com": not an e-mail address \(name\@domain\)\./ ],
    [ 'email', 'pki@acme',          qr/not an e-mail address/ ],
    [ 'email', ( 'x' x 70 ) . '@acme.com', qr/longer than an e-mail address may be \(RFC 5321\)\./ ],
    [ 'URI',   'www.acme.com/path', qr/"www\.acme\.com\/path": not a URI\. A URI starts with its scheme, for example https:\/\/www\.example\.com\/\./ ],
    [ 'DNS',   ( 'a' x 64 ) . '.acme.com', qr/not a DNS name|label/ ],
    [ 'DNS',   ( 'a.' x 150 ) . 'com', qr/longer than 255 characters\./ ],
);
for my $b (@bad)
{
    my $p = _csr_san_problem( $b->[0], $b->[1] );
    my $t = defined $b->[0] ? $b->[0] : '(none)';
    like( $p, $b->[2], "type $t, '" . substr( $b->[1], 0, 30 ) . "': the reason" );
    like( $p, $TAIL, '... and what to do' );
    is( scalar( () = _csr_san_ok( $b->[0], $b->[1] ) ), 0, '... the rule itself refuses the entry' );
}
my @good = ( [ 'DNS', 'www.acme.com' ], [ 'DNS', '*.acme.com' ], [ 'DNS', ' www.acme.com ' ], [ 'IP', '192.0.2.10' ], [ 'IP', '2001:db8::1' ],
             [ 'email', 'pki@acme.com' ], [ 'URI', 'https://www.acme.com/x' ], [ 'URI', 'spiffe://acme.com/svc' ] );
is( _csr_san_problem( @$_ ), '', "type $_->[0], '$_->[1]': in order" ) for @good;
is( _csr_san_problem( 'DNS', $_ // undef ), '', 'an empty row is no entry: ' . ( defined $_ ? "'" . ( $_ =~ s/[\x00-\x1f]/?/gr ) . "'" : 'undef' ) )
    for ( '', '   ', "\t", "\x00\x01", undef );
{
    my $long = _csr_san_problem( 'IP', 'x' x 200 );
    like( $long, qr/\ASubject alternative name "x{60}\.\.\.": /, 'a long entry is shown shortened' );
    my $ctl = _csr_san_problem( 'DNS', "evil\r\nname with blank" );
    unlike( $ctl, qr/[\r\n]/, 'control characters of the entry do not reach the message' );
}
{
    my ($page) = $src =~ /(sub csr_generate_page\b.*?\n\}\n)/s;
    like( $page, qr/if \( my \$p = _csr_san_problem\( \$types\[\$i\], \$vals\[\$i\] \) \) \{ return \$fail->\(\$p\); \}/,
          'csr_generate_page asks for each row and stops at the first problem' );
    ok( index( $page, '_csr_san_problem(' ) < index( $page, 'File::Temp::tempfile' ), '... before any key is written to a file' );
}

#--- 2. through the tool -------------------------------------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 } ? 1 : 0; }
my $openssl = find_openssl();
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) or openssl not installed', 16 unless $main::RT && $openssl;
    my $w = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$w/$_" for qw(cache crl tmp);
    chmod 0700, "$w/tmp";
    system("cd \Q$w\E && \Q$openssl\E genrsa -out k.pem 2048 >/dev/null 2>&1") == 0 or skip 'openssl could not make the test key', 16;
    my $key = do { open my $h, '<', "$w/k.pem" or die $!; local $/; <$h> };
    { open my $c, '>', "$w/t.cfg" or die; print $c "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\n"; close $c; }
    my $gen = sub
    {
        my @san = @_;                                     # pairs: type, value
        my @f;
        while (@san) { my ( $t, $v ) = splice @san, 0, 2; push @f, [ p_san_type => $t ], [ p_san_val => $v ]; }
        my $p = main::cgi_run( 'POST', [ [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_keymode => 'existing' ],
                                         [ p_csr_key => $key ], @f ], cfg => "$w/t.cfg", dir => $w );
        my ($err) = $p =~ /<div class="cert-error">(.*?)<\/div>/s;
        return ( $p, defined $err ? $err : '' );
    };
    # what the request holds, read with openssl
    my $sans = sub
    {
        my ($page) = @_;
        my ($pem) = $page =~ /(-----BEGIN CERTIFICATE REQUEST-----.*?-----END CERTIFICATE REQUEST-----)/s or return 'no request';
        open my $o, '>', "$w/r.pem" or die $!; print $o "$pem\n"; close $o;
        my $txt = `cd \Q$w\E && \Q$openssl\E req -in r.pem -noout -text 2>&1`;
        my ($line) = $txt =~ /Subject Alternative Name:\s*\n\s*(.*)/;
        return defined $line ? $line : 'no SAN';
    };

    my ( $p, $e ) = $gen->( DNS => 'www.acme.com', IP => '10.0.0.300', DNS => 'api.acme.com' );
    like( $e, qr/\ASubject alternative name &quot;10\.0\.0\.300&quot;: not an IP address\..* Nothing was generated\.\z/, 'an IP row that is no address: the page names it' );
    unlike( $p, qr/BEGIN CERTIFICATE REQUEST/, '... and there is no request' );
    like( $p, qr/name="p_csr_cn"[^>]*value="www\.acme\.com"/, '... the form comes back with what was entered' );
    like( $p, qr/value="10\.0\.0\.300"/, '... the row in question included, to be corrected' );

    ( $p, $e ) = $gen->( DNS => 'www.acme.com', DNS => 'intranet portal.acme.com' );
    like( $e, qr/&quot;intranet portal\.acme\.com&quot;: not a DNS name\./, 'a DNS row with a blank: named' );
    unlike( $p, qr/BEGIN CERTIFICATE REQUEST/, '... no request' );

    ( $p, $e ) = $gen->( email => 'pki-at-acme.com' );
    like( $e, qr/not an e-mail address/, 'an e-mail row without @: named' );
    ( $p, $e ) = $gen->( URI => 'www.acme.com/x' );
    like( $e, qr/not a URI\./, 'a URI row without a scheme: named' );

    ( $p, $e ) = $gen->( DNS => '<script>alert(1)</script>' );
    like( $e, qr/&lt;script&gt;alert\(1\)&lt;\/script&gt;/, 'the entry is shown escaped' );
    unlike( $p, qr/<script>alert\(1\)/, '... and never as markup' );

    ( $p, $e ) = $gen->( DNS => 'www.acme.com', DNS => '', IP => '   ', DNS => 'api.acme.com', IP => '192.0.2.10' );
    is( $e, '', 'empty rows between valid ones: no error' );
    like( $p, qr/BEGIN CERTIFICATE REQUEST/, '... a request' );
    my $got = $sans->($p);
    like( $got, qr/DNS:www\.acme\.com/, '... with the first name' );
    like( $got, qr/DNS:api\.acme\.com/, '... the second' );
    like( $got, qr/IP Address:192\.0\.2\.10/, '... and the address' );
    is( scalar( () = $got =~ /(?:DNS|IP Address):/g ), 3, '... three entries, as entered' );
}

done_testing;
