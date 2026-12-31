#
# t/19-spki-match.t - the cert <-> key <-> CSR matcher foundation: a CSR and a
# certificate built from the SAME key must yield the SAME SubjectPublicKeyInfo
# SHA-256 (so they compare equal), and ones from DIFFERENT keys must not. These
# extractors are pure ASN.1 (no CryptX), so they are tested directly here.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
use Digest::SHA ();
require "$FindBin::Bin/testlib.pl";   # esc() is defined locally below (no CGI dep)

my $OPENSSL = find_openssl();
plan skip_all => 'openssl not found' unless $OPENSSL;

main::load_decls( 'sub _tlv', 'sub _spki_from_cert_der', 'sub _spki_from_csr_der',
                  'sub cert_spki_sha256' );

# The app computes a CSR's SPKI inline in match_check_section via
# _spki_from_csr_der; this wrapper exercises that same primitive from a PEM.
sub csr_spki_sha256 {
    my $pem = shift;
    my ($b64) = $pem =~ /-----BEGIN [^-]+-----(.*?)-----END/s;
    return undef unless defined $b64;
    $b64 =~ s/\s+//g;
    my $spki = _spki_from_csr_der( MIME::Base64::decode_base64($b64) );
    return undef unless defined $spki;
    require Digest::SHA;
    return uc Digest::SHA::sha256_hex($spki);
}

my $d = File::Temp::tempdir( CLEANUP => 1 );
sub sh { system( "$OPENSSL " . shift() . " >/dev/null 2>&1" ) == 0 or die "openssl failed\n" }

# key A: a CSR and a self-signed cert from the SAME key
sh("req -newkey rsa:2048 -nodes -keyout $d/a.key -out $d/a.csr -subj /CN=a.example.com");
sh("req -x509 -key $d/a.key -out $d/a.crt -days 2 -subj /CN=a.example.com");
# key B: a different key -> different cert and CSR
sh("req -newkey rsa:2048 -nodes -keyout $d/b.key -out $d/b.csr -subj /CN=b.example.com");
sh("req -x509 -key $d/b.key -out $d/b.crt -days 2 -subj /CN=b.example.com");
# an EC key, to exercise a non-RSA SPKI
sh("ecparam -name prime256v1 -genkey -out $d/e.key");
sh("req -new -key $d/e.key -out $d/e.csr -subj /CN=e.example.com");
sh("req -x509 -key $d/e.key -out $d/e.crt -days 2 -subj /CN=e.example.com");

sub slurp { local $/; open my $f, '<', shift or die $!; <$f> }

my $acrt = cert_spki_sha256( slurp("$d/a.crt") );
my $acsr = csr_spki_sha256( slurp("$d/a.csr") );
my $bcrt = cert_spki_sha256( slurp("$d/b.crt") );
my $bcsr = csr_spki_sha256( slurp("$d/b.csr") );
my $ecrt = cert_spki_sha256( slurp("$d/e.crt") );
my $ecsr = csr_spki_sha256( slurp("$d/e.csr") );

ok( defined $acrt && $acrt =~ /^[0-9A-F]{64}$/, 'cert SPKI is a SHA-256 hex' );
ok( defined $acsr && $acsr =~ /^[0-9A-F]{64}$/, 'CSR SPKI is a SHA-256 hex' );

is( $acsr, $acrt, 'RSA: CSR and cert from the same key share one SPKI (match)' );
is( $ecsr, $ecrt, 'EC: CSR and cert from the same key share one SPKI (match)' );

isnt( $bcsr, $acrt, 'different RSA key: CSR does not match the other cert' );
isnt( $acrt, $bcrt, 'two independent keys have distinct SPKIs' );
isnt( $ecrt, $acrt, 'EC and RSA keys have distinct SPKIs' );

# cross-check against openssl's own SPKI digest for the RSA cert
my $ossl = `$OPENSSL x509 -in $d/a.crt -noout -pubkey | $OPENSSL pkey -pubin -outform DER 2>/dev/null | $OPENSSL dgst -sha256`;
($ossl) = $ossl =~ /([0-9a-fA-F]{64})/;
is( $acrt, uc($ossl), 'cert SPKI matches openssl-computed SPKI digest' );

# --- match_check_section rendering (heavy CN/key deps stubbed) -----------------
main::load_decls( 'sub match_check_section', 'sub row', 'sub _spki_hex_pin' );
no warnings 'redefine', 'once';
*main::esc = sub { my $s = shift; $s = '' unless defined $s;
                   $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s };
*main::cert_cn_selfsigned = sub { ( 'the-cn', 0 ) };   # SPKI drives the verdict, not the CN
*main::key_pem_spki_sha256 = sub { undef };            # keys not exercised here

# blocks are [ label, base64-body ] like extract_blocks() yields
sub der_b64 { my $p = slurp(shift); my ($b) = $p =~ /-----BEGIN[^-]+-----(.*?)-----END/s; $b =~ s/\s+//g; $b }
my $cert_a = [ 'CERTIFICATE',         der_b64("$d/a.crt") ];
my $csr_a  = [ 'CERTIFICATE REQUEST', der_b64("$d/a.csr") ];
my $csr_b  = [ 'CERTIFICATE REQUEST', der_b64("$d/b.csr") ];

my $match = match_check_section( [ $cert_a, $csr_a ], [], 0 );
like(   $match, qr/Signing request matches certificate/, 'match section rendered' );
like(   $match, qr/st-success">yes/,                      'same-key cert+CSR -> yes' );

my $nomatch = match_check_section( [ $cert_a, $csr_b ], [], 0 );
like(   $nomatch, qr/st-failed">no/, 'different-key cert+CSR -> no' );

is( match_check_section( [ $cert_a ], [], 0 ), '',
    'nothing to compare (cert alone) -> no section' );

# --- the evidence a reader can check for himself --------------------------------
# A match shows the SPKI pin the two objects share: the value openssl prints for
# either of them, and the value each box shows as "SPKI pin (pin-sha256)".
our @PDF_MATCH_ROWS;
{
    my $want = `$OPENSSL x509 -in $d/a.crt -noout -pubkey | $OPENSSL pkey -pubin -outform DER | $OPENSSL dgst -sha256 -binary | $OPENSSL base64`;
    $want =~ s/\s+//g;
    like( $want, qr{\A[A-Za-z0-9+/]{43}=\z}, 'openssl gives the SPKI pin of the certificate' );
    my $fromkey = `$OPENSSL pkey -in $d/a.key -pubout -outform DER | $OPENSSL dgst -sha256 -binary | $OPENSSL base64`;
    $fromkey =~ s/\s+//g;
    is( $fromkey, $want, 'the private key gives the same pin (the commands the page prints)' );

    is( _spki_hex_pin( cert_spki_sha256( slurp("$d/a.crt") ) ), $want, '_spki_hex_pin: hex SPKI hash -> the pin openssl prints' );
    is( _spki_hex_pin(undef), undef, '_spki_hex_pin: undef' );
    is( _spki_hex_pin('ABC'), undef, '_spki_hex_pin: not a SHA-256 value' );

    my $m = match_check_section( [ $cert_a, $csr_a ], [], 0 );
    like( $m, qr{same public key &ndash; SPKI pin \(pin-sha256\) <span class="v-mono">\Q$want\E</span>}, 'match row shows the shared pin' );
    like( $m, qr/Two objects match when they hold the same public key/, 'the section says how it is compared' );
    like( $m, qr/openssl x509 -in cert\.pem -noout -pubkey \| openssl pkey -pubin -outform DER \| openssl dgst -sha256 -binary \| openssl base64/,
          'and prints the command for the certificate' );
    like( $m, qr/openssl pkey -in key\.pem -pubout -outform DER \| openssl dgst -sha256 -binary \| openssl base64/,
          'and the command for the key' );
    is_deeply( $PDF_MATCH_ROWS[0], [ 'Signing request matches certificate', 'yes', "the-cn\nsame public key, SPKI pin (pin-sha256) $want" ],
               'PDF: the match row has the name and the pin of the page' );

    my $n = match_check_section( [ $cert_a, $csr_b ], [], 0 );
    unlike( $n, qr/same public key &ndash; SPKI pin/, 'no pin on a row that does not match' );
    is_deeply( $PDF_MATCH_ROWS[0], [ 'Signing request matches certificate', 'no', '' ], 'PDF: a mismatch has no pin' );

    # private key and certificate (the key's SPKI hash comes from the key loader)
    local *main::key_pem_spki_sha256 = sub { cert_spki_sha256( slurp("$d/a.crt") ) };
    my $k = match_check_section( [ $cert_a ], [ [ 'PRIVATE KEY', 'x' ] ], 1 );
    like( $k, qr{Private key matches certificate.*st-success">yes.*SPKI pin \(pin-sha256\) <span class="v-mono">\Q$want\E</span>}s,
          'private key matches certificate: yes, with the pin' );
    my $k0 = match_check_section( [ $cert_a ], [ [ 'PRIVATE KEY', 'x' ] ], 0 );
    is( $k0, '', 'without HTTPS the key is not read, so there is nothing to compare' );
}

done_testing();
