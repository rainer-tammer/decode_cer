#!/usr/bin/perl
#
# t/156-structure-view.t - the field tree of a certificate (Structure button).
#
# Checked here:
#   - every extension of the certificate is listed, in the order the certificate
#     has them, compared with the output of openssl,
#   - the mark "critical" on each extension that has it, whatever its type,
#   - the values: path length, endpoints, policies, constraints, must-staple,
#   - an extension without a decoder is shown with its OID and size; one that
#     cannot be read does not stop the list,
#   - nothing is listed that the certificate does not have,
#   - both signature algorithms come from the certificate, with their names.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
BEGIN { eval { require Crypt::X509; 1 } or plan skip_all => 'Crypt::X509 not installed' }
require "$FindBin::Bin/testlib.pl";

my $OSSL = main::find_openssl();
plan skip_all => 'no usable openssl' unless $OSSL;
my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub ossl { my @a = @_; main::quiet_run( $OSSL, @a ) == 0 or die "openssl @a failed: $?" }
sub put  { my ( $f, $c ) = @_; open my $h, '>', "$dir/$f" or die "$f: $!"; print $h $c; close $h or die $!; return "$dir/$f" }

# a self-signed certificate with these extensions, as PEM text
my $nr = 0;
sub cert
{
    my ( $ext, @md ) = @_;
    my $n = 'c' . ++$nr;
    my $conf = put( "$n.cnf", "[req]\ndistinguished_name = dn\nprompt = no\nx509_extensions = e\n[dn]\nO = Acme\nCN = www.acme.com\n[e]\n$ext" );
    ossl( qw(ecparam -name prime256v1 -genkey -noout -out), "$dir/$n.key" );
    ossl( qw(req -new -x509 -days 30 -key), "$dir/$n.key", '-config', $conf, ( @md ? @md : '-sha256' ), '-out', "$dir/$n.pem" );
    open my $h, '<', "$dir/$n.pem" or die $!; local $/; return scalar <$h>;
}

mkdir "$dir/$_" for qw(cache crl tmp none);
my $cfg = put( 't.cfg', "CA_CACHE = $dir/cache\nCRL_CACHE = $dir/crl\nCONV_TMP = $dir/tmp\nTRUSTED_CA_DIR = $dir/none\n" );
sub page { return scalar main::cgi_run( 'POST', [ [ p_query => 1 ], [ p_cert => $_[0] ] ], cfg => $cfg, dir => $dir ) }

# the lines of the tree as plain text, without the branches in front
sub tree
{
    my $h = page(shift);
    my ($t) = $h =~ m{<div class="struct-tree">(.*?)</div>}s or do { $h =~ s/<(?:style|script)\b.*?<\/(?:style|script)>//gs; $h =~ s/<[^>]*>//g; $h =~ s/\s+/ /g; die "no structure view on the page: $h" };
    $t =~ s/<[^>]*>//g;
    $t =~ s/&#\d+;|&nbsp;//g;
    my %e = qw(amp & lt < gt > quot "); $t =~ s/&(\w+);/$e{$1} \/\/ "&$1;"/ge;
    return [ map { s/^\s+//r } split /\n/, $t ];
}
sub exts
{
    my @l = @{ $_[0] };
    shift @l while @l && $l[0] !~ /^Extensions:/;
    return grep { !/^Extensions:/ } splice @l, 0, do { my $i = 0; $i++ while $i < @l && $l[$i] !~ /^Signature Algorithm:/; $i };
}

#--- 1. a certificate with many extensions ----------------------------------------------------
my $ext = <<'EXT';
certificatePolicies = 2.23.140.1.2.2,1.3.6.1.4.1.99999.1
nameConstraints = critical,permitted;DNS:acme.com,excluded;DNS:test.acme.com
basicConstraints = critical,CA:TRUE,pathlen:0
1.3.6.1.4.1.99999.7 = critical,DER:0403010203
keyUsage = critical,keyCertSign,cRLSign
extendedKeyUsage = critical,serverAuth
crlDistributionPoints = URI:http://crl.acme.com/a.crl
authorityInfoAccess = OCSP;URI:http://ocsp.acme.com/,caIssuers;URI:http://aia.acme.com/a.cer
subjectAltName = DNS:www.acme.com,DNS:<b>.acme.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
policyConstraints = critical,requireExplicitPolicy:3
inhibitAnyPolicy = critical,2
1.3.6.1.5.5.7.1.24 = DER:3003020105
EXT
my $pem = cert($ext);
my $t = tree($pem);
my @e = exts($t);
# openssl prints one header line per extension, indented by 12 characters
my $text = do { open my $p, '-|', $OSSL, 'x509', '-in', "$dir/c1.pem", '-noout', '-text' or die $!; local $/; <$p> };
my ($block) = $text =~ /X509v3 extensions:\n(.*?)\n {4}Signature/s;
my @o = $block =~ /^ {12}(\S[^\n]*?):[ ]?(critical)?[ ]*$/mg;
my @want; while ( my ( $n, $c ) = splice @o, 0, 2 ) { push @want, [ $n, $c ? 1 : 0 ] }
is( scalar @want, 14, 'openssl: the certificate has 14 extensions' ) or diag $block;
is( scalar @e, scalar @want, '... and the tree lists as many' ) or diag join "\n", @e;
my $key = sub { my $s = lc shift; $s =~ s/^x509v3 //; $s =~ s/[^a-z0-9.]//g; $s =~ s/^authorityinformationaccess$/aia/; return $s };
for my $i ( 0 .. $#want )
{
    my ( $name, $rest ) = ( $e[$i] // '' ) =~ /^(.*?): ?(.*)$/;
    my $w = $want[$i][0];
    my %same = ( 'TLS Feature' => 'TLS Feature', '1.3.6.1.5.5.7.1.24' => 'TLS Feature' );      # 1.0.2 has no name for it
    is( $key->( $name // '' ), $key->( $same{$w} // $w ), "extension $i: " . ( $same{$w} // $w ) );
    is( ( ( $rest // '' ) =~ /\(critical\)$/ ? 1 : 0 ), $want[$i][1], '... critical: ' . ( $want[$i][1] ? 'yes' : 'no' ) );
}
my %v = map { /^(.*?): ?(.*)$/ ? ( $1 => $2 ) : () } @e;
is( $v{'Basic Constraints'}, 'CA:TRUE, pathlen:0 (critical)', 'the path length, 0 included' );
is( $v{'CRL Distribution Points'}, 'http://crl.acme.com/a.crl', 'the CRL address' );
is( $v{'Authority Information Access'}, 'OCSP http://ocsp.acme.com/, CA Issuers http://aia.acme.com/a.cer', 'the OCSP and issuer addresses' );
is( $v{'Certificate Policies'}, '2.23.140.1.2.2 (OV), 1.3.6.1.4.1.99999.1', 'the policies, a known one with its name' );
like( page($pem), qr{<tr><th>Certificate policies</th><td><pre class="block">Policy: 2\.23\.140\.1\.2\.2 \(OV\)\nPolicy: 1\.3\.6\.1\.4\.1\.99999\.1</pre>}, '... and in the table of the page' );
is( $v{'Name Constraints'}, 'permitted DNS:acme.com, excluded DNS:test.acme.com (critical)', 'the name constraints' );
is( $v{'Policy Constraints'}, 'require explicit policy after 3 certificate(s) (critical)', 'the policy constraints' );
is( $v{'Inhibit anyPolicy'}, 'after 2 certificate(s) (critical)', 'inhibit anyPolicy' );
is( $v{'TLS Feature'}, 'status_request (OCSP must-staple)', 'must-staple' );
is( $v{'1.3.6.1.4.1.99999.7'}, '5 bytes (critical)', 'an unknown extension: its OID, its size and the mark' );
is( $v{'Subject Alternative Name'}, 'DNS:www.acme.com, DNS:<b>.acme.com', 'the names, escaped on the page' );
unlike( page($pem), qr/<b>\.acme\.com/, '... really' );
my @alg = map { /^Signature Algorithm: (.*)/ ? $1 : () } @$t;
is_deeply( \@alg, [ ('ECDSA with SHA-256 (1.2.840.10045.4.3.2)') x 2 ], 'both signature algorithms, with the name' );

#--- 2. a certificate with few of them ------------------------------------------------------------
$t = tree( cert( "subjectAltName = DNS:www.acme.com\n", '-sha384' ) );
my @few = grep { !/^(?:Subject|Authority) Key Identifier:/ } exts($t);          # openssl 3 adds the identifiers by itself
is_deeply( \@few, ['Subject Alternative Name: DNS:www.acme.com'], 'no Basic Constraints in the certificate: none in the tree' );
is( scalar( grep { $_ eq 'Signature Algorithm: ECDSA with SHA-384 (1.2.840.10045.4.3.3)' } @$t ), 2, '... the algorithms follow the certificate' );

#--- 3. built by hand: no extensions, unreadable ones, two algorithms ---------
sub der { my ( $tag, $v ) = @_; my $l = length $v; return chr($tag) . ( $l < 128 ? chr $l : $l < 256 ? "\x81" . chr $l : "\x82" . pack( 'n', $l ) ) . $v }
sub hex2 { return pack 'H*', $_[0] }
my $sha256 = der( 0x30, hex2('06082a8648ce3d040302') );
my $sha384 = der( 0x30, hex2('06082a8648ce3d040303') );
my $spki   = do { my $p = do { open my $h, '-|', $OSSL, 'pkey', '-in', "$dir/c1.key", '-pubout', '-outform', 'DER' or die $!; binmode $h; local $/; <$h> }; $p };
my $name   = der( 0x30, der( 0x31, der( 0x30, hex2('0603550403') . der( 0x0c, 'www.acme.com' ) ) ) );
my $dates  = der( 0x30, der( 0x17, '260101000000Z' ) . der( 0x17, '491231235959Z' ) );
sub by_hand
{
    my ( $outer, @ext ) = @_;
    my $tbs = der( 0x30, ( @ext ? der( 0xa0, der( 0x02, chr 2 ) ) : '' ) . der( 0x02, chr 7 ) . $sha256 . $name . $dates . $name . $spki
                         . ( @ext ? der( 0xa3, der( 0x30, join '', @ext ) ) : '' ) );
    require MIME::Base64;
    return "-----BEGIN CERTIFICATE-----\n" . MIME::Base64::encode_base64( der( 0x30, $tbs . $outer . der( 0x03, "\0" . der( 0x30, der( 0x02, chr 5 ) x 2 ) ) ) ) . "-----END CERTIFICATE-----\n";
}
sub ext { my ( $oid, $val, $crit ) = @_; return der( 0x30, der( 0x06, hex2($oid) ) . ( $crit ? hex2('0101ff') : '' ) . der( 0x04, $val ) ) }
my $san = sub { return ext( '551d11', der( 0x30, der( 0x82, $_[0] ) ) ) };

$t = tree( by_hand($sha256) );
is( scalar( grep { $_ eq 'Extensions: none' } @$t ), 1, 'a certificate without extensions says so' );
is( scalar( () = exts($t) ), 0, '... and lists none' );
is( $t->[2], 'Version: v1', '... its version, without a line in the error log' );
$t = tree( by_hand( $sha384, $san->('www.acme.com'), ext( '551d1f', 'xyz', 1 ), ext( '2b06010401868d1f09', '' ) ) );
@e = exts($t);
is( scalar @e, 3, 'an unreadable and an empty extension: all three are listed' ) or diag join "\n", @e;
is( $e[0], 'Subject Alternative Name: DNS:www.acme.com', '... the good one' );
is( $e[1], 'CRL Distribution Points: 3 bytes (critical)', '... one that cannot be read: its size' );
is( $e[2], '1.3.6.1.4.1.99999.9: 0 bytes', '... an empty one' );
is_deeply( [ map { /^Signature Algorithm: (.*)/ ? $1 : () } @$t ], [ 'ECDSA with SHA-256 (1.2.840.10045.4.3.2)', 'ECDSA with SHA-384 (1.2.840.10045.4.3.3)' ],
    'two different signature algorithms: each where it stands' );
done_testing();
