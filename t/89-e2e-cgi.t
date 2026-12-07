#
# t/89-e2e-cgi.t - end-to-end smoke test: run the real CGI (decode_cer.mpl) with a
# pasted certificate and assert the rendered HTML. This exercises the whole decode
# pipeline, including the inline leaf-hygiene warnings that t/88 can only check at
# source level.
#
# It needs the tool's actual runtime - Crypt::OpenSSL::X509 is a hard dependency of
# decode_cer.mpl - plus an openssl binary for fixtures. Where either is missing (the
# minimal CI environment), the test skips; the same warnings are covered by t/88.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; 1 }
        or plan skip_all => 'Crypt::OpenSSL::X509 not installed (tool runtime absent)';
}
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;

my $dir = File::Temp::tempdir( CLEANUP => 1 );

# a local CA, then end-entity (CA:FALSE) leaves issued under it
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/ca.key "
     . "-subj /CN=Test-CA -days 90 -out $dir/ca.pem 2>/dev/null");
sub mkleaf
{
    my ( $name, $ext ) = @_;
    system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/$name.key "
         . "-subj /CN=$name.example -out $dir/$name.csr 2>/dev/null");
    open my $e, '>', "$dir/$name.ext" or die; print $e "basicConstraints=CA:FALSE\n$ext\n"; close $e;
    system("$openssl x509 -req -in $dir/$name.csr -CA $dir/ca.pem -CAkey $dir/ca.key "
         . "-CAcreateserial -days 90 -extfile $dir/$name.ext -out $dir/$name.pem 2>/dev/null");
    local $/; open my $f, '<', "$dir/$name.pem" or die; my $p = <$f>; close $f; $p;
}
my $nosan      = mkleaf( 'nosan',   '' );
my $withsan    = mkleaf( 'withsan', 'subjectAltName=DNS:withsan.example' );
# must-staple via the raw OID (TLS Feature = SEQUENCE { INTEGER 5 } = 30:03:02:01:05)
# so it works on any openssl, not just those that know the "tlsfeature" name.
my $muststaple = mkleaf( 'ms',
    "1.3.6.1.5.5.7.1.24=DER:30:03:02:01:05\nsubjectAltName=DNS:ms.example" );

# a self-contained Ed25519 cert - the algorithm that needs OpenSSL >=1.1.1, so a
# clean decode proves the pure-Perl parsing path handles it. Older openssl cannot
# mint one, so this fixture (and its two checks) is skipped there.
my $ed;
system("$openssl req -x509 -newkey ed25519 -nodes -keyout $dir/ed.key "
     . "-subj /CN=ed.example -days 90 -out $dir/ed.pem 2>/dev/null");
if ( -s "$dir/ed.pem" )
{
    local $/; open my $f, '<', "$dir/ed.pem"; $ed = <$f>; close $f;
}

# POST a pasted certificate to the CGI and return the rendered HTML
sub decode_pem
{
    my $pem = shift;
    ( my $v = $pem ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge;   # urlencode value
    my $body = "p_cert=$v";
    open my $bf, '>', "$dir/req.body" or die; print $bf $body; close $bf;
    local $ENV{REQUEST_METHOD}    = 'POST';
    local $ENV{CONTENT_TYPE}      = 'application/x-www-form-urlencoded';
    local $ENV{CONTENT_LENGTH}    = length $body;
    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    return scalar `$^X $inc \Q$script\E < \Q$dir\E/req.body 2>/dev/null`;
}

my $h = decode_pem($nosan);
like( $h, qr/Certificate Toolbox/, 'CGI renders a decode page for a pasted cert' );
like( $h, qr/no SubjectAltName - rejected by modern browsers/,
      'CN-only (no SAN) end-entity is warned end-to-end' );

unlike( decode_pem($withsan), qr/no SubjectAltName/,
        'a leaf that has a SAN raises no no-SAN warning' );

my $hm = decode_pem($muststaple);
like( $hm, qr/OCSP must-staple set \(RFC 7633\)/, 'must-staple leaf is noted end-to-end' );
unlike( $hm, qr/no SubjectAltName/, 'must-staple leaf has a SAN - no false no-SAN' );

SKIP: {
    skip 'openssl cannot mint an Ed25519 cert (needs >= 1.1.1)', 2
        unless defined $ed && length $ed;
    my $he = decode_pem($ed);
    like( $he, qr/Ed25519/, 'Ed25519 cert decodes (pure-Perl path, independent of the XS OpenSSL version)' );
    unlike( $he, qr/unknown algorithm|unsupported/i, 'Ed25519 cert raises no unknown-algorithm error' );
}

done_testing();
