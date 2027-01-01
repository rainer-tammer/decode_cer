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
use MIME::Base64 ();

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
my $ipsan = mkleaf( 'ipsan', 'subjectAltName=IP:192.0.2.10' );
my $svr   = mkleaf( 'svr',
    "subjectAltName=DNS:svr.example\n"
  . "extendedKeyUsage=serverAuth,clientAuth\n"
  . "keyUsage=digitalSignature,keyEncipherment" );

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
our $HEADERLESS = 0;      # 1: POST like a script, without an Origin header
sub decode_pem
{
    my ( $pem, %extra ) = @_;
    my $enc = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };
    my $body = 'p_cert=' . $enc->($pem);
    $body .= "&$_=" . $enc->( $extra{$_} ) for sort keys %extra;   # extra form fields
    open my $bf, '>', "$dir/req.body" or die; print $bf $body; close $bf;
    local $ENV{REQUEST_METHOD}    = 'POST';
    local $ENV{CONTENT_TYPE}      = 'application/x-www-form-urlencoded';
    local $ENV{CONTENT_LENGTH}    = length $body;
    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    # a browser names its origin with a form POST; a POST without it gets no
    # revocation lookups (ALLOW_HEADERLESS_POST = 0, checked further down)
    local $ENV{HTTP_HOST}   = 'certtool.acme.com';
    local $ENV{HTTP_ORIGIN} = 'https://certtool.acme.com';
    delete local $ENV{HTTP_ORIGIN} if $HEADERLESS;
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    return scalar main::tool_out( qq{$^X $inc \Q$script\E < \Q$dir\E/req.body}, $dir );
}

# POST a pasted CMS message (p_cms_text) to the CMS decoder and return the HTML
sub decode_cms
{
    my $pem = shift;
    ( my $v = $pem ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge;
    open my $bf, '>', "$dir/cms.body" or die; print $bf "p_cms=1&p_cms_text=$v"; close $bf;
    local $ENV{REQUEST_METHOD}    = 'POST';
    local $ENV{CONTENT_TYPE}      = 'application/x-www-form-urlencoded';
    local $ENV{CONTENT_LENGTH}    = -s "$dir/cms.body";
    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    return scalar main::tool_out( qq{$^X $inc \Q$script\E < \Q$dir\E/cms.body}, $dir );
}

my $h = decode_pem($nosan);
like( $h, qr/Certificate Toolbox/, 'CGI renders a decode page for a pasted cert' );
like( $h, qr/no SubjectAltName - rejected by modern browsers/,
      'CN-only (no SAN) end-entity is warned end-to-end' );

unlike( decode_pem($withsan), qr/no SubjectAltName/,
        'a leaf that has a SAN raises no no-SAN warning' );

# only a certificate that can serve TLS is matched to a host name
for my $c ( [ 'codeSigning', 0 ], [ 'emailProtection', 0 ], [ 'clientAuth', 0 ], [ 'serverAuth', 1 ], [ 'clientAuth,serverAuth', 1 ] )
{
    my ( $eku, $warn ) = @$c;
    ( my $name = "eku$eku" ) =~ tr/,//d;
    my $page = decode_pem( mkleaf( $name, "extendedKeyUsage=$eku" ) );
    like( $page, qr/Extended key usage/, "a leaf for $eku is decoded" );
    ( $warn ? \&like : \&unlike )->( $page, qr/no SubjectAltName/, $warn ? '... without a SAN: warned' : '... needs no SAN: no warning' );
}

my $hm = decode_pem($muststaple);
like( $hm, qr/OCSP must-staple set \(RFC 7633\)/, 'must-staple leaf is noted end-to-end' );
unlike( $hm, qr/no SubjectAltName/, 'must-staple leaf has a SAN - no false no-SAN' );

# --- P0: service-identity (DNS/IP SAN, strict CN) -------------------------
my $hip = decode_pem( $ipsan, p_hostname => '192.0.2.10' );
like( $hip, qr/Identity match/, 'identity row renders when a host is supplied' );
like( $hip, qr/192\.0\.2\.10.{0,60}matches.{0,30}IP SAN/s,
      'IP address matches an iPAddress SAN end-to-end' );
unlike( decode_pem( $ipsan, p_hostname => '192.0.2.99' ),
        qr/matches.{0,30}IP SAN/s, 'a different IP does not match the IP SAN' );

{ my $h = decode_pem( $nosan, p_hostname => 'nosan.example' );
  unlike( $h, qr/&#10003; matches/, 'a CN-only leaf (no SAN) does NOT match - browsers ignore the CN' );
  like( $h, qr/Common Name would match/, '... but the CN is reported as a reference' ); }
unlike( decode_pem( $nosan, p_hostname => 'nosan.example', p_strict_identity => '1' ),
        qr/&#10003; matches/, 'strict identity rejects a CN-only match (no SAN)' );

# --- P0: purpose-aware validation -----------------------------------------
like( decode_pem( $svr, p_purpose => 'serverAuth' ),
      qr/Suitable for serverAuth.{0,80}suitable for serverAuth/s,
      'serverAuth+clientAuth leaf validates as suitable for serverAuth' );
like( decode_pem( $svr, p_purpose => 'codeSigning' ),
      qr/NOT suitable for codeSigning/,
      'the same leaf is NOT suitable for codeSigning (EKU lacks it)' );

# --- BER (indefinite-length) CMS decodes via the openssl-normalisation fallback.
# openssl -stream emits indefinite-length BER, like an mGuard .ecs.p7e; the native
# cms_summary can't walk it, so cms_decode_page re-encodes to DER and retries.
SKIP: {
    system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/rcp.key "
         . "-subj /CN=rcp.example -days 90 -out $dir/rcp.pem 2>/dev/null");
    skip 'openssl could not build a recipient cert', 3 unless -s "$dir/rcp.pem";
    system("echo hello | $openssl cms -encrypt -binary -aes-256-cbc -stream "
         . "-recip $dir/rcp.pem -outform PEM -out $dir/ber.p7e 2>/dev/null");
    my $ber = do { local $/; open my $f,'<',"$dir/ber.p7e" or last; <$f> };
    skip 'openssl could not produce a BER CMS', 3 unless $ber && $ber =~ /BEGIN (?:PKCS7|CMS)/;
    # confirm it really is indefinite-length BER (starts 30 80)
    ( my $b64 = $ber ) =~ s/-----[^\n]+-----|\s//g;
    my $der0 = substr( MIME::Base64::decode_base64($b64), 0, 2 );
    skip 'fixture is not indefinite-length BER', 3 unless $der0 eq "\x30\x80";
    my $hc = decode_cms($ber);
    unlike( $hc, qr/does not look like a CMS/,
            'BER (indefinite-length) CMS is not rejected' );
    like( $hc, qr/EnvelopedData/,
          'BER CMS decodes to EnvelopedData via the openssl-normalisation fallback' );
    unlike( $hc, qr/could not be listed/,
            'an EnvelopedData is not asked for embedded certificates (no "could not be listed" line)' );
}

# --- a SignedData whose signer is named by its subject key identifier (SignedData
# version 3, as code-signing and package signatures use it). OpenSSL's PKCS#7
# reader cannot read such a message ("wrong tag ... PKCS7_ISSUER_AND_SERIAL");
# the page reads the certificate set itself and lists it all the same.
SKIP: {
    skip 'no signer certificate', 4 unless -s "$dir/rcp.pem" && -s "$dir/rcp.key";
    system("echo hello | $openssl cms -sign -binary -nodetach -keyid -signer $dir/rcp.pem "
         . "-inkey $dir/rcp.key -outform PEM -out $dir/kid.p7m 2>/dev/null");
    my $kid = do { local $/; open my $f,'<',"$dir/kid.p7m" or last; <$f> };
    skip 'openssl could not sign with -keyid', 4 unless $kid && $kid =~ /BEGIN (?:PKCS7|CMS)/;
    my $hk = decode_cms($kid);
    like( $hk, qr/Subject key id/, 'CMS signed with -keyid: the signer is shown by its subject key identifier' );
    like( $hk, qr/Embedded certificates \(1\)/, '... the certificate carried in the message is listed' );
    like( $hk, qr/cert-index">Certificate #1/, '... and decoded' );
    unlike( $hk, qr/could not be listed/, '... with no "could not be listed" line' );
}

# --- a CMS bundle with more certificates than MAX_BLOCKS (64): the first 64 are
# decoded, as in the Decode box, and a warning says how many were left out.
SKIP: {
    skip 'no signer certificate', 5 unless -s "$dir/rcp.pem";
    my $one = do { local $/; open my $f,'<',"$dir/rcp.pem" or last; <$f> };
    my ($cert) = $one =~ /(-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?)/s;
    skip 'no certificate in rcp.pem', 5 unless $cert;
    open my $o, '>', "$dir/many.pem" or skip 'write', 5;
    print $o $cert for 1 .. 66;
    close $o;
    system("$openssl crl2pkcs7 -nocrl -certfile $dir/many.pem -out $dir/many.p7b 2>/dev/null");
    my $p7 = do { local $/; open my $f,'<',"$dir/many.p7b" or last; <$f> };
    skip 'openssl could not build the bundle', 5 unless $p7 && $p7 =~ /BEGIN PKCS7/;
    my $hm = decode_cms($p7);
    like( $hm, qr/Embedded certificates \(66\)/, 'CMS bundle with 66 certificates: the heading counts all of them' );
    is( scalar( () = $hm =~ /cert-index">Certificate #/g ), 64, '... 64 are decoded (MAX_BLOCKS)' );
    like( $hm, qr/note-warn">&#9888; The message carries 66 certificates\. Only the first 64 are decoded below; 2 more are not \(the limit is 64 per request\)\./,
          '... and a warning names the 2 that were left out' );
    unlike( $hm, qr/cert-index">Certificate #65/, '... certificate #65 is not on the page' );
    open $o, '>', "$dir/sixtyfour.pem" or skip 'write', 1;
    print $o $cert for 1 .. 64;
    close $o;
    system("$openssl crl2pkcs7 -nocrl -certfile $dir/sixtyfour.pem -out $dir/sixtyfour.p7b 2>/dev/null");
    my $p64 = do { local $/; open my $f,'<',"$dir/sixtyfour.p7b" or last; <$f> };
    unlike( decode_cms($p64), qr/note-warn/, 'exactly 64 certificates: no warning' );
}

SKIP: {
    skip 'openssl cannot mint an Ed25519 cert (needs >= 1.1.1)', 2
        unless defined $ed && length $ed;
    my $he = decode_pem($ed);
    like( $he, qr/Ed25519/, 'Ed25519 cert decodes (pure-Perl path, independent of the XS OpenSSL version)' );
    unlike( $he, qr/unknown algorithm|unsupported/i, 'Ed25519 cert raises no unknown-algorithm error' );
}

# --- 1.4.7 review fixes, end to end -----------------------------------------
# A three-tier chain whose intermediate permits only serverAuth, a leaf that
# also asserts clientAuth and whose ONLY CRL distribution point is ldap://.
SKIP: {
    my $ok = eval { require Crypt::PK::RSA; 1 };
    skip 'CryptX not installed (trust section unavailable)', 9 unless $ok;
    my $q = '2>/dev/null';
    # no -addext (openssl >= 1.1.1 only): self-sign through an extension file
    system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/r.key -subj '/CN=E2E Root' -out $dir/r.csr $q");
    open my $re, '>', "$dir/r.ext" or die;
    print $re "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n";
    close $re;
    system("$openssl x509 -req -in $dir/r.csr -signkey $dir/r.key -days 90 -extfile $dir/r.ext -out $dir/r.pem $q");
    system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/i.key -subj '/CN=E2E Intermediate' -out $dir/i.csr $q");
    open my $ie, '>', "$dir/i.ext" or die;
    print $ie "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nextendedKeyUsage=serverAuth\n";
    close $ie;
    system("$openssl x509 -req -in $dir/i.csr -CA $dir/r.pem -CAkey $dir/r.key -set_serial 4097 -days 80 "
         . "-extfile $dir/i.ext -out $dir/i.pem $q");
    system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/l.key -subj '/CN=e2e.example' -out $dir/l.csr $q");
    open my $le, '>', "$dir/l.ext" or die;
    print $le "basicConstraints=CA:FALSE\nsubjectAltName=DNS:e2e.example\n"
            . "extendedKeyUsage=serverAuth,clientAuth\nkeyUsage=digitalSignature,keyEncipherment\n"
            . "crlDistributionPoints=URI:ldap://ldap.corp.example/cn=E2E?certificateRevocationList\n";
    close $le;
    # 21-octet serial: one more than RFC 5280 allows. An openssl that refuses to
    # issue it gets an ordinary serial instead (only the lint check is skipped).
    my $longserial = 1;
    my $issue = sub {
        system("$openssl x509 -req -in $dir/l.csr -CA $dir/i.pem -CAkey $dir/i.key -set_serial $_[0]"
             . " -days 60 -extfile $dir/l.ext -out $dir/l.pem $q");
        return -s "$dir/l.pem";
    };
    unless ( $issue->( '0x01' . ( '00' x 20 ) ) ) { $longserial = 0; $issue->(4098); }
    my $slurp = sub { local $/; open my $f, '<', $_[0] or return ''; my $d = <$f>; close $f; $d };
    my $chain = join '', map { $slurp->("$dir/$_.pem") } qw(l i r);
    skip 'openssl could not build the test chain', 9 unless $chain =~ /(?:BEGIN CERTIFICATE.*){3}/s;

    # an installation WITHOUT a CA cache, trusting only the test root
    # (a store is used only when the web server user cannot write it, so the
    # root goes into a directory of its own that is then sealed)
    mkdir "$dir/trust";
    { open my $t, '>', "$dir/trust/r.pem" or die; print $t $slurp->("$dir/r.pem"); close $t; }
    main::seal_trust("$dir/trust");
    open my $cf, '>', "$dir/e2e.cfg" or die;
    print $cf "CA_CACHE =\nTRUST_CA = $dir/trust/r.pem\n";
    close $cf;
    local $ENV{DECODE_CER_CFG} = "$dir/e2e.cfg";

    my $h = decode_pem( $chain, p_trustseen => 1, p_validatetrust => 1, p_purpose => 'clientAuth',
                        p_hostname => 'e2e.example, ' . ( 'a' x 64 ) . '.example', p_ocsp => 1 );
    like( $h, qr/NOT suitable for clientAuth/,
          'purpose: an intermediate that omits clientAuth is honoured with the CA cache switched off' );
    like( $h, qr/excluded by an intermediate/, 'purpose: ... and named as the EKU-nesting reason' );
    like( $h, qr/is not a valid host name \(RFC 1035/, 'identity: a 64-character label is reported as an invalid name' );
    like( $h, qr/e2e\.example[^<]*matches/, 'identity: the valid name in the same list still matches' );
    SKIP: {
        skip 'this openssl does not issue a 21-octet serial number', 1 unless $longserial;
        like( $h, qr/serial number is 21 octets long/, 'lint: a 21-octet serial number is flagged (RFC 5280: 20)' );
    }
    SKIP: {
        skip 'no Overall assessment rendered (no trust store available)', 7 unless $h =~ /Overall assessment/;
        my ($oa) = $h =~ /(Overall assessment.*?<\/table>)/s;
        unlike( $oa, qr/no revocation endpoint published/,
                'revocation: an ldap:// CRL distribution point is a published endpoint' );
        like( $oa, qr/could not be determined/, 'revocation: ... whose status could not be determined here' );
        like( $oa, qr/not suitable/,  'overall: the failed purpose check is part of the verdict' );
        like( $oa, qr/NOT VALID/,     'overall: NOT VALID' );

        # the same request from a script that names no origin: decoded, but
        # without the revocation lookup, unless the installation allows it
        my @form = ( p_trustseen => 1, p_validatetrust => 1, p_purpose => 'clientAuth',
                     p_hostname => 'e2e.example', p_ocsp => 1 );
        local $HEADERLESS = 1;
        my $s = decode_pem( $chain, @form );
        like( $s, qr/Overall assessment/, 'header-less POST: the chain is still decoded and assessed' );
        my ($so) = $s =~ /(Overall assessment.*?<\/table>)/s;
        unlike( $so, qr/could not be determined/, 'header-less POST: no revocation lookup was attempted' );
        open my $af, '>>', "$dir/e2e.cfg" or die; print $af "ALLOW_HEADERLESS_POST = 1\n"; close $af;
        ($so) = decode_pem( $chain, @form ) =~ /(Overall assessment.*?<\/table>)/s;
        like( $so, qr/could not be determined/, 'ALLOW_HEADERLESS_POST = 1: the lookup is attempted again' );
    }
}

done_testing();
