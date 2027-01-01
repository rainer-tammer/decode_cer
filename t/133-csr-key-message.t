#!/usr/bin/env perl
#
# t/133-csr-key-message.t - what "Generate CSR" says when the pasted key cannot
# be used.
#
# The request is signed by the openssl program, which reads the key from a temp
# file. When that fails, OpenSSL's own text starts with the path of the file
# ("Could not read private key from /www/certcache/tmp/cvcsrk....key") and goes
# on with its error queue. Neither belongs on the page. The tool now says in
# words what the failure means for this key:
#
#   - an encrypted key without a password: asked for before OpenSSL is started
#   - an encrypted key that does not open: check the password
#   - a key that is not encrypted and cannot be read: damaged or unsupported
#   - the time limit: named as such (as before)
#   - anything else: one sentence plus OpenSSL's reason, without file paths
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

plan skip_all => 'no /bin/sh to stand in for openssl' unless -x '/bin/sh';
my $src = main::tool_src();
our ( $EXEC_TIMEOUT, $HAVE_OPENSSL, $OPENSSL, $CONV_TMP, $CONV_TMP_RANDOM, @REQ_TMP, $REQ_TMP_PID );
main::load_decls( main::pq_decls(), main::limit_decls(), main::exec_decls(), 'sub _csr_san_ok', 'sub openssl_exec', 'sub openssl_capture', 'sub conv_tmp_dir', 'sub req_tmp_cleanup',
                  'sub _openssl_reason', 'sub _looks_like_ip', 'sub _csr_san_with_cn', 'sub _csr_write_cnf', 'sub csr_build', 'sub _csr_newkey' );
{ no warnings 'redefine'; sub _openssl_child_env { return {} } }

#--- 1. OpenSSL's text, made fit for a page ----------------------------------------------------
my $P = '/www/certcache/tmp/cvcsrkAb12Cd.key';
my %text = (
    '3.x, wrong password (PKCS#8)' => [
        "Could not read private key from $P\n"
      . "40A70D321C7F0000:error:1608010C:STORE routines:ossl_store_handle_load_result:unsupported:../crypto/store/store_result.c:151:\n"
      . "40A70D321C7F0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:\n"
      . "40A70D321C7F0000:error:11800074:PKCS12 routines:PKCS12_pbe_crypt_ex:pkcs12 cipherfinal error:../crypto/pkcs12/p12_decr.c:86:maybe wrong password\n",
        'Could not read private key; unsupported; bad decrypt' ],
    '3.x, no password (prompts)' => [
        "Enter pass phrase for $P:\nEnter pass phrase for $P:\nCould not read private key from $P\n"
      . "40773CB1237F0000:error:1400006B:UI routines:UI_process:processing error:../crypto/ui/ui_lib.c:548:while reading strings\n",
        'Could not read private key; processing error (while reading strings)' ],
    '1.0.2, wrong password' => [
        "unable to load Private Key\n"
      . "140187:error:06065064:digital envelope routines:EVP_DecryptFinal_ex:bad decrypt:evp_enc.c:529:\n"
      . "140187:error:0906A065:PEM routines:PEM_do_header:bad decrypt:pem_lib.c:461:\n",
        'unable to load Private Key; bad decrypt' ],
    'a line that starts with a path' => [ "$P: No such file or directory\n", 'No such file or directory' ],
    'the time limit'                 => [ 'OpenSSL timed out after 30 s and was stopped (EXEC_TIMEOUT)', 'OpenSSL timed out after 30 s and was stopped (EXEC_TIMEOUT)' ],
    'a usage error'                  => [ "req: Unrecognized flag sha999\nreq: Use -help for summary.\n", 'req: Unrecognized flag sha999; req: Use -help for summary' ],
);
for my $k ( sort keys %text )
{
    my $got = _openssl_reason( $text{$k}[0] );
    is( $got, $text{$k}[1], "reason: $k" );
    unlike( $got, qr{/www|/crypto/|\.c:\d|:error:|[0-9A-F]{12}}, '... no path, no source file, no queue id' );
}
is( _openssl_reason(undef) . _openssl_reason('') . _openssl_reason("\n \n"), '', 'reason: nothing in, nothing out' );
is( _openssl_reason( join( "\n", map { "a$_:error:0$_:lib:fn:reason $_:f.c:1:" } 1 .. 9 ), 2 ), 'reason 1; reason 2', 'reason: at most as many pieces as asked for' );
is( _openssl_reason( "a:error:1:l:f:same:f.c:1:\nb:error:2:l:g:same:g.c:2:\n" ), 'same', 'reason: a repeated piece appears once' );

#--- 2. csr_build says what failed ------------------------------------------------------------------
my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/tmp", 0700 or die;
( $CONV_TMP, $HAVE_OPENSSL, $EXEC_TIMEOUT ) = ( "$d/tmp", 1, 5 );
sub script { my ( $name, $body ) = @_; open my $f, '>', "$d/$name" or die; print $f "#!/bin/sh\n$body\n"; close $f; chmod 0755, "$d/$name"; return "$d/$name" }
sub leftovers { opendir my $dh, "$d/tmp" or return 'unreadable'; my @f = grep { !/^\.\.?$/ } readdir $dh; closedir $dh; return join ' ', sort @f }
{ open my $k, '>', "$d/key.pem" or die; print $k "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"; close $k; }
my @call = ( "$d/key.pem", { CN => 'www.acme.com' }, [], 'sha256', undef );
# the stand-in prints what the real program prints, with the key path it was given
my %case = (
    'OpenSSL 3 cannot read the key' => [ 'echo "Could not read private key from $4" >&2; echo "40A7:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/c.c:124:" >&2; exit 1', 'key', qr/\ACould not read private key; bad decrypt\z/ ],
    'OpenSSL 1.0.2 cannot read the key' => [ 'echo "unable to load Private Key" >&2; echo "1:error:0906A065:PEM routines:PEM_do_header:bad decrypt:pem_lib.c:461:" >&2; exit 1', 'key', qr/\Aunable to load Private Key; bad decrypt\z/ ],
    'another failure'               => [ 'echo "req: Unrecognized flag sha256" >&2; exit 1', 'other', qr/\Areq: Unrecognized flag sha256\z/ ],
    'no output and no reason'       => [ 'exit 0', 'other', qr/\ACSR generation failed\z/ ],
    'the program hangs'             => [ 'exec sleep 60', 'timeout', qr/\AOpenSSL timed out after 5 s and was stopped \(EXEC_TIMEOUT\)\z/ ],
);
for my $k ( sort keys %case )
{
    $OPENSSL = script( 'csr-openssl', $case{$k}[0] );
    my ( $pem, $err, $kind ) = csr_build(@call);
    is( $pem, undef, "csr_build, $k: no request" );
    is( $kind, $case{$k}[1], "... kind '$case{$k}[1]'" );
    like( $err, $case{$k}[2], '... the reason, without a path' );
    unlike( $err, qr/\Q$d\E/, '... the temp directory is not named' );
    is( leftovers(), '', '... no temp file left' );
}
{
    $OPENSSL = script( 'key-openssl', 'echo "genrsa: Cannot open file $3 for writing" >&2; exit 1' );
    my ( $kf, $err ) = _csr_newkey( 'rsa', 2048, 'P-256', "$d/tmp" );
    is( $kf, undef, 'key generation fails: no key file' );
    unlike( $err // '', qr/\Q$d\E/, 'its message does not name the temp directory either' );
    like( $err // '', qr/\Agenrsa: Cannot open file/, 'but says what OpenSSL reported' );
    is( leftovers(), '', 'and no temp file is left' );
}

#--- 3. the wording, and where it is decided ------------------------------------------------------
{
    my ($page) = $src =~ /(sub csr_generate_page\b.*?\n\}\n)/s;
    like( $page, qr/\$key_enc = \( \$kp =~ \/-----BEGIN ENCRYPTED PRIVATE KEY-----\|\^Proc-Type:\\s\*4,ENCRYPTED\/m \) \? 1 : 0;/, 'the page knows whether the pasted key is encrypted (PKCS#8 or traditional PEM)' );
    ok( index( $page, 'This private key is protected by a password.' ) < index( $page, 'File::Temp::tempfile' ),
        'an encrypted key without a password is answered before the key is written to a file' );
    unlike( $page, qr/\$fail->\( \$cerr \|\|/, 'OpenSSL\'s text is no longer passed to the page as it comes' );
    my ($build) = $src =~ /(sub csr_build\b.*?\n\}\n)/s;
    unlike( $build . $page, qr/_clean_err\(\$err\)/, 'and the old cleaner, which left the path in, is not used here' );
}

#--- 4. through the tool, with the real openssl -----------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 } ? 1 : 0; }
my $openssl = find_openssl();
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) or openssl not installed', 17 unless $main::RT && $openssl;
    my $w = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$w/$_" for qw(cache crl tmp);
    chmod 0700, "$w/tmp";
    my $sh = sub { return system("cd \Q$w\E && \Q$openssl\E $_[0] >/dev/null 2>&1") == 0 };
    $sh->(q{genrsa -out k.pem 2048}) && $sh->(q{pkcs8 -topk8 -in k.pem -v2 aes-256-cbc -passout pass:secret12 -out enc8.pem})
        && $sh->(q{rsa -in k.pem -aes128 -passout pass:secret12 -out enctrad.pem})
        or skip 'openssl could not make the test keys', 17;
    my $slurp = sub { open my $h, '<', "$w/$_[0]" or die "$_[0]: $!"; local $/; scalar <$h> };
    { open my $c, '>', "$w/t.cfg" or die; print $c "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\n"; close $c; }
    my $gen = sub
    {
        my ( $key, $pass ) = @_;
        my $p = main::cgi_run( 'POST', [ [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_keymode => 'existing' ],
                                         [ p_csr_key => $key ], ( defined $pass ? [ p_csr_keypass => $pass ] : () ) ], cfg => "$w/t.cfg", dir => $w );
        my ($err) = $p =~ /<div class="cert-error">(.*?)<\/div>/s;
        return ( $p, defined $err ? $err : '' );
    };
    my $clean = sub { my ( $p, $what ) = @_; unlike( $p, qr/\Q$w\E|cvcsr|:error:|\.c:\d+:/, "$what: no temp path and no error queue on the page" ) };
    my $wrong = qr/The private key could not be opened with this password\. Check the password\. If it is right, the key is encrypted with an algorithm that the OpenSSL on this server does not support\./;

    my ( $p, $e ) = $gen->( $slurp->('enc8.pem'), 'wrong-pass' );
    like( $e, $wrong, 'encrypted PKCS#8 key, wrong password: "could not be opened with this password"' );
    $clean->( $p, 'wrong password' );
    unlike( $p, qr/BEGIN CERTIFICATE REQUEST/, '... no request' );
    like( $p, qr/name="p_csr_cn"[^>]*value="www\.acme\.com"/, '... the form comes back with what was entered' );

    ( $p, $e ) = $gen->( $slurp->('enctrad.pem'), 'wrong-pass' );
    like( $e, $wrong, 'encrypted traditional PEM key, wrong password: the same sentence' );
    $clean->( $p, 'wrong password, traditional PEM' );

    for my $f (qw(enc8.pem enctrad.pem))
    {
        ( $p, $e ) = $gen->( $slurp->($f), undef );
        like( $e, qr/\AThis private key is protected by a password\. Enter it under &quot;Key password&quot; and generate again\.\z/,
              "encrypted key without a password ($f): asked for the password" );
        $clean->( $p, "no password ($f)" );
    }
    ( $p, $e ) = $gen->( $slurp->('enc8.pem'), '' );
    like( $e, qr/protected by a password/, 'an empty password field counts as no password' );

    ( $p, $e ) = $gen->( "-----BEGIN PRIVATE KEY-----\nAAAAnotakey\n-----END PRIVATE KEY-----\n", undef );
    like( $e, qr/\AThe private key could not be read\. The PEM block is damaged or incomplete, or it holds a key type that the OpenSSL on this server does not support\.\z/,
          'a damaged key that is not encrypted: "could not be read"' );
    $clean->( $p, 'damaged key' );

    ( $p, $e ) = $gen->( $slurp->('enc8.pem'), 'secret12' );
    like( $p, qr/BEGIN CERTIFICATE REQUEST/, 'the right password: a request' );
    ( $p, $e ) = $gen->( $slurp->('enctrad.pem'), 'secret12' );
    like( $p, qr/BEGIN CERTIFICATE REQUEST/, 'the right password, traditional PEM: a request' );
    ( $p, $e ) = $gen->( $slurp->('k.pem'), 'not-needed' );
    like( $p, qr/BEGIN CERTIFICATE REQUEST/, 'a key without encryption and a password that is not needed: a request' );
    opendir my $h, "$w/tmp" or die; my @left = grep { !/^\.\.?$/ } readdir $h; closedir $h;
    is( "@left", '', 'no file is left in the temp directory after all of this' );
}

done_testing;
