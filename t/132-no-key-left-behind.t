#!/usr/bin/env perl
#
# t/132-no-key-left-behind.t - no request leaves a readable private key on the
# server.
#
# Private key material passes through the temp directory in several places:
# pasted or uploaded keys are handed to OpenSSL through a file, new keys are
# written by OpenSSL into one, and what the page offers for download waits in
# a bundle. This test drives every such path through the tool, each with the
# ways it can end (it works, the password is wrong, the key asks for more
# key-derivation work than the tool allows, OpenSSL does not answer in time),
# and looks at the directories after every single request:
#
#   - the temp directory holds download bundles (cvb_*.dat) and nothing else;
#   - no file in the temp, CA cache or CRL cache directory contains a private
#     key marker or the bytes of one of the keys that were used.
#
# The bundles are encrypted with a key that only the token in the page
# yields, so they pass the second check as well.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::Ed25519; require Crypt::Digest; require JSON::PP; 1 }
        or plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX, JSON::PP) not installed';
}
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;
plan skip_all => 'no /bin/sh for the stand-in of a hanging openssl' unless -x '/bin/sh';

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp);
chmod 0700, "$d/tmp";
sub put   { my ( $f, $t ) = @_; open my $h, '>:raw', "$d/$f" or die "$f: $!"; print $h $t; close $h }
sub slurp { open my $h, '<:raw', "$d/$_[0]" or die "$_[0]: $!"; local $/; scalar <$h> }
sub sh    { my $c = shift; return system("cd \Q$d\E && \Q$openssl\E $c >/dev/null 2>&1") == 0 }

# the keys: one in the clear, the same one with a password, and that one again
# with an iteration count above the limit of the tool (the count stands in the
# clear, so it can be raised in the file without deriving anything)
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 -subj "/O=Acme Test/CN=www.acme.com"})
    && sh(q{pkcs8 -topk8 -in k.pem -v2 aes-256-cbc -iter 65536 -passout pass:secret12 -out enc.pem})
    && sh(q{pkcs12 -export -inkey k.pem -in c.pem -iter 65536 -passout pass:secret12 -out a.p12})
    or plan skip_all => 'openssl could not make the test keys';
my ( $KEY, $CRT ) = ( slurp('k.pem'), slurp('c.pem') );
sub der_of { ( my $b = shift ) =~ s/-----[^\n]+-----//g; return MIME::Base64::decode_base64($b) }
{
    my $der = der_of( slurp('enc.pem') );
    ( $der =~ s/\x02\x03\x01\x00\x00/\x02\x03\x20\x00\x01/ ) == 1 or plan skip_all => 'the iteration count was not found in the encrypted key';
    put( 'cost.pem', "-----BEGIN ENCRYPTED PRIVATE KEY-----\n" . MIME::Base64::encode_base64($der) . "-----END ENCRYPTED PRIVATE KEY-----\n" );
    my $p12 = slurp('a.p12');
    ( $p12 =~ s/\x02\x03\x01\x00\x00/\x02\x03\x20\x00\x01/g ) >= 1 or plan skip_all => 'the iteration count was not found in the PKCS#12';
    put( 'cost.p12', $p12 );
}
put( 't.cfg',    "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n" );
# a second configuration: the same directories, but an openssl that hangs in
# every step that touches a key, and the shortest time limit the tool accepts
# (5 seconds; each of the two cases that use it waits that long)
put( 'slow-openssl', "#!/bin/sh\ncase \"\$1\" in pkcs8|pkcs12|req|genpkey|pkey|rsa|ec) exec sleep 60 ;; esac\nexec \"$openssl\" \"\$@\"\n" );
chmod 0755, "$d/slow-openssl";
put( 'slow.cfg', "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nOPENSSL_BIN = $d/slow-openssl\nEXEC_TIMEOUT = 5\n" );

sub run  { return main::cgi_run( @_, cfg => "$d/t.cfg",    dir => $d ) }
sub slow { return main::cgi_run( @_, cfg => "$d/slow.cfg", dir => $d ) }
sub text { my $p = shift; $p =~ s/<(script|style).*?<\/\1>//sg; $p =~ s/.*<main>//s; $p =~ s/<[^>]+>/ /g; $p =~ s/\s+/ /g; return $p }
sub token { my ( $p, $name ) = @_; $name ||= 'cv_token'; my ($t) = $p =~ /<input[^>]*name="$name" value="([0-9a-f]{32})"/; return $t }

# what must never be found in a file: bytes from the middle of each key
my @NEEDLE;
sub remember_key
{
    my ( $what, $der ) = @_;
    return unless defined $der && length $der > 40;
    push @NEEDLE, [ $what, substr( $der, int( length($der) / 2 ), 14 ) ];
    return;
}
remember_key( 'the test key', der_of($KEY) );

# The state of the three directories, as a list of complaints ('' = in order).
sub state_of_disk
{
    my @bad;
    for my $dir (qw(tmp cache crl))
    {
        opendir my $h, "$d/$dir" or do { push @bad, "$dir unreadable"; next };
        for my $f ( sort grep { !/^\.\.?$/ } readdir $h )
        {
            push @bad, "$dir/$f is not a bundle" if $dir eq 'tmp' && $f !~ /^cvb_[0-9a-f]{64}\.dat$/;
            next unless -f "$d/$dir/$f";
            my $raw = slurp("$dir/$f");
            push @bad, "$dir/$f holds a key marker" if $raw =~ /PRIVATE KEY|PuTTY-User-Key-File|Private-Lines/;
            for my $n (@NEEDLE) { push @bad, "$dir/$f holds bytes of $n->[0]" if index( $raw, $n->[1] ) >= 0; }
        }
        closedir $h;
    }
    return join '; ', @bad;
}
sub clean_after { my $what = shift; return is( state_of_disk(), '', "$what: nothing readable is left on the server" ) }

my $ALLOW = [ p_allowconv => 1 ];

#--- 1. a certificate pasted with its key -----------------------------------------------------
my $page = run( 'POST', [ [ p_query => 1 ], [ p_cert => $KEY . $CRT ], $ALLOW ] );
my $tok  = token($page);
ok( defined $tok, 'certificate with its key: the conversion panel' );
clean_after('certificate with its key');
SKIP: {
    skip 'no conversion panel', 28 unless defined $tok;
    my %extra = ( key_enc => [ out_keypass => 'output-pw1' ], key_der_enc => [ out_derpass => 'output-pw1' ],
                  pfx => [ out_pfxpass => 'output-pw1' ], jks => [ out_jkspass => 'output-pw1' ] );
    my %want  = ( cert => qr/\A-----BEGIN CERTIFICATE-----/, key_trad => qr/\A-----BEGIN RSA PRIVATE KEY-----/,
                  key_pkcs8 => qr/\A-----BEGIN PRIVATE KEY-----/, key_enc => qr/\A-----BEGIN ENCRYPTED PRIVATE KEY-----/,
                  bundle => qr/PRIVATE KEY-----.*BEGIN CERTIFICATE/s, key_der_trad => qr/\A\x30\x82/, key_der_pkcs8 => qr/\A\x30\x82/,
                  key_der_enc => qr/\A\x30\x82/, pfx => qr/\A\x30\x82/, jks => qr/\A(?:\xFE\xED\xFE\xED|\xCE\xCE\xCE\xCE)/ );
    my %got;
    for my $act (qw(cert key_trad key_pkcs8 key_enc bundle key_der_trad key_der_pkcs8 key_der_enc pfx jks))
    {
        my ( $body, $head ) = run( 'POST', [ [ dl => $act ], [ cv_token => $tok ], $ALLOW, ( $extra{$act} ? $extra{$act} : () ) ] );
        ok( $head =~ /attachment/i && $body =~ $want{$act}, "download $act: delivered" ) or diag( substr( text($body), 0, 300 ) );
        clean_after("download $act");
        $got{$act} = $body;
    }
    # a download that needs a password and gets none
    my $np = run( 'POST', [ [ dl => 'key_enc' ], [ cv_token => $tok ], $ALLOW, [ out_keypass => '' ] ] );
    unlike( $np, qr/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'encrypted key without an output password: no key is sent' );
    clean_after('encrypted key without an output password');

    # OpenSSL does not answer in time: the key was already written to a file for it
    my $to = slow( 'POST', [ [ dl => 'key_enc' ], [ cv_token => $tok ], $ALLOW, [ out_keypass => 'output-pw1' ] ] );
    like( text($to), qr/Conversion failed: OpenSSL timed out after 5 s and was stopped/, 'encrypted key download, openssl hangs: the page says "timed out"' )
        or diag( substr( text($to), 0, 400 ) );
    clean_after('encrypted key download, openssl hangs');

    # the keystore the tool just wrote, read back
    SKIP: {
        skip 'no keystore was written', 4 unless defined $got{jks} && length $got{jks} > 100;
        my $ks = run( 'POST', [ [ p_jksbtn => 1 ], [ p_jks => $got{jks}, 'store.jks' ], [ p_jks_storepass => 'output-pw1' ], [ p_jks_keypass => 'output-pw1' ], $ALLOW ] );
        ok( defined token($ks), 'keystore with the right password: its key is offered' ) or diag( substr( text($ks), 0, 300 ) );
        clean_after('keystore with the right password');
        $ks = run( 'POST', [ [ p_jksbtn => 1 ], [ p_jks => $got{jks}, 'store.jks' ], [ p_jks_storepass => 'wrong-pass' ], [ p_jks_keypass => 'wrong-pass' ], $ALLOW ] );
        ok( !defined token($ks), 'keystore with a wrong password: no key' );
        clean_after('keystore with a wrong password');
    }
}

#--- 2. a key with a password ------------------------------------------------------------------
{
    my $p = run( 'POST', [ [ p_query => 1 ], [ p_cert => slurp('enc.pem') . $CRT ], [ p_pass => 'secret12' ], $ALLOW ] );
    ok( defined token($p), 'encrypted key, right password: the conversion panel' );
    clean_after('encrypted key, right password');
    $p = run( 'POST', [ [ p_query => 1 ], [ p_cert => slurp('enc.pem') . $CRT ], [ p_pass => 'wrong-pass' ], $ALLOW ] );
    ok( !defined token($p), 'encrypted key, wrong password: no panel' );
    clean_after('encrypted key, wrong password');
    $p = run( 'POST', [ [ p_query => 1 ], [ p_cert => slurp('cost.pem') . $CRT ], [ p_pass => 'secret12' ], $ALLOW ] );
    like( text($p), qr/asks for 2,097,153 key-derivation iterations; more than 2,000,000 are refused/, 'encrypted key above the cost limit: refused' );
    clean_after('encrypted key above the cost limit');
}

#--- 3. PKCS#12 ----------------------------------------------------------------------------------
{
    my @f = ( [ p_pfxbtn => 1 ], $ALLOW );
    my $p = run( 'POST', [ @f, [ p_pfx => slurp('a.p12'), 'a.p12' ], [ p_pfx_pass => 'secret12' ] ] );
    ok( defined token($p), 'PKCS#12, right password: the conversion panel' );
    clean_after('PKCS#12, right password');
    $p = run( 'POST', [ @f, [ p_pfx => slurp('a.p12'), 'a.p12' ], [ p_pfx_pass => 'wrong-pass' ] ] );
    like( text($p), qr/Could not extract any content/, 'PKCS#12, wrong password: nothing extracted' );
    clean_after('PKCS#12, wrong password');
    $p = run( 'POST', [ @f, [ p_pfx => slurp('cost.p12'), 'cost.p12' ], [ p_pfx_pass => 'secret12' ] ] );
    like( text($p), qr/This PKCS#12 asks for 2,097,153 key-derivation iterations; more than 2,000,000 are refused/, 'PKCS#12 above the cost limit: refused' );
    clean_after('PKCS#12 above the cost limit');
}

#--- 4. the CSR generator --------------------------------------------------------------------------
{
    my @f = ( [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_o => 'Acme Test' ], [ p_csr_c => 'DE' ], $ALLOW );
    my $p = run( 'POST', [ @f, [ p_csr_keymode => 'new' ], [ p_csr_alg => 'EC' ], [ p_csr_curve => 'P-256' ] ] );
    my $t = token($p);
    ok( defined $t && $p =~ /BEGIN CERTIFICATE REQUEST/, 'CSR with a new key: request and key panel' );
    clean_after('CSR with a new key');
    SKIP: {
        skip 'no CSR key panel', 2 unless defined $t;
        my $k = run( 'POST', [ [ dl => 'key_pkcs8' ], [ cv_token => $t ], $ALLOW ] );
        like( $k, qr/\A-----BEGIN PRIVATE KEY-----/, 'its key downloads' );
        remember_key( 'the key of the CSR', der_of($k) );
        clean_after('download of the new CSR key');
    }
    # RSA: genrsa of OpenSSL 3 writes PKCS#8, the page offers the traditional form
    $p = run( 'POST', [ @f, [ p_csr_keymode => 'new' ], [ p_csr_alg => 'RSA' ], [ p_csr_bits => 2048 ] ] );
    $t = token($p);
    SKIP: {
        skip 'no CSR key panel', 4 unless defined $t;
        like( $p, qr/value="key_trad"/, 'CSR with a new RSA key: the traditional form is offered' );
        my $k = run( 'POST', [ [ dl => 'key_trad' ], [ cv_token => $t ], $ALLOW ] );
        like( $k, qr/\A-----BEGIN RSA PRIVATE KEY-----/, '... and is delivered in this form' );
        my $k8 = run( 'POST', [ [ dl => 'key_pkcs8' ], [ cv_token => $t ], $ALLOW ] );
        like( $k8, qr/\A-----BEGIN PRIVATE KEY-----/, '... the PKCS#8 form too' );
        is( eval { Crypt::PK::RSA->new( \$k )->export_key_der('public') } // 'a', eval { Crypt::PK::RSA->new( \$k8 )->export_key_der('public') } // 'b',
            '... both are the same key' );
        remember_key( 'the RSA key of the CSR', der_of($k) );
        remember_key( 'the RSA key of the CSR, PKCS#8', der_of($k8) );
        clean_after('download of the new RSA key');
    }
    $p = run( 'POST', [ @f, [ p_csr_keymode => 'existing' ], [ p_csr_key => slurp('enc.pem') ], [ p_csr_keypass => 'secret12' ] ] );
    like( $p, qr/BEGIN CERTIFICATE REQUEST/, 'CSR with an existing encrypted key, right password: request' );
    clean_after('CSR with an existing key, right password');
    $p = run( 'POST', [ @f, [ p_csr_keymode => 'existing' ], [ p_csr_key => slurp('enc.pem') ], [ p_csr_keypass => 'wrong-pass' ] ] );
    unlike( $p, qr/BEGIN CERTIFICATE REQUEST/, 'CSR with an existing key, wrong password: no request' );
    clean_after('CSR with an existing key, wrong password');
    $p = run( 'POST', [ @f, [ p_csr_keymode => 'existing' ], [ p_csr_key => slurp('cost.pem') ], [ p_csr_keypass => 'secret12' ] ] );
    like( text($p), qr/asks for 2,097,153 key-derivation iterations; more than 2,000,000 are refused/, 'CSR with a key above the cost limit: refused' );
    clean_after('CSR with a key above the cost limit');
    $p = slow( 'POST', [ @f, [ p_csr_keymode => 'existing' ], [ p_csr_key => $KEY ] ] );
    like( text($p), qr/OpenSSL timed out after 5 s and was stopped/, 'CSR with an existing key, openssl hangs: the page says "timed out"' );
    clean_after('CSR with an existing key, openssl hangs');
}

#--- 5. the SSH key tools ----------------------------------------------------------------------------
{
    my $p = run( 'POST', [ [ p_sshkey_gen => 1 ], [ p_ssh_type => 'eddsa' ], [ p_ssh_eddsa => 'ed25519' ], [ p_ssh_comment => 'user@acme' ],
                           [ p_ssh_pass => 'ssh-pass-1' ], [ p_ssh_ppkver => 2 ], $ALLOW ] );
    my $t = token($p);
    ok( defined $t, 'SSH key generated: the result panel' );
    clean_after('SSH key generated');
    SKIP: {
        skip 'no SSH result panel', 12 unless defined $t;
        my $ppk  = run( 'POST', [ [ dl => 'ssh_ppk' ],  [ cv_token => $t ], $ALLOW ] );
        like( $ppk, qr/\APuTTY-User-Key-File-2: ssh-ed25519\r?\nEncryption: aes256-cbc/, 'its PuTTY file downloads, with the passphrase' );
        clean_after('download of the PuTTY file');

        my $c = run( 'POST', [ [ p_sshkey_conv => 1 ], [ p_sshkey_text => $ppk ], [ p_sshkey_inpass => 'ssh-pass-1' ], [ p_ssh_pass2 => '' ], [ p_ssh_ppkver2 => 2 ], $ALLOW ] );
        my $ct = token($c);
        ok( defined $ct, 'Convert, right passphrase: the result panel' ) or diag( substr( text($c), 0, 300 ) );
        clean_after('Convert, right passphrase');
        my $plain = defined $ct ? run( 'POST', [ [ dl => 'ssh_priv' ], [ cv_token => $ct ], $ALLOW ] ) : '';
        like( $plain, qr/\A-----BEGIN OPENSSH PRIVATE KEY-----/, 'the converted key downloads, now without a passphrase' );
        remember_key( 'the SSH key', der_of($plain) );
        clean_after('download of the converted key');
        $c = run( 'POST', [ [ p_sshkey_conv => 1 ], [ p_sshkey_text => $ppk ], [ p_sshkey_inpass => 'wrong-pass' ], [ p_ssh_pass2 => '' ], [ p_ssh_ppkver2 => 2 ], $ALLOW ] );
        ok( !defined token($c), 'Convert, wrong passphrase: no result' );
        clean_after('Convert, wrong passphrase');
        my $dk = run( 'POST', [ [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $ppk ], [ p_sshkey_dpass => 'ssh-pass-1' ] ] );
        ok( defined token( $dk, 'cv_from' ), 'Decode key, right passphrase: the key waits for Convert' );
        clean_after('Decode key, right passphrase');
        $dk = run( 'POST', [ [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $ppk ], [ p_sshkey_dpass => 'wrong-pass' ] ] );
        ok( !defined token( $dk, 'cv_from' ), 'Decode key, wrong passphrase: nothing waits' );
        clean_after('Decode key, wrong passphrase');
    }
}

#--- 6. the checks above can fail --------------------------------------------------------------------
{
    put( 'tmp/cvx123456.in', $KEY );
    like( state_of_disk(), qr/\Atmp\/cvx123456\.in is not a bundle; tmp\/cvx123456\.in holds a key marker\z/,
          'a PEM key file placed in the temp directory is found: by its name and by its marker' );
    put( 'tmp/cvx123456.in', der_of($KEY) );
    like( state_of_disk(), qr/\Atmp\/cvx123456\.in is not a bundle; tmp\/cvx123456\.in holds bytes of the test key\z/,
          'the same key in binary form: by its name and by its bytes' );
    unlink "$d/tmp/cvx123456.in";
    put( 'cache/x.pem', "prefix " . der_of($KEY) );
    like( state_of_disk(), qr/cache\/x\.pem holds bytes of the test key/, 'key bytes in the CA cache are found too' );
    unlink "$d/cache/x.pem";
    is( state_of_disk(), '', 'and without them the directories are in order again' );
    is( scalar @NEEDLE, 5, 'the keys the tool made itself (CSR, SSH) were checked for as well as the test key' );
    opendir my $h, "$d/tmp" or die $!;
    my $n = grep { /^cvb_/ } readdir $h;
    cmp_ok( $n, '>=', 5, "the bundles of the pages above are still there ($n), so the check looked at real ones" );
}

done_testing;
