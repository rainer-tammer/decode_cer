#!/usr/bin/env perl
#
# t/124-keystore-page.t - the Java KeyStore pages, through the tool, without
# Java.
#
# Up to 1.4.8 a keystore was read and built by Java's keytool unless the
# built-in reader was chosen. The tool does all of it itself now. This test
# posts keystores to the tool as a browser would and checks what the pages say:
#   - a keystore is listed and its key shown, with no engine to choose;
#   - L1: a JCEKS that also holds a secret key is listed, the secret key named
#     and left alone;
#   - an alias with blanks, an umlaut or a leading dash can be extracted (the
#     old rule against such aliases protected keytool's command line);
#   - a key above the cost limit gets the full explanation, not "wrong
#     password";
#   - "Build keystore" writes a JKS and a JCEKS the reader opens again, applies
#     Java's password rules, and K9: an EC key is downloaded with the named
#     curve.
# The keystores are built with the tool's own writer; t/98-jks.t and
# t/18-jks-import.t check that writer and reader against keystores the real
# keytool wrote (t/data/jks). No Java is started here or there.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed'
    unless -f $script && eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::ECC;
                                require Crypt::Digest::SHA1; require Crypt::Digest::MD5; require Crypt::Mode::CBC;
                                require Crypt::PRNG; require MIME::Base64; require Time::HiRes; 1 };
my $OPENSSL = find_openssl();
plan skip_all => 'openssl not found (it issues the test certificates)' unless $OPENSSL;

main::load_decls( main::exec_decls() );
main::load_decls( main::kdf_decls() );
our ( $HAVE_PK, $JKS_OID_JKS, $JKS_OID_JCEKS, $JKS_OID_RSA, $JKS_OID_EC, $JKS_OID_DSA, $JKS_MAC_SALT );
$HAVE_PK       = 1;
$JKS_OID_JKS   = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x11,1,1 );
$JKS_OID_JCEKS = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x13,1 );
$JKS_OID_RSA   = pack( 'C*', 0x2A,0x86,0x48,0x86,0xF7,0x0D,1,1,1 );
$JKS_OID_EC    = pack( 'C*', 0x2A,0x86,0x48,0xCE,0x3D,2,1 );
$JKS_OID_DSA   = pack( 'C*', 0x2A,0x86,0x48,0xCE,0x38,4,1 );
$JKS_MAC_SALT  = 'Mighty Aphrodite';
main::load_decls( main::jks_decls() );

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp);
{ open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/none\n"; close $c; }
sub slurp { open my $f, '<:raw', $_[0] or die "$_[0]: $!"; local $/; my $t = <$f>; return $t }
sub der_of { my $pem = shift; $pem =~ s/-----[^-]+-----//g; return MIME::Base64::decode_base64($pem); }

# a key pair with a self-signed certificate per name: ( key PEM, certificate PEM, CryptX key )
my %ID;
for my $spec ( [ rsa1 => 'RSA' ], [ rsa2 => 'RSA' ], [ ec1 => 'EC' ] )
{
    my ( $n, $alg ) = @$spec;
    my $pk = $alg eq 'RSA' ? Crypt::PK::RSA->new : Crypt::PK::ECC->new;
    $alg eq 'RSA' ? $pk->generate_key( 256, 65537 ) : $pk->generate_key('secp256r1');
    { open my $w, '>', "$d/$n.key" or die $!; print $w $pk->export_key_pem( $alg eq 'RSA' ? 'private' : 'private_short' ); close $w; }
    my $o = `"$OPENSSL" req -x509 -new -key "$d/$n.key" -subj /CN=$n.acme.com -days 30 -out "$d/$n.crt" 2>&1`;
    plan skip_all => "openssl could not issue a test certificate: $o" if $? != 0 || !-s "$d/$n.crt";
    $ID{$n} = { key => slurp("$d/$n.key"), crt => slurp("$d/$n.crt"), pk => $pk };
}
sub entry { my ( $alias, $n ) = @_; return { kind => 'key', alias => $alias, pkcs8 => _jks_pkcs8( $ID{$n}{pk} ), chain => [ der_of( $ID{$n}{crt} ) ] } }

# POST a multipart form: each part is [ name, value ] or [ name, content, file name ]
sub post
{
    my $B = 'ksTestBoundary9';
    my $body = join '', map {
        "--$B\r\nContent-Disposition: form-data; name=\"$_->[0]\""
      . ( defined $_->[2] ? "; filename=\"$_->[2]\"\r\nContent-Type: application/octet-stream" : '' )
      . "\r\n\r\n$_->[1]\r\n" } @_;
    $body .= "--$B--\r\n";
    open my $bf, '>:raw', "$d/req.body" or die; print $bf $body; close $bf;
    local %ENV = ( %ENV,
        REQUEST_METHOD => 'POST', CONTENT_TYPE => "multipart/form-data; boundary=$B", CONTENT_LENGTH => length $body,
        GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
        SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
        HTTPS => 'on', DECODE_CER_CFG => "$d/t.cfg" );
    delete $ENV{DECODE_CER_BASE_CFG};
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $out = main::tool_out( qq{$^X $inc \Q$script\E < \Q$d\E/req.body}, $d );
    my ( $head, $rest ) = split /\r?\n\r?\n/, $out, 2;
    return wantarray ? ( $rest, $head ) : $rest;
}
sub ks { my ( $file, $bytes, @more ) = @_; return post( [ p_jksbtn => 1 ], [ p_jks => $bytes, $file ], @more ) }

#--- 1. one key: listed, shown, no engine to choose ------------------------------------
{
    my $blob = _jks_build( 'JKS', [ entry( 'server', 'rsa1' ) ], 'storepw1', 'keypw111' );
    my $h = ks( 'one.jks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'keypw111' ], [ p_allowconv => 1 ] );
    like( $h, qr{<th>Store type</th><td>.*?JKS}s, 'a JKS is read: store type' );
    like( $h, qr{<th>Private keys</th><td>.*?1<}s, '... one private key' );
    like( $h, qr{<p class="jks-slot">Alias <code>server</code> &mdash; private-key entry</p>}, '... its alias and kind' );
    like( $h, qr{rsa1\.acme\.com}, '... its certificate is decoded' );
    like( $h, qr{name="cv_token" value="[0-9a-f]{16,}"}, '... and the key is offered for conversion' );
    unlike( $h, qr/p_jks_perl|Do not use Java|keytool/i, 'no engine tick and no word about keytool on the page' );
    unlike( $h, qr{<th>Secret keys</th>}, 'no "Secret keys" row for a store that has none' );
    $h = ks( 'one.jks', $blob, [ p_jks_storepass => 'wrongpw1' ] );
    like( $h, qr{<div class="cert-error">wrong store password \(keystore integrity check failed\)</div>}, 'a wrong store password is named' );
    $h = ks( 'one.jks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'nope1234' ] );
    like( $h, qr{<div class="conv-caution">Alias &\#39;server&\#39;: Wrong key password for this alias\.</div>}, 'a wrong key password is named, the store is still listed' )
        and like( $h, qr{rsa1\.acme\.com}, '... with its certificate' );
    is( join( ' ', glob("$d/tmp/*.ks $d/tmp/cvjks*") ), '', 'no keystore was written to the temporary directory' );
}

#--- 1b. reading has no minimum password length ---------------------------------------------
{
    my $blob = _jks_build( 'JKS', [ entry( 'server', 'rsa1' ) ], 'abc', 'abc' );
    my $h = ks( 'short.jks', $blob, [ p_jks_storepass => 'abc' ], [ p_allowconv => 1 ] );
    like( $h, qr{<th>Private keys</th><td>.*?1<}s, 'a keystore with a 3-character password is read (the 6-character rule is for new keystores only)' );
    like( $h, qr{name="cv_token" value="[0-9a-f]{16,}"}, '... and its key is extracted' );
}

#--- 2. two keys, an alias no command line would take -------------------------------------
{
    my $odd  = "-J my key \xC3\xA4";
    my $blob = _jks_build( 'JKS', [ entry( 'plain', 'rsa1' ), entry( $odd, 'rsa2' ) ], 'storepw1', 'keypw111' );
    my $h = ks( 'two.jks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'keypw111' ] );
    like( $h, qr{<div class="conv-caution">This keystore holds 2 private keys \(plain, -J my key \xC3\xA4\)\. Each key has its own key password, so enter one of these},
          'two keys and no alias: the page asks for one of the two' );
    $h = ks( 'two.jks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'keypw111' ], [ p_jks_alias => $odd ], [ p_allowconv => 1 ] );
    unlike( $h, qr/cannot be safely passed|not supported for extraction/, 'an alias with a leading dash, blanks and an umlaut is not refused' );
    like( $h, qr{name="cv_token" value="[0-9a-f]{16,}"}, '... its key is extracted' );
    like( $h, qr{<p class="jks-slot">Alias <code>-J my key \xC3\xA4</code>}, '... and the alias is printed as text' );
    $h = ks( 'two.jks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_alias => '<b>none</b>' ] );
    like( $h, qr{Alias &\#39;&lt;b&gt;none&lt;/b&gt;&\#39; is not a private-key entry\. Private-key aliases: plain, }, 'an alias that is not in the store: named, and escaped' );
}

#--- 3. L1: a JCEKS with a secret key ---------------------------------------------------------
{
    my $blob = _jks_build( 'JCEKS', [ entry( 'server', 'ec1' ) ], 'storepw1', 'keypw111' );
    # put a secret-key entry in front of the key: entry type 3, alias, date, one serialised object
    # (the smallest there is: an object of a class without fields)
    my $obj  = "\xAC\xED\x00\x05\x73\x72" . pack( 'n', 6 ) . 'Sealed' . ( "\x01" x 8 ) . "\x02\x00\x00\x78\x70";
    my $sec  = pack( 'N', 3 ) . pack( 'n', 6 ) . 'aeskey' . ( "\0" x 8 ) . $obj;
    my $body = substr( $blob, 0, 8 ) . pack( 'N', 2 ) . $sec . substr( $blob, 12, length($blob) - 32 );
    $blob    = $body . Crypt::Digest::SHA1::sha1( _jks_pw16('storepw1') . $JKS_MAC_SALT . $body );
    my $h = ks( 'vault.jceks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'keypw111' ], [ p_allowconv => 1 ] );
    unlike( $h, qr/unknown keystore entry type/, 'a JCEKS with a secret key is read (it could not be read at all before)' );
    like( $h, qr{<th>Entries</th><td>.*?2<}s, '... two entries' );
    like( $h, qr{<th>Secret keys</th><td>.*?1<}s, '... one of them a secret key' );
    like( $h, qr{<p class="jks-slot">Alias <code>aeskey</code> &mdash; secret-key entry</p>\n<p class="rev-detail">A symmetric key, sealed with its key password\. It is listed only: the tool does not open, show or convert secret keys\.</p>},
          '... named, with the note that it is left alone' );
    like( $h, qr{ec1\.acme\.com}, '... the certificate behind it is decoded' );
    like( $h, qr{name="cv_token" value="[0-9a-f]{16,}"}, '... and the private key behind it is extracted' );
}

#--- 4. a JCEKS key above the cost limit --------------------------------------------------------
{
    my $blob = _jks_build( 'JCEKS', [ entry( 'server', 'rsa1' ) ], 'storepw1', 'keypw111' );
    is( scalar( $blob =~ s/\x02\x03\x03\x0D\x40/\x02\x03\x7F\xFF\xFF/ ), 1, 'fixture: 200,000 iterations raised to 8,388,607' );
    substr( $blob, -20 ) = Crypt::Digest::SHA1::sha1( _jks_pw16('storepw1') . $JKS_MAC_SALT . substr( $blob, 0, -20 ) );
    my $t = Time::HiRes::time();
    my $h = ks( 'slow.jceks', $blob, [ p_jks_storepass => 'storepw1' ], [ p_jks_keypass => 'keypw111' ] );
    my $took = Time::HiRes::time() - $t;
    like( $h, qr{<div class="conv-caution"><strong>The key of alias &quot;server&quot; was not opened\.</strong> This keystore asks for 8,388,607 key-derivation iterations; more than 5,000,000 are refused\.\n<ul class="kdf-help">},
          'a key above the cost limit: the refusal with its explanation, not "wrong password"' );
    like( $h, qr{<li><strong>What happened:</strong> The key password was not tried and the file was not changed\.</li>}, '... what happened' );
    like( $h, qr{<li><strong>What the number means:</strong> A JCEKS keystore states how often the key password is hashed[^<]*Java writes 200,000 and accepts a setting of up to 5,000,000\.}, '... what the number means' );
    like( $h, qr{<li><strong>What you can do:</strong> Create the keystore again with keytool on your own computer and submit the new file\.</li>}, '... and what to do' );
    like( $h, qr{rsa1\.acme\.com}, '... the certificate is listed all the same' );
    cmp_ok( $took, '<', 20, sprintf( '... at once (%.1f s)', $took ) );
}

#--- 5. "Build keystore" and the key downloads ----------------------------------------------------
{
    my $h = post( [ p_query => 1 ], [ p_cert => $ID{ec1}{key} . $ID{ec1}{crt} ], [ p_allowconv => 1 ] );
    my ($tok) = $h =~ /name="cv_token" value="([0-9a-f]+)"/;
    ok( $tok, 'a pasted EC key with its certificate is offered for conversion' ) or diag( substr( $h, 0, 400 ) );
    SKIP: {
        skip 'no conversion token', 14 unless $tok;
        like( $h, qr{name="out_jksfmt"}, 'the panel offers "Build keystore"' );
        unlike( $h, qr/p_jks_perl|Do not use Java/, '... without an engine tick' );
        my @base = ( [ p_allowconv => 1 ], [ cv_token => $tok ] );
        for my $fmt (qw/JKS JCEKS/)
        {
            my ( $body, $head ) = post( @base, [ dl => 'jks' ], [ out_jkspass => 'secret12' ], [ out_jksalias => 'ec key' ], [ out_jksfmt => $fmt ] );
            my $st = eval { _jks_parse( $body, 'secret12', 'secret12' ) };
            ok( $st && $st->{mac_ok} && $st->{type} eq $fmt, "Build keystore ($fmt): a $fmt is downloaded and opens with the password" )
                or diag( substr( $body, 0, 300 ) );
            like( $head, qr/attachment; filename="[^"]+\.\L$fmt\E"/, '... under a fitting file name' );
            my ($ke) = grep { $_->{kind} eq 'key' } @{ $st ? $st->{entries} : [] };
            my $pk = Crypt::PK::ECC->new;
            ok( $ke && eval { $pk->import_key( \$ke->{pkcs8} ); 1 } && $pk->key2hash->{k} eq $ID{ec1}{pk}->key2hash->{k}, '... it holds the key' );
            is( $ke && $ke->{alias}, 'ec_key', '... under the alias, made safe for any reader' );
        }
        my $r = post( @base, [ dl => 'jks' ], [ out_jkspass => 'short' ], [ out_jksfmt => 'JKS' ] );
        like( $r, qr{Conversion failed: A new keystore needs a password of at least 6 characters \(the minimum of Java&\#39;s keytool for a new keystore\)\.}, 'a password of 5 characters for a NEW keystore: refused by the server as well' );
        $r = post( @base, [ dl => 'jks' ], [ out_jkspass => "geheim\xC3\xA4\xC3\xB6" ], [ out_jksfmt => 'JCEKS' ] );
        like( $r, qr{Conversion failed: A JCEKS keystore takes only printable ASCII characters in the password of a key; Java refuses any other\. Choose the JKS format or another password\.},
              'JCEKS with a non-ASCII password: refused with the reason and the way out' );
        $r = post( @base, [ dl => 'jks' ], [ out_jkspass => "geheim\xC3\xA4\xC3\xB6" ], [ out_jksfmt => 'JKS' ] );
        ok( eval { _jks_parse( $r, "geheim\xC3\xA4\xC3\xB6", "geheim\xC3\xA4\xC3\xB6" )->{mac_ok} }, 'JKS with the same password: built, and it opens with it' );

        # K9: every form of the EC key names its curve
        my $PRIME_FIELD = pack 'H*', '2a8648ce3d0101';
        my $P256        = pack 'H*', '2a8648ce3d030107';
        for my $act (qw/key_trad key_pkcs8 key_der_trad key_der_pkcs8/)
        {
            my $body = post( @base, [ dl => $act ] );
            my $der  = $act =~ /der/ ? $body : der_of($body);
            ok( index( $der, $P256 ) > 0 && index( $der, $PRIME_FIELD ) < 0, "download $act: the EC key names its curve, no explicit parameters" );
        }
    }
}

done_testing();
