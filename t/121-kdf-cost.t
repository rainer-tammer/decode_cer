#!/usr/bin/env perl
#
# t/121-kdf-cost.t - S2b: a key file cannot make the tool derive a key at any
# cost the file names.
#
# A password-protected key states how much work turns the password into the
# key: an iteration count (PBKDF2, PBES1, PKCS#12, JCEKS), or memory and passes
# (scrypt, Argon2). These numbers stand in the clear, and the file decides, so
# a 2 kB upload could ask for 2^31 iterations and keep a worker busy for the
# best part of an hour. Now the numbers are read first (_kdf_costs,
# _p12_mac_iterations, _ppk_cost_problem) and a file above the limits is
# refused, with a message that names the value and the limit, before any key
# is derived: in the key decoder, the key loaders, the PKCS#12 reader, the
# PuTTY reader and the JCEKS reader.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Time::HiRes ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

# esc() of the tool uses CGI::escapeHTML
BEGIN { eval { require CGI; 1 } or plan skip_all => 'CGI.pm not installed' }
main::load_decls( main::kdf_decls(), 'sub _kdf_refusal_html', 'sub _kdf_or_esc', 'sub esc' );
our ( $KDF_MAX_ITER, $KDF_MAX_SCRYPT_N, $JKS_MAX_ITER, $PPK_MAX_MEM, $PPK_MAX_PASSES, $PPK_MAX_PAR, $PPK_MAX_WORK );
my $src = main::tool_src();

#--- a small DER / BER writer for the crafted files ----------------------------------
sub len  { my $n = shift; return $n < 128 ? chr($n) : do { my $b = ''; while ($n) { $b = chr( $n & 255 ) . $b; $n >>= 8 } chr( 0x80 | length $b ) . $b } }
sub TLV  { my ( $tag, $c ) = @_; return chr($tag) . len( length $c ) . $c }
sub SEQ  { return TLV( 0x30, join '', @_ ) }
sub OCT  { return TLV( 0x04, shift ) }
sub OID  { return TLV( 0x06, shift ) }
sub INT { my $n = shift; my $b = ''; do { $b = chr( $n & 255 ) . $b; $n = int( $n / 256 ) } while ($n); $b = "\0$b" if ord($b) & 0x80; return TLV( 0x02, $b ) }
my $PBES2  = "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0d";
my $PBKDF2 = "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0c";
my $SCRYPT = "\x2b\x06\x01\x04\x01\xda\x47\x04\x0b";
my $HSHA256 = "\x2a\x86\x48\x86\xf7\x0d\x02\x09";
my $AES256 = "\x60\x86\x48\x01\x65\x03\x04\x01\x2a";
my $P12_3DES = "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03";
my $SALT = 'saltsalt';
# an EncryptedPrivateKeyInfo (PBES2) around the given key-derivation part
sub epki  { my $kdf = shift; return SEQ( SEQ( OID($PBES2), SEQ( $kdf, SEQ( OID($AES256), OCT( 'i' x 16 ) ) ) ), OCT( 'c' x 1232 ) ) }
sub pbkdf2 { my $iter = shift; return SEQ( OID($PBKDF2), SEQ( OCT($SALT), $iter, SEQ( OID($HSHA256), "\x05\x00" ) ) ) }
sub pem   { my ( $label, $der ) = @_; return "-----BEGIN $label-----\n" . MIME::Base64::encode_base64($der) . "-----END $label-----\n" }

#--- 1. the limits ---------------------------------------------------------------------
is( $KDF_MAX_ITER,     2_000_000,  'limit: 2,000,000 iterations for PBKDF2, PBES1 and PKCS#12' );
is( $KDF_MAX_SCRYPT_N, 1_048_576,  'limit: scrypt N = 2^20' );
is( $JKS_MAX_ITER,     5_000_000,  'limit: 5,000,000 iterations for a JCEKS key' );
is( "$PPK_MAX_MEM $PPK_MAX_PASSES $PPK_MAX_PAR $PPK_MAX_WORK", '262144 256 16 8388608',
    'limits for a PuTTY v3 key: 256 MiB, 256 passes, 16 threads, 8 GiB in all' );

#--- 2. reading the numbers: crafted structures --------------------------------------------
is_deeply( [ _kdf_costs( \epki( pbkdf2( INT(5000) ) ) ) ], [ [ 'iter', 5000 ] ], 'PBKDF2 iteration count is read' );
is_deeply( [ _kdf_costs( \epki( pbkdf2( INT(2147483647) ) ) ) ], [ [ 'iter', 2147483647 ] ], '... also 2^31 - 1' );
is_deeply( [ _kdf_costs( \epki( pbkdf2( TLV( 0x02, "\x01" . ( "\0" x 8 ) ) ) ) ) ], [ [ 'iter', 2**53 ] ],
           '... and a count of more than 48 bits comes back as "above every limit"' );
is_deeply( [ _kdf_costs( \SEQ( SEQ( OID($P12_3DES), SEQ( OCT($SALT), INT(2048) ) ), OCT('x') ) ) ], [ [ 'iter', 2048 ] ],
           'PKCS#12 / PBES1 scheme: ( salt, count ) is read' );
is_deeply( [ _kdf_costs( \epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(16384), INT(8), INT(1) ) ) ) ) ],
           [ [ 'scrypt', 16384, 8, 1 ] ], 'scrypt: N, r and p are read' );
# BER forms that the readers of the file accept as well
is_deeply( [ _kdf_costs( \epki( SEQ( OID($PBKDF2), "\x30\x80" . OCT($SALT) . INT(777) . "\0\0" ) ) ) ], [ [ 'iter', 777 ] ],
           'BER: parameters of indefinite length' );
is_deeply( [ _kdf_costs( \epki( SEQ( OID($PBKDF2), SEQ( "\x04\x81\x08$SALT", "\x02\x82\x00\x02\x03\x09" ) ) ) ) ], [ [ 'iter', 777 ] ],
           'BER: lengths in a longer form than necessary' );
is_deeply( [ _kdf_costs( \epki( SEQ( OID($PBKDF2), SEQ( "\x24\x80" . OCT('salt') . OCT('salt') . "\0\0", INT(777) ) ) ) ) ], [ [ 'iter', 777 ] ],
           'BER: a salt in pieces (constructed, indefinite length)' );
is_deeply( [ _kdf_costs( \SEQ( "\x06\x81\x09$PBKDF2", SEQ( OCT($SALT), INT(777) ) ) ) ], [ [ 'iter', 777 ] ],
           'BER: the OID itself with a longer length form' );
is_deeply( [ _kdf_costs( \SEQ( OCT( epki( pbkdf2( INT(4096) ) ) ), OCT( epki( pbkdf2( INT(8192) ) ) ) ) ) ],
           [ [ 'iter', 4096 ], [ 'iter', 8192 ] ], 'every occurrence is read, also inside another element' );
# nothing to read
is_deeply( [ _kdf_costs( \SEQ( OID($PBKDF2), "\x05\x00" ) ) ], [], 'the OID without parameters: nothing is read' );
is_deeply( [ _kdf_costs( \SEQ( OID($PBKDF2), SEQ( OCT($SALT), OCT('not a number') ) ) ) ], [], 'parameters without a count: nothing is read' );
is_deeply( [ _kdf_costs( \( OID($PBKDF2) ) ) ], [], 'the OID at the very end: nothing is read' );
is_deeply( [ _kdf_costs( \( 'x' x 4096 ) ) ], [], 'other data: nothing is read' );
is_deeply( [ _kdf_costs( \( OID($PBKDF2) . "\x30\x84\xff\xff\xff\xff" ) ) ], [], 'a length beyond the end of the data: nothing is read, nothing breaks' );
{
    my $deep = ( "\x30\x80" x 5000 ) . ( "\0\0" x 5000 );
    is( _ber_end( \$deep, 0 ), undef, 'nesting deeper than 32 levels is not followed' );
}

#--- 3. the verdict ----------------------------------------------------------------------------
is( _kdf_cost_problem( epki( pbkdf2( INT(600_000) ) ), 'private key' ), '', '600,000 iterations (the highest default of a common tool): accepted' );
is( _kdf_cost_problem( epki( pbkdf2( INT(1_400_000) ) ), 'private key' ), '', '1,400,000 iterations: accepted' );
is( _kdf_cost_problem( epki( pbkdf2( INT(2_000_000) ) ), 'private key' ), '', 'exactly the limit: accepted' );
is( _kdf_cost_problem( epki( pbkdf2( INT(2_000_001) ) ), 'private key' ),
    'This private key asks for 2,000,001 key-derivation iterations; more than 2,000,000 are refused.',
    'one more: refused, and the message names the value and the limit' );
is( _kdf_cost_problem( pem( 'ENCRYPTED PRIVATE KEY', epki( pbkdf2( INT(2147483647) ) ) ), 'private key' ),
    'This private key asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused.',
    'the same in PEM' );
like( _kdf_cost_problem( epki( pbkdf2( TLV( 0x02, "\x01" . ( "\0" x 8 ) ) ) ), 'private key' ),
      qr/asks for more than 2\^48 key-derivation iterations/, 'a count beyond 48 bits is refused in words' );
is( _kdf_cost_problem( "junk\n" . pem( 'CERTIFICATE', 'x' x 300 ) . pem( 'ENCRYPTED PRIVATE KEY', epki( pbkdf2( INT(20_000_000) ) ) ), 'private key' ),
    'This private key asks for 20,000,000 key-derivation iterations; more than 2,000,000 are refused.',
    'every PEM block is looked at, not only the first' );
is( _kdf_cost_problem( epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(1_048_576), INT(8), INT(1) ) ) ), 'private key' ), '',
    'scrypt at the limit: accepted' );
is( _kdf_cost_problem( epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(2_097_152), INT(8), INT(1) ) ) ), 'private key' ),
    'This private key asks for scrypt with N = 2,097,152, r = 8, p = 1; more than N = 1,048,576, r = 32, p = 16 is refused.',
    'scrypt N above the limit: refused' );
like( _kdf_cost_problem( epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(1024), INT(4096), INT(1) ) ) ), 'private key' ),
      qr/r = 4,096.*is refused/, 'scrypt r above the limit: refused' );
like( _kdf_cost_problem( epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(1024), INT(8), INT(1000) ) ) ), 'private key' ),
      qr/p = 1,000.*is refused/, 'scrypt p above the limit: refused' );
is( _kdf_cost_problem( undef, 'private key' ), '', 'nothing given: nothing to refuse' );
is( _kdf_cost_problem( pem( 'RSA PRIVATE KEY', 'k' x 1200 ), 'private key' ), '', 'an unencrypted key: nothing to refuse' );
is( _kdf_cost_problem( "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n"
                     . MIME::Base64::encode_base64( 'k' x 1200 ) . "-----END RSA PRIVATE KEY-----\n", 'private key' ), '',
    'a key in the traditional encrypted PEM form has no count: nothing to refuse' );

#--- 4. PKCS#12: the count of the integrity check --------------------------------------------------
sub pfx { my $mac_iter = shift; return SEQ( INT(3), SEQ( OID("\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"), TLV( 0xa0, OCT( 'd' x 900 ) ) ),
                                             SEQ( SEQ( SEQ( OID("\x60\x86\x48\x01\x65\x03\x04\x02\x01"), "\x05\x00" ), OCT( 'm' x 32 ) ), OCT($SALT),
                                                  ( defined $mac_iter ? $mac_iter : () ) ) ) }
is( _p12_mac_iterations( \pfx( INT(2048) ) ),       2048,       'MacData.iterations is read' );
is( _p12_mac_iterations( \pfx( INT(2147483647) ) ), 2147483647, '... also 2^31 - 1' );
is( _p12_mac_iterations( \pfx(undef) ),              1,          '... and is 1 when the file leaves it out (the default)' );
is( _p12_mac_iterations( \SEQ( INT(3), SEQ( OID("\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01") ) ) ), undef, 'a PKCS#12 without MacData: nothing to read' );
is( _p12_mac_iterations( \'not a pkcs12' ), undef, 'other data: nothing to read' );
{
    # the BER form some products write: indefinite lengths throughout
    my $ber = "\x30\x80" . INT(3) . "\x30\x80" . OID("\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01") . "\xa0\x80\x24\x80" . OCT( 'd' x 500 ) . OCT( 'd' x 400 ) . "\0\0\0\0\0\0"
            . SEQ( SEQ( SEQ( OID("\x60\x86\x48\x01\x65\x03\x04\x02\x01"), "\x05\x00" ), OCT( 'm' x 32 ) ), OCT($SALT), INT(123456) ) . "\0\0";
    is( _p12_mac_iterations( \$ber ), 123456, 'MacData.iterations is read from a BER file with indefinite lengths' );
}
is( _kdf_cost_problem( pfx( INT(2048) ), 'PKCS#12', 1 ), '', 'PKCS#12 with 2048 MAC iterations: accepted' );
is( _kdf_cost_problem( pfx( INT(2147483647) ), 'PKCS#12', 1 ),
    'This PKCS#12 asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused.',
    'PKCS#12 with 2^31 - 1 MAC iterations: refused' );
is( _kdf_cost_problem( pfx( INT(2147483647) ), 'private key' ), '', '... the MAC count is looked for only in a PKCS#12' );

#--- 5. files written by OpenSSL are read correctly, and pass ---------------------------------------
my $openssl = find_openssl();
my $d = File::Temp::tempdir( CLEANUP => 1 );
sub slurp { my $f = shift; open my $h, '<:raw', $f or return ''; local $/; my $x = <$h>; close $h; return defined $x ? $x : '' }
sub der_of { my $p = shift; return $p unless $p =~ /-----BEGIN/; ( my $b = $p ) =~ s/-----[^-]+-----//g; return MIME::Base64::decode_base64($b) }
my $have_files = 0;
SKIP: {
    skip 'openssl not found', 8 unless $openssl;
    my $q = '>/dev/null 2>&1';
    system("$openssl genrsa -out \Q$d\E/k.pem 2048 $q");
    system("$openssl req -x509 -key \Q$d\E/k.pem -subj /CN=kdf.acme.com -days 3 -out \Q$d\E/c.pem $q");
    skip 'openssl could not create a key and a certificate', 8 unless -s "$d/k.pem" && -s "$d/c.pem";
    $have_files = 1;
    system("$openssl pkcs8 -topk8 -in \Q$d\E/k.pem -v2 aes-256-cbc -iter 5000 -passout pass:secret -out \Q$d\E/v2.pem $q");
    system("$openssl pkcs8 -topk8 -in \Q$d\E/k.pem -v1 PBE-SHA1-3DES -iter 3000 -passout pass:secret -out \Q$d\E/v1.pem $q");
    system("$openssl pkcs8 -topk8 -in \Q$d\E/k.pem -scrypt -scrypt_N 1024 -scrypt_r 8 -scrypt_p 1 -passout pass:secret -out \Q$d\E/sc.pem $q");
    system("$openssl pkcs12 -export -inkey \Q$d\E/k.pem -in \Q$d\E/c.pem -iter 3000 -passout pass:secret -out \Q$d\E/a.p12 $q");
    SKIP: {
        skip 'this openssl wrote no PBES2 key', 2 unless -s "$d/v2.pem";
        is_deeply( [ _kdf_costs( \der_of( slurp("$d/v2.pem") ) ) ], [ [ 'iter', 5000 ] ], 'openssl pkcs8 -v2 -iter 5000: the count is read' );
        is( _kdf_cost_problem( slurp("$d/v2.pem"), 'private key' ), '', '... and the key is accepted' );
    }
    SKIP: {
        skip 'this openssl wrote no PBE-SHA1-3DES key', 1 unless -s "$d/v1.pem";
        is_deeply( [ _kdf_costs( \der_of( slurp("$d/v1.pem") ) ) ], [ [ 'iter', 3000 ] ], 'openssl pkcs8 -v1 PBE-SHA1-3DES -iter 3000: the count is read' );
    }
    SKIP: {
        skip 'this openssl wrote no scrypt key', 1 unless -s "$d/sc.pem";
        is_deeply( [ _kdf_costs( \der_of( slurp("$d/sc.pem") ) ) ], [ [ 'scrypt', 1024, 8, 1 ] ], 'openssl pkcs8 -scrypt: N, r and p are read' );
    }
    SKIP: {
        skip 'this openssl wrote no PKCS#12', 4 unless -s "$d/a.p12";
        my $p12 = slurp("$d/a.p12");
        is( _p12_mac_iterations( \$p12 ), 3000, 'openssl pkcs12 -export -iter 3000: MacData.iterations is read' );
        my @c = _kdf_costs( \$p12 );
        ok( @c >= 1 && !grep( { $_->[0] ne 'iter' || $_->[1] != 3000 } @c ),
            '... and the count of every encrypted part inside it (' . scalar(@c) . ' found, all 3000)' );
        is( _kdf_cost_problem( $p12, 'PKCS#12', 1 ), '', '... the file is accepted' );
        # the same file with the count of the integrity check raised to 2^31 - 1: four bytes changed, nothing computed
        my ( undef, $th ) = _ber_hdr( \$p12, 0 );
        my $mac_at = _ber_end( \$p12, _ber_end( \$p12, $th ) );                # version, authSafe -> macData
        my ( undef, $mh ) = _ber_hdr( \$p12, $mac_at );
        my $salt_end = _ber_end( \$p12, _ber_end( \$p12, $mac_at + $mh ) );     # mac, macSalt
        my $body = substr( $p12, $th, $mac_at - $th )
                 . SEQ( substr( $p12, $mac_at + $mh, $salt_end - $mac_at - $mh ), INT(2147483647) );
        open my $o, '>:raw', "$d/big.p12" or die; print $o SEQ($body); close $o;
        is( _kdf_cost_problem( slurp("$d/big.p12"), 'PKCS#12', 1 ),
            'This PKCS#12 asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused.',
            'the same file with MacData.iterations = 2^31 - 1: refused' );
    }
}

#--- 6. the readers refuse before they derive ------------------------------------------------------------
# A count just above the limit is used here: were a check missing, the reader
# would need seconds, not hours, and the timing assertion would say so.
my $OVER = pem( 'ENCRYPTED PRIVATE KEY', epki( pbkdf2( INT(2_400_000) ) ) );
SKIP: {
    skip 'CryptX (Crypt::PK::RSA) not installed', 6 unless eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::DSA; 1 };
    main::load_decls( 'sub load_pk', main::pq_decls() );
    our $HAVE_PK = 1;
    my $t = Time::HiRes::time();
    my ( $pk, $cls ) = load_pk( $OVER, 'secret' );
    my $took = Time::HiRes::time() - $t;
    is( $pk, undef, 'load_pk: a key above the limit is not opened' );
    cmp_ok( $took, '<', 1, sprintf( '... and nothing was derived (%.2f s)', $took ) );
    like( $src, qr/sub load_pk\b[\s\S]{0,700}?return \( undef, undef \)\s+if defined \$pass && length \$pass && _kdf_cost_problem\( \$pem, 'private key' \);/,
          '... the check stands before the key classes' );
    SKIP: {
        skip 'no PBES2 key from openssl', 3 unless $have_files && -s "$d/v2.pem";
        ( $pk, $cls ) = load_pk( slurp("$d/v2.pem"), 'secret' );
        ok( $pk && $pk->is_private, 'load_pk: an ordinary encrypted key (5000 iterations) is opened as before' );
        is( $cls, 'Crypt::PK::RSA', '... as an RSA key' );
        ( $pk ) = load_pk( slurp("$d/v2.pem"), 'wrong' );
        is( $pk, undef, '... and not with the wrong passphrase' );
    }
}
like( $src, qr/sub decode_key\b[\s\S]{0,1800}?_kdf_cost_problem\( \$pem, 'private key' \)[\s\S]{0,200}?_kdf_refusal_html\( \$why, "Private key \#\$n was not opened\." \)[\s\S]{0,200}?for my \$c \(\@try\)/,
      'decode_key: the check stands before the key classes and its message is shown' );
like( $src, qr/sub _ssh_load_any\b[\s\S]{0,2600}?_kdf_cost_problem\( \$data, 'private key' \) \) \) \{ die "\$why\\n"; \}\s+for my \$cls/,
      '_ssh_load_any (SSH key tools): the check stands before the key classes' );
# an encrypted OpenSSH key states bcrypt rounds; its reader has the limit of its own
like( $src, qr/sub _ssh_openssh_v1_decrypt\b[\s\S]{0,2600}?\$rounds > \$KDF_MAX_BCRYPT[\s\S]{0,900}?bcrypt_pbkdf\(/,
      '_ssh_openssh_v1_decrypt: the round limit stands before the key derivation' );
like( $src, qr/sub decode_pfx\b[\s\S]{0,900}?_kdf_cost_problem\( \$der, 'PKCS#12', 1 \)[\s\S]{0,450}?if \( \$HAVE_OPENSSL \)/,
      'decode_pfx: the check stands before both PKCS#12 readers' );
like( $src, qr/sub pfx_components\b[\s\S]{0,500}?return undef if _kdf_cost_problem\( \$der, 'PKCS#12', 1 \);/,
      'pfx_components (conversion): the same' );

#--- 7. PuTTY v3: Argon2 memory, passes and threads --------------------------------------------------------
is( _ppk_cost_problem( 8192, 13, 1 ),     '', 'what PuTTY writes (8192 KiB, 13 passes, 1 thread): accepted' );
is( _ppk_cost_problem( 262144, 32, 16 ),  '', 'the limits themselves: accepted' );
is( _ppk_cost_problem( 262145, 1, 1 ),
    'This PuTTY key asks for 262,145 KiB of memory (Argon2-Memory); more than 262,144 KiB is refused.', 'memory above the limit: refused' );
is( _ppk_cost_problem( 4294967295, 1, 1 ),
    'This PuTTY key asks for 4,294,967,295 KiB of memory (Argon2-Memory); more than 262,144 KiB is refused.', '4 TiB of memory: refused' );
is( _ppk_cost_problem( 8192, 257, 1 ),
    'This PuTTY key asks for 257 passes (Argon2-Passes); more than 256 are refused.', 'passes above the limit: refused' );
is( _ppk_cost_problem( 8192, 8, 17 ),
    'This PuTTY key asks for 17 threads (Argon2-Parallelism); more than 16 are refused.', 'threads above the limit: refused' );
is( _ppk_cost_problem( 262144, 33, 1 ),
    'This PuTTY key asks for 33 passes over 262,144 KiB of memory (8,650,752 KiB in all); more than 8,388,608 KiB in all is refused.',
    'memory and passes each within the limit, but too much together: refused' );
like( _ppk_cost_problem( undef, 8, 1 ),        qr/no usable Argon2-Memory value/,      'a missing value: refused' );
like( _ppk_cost_problem( 8192, '8; rm', 1 ),   qr/no usable Argon2-Passes value/,      'a value that is not a number: refused' );
like( _ppk_cost_problem( 8192, 8, 0 ),         qr/no usable Argon2-Parallelism value/, 'zero: refused' );
like( _ppk_cost_problem( '9' x 30, 8, 1 ),     qr/no usable Argon2-Memory value/,      'a number of 30 digits: refused' );
{
    # through the reader itself: the cost check comes first, also where Crypt::Argon2 is not installed
    main::load_decls( 'sub _ssh_parse_ppk', 'sub _ssh_ppk_fld', 'sub _ssh_ppk_blk', 'sub _ssh_have_argon2', 'sub _ssh_str' );
    my $ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: test\nPublic-Lines: 1\nAAAA\n"
            . "Key-Derivation: Argon2id\nArgon2-Memory: 1073741824\nArgon2-Passes: 8\nArgon2-Parallelism: 1\n"
            . "Argon2-Salt: 00112233445566778899aabbccddeeff\nPrivate-Lines: 1\nAAAA\nPrivate-MAC: " . ( '0' x 64 ) . "\n";
    my $ok = eval { _ssh_parse_ppk( $ppk, 'secret' ); 1 };
    ok( !$ok, 'an encrypted PuTTY v3 key that asks for 1 TiB is not opened' );
    is( $@, "This PuTTY key asks for 1,073,741,824 KiB of memory (Argon2-Memory); more than 262,144 KiB is refused.\n", '... with the reason' );
}

#--- 8. JCEKS: the count of the key protection ----------------------------------------------------------------
SKIP: {
    skip 'CryptX (Crypt::Mode::CBC) not installed', 5 unless eval { require Crypt::Mode::CBC; require Crypt::Digest::MD5; 1 };
    main::load_decls( 'sub _jks_cunprotect', 'sub _jks_c_params', 'sub _jks_cprotect', 'sub _jks_kdf', 'sub _jks_pw_units', 'sub _jks_pw7', 'sub _jks_dtlv',
                      'sub _jks_dseq', 'sub _jks_doct', 'sub _jks_dint', 'sub _jks_der', 'sub _jks_dlen', 'sub _jks_epki',
                      '$JKS_OID_JCEKS' );
    my $enc = 'e' x 64;
    my $t = Time::HiRes::time();
    my $ok = eval { _jks_cunprotect( $enc, SEQ( OCT($SALT), INT(2147483647) ), 'secret' ); 1 };
    my $took = Time::HiRes::time() - $t;
    ok( !$ok, 'a JCEKS key that asks for 2^31 - 1 iterations is not opened' );
    is( $@, "This keystore asks for 2,147,483,647 key-derivation iterations; more than 5,000,000 are refused.\n", '... with the reason' );
    cmp_ok( $took, '<', 1, sprintf( '... and nothing was derived (%.2f s)', $took ) );
    $ok = eval { _jks_cunprotect( $enc, SEQ( OCT($SALT), TLV( 0x02, "\x01" . ( "\0" x 8 ) ) ), 'secret' ); 1 };
    like( $@, qr/asks for more than 2\^48 key-derivation iterations/, 'a count beyond 48 bits is refused in words' );
    # a key this tool protects itself (200000 iterations) still opens
    my $plain = "\x30\x10" . ( 'p' x 16 );
    my ( undef, $params, $ct ) = _jks_epki( _jks_cprotect( $plain, 'secret' ) );
    is( eval { _jks_cunprotect( $ct, $params, 'secret' ) }, $plain, 'a JCEKS key with the 200000 iterations Java writes opens as before' );
}

#--- 8b. the full message: what happened, what the number means, what to do -----------------------------------
is( _num_grp(2147483647), '2,147,483,647', 'numbers in a message carry thousands separators' );
is( _num_grp(999), '999', '... a small one stays as it is' );
is( _num_grp('more than 2^48'), 'more than 2^48', '... and so does a text' );
{
    my $key  = _kdf_cost_problem( epki( pbkdf2( INT(2147483647) ) ), 'private key' );
    my $p12  = _kdf_cost_problem( pfx( INT(2147483647) ), 'PKCS#12', 1 );
    my $scr  = _kdf_cost_problem( epki( SEQ( OID($SCRYPT), SEQ( OCT($SALT), INT(2_097_152), INT(8), INT(1) ) ) ), 'private key' );
    my $ppk  = _ppk_cost_problem( 1073741824, 8, 1 );
    my $jks  = 'This keystore asks for 8,388,607 key-derivation iterations; more than 5,000,000 are refused.';

    # a refusal is recognised by its first sentence, anything else is not
    is( _kdf_refusal_reason($key), $key, 'a refusal sentence is recognised' );
    is( _kdf_refusal_reason("$key and more text"), $key, '... also at the start of a longer text' );
    is( _kdf_refusal_reason($_), $_, '... for every kind of file: ' . ( split / asks/, $_ )[0] ) for $p12, $scr, $ppk, $jks;
    is( _kdf_refusal_reason('wrong passphrase, or the key file is corrupt'), undef, 'another error is not taken for a refusal' );
    is( _kdf_refusal_reason(undef), undef, '... nor is nothing' );

    my ( $happened, $means, $do, $cmd, $after ) = _kdf_refusal_parts($key);
    is( $happened, 'The passphrase was not tried and the file was not changed.', 'private key: nothing was tried' );
    like( $means, qr/^The iteration count says how often the passphrase is hashed before it can open the key\./, '... what the count is' );
    like( $means, qr/OpenSSL writes 2,048, Java 10,000, GnuTLS and Firefox 600,000/, '... what common tools write' );
    is_deeply( $cmd, ['openssl pkcs8 -topk8 -in key.pem -iter 600000 -out key2.pem'], '... the command that writes the key with a lower count' );
    is( $after, '', '... no closing remark' );

    ( undef, undef, $do, $cmd, $after ) = _kdf_refusal_parts($p12);
    is_deeply( $cmd, [ 'openssl pkcs12 -in file.p12 -nodes -out all.pem', 'openssl pkcs12 -export -in all.pem -iter 600000 -out file2.p12' ],
               'PKCS#12: the two commands that write the file with a lower count' );
    is( $after, 'Delete all.pem afterwards: it holds the key without protection.', '... and the warning about the intermediate file' );

    ( undef, $means, undef, $cmd ) = _kdf_refusal_parts($scr);
    like( $means, qr/^scrypt turns the passphrase into the key.*OpenSSL writes N = 16,384, r = 8, p = 1/, 'scrypt: explained with what OpenSSL writes' );
    is_deeply( $cmd, ['openssl pkcs8 -topk8 -in key.pem -scrypt -out key2.pem'], '... and its own command' );

    ( undef, $means, $do, $cmd ) = _kdf_refusal_parts($ppk);
    like( $means, qr/^A PuTTY key states how much memory.*PuTTY writes 8,192 KiB/, 'PuTTY key: explained with what PuTTY writes' );
    like( $do, qr/^Open the key in PuTTYgen on your own computer, save it again with the default parameters/, '... and what to do in PuTTYgen' );
    is( scalar @$cmd, 0, '... without a command line' );

    ( undef, $means, $do ) = _kdf_refusal_parts($jks);
    like( $means, qr/^A JCEKS keystore states.*Java writes 200,000 and accepts a setting of up to 5,000,000/, 'JCEKS: explained with what Java writes' );
    like( $do, qr/^Create the keystore again with keytool/, '... and what to do' );

    # the two forms
    my $text = _kdf_refusal_text($key);
    like( $text, qr/^\Q$key\E The passphrase was not tried and the file was not changed\. The iteration count .* openssl pkcs8 -topk8 -in key\.pem -iter 600000 -out key2\.pem$/,
          'as text: one paragraph from the reason to the command' );
    unlike( $text, qr/[<>]/, '... without markup' );
    my $html = _kdf_refusal_html( $key, 'Private key #1 was not opened.' );
    like( $html, qr{^<strong>Private key \#1 was not opened\.</strong> \Q$key\E\n<ul class="kdf-help">\n<li><strong>What happened:</strong>}, 'as HTML: lead, reason, then the list' );
    is( scalar( () = $html =~ /<li>/g ), 3, '... of three points' );
    like( _kdf_refusal_html($p12), qr{^This PKCS\#12 asks for}, '... the lead is optional' );
    like( _kdf_or_esc($key), qr{<ul class="kdf-help">}, 'an error text that is a refusal is shown with the explanation' );
    is( _kdf_or_esc('wrong <passphrase>'), 'wrong &lt;passphrase&gt;', '... any other error text is only escaped' );
}

#--- 9. through the tool: the page names the reason, and at once ------------------------------------------
SKIP: {
    my $script = "$FindBin::Bin/../decode_cer.mpl";
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 19
        unless -f $script && eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 };
    mkdir "$d/$_" for qw(cache crl tmp);
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/none\nENABLE_SSH_KEY = 1\n"; close $c; }
    # POST a multipart form: each part is [ name, value ] or [ name, content, file name ]
    my $post = sub {
        my $B = 'kdfTestBoundary7';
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
        my $t   = Time::HiRes::time();
        my $out = main::tool_out( qq{$^X $inc \Q$script\E < \Q$d\E/req.body}, $d );
        return ( $out, Time::HiRes::time() - $t );
    };
    my $huge = pem( 'ENCRYPTED PRIVATE KEY', epki( pbkdf2( INT(2147483647) ) ) );

    # a pasted key with its passphrase
    my ( $h, $took ) = $post->( [ p_query => 1 ], [ p_cert => $huge ], [ p_pass => 'secret' ] );
    like( $h, qr{<div class="cert-error"><strong>Private key \#1 was not opened\.</strong> This private key asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused\.\n<ul class="kdf-help">},
          'key decoder: a pasted key that asks for 2^31 - 1 iterations is refused, with the reason' );
    like( $h, qr{<li><strong>What happened:</strong> The passphrase was not tried and the file was not changed\.</li>},
          '... the message says that nothing was tried' );
    like( $h, qr{<li><strong>What the number means:</strong> The iteration count says how often the passphrase is hashed[^<]*OpenSSL writes 2,048, Java 10,000, GnuTLS and Firefox 600,000\.},
          '... what the number means, with the values common tools write' );
    like( $h, qr{<li><strong>What you can do:</strong>[^<]*<br><code>openssl pkcs8 -topk8 -in key\.pem -iter 600000 -out key2\.pem</code></li>},
          '... and how to get a key the tool opens, with the command' );
    cmp_ok( $took, '<', 20, sprintf( '... at once (%.1f s)', $took ) );
    SKIP: {
        skip 'no PBES2 key from openssl', 2 unless $have_files && -s "$d/v2.pem";
        ( $h ) = $post->( [ p_query => 1 ], [ p_cert => slurp("$d/v2.pem") ], [ p_pass => 'secret' ] );
        like( $h, qr{RSA}s, 'key decoder: an ordinary encrypted key is decoded as before' )
            and unlike( $h, qr/are refused/, '... without a refusal' );
    }

    # the CSR generator with an existing key: refused at once, not after openssl ran into the time limit
    ( $h, $took ) = $post->( [ p_csr_go => 1 ], [ p_csr_cn => 'kdf.acme.com' ], [ p_csr_keymode => 'existing' ],
                             [ p_csr_key => $huge ], [ p_csr_keypass => 'secret' ] );
    SKIP: {
        skip 'the CSR generator did not answer with its form here', 2 unless $h =~ /name="p_csr_cn"/;
        like( $h, qr{<div class="cert-error">This private key asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused\. The passphrase was not tried and the file was not changed\.},
              'CSR generator: an existing key above the limit is refused, with the reason' );
        cmp_ok( $took, '<', 20, sprintf( '... at once (%.1f s)', $took ) );
    }

    # a PKCS#12 upload
    SKIP: {
        skip 'no crafted PKCS#12 (openssl)', 4 unless -s "$d/big.p12";
        ( $h, $took ) = $post->( [ p_pfx => slurp("$d/big.p12"), 'big.p12' ], [ p_pfx_pass => 'secret' ] );
        skip 'the PKCS#12 page is not available in this installation', 4 if $h =~ /PKCS\#12 decoding unavailable/;
        like( $h, qr{<div class="cert-error"><strong>The PKCS\#12 was not opened\.</strong> This PKCS\#12 asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused\.\n<ul class="kdf-help">},
              'PKCS#12: a file whose integrity check asks for 2^31 - 1 iterations is refused, with the reason' );
        like( $h, qr{<br><code>openssl pkcs12 -in file\.p12 -nodes -out all\.pem</code><br><code>openssl pkcs12 -export -in all\.pem -iter 600000 -out file2\.p12</code><br>Delete all\.pem afterwards: it holds the key without protection\.</li>},
              '... with the two commands, one per line, and the warning about the intermediate file' );
        cmp_ok( $took, '<', 20, sprintf( '... at once (%.1f s)', $took ) );
        ( $h ) = $post->( [ p_pfx => slurp("$d/a.p12"), 'a.p12' ], [ p_pfx_pass => 'secret' ] );
        like( $h, qr{Password / MAC</th><td><span class="st-success">verified}, 'PKCS#12: an ordinary file is read as before' );
    }

    # the SSH key tools
    ( $h, $took ) = $post->( [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $huge ], [ p_sshkey_dpass => 'secret' ] );
    SKIP: {
        skip 'the SSH key tools are not available in this installation', 5 unless $h =~ /SSH Key-tools/;
        like( $h, qr{<div class="page-banner page-banner--error" role="alert">&\#9888; <strong>The key was not opened\.</strong> This private key asks for 2,147,483,647 key-derivation iterations; more than 2,000,000 are refused\.\n<ul class="kdf-help">.*?<code>openssl pkcs8 -topk8 -in key\.pem -iter 600000 -out key2\.pem</code></li>\n</ul></div>}s,
              'SSH key decoder: the same key is refused, with the full explanation in the banner' );
        cmp_ok( $took, '<', 20, sprintf( '... at once (%.1f s)', $took ) );
        my $ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: test\nPublic-Lines: 2\n"
                . "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9\nGKJl\n"
                . "Key-Derivation: Argon2id\nArgon2-Memory: 1073741824\nArgon2-Passes: 8\nArgon2-Parallelism: 1\n"
                . "Argon2-Salt: 00112233445566778899aabbccddeeff\nPrivate-Lines: 1\nAAAAIBuJyQ3mhCkOUR2yhXnGk8lVwKOV4VvX6lCqcBYAAAAA\n"
                . "Private-MAC: " . ( '0' x 64 ) . "\n";
        ( $h ) = $post->( [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $ppk ], [ p_sshkey_dpass => 'secret' ] );
        like( $h, qr/The private key is not unlocked; public parameters are shown\. This PuTTY key asks for 1,073,741,824 KiB of memory \(Argon2-Memory\); more than 262,144 KiB is refused\. The passphrase was not tried and the file was not changed\. A PuTTY key states how much memory[^<]*PuTTY writes 8,192 KiB[^<]*Open the key in PuTTYgen on your own computer, save it again with the default parameters and submit the new file\./,
              'SSH key decoder: a PuTTY key that asks for 1 TiB is not unlocked, with the full explanation' );
        like( $h, qr{<th>Private-MAC</th><td><span class="muted">not verified \(the key was not opened, see the note above\)</span>}, '... and the Private-MAC row does not ask for a passphrase that was given' );
        unlike( $h, qr/needs Crypt::Argon2/, '... and the refusal is not mistaken for a missing module' );
    }
}

done_testing();
