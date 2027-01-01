#
# t/98-jks.t - unit tests for the Java KeyStore (JKS / JCEKS) codec and its
# decode/export glue. The tool reads and writes keystores itself (CryptX); it
# starts no Java, and neither does this test.
#
# Java is the reference all the same, as data: t/data/jks/<set>.fix holds
# keystores that the real keytool wrote (one set per Java, made with
# tools/gen_reference_keystore.pl), for RSA, EC and DSA keys in both store
# types, with non-ASCII passwords, and a JCEKS with secret-key entries. The
# reader is checked against every set. The writer is checked two ways: what it
# writes is read back, and the private key it stores is compared with the
# bytes Java stored for the same key (identical for RSA and DSA; for EC the
# same algorithm identifier and scalar, plus the optional public key).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Spec ();
require "$FindBin::Bin/testlib.pl";
require "$FindBin::Bin/jks-fixtures.pl";
main::load_decls( main::exec_decls() );
main::load_decls( main::kdf_decls() );

unless ( eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::Ed25519;
                require Crypt::Mode::CBC; require Crypt::Digest::SHA1; require Crypt::Digest::MD5;
                require Crypt::PRNG; require MIME::Base64; 1 } )
{
    plan skip_all => 'CryptX not installed';
}

# Globals the extracted codec subs reference.
our $HAVE_PK = 1;
our ( $JKS_OID_JKS, $JKS_OID_JCEKS, $JKS_OID_RSA, $JKS_OID_EC, $JKS_OID_DSA, $JKS_MAC_SALT );
$JKS_OID_JKS   = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x11,1,1 );
$JKS_OID_JCEKS = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x13,1 );
$JKS_OID_RSA   = pack( 'C*', 0x2A,0x86,0x48,0x86,0xF7,0x0D,1,1,1 );
$JKS_OID_EC    = pack( 'C*', 0x2A,0x86,0x48,0xCE,0x3D,2,1 );
$JKS_OID_DSA   = pack( 'C*', 0x2A,0x86,0x48,0xCE,0x38,4,1 );
$JKS_MAC_SALT  = 'Mighty Aphrodite';

main::load_decls( main::jks_decls(), main::pq_decls(), 'sub load_pk', 'sub extract_blocks', 'sub _jks_alias', 'sub make_jks' );

# --- embedded fixtures: a matching RSA-2048 key (PKCS#8) + self-signed cert ---
my $CERT_DER = MIME::Base64::decode_base64( <<'CERT' );
MIIDHTCCAgWgAwIBAgIUV35bqD2MBk2EXFjwg1IFhCHCMBswDQYJKoZIhvcNAQEL
BQAwHjEcMBoGA1UEAwwTZGVjb2RlX2NlciBKS1MgdGVzdDAeFw0yNjEyMjMxNDA0
MTdaFw0zNjEyMjAxNDA0MTdaMB4xHDAaBgNVBAMME2RlY29kZV9jZXIgSktTIHRl
c3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCwESxELiMOrttFm801
/0A4qvfxVH3dPIL7ShcsO16r9WwIeDPWzUdU9tExqYAOReilLgBqkO4kQ6UmwC88
gBGRCt/v7J9G50RYYUNY/AVrE1lav93z+7LsXgM7NwZvvXI6EAGxeWN4vdn2e56r
2MioB6JgLz2o9nyg88a8XYuQ8JXGe0AV/CL8pdnVJSE2qRXhHkFyH2K5G9pKKrCK
hRDqBl/xxspaf7SXsk525UsYQv2zZds0x5RnLJ6A3nblWj9YRqrpVPKZKuTFcMyt
uuD4bIlAeNKCIRrRuA3VeDYe0zwDkMtu7YB+M8Xkqkz0nxthNi9eA41SmnwJ1tKt
apghAgMBAAGjUzBRMB0GA1UdDgQWBBTeS6QuJVcLtz8krmJW4eeNHem40TAfBgNV
HSMEGDAWgBTeS6QuJVcLtz8krmJW4eeNHem40TAPBgNVHRMBAf8EBTADAQH/MA0G
CSqGSIb3DQEBCwUAA4IBAQAbm/NSOzM4Rlv8kC6ZBwh4J/76SpAPN3oVB94/Kn9l
py+jruP9hVkS23qMJQgewpeLycYhk4zrE9hyBQlXIQU+nDMmPgFTU3mKamrwcmJt
9WlSNfsHFMMY2sPjbOH6Iy395WVOyxaY/v7dZF0ZuZ2xExDO2H30WVcLxH0D8y3a
1HoFtllJLyVHiV7iF8vYEZmWh1CW4Thh0wVrWx0KeDhI/cwUdt/dDktg3YTMflNc
IwSDYu8UyCJtOM5DDjVU9B0sy39u/9tYvVX/iTx1HROo3DWb0MNBQjf3rLX2I7OW
41TraZns1e+PslQaHewfzM7uPsWJnfWgeawtI1qRPggl
CERT
my $KEY_PKCS8 = MIME::Base64::decode_base64( <<'KEY' );
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCwESxELiMOrttF
m801/0A4qvfxVH3dPIL7ShcsO16r9WwIeDPWzUdU9tExqYAOReilLgBqkO4kQ6Um
wC88gBGRCt/v7J9G50RYYUNY/AVrE1lav93z+7LsXgM7NwZvvXI6EAGxeWN4vdn2
e56r2MioB6JgLz2o9nyg88a8XYuQ8JXGe0AV/CL8pdnVJSE2qRXhHkFyH2K5G9pK
KrCKhRDqBl/xxspaf7SXsk525UsYQv2zZds0x5RnLJ6A3nblWj9YRqrpVPKZKuTF
cMytuuD4bIlAeNKCIRrRuA3VeDYe0zwDkMtu7YB+M8Xkqkz0nxthNi9eA41SmnwJ
1tKtapghAgMBAAECggEACE8LKH2H5H++c8q+NKvixznUQRSEaw4ZvUuaC9mSZmmK
y1yGz754vQr3xNDzrNjCOZdR6DWGM3povwsnP4LosVBS0JL5UkKEMGqIn9im1c6A
Mz7mNccdQrfODbuTR28ohpJuTgaFOfO1p0Leskvk7j8L+9+G2KQnLf5LFOUSOsj3
fwadzWBYuu6m+/XZO3jbiYuv31fqtxtt1xaiRsrEcvvhWzP/bw/zFn0ZPEjW5sPn
8DgR1FglyMRQoc3BgDWjzdxFT6Ug0MD2jE8FoCnvzaNFEXqgbfTdorxr+hhenUhj
j4IOMzpmYVCuXGLc2vTCFGS9aZjK8kHJm1A1ciqJkQKBgQD0q+XGJ4wCNs2T86Zt
yPJ/FuDW9QIW7kSKsejA5EMEsK/jlhoWqylqGWdQsfJsNulDjklDA7Er2iOJXI7z
yYm0T4xM1qzgFZWzqSrNHP7fuNsqdw/VCF1jAjflCpShf3bJuPzkqDxON0MgvBik
s7/xT6VPighnxE9T7sTCb7mZuQKBgQC4OBqx6HdHd6dRpWooLP8+SqqPgcm1vcrL
sUyFj0jWAbpIiNcM3oHhQEJIDFXVH/wyMtn/pV3U+LdvJiQSZMoGBBDU5vo6oLzW
HntaCvyc5ipnGwz+gOEdrS+aNmeb2kaA6NUcPtn0KG7B/+3TuZFf0WOyFo5Q0msJ
OPzvPr+FqQKBgDRPvGTNd8XRacrEQUUfvZkmjxPmdnfooYb12snDBAEwtap3IUTP
e59PpyM9qJMyelUTSt6lH3A8x3RK8dV1tZdzmo+jJnsSolszRA9ur5+tqk49/oiR
rUXJ56F0zapp0j/26TsKLTqb3iJVlP9B3zv8x19mJ73n3v4XAsJ/mLMhAoGBAKI/
B4PZMfSHtZ17ClwIBWVfbYimznh6h7mOlc6ru4KAUwi/PGfhMJKqfbXm51GlsgCk
OMunYVTJGQWTmgF5M1TJD+ny5D/ugWIzxoAvXPzy2jWk5XThHWN9vIcdk3L4c0/l
wIv37w3S7nl+ZoAq15aEXEHlC8KzEAI3Zs1vfk7BAoGBANTTz7i92mdfMqWMEtoI
Czaw88PHpukw2zeGA9imeqv9cNdqnOMQa3OggxB9IcTjcLXQ+878HzIw1mlhDiPC
/eu22jTJCnfhH0R4c6pz/iSKMlZ9oAnO1nqYJ3e7GK4ccCJSjfXGOGUInl0fwxqx
2CNB3pvbYMSb5Vo2NKzgqZ9F
KEY

ok( length($CERT_DER) > 100,  'embedded certificate DER decoded' );
ok( length($KEY_PKCS8) > 100, 'embedded PKCS#8 key decoded' );

# Build a CryptX key of each type and return its PKCS#8 via _jks_pkcs8.
sub keytypes {
    my @k;
    { my $pk = Crypt::PK::RSA->new; $pk->generate_key(256); push @k, [ 'RSA',  main::_jks_pkcs8($pk) ]; }
    { my $pk = Crypt::PK::ECC->new; $pk->generate_key('nistp256'); push @k, [ 'EC', main::_jks_pkcs8($pk) ]; }
    { my $pk = Crypt::PK::Ed25519->new; $pk->generate_key; push @k, [ 'Ed25519', main::_jks_pkcs8($pk) ]; }
    return @k;
}

my $STOREPW = 'storepw';
my $KEYPW   = 'keypw1';

# ---- codec round-trip: build -> parse, both store types, multiple key types --
my %PKCLASS = ( RSA => 'Crypt::PK::RSA', EC => 'Crypt::PK::ECC', Ed25519 => 'Crypt::PK::Ed25519' );
for my $kt ( keytypes() ) {
    my ( $tname, $pkcs8 ) = @$kt;
    ok( defined $pkcs8 && length $pkcs8, "$tname: _jks_pkcs8 produced PKCS#8" );
    like( substr( $pkcs8, 0, 1 ), qr/\x30/, "$tname: PKCS#8 starts with SEQUENCE" );
    # the wrapped PKCS#8 must be valid, not just round-trip byte-identically
    my $reimp = $PKCLASS{$tname}->new;
    ok( eval { $reimp->import_key( \$pkcs8 ); 1 }, "$tname: _jks_pkcs8 output is a valid PKCS#8 key" );
    for my $st ( qw( JKS JCEKS ) ) {
        my $ent = [ { kind => 'key',  alias => 'mykey', pkcs8 => $pkcs8, chain => [ $CERT_DER ] },
                    { kind => 'cert', alias => 'ca',    der   => $CERT_DER } ];
        my $blob = main::_jks_build( $st, $ent, $STOREPW, $KEYPW );
        ok( length $blob, "$tname/$st: build produced bytes" );
        my $got = main::_jks_parse( $blob, $STOREPW, $KEYPW );
        ok( $got->{mac_ok}, "$tname/$st: store MAC verifies" );
        is( $got->{type}, $st, "$tname/$st: store type round-trips" );
        is( scalar @{ $got->{entries} }, 2, "$tname/$st: entry count round-trips" );
        my ($ke) = grep { $_->{kind} eq 'key' } @{ $got->{entries} };
        is( $ke->{pkcs8}, $pkcs8, "$tname/$st: private-key bytes round-trip identically" );
        is( $ke->{chain}[0], $CERT_DER, "$tname/$st: key-entry certificate round-trips" );
        my ($ce) = grep { $_->{kind} eq 'cert' } @{ $got->{entries} };
        is( $ce->{der}, $CERT_DER, "$tname/$st: trusted-cert entry round-trips" );
    }
}

# ---- entry creation date is "now", not the epoch (keytool shows 01.01.1970) --
{
    my $before = int( time() ) * 1000;
    my $ent  = [ { kind => 'key', alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my $after = ( int( time() ) + 1 ) * 1000;
    my $got  = main::_jks_parse( $blob, $STOREPW, $KEYPW );
    my $cr   = $got->{entries}[0]{created};
    ok( $cr >= $before && $cr <= $after, 'entry creation date is the current time, not the epoch' )
        or diag("created=$cr before=$before after=$after");
}

# ---- jks_list contract (certs PEM, key aliases, all aliases, entries) --
{
    my $ent  = [ { kind => 'key',  alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] },
                 { kind => 'cert', alias => 'root', der => $CERT_DER } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( $certs, $ka, $all, $err, $entries ) = main::jks_list( $blob, 'JKS', $STOREPW, $KEYPW );
    ok( !$err, 'jks_list: no error on a good store' );
    is( scalar @$ka,  1, 'jks_list: one key alias' );
    is( $ka->[0], 'srv', 'jks_list: key alias name' );
    is( scalar @$all, 2, 'jks_list: two aliases total' );
    is( scalar @$certs, 2, 'jks_list: two certificates (chain + trusted)' );
    like( $certs->[0], qr/BEGIN CERTIFICATE/, 'jks_list: certificates are PEM' );
    is( scalar @$entries, 2, 'jks_list: two entry slots' );
    is( $entries->[0]{is_key}, 1, 'jks_list: first slot is the key entry' );
}

# ---- listing needs only the store password (wrong key password still lists) --
{
    my $ent  = [ { kind => 'key', alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( $certs, $ka, $all, $err ) = main::jks_list( $blob, 'JKS', $STOREPW, 'WRONGKEY' );
    ok( !$err, 'list tolerates a wrong key password (store password suffices)' );
    is( scalar @$ka, 1, 'key alias still listed with wrong key password' );
    my $st = main::_jks_parse( $blob, $STOREPW, 'WRONGKEY' );
    my ($ke) = grep { $_->{kind} eq 'key' } @{ $st->{entries} };
    ok( $ke->{keyerr} && !defined $ke->{pkcs8}, 'wrong key password -> keyerr, no key bytes' );
}

# ---- wrong store password is detected via the store MAC -----------------------
{
    my $ent  = [ { kind => 'cert', alias => 'root', der => $CERT_DER } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( undef, undef, undef, $err ) = main::jks_list( $blob, 'JKS', 'WRONGSTORE', 'WRONGSTORE' );
    ok( $err, 'wrong store password rejected by the store MAC' );
}

# ---- bad magic is rejected ----------------------------------------------------
{
    my ( undef, undef, undef, $err ) = main::jks_list( "\x00\x01\x02\x03rubbish", 'JKS', $STOREPW );
    ok( $err, 'a non-keystore blob is rejected' );
}

# ---- export path: make_jks() via load_pk() (PEM in -> keystore out) -----
# Regression guard: make_jks must take the KEY OBJECT from load_pk's
# ( $pk, $class ) list, not the class-name string a scalar assignment would grab
# (that produced "could not encode the private key (PKCS#8)").
{
    my $key_pem  = main::_jks_pem_key( $KEY_PKCS8 );    # PKCS#8 PEM of the embedded key
    my $leaf_pem = main::_jks_pem_cert( $CERT_DER );
    for my $st ( qw( JKS JCEKS ) ) {
        my ( $bytes, $err ) = main::make_jks( $key_pem, $leaf_pem, '', 'CN=export', $STOREPW, 'mykey', $st );
        ok( !$err, "make_jks/$st: no error on a PEM key" ) or diag("err=$err");
        ok( $bytes && length $bytes, "make_jks/$st: produced keystore bytes" );
        my $got = main::_jks_parse( $bytes, $STOREPW, $STOREPW );
        ok( $got->{mac_ok}, "make_jks/$st: output round-trips (MAC ok)" );
        my ($ke) = grep { $_->{kind} eq 'key' } @{ $got->{entries} };
        my $pk = Crypt::PK::RSA->new;
        ok( $ke && eval { $pk->import_key( \$ke->{pkcs8} ); 1 }, "make_jks/$st: stored key re-imports" );
        is( $ke->{chain}[0], $CERT_DER, "make_jks/$st: leaf certificate stored" );
    }
}

# ---- passwords as Java sees them (L2) -----------------------------------------
{
    my $u = sub { join ' ', map { sprintf '%04X', $_ } main::_jks_pw_units( $_[0] ) };
    is( $u->('abc'), '0061 0062 0063', 'password units: ASCII, one unit per character' );
    is( $u->("p\xC3\xA4ss"), '0070 00E4 0073 0073', '... UTF-8 from the form is decoded: one unit for an umlaut, not two' );
    is( $u->("\xE2\x82\xAC"), '20AC', '... the euro sign is one unit' );
    is( $u->("\xF0\x9F\x94\x91"), 'D83D DD11', '... a character outside the BMP is a surrogate pair, as in Java' );
    is( $u->("\xE4"), '00E4', '... octets that are not UTF-8 are taken one by one' );
    is( $u->("p\x{E4}\x{20AC}"), '0070 00E4 20AC', '... a string of characters is taken as it is' );
    is( $u->(undef), '', '... no password gives no units' );
    is( main::_jks_pw16("\xC3\xA4b"), "\x00\xE4\x00b", '_jks_pw16: two octets per unit, high octet first' );
    is( main::_jks_pw7("\xC3\xA4b"), 'db', '_jks_pw7: every unit reduced to 7 bits (JCEKS key protection)' );

    # a store protected with a non-ASCII password opens with it, and only with it
    my $pw   = "p\xC3\xA4ssw\xC3\xB6rd";            # as the browser sends it
    my $ent  = [ { kind => 'key', alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ];
    my $blob = main::_jks_build( 'JKS', $ent, $pw, $pw );
    my $got  = main::_jks_parse( $blob, $pw, $pw );
    ok( $got->{mac_ok}, 'a store with an umlaut password: the store check verifies' );
    is( $got->{entries}[0]{pkcs8}, $KEY_PKCS8, '... and the key opens' );
    ok( !main::_jks_parse( $blob, "passw\xC3\xB6rd", $pw )->{mac_ok}, '... another password does not pass the store check' );
    ok( main::_jks_parse( $blob, "p\x{E4}ssw\x{F6}rd", "p\x{E4}ssw\x{F6}rd" )->{mac_ok},
        '... the same password as characters gives the same result' );
}

# ---- keystores the real keytool wrote: every key type, both store types -----------
{
    my %cls = ( rsa => 'Crypt::PK::RSA', ec => 'Crypt::PK::ECC', dsa => 'Crypt::PK::DSA' );
    my %pub = ( rsa => 'N', ec => 'pub_x', dsa => 'y' );      # a public value that the certificate must contain
    require Crypt::PK::DSA;
    my @sets = main::jks_fixture_sets();
    ok( scalar @sets, 'reference keystores are there: ' . join( ', ', map { "$_ (" . main::jks_fixture_info($_) . ')' } @sets ) );
    for my $set (@sets) { for my $k (qw/rsa ec dsa/) {
        for my $t (qw/jks jceks/) {
            my $what = "$set \U$k\E / \U$t\E";
            my $blob = main::jks_fixture( "kt_$k.$t", $set );
            if ( !defined $blob ) { note("$what: not in this set"); next; }
            my $st   = eval { main::_jks_parse( $blob, 'storepw', 'keypw1' ) };
            ok( $st && $st->{mac_ok}, "$what: the store check verifies" );
            is( $st->{type}, uc $t, "$what: store type" );
            my ($ke) = grep { $_->{kind} eq 'key' } @{ $st->{entries} };
            ok( $ke && defined $ke->{pkcs8}, "$what: the private key opens with its key password" ) or diag( $ke && $ke->{keyerr} );
            my $pk = $cls{$k}->new;
            ok( eval { $pk->import_key( \$ke->{pkcs8} ); 1 }, "$what: and is a $cls{$k} key" );
            ( my $v = lc $pk->key2hash->{ $pub{$k} } ) =~ s/^0+//;
            cmp_ok( index( unpack( 'H*', $ke->{chain}[0] ), $v ), '>', 0, "$what: it is the key of the certificate stored with it" );
            # the writer: the key as this tool would store it, against the bytes Java stored
            my $mine = main::_jks_pkcs8($pk);
            if ( $k eq 'ec' ) {
                cmp_ok( index( $mine, substr( $ke->{pkcs8}, 5, 21 ) ), '>', 0, "$what: the writer names the curve the way Java does" );
                cmp_ok( index( $mine, substr( $ke->{pkcs8}, -32 ) ), '>', 0, "$what: ... and stores the same scalar" );
            }
            else {
                is( unpack( 'H*', $mine ), unpack( 'H*', $ke->{pkcs8} ), "$what: the writer stores the key byte for byte as Java does" );
                pass("$what: (one encoding, nothing to compare further)");
            }
            # a wrong key password: no key, the store is listed all the same
            my ( $certs, $ka, $all, $err ) = main::jks_list( $blob, uc $t, 'storepw', 'nope12' );
            ok( !defined $err && @$ka == 1 && @$certs == 1, "$what: listed with the store password alone" );
        }
    } }
}

# ---- keystores keytool wrote under non-ASCII passwords (L2) ---------------------
for my $set ( main::jks_fixture_sets() )
{
    my $blob = main::jks_fixture( 'kt_uml.jks', $set );
    if ( !defined $blob ) { note("$set: no kt_uml.jks in this set"); next; }
    my $st = main::_jks_parse( $blob, main::uml_store(), main::uml_key() );
    ok( $st->{mac_ok}, "$set: non-ASCII store password with a character outside the BMP: the store check verifies" );
    ok( defined $st->{entries}[0]{pkcs8}, "$set: ... and the key opens with its non-ASCII key password" );
    my ( $certs, $ka, $all, $err ) = main::jks_list( $blob, 'JKS', main::uml_store() );
    is( $err, undef, "$set: ... jks_list opens it" );
    ( undef, undef, undef, $err ) = main::jks_list( $blob, 'JKS', 'passwoerd' );
    like( $err, qr/^wrong store password/, "$set: ... a wrong password is still refused" );
    ok( !defined main::_jks_parse( $blob, main::uml_store(), 'schluessel1' )->{entries}[0]{pkcs8}, "$set: ... and a wrong key password does not open the key" );
}

# ---- JCEKS with secret-key entries (L1) ---------------------------------------
# Written by the real keytool: an AES key (aeskey), an HmacSHA256 key (mackey,
# other key password), an EC key pair (eckey) and a trusted certificate (ca).
my $KT_SEC = main::jks_fixture('kt_sec.jceks');
for my $set ( main::jks_fixture_sets() )
{
    my $KT_SEC = main::jks_fixture( 'kt_sec.jceks', $set );
    if ( !defined $KT_SEC ) { note("$set: no kt_sec.jceks in this set"); next; }
    my $st = eval { main::_jks_parse( $KT_SEC, 'storepw', 'keypw1' ) };
    is( $@, '', "$set: JCEKS with secret keys: the store is read" );
    ok( $st && $st->{mac_ok}, '... the store check verifies, so every entry was stepped over exactly' );
    my %kind = map { $_->{alias} => $_->{kind} } @{ $st->{entries} };
    is_deeply( \%kind, { aeskey => 'secret', mackey => 'secret', eckey => 'key', ca => 'cert' },
               '... each entry with its kind' );
    my ($ke) = grep { $_->{alias} eq 'eckey' } @{ $st->{entries} };
    my $pk = Crypt::PK::ECC->new;
    ok( $ke && defined $ke->{pkcs8} && eval { $pk->import_key( \$ke->{pkcs8} ); 1 },
        '... the private key next to them opens with its key password' );
    my ($se) = grep { $_->{alias} eq 'aeskey' } @{ $st->{entries} };
    is_deeply( [ sort keys %$se ], [qw/alias created kind/], '... a secret key is listed only: no content is kept' );

    my ( $certs, $ka, $all, $err, $entries ) = main::jks_list( $KT_SEC, 'JCEKS', 'storepw', 'keypw1' );
    is( $err, undef, 'jks_list: no error' );
    is_deeply( [ sort @$all ], [qw/aeskey ca eckey mackey/], '... all four aliases' );
    is_deeply( $ka, ['eckey'], '... one private-key alias' );
    is( scalar @$certs, 2, '... two certificates (key entry and trusted certificate)' );
    my %slot = map { $_->{alias} => $_ } @$entries;
    ok( $slot{aeskey}{is_secret} && !$slot{aeskey}{is_key} && !@{ $slot{aeskey}{certs} },
        '... a secret key is marked as such and has no certificate' );
    ok( !$slot{eckey}{is_secret} && $slot{eckey}{is_key}, '... the key pair is not' );
}

SKIP: {
    skip 'no set holds a JCEKS with secret keys', 12 unless defined $KT_SEC;
    # the object stream is followed strictly: anything else is refused
    my $at = index( $KT_SEC, "\xAC\xED\x00\x05" );
    cmp_ok( $at, '>', 0, 'the fixture holds a serialised Java object' );
    my $end = main::_jks_skip_sealed( \$KT_SEC, $at );
    cmp_ok( $end, '>', $at + 100, '_jks_skip_sealed: returns the offset behind the object' );
    ok( !eval { main::_jks_skip_sealed( \( substr( $KT_SEC, 0, $end - 10 ) ), $at ); 1 }, '... a cut-off object is refused' );
    like( $@, qr/^truncated secret-key entry in keystore/, '... with the reason' );
    ok( !eval { main::_jks_skip_sealed( \"\x00\x00\x00\x00\x73\x70", 0 ); 1 }, '... data that is no object stream is refused' );
    like( $@, qr/not a serialised Java object \(stream header\)/, '... with the reason' );
    ok( !eval { main::_jks_skip_sealed( \"\xAC\xED\x00\x05\x7B", 0 ); 1 }, '... an element the reader does not know is refused' );
    like( $@, qr/not a serialised Java object \(element 0x7b\)/, '... with the reason' );
    ok( !eval { main::_jks_skip_sealed( \"\xAC\xED\x00\x05\x74\x00\x01a", 0 ); 1 }, '... a stream that holds no object is refused' );
    my $deep = "\xAC\xED\x00\x05" . ( "\x75\x72\x00\x02[L" . ( "\0" x 8 ) . "\x02\x00\x00\x78\x70\x00\x00\x00\x01" )
             . ( "\x75\x71\x00\x7E\x00\x00\x00\x00\x00\x01" x 40 );
    ok( !eval { main::_jks_skip_sealed( \$deep, 0 ); 1 }, '... deep nesting ends in a refusal, not in a runaway' );

    # a secret-key entry belongs to JCEKS only
    my $jks = "\xFE\xED\xFE\xED" . pack( 'N2', 2, 1 ) . pack( 'N', 3 ) . pack( 'n', 1 ) . 'a' . ( "\0" x 8 );
    ok( !eval { main::_jks_parse( $jks, 'x', 'x' ); 1 }, 'entry type 3 in a JKS store is refused' );
    like( $@, qr/^unknown keystore entry type 3/, '... as an unknown entry type' );
}

# ---- DSA keys are stored as PKCS#8 (L3) ---------------------------------------
SKIP: {
    skip 'Crypt::PK::DSA not installed', 6 unless eval { require Crypt::PK::DSA; 1 };
    my $pk = Crypt::PK::DSA->new; $pk->generate_key( 20, 64 );
    my $p8 = main::_jks_pkcs8($pk);
    my ( undef, $seq )      = main::_jks_dtlv( $p8, 0 );
    my ( $t1, $ver, $o1 )   = main::_jks_dtlv( $seq, 0 );
    my ( $t2, $alg, $o2 )   = main::_jks_dtlv( $seq, $o1 );
    my ( $t3, $key, $o3 )   = main::_jks_dtlv( $seq, $o2 );
    is( join( ' ', $t1, unpack( 'H*', $ver ), $t2, $t3 ), '2 00 48 4', 'DSA: PrivateKeyInfo is version 0, algorithm, OCTET STRING' );
    my ( $ta, $oid, $oa )   = main::_jks_dtlv( $alg, 0 );
    is( unpack( 'H*', $oid ), '2a8648ce380401', '... the algorithm is id-dsa (1.2.840.10040.4.1)' );
    my ( $tp, $par )        = main::_jks_dtlv( $alg, $oa );
    my $n = 0; for ( my $o = 0; $o < length $par; ) { ( my $t, undef, $o ) = main::_jks_dtlv( $par, $o ); $n++ if $t == 2; }
    is( "$tp $n", '48 3', '... with p, q and g as its parameters' );
    my ( $tx, $x, $ox )     = main::_jks_dtlv( $key, 0 );
    ok( $tx == 2 && $ox == length $key, '... and x alone as the key' );
    my $h = $pk->key2hash;
    ( my $xh = lc unpack( 'H*', $x ) ) =~ s/^(?:00)+//; ( my $want = lc $h->{x} ) =~ s/^0+//; $xh =~ s/^0+//;
    is( $xh, $want, '... the same x as in the key' );
    my $ent  = [ { kind => 'key', alias => 'dsa', pkcs8 => $p8, chain => [ $CERT_DER ] } ];
    my $got  = main::_jks_parse( main::_jks_build( 'JCEKS', $ent, $STOREPW, $KEYPW ), $STOREPW, $KEYPW );
    is( $got->{entries}[0]{pkcs8}, $p8, '... and it round-trips through a keystore' );
}

# ---- make_jks: the password rules Java has -------------------------------------
{
    my $key_pem  = main::_jks_pem_key( $KEY_PKCS8 );
    my $leaf_pem = main::_jks_pem_cert( $CERT_DER );
    my ( $b, $e ) = main::make_jks( $key_pem, $leaf_pem, '', 'cn', 'short', 'al', 'JKS' );
    ok( !defined $b && $e =~ /^A new keystore needs a password of at least 6 characters \(the minimum of Java's keytool/, 'make_jks: a password of 5 characters is refused for a new keystore' );
    ( $b, $e ) = main::make_jks( $key_pem, $leaf_pem, '', 'cn', undef, 'al', 'JKS' );
    ok( !defined $b && $e =~ /at least 6 characters/, '... and so is none' );
    ( $b, $e ) = main::make_jks( $key_pem, $leaf_pem, '', 'cn', "\xC3\xA4\xC3\xB6\xC3\xBC\xC3\x9F\xE2\x82\xAC", 'al', 'JKS' );
    ok( !defined $b && $e =~ /at least 6 characters/, '... characters are counted, not octets (5 umlauts are 5)' );
    my $uml = "p\xC3\xA4ssw\xC3\xB6rd";
    ( $b, $e ) = main::make_jks( $key_pem, $leaf_pem, '', 'cn', $uml, 'al', 'JCEKS' );
    ok( !defined $b && $e =~ /^A JCEKS keystore takes only printable ASCII characters in the password of a key/,
        'make_jks: JCEKS with a non-ASCII password is refused (Java could not open the key)' );
    ( $b, $e ) = main::make_jks( $key_pem, $leaf_pem, '', 'cn', $uml, 'al', 'JKS' );
    ok( defined $b && !defined $e, '... JKS takes the same password' );
    ok( $b && main::_jks_parse( $b, $uml, $uml )->{entries}[0]{pkcs8} eq $KEY_PKCS8, '... and the store opens with it' );
    ( $b, $e ) = main::make_jks( 'no key', $leaf_pem, '', 'cn', 'secret1', 'al', 'JKS' );
    ok( !defined $b && $e eq 'could not read the private key', 'make_jks: input that is no key is refused' );
    ( $b, $e ) = main::make_jks( $key_pem, '', '', 'cn', 'secret1', 'al', 'JKS' );
    ok( !defined $b && $e eq 'no leaf certificate to store with the key', 'make_jks: a key without a certificate is refused' );
}

# ---- reading has no minimum password length ------------------------------------
# 6 characters is keytool's rule for a NEW password. A keystore that exists is
# opened with whatever password it has (Java's KeyStore API does the same).
{
    for my $st ( qw( JKS JCEKS ) ) {
        for my $pw ( 'abc', 'a' ) {
            my $ent  = [ { kind => 'key', alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ];
            my $blob = main::_jks_build( $st, $ent, $pw, $pw );
            my ( $certs, $ka, $all, $err ) = main::jks_list( $blob, $st, $pw );
            ok( !defined $err && @$ka == 1, "$st with a password of " . length($pw) . ' character(s): listed' );
            is( main::_jks_parse( $blob, $pw, $pw )->{entries}[0]{pkcs8}, $KEY_PKCS8, '... and its key opens' );
        }
    }
}

# ---- jks_extract_key: one key by alias ------------------------------------------
{
    # the component builder is not under test here: hand back what it is given
    no warnings 'redefine', 'once';
    local *main::pem_components = sub { return { blocks => $_[0] } };
    my $ent  = [ { kind => 'key',  alias => 'srv',  pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] },
                 { kind => 'cert', alias => 'root', der   => $CERT_DER } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( $c, $err ) = main::jks_extract_key( $blob, $STOREPW, $KEYPW, 'srv' );
    is( $err, undef, 'jks_extract_key: the key of an alias is handed on' );
    like( $c->{blocks}[0], qr/^-----BEGIN PRIVATE KEY-----/, '... as PKCS#8 PEM' );
    like( $c->{blocks}[1], qr/^-----BEGIN CERTIFICATE-----/, '... with its certificate' );
    ( $c, $err ) = main::jks_extract_key( $blob, $STOREPW, 'WRONGKEY', 'srv' );
    ok( !defined $c && $err eq 'Wrong key password for this alias.', '... a wrong key password is named as such' );
    ( $c, $err ) = main::jks_extract_key( $blob, $STOREPW, $KEYPW, 'root' );
    ok( !defined $c && $err eq "no private-key entry for alias 'root'", '... a certificate alias has no key' );
    # an alias is only compared: any characters are fine, nothing is run with it
    my $odd  = "-J-showversion my key \xC3\xA4";
    $blob = main::_jks_build( 'JKS', [ { kind => 'key', alias => $odd, pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ], $STOREPW, $KEYPW );
    ( $c, $err ) = main::jks_extract_key( $blob, $STOREPW, $KEYPW, $odd );
    ok( $c && !defined $err, '... an alias with blanks, a leading dash and an umlaut is extracted like any other' );

    # a JCEKS key that asks for more than the cost limit: the refusal sentence, not "wrong password"
    $blob = main::_jks_build( 'JCEKS', $ent, $STOREPW, $KEYPW );
    my $n = ( $blob =~ s/\x02\x03\x03\x0D\x40/\x02\x03\x7F\xFF\xFF/ );      # 200,000 -> 8,388,607 iterations
    is( $n, 1, 'the iteration count of the fixture is raised above the limit' );
    substr( $blob, -20 ) = Crypt::Digest::SHA1::sha1( main::_jks_pw16($STOREPW) . $JKS_MAC_SALT . substr( $blob, 0, -20 ) );
    ( $c, $err ) = main::jks_extract_key( $blob, $STOREPW, $KEYPW, 'srv' );
    is( $err, 'This keystore asks for 8,388,607 key-derivation iterations; more than 5,000,000 are refused.',
        'jks_extract_key: a key above the cost limit comes back with the refusal, not as a wrong password' );
    my ( undef, $ka, undef, $lerr ) = main::jks_list( $blob, 'JCEKS', $STOREPW, $KEYPW );
    ok( !defined $lerr && @$ka == 1, '... and the store is still listed' );
}

done_testing();
