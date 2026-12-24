#
# t/98-jks.t - unit tests for the pure-Perl Java KeyStore (JKS / JCEKS) codec
# and its decode/export glue (a CryptX-only alternative to Java keytool).
#
# The codec was additionally cross-checked byte-for-byte against real keytool
# during development (keytool reads the stores this writes, and this parses the
# stores keytool writes, with store MAC + private-key decryption verified both
# ways). The always-on tests below need only CryptX; the keytool-interop block
# runs only where a `keytool` binary is on PATH.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Spec ();
require "$FindBin::Bin/testlib.pl";

unless ( eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::Ed25519;
                require Crypt::Mode::CBC; require Crypt::Digest::SHA1; require Crypt::Digest::MD5;
                require Crypt::PRNG; require MIME::Base64; 1 } )
{
    plan skip_all => 'CryptX not installed';
}

# Globals the extracted codec subs reference.
our $HAVE_PK = 1;
our ( $JKS_OID_JKS, $JKS_OID_JCEKS, $JKS_OID_RSA, $JKS_OID_EC, $JKS_MAC_SALT );
$JKS_OID_JKS   = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x11,1,1 );
$JKS_OID_JCEKS = pack( 'C*', 0x2B,6,1,4,1,0x2A,2,0x13,1 );
$JKS_OID_RSA   = pack( 'C*', 0x2A,0x86,0x48,0x86,0xF7,0x0D,1,1,1 );
$JKS_OID_EC    = pack( 'C*', 0x2A,0x86,0x48,0xCE,0x3D,2,1 );
$JKS_MAC_SALT  = 'Mighty Aphrodite';

main::load_decls(
    'sub _jks_dlen', 'sub _jks_der', 'sub _jks_dseq', 'sub _jks_doct', 'sub _jks_dint', 'sub _jks_dtlv', 'sub _jks_oid',
    'sub _jks_pw16', 'sub _jks_pw7', 'sub _jks_have',
    'sub _jks_jprotect', 'sub _jks_junprotect',
    'sub _jks_kdf', 'sub _jks_cprotect', 'sub _jks_cunprotect',
    'sub _jks_epki', 'sub _jks_pkcs8', 'sub _jks_parse', 'sub _jks_build',
    'sub _jks_pem', 'sub _jks_pem_cert', 'sub _jks_pem_key', 'sub _jks_list_perl',
    'sub load_pk', 'sub extract_blocks', 'sub _alias_safe', 'sub _jks_alias', 'sub make_jks_perl',
);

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

# ---- _jks_list_perl contract (certs PEM, key aliases, all aliases, entries) --
{
    my $ent  = [ { kind => 'key',  alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] },
                 { kind => 'cert', alias => 'root', der => $CERT_DER } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( $certs, $ka, $all, $err, $entries ) = main::_jks_list_perl( $blob, 'JKS', $STOREPW, $KEYPW );
    ok( !$err, '_jks_list_perl: no error on a good store' );
    is( scalar @$ka,  1, '_jks_list_perl: one key alias' );
    is( $ka->[0], 'srv', '_jks_list_perl: key alias name' );
    is( scalar @$all, 2, '_jks_list_perl: two aliases total' );
    is( scalar @$certs, 2, '_jks_list_perl: two certificates (chain + trusted)' );
    like( $certs->[0], qr/BEGIN CERTIFICATE/, '_jks_list_perl: certificates are PEM' );
    is( scalar @$entries, 2, '_jks_list_perl: two entry slots' );
    is( $entries->[0]{is_key}, 1, '_jks_list_perl: first slot is the key entry' );
}

# ---- listing needs only the store password (wrong key password still lists) --
{
    my $ent  = [ { kind => 'key', alias => 'srv', pkcs8 => $KEY_PKCS8, chain => [ $CERT_DER ] } ];
    my $blob = main::_jks_build( 'JKS', $ent, $STOREPW, $KEYPW );
    my ( $certs, $ka, $all, $err ) = main::_jks_list_perl( $blob, 'JKS', $STOREPW, 'WRONGKEY' );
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
    my ( undef, undef, undef, $err ) = main::_jks_list_perl( $blob, 'JKS', 'WRONGSTORE', 'WRONGSTORE' );
    ok( $err, 'wrong store password rejected by the store MAC' );
}

# ---- bad magic is rejected ----------------------------------------------------
{
    my ( undef, undef, undef, $err ) = main::_jks_list_perl( "\x00\x01\x02\x03rubbish", 'JKS', $STOREPW );
    ok( $err, 'a non-keystore blob is rejected' );
}

# ---- export path: make_jks_perl() via load_pk() (PEM in -> keystore out) -----
# Regression guard: make_jks_perl must take the KEY OBJECT from load_pk's
# ( $pk, $class ) list, not the class-name string a scalar assignment would grab
# (that produced "could not encode the private key (PKCS#8)").
{
    my $key_pem  = main::_jks_pem_key( $KEY_PKCS8 );    # PKCS#8 PEM of the embedded key
    my $leaf_pem = main::_jks_pem_cert( $CERT_DER );
    for my $st ( qw( JKS JCEKS ) ) {
        my ( $bytes, $err ) = main::make_jks_perl( $key_pem, $leaf_pem, '', 'CN=export', $STOREPW, 'mykey', $st );
        ok( !$err, "make_jks_perl/$st: no error on a PEM key" ) or diag("err=$err");
        ok( $bytes && length $bytes, "make_jks_perl/$st: produced keystore bytes" );
        my $got = main::_jks_parse( $bytes, $STOREPW, $STOREPW );
        ok( $got->{mac_ok}, "make_jks_perl/$st: output round-trips (MAC ok)" );
        my ($ke) = grep { $_->{kind} eq 'key' } @{ $got->{entries} };
        my $pk = Crypt::PK::RSA->new;
        ok( $ke && eval { $pk->import_key( \$ke->{pkcs8} ); 1 }, "make_jks_perl/$st: stored key re-imports" );
        is( $ke->{chain}[0], $CERT_DER, "make_jks_perl/$st: leaf certificate stored" );
    }
}

# ================= keytool interop (only where keytool exists) =================
SKIP: {
    my $keytool = '';
    for my $p ( split /:/, ( $ENV{PATH} || '' ) ) { if ( -x "$p/keytool" ) { $keytool = "$p/keytool"; last; } }
    skip 'keytool not on PATH', 16 unless $keytool;

    require File::Temp;
    local $ENV{JAVA_TOOL_OPTIONS};
    delete $ENV{JAVA_TOOL_OPTIONS};

    # Run keytool with stderr discarded (JDK prints format warnings there) and
    # return its exit code; used for both genkeypair and importkeystore.
    my $kt = sub {
        my @cmd = ( $keytool, @_ );
        my $pid = open( my $out, '-|' );
        return 127 unless defined $pid;
        if ( !$pid ) { open STDERR, '>', File::Spec->devnull; exec @cmd; exit 127; }
        local $/; my $junk = <$out>; close $out; return $? >> 8;
    };
    my %alg = ( RSA => [ '-keyalg', 'RSA', '-keysize', '2048' ],
                EC  => [ '-keyalg', 'EC',  '-groupname', 'secp256r1' ] );
    my %cls = ( RSA => 'Crypt::PK::RSA', EC => 'Crypt::PK::ECC' );

    # Full cycle per key algorithm and store type:
    #   keytool writes -> we read + decrypt -> we re-wrap the key (_jks_pkcs8)
    #   and re-serialise (_jks_build) with the matching cert -> keytool reads
    #   and fully decodes it (-importkeystore forces private-key decryption).
    for my $ktype ( qw( RSA EC ) ) {
        for my $stype ( qw( JKS JCEKS ) ) {
            my $dir = File::Temp::tempdir( CLEANUP => 1 );
            my $ks  = "$dir/kt.$stype";
            my $rc  = $kt->( '-genkeypair', '-noprompt', '-alias', 'mykey', @{ $alg{$ktype} },
                '-dname', 'CN=kt-interop', '-validity', '365',
                '-keystore', $ks, '-storetype', $stype,
                '-storepass', $STOREPW, '-keypass', $KEYPW );
            skip "keytool could not create a $ktype/$stype store", 4 if $rc != 0 || ! -s $ks;

            open my $fh, '<:raw', $ks or die $!; local $/; my $blob = <$fh>; close $fh;
            my $st = main::_jks_parse( $blob, $STOREPW, $KEYPW );
            ok( $st->{mac_ok}, "keytool $ktype/$stype: store MAC verifies in pure Perl" );
            my ($ke) = grep { $_->{kind} eq 'key' } @{ $st->{entries} };
            ok( $ke && defined $ke->{pkcs8}, "keytool $ktype/$stype: private key decrypted in pure Perl" );
            my $pk = $cls{$ktype}->new;
            ok( eval { $pk->import_key( \$ke->{pkcs8} ); 1 }, "keytool $ktype/$stype: decrypted key imports" );

            # re-wrap via _jks_pkcs8 (exercises the RSA/EC PKCS#8 encoders) and
            # rebuild with the key's own certificate, then let keytool decode it.
            my $ent = [ { kind => 'key', alias => 'mykey',
                          pkcs8 => main::_jks_pkcs8($pk), chain => $ke->{chain} } ];
            my $out = "$dir/perl.$stype";
            open my $w, '>:raw', $out or die $!; print $w main::_jks_build( $stype, $ent, $STOREPW, $KEYPW ); close $w;
            my $rc2 = $kt->( '-importkeystore', '-noprompt',
                '-srckeystore', $out, '-srcstoretype', $stype,
                '-srcstorepass', $STOREPW, '-srcalias', 'mykey', '-srckeypass', $KEYPW,
                '-destkeystore', "$dir/out.p12", '-deststoretype', 'PKCS12',
                '-deststorepass', $STOREPW, '-destkeypass', $STOREPW );
            is( $rc2, 0, "keytool decodes the pure-Perl-written $ktype key in a $stype store" );
        }
    }
}

done_testing();
