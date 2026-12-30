#
# t/18-jks-import.t - reading a Java KeyStore that the real keytool wrote.
#
# The tool reads JKS and JCEKS itself (jks_detect_type, jks_list,
# jks_extract_key); it starts no Java, and neither does this test. The
# keystore is reference data (kt_two.jks of every set in t/data/jks, written
# by tools/gen_reference_keystore.pl): keytool wrote it with TWO private keys
# under DIFFERENT key passwords plus a trusted certificate. Checked per set:
#   * magic detection,
#   * Tier A lists all certificates and both key aliases with the store
#     password alone, grouped per alias,
#   * Tier B hands out one key by alias with its key password, and it is the
#     key of that alias (its public key is in the certificate),
#   * a wrong store or key password is reported as such.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";
require "$FindBin::Bin/jks-fixtures.pl";

plan skip_all => 'CryptX not installed'
    unless eval { require Crypt::PK::ECC; require Crypt::Digest::SHA1; require Crypt::Digest::MD5;
                  require Crypt::Mode::CBC; require Crypt::PRNG; require MIME::Base64; 1 };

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
main::load_decls( main::jks_decls(), 'sub jks_detect_type' );
# jks_extract_key hands the PEM blocks to the component builder, which is not
# under test here: keep what it is given.
sub pem_components { return { blocks => $_[0] } }

my $STORE = 'storepw';
my $KP1   = 'keypw1';
my $KP2   = 'keypw2';

# the DER of a PEM certificate: the public point of its key is in it as it is
sub pub_of_cert { my $pem = shift; $pem =~ s/-----[^-]+-----//g; return MIME::Base64::decode_base64($pem); }

my @sets = main::jks_fixture_sets();
ok( scalar @sets, 'reference keystores are there: ' . join( ', ', map { "$_ (" . main::jks_fixture_info($_) . ')' } @sets ) );
for my $set (@sets)
{
    my $der = main::jks_fixture( 'kt_two.jks', $set );
    if ( !defined $der ) { note("$set: no kt_two.jks in this set"); next; }
    note( "set $set: " . main::jks_fixture_info($set) );

    # --- magic detection ------------------------------------------------------
    is( jks_detect_type($der), 'JKS', 'JKS magic detected' );
    is( jks_detect_type("\xCE\xCE\xCE\xCE...."), 'JCEKS', 'JCEKS magic detected' );
    is( jks_detect_type("\x30\x82abc"), undef, 'PKCS#12 (0x30) is not a JKS' );

    # --- Tier A: list with the store password alone -------------------------------
    my ( $certs, $keys, $all, $err, $entries ) = jks_list( $der, 'JKS', $STORE );
    is( $err, undef, 'jks_list succeeds with the store password' );
    is( scalar @$certs, 3, 'all three certificates listed (2 key leafs + 1 trusted)' );
    is( scalar @$keys, 2, 'two private-key aliases found' );
    is_deeply( [ sort @$keys ], [ 'otherkey', 'serverkey' ], 'key aliases are the two key entries' );
    is_deeply( [ sort @$all ], [ 'otherkey', 'serverkey', 'trustca' ], 'all three aliases are listed' );
    like( join( "\n", @$certs ), qr/-----BEGIN CERTIFICATE-----/, 'certs are PEM' );
    my %slot = map { $_->{alias} => $_ } @$entries;
    is( join( ' ', map { "$_=" . ( $slot{$_}{is_key} ? 'key' : 'cert' ) . ':' . scalar @{ $slot{$_}{certs} } } sort keys %slot ),
        'otherkey=key:1 serverkey=key:1 trustca=cert:1', 'each alias with its kind and its certificates' );

    # wrong store password is reported, nothing leaks
    my ( undef, undef, undef, $serr ) = jks_list( $der, 'JKS', 'wrongpw' );
    like( $serr, qr/store password|integrity/i, 'wrong store password reported' );

    # --- Tier B: one key by alias with its key password ---------------------------
    my ( $c, $kerr ) = jks_extract_key( $der, $STORE, $KP1, 'serverkey' );
    is( $kerr, undef, 'serverkey handed out with its key password' );
    like( $c->{blocks}[0], qr/\A-----BEGIN PRIVATE KEY-----/, '... as a PKCS#8 PEM key' );
    like( $c->{blocks}[1], qr/\A-----BEGIN CERTIFICATE-----/, '... with its certificate' );
    my $n1 = Crypt::PK::ECC->new( \$c->{blocks}[0] )->key2hash->{pub_x};
    cmp_ok( index( uc unpack( 'H*', pub_of_cert( $c->{blocks}[1] ) ), uc $n1 ), '>', 0,
            '... and it is the key of that certificate (its public point is in it)' );

    # second key, under its OWN different password
    my ( $c2, $kerr2 ) = jks_extract_key( $der, $STORE, $KP2, 'otherkey' );
    is( $kerr2, undef, 'otherkey handed out with its own (different) key password' );
    my $n2 = Crypt::PK::ECC->new( \$c2->{blocks}[0] )->key2hash->{pub_x};
    isnt( $n2, $n1, '... and it is another key' );
    cmp_ok( index( uc unpack( 'H*', pub_of_cert( $c2->{blocks}[1] ) ), uc $n2 ), '>', 0, '... the key of its own certificate' );

    # wrong key password is reported as a key-password error, not a store error
    my ( $bad, $berr ) = jks_extract_key( $der, $STORE, 'nope', 'serverkey' );
    is( $bad, undef, 'no key on a wrong key password' );
    like( $berr, qr/key password/i, 'wrong key password reported as such' );
    ( $bad, $berr ) = jks_extract_key( $der, $STORE, $KP2, 'serverkey' );
    like( $berr, qr/key password/i, 'the password of the other key does not open this one' );
    ( $bad, $berr ) = jks_extract_key( $der, $STORE, $KP1, 'trustca' );
    is( $berr, "no private-key entry for alias 'trustca'", 'a trusted certificate has no key to hand out' );
}

done_testing();
