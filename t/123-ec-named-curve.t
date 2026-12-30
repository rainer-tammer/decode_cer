#!/usr/bin/env perl
#
# t/123-ec-named-curve.t - K9: an EC private key leaves the tool with the name
# of its curve.
#
# key_traditional() is the text every private-key download starts from
# (traditional PEM and DER, PKCS#8, encrypted PKCS#8, PKCS#12, keystore). It
# asked CryptX for the form 'private', which writes the curve as its full
# parameters (field, a, b, generator, order). OpenSSL reads that; Java, Windows
# and others do not: Java's keytool answered "Unable to decode key" for a
# PKCS#12 built from such a key (seen with OpenJDK 21 on 2026-12-30; this test
# starts no Java). The key is now written with the curve's OID
# ('private_short'). The SSH key tools did the same for a passphrase-protected
# PEM and follow the same rule.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

plan skip_all => 'CryptX not installed'
    unless eval { require Crypt::PK::ECC; require Crypt::PK::RSA; require Crypt::PK::Ed25519; require MIME::Base64; 1 };

main::load_decls('sub key_traditional');
my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };

my $PRIME_FIELD = pack 'H*', '2a8648ce3d0101';          # id-prime-field: only explicit parameters carry it
my %OID = ( secp256r1 => '2a8648ce3d030107', secp384r1 => '2b81040022', secp521r1 => '2b81040023',
            secp256k1 => '2b8104000a', brainpoolP256r1 => '2b2403030208010107' );
sub der_of { my $pem = shift; $pem =~ s/-----[^-]+-----//g; return MIME::Base64::decode_base64($pem); }

#--- 1. every named curve is written by name -----------------------------------------
for my $curve ( sort keys %OID )
{
    my $pk = Crypt::PK::ECC->new; $pk->generate_key($curve);
    my $pem = key_traditional($pk);
    like( $pem, qr/\A-----BEGIN EC PRIVATE KEY-----\n/, "$curve: traditional (SEC1) PEM" );
    my $der = der_of($pem);
    cmp_ok( index( $der, pack( 'H*', $OID{$curve} ) ), '>', 0, "$curve: the key names its curve (OID)" );
    is( index( $der, $PRIME_FIELD ), -1, "$curve: no explicit curve parameters" );
    cmp_ok( length $der, '<', 300, "$curve: and has the size of a named-curve key (" . length($der) . ' octets)' );
    my $back = Crypt::PK::ECC->new( \$pem );
    is( $back->key2hash->{k}, $pk->key2hash->{k}, "$curve: the same key is read back" );
    # what CryptX writes by default, for comparison: this is the form that was sent out
    cmp_ok( index( der_of( $pk->export_key_pem('private') ), $PRIME_FIELD ), '>', 0,
            "$curve: (CryptX's own 'private' form carries explicit parameters)" );
}

#--- 2. other key types are untouched ---------------------------------------------------
{
    my $rsa = Crypt::PK::RSA->new; $rsa->generate_key(128);
    like( key_traditional($rsa), qr/\A-----BEGIN RSA PRIVATE KEY-----/, 'RSA: traditional PEM as before' );
    is( key_traditional($rsa), $rsa->export_key_pem('private'), '... byte for byte what CryptX writes' );
    my $ed = Crypt::PK::Ed25519->new; $ed->generate_key;
    like( key_traditional($ed), qr/\A-----BEGIN PRIVATE KEY-----/, 'Ed25519: PKCS#8 PEM as before' );
}

#--- 3. a curve without a name keeps its parameters ---------------------------------------
{
    # stands in for a curve CryptX cannot name: 'private_short' fails, 'private' is used
    my $pk = Crypt::PK::ECC->new; $pk->generate_key('secp256r1');
    no warnings 'redefine';
    my $orig = \&Crypt::PK::ECC::export_key_pem;
    local *Crypt::PK::ECC::export_key_pem = sub { my ( $s, $form, @r ) = @_; die "no OID\n" if $form eq 'private_short'; return $orig->( $s, $form, @r ); };
    my $pem = key_traditional($pk);
    like( $pem, qr/\A-----BEGIN EC PRIVATE KEY-----/, 'a curve that cannot be written by name: the key is still exported' );
    cmp_ok( index( der_of($pem), $PRIME_FIELD ), '>', 0, '... with its full parameters, as before' );
}

#--- 4. the SSH key tools follow the same rule ----------------------------------------------
like( $src, qr/\$cls eq 'Crypt::PK::ECC'\s+\? eval \{ \$a\{pk\}->export_key_pem\('private_short', \$pass, 'AES-256-CBC'\) \} : undef;/,
      'SSH key tools: a passphrase-protected EC key is written with the named curve' );
like( $src, qr/\$pem = eval \{ \$a\{pk\}->export_key_pem\('private', \$pass, 'AES-256-CBC'\) \}\s+unless defined \$pem && length \$pem;/,
      '... and falls back to the full form only when that fails' );
{
    my $pk  = Crypt::PK::ECC->new; $pk->generate_key('secp384r1');
    my $pem = $pk->export_key_pem( 'private_short', 'secret', 'AES-256-CBC' );
    like( $pem, qr/Proc-Type: 4,ENCRYPTED/, 'CryptX encrypts the named-curve form as well' );
    my $back = Crypt::PK::ECC->new( \$pem, 'secret' );
    is( $back->key2hash->{k}, $pk->key2hash->{k}, '... and it opens with the passphrase' );
    is( index( der_of( $back->export_key_pem('private_short') ), $PRIME_FIELD ), -1, '... as a named-curve key' );
}

#--- 5. no other place writes an EC key in the full form -------------------------------------
{
    my @full = $src =~ /^(.*export_key_pem\(\s*'private'.*)$/mg;
    is( scalar @full, 3, "three places still name the form 'private'" );
    is( scalar( grep { /return eval \{ \$pk->export_key_pem\('private'\) \};|unless defined \$pem && length \$pem;|^\s+\$pem = eval|\$priv = eval \{ \$a\{pk\}->export_key_pem\('private'\) \};/ } @full ), 3,
        '... the two fallbacks and the Ed448 export, where no curve is written' );
}

#--- 6. openssl agrees -------------------------------------------------------------------------
SKIP: {
    my $openssl = find_openssl();
    skip 'openssl not found', 6 unless $openssl;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my $run = sub { my $cmd = shift; my $o = `$cmd 2>&1`; return ( $? >> 8, $o ) };
    for my $curve (qw/secp256r1 secp384r1/)
    {
        my $pk = Crypt::PK::ECC->new; $pk->generate_key($curve);
        { open my $w, '>', "$d/$curve.key" or die $!; print $w key_traditional($pk); close $w; }
        my ( $rc, $o ) = $run->(qq{"$openssl" pkey -in "$d/$curve.key" -text -noout});
        like( $o, qr/^ASN1 OID: /m, "openssl: the $curve key is a named-curve key" );
        unlike( $o, qr/Field Type|Generator/, '... without explicit parameters' );
        ( $rc, $o ) = $run->(qq{"$openssl" pkcs8 -topk8 -nocrypt -in "$d/$curve.key" -out "$d/$curve.p8"});
        ( $rc, $o ) = $run->(qq{"$openssl" pkey -in "$d/$curve.p8" -text -noout});
        ok( $o =~ /^ASN1 OID: /m && $o !~ /Field Type/, "... and stays one as PKCS#8" );

    }
}

done_testing();
