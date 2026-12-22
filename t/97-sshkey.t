#
# t/97-sshkey.t - unit tests for the SSH Key-tools engine (generate / convert
# SSH keys in OpenSSH and PuTTY .ppk format, CryptX-only).
#
# Each generated .ppk is checked by re-parsing it through the engine's own
# PuTTY-faithful loader (_ssh_parse_ppk verifies the Private-MAC exactly as
# PuTTY does, and decrypts the private blob), and every key is round-tripped
# back to a CryptX object so the recovered public key can be compared. These
# formats were additionally cross-checked byte-for-byte against real puttygen
# 0.84 output during development.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# CryptX is required for the whole engine.
unless ( eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::Ed25519;
                require Crypt::PK::Ed448; require Crypt::PK::DSA;
                require Crypt::Mode::CBC; require Crypt::Mac::HMAC;
                require Crypt::Digest::SHA1; require Crypt::Digest::SHA256; require Crypt::PRNG; 1 } )
{
    plan skip_all => 'CryptX (Crypt::PK::* / Crypt::Mode::CBC / ...) not installed';
}

# Globals the extracted engine subs reference.
our $ENABLE_SSH_KEY = 1;
our ( $_SSH_HAVE, $_SSH_ARGON2 );
our ( $SSH_A2_MEM, $SSH_A2_PASS, $SSH_A2_PAR ) = ( 8192, 3, 1 );   # low cost for the test

main::load_decls(
    'sub _ssh_ssh2cx', 'sub _ssh_cx2ssh',
    'sub _ssh_rand', 'sub _ssh_str', 'sub _ssh_mpint', 'sub _ssh_h2b', 'sub _ssh_bfix',
    'sub _ssh_wrap', 'sub _ssh_gs', 'sub _ssh_hx',
    'sub _ssh_rsa_blobs', 'sub _ssh_ec_blobs', 'sub _ssh_ed_blobs', 'sub _ssh_dsa_blobs', 'sub _ssh_blobs_for',
    'sub _ssh_openssh_pub', 'sub _ssh_openssh_priv',
    'sub _ssh_ppk_v2', 'sub _ssh_ppk_v3',
    'sub _ssh_ppk_fld', 'sub _ssh_ppk_blk',
    'sub _ssh_parse_ppk', 'sub _ssh_ppk_to_cryptx', 'sub _ssh_load_any', 'sub _ssh_emit',
    'sub _ssh_have_argon2',
    'sub conv_rand_token',
);

my $have_argon2 = eval { require Crypt::Argon2; 1 } ? 1 : 0;

# Build a fresh CryptX key of each kind.
sub mkkey {
    my $t = shift;
    if    ( $t eq 'rsa' )     { my $k = Crypt::PK::RSA->new;     $k->generate_key( 256, 65537 );  return $k }
    elsif ( $t eq 'dsa' )     { my $k = Crypt::PK::DSA->new;     $k->generate_key( 20, 128 );     return $k }
    elsif ( $t =~ /^nistp/ )  { my $k = Crypt::PK::ECC->new;     $k->generate_key($t);            return $k }
    elsif ( $t eq 'ed448' )   { my $k = Crypt::PK::Ed448->new;   $k->generate_key;                return $k }
    else                      { my $k = Crypt::PK::Ed25519->new; $k->generate_key;                return $k }
}
my %alg_of = ( rsa=>'ssh-rsa', dsa=>'ssh-dss',
               nistp256=>'ecdsa-sha2-nistp256', nistp384=>'ecdsa-sha2-nistp384',
               nistp521=>'ecdsa-sha2-nistp521', ed25519=>'ssh-ed25519', ed448=>'ssh-ed448' );

for my $t ( qw(rsa dsa nistp256 nistp384 nistp521 ed25519 ed448) )
{
    my $pk = mkkey($t);

    # --- PPK v3 plain: re-parse must verify the MAC and recover the alg ---
    my $o3 = _ssh_emit( pk=>$pk, comment=>'decode_cer', pass=>'', ppkver=>3 );
    my ($alg) = eval { _ssh_parse_ppk( $o3->{ppk}, '' ) };
    is( $alg, $alg_of{$t}, "$t: PPK v3 plain parses, MAC ok, alg=$alg_of{$t}" );
    like( $o3->{ppk}, qr/PuTTY-User-Key-File-3:/, "$t: emits a v3 header" );
    like( $o3->{fp},  qr/^SHA256:/,               "$t: fingerprint present" );

    # --- PPK v2 encrypted: parses with the right passphrase, fails with a wrong one ---
    my $o2 = _ssh_emit( pk=>$pk, comment=>'decode_cer', pass=>'secret123', ppkver=>2 );
    my ($a2) = eval { _ssh_parse_ppk( $o2->{ppk}, 'secret123' ) };
    is( $a2, $alg_of{$t}, "$t: PPK v2 encrypted parses with correct passphrase" );
    my $bad = eval { _ssh_parse_ppk( $o2->{ppk}, 'wrongpass' ); 1 };
    ok( !$bad, "$t: PPK v2 wrong passphrase is rejected (MAC check)" );

    # --- public re-imports (except ed448: OpenSSH/CryptX have no ssh-ed448 public) ---
  SKIP: {
        skip 'CryptX has no ssh-ed448 public import', 1 if $t eq 'ed448';
        my $vk = eval { my $x = ref($pk)->new; $x->import_key( \$o3->{pub} ); $x };
        ok( $vk, "$t: public re-imports via CryptX" );
    }
    # private (plain): openssh-key-v1 for all except ed448, which is a PKCS#8 PEM.
    ok( defined $o3->{priv} && length $o3->{priv}, "$t: unencrypted private produced" );
    my $ik = eval { my $x = ref($pk)->new; $x->import_key( \$o3->{priv} ); $x->is_private };
    ok( $ik, "$t: private re-imports (" . ( $t eq 'ed448' ? 'PEM' : 'OpenSSH' ) . ")" );

    # --- conversion round-trip: PPK -> CryptX -> PPK keeps the public stable ---
    my ($pk2) = _ssh_load_any( $o3->{ppk}, '' );
    my $o3b = _ssh_emit( pk=>$pk2, comment=>'decode_cer', pass=>'', ppkver=>3 );
    is( $o3b->{pubtext}, $o3->{pubtext}, "$t: PPK->OpenSSH->PPK public is stable" );

    # --- PPK v3 encrypted (only when Crypt::Argon2 is available) ---
  SKIP: {
        skip 'Crypt::Argon2 not installed', 1 unless $have_argon2;
        my $oe = _ssh_emit( pk=>$pk, comment=>'decode_cer', pass=>'secret123', ppkver=>3 );
        my ($ae) = eval { _ssh_parse_ppk( $oe->{ppk}, 'secret123' ) };
        is( $ae, $alg_of{$t}, "$t: PPK v3 (Argon2id) encrypted parses with correct passphrase" );
    }
}

# secp521r1 conversion stress: its coordinates/scalar have a 0x00 top byte about
# half the time, which broke the component-based re-import. Convert several fresh
# p521 keys so one run reliably exercises the leading-zero case.
for my $i ( 1 .. 8 )
{
    my $pk = mkkey('nistp521');
    my $o  = _ssh_emit( pk=>$pk, comment=>'c', pass=>'', ppkver=>3 );
    my ($pk2) = eval { _ssh_load_any( $o->{ppk}, '' ) };
    my $o2 = $pk2 && eval { _ssh_emit( pk=>$pk2, comment=>'c', pass=>'', ppkver=>3 ) };
    is( $o2 && $o2->{pubtext}, $o->{pubtext}, "nistp521 conversion round-trip #$i (leading-zero safe)" );
}

# EdDSA + passphrase: the OpenSSH private is withheld (CryptX cannot encrypt it),
# while RSA/ECDSA/DSA get an encrypted PEM private.
for my $et ( qw(ed25519 ed448) )
{
    my $ed = _ssh_emit( pk=>mkkey($et), comment=>'c', pass=>'secret123', ppkver=>2 );
    ok( !defined $ed->{priv},             "$et + passphrase: OpenSSH private withheld" );
    is( $ed->{priv_note}, 'eddsa_no_enc', "$et + passphrase: priv_note set" );
}
# Ed448 unencrypted: private is a PKCS#8 PEM (OpenSSH has no ssh-ed448).
{
    my $e4 = _ssh_emit( pk=>mkkey('ed448'), comment=>'c', pass=>'', ppkver=>3 );
    is( $e4->{priv_fmt}, 'pem', 'Ed448 unencrypted: private is PKCS#8 PEM' );
    like( $e4->{priv}, qr/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'Ed448 PEM private looks like a PEM' );
    my $ok = eval { my $x = Crypt::PK::Ed448->new; $x->import_key( \$e4->{priv} ); $x->is_private };
    ok( $ok, 'Ed448 PEM private re-imports via CryptX' );
}
{

    my $rsa = _ssh_emit( pk=>mkkey('rsa'), comment=>'c', pass=>'secret123', ppkver=>2 );
    ok( defined $rsa->{priv} && $rsa->{priv_enc}, 'RSA + passphrase: encrypted OpenSSH private produced' );
    my $re = eval { my $x = Crypt::PK::RSA->new; $x->import_key( \$rsa->{priv}, 'secret123' ); $x->is_private };
    ok( $re, 'RSA encrypted OpenSSH private re-imports with the passphrase' );
}

# Converting an OpenSSH private (not a PPK) is also accepted.
{
    my $pk = mkkey('nistp256');
    my $o  = _ssh_emit( pk=>$pk, comment=>'decode_cer', pass=>'', ppkver=>3 );
    my ($pk2) = eval { _ssh_load_any( $o->{priv}, '' ) };
    ok( $pk2, 'OpenSSH private is accepted by _ssh_load_any' );
    my $o2 = eval { _ssh_emit( pk=>$pk2, comment=>'decode_cer', pass=>'', ppkver=>3 ) };
    is( $o2 && $o2->{pubtext}, $o->{pubtext}, 'OpenSSH -> PPK keeps the public key' );
}

done_testing();
