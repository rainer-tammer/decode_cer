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
main::load_decls( main::kdf_decls() );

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
our ( $_SSH_HAVE, $_SSH_ARGON2, $_SSH_BCRYPT );
our $SSH_BCRYPT_ROUNDS = 4;                                        # low cost for the test
our ( $SSH_A2_MEM, $SSH_A2_PASS, $SSH_A2_PAR ) = ( 8192, 3, 1 );   # low cost for the test

main::load_decls(
    'sub _ssh2_blocks', 'sub _ssh2_first_body',
    'sub _nist_key_status', 'sub _curve256_tier', 'sub _ssh_key_rating', 'sub _ssh_rate_from_meta',
    'sub _ssh_ssh2cx', 'sub _ssh_cx2ssh',
    'sub _ssh_rand', 'sub _ssh_str', 'sub _ssh_mpint', 'sub _ssh_h2b', 'sub _ssh_bfix',
    'sub _ssh_wrap', 'sub _ssh_gs', 'sub _ssh_hx',
    'sub _ssh_rsa_blobs', 'sub _ssh_ec_blobs', 'sub _ssh_ed_blobs', 'sub _ssh_dsa_blobs', 'sub _ssh_blobs_for',
    'sub _ssh_openssh_pub', 'sub _ssh_openssh_priv',
    'sub _ssh_ppk_v2', 'sub _ssh_ppk_v3',
    'sub _ssh_ppk_fld', 'sub _ssh_ppk_blk',
    'sub _ssh_parse_ppk', 'sub _ssh_ppk_to_cryptx', 'sub _ssh_load_any', 'sub _ssh_emit',
    'sub _ssh_have_argon2', 'sub _ssh_have_bcrypt',
    'sub _ssh_openssh_v1_decrypt', 'sub _ssh_openssh_v1_plain',
    'sub conv_rand_token',
    'sub _ssh_fp', 'sub _ssh_keybits', 'sub _ssh_pub_info',
    'sub _ssh_openssh_v1_pub', 'sub _ssh_openssh_v1_comment', 'sub _ssh_sk_app', 'sub _ssh_sk_flags', 'sub _ssh_decode_meta',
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

# A passphrase: RSA / DSA / ECDSA / Ed25519 get the encrypted openssh-key-v1 file
# (t/136-ssh-openssh-enc.t looks at that file). Ed448, which OpenSSH does not
# know, has no such form: its OpenSSH private key is withheld.
{
    my $ed = _ssh_emit( pk=>mkkey('ed448'), comment=>'c', pass=>'secret123', ppkver=>2 );
    ok( !defined $ed->{priv},             'ed448 + passphrase: OpenSSH private withheld' );
    is( $ed->{priv_note}, 'eddsa_no_enc', 'ed448 + passphrase: priv_note set' );
  SKIP: {
        skip 'this CryptX has no bcrypt key derivation', 3 unless _ssh_have_bcrypt();
        my $e5 = _ssh_emit( pk=>mkkey('ed25519'), comment=>'c', pass=>'secret123', ppkver=>2 );
        like( $e5->{priv} // '', qr/\A-----BEGIN OPENSSH PRIVATE KEY-----/, 'ed25519 + passphrase: an OpenSSH private key is written' );
        ok( $e5->{priv_enc}, '... marked as encrypted' );
        is( $e5->{priv_note}, undef, '... with no note about a missing or weaker file' );
    }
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
    my ($re) = eval { _ssh_load_any( $rsa->{priv}, 'secret123' ) };
    ok( $re && $re->is_private, 'RSA encrypted OpenSSH private is read back with the passphrase' );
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

#----------------------------------------------------------------------------
# Decode key: inspect OpenSSH / PuTTY keys (public or private) and report their
# type, size, comment, fingerprints, MAC verdict and public key.
#----------------------------------------------------------------------------
{
    require Crypt::Digest::MD5;
    my %gen = (
        'ssh-rsa'             => sub { my $k = Crypt::PK::RSA->new; $k->generate_key( 256, 65537 ); $k },
        'ecdsa-sha2-nistp384' => sub { my $k = Crypt::PK::ECC->new; $k->generate_key('secp384r1'); $k },
        'ssh-ed25519'         => sub { my $k = Crypt::PK::Ed25519->new; $k->generate_key; $k },
        'ssh-ed448'           => sub { my $k = Crypt::PK::Ed448->new; $k->generate_key; $k },
        'ssh-dss'             => sub { my $k = Crypt::PK::DSA->new; $k->generate_key( 20, 128 ); $k },
    );
    for my $want ( sort keys %gen ) {
        my $pk = $gen{$want}->();
        my ( $alg, $pub, $ppkpriv, $fields ) = _ssh_blobs_for($pk);
        my $e = _ssh_emit( pk => $pk, comment => "u\@h", pass => '', ppkver => 3 );

        # (a) public key line (authorized_keys)
        my $mp = _ssh_decode_meta( $e->{pubtext}, '' );
        is( $mp->{alg}, $want, "decode: public-line type ($want)" );
        is( $mp->{haspriv}, 0, "decode: public-line has no private ($want)" );
        like( $mp->{fp256}, qr/^SHA256:[A-Za-z0-9+\/]+$/, "decode: SHA256 fp ($want)" );
        like( $mp->{fpmd5}, qr/^MD5:([0-9a-f]{2}:){15}[0-9a-f]{2}$/, "decode: MD5 fp ($want)" );
        like( $mp->{size}, qr/\d+-bit/, "decode: size label ($want)" );

        # (b) private key (OpenSSH openssh-key-v1, or PKCS#8 PEM for Ed448)
        my $mv = _ssh_decode_meta( $e->{priv}, '' );
        is( $mv->{alg}, $want, "decode: private type ($want)" );
        is( $mv->{haspriv}, 1, "decode: private has private ($want)" );
        is( $mv->{fp256}, $mp->{fp256}, "decode: fp matches pub vs priv ($want)" );

        # (c) PPK v3 unencrypted: MAC verifies, comment + fp recovered
        my $ppk = _ssh_ppk_v3( alg => $alg, pub => $pub, priv => $ppkpriv, comment => "u\@h", pass => '' );
        my $m3 = _ssh_decode_meta( $ppk, '' );
        is( $m3->{alg}, $want, "decode: ppk v3 type ($want)" );
        is( $m3->{mac}, 'ok', "decode: ppk v3 unenc MAC ok ($want)" );
        is( $m3->{comment}, 'u@h', "decode: ppk comment ($want)" );
        is( $m3->{fp256}, $mp->{fp256}, "decode: ppk fp matches ($want)" );

        # (d) PPK v3 encrypted: public metadata without the pass, MAC with it
      SKIP: {
            skip "Crypt::Argon2 not installed", 4 unless $have_argon2;
            my $ppke = _ssh_ppk_v3( alg => $alg, pub => $pub, priv => $ppkpriv, comment => "u\@h", pass => 'pw-123' );
            my $nop = _ssh_decode_meta( $ppke, '' );
            is( $nop->{enc}, 1, "decode: ppk v3 enc flagged ($want)" );
            is( $nop->{mac}, 'unverified', "decode: ppk v3 enc unverified w/o pass ($want)" );
            is( $nop->{fp256}, $mp->{fp256}, "decode: ppk v3 enc public fp w/o pass ($want)" );
            my $wp = _ssh_decode_meta( $ppke, 'pw-123' );
            is( $wp->{mac}, 'ok', "decode: ppk v3 enc MAC ok w/ pass ($want)" );
        }

        # (e) RFC 4716 / SSH2 public key ("---- BEGIN SSH2 PUBLIC KEY ----")
        require MIME::Base64;
        my $b64 = MIME::Base64::encode_base64( $pub, '' );
        my $rfc = "---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"rfc-$want\"\n"
                . join( "\n", unpack '(A70)*', $b64 ) . "\n---- END SSH2 PUBLIC KEY ----\n";
        my $mr = _ssh_decode_meta( $rfc, '' );
        is( $mr->{alg}, $want, "decode: RFC4716 type ($want)" );
        is( $mr->{haspriv}, 0, "decode: RFC4716 public only ($want)" );
        is( $mr->{comment}, "rfc-$want", "decode: RFC4716 comment ($want)" );
        is( $mr->{fp256}, $mp->{fp256}, "decode: RFC4716 fp matches ($want)" );
    }

    # A bad input is rejected cleanly.
    my $bad = eval { _ssh_decode_meta( "not a key at all\n", '' ); 1 };
    ok( !$bad, 'decode: garbage input dies' );
}

# --- SSH key strength rating ------------------------------------------------
# 256-bit curves: good with a remark to the end of 2027, legacy from 2028 on, as in
# the SSH cipher test; the clock decides when no year is given
my $now  = ( gmtime time )[5] + 1900;
my $c256 = $now > 2027 ? 'legacy' : 'good';
for my $y ( 2026, 2027 )
{
    is_deeply( [ main::_ssh_key_rating( 'ed25519', 0, $y ) ], [ 'good', 128, 'legacy after 2027 (NIST)' ], "ed25519, $y: good, 128-bit, with the remark" );
    is_deeply( [ main::_ssh_key_rating( 'ecdsa', 256, $y ) ], [ 'good', 128, 'NIST P-256; legacy after 2027 (NIST)' ], "ECDSA P-256, $y: the same" );
}
for my $y ( 2028, 2035 )
{
    is_deeply( [ main::_ssh_key_rating( 'ed25519', 0, $y ) ], [ 'legacy', 128, '256-bit curve, disallowed by NIST after 2027' ], "ed25519, $y: legacy" );
    is_deeply( [ main::_ssh_key_rating( 'ecdsa', 256, $y ) ], [ 'legacy', 128, 'NIST P-256; 256-bit curve, disallowed by NIST after 2027' ], "ECDSA P-256, $y: legacy" );
}
is( ( main::_ssh_key_rating( 'ecdsa', 384, 2028 ) )[0], 'good', 'ECDSA P-384, 2028: the date of the 256-bit curves does not touch it' );
is( ( main::_ssh_key_rating(@$_) )[0], $c256, "@$_: by the year of the clock ($now)" ) for ['ed25519'], [ 'ecdsa', 256 ];
is( ( main::_ssh_rate_from_meta( 'ssh-ed25519', 'Ed25519 (255-bit)', $_->[0] ) )[0], $_->[1], "meta Ed25519, $_->[0]: $_->[1]" ) for [ 2027, 'good' ], [ 2028, 'legacy' ];
# the other types: good by their size as long as NIST accepts the algorithm, legacy
# from 2033 on; the note has the NIST dates of the year
for my $r ( [ 'rsa', 16384 ], [ 'rsa', 8192 ], [ 'rsa', 4096 ], [ 'rsa', 3072 ], [ 'ecdsa', 384 ], [ 'ecdsa', 521 ], ['ed448'] )
{
    my @a = @$r; $#a = 1;
    is( join( ' ', map { ( main::_ssh_key_rating( @a, $_ ) )[0] } 2027, 2028, 2029, 2032, 2033, 2040 ), 'good good good good legacy legacy', "@$r: good to the end of 2032, legacy from 2033 on" );
    like( ( main::_ssh_key_rating( @a, $_ ) )[2], qr/acceptable through 2028 \(NIST\)$/i, "... $_: the note names the NIST date" ) for 2027, 2028;
    like( ( main::_ssh_key_rating( @a, $_ ) )[2], qr/deprecated since 2029, disallowed from 2033 \(NIST, planned\)$/i, "... $_: deprecated" ) for 2029, 2032;
    like( ( main::_ssh_key_rating( @a, $_ ) )[2], qr/disallowed from 2033 on \(NIST timeline of 2026\)$/i, "... $_: disallowed" ) for 2033, 2040;
    is( ( main::_ssh_key_rating(@$r) )[0], $now >= 2033 ? 'legacy' : 'good', "... by the year of the clock ($now)" );
}
is( join( ' ', map { ( main::_ssh_key_rating( 'rsa', 2048, $_ ) )[0] } 2027, 2029, 2033 ), 'legacy legacy legacy', 'RSA-2048: legacy in every year' );
like( ( main::_ssh_key_rating( 'rsa', 2048, 2027 ) )[2], qr/^Below 128-bit; plan to replace; acceptable through 2028 \(NIST\)$/, '... with the NIST date' );
is( join( ' ', map { ( main::_ssh_key_rating( 'rsa', 1024, $_ ) )[0] } 2027, 2033 ), 'weak weak', 'RSA-1024: weak in every year' );
is( ( main::_ssh_rate_from_meta( 'ecdsa-sha2-nistp384', 'ECDSA (384-bit)', $_->[0] ) )[0], $_->[1], "meta ECDSA P-384, $_->[0]: $_->[1]" ) for [ 2032, 'good' ], [ 2033, 'legacy' ];
is( ( main::_ssh_key_rating('dsa',1024) )[2], 'SHA-1, 1024-bit only; removed in OpenSSH 10.0', 'DSA: the release that removed it' );
is( ( main::_ssh_key_rating('ed448') )[1],    224,      'ed448 ~224-bit' );
is( ( main::_ssh_key_rating( 'rsa', 4096, 2027 ) )[0], 'good',   'RSA-4096 good' );
is( ( main::_ssh_key_rating('rsa',3072) )[1], 128,      'RSA-3072 = 128-bit' );
is( ( main::_ssh_key_rating('rsa',2048) )[0], 'legacy', 'RSA-2048 legacy' );
is( ( main::_ssh_key_rating('rsa',1024) )[0], 'weak',   'RSA-1024 weak' );
is( ( main::_ssh_key_rating('ecdsa',256) )[1], 128,     'ECDSA P-256 = 128-bit' );
is( ( main::_ssh_key_rating('ecdsa',384) )[1], 192,     'ECDSA P-384 = 192-bit' );
is( ( main::_ssh_key_rating('ecdsa',521) )[1], 256,     'ECDSA P-521 = 256-bit' );
is( ( main::_ssh_key_rating('dsa',1024) )[0], 'weak',   'DSA weak' );
# derivation from a decoded key's alg id + size label
is( ( main::_ssh_rate_from_meta('ssh-rsa','RSA (4096-bit)') )[0], 'good',   'meta RSA-4096' );
is( ( main::_ssh_rate_from_meta('ssh-rsa','RSA (2048-bit)') )[0], 'legacy', 'meta RSA-2048' );
is( ( main::_ssh_rate_from_meta('ecdsa-sha2-nistp384','ECDSA nistp384 (384-bit)') )[1], 192, 'meta P-384' );
is( ( main::_ssh_rate_from_meta('ssh-ed25519','Ed25519 (255-bit)') )[0], $c256, 'meta Ed25519' );
is( scalar( main::_ssh_rate_from_meta('ssh-unknown','') ), undef, 'unknown alg -> no rating' );

# ---- FIDO / security-key (sk-*) public keys -------------------------------
# A real sk key is minted on a hardware authenticator; the public blob is plain
# wire format (type, key material, application), so we build valid ones here and
# check the decoder labels, rates and extracts the FIDO application.
{
    require MIME::Base64;
    require Crypt::PK::Ed25519;
    require Crypt::PK::ECC;

    my $k    = Crypt::PK::Ed25519->new; $k->generate_key;
    my $sked = _ssh_str('sk-ssh-ed25519@openssh.com')
             . _ssh_str( $k->export_key_raw('public') ) . _ssh_str('ssh:');
    my $line = 'sk-ssh-ed25519@openssh.com '
             . MIME::Base64::encode_base64( $sked, '' ) . ' alice@yubikey';
    my $m = _ssh_decode_meta( $line, '' );
    ok( $m, 'sk-ssh-ed25519 public key decodes' );
    is( $m->{alg}, 'sk-ssh-ed25519@openssh.com', 'sk-ed25519 key type' );
    like( $m->{size}, qr/Ed25519-SK.*FIDO/,       'sk-ed25519 labelled as a FIDO security key' );
    is( $m->{app}, 'ssh:',                         'sk-ed25519 FIDO application extracted' );
    is( $m->{comment}, 'alice@yubikey',            'sk-ed25519 comment preserved' );
    my ( $tier, undef, $note ) = _ssh_rate_from_meta( $m->{alg}, $m->{size} );
    is( $tier, $c256,                              'sk-ed25519 rated by its curve' );
    like( $note, qr/hardware-backed \(FIDO\)/,     'sk-ed25519 rating notes hardware-backed' );

    my $e    = Crypt::PK::ECC->new; $e->generate_key('secp256r1');
    my $skec = _ssh_str('sk-ecdsa-sha2-nistp256@openssh.com') . _ssh_str('nistp256')
             . _ssh_str( $e->export_key_raw('public') ) . _ssh_str('ssh:');
    my $line2 = 'sk-ecdsa-sha2-nistp256@openssh.com '
              . MIME::Base64::encode_base64( $skec, '' ) . ' bob@solokey';
    my $m2 = _ssh_decode_meta( $line2, '' );
    ok( $m2, 'sk-ecdsa-sha2-nistp256 public key decodes' );
    like( $m2->{size}, qr/ECDSA-SK nistp256.*FIDO/, 'sk-ecdsa labelled as a FIDO security key' );
    is( $m2->{app}, 'ssh:',                          'sk-ecdsa FIDO application extracted' );
    my ( $t2, undef, $n2 ) = _ssh_rate_from_meta( $m2->{alg}, $m2->{size} );
    is( $t2, $c256,                                  'sk-ecdsa (P-256) rated by its curve' );
    like( $n2, qr/hardware-backed/,                  'sk-ecdsa rating notes hardware-backed' );
}

# ---- sk-* openssh-key-v1 PRIVATE files (handle + flags, no private scalar) --
{
    require MIME::Base64;
    require Crypt::PK::Ed25519;
    my $k = Crypt::PK::Ed25519->new; $k->generate_key;
    my $A = $k->export_key_raw('public');
    my $pub = _ssh_str('sk-ssh-ed25519@openssh.com') . _ssh_str($A) . _ssh_str('ssh:');

    my $wrap = sub {                                  # assemble an openssh-key-v1 PEM
        my ( $cipher, $kdf, $kdfopts, $privsec ) = @_;
        my $blob = "openssh-key-v1\0" . _ssh_str($cipher) . _ssh_str($kdf)
                 . _ssh_str($kdfopts) . pack( 'N', 1 ) . _ssh_str($pub) . _ssh_str($privsec);
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n"
             . join( "\n", unpack( '(A70)*', MIME::Base64::encode_base64( $blob, '' ) ) )
             . "\n-----END OPENSSH PRIVATE KEY-----\n";
    };

    # Unencrypted: private section is cleartext -> flags are readable.
    my $body = pack( 'N', 0x11223344 ) . pack( 'N', 0x11223344 )
             . _ssh_str('sk-ssh-ed25519@openssh.com') . _ssh_str($A) . _ssh_str('ssh:')
             . pack( 'C', 0x01 | 0x04 )                            # touch + user-verification
             . _ssh_str('key-handle-bytes') . _ssh_str('') . _ssh_str('alice@yubikey');
    my $pad = ''; my $i = 1; $pad .= pack( 'C', $i++ ) while ( length($body) + length($pad) ) % 8;
    my $plain = $wrap->( 'none', 'none', '', $body . $pad );
    my $mp = _ssh_decode_meta( $plain, '' );
    ok( $mp, 'unencrypted sk openssh-key-v1 private file decodes' );
    is( $mp->{alg}, 'sk-ssh-ed25519@openssh.com',    'sk private: key type' );
    is( $mp->{enc}, 0,                               'sk private: not encrypted' );
    is( $mp->{app}, 'ssh:',                          'sk private: FIDO application from the public section' );
    like( $mp->{sk_flags}, qr/touch/,                'sk private: touch flag surfaced' );
    like( $mp->{sk_flags}, qr/user-verification/,    'sk private: user-verification flag surfaced' );
    ok( $mp->{sk},                                   'sk private: flagged as a security key' );

    # Encrypted: private section is ciphertext -> application still shown, flags hidden.
    my $ct = pack( 'C*', map { ( $_ * 37 + 11 ) & 0xff } 1 .. 48 );
    my $enc = $wrap->( 'aes256-ctr', 'bcrypt', _ssh_str( pack( 'C16', 1 .. 16 ) ) . pack( 'N', 16 ), $ct );
    my $me = _ssh_decode_meta( $enc, '' );
    ok( $me, 'encrypted sk openssh-key-v1 private file decodes (public params)' );
    is( $me->{enc}, 1,                               'sk private (enc): marked encrypted' );
    is( $me->{app}, 'ssh:',                          'sk private (enc): application still shown' );
    ok( !defined $me->{sk_flags},                    'sk private (enc): flags hidden (encrypted section)' );
    like( "@{ $me->{notes} }", qr/stays on the hardware token/, 'sk private (enc): note explains the secret is on the token' );
}

# --- the comment of an OpenSSH private key ---------------------------------------
# CryptX reads the key and not its comment. An openssh-key-v1 file carries the
# comment at the end of its private section; it is read from there, so that
# "Decode key" shows it and a conversion keeps it (before, such a key came out
# with the comment "decode_cer").
{
    for my $t (qw(rsa dsa nistp256 nistp384 nistp521 ed25519))
    {
        my $want = "user\@acme $t";
        my $e = _ssh_emit( pk => mkkey($t), comment => $want, pass => '', ppkver => 3 );
        like( $e->{priv}, qr/\A-----BEGIN OPENSSH PRIVATE KEY-----/, "comment ($t): the key is an openssh-key-v1 file" );
        is( _ssh_openssh_v1_comment( $e->{priv} ), $want, "comment ($t): read from the private section" );
        my ( $pk, $cmt ) = _ssh_load_any( $e->{priv}, '' );
        is( $cmt, $want, "comment ($t): returned by the loader with the key" );
        my $m = _ssh_decode_meta( $e->{priv}, '' );
        is( $m->{comment}, $want, "comment ($t): shown by Decode key" );
        like( $m->{pubtext}, qr/ \Q$want\E\s*\z/, "comment ($t): and at the end of the public key line" );
        # what the Convert step does with it: the comment of the source when none is entered
        my $o = _ssh_emit( pk => $pk, comment => $cmt, pass => '', ppkver => 3 );
        like( $o->{ppk}, qr/^Comment: \Q$want\E\r?$/m, "comment ($t): the converted .ppk carries it" );
    }
    my $rsa = mkkey('rsa');
    is( _ssh_openssh_v1_comment( _ssh_emit( pk => $rsa, comment => '', pass => '', ppkver => 3 )->{priv} ), undef,
        'an empty comment is no comment' );
    my $pem = _ssh_emit( pk => mkkey('ed448'), comment => 'x', pass => '', ppkver => 3 )->{priv};
    is( _ssh_openssh_v1_comment($pem), undef, 'a PEM key (Ed448 is written as PKCS#8) has none' );
    is( ( _ssh_load_any( $pem, '' ) )[1], undef, 'and the loader returns none for it' );
    is( _ssh_openssh_v1_comment( $rsa->export_key_pem('private') ), undef, 'nor has a PKCS#1 PEM key' );
    is( _ssh_openssh_v1_comment('') // 'undef', 'undef', 'empty input: undef' );

    # the comment goes into one-line formats, so control characters become a space
    my ( $alg, $pub, undef, $fields ) = _ssh_blobs_for($rsa);
    my $evil = _ssh_openssh_priv( alg => $alg, pub => $pub, fields => $fields, comment => "ops\nComment: forged\x00\ttail  " );
    is( _ssh_openssh_v1_comment($evil), 'ops Comment: forged tail', 'line breaks and other control characters become one space, the ends are trimmed' );
    my ( $pk, $cmt ) = _ssh_load_any( $evil, '' );
    my @c = _ssh_emit( pk => $pk, comment => $cmt, pass => '', ppkver => 3 )->{ppk} =~ /^(Comment: .*)$/mg;
    is( scalar @c, 1, 'so a comment cannot add a second header line to a .ppk' );
    is( length _ssh_openssh_v1_comment( _ssh_openssh_priv( alg => $alg, pub => $pub, fields => $fields, comment => 'x' x 400 ) ), 255,
        'at most 255 bytes are kept' );

    # private sections that are not what they should be: undef, and no die
    require MIME::Base64;
    my $wrap = sub { my $sec = shift; my $cipher = shift // 'none';
        my $blob = "openssh-key-v1\0" . _ssh_str($cipher) . _ssh_str('none') . _ssh_str('') . pack( 'N', 1 ) . _ssh_str($pub) . _ssh_str($sec);
        return "-----BEGIN OPENSSH PRIVATE KEY-----\n" . MIME::Base64::encode_base64($blob) . "-----END OPENSSH PRIVATE KEY-----\n" };
    my $good = pack( 'NN', 7, 7 ) . _ssh_str($alg) . $fields . _ssh_str('ok');
    is( _ssh_openssh_v1_comment( $wrap->($good) ), 'ok', 'a section built by hand: read' );
    my %bad = (
        'check values differ'            => pack( 'NN', 7, 8 ) . _ssh_str($alg) . $fields . _ssh_str('x'),
        'an unknown key type'            => pack( 'NN', 7, 7 ) . _ssh_str('ssh-unknown') . $fields . _ssh_str('x'),
        'a security-key type'            => pack( 'NN', 7, 7 ) . _ssh_str('sk-ssh-ed25519@openssh.com') . $fields . _ssh_str('x'),
        'a field is missing'             => pack( 'NN', 7, 7 ) . _ssh_str($alg) . _ssh_str('n') . _ssh_str('e'),
        'a length points beyond the end' => pack( 'NN', 7, 7 ) . _ssh_str($alg) . pack( 'N', 0x7fffffff ) . 'abc',
        'the section ends after the key' => pack( 'NN', 7, 7 ) . _ssh_str($alg) . $fields,
        'too short'                      => pack( 'N', 7 ),
    );
    is( eval { _ssh_openssh_v1_comment( $wrap->( $bad{$_} ) ) } // 'undef', 'undef', "malformed section ($_): undef" ) for sort keys %bad;
    is( _ssh_openssh_v1_comment( $wrap->( $good, 'aes256-ctr' ) ), undef, 'an encrypted section is not looked into' );
}

#--- PuTTY v3: the key derivation the file names (Argon2id, Argon2i or Argon2d) ---------------------
SKIP: {
    skip 'Crypt::Argon2 or CryptX Ed25519 not available', 10 unless $have_argon2 && eval { require Crypt::PK::Ed25519; 1 };
    require Crypt::Mode::CBC; require Crypt::Mac::HMAC; require MIME::Base64;
    my $S = sub { pack( 'N', length $_[0] ) . $_[0] };
    my $k = Crypt::PK::Ed25519->new; $k->generate_key;
    my $pub  = $S->('ssh-ed25519') . $S->( $k->export_key_raw('public') );
    my $priv = $S->( $k->export_key_raw('private') );
    $priv .= "\x01" x ( 16 - length($priv) % 16 ) if length($priv) % 16;      # padded to the block size, as PuTTY does
    my $wrap = sub { join "\n", unpack '(A64)*', MIME::Base64::encode_base64( $_[0], '' ) };
    # a file as PuTTY writes it for the given flavour, built here without the code under test
    my $file = sub {
        my ( $flavour, $pass ) = @_;
        my $salt = 'saltsaltsaltsalt';
        my $fn = { Argon2id => \&Crypt::Argon2::argon2id_raw, Argon2i => \&Crypt::Argon2::argon2i_raw, Argon2d => \&Crypt::Argon2::argon2d_raw }->{$flavour};
        my $blk = $fn->( $pass, $salt, 2, '1024k', 1, 80 );
        my ( $ck, $iv, $mk ) = ( substr( $blk, 0, 32 ), substr( $blk, 32, 16 ), substr( $blk, 48, 32 ) );
        my $enc = Crypt::Mode::CBC->new( 'AES', 0 )->encrypt( $priv, $ck, $iv );
        my $mac = unpack 'H*', Crypt::Mac::HMAC::hmac( 'SHA256', $mk, $S->('ssh-ed25519') . $S->('aes256-cbc') . $S->('c') . $S->($pub) . $S->($priv) );
        my @pl = split /\n/, $wrap->($pub); my @vl = split /\n/, $wrap->($enc);
        return "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\nComment: c\nPublic-Lines: " . @pl . "\n" . join( "\n", @pl )
             . "\nKey-Derivation: $flavour\nArgon2-Memory: 1024\nArgon2-Passes: 2\nArgon2-Parallelism: 1\nArgon2-Salt: " . unpack( 'H*', $salt )
             . "\nPrivate-Lines: " . @vl . "\n" . join( "\n", @vl ) . "\nPrivate-MAC: $mac\n";
    };
    for my $fl (qw(Argon2id Argon2i Argon2d))
    {
        my ( $alg, $p2 ) = eval { _ssh_parse_ppk( $file->( $fl, 'geheim' ), 'geheim' ) };
        is( $alg, 'ssh-ed25519', "$fl: the right passphrase opens the key" ) or diag $@;
        is( $p2, $pub, "$fl: the public part is the one written" );
        ok( !eval { _ssh_parse_ppk( $file->( $fl, 'geheim' ), 'falsch' ); 1 }, "$fl: a wrong passphrase does not" );
    }
    ( my $other = $file->( 'Argon2id', 'geheim' ) ) =~ s/Key-Derivation: Argon2id/Key-Derivation: Argon3/;
    ok( !eval { _ssh_parse_ppk( $other, 'geheim' ); 1 } && $@ =~ /names a key derivation this tool does not know \(Argon3\)/,
        'a key derivation that is none of the three: named, not tried as Argon2id' );
}

done_testing();
