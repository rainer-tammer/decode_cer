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
our ( $_SSH_HAVE, $_SSH_ARGON2 );
our ( $SSH_A2_MEM, $SSH_A2_PASS, $SSH_A2_PAR ) = ( 8192, 3, 1 );   # low cost for the test

main::load_decls(
    'sub _ssh2_blocks', 'sub _ssh2_first_body',
    'sub _ssh_key_rating', 'sub _ssh_rate_from_meta',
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
    'sub _ssh_fp', 'sub _ssh_keybits', 'sub _ssh_pub_info',
    'sub _ssh_openssh_v1_pub', 'sub _ssh_sk_app', 'sub _ssh_sk_flags', 'sub _ssh_decode_meta',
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
is( ( main::_ssh_key_rating('ed25519') )[0],  'good',   'ed25519 rates good' );
is( ( main::_ssh_key_rating('ed448') )[1],    224,      'ed448 ~224-bit' );
is( ( main::_ssh_key_rating('rsa',4096) )[0], 'good',   'RSA-4096 good' );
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
is( ( main::_ssh_rate_from_meta('ssh-ed25519','Ed25519 (255-bit)') )[0], 'good', 'meta Ed25519' );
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
    is( $tier, 'good',                             'sk-ed25519 rated good' );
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
    is( $t2, 'good',                                 'sk-ecdsa rated good' );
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

done_testing();
