#!/usr/bin/env perl
#
# t/137-ssh-openssh-enc.t - passphrase-protected OpenSSH private keys
# (openssh-key-v1 with bcrypt and AES), written and read by the tool itself.
#
#   write: a key with a passphrase is the file ssh-keygen writes (aes256-ctr,
#          bcrypt), for RSA, DSA, ECDSA and Ed25519. The traditional PEM
#          encryption (one MD5 round over the passphrase) is used only where
#          the installed CryptX has no bcrypt, and the result says so.
#   read:  such a key is opened with its passphrase; the comment, which lies in
#          the encrypted part, is read and kept. A missing passphrase, a wrong
#          one, a cipher this server cannot handle and a file that asks for
#          more bcrypt rounds than the limit are told apart.
#   limit: the number of rounds comes from the file and is the cost of opening
#          it, so it is checked before anything is derived (KDF_MAX_BCRYPT).
#
# Where ssh-keygen is installed, both directions are checked against it.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::kdf_decls() );

unless ( eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::Ed25519;
                require Crypt::PK::Ed448; require Crypt::PK::DSA; require Crypt::Mode::CBC;
                require Crypt::Mode::CTR; require Crypt::Mac::HMAC; require Crypt::Digest::SHA1;
                require Crypt::Digest::SHA256; require Crypt::PRNG; require MIME::Base64; 1 } )
{
    plan skip_all => 'CryptX (Crypt::PK::* / Crypt::Mode::* / ...) not installed';
}

our $ENABLE_SSH_KEY = 1;
our ( $_SSH_HAVE, $_SSH_ARGON2, $_SSH_BCRYPT );
our ( $SSH_A2_MEM, $SSH_A2_PASS, $SSH_A2_PAR ) = ( 8192, 3, 1 );
our $SSH_BCRYPT_ROUNDS = 4;                              # low cost for the test

main::load_decls(
    'sub _ssh2_blocks', 'sub _ssh2_first_body',
    'sub _curve256_tier', 'sub _ssh_key_rating', 'sub _ssh_rate_from_meta',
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

my $src = main::tool_src();
like( $src, qr/^our \$KDF_MAX_BCRYPT\s+= 512;/m,   'the limit is 512 bcrypt rounds' );
like( $src, qr/^our \$SSH_BCRYPT_ROUNDS = 24;/m,   'a key is written with 24 rounds' );

sub mkkey
{
    my $t = shift;
    if    ( $t eq 'rsa' )    { my $k = Crypt::PK::RSA->new;     $k->generate_key( 256, 65537 ); return $k }
    elsif ( $t eq 'dsa' )    { my $k = Crypt::PK::DSA->new;     $k->generate_key( 20, 128 );    return $k }
    elsif ( $t =~ /^nistp/ ) { my $k = Crypt::PK::ECC->new;     $k->generate_key($t);           return $k }
    elsif ( $t eq 'ed448' )  { my $k = Crypt::PK::Ed448->new;   $k->generate_key;               return $k }
    else                     { my $k = Crypt::PK::Ed25519->new; $k->generate_key;               return $k }
}

# the fields of an openssh-key-v1 file: ( cipher, kdf, kdf options, public blob, private section )
sub v1_fields
{
    my ($pem) = @_;
    my ($b64) = $pem =~ /-----BEGIN OPENSSH PRIVATE KEY-----(.*?)-----END OPENSSH PRIVATE KEY-----/s or return;
    my $bin = MIME::Base64::decode_base64($b64);
    return unless substr( $bin, 0, 15 ) eq "openssh-key-v1\0";
    my $o = 15;
    my $str = sub { my $l = unpack 'N', substr( $bin, $o, 4 ); my $v = substr( $bin, $o + 4, $l ); $o += 4 + $l; return $v };
    my ( $cipher, $kdf, $kopt ) = ( $str->(), $str->(), $str->() );
    $o += 4;                                             # number of keys
    return ( $cipher, $kdf, $kopt, $str->(), $str->() );
}
# ... and a file built from such fields
sub v1_file
{
    my ( $cipher, $kdf, $kopt, $pub, $priv ) = @_;
    my $s   = sub { pack( 'N', length $_[0] ) . $_[0] };
    my $bin = "openssh-key-v1\0" . $s->($cipher) . $s->($kdf) . $s->($kopt) . pack( 'N', 1 ) . $s->($pub) . $s->($priv);
    my $b64 = MIME::Base64::encode_base64( $bin, '' );
    $b64 =~ s/(.{70})/$1\n/g;
    $b64 =~ s/\n\z//;
    return "-----BEGIN OPENSSH PRIVATE KEY-----\n$b64\n-----END OPENSSH PRIVATE KEY-----\n";
}

plan skip_all => 'this CryptX has no bcrypt key derivation (Crypt::KeyDerivation::bcrypt_pbkdf)' unless _ssh_have_bcrypt();

my $PW = 'secret-12 ü';
my %made;                                                # type => emitted result

#--- 1. write -------------------------------------------------------------------------------------
for my $t (qw(rsa dsa nistp256 nistp384 nistp521 ed25519))
{
    my $pk = mkkey($t);
    my $e  = $made{$t} = _ssh_emit( pk => $pk, comment => "user\@acme $t", pass => $PW, ppkver => 2 );
    like( $e->{priv} // '', qr/\A-----BEGIN OPENSSH PRIVATE KEY-----\n/, "$t + passphrase: an openssh-key-v1 file" );
    ok( $e->{priv_enc}, "$t: marked as encrypted" );
    is( $e->{priv_fmt}, 'openssh', "$t: format openssh" );
    is( $e->{priv_note}, undef, "$t: no note" );
    my ( $cipher, $kdf, $kopt, $pub, $priv ) = v1_fields( $e->{priv} );
    is( $cipher, 'aes256-ctr', "$t: cipher aes256-ctr" );
    is( $kdf,    'bcrypt',     "$t: key derivation bcrypt" );
    my $sl = unpack 'N', substr( $kopt, 0, 4 );
    is( $sl, 16, "$t: a 16-byte salt" );
    is( unpack( 'N', substr( $kopt, 4 + $sl, 4 ) ), $SSH_BCRYPT_ROUNDS, "$t: the configured number of rounds" );
    is( length($priv) % 16, 0, "$t: the private section is a whole number of cipher blocks" );
    unlike( $priv, qr/user\@acme/, "$t: the comment is not readable in it" );
    is( _ssh_openssh_v1_comment( $e->{priv} ), undef, "$t: and the comment reader gets nothing without the passphrase" );
}
{
    my ( undef, undef, $k1 ) = v1_fields( $made{rsa}{priv} );
    my $again = _ssh_emit( pk => mkkey('rsa'), comment => 'c', pass => $PW, ppkver => 2 );
    my ( undef, undef, $k2 ) = v1_fields( $again->{priv} );
    isnt( $k1, $k2, 'each file gets a salt of its own' );
    my $plain = _ssh_emit( pk => mkkey('ed25519'), comment => 'c', pass => '', ppkver => 3 );
    is( ( v1_fields( $plain->{priv} ) )[0], 'none', 'without a passphrase the file stays unencrypted' );
    ok( !$plain->{priv_enc}, '... and is not marked as encrypted' );
    my $e4 = _ssh_emit( pk => mkkey('ed448'), comment => 'c', pass => $PW, ppkver => 2 );
    ok( !defined $e4->{priv} && ( $e4->{priv_note} // '' ) eq 'eddsa_no_enc', 'Ed448 + passphrase: withheld (OpenSSH has no Ed448)' );
    like( $e4->{ppk} // '', qr/\APuTTY-User-Key-File-2: ssh-ed448/, '... its .ppk carries the key' );
}

#--- 2. read ----------------------------------------------------------------------------------------
for my $t ( sort keys %made )
{
    my $e = $made{$t};
    my ( $pk, $cmt ) = eval { _ssh_load_any( $e->{priv}, $PW ) };
    ok( $pk && $pk->is_private, "$t: read back with the passphrase" ) or diag($@);
    is( $cmt, "user\@acme $t", "$t: with its comment" );
    my $o = $pk && eval { _ssh_emit( pk => $pk, comment => $cmt, pass => '', ppkver => 3 ) };
    is( $o && $o->{pubtext}, $e->{pubtext}, "$t: the same public key" );

    is( eval { _ssh_load_any( $e->{priv}, 'not it' ); 1 }, undef, "$t: not with another passphrase" );
    like( $@, qr/\Athis OpenSSH private key was not opened: the passphrase does not open it\n\z/, "$t: ... and the message says so" );
    is( eval { _ssh_load_any( $e->{priv}, '' ); 1 }, undef, "$t: not without one" );
    like( $@, qr/\Athis OpenSSH private key was not opened: .*passphrase/, "$t: ... which the message names" );

    my $m = _ssh_decode_meta( $e->{priv}, $PW );
    ok( $m->{enc} && $m->{haspriv}, "$t, Decode key with the passphrase: encrypted, private half present" );
    is( $m->{cipher}, 'aes256-ctr', "$t: cipher shown" );
    is( $m->{kdf},    'bcrypt',     "$t: key derivation shown" );
    is( $m->{comment}, "user\@acme $t", "$t: comment shown" );
    ok( !$m->{comment_hidden}, "$t: not reported as unread" );
    like( "@{ $m->{notes} || [] }", qr/The passphrase opened this key\./, "$t: a note says that the passphrase opened it" );
    is( $m->{fmt}, 'OpenSSH (openssh-key-v1)', "$t: the format label is not doubled" );

    my $n = _ssh_decode_meta( $e->{priv}, '' );
    ok( $n->{enc} && $n->{comment_hidden} && !defined $n->{comment}, "$t, Decode key without: encrypted, comment not read" );
    is( $n->{fp256}, $m->{fp256}, "$t: the same fingerprint, from the public part" );
    like( "@{ $n->{notes} || [] }", qr/This OpenSSH private key is encrypted\. The public parameters are shown; with the passphrase/,
          "$t: the note asks for the passphrase" );
    my $w = _ssh_decode_meta( $e->{priv}, 'not it' );
    like( "@{ $w->{notes} || [] }", qr/\AThe passphrase does not open this key\. The public parameters are shown/,
          "$t, a wrong passphrase: the note says that it does not open the key" );
    unlike( "@{ $w->{notes} || [] }", qr/cannot be opened on this server|CryptX/, "$t: ... and does not blame the server" );
}

#--- 3. what cannot be opened, and why ---------------------------------------------------------------
{
    my $e = $made{ed25519};
    my ( $cipher, $kdf, $kopt, $pub, $priv ) = v1_fields( $e->{priv} );
    my $salt = substr( $kopt, 4, 16 );
    my $with = sub { my ($rounds) = @_; v1_file( $cipher, $kdf, pack( 'N', 16 ) . $salt . pack( 'N', $rounds ), $pub, $priv ) };

    # the number of rounds is checked before the passphrase is tried
    for my $r ( 513, 600, 100_000, 4_294_967_295 )
    {
        my $t0 = time;
        my ( $sec, $why ) = _ssh_openssh_v1_decrypt( $with->($r), $PW );
        is( $sec, undef, "$r rounds: not opened" );
        like( $why, qr/\AThis private key asks for [\d,]+ bcrypt rounds; more than 512 are refused\.\z/, "$r rounds: the refusal names both numbers" );
        cmp_ok( time - $t0, '<=', 2, "$r rounds: answered at once" );
    }
    my ( $sec, $why ) = _ssh_openssh_v1_decrypt( $with->(100_000), $PW );
    like( $why, qr/asks for 100,000 bcrypt rounds/, 'the number carries thousands separators' );
    is( eval { _ssh_load_any( $with->(600), $PW ); 1 }, undef, 'the loader refuses such a file' );
    like( $@, qr/\AThis private key asks for 600 bcrypt rounds; more than 512 are refused\.\n\z/, '... with the refusal as its message' );
    is( _kdf_refusal_reason("$@"), 'This private key asks for 600 bcrypt rounds; more than 512 are refused.', '... which counts as a cost refusal' );
    my $txt = _kdf_refusal_text("$@");
    like( $txt, qr/ssh-keygen -p -a 24/, 'the full message gives the command that rewrites the key' );
    like( $txt, qr/passphrase was not tried/i, '... and says that the passphrase was not tried' );
    my $m = _ssh_decode_meta( $with->(600), $PW );
    like( "@{ $m->{notes} || [] }", qr/asks for 600 bcrypt rounds.*The public parameters are shown\./s, 'Decode key: the refusal, and the public parameters' );
    is( $m->{fp256}, _ssh_decode_meta( $e->{priv}, '' )->{fp256}, '... of the same key' );
    {
        # the limit itself is still allowed; shown with a low limit, 512 rounds take seconds
        no warnings 'once';
        local $main::KDF_MAX_BCRYPT = 6;
        ( $sec, $why ) = _ssh_openssh_v1_decrypt( $with->(6), 'not it' );
        like( $why, qr/the passphrase does not open it/, 'rounds equal to the limit: the passphrase is tried' );
        ( $sec, $why ) = _ssh_openssh_v1_decrypt( $with->(7), 'not it' );
        like( $why, qr/asks for 7 bcrypt rounds; more than 6 are refused/, 'one more: refused, and the message names the limit in force' );
    }
    ( $sec, $why ) = _ssh_openssh_v1_decrypt( $with->(0), $PW );
    like( $why, qr/key derivation options are damaged/, '0 rounds: damaged options' );

    my %case = (
        'aes256-gcm@openssh.com'        => [ v1_file( 'aes256-gcm@openssh.com', $kdf, $kopt, $pub, $priv ),        qr/its cipher .*aes256-gcm\@openssh\.com.* is not supported here/ ],
        'chacha20-poly1305@openssh.com' => [ v1_file( 'chacha20-poly1305@openssh.com', $kdf, $kopt, $pub, $priv ), qr/its cipher .* is not supported here/ ],
        'another key derivation'        => [ v1_file( $cipher, 'scrypt', $kopt, $pub, $priv ),                    qr/key derivation/ ],
        'options cut short'             => [ v1_file( $cipher, $kdf, substr( $kopt, 0, 10 ), $pub, $priv ),       qr/damaged/ ],
        'a section that is no whole block' => [ v1_file( $cipher, $kdf, $kopt, $pub, substr( $priv, 0, length($priv) - 5 ) ), qr/./ ],
    );
    for my $c ( sort keys %case )
    {
        my ( $s2, $w2 ) = eval { _ssh_openssh_v1_decrypt( $case{$c}[0], $PW ) };
        is( $@, '', "$c: no die" );
        ok( !defined $s2 && defined $w2 && $w2 =~ $case{$c}[1], "$c: not opened, with a reason" ) or diag( $w2 // 'undef' );
    }
    my $g = _ssh_decode_meta( $case{'aes256-gcm@openssh.com'}[0], $PW );
    like( "@{ $g->{notes} || [] }", qr/cannot be opened on this server \(its cipher .*not supported here\)\. The public parameters are shown\./,
          'Decode key, an AEAD cipher: the note names the cipher as the reason' );
    is( $g->{cipher}, 'aes256-gcm@openssh.com', '... and the cipher row shows it' );

    # CBC, as "ssh-keygen -Z aes256-cbc" writes it: the same section under the other mode
    {
        require Crypt::KeyDerivation;
        my ( $s3 ) = _ssh_openssh_v1_decrypt( $e->{priv}, $PW );
        ok( defined $s3, 'the private section of the CTR file is opened' ) or skip( 'no section', 3 );
        my $kiv = Crypt::KeyDerivation::bcrypt_pbkdf( $PW, $salt, $SSH_BCRYPT_ROUNDS, 'SHA512', 48 );
        my ( $ck, $civ ) = ( substr( $kiv, 0, 32 ), substr( $kiv, 32, 16 ) );      # plain strings, see 3b
        my $ct  = Crypt::Mode::CBC->new( 'AES', 0 )->encrypt( $s3, $ck, $civ );
        my $cbc = v1_file( 'aes256-cbc', $kdf, $kopt, $pub, $ct );
        my ( $pk, $cmt ) = eval { _ssh_load_any( $cbc, $PW ) };
        ok( $pk && $pk->is_private, 'an aes256-cbc file is read' ) or diag($@);
        is( $cmt, 'user@acme ed25519', '... with its comment' );
        is( _ssh_decode_meta( $cbc, $PW )->{cipher}, 'aes256-cbc', '... and Decode key shows the cipher of the file' );
    }
}

#--- 3b. an older CryptX (0.091) takes plain strings only ------------------------------------------------
# A substr() written straight into a call hands over a reference into the string
# (an LVALUE), which those releases refuse. Wrappers play that CryptX, so it is
# seen with a newer one as well.
{
    no strict 'refs';
    no warnings 'redefine';
    my $refused = 0;
    my %orig;
    for my $f (qw(Crypt::KeyDerivation::bcrypt_pbkdf Crypt::Mode::CTR::encrypt Crypt::Mode::CTR::decrypt
                  Crypt::Mode::CBC::encrypt Crypt::Mode::CBC::decrypt))
    {
        my $xs = $orig{$f} = \&{$f};
        *{$f} = sub { for my $i ( 0 .. $#_ ) { if ( ref( \$_[$i] ) eq 'LVALUE' ) { $refused++; die "$f: argument $i is no plain string\n" } } goto &$xs };
    }
    my $probe = 'x' x 32;
    ok( !eval { Crypt::Mode::CTR->new( 'AES', 1 )->encrypt( 'text', substr( $probe, 0, 32 ), 'i' x 16 ); 1 } && $refused == 1, 'the wrappers refuse a substr() as argument' );
    for my $ppk ( 2, 3 )
    {
        next if $ppk == 3 && !_ssh_have_argon2();
        my $e = _ssh_emit( pk => mkkey('nistp256'), comment => 'c', pass => $PW, ppkver => $ppk );
        ok( $e->{priv_enc} && !defined $e->{priv_note}, "PPK v$ppk and OpenSSH key written with plain strings only" ) or diag( $e->{priv_note} // '' );
        for my $file ( $e->{priv}, $e->{ppk} )
        {
            my ($pk) = eval { _ssh_load_any( $file, $PW ) };
            ok( $pk && $pk->is_private, '... and read back' ) or diag($@);
        }
    }
    is( $refused, 1, '... no other call passes one' );
    *{$_} = $orig{$_} for keys %orig;
}

#--- 4. without bcrypt in CryptX: the old way, and the result says so -----------------------------------
{
    local $_SSH_BCRYPT = 0;
    my $r = _ssh_emit( pk => mkkey('rsa'), comment => 'c', pass => $PW, ppkver => 2 );
    like( $r->{priv} // '', qr/\A-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED/, 'no bcrypt: an RSA key with a passphrase is a traditional PEM' );
    is( $r->{priv_note}, 'old_pem', '... with the note that it is the weaker form' );
    is( $r->{priv_fmt},  'pem',     '... and the format pem' );
    my $e = _ssh_emit( pk => mkkey('ed25519'), comment => 'c', pass => $PW, ppkver => 2 );
    ok( !defined $e->{priv} && ( $e->{priv_note} // '' ) eq 'eddsa_no_enc', 'no bcrypt: Ed25519 with a passphrase is withheld' );
    my ( $sec, $why ) = _ssh_openssh_v1_decrypt( $made{rsa}{priv}, $PW );
    ok( !defined $sec && $why =~ /has no bcrypt key derivation/, 'no bcrypt: the tool does not open an encrypted key itself' ) or diag( $why // 'undef' );

    # the loader then leaves the file to the key classes of CryptX, as releases up to 1.4.10 did
    my ( $pk, $cmt ) = eval { _ssh_load_any( $made{rsa}{priv}, $PW ) };
  SKIP: {
        skip 'the key classes of this CryptX do not read an encrypted OpenSSH key', 5 unless $pk;
        ok( $pk->is_private, 'no bcrypt: CryptX reads the key itself' );
        is( $cmt, undef, '... the comment stays unread' );
        my $m = _ssh_decode_meta( $made{rsa}{priv}, $PW );
        ok( $m->{enc} && $m->{haspriv}, '... Decode key shows it as encrypted, private half present' );
        is( $m->{cipher}, 'aes256-ctr', '... with the cipher of the file' );
        ok( $m->{comment_hidden} && !defined $m->{comment}, '... and the comment as not read' );
    }
    # the round limit holds on this way too: it is checked before bcrypt is asked for
    my ( $cipher, $kdf, $kopt, $pub, $priv ) = v1_fields( $made{rsa}{priv} );
    my $many = v1_file( $cipher, $kdf, substr( $kopt, 0, 20 ) . pack( 'N', 600 ), $pub, $priv );
    is( eval { _ssh_load_any( $many, $PW ); 1 }, undef, 'no bcrypt: a file above the round limit is refused all the same' );
    like( $@, qr/\AThis private key asks for 600 bcrypt rounds; more than 512 are refused\.\n\z/, '... with the refusal' );
    is( eval { _ssh_load_any( $made{rsa}{priv}, '' ); 1 }, undef, 'no bcrypt: without a passphrase the key is not opened' );
    like( $@, qr/no passphrase was given/, '... and the message says why' );
}
like( main::grab('sub _ssh_openssh_v1_decrypt'), qr/\$rounds > \$KDF_MAX_BCRYPT;[\s\S]{0,200}?unless _ssh_have_bcrypt\(\);/,
      'the round limit stands in front of the check for bcrypt' );
like( $src, qr/old_pem[\s\S]{0,1500}?(?:MD5|weaker|older)/, 'the result page has a text for the old PEM form' );

#--- 5. against ssh-keygen ------------------------------------------------------------------------------
SKIP: {
    my ($kg) = grep { -x "$_/ssh-keygen" } split /:/, ( $ENV{PATH} // '' );
    skip 'ssh-keygen not installed', 16 unless defined $kg;
    $kg .= '/ssh-keygen';
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my $put = sub { my ( $f, $c ) = @_; open my $h, '>', $f or die $!; print $h $c; close $h; chmod 0600, $f; return $f };
    my $ascii = 'secret-12';
    # (a) written here, read by ssh-keygen
    for my $t (qw(rsa nistp256 ed25519))
    {
        my $pk = $t eq 'rsa' ? do { my $k = Crypt::PK::RSA->new; $k->generate_key( 256, 65537 ); $k } : mkkey($t);
        my $e  = _ssh_emit( pk => $pk, comment => "made-here-$t", pass => $ascii, ppkver => 2 );
        my $f  = $put->( "$d/here-$t", $e->{priv} );
        my $out = `$kg -y -P $ascii -f \Q$f\E 2>&1`;
        my ($want) = $e->{pubtext} =~ /\A(\S+ \S+)/;
        like( $out, qr/\A\Q$want\E(?:\s|\z)/, "$t written here: ssh-keygen opens it and derives the same public key" ) or diag($out);
        my $bad = `$kg -y -P wrong-one -f \Q$f\E 2>&1`;
        unlike( $bad, qr/\A(?:ssh-|ecdsa-)/, "$t: ssh-keygen refuses another passphrase" );
    }
    # (b) written by ssh-keygen, read here
    my %opt = ( 'ed25519, default' => '-t ed25519', 'ed25519, 40 rounds' => '-t ed25519 -a 40',
                'rsa 2048' => '-t rsa -b 2048', 'ecdsa 384' => '-t ecdsa -b 384', 'ed25519, aes256-cbc' => '-t ed25519 -Z aes256-cbc' );
    my $i = 0;
    for my $c ( sort keys %opt )
    {
        my $f = "$d/kg" . ++$i;
        my $o = `$kg -q $opt{$c} -N $ascii -C from-keygen -f \Q$f\E 2>&1`;
        my $pem = -s $f ? do { open my $h, '<', $f or die $!; local $/; <$h> } : '';
      SKIP: {
            skip "ssh-keygen did not write a key for '$c': $o", 2 unless length $pem;
            my ( $pk, $cmt ) = eval { _ssh_load_any( $pem, $ascii ) };
            ok( $pk && $pk->is_private, "ssh-keygen ($c): read with the passphrase" ) or diag($@);
            is( $cmt, 'from-keygen', "ssh-keygen ($c): comment read" );
        }
    }
}

done_testing();
