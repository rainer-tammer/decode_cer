#
# t/112-input-scaling.t - the text splitters stay linear on hostile input.
#
# A request may carry megabytes of text. A pattern of the form BEGIN.*?END that
# is restarted at every BEGIN, a s/BEGIN.*?END// loop, or ^\s* under /m takes
# time that grows with the square of the input when the text is a flood of
# BEGIN lines (with an END that never matches) or of blank lines: 200 KB then
# cost a minute, the 4 MiB a request may carry several hours. Each splitter is
# run here on 300 KB of such text and must finish at once; the limit of ten
# seconds is far above the few milliseconds a linear scan takes and far below
# what the old patterns took, so the test is not sensitive to a slow machine.
# The key loaders are checked to refuse text that is too large to be one key.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use Time::HiRes ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::kdf_decls() );
require MIME::Base64;

our ( $HAVE_PK, $ENABLE_OPENPGP, $_PGP_HAVE ) = ( 1, 1, undef );
main::load_decls( 'sub _looks_like_ssh_key', 'sub split_pem', 'sub _pgp_dearmor', 'sub _pgp_crc24', 'sub _ssh2_blocks', 'sub _ssh2_first_body',
                  'sub load_pk', 'sub key_pem_spki_sha256', 'sub _pk_edx_classes', 'sub pk_spki_sha256', 'sub ec_spki_sha256', 'sub _ssh_load_any' );

my $N = 300_000;
sub flood { my ( $unit, $tail ) = @_; return substr( $unit x ( int( $N / length $unit ) + 1 ), 0, $N ) . ( $tail // '' ); }
sub quick
{
    my ( $what, $code ) = @_;
    my $t0 = Time::HiRes::time();
    my @r = $code->();
    my $dt = Time::HiRes::time() - $t0;
    ok( $dt < 10, sprintf( '%s: %.3f s for %d KB', $what, $dt, $N / 1000 ) );
    return @r;
}

#--- the OpenSSH hint of the Decode box -----------------------------------------
quick( 'OpenSSH hint on blank lines (CR LF)', sub { _looks_like_ssh_key( flood("\r\n") ) } );
quick( 'OpenSSH hint on blank lines (LF)',    sub { _looks_like_ssh_key( flood("\n") ) } );
ok( _looks_like_ssh_key("\n\n  ssh-ed25519 AAAA x\n"), 'OpenSSH hint: an indented key line after blank lines is still found' );
ok( _looks_like_ssh_key("x\n\tecdsa-sha2-nistp256 AAAA\n"), 'OpenSSH hint: a tab-indented key line is found' );
ok( !_looks_like_ssh_key("this mentions ssh-rsa in a sentence\n"), 'OpenSSH hint: not triggered inside a line' );

#--- split_pem --------------------------------------------------------------------
{
    my @b = quick( 'split_pem on BEGIN lines without an END', sub { split_pem( flood("-----BEGIN PRIVATE KEY-----\n") ) } );
    is( scalar @b, 0, 'split_pem: no block without an END' );
    @b = quick( 'split_pem on BEGIN lines with one END at the very end', sub { split_pem( flood( "-----BEGIN PRIVATE KEY-----\n", "\n-----END CERTIFICATE-----\n" ) ) } );
    is( scalar @b, 1, 'split_pem: one block, from the first BEGIN to the first END' );
    my $two = "junk\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\ntext\n-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----\ntail";
    is_deeply( [ split_pem($two) ],
               [ "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "-----BEGIN PRIVATE KEY-----\nBBBB\n-----END PRIVATE KEY-----" ],
               'split_pem: two blocks, the text around them dropped' );
    is_deeply( [ split_pem('no pem here') ], [], 'split_pem: nothing in plain text' );
    @b = quick( 'split_pem on many small blocks', sub { split_pem( flood("-----BEGIN X-----\nAA\n-----END X-----\n") ) } );
    ok( @b > 5000, 'split_pem: every small block is returned (' . scalar(@b) . ')' );
}

#--- OpenPGP armour ---------------------------------------------------------------
SKIP: {
    skip 'CryptX (Crypt::Digest) not installed', 6 unless eval { require Crypt::Digest; 1 };
    my @b = quick( 'OpenPGP armour: BEGIN lines whose END never comes', sub { _pgp_dearmor( flood( "-----BEGIN PGP PUBLIC KEY BLOCK-----\n", "\n-----END PGP X-----\n" ) ) } );
    is( scalar @b, 0, 'OpenPGP armour: no block' );
    @b = quick( 'OpenPGP armour: BEGIN lines of ever new types', sub { _pgp_dearmor( join '', map { "-----BEGIN PGP A$_-----\n" } 1 .. 12000 ) } );
    is( scalar @b, 0, 'OpenPGP armour: no block' );
    my $data = "\x99\x01\x02";
    my $arm  = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\ntext\n-----BEGIN PGP SIGNATURE-----\n\n" . MIME::Base64::encode_base64($data) . "-----END PGP SIGNATURE-----\n";
    @b = _pgp_dearmor($arm);
    is( scalar @b, 1, 'OpenPGP armour: the SIGNATURE block of a cleartext message is found behind the SIGNED MESSAGE line' );
    is( $b[0]{type} . '/' . $b[0]{data}, "SIGNATURE/$data", 'OpenPGP armour: type and data' );
}

#--- RFC 4716 (SSH2) blocks ---------------------------------------------------------
{
    my ( $blk, $rest ) = quick( 'SSH2 blocks: BEGIN lines without an END', sub { _ssh2_blocks( flood("---- BEGIN SSH2 PUBLIC KEY ----\n") ) } );
    is( scalar @$blk, 0, 'SSH2 blocks: none' );
    ( $blk, $rest ) = quick( 'SSH2 blocks: BEGIN lines and a damaged END', sub { _ssh2_blocks( flood( "---- BEGIN SSH2 PUBLIC KEY ----\n", "\n---- END SSH2 PUBLIC KEY\n" ) ) } );
    is( scalar @$blk, 0, 'SSH2 blocks: none' );
    ( $blk, $rest ) = quick( 'SSH2 blocks: many small blocks', sub { _ssh2_blocks( flood("---- BEGIN SSH2 PUBLIC KEY ----\nAAAA\n---- END SSH2 PUBLIC KEY ----\n") ) } );
    ok( @$blk > 4000, 'SSH2 blocks: every block is returned (' . scalar(@$blk) . ')' );
    my $t = "ssh-ed25519 AAAA one\n---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"c\"\nBBBB\n---- END SSH2 PUBLIC KEY ----\nssh-rsa CCCC two\n";
    ( $blk, $rest ) = _ssh2_blocks($t);
    is_deeply( $blk, ["---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"c\"\nBBBB\n---- END SSH2 PUBLIC KEY ----"], 'SSH2 blocks: the block' );
    is( $rest, "ssh-ed25519 AAAA one\n\nssh-rsa CCCC two\n", 'SSH2 blocks: the lines around it' );
    is( _ssh2_first_body($t), "\nComment: \"c\"\nBBBB\n", 'SSH2 blocks: the inside of the first block' );
    ok( !defined _ssh2_first_body('ssh-rsa AAAA'), 'SSH2 blocks: undef without a block' );
    ( $blk, $rest ) = _ssh2_blocks("----BEGIN SSH2 PUBLIC KEY----\nAAAA\n----END SSH2 PUBLIC KEY----");
    is( scalar @$blk, 1, 'SSH2 blocks: markers without the spaces are accepted' );
}

#--- key loaders: one key is small ----------------------------------------------------
SKIP: {
    skip 'CryptX (Crypt::PK::RSA) not installed', 5 unless eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::DSA; 1 };
    my $big = flood( "-----BEGIN PRIVATE KEY-----\n", "\n-----END CERTIFICATE-----\n" );
    my ($pk) = quick( 'load_pk on 300 KB of BEGIN lines', sub { load_pk( $big, undef ) } );
    ok( !defined $pk, 'load_pk: text larger than 32 KiB is not a key' );
    my ($fp) = quick( 'key_pem_spki_sha256 on 300 KB of BEGIN lines', sub { key_pem_spki_sha256($big) } );
    ok( !defined $fp, 'key_pem_spki_sha256: text larger than 32 KiB is not a key' );
    my $err = do { local $@; eval { _ssh_load_any( $big, '' ); 1 } ? '' : $@ };
    like( $err, qr/too large to be a single private key/, '_ssh_load_any: text larger than 32 KiB is refused' );
}

done_testing();
