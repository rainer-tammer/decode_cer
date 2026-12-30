#!/usr/bin/perl
# t/53-security-reaudit.t - the 1.0.5 fixes for the 1.0.4 re-audit:
#   F4 (no openssl fork on key-type mismatch), F3 (ignore an unverified stale CRL
#   index), F7 (validate the conv-temp fallback), F5 (strip trailing dot at the
#   host parse point), L1 (fail closed on a group/world-writable trust dir),
#   L4 (reap cvcrl temp files).
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F4: key-type mismatch returns 0 without forking openssl --------------------
like( $src, qr/return \$CERT_SIGNED_MEMO\{\$mk\} = 0 unless \$pktype eq \$type;/,
      'cert_signed_by returns NOT-signed on a key/signature type mismatch' );
like( $src, qr/# \$pk could not be loaded, or CryptX threw: fall through to openssl/,
      'the openssl fork is reached only when the key would not load or CryptX threw' );

#--- F3: an unverified (pre-1.0.3) cached CRL index is never used as fallback ----
like( $src, qr/\$stale = \$idx if \$idx->\{v\};/,
      'only a signature-verified CRL index is kept as a stale fallback' );

#--- L4: cvcrl temp files are reaped --------------------------------------------
like( $src, qr/\^\(cvpw\|.*\|cvcrl\|.*\)/,
      'the temp reaper now includes the cvcrl prefix' );

#--- F7: the conv-temp fallback is owned/validated, not used blindly ------------
like( $src, qr/if \( mkdir \$alt, 0700 \) \{ \$use = \$alt; \}/,
      'conv_tmp_dir creates the fallback with mkdir (fails on a planted dir)' );
like( $src, qr/\$use = \$alt if \@as && -d _ && \$as\[4\] == \$> && !\( \$as\[2\] & 0022 \);/,
      'a pre-existing fallback is reused only when it is ours and not world-writable' );
like( $src, qr/File::Temp::tempdir\( 'decode_cer-XXXXXX'/,
      'otherwise a fresh private random dir is used, never a foreign one' );

#--- L1: a trust dir the web server user can write is refused (fail closed) -----
main::load_decls( 'sub _trust_path_safe', 'sub _web_writable' );
{
    use File::Temp qw(tempdir);
    my $td = tempdir( CLEANUP => 1 );
    no warnings 'once';
    local ( %main::TRUST_DIR_WARNED, %main::TRUST_UNSAFE );
    local $SIG{__WARN__} = sub { };            # swallow the expected warnings
    chmod 0777, $td;
    is( main::_trust_path_safe($td), 0, 'a world-writable trust dir is refused' );
    chmod 0755, $td;
    is( main::_trust_path_safe($td), 0, 'a trust dir owned by the web server user and writable is refused' );
    chmod 0555, $td;
    is( main::_trust_path_safe($td), 1, 'a trust dir the web server user cannot write is accepted' );
    ok( $main::TRUST_UNSAFE{public}, 'a refusal is recorded for the banner' );
    unlike( $src, qr/ALLOW_WEB_WRITABLE_TRUST/, 'there is no switch that turns the refusal off' );
}

#--- F5: trailing dot stripped at the single host parse point -------------------
like( $src, qr/\$host =~ s\/\\\.\+\$\/\/ if defined \$host;/,
      'the host parser strips a trailing dot (so "localhost." cannot bypass checks)' );
main::load_decls( main::limit_decls() );
main::load_decls('sub _looks_like_ip');
main::load_decls('sub _split_host_port');
{
    my ( $h, $p ) = main::_split_host_port( 'localhost.:5432', 443 );
    is( $h, 'localhost', 'localhost.:5432 parses with the trailing dot removed' );
    is( $p, 5432,        'and keeps its port' );
    my ($h2) = main::_split_host_port( 'example.com...', 443 );
    is( $h2, 'example.com', 'multiple trailing dots are all stripped' );
}

done_testing();
