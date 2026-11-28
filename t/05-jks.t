#
# t/05-jks.t - unit tests for Java KeyStore generation helpers.
#
# The full make_jks() path needs openssl + keytool, so it is exercised
# separately; here we cover the portable logic: alias sanitisation and the
# availability / password guards (which return before any external tool runs).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $HAVE_OPENSSL, $HAVE_KEYTOOL, $OPENSSL, $KEYTOOL, $CONV_TMP );

main::load_decls(
    'sub _jks_alias',
    'sub _pw_file',
    'sub _pass_arg',
    'sub openssl_capture',
    'sub keytool_capture',
    'sub conv_tmp_dir',
    'sub make_jks',
);

#--- _jks_alias -----------------------------------------------------------
is( _jks_alias( '',   'host.acme.com' ), 'host.acme.com',
    '_jks_alias: empty alias falls back to CN' );
is( _jks_alias( '',   '' ), 'certificate',
    '_jks_alias: no alias and no CN -> constant' );
is( _jks_alias( 'my alias!!', 'cn' ), 'my_alias',
    '_jks_alias: spaces/punctuation collapsed, trimmed' );
is( _jks_alias( 'a/b\\c', 'cn' ), 'a_b_c',
    '_jks_alias: path separators neutralised' );
is( _jks_alias( '***', 'fallback.cn' ), 'certificate',
    '_jks_alias: non-empty all-unsafe alias -> constant (not CN)' );
is( _jks_alias( 'Keep.Dash-Dot_1', 'cn' ), 'Keep.Dash-Dot_1',
    '_jks_alias: safe characters preserved' );

#--- make_jks guards (return before invoking any external tool) -----------
{
    local $HAVE_OPENSSL = 0;
    local $HAVE_KEYTOOL = 1;
    my ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', 'secret123', 'al' );
    ok( !defined $b && $e =~ /OpenSSL not available/,
        'make_jks: refused without openssl' );
}
{
    local $HAVE_OPENSSL = 1;
    local $HAVE_KEYTOOL = 0;
    my ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', 'secret123', 'al' );
    ok( !defined $b && $e =~ /keytool not available/,
        'make_jks: refused without keytool' );
}
{
    local $HAVE_OPENSSL = 1;
    local $HAVE_KEYTOOL = 1;
    my ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', 'short', 'al' );   # 5 chars
    ok( !defined $b && $e =~ /at least 6/,
        'make_jks: refused when password shorter than 6 chars' );
}

done_testing();
