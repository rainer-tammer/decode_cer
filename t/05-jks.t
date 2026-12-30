#
# t/05-jks.t - unit tests for the Java KeyStore generation helpers.
#
# make_jks() builds the keystore in the tool itself (CryptX); its codec and the
# comparison with keystores Java's keytool wrote are in t/98-jks.t. Here: the
# alias the tool writes, and the guards that answer before anything is built.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $HAVE_PK, $HAVE_JKS );

main::load_decls(
    'sub _jks_alias',
    'sub _jks_have',
    'sub _jks_pw_units',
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

#--- make_jks guards (answer before a key is read) -------------------------
{
    local $HAVE_PK = 0;                     # no CryptX: nothing can be built
    my ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', 'secret123', 'al' );
    ok( !defined $b && $e eq 'building a keystore needs CryptX',
        'make_jks: refused without CryptX, and says what is missing' );
}
SKIP: {
    skip 'CryptX not installed', 3
        unless eval { require Crypt::Digest::SHA1; require Crypt::Digest::MD5; require Crypt::Mode::CBC; require Crypt::PRNG; 1 };
    local $HAVE_PK = 1;
    my ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', 'short', 'al' );   # 5 chars
    ok( !defined $b && $e =~ /at least 6/,
        'make_jks: refused when password shorter than 6 chars' );
    ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', "geheim\xC3\xA4", 'al', 'JCEKS' );
    ok( !defined $b && $e =~ /^A JCEKS keystore takes only printable ASCII characters/,
        'make_jks: JCEKS refused for a password with a non-ASCII character' );
    ( $b, $e ) = make_jks( 'k', 'c', '', 'cn', "tab\tpass1", 'al', 'JCEKS' );
    ok( !defined $b && $e =~ /printable ASCII/,
        'make_jks: ... and for one with a control character' );
}

#--- the tool needs no Java -------------------------------------------------
{
    my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };
    unlike( $src, qr/\$KEYTOOL\b|\$JKS_ENGINE\b|\$HAVE_KEYTOOL\b|p_jks_perl/,
            'no keytool path, engine switch or engine tick is left in the program' );
    like( $src, qr/^our \$HAVE_JKS\s+= _jks_have\(\);/m, 'keystore support depends on CryptX alone ($HAVE_JKS)' );
}

#--- the tests need no Java either ---------------------------------------------
# Java is the reference for the keystore format, but as data: the keystores
# that keytool wrote are kept in t/jks-fixtures.pl. No test looks for a
# keytool or starts one.
{
    my @hit;
    my $kt    = 'key' . 'tool';                 # in parts, so that this file does not match itself
    my $looks = qr/find_$kt|DECODE_CER_\U$kt\E|(?<!\\)\$$kt\b|(?:system|exec)\s*\(?[^;\n]*$kt/i;
    for my $f ( sort glob("$FindBin::Bin/*.t"), "$FindBin::Bin/testlib.pl", "$FindBin::Bin/jks-fixtures.pl" )
    {
        my $t = do { local $/; open my $h, '<', $f or die "$f: $!"; <$h> };
        ( my $n = $f ) =~ s{.*/}{};
        push @hit, $n if $t =~ $looks;
    }
    is( "@hit", '', 'no test looks for a keytool or starts one' );
    ok( -s "$FindBin::Bin/jks-fixtures.pl", 'the keystores keytool wrote are kept as fixtures' );
}

done_testing();
