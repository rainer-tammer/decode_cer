#
# t/18-jks-import.t - the JKS/JCEKS import bridge (jks_detect_type, jks_list,
# jks_extract_key). Builds a real JKS with keytool holding TWO private keys
# under DIFFERENT key passwords plus a trusted cert, then checks:
#   * magic detection,
#   * Tier A lists all certs + both key aliases with the store password alone,
#   * Tier B extracts one key by alias with its key password,
#   * a wrong key password is reported as such.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use File::Spec ();
require "$FindBin::Bin/testlib.pl";

my $KEYTOOL = -x '/usr/bin/keytool' ? '/usr/bin/keytool'
            : ( `which keytool 2>/dev/null` =~ /(\S+)/ ? $1 : '' );
my $OPENSSL = -x '/usr/bin/openssl' ? '/usr/bin/openssl'
            : ( `which openssl 2>/dev/null` =~ /(\S+)/ ? $1 : '' );
plan skip_all => 'keytool not found' unless $KEYTOOL && -x $KEYTOOL;
plan skip_all => 'openssl not found' unless $OPENSSL && -x $OPENSSL;

main::load_decls(
    'sub jks_detect_type', 'sub jks_list', 'sub jks_extract_key', 'sub _alias_safe',
    'sub keytool_capture', 'sub keytool_capture_out', 'sub _keytool_en', 'sub _jks_keytool_err',
    'sub _jks_extract_certs', 'sub _jks_inventory', 'sub _jks_entries',
    'sub _find_keytool', 'sub _have_exe',
    'sub _pw_file', 'sub conv_tmp_dir', 'sub conv_rand_token',
    'sub openssl_exec',
);

# jks_extract_key verifies a recovered key with the openssl binary. Provide the
# globals it reads and a minimal provider-env helper (empty - the sandbox binary
# uses its burned-in dirs), so the real capabilities-detection chain need not be
# dragged in here.
our ( $HAVE_OPENSSL, $OPENSSL_G );
{ no strict 'refs'; ${"main::OPENSSL"} = $OPENSSL; }
$HAVE_OPENSSL = 1;
sub _openssl_child_env { return {}; }

# --- keytool auto-discovery ---------------------------------------------------
{
  my $found = _find_keytool();
  ok( $found eq '' || _have_exe($found),
      '_find_keytool returns an executable path or empty string' );
  ok( $found eq '' || $found =~ m{^/},
      '_find_keytool returns an absolute path (never a bare name for exec)' );
  # on this host keytool is on $PATH, so discovery must succeed
  ok( length $found, '_find_keytool locates keytool on a host that has it' );
}

# --- vendor-format parsing (synthetic; no live keytool needed) -----------------
# IBM Java 8 (IBMJCE) labels a private key "keyEntry"; OpenJDK says "PrivateKeyEntry".
{
    my $ibm = "Keystore type: JKS\nKeystore provider: IBMJCE\n\n"
            . "Your keystore contains 1 entry\n\n"
            . "myacme.com, Sep 2, 2026, keyEntry,\n";
    my ( $all, $keys ) = _jks_inventory($ibm);
    is_deeply( $all,  ['myacme.com'], 'IBM keyEntry: alias parsed' );
    is_deeply( $keys, ['myacme.com'], 'IBM keyEntry counts as a private key' );

    my $oracle = "k1, Nov 26, 2026, PrivateKeyEntry, AB:CD\n"
               . "trustca, Nov 26, 2026, trustedCertEntry, EF:01\n";
    my ( $all2, $keys2 ) = _jks_inventory($oracle);
    is_deeply( [ sort @$all2 ], [ 'k1', 'trustca' ], 'OpenJDK: both aliases parsed' );
    is_deeply( $keys2, ['k1'], 'OpenJDK: only PrivateKeyEntry is a key; trustedCertEntry is not' );

    # certs may arrive on stdout or stderr; the extractor scans the concatenation
    my $two = "noise\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            . "mid\n-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\ntail";
    is( scalar @{ _jks_extract_certs($two) }, 2, 'both PEM certs extracted from mixed text' );
    is( scalar @{ _jks_extract_certs('no certs here') }, 0, 'no false cert matches' );

    # per-alias grouping (-rfc output): a key entry with a 2-cert chain + a
    # trusted cert entry. Each slot must carry its alias and whether it's a key.
    my $C = sub { "-----BEGIN CERTIFICATE-----\n$_[0]\n-----END CERTIFICATE-----" };
    my $rfc = "Keystore type: JKS\n\n"
            . "Alias name: serverkey\nEntry type: PrivateKeyEntry\n" . $C->('AAA') . "\n" . $C->('BBB') . "\n\n"
            . "Alias name: trustca\nEntry type: trustedCertEntry\n" . $C->('CCC') . "\n";
    my $ents = _jks_entries( $rfc, { serverkey => 1 } );
    is( scalar @$ents, 2, 'two slots parsed' );
    is( $ents->[0]{alias}, 'serverkey', 'first slot alias' );
    is( $ents->[0]{is_key}, 1, 'first slot is a key entry' );
    is( scalar @{ $ents->[0]{certs} }, 2, 'key slot keeps its full 2-cert chain' );
    is( $ents->[1]{alias}, 'trustca', 'second slot alias' );
    is( $ents->[1]{is_key}, 0, 'trusted-cert slot is not a key' );
}

our ( $KEYTOOL_G, $HAVE_KEYTOOL, $CONV_TMP );
# the extracted subs reference these package globals by name
{ no strict 'refs'; ${"main::KEYTOOL"} = $KEYTOOL; }
$HAVE_KEYTOOL = 1;
my $tmp = File::Temp::tempdir( CLEANUP => 1 );
$CONV_TMP = $tmp;

my $STORE = 'storepw';
my $KP1   = 'keypw1';
my $KP2   = 'keypw2';
my $jks   = "$tmp/main.jks";

# Run keytool with its informational chatter ("Certificate stored in file ...",
# "Certificate was added to keystore", the JKS-format warning) redirected away
# from the test harness; the child inherits the redirected STDOUT/STDERR.
sub kt {
    open my $oldout, '>&', \*STDOUT or die "dup STDOUT: $!";
    open my $olderr, '>&', \*STDERR or die "dup STDERR: $!";
    open STDOUT, '>', File::Spec->devnull or die "null STDOUT: $!";
    open STDERR, '>', File::Spec->devnull or die "null STDERR: $!";
    my $ok = system( $KEYTOOL, @_, '-J-Duser.language=en' ) == 0;
    open STDOUT, '>&', $oldout or die "restore STDOUT: $!";
    open STDERR, '>&', $olderr or die "restore STDERR: $!";
    return $ok;
}

# two key entries under different key passwords
kt( qw(-genkeypair -alias serverkey -keyalg RSA -keysize 2048 -validity 2
       -dname CN=server -storetype JKS -keystore), $jks,
    '-storepass', $STORE, '-keypass', $KP1 ) or plan skip_all => 'keytool genkeypair failed';
kt( qw(-genkeypair -alias otherkey -keyalg RSA -keysize 2048 -validity 2
       -dname CN=other -storetype JKS -keystore), $jks,
    '-storepass', $STORE, '-keypass', $KP2 ) or plan skip_all => 'keytool genkeypair 2 failed';

# a standalone self-signed cert, imported as a trustedCertEntry
my $cajks = "$tmp/ca.jks";
my $cader = "$tmp/ca.der";
kt( qw(-genkeypair -alias ca -keyalg RSA -keysize 2048 -validity 2
       -dname CN=myca -storetype JKS -keystore), $cajks,
    '-storepass', 'capass', '-keypass', 'capass' ) or plan skip_all => 'keytool ca failed';
kt( qw(-exportcert -alias ca -storetype JKS -keystore), $cajks,
    '-storepass', 'capass', '-file', $cader ) or plan skip_all => 'keytool exportcert failed';
kt( qw(-importcert -noprompt -alias trustca -storetype JKS -keystore), $jks,
    '-storepass', $STORE, '-file', $cader ) or plan skip_all => 'keytool importcert failed';

# --- magic detection ----------------------------------------------------------
my $der = do { local $/; open my $f, '<:raw', $jks or die $!; <$f> };
is( jks_detect_type($der), 'JKS', 'JKS magic detected' );
is( jks_detect_type("\xCE\xCE\xCE\xCE...."), 'JCEKS', 'JCEKS magic detected' );
is( jks_detect_type("\x30\x82abc"), undef, 'PKCS#12 (0x30) is not a JKS' );

# --- Tier A: list with the store password alone -------------------------------
my ( $certs, $keys, $all, $err ) = jks_list( $jks, 'JKS', $STORE );
is( $err, undef, 'jks_list succeeds with the store password' );
is( scalar @$certs, 3, 'all three certificates listed (2 key leafs + 1 trusted)' );
is( scalar @$keys, 2, 'two private-key aliases found' );
is_deeply( [ sort @$keys ], [ 'otherkey', 'serverkey' ], 'key aliases are the two key entries' );
like( join( "\n", @$certs ), qr/-----BEGIN CERTIFICATE-----/, 'certs are PEM' );

# wrong store password is reported, nothing leaks
my ( undef, undef, undef, $serr ) = jks_list( $jks, 'JKS', 'wrongpw' );
like( $serr, qr/store password|integrity/i, 'wrong store password reported' );

# --- Tier B: extract one key by alias with its key password -------------------
my ( $p12, $p12pass, $kerr ) = jks_extract_key( $jks, 'JKS', $STORE, $KP1, 'serverkey' );
is( $kerr, undef, 'serverkey extracted with its key password' );
ok( defined $p12 && length $p12, 'got PKCS#12 bytes' );
ok( defined $p12pass && length $p12pass >= 6, 'ephemeral p12 password returned' );

# the p12 really contains the private key (read it back with openssl)
my $p12f = "$tmp/out.p12";
{ open my $w, '>:raw', $p12f or die; print {$w} $p12; close $w; }
my $keyout = `"$OPENSSL" pkcs12 -in "$p12f" -nodes -nocerts -passin pass:$p12pass 2>/dev/null`;
like( $keyout, qr/-----BEGIN (?:RSA )?PRIVATE KEY-----/, 'extracted p12 yields the private key' );

# second key, under its OWN different password
my ( $p12b, undef, $kerr2 ) = jks_extract_key( $jks, 'JKS', $STORE, $KP2, 'otherkey' );
is( $kerr2, undef, 'otherkey extracted with its own (different) key password' );
ok( defined $p12b && length $p12b, 'second key p12 produced' );

# wrong key password is reported as a key-password error, not a store error
my ( $bad, undef, $berr ) = jks_extract_key( $jks, 'JKS', $STORE, 'nope', 'serverkey' );
is( $bad, undef, 'no bytes on wrong key password' );
like( $berr, qr/key password/i, 'wrong key password reported as such' );

done_testing();
