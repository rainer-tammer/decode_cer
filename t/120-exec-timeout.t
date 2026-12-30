#!/usr/bin/env perl
#
# t/120-exec-timeout.t - S2: no OpenSSL process runs without a time limit.
#
# openssl_exec waited for its child for as long as it ran. A key file can ask for hours of key derivation, so a
# single upload could keep a web server worker busy for that long. Now:
#
#   - _exec_limit gives the limit: EXEC_TIMEOUT (5 - 300 s, default 30), or the
#     longer limit of a step that is slow by nature;
#   - openssl_exec sets an alarm in the child before exec; the timer survives
#     exec and the kernel ends the process;
#   - a stopped run returns the exit code -2 and "timed out after N s", it is
#     not repeated with other options, and a PKCS#12 that timed out is not
#     handed to the in-process reader, which has no limit.
#
# The slow programs are shell scripts standing in for openssl; the real one
# runs at the end, where it is installed. The tool starts no other program for
# key files: Java keystores are read and written by the tool itself.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Time::HiRes ();
require "$FindBin::Bin/testlib.pl";

plan skip_all => 'no /bin/sh to stand in for a slow program' unless -x '/bin/sh';

main::load_decls(
    '$EXEC_TIMEOUT', '$HAVE_HIRES', 'sub _now', 'sub _exec_limit', 'sub _exec_timed_out',
    'sub openssl_exec', 'sub openssl_capture', 'sub conv_tmp_dir',
    'sub _pfx_extract_cli', 'sub _pass_arg', 'sub _pw_file',
);
our ( $EXEC_TIMEOUT, $HAVE_OPENSSL, $OPENSSL, $CONV_TMP, $CONV_TMP_RANDOM );
{ no warnings 'redefine'; sub _openssl_child_env { return {} } sub openssl_cap { return 1 } }

my $src = main::tool_src();
my $d   = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/tmp", 0700 or die;
$CONV_TMP = "$d/tmp";
sub script
{
    my ( $name, $body ) = @_;
    open my $f, '>', "$d/$name" or die; print $f "#!/bin/sh\n$body\n"; close $f;
    chmod 0755, "$d/$name";
    return "$d/$name";
}
sub leftovers { opendir my $dh, "$d/tmp" or return 'unreadable'; my @f = grep { !/^\.\.?$/ } readdir $dh; closedir $dh; return join ' ', sort @f }
sub timed { my $code = shift; my $t = Time::HiRes::time(); my @r = $code->(); return ( Time::HiRes::time() - $t, @r ) }

#--- 1. the limit ----------------------------------------------------------------
like( $src, qr/^our \$EXEC_TIMEOUT = 30;/m,          'EXEC_TIMEOUT: default 30 s' );
like( $src, qr/^\s*EXEC_TIMEOUT\s*=>\s*'i',/m,       'EXEC_TIMEOUT is a config key (integer)' );
for my $c ( [ 30, 30 ], [ 5, 5 ], [ 300, 300 ], [ 120, 120 ], [ 4, 30 ], [ 0, 30 ], [ 301, 30 ], [ 'abc', 30 ], [ '', 30 ], [ -5, 30 ], [ undef, 30 ] )
{
    local $EXEC_TIMEOUT = $c->[0];
    is( _exec_limit(), $c->[1], 'EXEC_TIMEOUT = ' . ( defined $c->[0] ? "'$c->[0]'" : 'undef' ) . " gives $c->[1] s" );
}
{
    local $EXEC_TIMEOUT = 30;
    is( _exec_limit(180), 180, 'a slow step can ask for more: 180 s' );
    is( _exec_limit(10),  30,  '... but never gets less than EXEC_TIMEOUT' );
    local $EXEC_TIMEOUT = 300;
    is( _exec_limit(180), 300, '... and a higher EXEC_TIMEOUT applies to slow steps too' );
}
ok(  _exec_timed_out(-2), 'exit code -2 means: stopped at the time limit' );
ok( !_exec_timed_out($_), "exit code " . ( defined $_ ? $_ : 'undef' ) . " does not" ) for 0, 1, -1, 137, undef;

# the steps that are slow by nature ask for their own limit
like( $src, qr/\[ 'crl', '-inform', 'DER', '-noout', '-text' \], \$der, \{ timeout => 180 \} \)/, 'reading a CRL: 180 s' );
like( $src, qr/'-CAfile', \$iff, '-noout' \],\s*undef, \{ timeout => 180 \} \)/,                  'verifying a CRL: 180 s' );
like( $src, qr/\[qw\(dhparam -inform DER -check -noout\)\], \$der, \{ timeout => 60 \} \)/,       'checking DH parameters: 60 s' );
like( $src, qr/openssl_capture\( \\\@args, undef, \{ timeout => 60 \} \);/,                       'generating a key: 60 s' );

# from here on the limit is one second, so that the test does not take minutes
{ no warnings 'redefine'; *main::_exec_limit = sub { return 1 }; }

#--- 2. openssl: stopped at the limit --------------------------------------------
( $HAVE_OPENSSL, $OPENSSL ) = ( 1, script( 'slow-openssl', "echo run >> \Q$d\E/count\nexec sleep 30" ) );
my ( $t, $out, $err, $rc ) = timed( sub { openssl_exec( [ 'pkcs12', '-in', 'x' ] ) } );
is( $rc, -2, 'a program that runs past the limit: exit code -2' );
like( $err, qr/^OpenSSL timed out after 1 s and was stopped \(EXEC_TIMEOUT\)$/, '... and the error text says so' );
cmp_ok( $t, '>=', 0.9, '... it ran for the limit' );
cmp_ok( $t, '<',  5,   '... and not longer (' . sprintf( '%.1f s', $t ) . ')' );
is( leftovers(), '', '... its temporary files are removed' );

# a PKCS#12 that timed out: one attempt, and the caller is told not to try another reader
unlink "$d/count";
my ( $blocks, $perr, $late ) = _pfx_extract_cli( 'not really a pkcs12', 'secret' );
is( $blocks, undef, 'PKCS#12 reader: nothing is returned after a timeout' );
is( $late, 1, '... the third value tells the caller to stop' );
like( $perr, qr/timed out after 1 s/, '... with the reason' );
is( do { open my $f, '<', "$d/count" or die; my @l = <$f>; scalar @l }, 1,
    '... and openssl ran once: no second attempt with -legacy' );
is( leftovers(), '', '... the upload and the password file are removed' );
like( $src, qr/elsif \(\$late\)\s*\{[^}]*?in-process reader below would do the\s+# same work without any limit/s,
      'decode_pfx does not hand a timed-out PKCS#12 to the in-process reader' );
like( $src, qr/return undef if \$late;\s+# S2: no second, unlimited reader after a timeout/,
      'pfx_components does not either' );

#--- 3. openssl: everything else is as before --------------------------------------
$OPENSSL = script( 'ok-openssl', 'cat; echo "to stderr" >&2; exit 0' );
( $out, $err, $rc ) = openssl_exec( ['x509'], "input text\n" );
is( $rc, 0, 'a program that ends in time: exit code 0' );
is( $out, "input text\n", '... its output is returned' );
like( $err, qr/^to stderr$/, '... and what it wrote to stderr' );
$OPENSSL = script( 'fail-openssl', 'echo "unable to load" >&2; exit 3' );
( $out, $err, $rc ) = openssl_exec( ['x509'] );
is( $rc, 3, 'a program that fails: its own exit code' );
like( $err, qr/unable to load/, '... and its own error text' );
$OPENSSL = script( 'killed-openssl', 'kill -9 $$' );
( $out, $err, $rc ) = openssl_exec( ['x509'] );
is( $rc, 137, 'a program ended by another signal is a failure (128 + signal), not exit code 0' );
like( $err, qr/^OpenSSL was ended by signal 9$/, '... and is named' );
is( leftovers(), '', 'no temporary file is left by any of these' );

#--- 4. no other program is started for key files --------------------------------------
{
    my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };
    unlike( $src, qr/\$KEYTOOL\b|keytool_capture|_wait_deadline/, 'the tool starts no keytool: no runner, no path, no parent-side timer' );
    my @exec = $src =~ /\bexec\s*\(\s*([^,)]+)/g;
    is_deeply( [ sort { $a cmp $b } do { my %s; grep { !$s{$_}++ } map { ( my $x = $_ ) =~ s/\s+$//; $x } @exec } ], ['$OPENSSL'],
               'openssl is the only program the tool executes' );
}

#--- 5. the real program --------------------------------------------------------------
SKIP: {
    my $real = find_openssl();
    skip 'openssl not found', 3 unless $real;
    $OPENSSL = $real;
    ( $out, $err, $rc ) = openssl_exec( ['version'] );
    is( $rc, 0, 'the real openssl runs under the limit as before' );
    like( $out, qr/^(?:OpenSSL|LibreSSL)\s+\d/, '... and answers' );
    # a slow run of the real binary: a prime of 8192 bits takes far longer than a second
    ( $t, $out, $err, $rc ) = timed( sub { openssl_exec( [ 'prime', '-generate', '-bits', '8192', '-safe' ] ) } );
    is( $rc, -2, 'the real openssl is stopped at the limit (' . sprintf( '%.1f s', $t ) . ')' );
}
is( leftovers(), '', 'nothing is left in the temporary directory' );

done_testing();
