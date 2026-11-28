#!/usr/bin/perl
#
# jks_probe.pl - diagnose JKS listing on THIS host, using the exact IPC::Open3
# capture that decode_cer.mpl's keytool_capture() uses. Shows, per stream,
# how many certificates keytool emits and where, then dumps the raw output so
# the format is visible.
#
#   perl jks_probe.pl /usr/java8_64/jre/bin/keytool  /path/your.jks  'storepass'
#
use strict;
use warnings;
use IPC::Open3;
use Symbol 'gensym';

my ( $kt, $ks, $pw ) = @ARGV;
die "usage: $0 <keytool> <keystore.jks> <storepass>\n" unless @ARGV == 3;
die "keytool not executable: $kt\n" unless -x $kt;
die "keystore not readable: $ks\n"  unless -r $ks;

# identical to decode_cer.mpl keytool_capture(): no stdin, read stdout then stderr
sub cap {
    my @args = @_;
    my ( $wtr, $rdr, $err ) = ( undef, undef, gensym() );
    my $pid = open3( $wtr, $rdr, $err, $kt, @args );
    close $wtr;
    local $/;
    my $out = <$rdr>; $out = '' unless defined $out;
    my $e   = <$err>; $e   = '' unless defined $e;
    waitpid( $pid, 0 );
    return ( $out, $e, $? >> 8 );
}
sub ncert { my $t = shift; my $n = () = $t =~ /BEGIN CERTIFICATE/g; return $n; }

my @base = ( '-list', '-rfc', '-keystore', $ks, '-storetype', 'JKS', '-storepass', $pw );

print "=== -list -rfc capture (as the tool does it) ===\n";
for my $v ( [ 'with -J', '-J-Duser.language=en', '-J-Duser.country=US' ], [ 'no -J' ] ) {
    my ( $lbl, @extra ) = @$v;
    my ( $out, $e, $rc ) = cap( @base, @extra );
    printf "[%-8s] rc=%d | stdout: %d bytes, %d certs | stderr: %d bytes, %d certs\n",
        $lbl, $rc, length($out), ncert($out), length($e), ncert($e);
}

print "\n=== plain -list capture (entry inventory) ===\n";
{
    my ( $out, $e, $rc ) =
        cap( '-list', '-keystore', $ks, '-storetype', 'JKS', '-storepass', $pw, '-J-Duser.language=en' );
    printf "rc=%d | stdout: %d bytes | stderr: %d bytes\n", $rc, length($out), length($e);
    print "--- entry lines (either stream) ---\n";
    for my $ln ( split /\n/, "$out\n$e" ) {
        print "  $ln\n" if $ln =~ /\b(PrivateKeyEntry|keyEntry|trustedCertEntry|Entry type)\b/;
    }
}

print "\n=== -list -rfc with -storepass:file (EXACTLY as decode_cer.mpl does it) ===\n";
{
    require File::Temp;
    my ( $fh, $pwf ) = File::Temp::tempfile( 'jkspwXXXXXX', TMPDIR => 1, UNLINK => 1 );
    binmode $fh; print $fh $pw; close $fh;     # no trailing newline, like _pw_file()
    chmod 0600, $pwf;
    my ( $out, $e, $rc ) = cap( '-list', '-rfc', '-keystore', $ks, '-storetype', 'JKS',
                                '-storepass:file', $pwf, '-J-Duser.language=en' );
    printf "rc=%d | stdout: %d bytes, %d certs | stderr: %d bytes, %d certs\n",
        $rc, length($out), ncert($out), length($e), ncert($e);
    if ( ncert($out) == 0 && ncert($e) == 0 ) {
        print "--- :file produced NO certs - raw stdout+stderr follows ---\n";
        print "STDOUT:[$out]\nSTDERR:[$e]\n";
    }
    unlink $pwf;
}

print "\n=== raw -list -rfc dump (-J-Duser.language=en) ===\n";
my ( $out, $e, $rc ) = cap( @base, '-J-Duser.language=en' );
print "----- STDOUT (" . length($out) . " bytes) -----\n$out\n";
print "----- STDERR (" . length($e)   . " bytes) -----\n$e\n";
print "----- END -----\n";
