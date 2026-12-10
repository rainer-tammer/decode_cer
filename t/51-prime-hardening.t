#!/usr/bin/perl
# t/51-prime-hardening.t - N1: prime_trust.pl's write_file must not let a planted
# symlink redirect a (root) write into the web-writable cache. Source guards plus
# a functional symlink test.
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp qw(tempdir);

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/prime_trust.pl" or die $!; <$f> };

#--- source guards -------------------------------------------------------------
unlike( $src, qr/open my \$fh, '>', "\$path\.\$\$\.tmp"/,
      'write_file no longer opens a predictable "$path.$$.tmp" with >' );
like( $src, qr/O_EXCL\(\)\s*\|\s*\$NOFOLLOW/,
      'the temp file is created with O_EXCL and O_NOFOLLOW' );
like( $src, qr/sysopen\(\s*\$fh, \$tmp, \$flags, \$mode\s*\)/,
      'write_file uses sysopen with those flags' );
like( $src, qr/chown \$ds\[4\], \$ds\[5\], \$fh if \@ds/,
      'a root write hands the new file to the cache dir owner (fd-based chown)' );

#--- functional: a symlink planted at the destination is never followed --------
my ( $rh ) = $src =~ /(sub _rand_hex\b.*?\n\}\n)/s;
my ( $wf ) = $src =~ /(sub write_file\b.*?\n\}\n)/s;
{
    no warnings 'once';
    our $dry = 0;
    our $web_uid;                              # unset here -> write_file takes the dir-owner path
    *main::_web_chown = sub { 1 };             # only called when $web_uid is set
    eval "$rh\n$wf\n1" or die "load: $@";      ## no critic
}

my $d = tempdir( CLEANUP => 1 );

# normal write works and gets the requested mode
main::write_file( "$d/plain.pem", "hello\n", 0600 );
is( do { open my $r, '<', "$d/plain.pem"; local $/; <$r> }, "hello\n",
    'a normal write produces the content' );
is( ( ( stat "$d/plain.pem" )[2] ) & 07777, 0600, 'and the requested mode' );

# a symlink at the destination path must be replaced, its target left intact
my $victim = "$d/victim";
{ open my $v, '>', $victim; print $v "SECRET\n"; close $v; }
symlink( $victim, "$d/evil.pem" ) or plan skip_all => 'symlink unsupported here';
main::write_file( "$d/evil.pem", "attacker-controlled\n", 0600 );
is( do { open my $r, '<', $victim; local $/; <$r> }, "SECRET\n",
    'a symlink at the destination does NOT overwrite its target' );
ok( -f "$d/evil.pem" && !-l "$d/evil.pem",
    'the destination is now a regular file, not the planted symlink' );

done_testing();
