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

#--- trust-anchor files stay with root ------------------------------------------
# Versions up to 1.4.8 chowned EVERY file write_file wrote to the web user as
# soon as WEB_USER / --owner was set - the trust bundles in the root-owned
# trust directory included. A file the web user owns can be rewritten by
# anything that runs as that user, whatever the mode of its directory. Now only
# the CA-cache write asks for the hand-over, and a run as root hands existing
# trust files back to root (trust_owner_repair).
like( $src, qr/my \( \$path, \$content, \$mode, \$hand_over \) = \@_;/, 'write_file takes a hand-over flag' );
like( $src, qr/if \( \$> == 0 && \$hand_over \)/, 'a file is handed over only when the caller asks for it' );
like( $src, qr/write_file\( \$f, norm_pem\(\$der\), 0600, 1 \) unless \$dry;/, 'the CA-cache write asks for it' );
{
    my @calls = $src =~ /^[^#\n]*\bwrite_file\( (.*?) \)(?: unless \$dry)?;/mg;
    my @trust = grep { !/norm_pem\(\$der\)/ } @calls;
    is( scalar @calls, 6, 'six write_file calls in prime_trust.pl' );
    is( scalar @trust, 5, 'five of them write reference data (trust bundles, distrust table, CT key and list, TLS policy)' );
    ok( !( grep { !/, 0644\z/ } @trust ), 'none of those five passes a hand-over flag: mode 0644 is the last argument' )
        or diag( join "\n", @trust );
}
like( $src, qr/my \( \$fixed, \$failed \) = trust_owner_repair\(\$trust_dir\);/, 'a run hands existing trust files back to root' );
ok( index( $src, 'trust_owner_repair($trust_dir);' ) < index( $src, "for my \$name (\@sel)" ),
    'before any store is written, so a store that is not refreshed is corrected too' );

{
    package PT;
    our ( $dry, $web_uid, $web_gid ) = (0);
    my @subs = map { my ($t) = $src =~ /(sub \Q$_\E\b.*?\n\}\n)/s; $t } qw(_rand_hex _web_chown write_file trust_owner_repair);
    eval join( "\n", @subs, '1' ) or die "load: $@";      ## no critic
}
my $td = tempdir( CLEANUP => 1 );

# not root: the repair does nothing and says so by returning two empty lists
if ( $> != 0 )
{
    { open my $o, '>', "$td/x.pem" or die $!; print $o "x\n"; close $o; }
    my ( $fx, $fl ) = PT::trust_owner_repair($td);
    is_deeply( [ $fx, $fl ], [ [], [] ], 'not root: trust_owner_repair changes nothing' );
}

SKIP: {
    skip 'the ownership checks need root (chown to another user)', 21 unless $> == 0;
    my $web = ( getpwnam 'nobody' )[2] // 65534;
    skip 'no second user to chown to', 21 unless $web && chown( $web, -1, $td ) && chown( 0, -1, $td );
    my ( $trust, $cache ) = ( "$td/trusted-ca.d", "$td/ca" );
    mkdir $trust, 0755 or die $!;
    mkdir $cache, 0700 or die $!;
    chown $web, -1, $cache;
    my $owner = sub { ( stat $_[0] )[4] };
    my $mode  = sub { ( ( stat $_[0] )[2] ) & 07777 };

    # with a web user configured, as on a host that sets WEB_USER
    local $PT::web_uid = $web;
    PT::write_file( "$trust/mozilla_trust.pem", "anchor\n", 0644 );
    is( $owner->("$trust/mozilla_trust.pem"), 0, 'WEB_USER set: a trust file stays with root' );
    is( $mode->("$trust/mozilla_trust.pem"), 0644, 'with mode 0644' );
    PT::write_file( "$cache/abc.pem", "cache\n", 0600, 1 );
    is( $owner->("$cache/abc.pem"), $web, 'WEB_USER set: a cache file goes to the web user' );

    # without one: a cache file takes the owner of its directory, a trust file stays with root
    local $PT::web_uid = undef;
    PT::write_file( "$cache/def.pem", "cache\n", 0600, 1 );
    is( $owner->("$cache/def.pem"), $web, 'no WEB_USER: a cache file takes the owner of the cache directory' );
    chown $web, -1, $trust;                       # a trust directory that is wrongly web-owned
    PT::write_file( "$trust/chrome_trust.pem", "anchor\n", 0644 );
    is( $owner->("$trust/chrome_trust.pem"), 0, 'no WEB_USER: a trust file stays with root even in a web-owned directory' );
    chown 0, -1, $trust;

    # the state an older version left behind, and what the repair makes of it
    my $victim = "$td/victim";
    { open my $o, '>', $victim or die $!; print $o "outside\n"; close $o; chown $web, -1, $victim; chmod 0600, $victim; }
    for my $f (qw(apple_trust.pem ct-logs.tsv)) { open my $o, '>', "$trust/$f" or die $!; print $o "old\n"; close $o; chown $web, $web, "$trust/$f"; }
    chmod 0600, "$trust/ct-logs.tsv";                                  # readable by its owner only
    { open my $o, '>', "$trust/loose.pem" or die $!; print $o "x\n"; close $o; chmod 0666, "$trust/loose.pem"; }
    symlink $victim, "$trust/link.pem" or die $!;
    mkdir "$trust/sub" or die $!; chown $web, -1, "$trust/sub";

    { local $PT::dry = 1;
      my ( $fx, $fl ) = PT::trust_owner_repair($trust);
      is( "@$fx", 'apple_trust.pem ct-logs.tsv loose.pem', 'dry-run: names the files that would be corrected' );
      is( $owner->("$trust/apple_trust.pem"), $web, 'dry-run: changes nothing' );
    }
    my ( $fx, $fl ) = PT::trust_owner_repair($trust);
    is( "@$fx", 'apple_trust.pem ct-logs.tsv loose.pem', 'repair: the web-owned and the world-writable file are corrected' );
    is( "@$fl", '', 'repair: nothing failed' );
    is( $owner->("$trust/apple_trust.pem"), 0, 'repair: handed back to root' );
    is( ( stat "$trust/apple_trust.pem" )[5], ( getpwuid 0 )[3] // 0, "repair: with root's group" );
    is( $mode->("$trust/apple_trust.pem"), 0644, 'repair: mode 0644 kept' );
    is( $mode->("$trust/ct-logs.tsv"), 0644, 'repair: a file only its old owner could read is readable again' );
    is( $mode->("$trust/loose.pem"), 0644, 'repair: group and world write bits are gone' );
    is( $owner->($victim), $web, 'repair: the target of a link is not touched' );
    is( $mode->($victim), 0600, 'repair: nor its mode' );
    ok( -l "$trust/link.pem", 'repair: the link itself is left alone' );
    is( $owner->("$trust/sub"), $web, 'repair: a directory is not touched' );
    is( $owner->("$trust/mozilla_trust.pem"), 0, 'repair: a correct file stays as it is' );
    ( $fx, $fl ) = PT::trust_owner_repair($trust);
    is_deeply( [ $fx, $fl ], [ [], [] ], 'repair: a second run finds nothing' );
    is_deeply( [ PT::trust_owner_repair("$td/missing") ], [ [], [] ], 'repair: a missing directory is no error' );
}

done_testing();
