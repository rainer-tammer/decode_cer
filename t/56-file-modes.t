#
# t/56-file-modes.t - every shipped script is executable, nothing else is.
# The dist tarball is staged with `cp -p`, so a file whose mode is wrong on disk
# ships wrong: losing +x breaks `./build.sh` / `make container` and the CLI
# helpers, and a read-only 0555 (no owner write) means the recipient cannot edit
# the script in place.
#
# The list is not kept by hand. Every file in MANIFEST whose first two bytes are
# "#!" is a script and must be 0755 or 0775; every other file must not be
# executable. A git clone gives an executable file 0777 minus the umask: 0755
# with umask 022, 0775 with umask 002 (common for users with their own group,
# and what `git archive` writes). Both are correct; nothing else is (no world
# write, no missing execute or read bit, no setuid / setgid / sticky bit).
# Files under t/ are left out: prove runs them, with or without a shebang.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $root = "$FindBin::Bin/..";

open my $mf, '<', "$root/MANIFEST" or plan skip_all => "no MANIFEST: $!";
my @files = grep { length && !m{^t/} } map { /^(\S+)/ ? $1 : '' } <$mf>;
close $mf;

my ( @scripts, @plain );
for my $rel (@files) {
    my $p = "$root/$rel";
    next unless -f $p;                                  # a clone may lack generated files (META.*)
    open my $fh, '<:raw', $p or next;
    my $n = read $fh, my $head, 2;
    close $fh;
    if ( $n && $head eq '#!' ) { push @scripts, $rel } else { push @plain, $rel }
}
cmp_ok( scalar @scripts, '>=', 10, sprintf( 'MANIFEST names %d scripts (files that start with "#!")', scalar @scripts ) );

for my $rel (@scripts) {
    my $mode = ( stat "$root/$rel" )[2] & 07777;
    ok( $mode == 0755 || $mode == 0775, sprintf( '%s is mode 0755 or 0775 (got %04o)', $rel, $mode ) );
}

# the reverse: a file that is no script is not executable (a document, a
# picture or a config file marked +x is a slip, often from a copy on Windows)
my @x = grep { ( ( stat "$root/$_" )[2] & 0111 ) } @plain;
is( "@x", '', 'no file without "#!" is executable' );

# Shipped text files use Unix (LF) line endings, not CRLF. The IBM Plex OFL.txt
# arrived with CRLF; guard it so it does not creep back on a re-import.
for my $rel ( 'fonts/OFL.txt' ) {
    my $p = "$root/$rel";
  SKIP: {
        skip "$rel not present", 1 unless -f $p;
        open my $fh, '<:raw', $p or skip "cannot read $rel", 1;
        local $/; my $b = <$fh>; close $fh;
        unlike( $b, qr/\r/, "$rel has Unix (LF) line endings, no CR" );
    }
}

done_testing();
