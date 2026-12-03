#
# t/56-file-modes.t - the shipped scripts must be mode 0755.
# The dist tarball is staged with `cp -p`, so a file whose mode is wrong on disk
# ships wrong: losing +x breaks `./build.sh` / `make container` and the CLI
# helpers, and a read-only 0555 (no owner write) means the recipient cannot edit
# the script in place. Guard the exact mode of every file meant to be run.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

my $root = "$FindBin::Bin/..";

# files that must ship as mode 0755 (owner rwx, group/other rx)
my @exec = qw(
    decode_cer.mpl
    prime_trust.pl
    diag_cache.pl
    jks_probe.pl
    crl_proxy_test.pl
    imageconvert.pl
    render-doc.pl
    container/build.sh
    container/install.sh
    container/configure.sh
    container/entrypoint.sh
    container/decode_cer-ctl.sh
);

for my $rel (@exec) {
    my $p = "$root/$rel";
  SKIP: {
        skip "$rel not present", 1 unless -f $p;
        my $mode = ( stat $p )[2] & 07777;
        is( $mode, 0755,
            sprintf( '%s is mode 0755 (got %04o)', $rel, $mode ) );
    }
}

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
