#
# t/56-file-modes.t - the shipped scripts must carry the owner execute bit.
# The dist tarball is staged with `cp -p`, so a file that loses its +x on disk
# ships non-executable and breaks `./build.sh` / `make container` and the CLI
# helpers. Guard the mode of every file that is meant to be run directly.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

my $root = "$FindBin::Bin/..";

# files that must be directly executable (owner execute bit set)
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
        ok( $mode & 0100,
            sprintf( '%s is owner-executable (mode %04o)', $rel, $mode ) );
    }
}

done_testing();
