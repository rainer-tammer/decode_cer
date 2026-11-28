#
# t/37-asset-ver.t - asset_ver(): per-asset cache-busting token is the asset
# file's own mtime when $ASSET_DIR is set and the file is statable, otherwise the
# script-wide $ASSET_VER fallback.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();

require "$FindBin::Bin/testlib.pl";

our ( $ASSET_DIR, $ASSET_VER );
main::load_decls('sub asset_ver');

$ASSET_VER = 1111;

# No ASSET_DIR -> script-wide fallback.
$ASSET_DIR = '';
is( asset_ver( '/css', 'decode_cer.css' ), 1111,
    'empty ASSET_DIR -> falls back to $ASSET_VER' );

# ASSET_DIR set and the file exists -> that file's own mtime.
my $dir = File::Temp->newdir();
mkdir "$dir/css" or die "mkdir: $!";
my $f = "$dir/css/decode_cer.css";
open my $w, '>', $f or die "open: $!";
print {$w} "body{}"; close $w;
utime 2222, 2222, $f;

$ASSET_DIR = "$dir";
is( asset_ver( '/css', 'decode_cer.css' ), 2222,
    'ASSET_DIR set -> uses the asset file mtime (CSS-only edit busts its cache)' );

# A different asset in the same dir is tracked independently.
my $j = "$dir/css/decode_cer.svg";
open my $w2, '>', $j or die; print {$w2} "<svg/>"; close $w2;
utime 3333, 3333, $j;
is( asset_ver( '/css', 'decode_cer.svg' ), 3333, 'each asset keyed off its own mtime' );

# Missing file -> fallback to $ASSET_VER.
is( asset_ver( '/css', 'missing.css' ), 1111,
    'missing asset -> falls back to $ASSET_VER' );

done_testing();
