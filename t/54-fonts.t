#
# t/54-fonts.t - font_face_html() emits the IBM Plex @font-face block from the
# configured $FONTS_BASE, and emits NOTHING when FONTS_BASE is empty (so the
# page makes no /fonts/* requests and produces no 404s). The static decode_cer.css
# must carry no ACTIVE @font-face - the inline block is the single source.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our $FONTS_BASE;
main::load_decls('sub font_face_html');

# --- the default must be /fonts (unconfigured FONTS_BASE) -------------------- #
{
    my $src = main::tool_src();
    like( $src, qr/^our \$FONTS_BASE\s*=\s*'\/fonts';/m,
          'script defaults $FONTS_BASE to /fonts when unconfigured' );
}

# --- configured base -------------------------------------------------------- #
{
    local $FONTS_BASE = '/fonts';
    my $h = font_face_html();
    like( $h, qr/^<style>.*<\/style>$/s,          'wrapped in a single <style> element' );
    is( scalar( () = $h =~ /\@font-face\{/g ), 4,  'four @font-face rules emitted' );
    like( $h, qr{src:url\(/fonts/IBMPlexSans-Regular\.woff2\) format\('woff2'\)},
          'Sans Regular woff2 under the configured base' );
    like( $h, qr{url\(/fonts/IBMPlexMono-SemiBold\.woff\) format\('woff'\)},
          'Mono SemiBold woff fallback present' );
    like( $h, qr/font-display:swap/,               'font-display:swap kept' );
    unlike( $h, qr/nonce=/,                        'no nonce (style-src allows unsafe-inline)' );
}

# --- sub-path mount: base is used verbatim, trailing slash trimmed ---------- #
{
    local $FONTS_BASE = '/decode_cer/fonts/';
    my $h = font_face_html();
    like( $h, qr{url\(/decode_cer/fonts/IBMPlexSans-Regular\.woff2\)},
          'sub-path base used verbatim with trailing slash trimmed' );
    unlike( $h, qr{//IBMPlex}, 'no double slash from the trimmed trailing slash' );
}

# --- empty base -> nothing (no font requests, no 404s) ---------------------- #
{
    local $FONTS_BASE = '';
    is( font_face_html(), '', 'empty FONTS_BASE emits no @font-face at all' );
}
{
    local $FONTS_BASE;                 # undef behaves like empty
    is( font_face_html(), '', 'undef FONTS_BASE emits nothing' );
}

# --- the static stylesheet must have no ACTIVE @font-face ------------------- #
{
    my $css_path = "$FindBin::Bin/../decode_cer.css";
  SKIP: {
        skip 'decode_cer.css not present', 1 unless -f $css_path;
        open my $fh, '<', $css_path or die "open $css_path: $!";
        local $/;
        my $css = <$fh>;
        close $fh;
        # strip /* ... */ comments, then assert no @font-face survives
        ( my $stripped = $css ) =~ s{/\*.*?\*/}{}gs;
        unlike( $stripped, qr/\@font-face/,
                'decode_cer.css carries no active @font-face (inline block is the source)' );
    }
}

# --- every font the helper references must actually ship in fonts/ ---------- #
{
    my $dir = "$FindBin::Bin/../fonts";
  SKIP: {
        skip 'fonts/ dir not present', 1 unless -d $dir;
        local $FONTS_BASE = '/fonts';
        my $h = font_face_html();
        my @refs = ( $h =~ m{url\(/fonts/([^)]+?\.woff2?)\)}g );
        is( scalar @refs, 8, 'helper references 8 font files (4 woff2 + 4 woff)' );
        my $ok = 1;
        for my $f (@refs) {
            my $p = "$dir/$f";
            unless ( -f $p && -s $p ) { $ok = 0; diag("missing/empty: $f"); next; }
            open my $fh, '<', $p or do { $ok = 0; next; };
            binmode $fh; read $fh, my $magic, 4; close $fh;
            my $want = $f =~ /\.woff2$/ ? 'wOF2' : 'wOFF';
            unless ( $magic eq $want ) { $ok = 0; diag("bad signature for $f: $magic"); }
        }
        ok( $ok, 'all referenced fonts ship under fonts/ with valid woff/woff2 signatures' );
    }
}

done_testing();
