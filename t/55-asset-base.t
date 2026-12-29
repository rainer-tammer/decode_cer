#
# t/55-asset-base.t - with the default vhost-root layout ($URL_BASE=''), the
# static asset URLs resolve directly under the server root (/css, /js, /help,
# /fonts), matching a docroot laid out as css/ js/ help/ fonts/. The Help link
# is decoupled from $URL_BASE: it shows when a help location exists ($HELP_BASE
# or $URL_BASE non-empty) and is omitted only when BOTH are empty.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls('sub url_join');

# --- defaults are root (no /decode_cer prefix) ------------------------------ #
{
    my $src = main::tool_src();
    like( $src, qr/^our \$URL_BASE\s*=\s*'';/m,
          "default \$URL_BASE is '' (tool owns its vhost; assets at root)" );
    like( $src, qr/^our \$CSS_BASE\s*=\s*'\/css';/m,  'CSS_BASE default /css'  );
    like( $src, qr/^our \$JS_BASE\s*=\s*'\/js';/m,    'JS_BASE default /js'    );
    like( $src, qr/^our \$HELP_BASE\s*=\s*'\/help';/m,'HELP_BASE default /help');
}

# --- url_join collapses an empty base to a root path ------------------------ #
is( url_join( '', '/css', 'decode_cer.css' ), '/css/decode_cer.css',
    'empty URL_BASE -> stylesheet at /css/decode_cer.css' );
is( url_join( '', '/js', 'mermaid.min.js' ), '/js/mermaid.min.js',
    'empty URL_BASE -> mermaid at /js/mermaid.min.js' );
is( url_join( '', '/help', 'README.html' ), '/help/README.html',
    'empty URL_BASE -> help at /help/README.html' );
# a shared-docroot install still works when URL_BASE is set
is( url_join( '/decode_cer', '/css', 'decode_cer.css' ), '/decode_cer/css/decode_cer.css',
    'URL_BASE=/decode_cer -> private-prefix layout still builds' );

# --- Help-link visibility gate (mirrors the start_html predicate) ----------- #
my $help_shown = sub {
    my ( $url_base, $help_base ) = @_;
    return ( length( $help_base // '' ) || length( $url_base // '' ) ) ? 1 : 0;
};
is( $help_shown->( '',           '/help' ), 1, 'root default (URL_BASE="") still shows Help' );
is( $help_shown->( '/decode_cer','/help' ), 1, 'shared-docroot install shows Help' );
is( $help_shown->( '/decode_cer','' ),      1, 'README-under-prefix (HELP_BASE="") shows Help' );
is( $help_shown->( '',           '' ),      0, 'both empty -> Help omitted' );

# --- the favicon is an inline data: URI, not a served css/decode_cer.svg ----- #
{
    my $src = main::tool_src();
    like( $src, qr/<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml;base64,/,
          'favicon is emitted as an inline base64 data: URI' );
    unlike( $src, qr/url_join\([^)]*'decode_cer\.svg'\)/,
          'no external css/decode_cer.svg favicon request is built' );
}

# --- favicon.ico for the DocumentRoot ------------------------------------------ #
# The pages carry their icon inline; the file answers the /favicon.ico request a
# browser makes for a PDF or an Apache error page (else a 404 line in the log).
{
    my $f = "$FindBin::Bin/../favicon.ico";
    ok( -f $f, 'favicon.ico is shipped' );
    open my $fh, '<:raw', $f or die "$f: $!";
    my $d = do { local $/; <$fh> }; close $fh;
    my ( $res, $type, $n ) = unpack 'v3', $d;
    is( "$res/$type", '0/1', 'favicon.ico: ICO header' );
    my %sz;
    for my $i ( 0 .. $n - 1 )
    {
        my ( $w, $h, undef, undef, undef, undef, $len, $off ) = unpack 'C4 v2 V2', substr( $d, 6 + 16 * $i, 16 );
        $sz{ $w || 256 } = 1;
        ok( $off + $len <= length $d, "favicon.ico: image $i lies inside the file" );
    }
    is( join( ' ', sort { $a <=> $b } keys %sz ), '16 32 48 64', 'favicon.ico: 16, 32, 48 and 64 pixel images' );
    cmp_ok( length $d, '<', 20_000, 'favicon.ico is small' );
    open my $mf, '<', "$FindBin::Bin/../MANIFEST" or die $!;
    ok( scalar( grep { /^favicon\.ico$/ } <$mf> ), 'favicon.ico is in MANIFEST' );
    close $mf;
    for my $c ( [ 'container/Containerfile', qr{COPY app/favicon\.ico\s+/opt/decode_cer/htdocs/favicon\.ico} ],
                [ 'container/build.sh',      qr{\bfavicon\.ico\b} ] )
    {
        my $p = "$FindBin::Bin/../$c->[0]";
        next unless -f $p;
        open my $cf, '<', $p or die $!; my $s = do { local $/; <$cf> }; close $cf;
        like( $s, $c->[1], "$c->[0] installs favicon.ico at the DocumentRoot" );
    }
}

done_testing();
