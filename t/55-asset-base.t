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

done_testing();
