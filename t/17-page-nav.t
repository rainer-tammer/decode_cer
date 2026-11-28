#
# t/17-page-nav.t - the floating Top / Bottom jump buttons.
#
# page_foot() cannot be eval-extracted (its JS heredocs contain lines starting
# with '}' in column 1, which testlib's grab() treats as the sub's end), so this
# is a source-level regression guard: it asserts the nav markup is emitted on
# every page (no new_query gate), carries the per-request CSP nonce, wires
# smooth-scroll, and that the CSS classes it relies on exist.
#
use strict; use warnings;
use Test::More;
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };
my $css = do { local $/; open my $f, '<', "$dir/decode_cer.css" or die $!; <$f> };

# isolate the page_foot() body so the assertions are about the footer, not some
# other part of the script
my ($foot) = $src =~ /(sub page_foot\b.*?\n\}\n)/s;
ok( $foot, 'page_foot() located' );

# the nav is emitted on every page, NOT behind the new_query gate: the stretch
# between the footer and the nav container must contain no new_query conditional
my ($between) = $foot =~ /footer_html\(\);(.*?)<div class="page-nav">/s;
ok( defined $between,                               'nav follows the footer' );
unlike( $between, qr/if\s*\(\s*\$opt\{new_query\}/, 'nav is not behind the new_query gate' );
like( $foot, qr/<div class="page-nav">/,            'page-nav container emitted' );
like( $foot, qr/id="page-nav-top"[^>]*>&\#9650; Top/, 'Top button with up-triangle' );
like( $foot, qr/id="page-nav-bottom"[^>]*>&\#9660; Bottom/, 'Bottom button with down-triangle' );
like( $foot, qr/btn btn-small/,                     'buttons reuse .btn .btn-small' );
like( $foot, qr/<script nonce="\$CSP_NONCE">/,      'nav script carries the CSP nonce (not inline-blocked)' );
like( $foot, qr/window\.scrollTo\(\s*\{\s*top:\s*y,\s*behavior:\s*'smooth'/,
                                                    'smooth-scroll handler present' );
like( $foot, qr/scrollHeight/,                      'Bottom scrolls to document height' );

# the CSS the buttons depend on
like( $css, qr/\.page-nav\s*\{[^}]*position:\s*fixed/, '.page-nav is fixed-positioned' );
like( $css, qr/\.btn-small\s*\{/,                   '.btn-small defined' );
like( $css, qr/\@media print\s*\{\s*\.page-nav\s*\{\s*display:\s*none/, 'nav hidden when printing' );

done_testing();
