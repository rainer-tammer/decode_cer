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

#--- "Tools" back-link: single arrow form, and present atop the result pages ---
# Every "Tools" link uses the "← Tools" form; no bare "Tools" link remains.
unlike( $src, qr/>Tools<\/a>/, 'no bare ">Tools</a>" link remains (all use "← Tools")' );
like( $src, qr/&#8592; Tools/, 'the arrow "← Tools" label is used' );

# The decode result pages carry a top nav (via _result_topnav) with BOTH a blue
# "New query" and "← Tools", like the buttons at the bottom of the page, so both
# are one click from the top of a result.
for my $pg ( 'PEM CER Decode &ndash; Public Key', 'PKCS#12 / PFX decode',
             'Java KeyStore \(JKS / JCEKS\) import', 'Online certificate check' )
{
    like( $src, qr/<h1>$pg<\/h1>\\n";\s*\n\s*print _result_topnav\(/,
          "result page \"$pg\" has a top nav (New query + ← Tools)" );
}
# _result_topnav emits both buttons.
like( $src, qr/sub _result_topnav\b[\s\S]{0,400}>New query<\/a>[\s\S]{0,80}&#8592; Tools/,
      '_result_topnav renders New query then ← Tools' );

#--- Read-only root-FS probe: triple-gated (container + env switch + query) ----#
# The ?rwprobe=1 trigger is back, but it must render ONLY when all three hold:
# a container deployment, the DECODE_CER_RWPROBE master switch, and the query
# parameter. Any one alone must not enable it - so it is off in production (switch
# defaults to 0) and inert on a native install.
my ($rwprobe) = $src =~ /(# >>> RWPROBE.*?# <<< RWPROBE)/s;
ok( $rwprobe, 'RWPROBE block located' );
SKIP: {
    skip 'no RWPROBE block', 4 unless $rwprobe;
    like( $rwprobe, qr/\$ENV\{DECODE_CER_RWPROBE\}/,
          'gated on the DECODE_CER_RWPROBE master switch' );
    like( $rwprobe, qr/_deploy_env\(\)\s*=~\s*\/\^Container/,
          'gated on a container deployment (_deploy_env)' );
    like( $rwprobe, qr/param\s*\(\s*['"]rwprobe['"]/,
          'triggered on demand by the ?rwprobe=1 query parameter' );
    # the three conditions are AND-ed in a single gate (order: deploy, env, query)
    like( $rwprobe, qr/_deploy_env\(\)[\s\S]{0,200}DECODE_CER_RWPROBE[\s\S]{0,160}param\s*\(\s*['"]rwprobe/,
          'container, env-switch and query are combined in one gate (AND)' );
}

done_testing();
