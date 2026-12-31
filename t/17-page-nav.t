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
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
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

# Every RESULT page uses the one header helper: the title as <h1>, then the top
# nav with BOTH a blue "New query" and "← Tools" (like the buttons at the bottom
# of the page). Entry forms carry no <h1> and start with _tool_topnav.
like( $src, qr/sub _result_header\b[\s\S]{0,200}"<h1>\$title<\/h1>\\n" \. _result_topnav\(\$query\)/,
      '_result_header emits the <h1> title followed by the result top nav' );
for my $pg ( 'Decode PEM \/ DER', 'PKCS#12 \/ PFX decode',
             'Java KeyStore \(JKS \/ JCEKS\) import', 'Check a live server',
             'Certificate signing request', 'Email a request', 'SSH cipher test',
             'SSH Key-tools', 'SSH key ready', 'SSH Cert-tools',
             'CMS \/ PKCS#7 decoder', 'JWK \/ JWKS viewer' )
{
    like( $src, qr/_result_header\(\s*\$query,[\s\S]{0,200}?'$pg'/,
          "result page \"$pg\" uses the shared header (title + New query + ← Tools)" );
}
# No page prints its own <h1>: only the helper and the tool launcher do, so a
# result page cannot drift back to a different header pattern.
{
    ( my $code = $src ) =~ s/^\s*#.*$//mg;
    my $n = () = $code =~ /<h1/g;
    is( $n, 2, 'the only <h1> sources are _result_header and the launcher' );
}
# _result_topnav emits both buttons.
like( $src, qr/sub _result_topnav\b[\s\S]{0,400}>New query<\/a>[\s\S]{0,80}&#8592; Tools/,
      '_result_topnav renders New query then ← Tools' );

#--- permission / RO-FS probe: gated by _rwprobe_enabled AND the query ---------#
# The ?rwprobe=1 trigger renders only when the probe is enabled (ALLOW_RWPROBE, or
# DECODE_CER_RWPROBE in a container) AND the query parameter is present - so it is
# off in production (both default off). It works natively and in a container, where
# it additionally keys the container-only paths off _deploy_env.
my ($rwprobe) = $src =~ /(# >>> RWPROBE.*?# <<< RWPROBE)/s;
ok( $rwprobe, 'RWPROBE block located' );
SKIP: {
    skip 'no RWPROBE block', 4 unless $rwprobe;
    like( $rwprobe, qr/_rwprobe_enabled\s*\(\s*\)/,
          'gated via _rwprobe_enabled()' );
    like( $rwprobe, qr/param\s*\(\s*['"]rwprobe['"]/,
          'triggered on demand by the ?rwprobe=1 query parameter' );
    like( $rwprobe, qr/_rwprobe_enabled\(\)[\s\S]{0,120}param\s*\(\s*['"]rwprobe/,
          'enable-check and query are combined in one gate (AND)' );
    like( $rwprobe, qr/_deploy_env\(\)\s*=~\s*\/\^Container/,
          'mode-aware: the container-only paths are keyed off _deploy_env' );
}
# the enable gate honours BOTH the config var and the container env switch
my ($rwen) = $src =~ /(sub _rwprobe_enabled\b.*?^\})/sm;
ok( $rwen, '_rwprobe_enabled block located' );
SKIP: {
    skip 'no _rwprobe_enabled', 2 unless $rwen;
    like( $rwen, qr/\$ALLOW_RWPROBE/,             'enabled by the ALLOW_RWPROBE config var (native + container)' );
    like( $rwen, qr/\$ENV\{DECODE_CER_RWPROBE\}/, 'enabled by the DECODE_CER_RWPROBE env (container)' );
}

done_testing();
