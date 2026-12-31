#
# t/68-rfc5280-wiring.t - source guards for how RFC 5280 path validation is wired
# into the trust walk and the trust table (the renderers sit inside large subs
# with heredocs, so they are checked as source text):
#   - the walk uses rfc5280_validate as the acceptance test and backtracks on fail
#   - verify_trust_store returns the validation report (REJECTED vs UNTRUSTED)
#   - the trust table renders the three-row panel and the REJECTED verdict
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };
my $css = do { local $/; open my $f, '<', "$dir/decode_cer.css" or die $!; <$f> };

#--- _trust_climb: acceptance test at the anchor, backtrack on failure ----------
like( $src, qr/if \(\$here\)\s*\{[\s\S]{0,200}\$accept->\( \\\@full \) \? \( 1, \[\$cur\] \) : \( 0, \[\$cur\] \)/,
      'a reached anchor is accepted only if $accept (RFC 5280) passes' );
like( $src, qr/\[ \( ref \$below \? \@\$below : \(\) \), \$cur \], \$accept, \$dated \)/,
      'the leaf..anchor prefix and the accept callback are threaded down the climb' );

#--- verify_trust_store: build the accept closure, return the report ------------
like( $src, qr/my \$vinfo = eval \{ rfc5280_validate\(\$full\) \};/,
      'the acceptance closure runs rfc5280_validate on the full chain' );
like( $src, qr/\$report\{ok\}  = \$vinfo;.*return 1;|\$report\{ok\} = \$vinfo; return 1;/s,
      'a passing path is recorded' );
like( $src, qr/\$report\{fail\} \/\/= \$vinfo;/,
      'the first failing path is remembered for reporting' );
like( $src, qr/my \$vinfo = \$reached \? \$report\{ok\} : \$report\{fail\};/,
      'verify_trust_store surfaces the passing or failing report' );
like( $src, qr/return \( \$reached, \$chain, \$vinfo, \$stopped \? \$steps : 0 \);/,
      'verify_trust_store returns the validation info as a third value, and the step limit when a search was stopped' );
like( $src, qr/\$accept\s+= sub \{ my \$v = eval \{ rfc5280_validate\( \$_\[0\] \) \}; \( ref \$v && \$v->\{ok\} \) \? 1 : 0 \}\s+unless ref \$accept eq 'CODE';/,
      '_trust_climb without an accept callback validates the path itself (never accepts more)' );
unlike( $src, qr/return \( 1, \[\$cur\] \) unless \$accept;/, 'no path is accepted without a check' );

#--- trust_section: REJECTED verdict + the path-validation panel ----------------
like( $src, qr/rejected => \( !\$reached && \$vinfo \) \? 1 : 0/,
      'a built-but-invalid path is marked rejected' );
like( $src, qr/elsif \( \$r->\{rejected\} \)[\s\S]{0,120}'REJECTED', 'st-failed'/,
      'a rejected path shows the REJECTED verdict' );
like( $src, qr/Path validation [\s\S]{0,80}RFC 5280/,
      'the panel is titled Path validation (RFC 5280)' );
like( $src, qr/grep \{ \$_->\{vinfo\} && !\$_->\{vinfo\}\{ok\} \} \@results/,
      'the panel prefers a failing result so a rejection is explained' );
like( $src, qr/certificate is <strong>not<\/strong> trusted/,
      'a full rejection prints the not-trusted conclusion' );
like( $src, qr/rejects this path \(see above\)/,
      'a mixed result (some store trusts it) uses the softer wording' );

#--- CSS for the panel ----------------------------------------------------------
like( $css, qr/\.pv-title\{/,  'the panel title is styled' );
like( $css, qr/\.pv-table td \.pv-verdict\{/, 'the per-check verdict is styled' );

done_testing();
