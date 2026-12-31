#
# t/85-chain-backfill.t - cache backfill fills GAPS only; it never surfaces an
# alternate trust anchor that the local CA cache happens to hold.
#
# Real-world case (www.heise.de, Dec 2026) the regression guards against: the
# server delivers THREE certificates -
#     1  CN=www.heise.de        issuer CN=YR2
#     2  CN=YR2 (O=Let's Encrypt) issuer CN=Root YR (O=ISRG)
#     3  CN=Root YR (O=ISRG)      issuer CN=ISRG Root X1   (cross-signed, CA:TRUE)
# To reach a self-signed anchor the chain must be completed with ISRG Root X1
# (self-signed root) from the cache. A host whose cache ALSO holds the
# self-signed "Root YR" (same subject+key as cert 3, issuer = itself) must NOT
# have that twin pulled in as an extra, dangling root node: cert 2's issuer
# ("Root YR") was already delivered as cert 3, so there is no gap there.
#
# The old code resolved a whole chain for every served cert and harvested every
# new cert it met - and find_issuer_der() prefers a self-signed root, so YR2's
# resolution surfaced the self-signed Root YR from cache as an orphan on hosts
# that had it cached (AIX), while a cold container cache did not: same server,
# different diagram. The fix: climb only through MISSING issuers, stopping at
# the first issuer already present or at a self-signed anchor. No per-CA logic.
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

my ($ccd) = $src =~ /(sub cache_completion_ders\b.*?\n\}\n)/s;
my ($cmc) = $src =~ /(sub complete_meta_with_cache\b.*?\n\}\n)/s;
ok( $ccd, 'cache_completion_ders() located' );
ok( $cmc, 'complete_meta_with_cache() located' );

#--- cache_completion_ders: gap-fill only -------------------------------------
# It records which subjects were served so it can tell a real gap from an
# issuer that was already delivered...
like( $ccd, qr/%have_subj/,
      'cache_completion_ders tracks subjects already present (served set)' );
# ...and stops climbing as soon as the next issuer is one of them.
like( $ccd, qr/last if \$have_subj\{\$ik\};/,
      'it stops at an issuer that was already delivered (no alternate anchor)' );
# It climbs via the signature-verified best issuer and halts at a self-signed
# anchor - i.e. one path to one anchor.
like( $ccd, qr/find_issuer_der\(\s*\$cur,\s*\\\@pool\s*\)/,
      'it climbs through the signature-verified issuer' );
like( $ccd, qr/last if _self_signed\(\$cx\);/,
      'it halts at a self-signed anchor' );
# The regression: it must NOT resolve and harvest a whole chain per served
# cert (that is what surfaced the alternate self-signed twin from cache).
unlike( $ccd, qr/resolve_chain/,
      'it no longer whole-chain-harvests per served cert' );

#--- complete_meta_with_cache: same gap-fill, no special twin logic ------------
# The upload / keystore path reuses the same backfill...
like( $cmc, qr/cache_completion_ders\(\s*\\\@known\s*\)/,
      'complete_meta_with_cache reuses the gap-fill backfill' );
# ...and the per-CA cross-sign-twin suppression (keyed on _spki_fp) is gone.
unlike( $cmc, qr/_spki_fp/,
      'the special SPKI cross-sign-twin suppression is removed' );
unlike( $cmc, qr/cross-sign twin/,
      'no cross-sign-twin special-casing remains' );
# Backfilled CA certs are classified by their own basicConstraints.
like( $cmc, qr/is_ca\s*=>\s*\(\s*cert_is_ca\(\$der\)/,
      'backfilled certs carry a correct is_ca classification' );

done_testing();
