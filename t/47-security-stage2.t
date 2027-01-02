#
# t/47-security-stage2.t - Stage 2: F2 (trust-chain hardening) and F3-CRL (CRL authentication).
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin;

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F2: issuers must be CAs; leaf trusted only by exact fp; self-sign verified -
like( $src, qr/next unless cert_is_ca\( \$cand->\{der\} \);\s*#\s*F2/,
      'find_issuer_candidates requires every issuer to be a CA' );
# the leaf is climbed with allow_spki = 0 (last arg), and _trust_climb only
# consults the SPKI index when allow_spki is true, so a cert merely carrying an
# anchor's key is never trusted as the leaf
like( $src, qr/_trust_climb\(\s*\n?\s*\$leaf_der,.*\\%seen, 20, 0, \\\$budget, \[\], \$accept, \$dated \);/s,
      'the leaf is climbed with the SPKI shortcut disabled' );
like( $src, qr/\$allow_spki && do \{ my \$s = _spki_fp\(\$cur\); length \$s && \$trusted_spki->\{\$s\} \}/,
      'the SPKI shortcut applies only to issuers (allow_spki), never the leaf' );
like( $src, qr/_self_signed\(\$cd\) && cert_signed_by\( \$der, \$der \)/,
      'a root is accepted only with a verified self-signature' );

#--- F3-CRL: verify signature against the issuer before trusting/caching --------
like( $src, qr/sub _crl_verify\b/, '_crl_verify helper exists' );
like( $src, qr/openssl_exec\(\s*\[ 'crl', '-in', \$cf, '-inform', \$inform, '-CAfile', \$iff, '-noout' \]/,
      'the CRL is verified with openssl crl -CAfile' );
like( $src, qr/my \( \$vok, \$vwhy \) = _crl_verify\( \$der, \$issuer_der \);\s+if \( !\$vok \) \{ [^\n]*return 'UNVERIFIED'; \}/,
      'an unverifiable CRL is rejected before indexing' );
like( $src, qr/sub crl_status\b[\s\S]{0,900}unless defined \$issuer_der && length \$issuer_der/,
      'crl_status reports unknown when the issuer is unavailable' );
like( $src, qr/\$crl eq 'UNVERIFIED'/, 'UNVERIFIED surfaces as "unknown" to the user' );
like( $src, qr/\$idx->\{exp\} = \( defined \$idx->\{nu\} && \$idx->\{nu\} < \$cap \)/,
      'the CRL cache lifetime is capped at min(nextUpdate, now + 7 days)' );
like( $src, qr/find_issuer_der\( \$der, \\\@REQ_CERT_DERS \);[\s\S]{0,120}crl_status\( \$crl_issuer/,
      'decode_one resolves the issuer (submission set + cache) and passes it to crl_status' );

done_testing();
