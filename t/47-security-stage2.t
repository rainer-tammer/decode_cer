#!/usr/bin/perl
# Stage 2: F2 (trust-chain hardening) and F3-CRL (CRL authentication).
use strict;
use warnings;
use Test::More;
use FindBin;

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F2: issuers must be CAs; leaf trusted only by exact fp; self-sign verified -
like( $src, qr/next unless cert_is_ca\( \$cand->\{der\} \);\s*#\s*F2/,
      'find_issuer_candidates requires every issuer to be a CA' );
like( $src, qr/my \$reached = \$trusted_fp\{ _fp\(\$leaf_der\) \} \? 1 : 0;/,
      'the leaf is trusted only by an exact fingerprint (no SPKI shortcut)' );
unlike( $src, qr/my \$reached = \$is_trusted->\(\$leaf_der\)/,
      'the old leaf SPKI shortcut is gone' );
like( $src, qr/_self_signed\(\$cd\) && cert_signed_by\( \$der, \$der \)/,
      'a root is accepted only with a verified self-signature' );

#--- F3-CRL: verify signature against the issuer before trusting/caching --------
like( $src, qr/sub _crl_verify\b/, '_crl_verify helper exists' );
like( $src, qr/openssl_exec\(\s*\[ 'crl', '-in', \$cf, '-inform', \$inform, '-CAfile', \$iff, '-noout' \]/,
      'the CRL is verified with openssl crl -CAfile' );
like( $src, qr/return 'UNVERIFIED' unless _crl_verify\( \$der, \$issuer_der \);/,
      'an unverifiable CRL is rejected before indexing' );
like( $src, qr/sub crl_status\b[\s\S]{0,500}unless defined \$issuer_der && length \$issuer_der/,
      'crl_status reports unknown when the issuer is unavailable' );
like( $src, qr/\$crl eq 'UNVERIFIED'/, 'UNVERIFIED surfaces as "unknown" to the user' );
like( $src, qr/\$idx->\{exp\} = \( defined \$idx->\{nu\} && \$idx->\{nu\} < \$cap \)/,
      'the CRL cache lifetime is capped at min(nextUpdate, now + 7 days)' );
like( $src, qr/find_issuer_der\( \$der, \[\] \);[\s\S]{0,120}crl_status\( \$crl_issuer/,
      'decode_one resolves the issuer and passes it to crl_status' );

done_testing();
