#!/usr/bin/perl
# t/84-ocsp-order.t - OCSP is primed before CRL so a slow/large CRL cannot starve
# it, and each certificate is queried at most once per request (memoised).
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub ocsp_check', 'sub _fp', '%OCSP_MEM' );

# A pre-populated memo entry must be returned without calling the real query
# (_ocsp_do is not even loaded here, so a miss would blow up).
my $der = 'fake-certificate-der-bytes-for-fingerprinting';
my $fp  = main::_fp($der);
{ no warnings 'once'; %main::OCSP_MEM = ( $fp => [ 'good', 'cached result' ] ); }
is_deeply( [ main::ocsp_check( $der, [] ) ], [ 'good', 'cached result' ],
           'ocsp_check returns the memoised result without re-querying' );

# Source guards for the reorder wiring.
my $src = do { local $/; open my $f, '<', "$FindBin::Bin/../decode_cer.mpl" or die $!; <$f> };
like( $src, qr/sub ocsp_prime\b/,          'ocsp_prime is defined' );
like( $src, qr/sub _ocsp_prime_once\b/,     '_ocsp_prime_once is defined' );
like( $src, qr/_ocsp_prime_once\(\);\s*\n\s*my \@urls = crl_urls_of/,
      'OCSP is primed before the CRL fetch inside decode_one' );
like( $src, qr/\$OCSP_PRIME_WANTED\s*=\s*_net_ocsp_wanted/,
      'OCSP priming is gated on OCSP being wanted' );
like( $src, qr/\$OCSP_MEM\{\$fp\}\s*=\s*\[\@r\]/,
      'ocsp_check memoises the result by fingerprint' );
like( $src, qr/\$OCSP_TIME \+= _now\(\) - \$t0;/,
      'OCSP time is accounted during priming' );

done_testing();
