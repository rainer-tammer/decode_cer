#
# t/48-security-stage3.t - Stage 3: F4 (DoS) and F5 (SSRF).
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F4: linear PEM scanners (no lazy backtracking) ----------------------------
unlike( $src, qr/-----BEGIN \(\(\?:NEW \)\?CERTIFICATE\(\?: REQUEST\)\?\)-----\(\.\*\?\)/,
      'extract_blocks no longer uses the lazy .*? pattern' );
like( $src, qr/my \$ei = index\( \$text, \$end, \$body_start \);/,
      'extract_blocks uses a forward index() scan' );

# functional: BEGIN-flood with no END returns fast and finds nothing
main::load_decls( 'sub extract_blocks', 'sub extract_key_blocks' );
my $flood = ( "-----BEGIN CERTIFICATE-----\n" x 20000 );
my $t0 = time;
my @b = extract_blocks($flood);
ok( @b == 0, 'a BEGIN-flood yields no blocks' );
ok( time - $t0 < 5, 'and returns quickly (linear)' );
# a real block is still extracted
my @g = extract_blocks("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
is( scalar(@g), 1, 'a well-formed block is still extracted' );
like( $g[0][1], qr/AAAA/, 'with its body' );

#--- F4: cert_signed_by memoised, openssl fork skipped on a definite answer -----
like( $src, qr/our %CERT_SIGNED_MEMO;/, 'cert_signed_by has a memo' );
like( $src, qr/return \$CERT_SIGNED_MEMO\{\$mk\} = \( \$ok \? 1 : 0 \) unless \$\@;/,
      'a definite CryptX answer skips the openssl fallback' );
like( $src, qr/%CERT_SIGNED_MEMO = \(\);/, 'the memo is reset per request' );
like( $src, qr/\$ua->max_size\(\$CRL_MAX\);\s*#\s*F4/, 'the OCSP UA caps response size' );
like( $src, qr/\@urls = \@urls\[ 0 \.\. 2 \] if \@urls > 3;/, 'CRL distribution points are capped' );

#--- F5: new blocked ranges + trailing dot + fail-closed direct -----------------
like( $src, qr/0xC0000000;\s*#\s*192\.0\.0\.0\/24/, 'blocks 192.0.0.0/24' );
like( $src, qr/0xC6120000;\s*#\s*198\.18\.0\.0\/15/, 'blocks 198.18.0.0/15' );
like( $src, qr/0x20 && \$b\[1\] == 0x02;\s*#\s*2002::\/16/, 'blocks 2002::/16 6to4' );
like( $src, qr/64:ff9b::\/96 NAT64/, 'blocks 64:ff9b::/96 NAT64' );
like( $src, qr/IPv4-compatible .*::127\.0\.0\.1/, 'blocks ::a.b.c.d IPv4-compatible' );
like( $src, qr/\$host =~ s\/\\\.\+\$\/\/;\s*#\s*F5/, 'strips a trailing dot before name checks' );
like( $src, qr/host does not resolve \(direct egress cannot be vetted\)[\s\S]{0,80}unless proxy_active/,
      'fails closed on the direct route when nothing resolves' );

#--- F5: online check vets the address on the proxy route too -------------------
like( $src, qr/vet the target address on BOTH routes/,
      'online_fetch_chain checks the address before the proxy branch' );

done_testing();
