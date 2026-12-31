#
# t/46-trusted-ca-dir.t - L1: trust anchors move to a root-owned $TRUSTED_CA_DIR; the web-writable CA
# cache, CRL and conv-temp dirs become siblings under a root-owned parent.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin;

my $dir  = "$FindBin::Bin/..";
my $src  = do { local $/; open my $f, '<', "$dir/decode_cer.mpl"  or die $!; <$f> };
my $cfg  = do { local $/; open my $f, '<', "$dir/decode_cer.cfg.sample" or die $!; <$f> };
my $prime= do { local $/; open my $f, '<', "$dir/prime_trust.pl" or die $!; <$f> };

#--- new config keys + defaults ------------------------------------------------
like( $src, qr/our \$TRUSTED_CA_DIR = '\/www\/certcache\/trusted-ca\.d';/,
      'TRUSTED_CA_DIR default is the root-owned bundle dir' );
like( $src, qr/our \$MOZILLA_CA = '';/,     'MOZILLA_CA key exists (parallel to the vendor stores)' );
like( $src, qr/our \$CA_CACHE = '\/www\/certcache\/cache';/,
      'CA_CACHE default moved to the web-writable cache/ subdir' );
like( $src, qr/our \$CONV_TMP = '\/www\/certcache\/tmp';/,
      'CONV_TMP default is the web-writable tmp/ subdir' );
like( $src, qr/TRUSTED_CA_DIR\s*=>\s*'s',/, 'TRUSTED_CA_DIR is whitelisted in %CFG_TYPE' );
like( $src, qr/MOZILLA_CA\s*=>\s*'s',/,     'MOZILLA_CA is whitelisted in %CFG_TYPE' );

#--- store resolution now reads $TRUSTED_CA_DIR, not $CA_CACHE -----------------
like( $src, qr/\[ 'mozilla',\s*\$MOZILLA_CA,/,
      'Mozilla store resolves via $MOZILLA_CA then $TRUSTED_CA_DIR' );
like( $src, qr/"\$TRUSTED_CA_DIR\/\$\{file\}_trust\.pem"/,
      'vendor bundles fall back to $TRUSTED_CA_DIR/<name>' );
like( $src, qr/"\$TRUSTED_CA_DIR\/chrome_distrust\.tsv"/,
      'the distrust feed falls back to $TRUSTED_CA_DIR' );
unlike( $src, qr/\$CA_CACHE\/\w+_trust\.pem/,
      'no trust bundle is read from the web-writable CA cache anymore' );

#--- prime_trust writes bundles to the trust dir, cache entries to the cache ---
like( $prime, qr/my \$trust_dir = '\/www\/certcache\/trusted-ca\.d';/,
      'prime_trust has a separate root-owned trust-dir' );
like( $prime, qr/write_file\( "\$trust_dir\/\$s->\{out\}"/,
      'prime_trust writes bundles to the trust dir' );
like( $prime, qr/my \$f\s*=\s*"\$dir\/\$fp\.pem"/,
      'prime_trust writes the per-cert completion cache to the cache dir' );
like( $prime, qr/\$trust_dir = \$c\{TRUSTED_CA_DIR\}/,
      'prime_trust --config picks up TRUSTED_CA_DIR' );

#--- cfg.sample documents the new layout --------------------------------------
like( $cfg, qr/TRUSTED_CA_DIR = \/www\/certcache\/trusted-ca\.d/,
      'cfg.sample shows TRUSTED_CA_DIR' );
like( $cfg, qr/parent MUST be root-owned/,
      'cfg.sample explains the root-owned-parent requirement' );

#--- the customer/enterprise anchor loader accepts more than *.pem -------------
like( $src, qr/grep \{ \/\\\.\(\?:pem\|crt\|cer\|cert\|der\)\$\/i \} readdir/,
      'trust_store_ders reads .pem/.crt/.cer/.cert/.der, not only .pem' );
like( $src, qr/\@ders = \(\$b\) if !\@ders && \$b =~ \/\\A\\x30\\x82\/;/,
      'trust_store_ders falls back to raw DER when a file holds no PEM block' );

done_testing();
