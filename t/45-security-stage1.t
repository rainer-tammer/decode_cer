#
# t/45-security-stage1.t - Stage 1 security fixes: F1 (alias injection), F3-OCSP (response auth),
# L2 (mod_perl trust cache), L3 (authority_serial crash), L4 (temp reaper).
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F1: _alias_safe accepts real aliases, rejects option-looking ones ---------
main::load_decls( 'sub _alias_safe', 'sub _jks_alias', 'sub _jks_keytool_err' );

ok(  _alias_safe('serverkey'),        'plain alias ok' );
ok(  _alias_safe('my.key_01'),        'dots/underscores/digits ok' );
ok(  _alias_safe('host name @site-1'),'spaces/@/hyphen inside ok' );
ok( !_alias_safe('-J-showversion'),   'leading - rejected (JVM option)' );
ok( !_alias_safe('-XshowSettings'),   'leading - rejected (settings dump)' );
ok( !_alias_safe(''),                 'empty rejected' );
ok( !_alias_safe(undef),              'undef rejected' );
ok( !_alias_safe('.hidden'),          'leading dot rejected' );

#--- F1: _jks_alias (friendlyName) never starts with '-' -----------------------
unlike( _jks_alias('-J-XshowSettings', ''), qr/^-/, 'friendlyName strips leading -' );
is(     _jks_alias('normalalias', ''), 'normalalias',  'normal friendlyName unchanged' );

#--- F1: keytool stderr is sanitised (no temp paths / JVM internals) ------------
my $leaky = "Illegal option: /www/certcache/tmp/cvpw12ab.txt\njava.home = /usr/lib/jvm/x";
my $clean = _jks_keytool_err( $leaky, 'keytool failed' );
unlike( $clean, qr{/www/certcache|/usr/lib/jvm|cvpw}, 'temp paths / jvm home stripped' );

#--- F1: the extraction path guards the alias before keytool -------------------
like( $src, qr/sub jks_extract_key\b[\s\S]{0,500}unless _alias_safe\(\$alias\)/,
      'jks_extract_key refuses an unsafe alias up front' );
like( $src, qr/defined \$target && !_alias_safe\(\$target\)/,
      'decode_jks refuses an unsafe resolved alias' );

#--- F3-OCSP: a verified signature is now required -----------------------------
like( $src, qr/openssl_capture\(\s*\[ 'ocsp', '-respin'[\s\S]{0,200}my \$text/,
      'OCSP response is captured with its exit code' );
like( $src, qr/\$text !~ \/Response verify OK\/i/,
      'OCSP requires "Response verify OK"' );
like( $src, qr/Status times invalid/,
      'OCSP rejects a stale (times-invalid) response' );
like( $src, qr/\\Q\$cp\\E:\\s\*\(good\|revoked\|unknown\)/,
      'OCSP reads the per-certificate summary line, not the first Cert Status' );
# OCSP responder signature is verified against the issuer's chain to a self-signed
# root (so a responder that chains above the immediate issuer still verifies),
# while -issuer stays the immediate issuer (delegated-responder authorization is
# enforced by openssl independently of -CAfile).
like( $src, qr/_self_signed\(\$x\)[\s\S]{0,200}find_issuer_der\( \$cur, \$known \)/,
      'OCSP builds the issuer->root trust chain for verification' );
like( $src, qr/'-issuer', \$ip, '-cert', \$cp,\s*\n\s*'-CAfile', \$caf/,
      'OCSP verifies with issuer=immediate issuer but CAfile=full chain' );

#--- L2: trust DER cache reset at request start --------------------------------
like( $src, qr/# main[\s\S]{0,400}%TRUST_DER_CACHE = \(\);/,
      'the mod_perl trust cache is cleared per request' );

#--- L3: authority_serial wrapped against the no-AKI die ------------------------
like( $src, qr/my \$auth_serial = eval \{ \$decoded->authority_serial \};/,
      'authority_serial is guarded with eval' );

#--- L4: reaper covers every temp prefix ---------------------------------------
my ($reap) = $src =~ /(next unless \$e =~ \/\^\(cvpw[^\n]+)/;
for my $pfx (qw( cvcnf cvcsr cvsc ktout kterr )) {
    like( $reap, qr/\b\Q$pfx\E\b/, "reaper includes $pfx" );
}

done_testing();
