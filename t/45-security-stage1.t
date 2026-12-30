#
# t/45-security-stage1.t - Stage 1 security fixes: F1 (alias injection), F3-OCSP (response auth),
# L2 (mod_perl trust cache), L3 (authority_serial crash), L4 (temp reaper).
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::exec_decls() );

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- F1: an alias from a keystore never reaches a command line ------------------
# Up to 1.4.8 the alias was handed to Java's keytool as an argument, so an alias
# beginning with "-" had to be refused (_alias_safe). The tool reads keystores
# itself now: an alias is compared and printed, nothing is run with it.
main::load_decls( 'sub _jks_alias' );
unlike( $src, qr/\$KEYTOOL\b|\bkeytool_capture|_alias_safe/, 'no keytool call and no alias guard for one is left' );
like( $src, qr/sub jks_extract_key \{[\s\S]{0,600}grep \{ \$_->\{kind\} eq 'key' && \$_->\{alias\} eq \$alias \}/,
      'jks_extract_key finds the entry by comparing the alias' );
like( $src, qr/<p class="jks-slot">Alias <code>\} \. esc\( \$ent->\{alias\} \)/, 'decode_jks prints an alias escaped' );
like( $src, qr/\$conv = \{ error => "Alias '\$alias' is not a private-key entry/, '... and an alias in a message goes through esc() with the message' );
like( $src, qr/\( \$conv->\{error_html\} \/\/ esc\( \$conv->\{error\} \) \)/, '... (the conversion error is escaped where it is printed)' );

#--- F1: _jks_alias (the alias the tool writes) never starts with '-' ------------
unlike( _jks_alias('-J-XshowSettings', ''), qr/^-/, 'an alias for a new keystore loses a leading -' );
is(     _jks_alias('normalalias', ''), 'normalalias',  'a normal alias is unchanged' );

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
