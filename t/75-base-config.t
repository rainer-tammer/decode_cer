#!/usr/bin/perl
# t/75-base-config.t - the layered container config:
#   1. load_config() applied base-then-admin: the admin file overrides the base,
#      and a base-only key survives (functional test of the precedence the code
#      relies on when DECODE_CER_BASE_CFG is set).
#   2. the package sample config lists EVERY config key (so a new key is never
#      forgotten again - the bug that prompted this).
#   3. the container split: image-fixed keys live in decode_cer.base.cfg and are
#      kept OUT of the admin decode_cer.cfg.container.
use strict;
use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $dir = "$FindBin::Bin/..";
my $src = do { local $/; open my $f, '<', "$dir/decode_cer.mpl" or die $!; <$f> };

#--- 1. base-then-admin precedence -------------------------------------------
{
    package main;
    our %CFG_TYPE  = ( CONTACT_EMAIL => 's', MAX_POST => 'i', HSTS => 's' );
    our %CFG_ALIAS = ();
    our %CFG_CANON    = map { uc($_) => $_ } keys %CFG_TYPE;
    our %CFG_ALIAS_UC = ();
    our ( $CONTACT_EMAIL, $MAX_POST, $HSTS );
}
main::load_decls('sub load_config');

my ( $bfh, $base ) = File::Temp::tempfile( 'base_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $bfh "CONTACT_EMAIL = base\@image\nMAX_POST = 111\nHSTS = base-hsts\n";
close $bfh;
my ( $afh, $admin ) = File::Temp::tempfile( 'admin_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $afh "CONTACT_EMAIL = admin\@site\n";          # overrides only this key
close $afh;

main::load_config($base);                            # image/system defaults first
main::load_config($admin);                           # admin config second (wins)

is( $main::CONTACT_EMAIL, 'admin@site', 'admin config overrides a base-config key' );
is( $main::MAX_POST,      111,          'a base-only key survives the admin load' );
is( $main::HSTS,          'base-hsts',  'an unoverridden base key keeps its value' );

#--- 2. the code loads the base config BEFORE the admin config ----------------
like( $src, qr/load_config\(\$ENV\{DECODE_CER_BASE_CFG\}\)[\s\S]{0,200}load_config\(\$CONFIG_FILE\)/,
      'decode_cer.mpl loads DECODE_CER_BASE_CFG before the admin CONFIG_FILE' );

#--- 3. every config key is documented in the package sample ------------------
my %typekeys;
if ( $src =~ /our \%CFG_TYPE\s*=\s*\((.*?)\n\);/s )
{
    my $body = $1;
    $typekeys{$1} = 1 while $body =~ /^\s*([A-Z][A-Z0-9_]+)\s*=>/mg;
}
ok( scalar keys %typekeys > 40, 'parsed the CFG_TYPE whitelist from the source' );

my $sample = do { local $/; open my $f, '<', "$dir/decode_cer.cfg.sample" or die $!; <$f> };
my %in_sample;
$in_sample{$1} = 1 while $sample =~ /^#?\s*([A-Z][A-Z0-9_]+)\s*=/mg;
my @missing = sort grep { !$in_sample{$_} } keys %typekeys;
is( "@missing", '', 'every CFG_TYPE key appears in decode_cer.cfg.sample' )
    or diag( "missing from sample: @missing" );

#--- 4. container split: image-fixed in base.cfg, not in the admin config ------
my @image_fixed = qw/ OPENSSL_BIN OPENSSL_CONF OPENSSL_MODULES OPENSSL_VER
    TLS_ENUM_OPENSSL_CONF ASSET_DIR CUSTOMER_TRUSTED_CA_DIR
    CA_CACHE CRL_CACHE CONV_TMP TRUSTED_CA_DIR /;

my $basecfg = do { local $/; open my $f, '<', "$dir/container/decode_cer.base.cfg" or die $!; <$f> };
my $admincfg = do { local $/; open my $f, '<', "$dir/container/decode_cer.cfg.container" or die $!; <$f> };

for my $k (@image_fixed)
{
    like( $basecfg,   qr/^\Q$k\E\s*=/m, "base.cfg sets $k" );
    unlike( $admincfg, qr/^#?\s*\Q$k\E\s*=/m, "admin config does not mention $k" );
}

done_testing();
