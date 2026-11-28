#
# t/28-openssl-config.t - the OpenSSL config keys: OPENSSL_BIN is canonical and
# writes $OPENSSL via %CFG_VARMAP; the old OPENSSL key still works (deprecated
# alias); OPENSSL_CONF/OPENSSL_MODULES/OPENSSL_VER are strings; PFX_EXPORT_LEGACY
# is a boolean. Exercises the REAL whitelist/alias/varmap from decode_cer.mpl.
#
use strict;
use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# Pull the real whitelist, alias map and varmap out of the script, then derive
# the two lookup tables exactly as the script does.
main::load_decls( '%CFG_TYPE', '%CFG_ALIAS', '%CFG_VARMAP', 'sub load_config' );
our ( %CFG_TYPE, %CFG_ALIAS, %CFG_VARMAP );
our %CFG_CANON    = map { uc($_) => $_             } keys %CFG_TYPE;
our %CFG_ALIAS_UC = map { uc($_) => $CFG_ALIAS{$_} } keys %CFG_ALIAS;

# The script variables the loader will assign to.
our ( $OPENSSL, $OPENSSL_CONF, $OPENSSL_MODULES, $OPENSSL_VER, $PFX_EXPORT_LEGACY );

# the whitelist must advertise the new canonical names (not the old OPENSSL)
ok(   exists $CFG_TYPE{OPENSSL_BIN},     'OPENSSL_BIN is whitelisted' );
ok( ! exists $CFG_TYPE{OPENSSL},         'bare OPENSSL is no longer a canonical key' );
is( $CFG_ALIAS{OPENSSL}, 'OPENSSL_BIN',  'OPENSSL is a deprecated alias of OPENSSL_BIN' );
is( $CFG_VARMAP{OPENSSL_BIN}, 'OPENSSL', 'OPENSSL_BIN maps to the $OPENSSL variable' );
is( $CFG_TYPE{PFX_EXPORT_LEGACY}, 'b',   'PFX_EXPORT_LEGACY is a boolean' );

my @warns;
local $SIG{__WARN__} = sub { push @warns, $_[0] };

my ( $fh, $path ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh <<'CFG';
# canonical, mixed case -> must drive $OPENSSL through the varmap
Openssl_Bin     = /usr/local/openssl/bin/openssl
openssl_conf    = /usr/local/openssl/ssl/openssl.cnf
OPENSSL_MODULES = /usr/local/openssl/lib/ossl-modules
openssl_ver     = 3.5.9
pfx_export_legacy = yes
CFG
close $fh;
load_config($path);

is( $OPENSSL, '/usr/local/openssl/bin/openssl',
    'OPENSSL_BIN (any case) sets $OPENSSL via the varmap' );
is( $OPENSSL_CONF, '/usr/local/openssl/ssl/openssl.cnf', 'OPENSSL_CONF string set' );
is( $OPENSSL_MODULES, '/usr/local/openssl/lib/ossl-modules', 'OPENSSL_MODULES string set' );
is( $OPENSSL_VER, '3.5.9',   'OPENSSL_VER string set' );
is( $PFX_EXPORT_LEGACY, 1,   'PFX_EXPORT_LEGACY=yes -> 1' );
{ no warnings 'once';
  ok( !defined $main::OPENSSL_BIN, 'no stray $OPENSSL_BIN variable (varmap redirected it)' ); }

# the deprecated bare OPENSSL key still works and warns
( $OPENSSL, @warns ) = ( undef );
my ( $fh2, $path2 ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh2 "OPENSSL = /opt/openssl-1.0.2/bin/openssl\n";
close $fh2;
load_config($path2);
is( $OPENSSL, '/opt/openssl-1.0.2/bin/openssl', 'deprecated OPENSSL key still sets $OPENSSL' );
ok( ( grep { /deprecated/i && /OPENSSL/ } @warns ), 'deprecated OPENSSL key warns' );

done_testing();
