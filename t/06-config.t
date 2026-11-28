#
# t/06-config.t - unit tests for the external configuration loader
# (load_config / _have_exe).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

# target package vars the loader writes into, plus the whitelist it consults
our ( $OPENSSL, $MAX_BLOCKS, $enable_proxy, $TRUST_FORWARDED_PROTO,
      $CRL_PROXY, $CA_CACHE_MAX, $CONV_TMP );
our %CFG_TYPE = (
    OPENSSL               => 's', MAX_BLOCKS => 'i', enable_proxy => 'b',
    TRUST_FORWARDED_PROTO => 'b', CRL_PROXY  => 's', CA_CACHE_MAX => 'i',
    CONV_TMP              => 's',
);

main::load_decls( 'sub load_config', 'sub _have_exe' );

# defaults (as in the script)
$OPENSSL = '/usr/bin/openssl'; $MAX_BLOCKS = 64; $enable_proxy = 1;
$TRUST_FORWARDED_PROTO = 0; $CRL_PROXY = 'http://proxy.acme.com:3128';
$CA_CACHE_MAX = 500; $CONV_TMP = '';

my ( $fh, $file ) = File::Temp::tempfile( UNLINK => 1 );
print $fh <<'CFG';
# external configuration sample
OPENSSL = /opt/freeware/bin/openssl
MAX_BLOCKS = 128
enable_proxy = off
TRUST_FORWARDED_PROTO = yes
CRL_PROXY = "http://proxy.example:3128"
CA_CACHE_MAX = not_a_number
CONV_TMP = /ram/tmp
UNKNOWN_KEY = whatever
CFG
close $fh;

ok( load_config($file), 'load_config returns true for a readable file' );
is( $OPENSSL, '/opt/freeware/bin/openssl', 'string override applied' );
is( $MAX_BLOCKS, 128, 'integer override applied' );
is( $enable_proxy, 0, 'boolean "off" -> 0' );
is( $TRUST_FORWARDED_PROTO, 1, 'boolean "yes" -> 1' );
is( $CRL_PROXY, 'http://proxy.example:3128', 'surrounding quotes stripped' );
is( $CA_CACHE_MAX, 500, 'malformed integer ignored (default kept)' );
is( $CONV_TMP, '/ram/tmp', 'second string override applied' );

is( load_config('/nonexistent/decode_cer.cfg.xyz'), undef,
    'missing config file is a safe no-op' );

ok( _have_exe('/bin/sh'),            '_have_exe: existing absolute path' );
ok( !_have_exe('/nonexistent/xyzzy'),'_have_exe: missing path' );
ok( !_have_exe(''),                  '_have_exe: empty string' );

done_testing();
