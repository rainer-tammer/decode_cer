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
      $CRL_PROXY, $CA_CACHE_MAX, $CONV_TMP,
      $INLINE_BOOL, $INLINE_STR, $HASH_PW, $LEAD_HASH );
our %CFG_TYPE = (
    OPENSSL               => 's', MAX_BLOCKS => 'i', enable_proxy => 'b',
    TRUST_FORWARDED_PROTO => 'b', CRL_PROXY  => 's', CA_CACHE_MAX => 'i',
    CONV_TMP              => 's',
    INLINE_BOOL => 'b', INLINE_STR => 's', HASH_PW => 's', LEAD_HASH => 's',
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
INLINE_BOOL = 1                 # 0|1 master switch
INLINE_STR  = /opt/freeware/bin/openssl   # path, with a note
HASH_PW     = "secret#1 value"  # quoted: the inner # is part of the value
LEAD_HASH   = #notacomment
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

# inline-comment handling: an unquoted value drops a whitespace-preceded '# ...',
# so an annotated boolean coerces correctly (the ALLOW_CSR_MAIL = 1 # note bug).
is( $INLINE_BOOL, 1, 'boolean with an inline comment coerces to 1 (not 0)' );
is( $INLINE_STR, '/opt/freeware/bin/openssl',
    'string value drops its trailing inline comment' );
is( $HASH_PW, 'secret#1 value',
    'a quoted value keeps an inner # (no comment stripping inside quotes)' );
is( $LEAD_HASH, '#notacomment',
    'a # with no preceding whitespace is part of the value, not a comment' );

is( load_config('/nonexistent/decode_cer.cfg.xyz'), undef,
    'missing config file is a safe no-op' );

ok( _have_exe('/bin/sh'),            '_have_exe: existing absolute path' );
ok( !_have_exe('/nonexistent/xyzzy'),'_have_exe: missing path' );
ok( !_have_exe(''),                  '_have_exe: empty string' );

done_testing();
