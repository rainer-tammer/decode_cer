#
# t/29-openssl-caps.t - the OpenSSL capability model and the provider-env it
# feeds the forked child, plus the PFX block splitter. No real binary is run:
# $HAVE_OPENSSL is forced off so detection short-circuits and the OPENSSL_VER
# override drives the table directly.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    'sub openssl_version_string',
    'sub openssl_capabilities',
    'sub openssl_cap',
    'sub _openssl_child_env',
    'sub _pfx_split_blocks',
);

our ( $HAVE_OPENSSL, $OPENSSL, $OPENSSL_VER, $OPENSSL_VER_DETECTED,
      $OPENSSL_CONF, $OPENSSL_MODULES, $_OPENSSL_CAP_FOR );
our %OPENSSL_CAP;

# Force detection to short-circuit: with no binary, openssl_version_string() is a
# no-op and the OPENSSL_VER override alone drives the table.
$HAVE_OPENSSL = 0;
$OPENSSL      = '/no/such/openssl';

# helper: reset the per-binary cache so a changed OPENSSL_VER re-derives
sub _recap { %OPENSSL_CAP = (); undef $_OPENSSL_CAP_FOR; return openssl_capabilities(); }

#--- 3.x: all modern capabilities on --------------------------------------------
$OPENSSL_VER = '3.5.9';
my $c = _recap();
is( $c->{major}, 3,          '3.5.9 -> major 3' );
is( $c->{version}, '3.5.9',  'version string carried through' );
ok( $c->{providers},   '3.x: providers' );
ok( $c->{legacy_flag}, '3.x: -legacy available' );
ok( $c->{noenc},       '3.x: -noenc available' );
ok( $c->{modern_p12},  '3.x: reads modern PKCS#12' );

#--- 1.0.2: everything provider/legacy-ish off ----------------------------------
$OPENSSL_VER = '1.0.2';
$c = _recap();
is( $c->{major}, 1,            '1.0.2 -> major 1' );
ok( !$c->{providers},   '1.x: no providers' );
ok( !$c->{legacy_flag}, '1.x: no -legacy flag' );
ok( !$c->{modern_p12},  '1.x: cannot read modern PKCS#12' );

#--- unknown (no override, no binary) -------------------------------------------
$OPENSSL_VER = '';
$c = _recap();
is( $c->{major}, 0,           'unknown -> major 0' );
ok( !$c->{providers},   'unknown: no capabilities asserted' );

#--- child env: only injected for a 3.x binary, only when set -------------------
$OPENSSL_CONF    = '/usr/local/openssl/ssl/openssl.cnf';
$OPENSSL_MODULES = '/usr/local/openssl/lib/ossl-modules';

$OPENSSL_VER = '3.5.9'; _recap();
my $e = _openssl_child_env();
is( $e->{OPENSSL_CONF},    '/usr/local/openssl/ssl/openssl.cnf', '3.x: OPENSSL_CONF injected' );
is( $e->{OPENSSL_MODULES}, '/usr/local/openssl/lib/ossl-modules', '3.x: OPENSSL_MODULES injected' );

$OPENSSL_VER = '1.0.2'; _recap();
is_deeply( _openssl_child_env(), {}, '1.0.2: no provider env fed to the child' );

$OPENSSL_VER = '3.5.9'; _recap();
( $OPENSSL_CONF, $OPENSSL_MODULES ) = ( '', '' );
is_deeply( _openssl_child_env(), {}, '3.x but unset: nothing injected (burned-in dirs)' );

#--- _pfx_split_blocks: leaf is the key-matching cert, else the first -----------
# deterministic stubs so the splitter's match logic is exercised without crypto
no warnings 'redefine', 'once';
local *main::key_pem_spki_sha256 = sub { 'KK' };
local *main::cert_spki_sha256    = sub { $_[0] =~ /MATCH/ ? 'KK' : 'XX' };

my $key   = "-----BEGIN PRIVATE KEY-----\nk\n-----END PRIVATE KEY-----";
my $cA    = "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----";
my $cMtch = "-----BEGIN CERTIFICATE-----\nMATCH\n-----END CERTIFICATE-----";

my ( $leaf, $ca, $k ) = _pfx_split_blocks( [ $cA, $cMtch, $key ] );
is( $leaf, $cMtch,            'leaf = the cert whose SPKI matches the key' );
like( $ca, qr/AAA/,           'the non-leaf cert goes to the CA set' );
is( $k, $key,                 'key PEM returned' );

# no private key -> first cert is the leaf, no crypto consulted
( $leaf, $ca, $k ) = _pfx_split_blocks( [ $cA, $cMtch ] );
is( $leaf, $cA,              'no key: leaf = first certificate' );
like( $ca, qr/MATCH/,        'remaining cert in the CA set' );
is( $k, '',                  'no key -> empty key string' );

done_testing();
