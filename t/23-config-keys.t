#
# t/23-config-keys.t - config parsing: keys are case-insensitive and resolve to
# the canonical UPPERCASE whitelist spelling; GENUINE deprecated keys still work
# and warn once; a canonical key in any case must NOT warn (regression: a
# case-only historical rename must not "deprecate" the canonical key against
# itself). Also covers FONTS_BASE.
#
use strict;
use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# Minimal whitelist mirroring the real one (canonical keys are UPPERCASE).
our %CFG_TYPE = (
    PROXY => 's', ENABLE_PROXY => 'b', PROXY_USER => 's', PROXY_PASSWD => 's',
    LOCAL_NETWORK => 's', ONLINE_TIMEOUT => 'i', FONTS_BASE => 's',
);
# Only GENUINE renames belong here - a pure case change (enable_proxy, proxy_user)
# must NOT be listed. Keeping one buggy case-only entry in the fixture on purpose
# (ENABLE_proxy) proves the loader's canonical-first ordering defends even when a
# stray case-only alias slips into the table.
our %CFG_ALIAS = (
    CRL_PROXY => 'PROXY', proxy_pass => 'PROXY_PASSWD',
    ENABLE_proxy => 'ENABLE_PROXY',           # deliberately-bad case-only entry
);
our %CFG_CANON    = map { uc($_) => $_             } keys %CFG_TYPE;
our %CFG_ALIAS_UC = map { uc($_) => $CFG_ALIAS{$_} } keys %CFG_ALIAS;

our ( $PROXY, $ENABLE_PROXY, $PROXY_USER, $PROXY_PASSWD,
      $LOCAL_NETWORK, $ONLINE_TIMEOUT, $FONTS_BASE );

main::load_decls('sub load_config');

# capture deprecation warnings instead of silencing them
my @warns;
local $SIG{__WARN__} = sub { push @warns, $_[0] };

my ( $fh, $path ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh <<'CFG';
# mixed-case canonical keys must all resolve, and must NOT warn
proxy        = http://proxy.acme.com:3128
Enable_Proxy = yes
Proxy_User   = svc
local_network = *.acme.com, 10.0.0.0/8
OnlineTimeoutTypo = 99
ONLINE_TIMEOUT = 20
FONTS_BASE   = /decode_cer/fonts
# one GENUINE deprecated alias -> must warn once
proxy_pass   = s3cr3t
CFG
close $fh;

load_config($path);

is( $PROXY, 'http://proxy.acme.com:3128', 'lower-case "proxy" set $PROXY' );
is( $ENABLE_PROXY, 1,                      'mixed-case "Enable_Proxy=yes" -> 1' );
is( $PROXY_USER, 'svc',                    'mixed-case "Proxy_User" -> PROXY_USER (canonical)' );
is( $LOCAL_NETWORK, '*.acme.com, 10.0.0.0/8', 'lower-case "local_network" set value verbatim' );
is( $ONLINE_TIMEOUT, 20,                   'ONLINE_TIMEOUT parsed as int' );
is( $PROXY_PASSWD, 's3cr3t',               'deprecated alias proxy_pass -> PROXY_PASSWD' );
is( $FONTS_BASE, '/decode_cer/fonts',      'FONTS_BASE parsed' );

# an unknown key (typo) must be ignored, not assigned anywhere
{ no warnings 'once';
  ok( !defined $main::OnlineTimeoutTypo, 'unknown key ignored' ); }

# --- deprecation-warning regression --------------------------------------- #
# Exactly ONE deprecation warning must have fired, for the genuine rename
# (proxy_pass) only. ENABLE_PROXY / PROXY_USER / FONTS_BASE are canonical and
# must stay silent even though ENABLE_proxy sits in the alias table as a
# case-only collision (canonical-first ordering must win).
my @dep = grep { /is deprecated/ } @warns;
is( scalar @dep, 1, 'exactly one deprecation warning fired' );
like( $dep[0] || '', qr/proxy_pass/, 'the one warning is for the genuine rename proxy_pass' );
ok( !grep( { /ENABLE_PROXY.*deprecated/i } @dep ),
    'canonical ENABLE_PROXY does NOT warn (self-deprecation regression)' );
ok( !grep( { /PROXY_USER.*deprecated/i } @dep ),
    'canonical PROXY_USER does NOT warn' );

done_testing();
