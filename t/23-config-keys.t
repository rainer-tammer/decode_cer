#
# t/23-config-keys.t - config parsing: keys are case-insensitive and resolve to
# the canonical UPPERCASE whitelist spelling; deprecated proxy keys still work.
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
    LOCAL_NETWORK => 's', ONLINE_TIMEOUT => 'i',
);
our %CFG_ALIAS = (
    enable_proxy => 'ENABLE_PROXY', CRL_PROXY => 'PROXY',
    proxy_user => 'PROXY_USER', proxy_pass => 'PROXY_PASSWD',
);
our %CFG_CANON    = map { uc($_) => $_             } keys %CFG_TYPE;
our %CFG_ALIAS_UC = map { uc($_) => $CFG_ALIAS{$_} } keys %CFG_ALIAS;

our ( $PROXY, $ENABLE_PROXY, $PROXY_USER, $PROXY_PASSWD, $LOCAL_NETWORK, $ONLINE_TIMEOUT );

main::load_decls('sub load_config');

# silence the expected deprecation warnings
local $SIG{__WARN__} = sub { };

my ( $fh, $path ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh <<'CFG';
# mixed-case keys must all resolve
proxy        = http://proxy.acme.com:3128
Enable_Proxy = yes
local_network = *.acme.com, 10.0.0.0/8
OnlineTimeoutTypo = 99
ONLINE_TIMEOUT = 20
# a deprecated alias, lower case
Proxy_User   = svc
CFG
close $fh;

load_config($path);

is( $PROXY, 'http://proxy.acme.com:3128', 'lower-case "proxy" set $PROXY' );
is( $ENABLE_PROXY, 1,                      'mixed-case "Enable_Proxy=yes" -> 1' );
is( $LOCAL_NETWORK, '*.acme.com, 10.0.0.0/8', 'lower-case "local_network" set value verbatim' );
is( $ONLINE_TIMEOUT, 20,                   'ONLINE_TIMEOUT parsed as int' );
is( $PROXY_USER, 'svc',                    'mixed-case deprecated alias Proxy_User -> PROXY_USER' );

# an unknown key (typo) must be ignored, not assigned anywhere
{ no warnings 'once';
  ok( !defined $main::OnlineTimeoutTypo, 'unknown key ignored' ); }

done_testing();
