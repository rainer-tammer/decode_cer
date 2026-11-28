#
# t/32-menu.t - the configurable top-right menu: the one-line MENU value parses
# into the same [ label, url ] shape as the hard-coded @menu default (';' between
# entries, '=>' or '->' between label and url, optional quotes, '@self' -> the
# script's own URL, max 5), and load_config() drives @menu through it.
#
use strict;
use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    '%CFG_TYPE', '%CFG_ALIAS', '%CFG_VARMAP',
    'sub _parse_menu', 'sub load_config',
);
our ( %CFG_TYPE, %CFG_ALIAS, %CFG_VARMAP );
our %CFG_CANON    = map { uc($_) => $_             } keys %CFG_TYPE;
our %CFG_ALIAS_UC = map { uc($_) => $CFG_ALIAS{$_} } keys %CFG_ALIAS;

our ( $ProgName, @menu );
$ProgName = 'decode_cer.cgi';

#--- _parse_menu: the core grammar ---------------------------------------------
is( $CFG_TYPE{MENU}, 'm',          'MENU is a list-typed config key' );
is( $CFG_VARMAP{MENU}, 'menu',     'MENU maps to the @menu variable' );

my @m = _parse_menu(
    q{Home => https://www.acme.com ; RZ-Tools -> /rz.html ; New query => @self} );
is( scalar @m, 3,                  'three entries parsed' );
is_deeply( $m[0], [ 'Home', 'https://www.acme.com' ], 'label => url, trimmed' );
is_deeply( $m[1], [ 'RZ-Tools', '/rz.html' ],           '-> separator also accepted' );
is_deeply( $m[2], [ 'New query', '/cgi-bin/decode_cer.cgi' ], '@self expands to the script URL' );

# optional surrounding quotes are stripped, spaces inside a label kept
@m = _parse_menu( q{ 'My Tools' => "https://x/y?a=1" } );
is_deeply( $m[0], [ 'My Tools', 'https://x/y?a=1' ], 'quotes optional; = in query preserved' );

# empty -> no menu; malformed entry (no separator) skipped
is_deeply( [ _parse_menu('') ], [], 'empty value -> empty list' );
is_deeply( [ _parse_menu('   ') ], [], 'blank value -> empty list' );
@m = _parse_menu( q{Good => /g ; this-has-no-separator ; Two => /t} );
is( scalar @m, 2,                  'entry without a separator is skipped' );

# cap at 5
@m = _parse_menu( join ' ; ', map { "L$_ => /u$_" } 1 .. 7 );
is( scalar @m, 5,                  'no more than five entries' );

#--- load_config end to end ----------------------------------------------------
local $SIG{__WARN__} = sub { };
my ( $fh, $path ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh "MENU = Home => https://www.acme.com ; New query => \@self\n";
close $fh;

@menu = ( [ 'stale', '/old' ] );       # a value load_config must replace
load_config($path);
is( scalar @menu, 2,               'load_config set @menu from MENU' );
is_deeply( $menu[0], [ 'Home', 'https://www.acme.com' ], 'first entry loaded' );
is_deeply( $menu[1], [ 'New query', '/cgi-bin/decode_cer.cgi' ], '@self resolved on load' );

# an empty MENU line clears the menu
my ( $fh2, $path2 ) = File::Temp::tempfile( 'cfg_XXXXXX', TMPDIR => 1, UNLINK => 1 );
print $fh2 "MENU =\n";
close $fh2;
@menu = ( [ 'x', '/x' ] );
load_config($path2);
is_deeply( \@menu, [], 'empty MENU line -> no menu' );

done_testing();
