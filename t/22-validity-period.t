#
# t/22-validity-period.t - VALIDITY_PERIODE step-function cap keyed on notBefore.
#   validity_cap_for( $notBefore_epoch ) -> ( maxdays, 'YYYY-MM-DD' ) or ()
#
use strict;
use warnings;
use Test::More;
use Time::Local ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $VALIDITY_PERIODE, @VP_TABLE, $VP_SRC );
$VP_SRC = "\0unparsed";

main::load_decls(
    'sub _ymd_to_epoch', 'sub _vp_parse', 'sub validity_cap_for', 'sub _validity_msg',
);

sub ep { Time::Local::timegm( 0, 0, 0, $_[2], $_[1] - 1, $_[0] - 1900 ) }
sub reparse { $VP_SRC = "\0unparsed"; }

$VALIDITY_PERIODE =
  '2015-04-01/1185;2018-03-01/825;2020-09-01/398;2026-03-15/200;2027-03-15/100;2029-03-15/47';

#--- correct tier picked by notBefore ------------------------------------
my @cases = (
    [ 2014, 6, 1,  undef, undef ],              # before earliest -> no cap
    [ 2015, 4, 1,  1185,  '2015-04-01' ],        # exactly on a breakpoint
    [ 2016, 1, 1,  1185,  '2015-04-01' ],
    [ 2019, 1, 1,  825,   '2018-03-01' ],
    [ 2020, 8, 15, 825,   '2018-03-01' ],        # Aug 2020 is still the 825 tier
    [ 2020, 9, 1,  398,   '2020-09-01' ],        # 398 regime starts here
    [ 2024, 6, 1,  398,   '2020-09-01' ],
    [ 2026, 6, 1,  200,   '2026-03-15' ],
    [ 2027, 6, 1,  100,   '2027-03-15' ],
    [ 2030, 1, 1,  47,    '2029-03-15' ],
);
for my $c (@cases)
{
    reparse();
    my ( $cap, $win ) = validity_cap_for( ep( @{$c}[0,1,2] ) );
    if ( defined $c->[3] )
    {
        is( $cap, $c->[3], "cap for $c->[0]-$c->[1]-$c->[2] = $c->[3]" );
        is( $win, $c->[4], "window for $c->[0]-$c->[1]-$c->[2]" );
    }
    else
    {
        is( $cap, undef, "no cap before earliest entry ($c->[0]-$c->[1])" );
    }
}

#--- unparseable / empty -> default 398 ----------------------------------
{
    local $VALIDITY_PERIODE = ''; reparse();
    my ( $cap, $win ) = validity_cap_for( ep( 2024, 1, 1 ) );
    is( $cap, 398, 'empty schedule falls back to 398' );
    is( $win, '',  'fallback has no window label' );
}
{
    # bad entries warn by design; swallow only that message, re-emit anything else
    local $SIG{__WARN__} = sub { warn $_[0] unless $_[0] =~ /bad VALIDITY_PERIODE/ };
    local $VALIDITY_PERIODE = 'garbage;also-bad'; reparse();
    my ( $cap ) = validity_cap_for( ep( 2024, 1, 1 ) );
    is( $cap, 398, 'all-bad schedule falls back to 398' );
}
{
    # one good + one bad entry: the good one is kept
    local $SIG{__WARN__} = sub { warn $_[0] unless $_[0] =~ /bad VALIDITY_PERIODE/ };
    local $VALIDITY_PERIODE = 'nonsense;2020-09-01/398'; reparse();
    my ( $cap, $win ) = validity_cap_for( ep( 2024, 1, 1 ) );
    is( $cap, 398,          'bad entries skipped, good kept' );
    is( $win, '2020-09-01', 'window from the surviving entry' );
}

#--- order independence ---------------------------------------------------
{
    local $VALIDITY_PERIODE = '2026-03-15/200;2015-04-01/1185;2020-09-01/398'; reparse();
    my ( $cap ) = validity_cap_for( ep( 2024, 1, 1 ) );
    is( $cap, 398, 'entries sorted regardless of file order' );
}

#--- message text ---------------------------------------------------------
is( _validity_msg( 730, 398, '2020-09-01' ),
    'validity of 730 days exceeds the 398-day maximum for certificates issued on/after 2020-09-01',
    'message names span, cap and window' );
is( _validity_msg( 500, 398, '' ),
    'validity of 500 days exceeds the 398-day maximum',
    'message omits window when none' );

done_testing();
