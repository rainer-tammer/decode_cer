#
# t/11-crosssign.t - _pick_issuer(): choosing the right issuer when several
# certificates sign a child (the cross-signing cases). Pure selection logic,
# exercised with string stand-ins for DERs and fake trusted/self-signed maps.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _pick_issuer' );

# build the two coderefs _pick_issuer expects from simple hash sets
sub mk { my ( $t, $ss ) = @_;
    ( sub { $t->{ $_[0] } ? 1 : 0 }, sub { $ss->{ $_[0] } ? 1 : 0 } ) }

# --- Let's Encrypt "Root YR": self-signed Root YR is NOT trusted, the cross-
#     signed Root YR (issued by the trusted ISRG Root X1) is also not an anchor
#     itself but must be preferred so the walk can climb to X1. ---------------
{
    my ( $tr, $ss ) = mk( {}, { selfYR => 1 } );    # nothing trusted yet
    is( _pick_issuer( [ 'selfYR', 'crossYR' ], $tr, $ss ), 'crossYR',
        'YR: prefers the cross-signed root over the self-signed dead-end' );
    is( _pick_issuer( [ 'crossYR', 'selfYR' ], $tr, $ss ), 'crossYR',
        'YR: order-independent (cross-sign still chosen)' );
}
# next hop: the cross-sign points at ISRG Root X1, which IS in the store
{
    my ( $tr, $ss ) = mk( { X1 => 1 }, { X1 => 1 } );
    is( _pick_issuer( ['X1'], $tr, $ss ), 'X1', 'YR: climbs to the trusted ISRG Root X1' );
}

# --- USERTrust: the self-signed root IS the trust anchor, so it must win over
#     the cross-signed (AAA) sibling and stop the walk there. ------------------
{
    my ( $tr, $ss ) = mk( { selfUT => 1 }, { selfUT => 1 } );
    is( _pick_issuer( [ 'selfUT', 'crossUT' ], $tr, $ss ), 'selfUT',
        'USERTrust: trusted self-signed anchor beats the cross-sign (no AAA detour)' );
    is( _pick_issuer( [ 'crossUT', 'selfUT' ], $tr, $ss ), 'selfUT',
        'USERTrust: trusted candidate wins regardless of order' );
}

# --- degenerate cases -------------------------------------------------------
{
    my ( $tr, $ss ) = mk( {}, { only => 1 } );
    is( _pick_issuer( ['only'], $tr, $ss ), 'only',
        'single self-signed candidate: returned as the only option' );
    is( _pick_issuer( [], $tr, $ss ), undef, 'no candidates -> undef' );
}

done_testing();
