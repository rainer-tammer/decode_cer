#
# t/26-foot-newquery.t - the foot "New query" button is suppressed only when
# chain_controls already showed one and nothing VISIBLE was rendered after it
# (a lone CRL / CSR / key, or a cert whose chain only auto-completed - the chain
# diagram is display:none until "Analyze chain", so it does not count; only the
# trust table does). page_foot cannot be regex-extracted (heredocs), so this
# tests chain_controls' real flag-setting plus the exact gating formula
# page_foot uses:  show = new_query && !( CONTROLS_SHOWN && !POST_CONTENT ).
#
use strict;
use warnings;
use Test::More;
use FindBin ();

our ( $ProgName, $CONTROLS_SHOWN, $POST_CONTROLS_CONTENT, $REQ_TOOL );
$ProgName = 'decode_cer.mpl';
$REQ_TOOL = '';
our ( $RC, $TS );    # controllable render_chain / trust_section output

require "$FindBin::Bin/testlib.pl";

no warnings 'redefine', 'once';
*main::esc           = sub { my $s = shift; defined $s ? $s : '' };
*main::render_chain  = sub { $main::RC };
*main::trust_section = sub { $main::TS };
use warnings 'redefine', 'once';

main::load_decls('sub chain_controls', 'sub _tool_url', 'sub _aia_note');

# The decision page_foot makes (kept in lock-step with the code under review).
sub foot_shown {
    my ( $new_query, $controls, $post ) = @_;
    return ( $new_query && !( $controls && !$post ) ) ? 1 : 0;
}

#--- chain_controls sets the flags from what follows its button row --------
{
    local ( $RC, $TS ) = ( '', '' );              # lone CRL/CSR/key: empty meta
    $CONTROLS_SHOWN = 0; $POST_CONTROLS_CONTENT = 0;
    my $html = chain_controls( [] );
    like( $html, qr/New query/,    'controls still show their own New query' );
    like( $html, qr/&#8592; Tools</, 'controls show a ← Tools button' );
    # order: New query, then Analyze chain, then Tools (Tools is rightmost)
    my $pos_nq = index( $html, 'New query' );
    my $pos_an = index( $html, 'Analyze chain' );
    my $pos_to = index( $html, '&#8592; Tools<' );
    ok( $pos_nq >= 0 && $pos_an > $pos_nq && $pos_to > $pos_an,
        'button order is New query -> Analyze chain -> Tools (Tools rightmost)' );
    is( $CONTROLS_SHOWN, 1,        'CONTROLS_SHOWN set' );
    is( $POST_CONTROLS_CONTENT, 0, 'nothing after the buttons -> POST flag 0' );
}
{
    local ( $RC, $TS ) = ( '', '<table>trust</table>' );   # a real cert
    $CONTROLS_SHOWN = 0; $POST_CONTROLS_CONTENT = 0;
    chain_controls( [ { idx => 1 }, { idx => 2 } ] );
    is( $POST_CONTROLS_CONTENT, 1, 'trust table after buttons -> POST flag 1' );
}
{
    local ( $RC, $TS ) = ( '<svg>chain</svg>', '' );       # multi-cert chain, no trust table
    $CONTROLS_SHOWN = 0; $POST_CONTROLS_CONTENT = 0;
    chain_controls( [ { idx => 1 }, { idx => 2 } ] );
    is( $POST_CONTROLS_CONTENT, 0,
        'hidden chain diagram alone -> POST flag 0 (chain is display:none until "Analyze chain")' );
}

#--- the gating formula ---------------------------------------------------
is( foot_shown( 1, 1, 0 ), 0, 'controls shown, nothing after  -> foot suppressed' );
is( foot_shown( 1, 1, 1 ), 1, 'controls shown, content after  -> foot kept' );
is( foot_shown( 1, 0, 0 ), 1, 'no controls (error page)       -> foot kept' );
is( foot_shown( 0, 0, 0 ), 0, 'empty form page (no new_query) -> foot off' );
is( foot_shown( 0, 1, 1 ), 0, 'new_query not requested        -> foot off' );

done_testing();
