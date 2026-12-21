#
# t/72-request-budget.t - S4: outbound work is gated on a same-origin POST and bounded by a per-request
# wall-clock budget and AIA fetch caps.
#   - _net_crl_wanted / _net_ocsp_wanted refuse unless $REQ_WRITE_OK is set.
#   - _req_over_budget is false with no deadline, true once the deadline passes.
#   - aia_fetch_chain caps caIssuers URLs per cert and total fetches per request,
#     and checks the budget (verified textually against the source).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $REQ_WRITE_OK, $HAVE_CRL, $REQ_DEADLINE );
main::load_decls( map { "sub $_" }
    qw/_net_crl_wanted _net_ocsp_wanted _req_over_budget _now/ );

# Minimal CGI stand-in: param() lookup only.
package FakeQ;
sub new { my ( $c, %p ) = @_; bless { %p }, $c }
sub param { my ( $s, $k ) = @_; $s->{$k} }
package main;

$HAVE_CRL = 1;

#--- origin gate: a cross-site POST ($REQ_WRITE_OK=0) never triggers a fetch ----
{
    local $REQ_WRITE_OK = 0;
    my $q = FakeQ->new( p_crl => 1, p_ocsp => 1 );
    is( main::_net_crl_wanted($q),  0, 'CRL refused when not same-origin' );
    is( main::_net_ocsp_wanted($q), 0, 'OCSP refused when not same-origin' );
}

#--- same-origin POST with the box ticked is allowed ---------------------------
{
    local $REQ_WRITE_OK = 1;
    my $q = FakeQ->new( p_crl => 1, p_ocsp => 1 );
    is( main::_net_crl_wanted($q),  1, 'CRL allowed for same-origin + p_crl' );
    is( main::_net_ocsp_wanted($q), 1, 'OCSP allowed for same-origin + p_ocsp' );

    my $q2 = FakeQ->new();                 # same-origin but boxes unticked
    is( main::_net_crl_wanted($q2),  0, 'CRL off when p_crl absent' );
    is( main::_net_ocsp_wanted($q2), 0, 'OCSP off when p_ocsp absent' );
}

#--- CRL also requires the Crypt::X509::CRL support flag -----------------------
{
    local $REQ_WRITE_OK = 1;
    local $HAVE_CRL     = 0;
    my $q = FakeQ->new( p_crl => 1 );
    is( main::_net_crl_wanted($q), 0, 'CRL off when Crypt::X509::CRL unavailable' );
}

#--- wall-clock budget ---------------------------------------------------------
{
    local $REQ_DEADLINE = 0;               # no budget armed
    is( main::_req_over_budget(), 0, 'not over budget when no deadline' );

    local $REQ_DEADLINE = main::_now() - 1; # deadline already in the past
    is( main::_req_over_budget(), 1, 'over budget once the deadline passes' );

    local $REQ_DEADLINE = main::_now() + 100;
    is( main::_req_over_budget(), 0, 'within budget before the deadline' );
}

#--- the AIA chain loop wires in the caps and the budget -----------------------
{
    my $src = main::tool_src();
    like( $src, qr/\$AIA_MAX_URLS/,           'per-cert caIssuers cap referenced' );
    like( $src, qr/\$AIA_MAX_FETCHES/,        'per-request AIA fetch cap referenced' );
    like( $src, qr/\$AIA_FETCH_COUNT\s*>=\s*\$max_fetches/,
          'per-request AIA fetch cap enforced' );
    like( $src, qr/_req_over_budget/,         'budget checked in a fetch loop' );
    like( $src, qr/\$AIA_WANTED\s*=\s*\(\s*\$ENABLE_AIA_FETCH\s*&&\s*\$REQ_WRITE_OK/,
          'AIA chasing gated on same-origin' );
}

done_testing();
