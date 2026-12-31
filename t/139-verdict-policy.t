#!/usr/bin/env perl
#
# t/139-verdict-policy.t - the Overall assessment counts the two policy
# cautions of the trust panel, and the dual-use EKU only from its start date.
#
# The trust panel prints two cautions for a publicly anchored leaf: a validity
# period above the maximum of its issue date, and the dual-use EKU (serverAuth
# with clientAuth). Above them the Overall assessment read "VALID - all checks
# passed". It now reads "VALID WITH CAUTIONS" where the panel shows a caution.
#
# The dual-use EKU rule starts with the issue date 2027-03-15
# ($CLIENTAUTH_SUNSET). A leaf issued before that day is in order as it is;
# the panel only looks ahead to its next reissue. For such a leaf the note is
# information (no warning sign) and the assessment does not change. From the
# start date on the note is a caution and counts.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use Time::Local qw(timegm);
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
like( $src, qr/^our \$CLIENTAUTH_SUNSET\s*=\s*'2027-03-15';/m, 'the start date of the rule is 2027-03-15' );

#--- 1. the model -----------------------------------------------------------------------------------
{
    package M;
    our %REQ_LEAF_VERDICTS;
    sub esc { my $s = shift; defined $s ? $s : '' }
    sub _fp { $_[0] }
    my $t = main::tool_src();
    for my $n (qw(_combined_verdict_model _combined_verdict_html))
    {
        my ($body) = $t =~ /^(sub \Q$n\E\b.*?^\})/sm or die "sub $n not found";
        eval "no strict 'vars'; $body; 1" or die "load $n: $@";      ## no critic
    }
}
my @trusted = ( { verdict => 'TRUSTED', vstate => 'trusted' } );
my %base    = ( identity => 'pass', revocation => 'good', ct => 'compliant', validity => 'valid' );
sub model { local %M::REQ_LEAF_VERDICTS = ( L => { %base, @_ } ); return M::_combined_verdict_model( 'L', \@trusted, '' ) }

{
    my $m = model();
    is( $m->{label}, 'VALID - all checks passed', 'no policy caution: VALID - all checks passed' );
    ok( !( grep { $_->[0] eq 'EKU' || $_->[0] eq 'Validity period' } @{ $m->{dims} } ), '... and no policy input in the row' );

    $m = model( policy_eku => 1 );
    is( $m->{worst}, 1, 'dual-use EKU that counts: a caution' );
    is( $m->{label}, 'VALID WITH CAUTIONS', '... VALID WITH CAUTIONS' );
    my ($d) = grep { $_->[0] eq 'EKU' } @{ $m->{dims} };
    is_deeply( $d, [ 'EKU', 1, 'serverAuth with clientAuth (see below)' ], '... with its own input in the row' );
    like( M::_combined_verdict_html($m), qr/VALID WITH CAUTIONS.*EKU: <span class="rev-unknown">serverAuth with clientAuth \(see below\)<\/span>/s,
          '... shown in the box in the caution colour' );

    $m = model( policy_eku => 0 );
    is( $m->{label}, 'VALID - all checks passed', 'the EKU input set to 0: nothing changes' );

    $m = model( policy_validity => 'above the 398-day maximum for its issue date' );
    is( $m->{label}, 'VALID WITH CAUTIONS', 'validity period above the maximum: VALID WITH CAUTIONS' );
    ($d) = grep { $_->[0] eq 'Validity period' } @{ $m->{dims} };
    is_deeply( $d, [ 'Validity period', 1, 'above the 398-day maximum for its issue date' ], '... with its own input, apart from "Validity"' );
    ok( ( grep { $_->[0] eq 'Validity' && $_->[1] == 2 } @{ $m->{dims} } ), '... the dates themselves stay "in date"' );

    $m = model( policy_eku => 1, policy_validity => 'above the 398-day maximum for its issue date' );
    is( $m->{label}, 'VALID WITH CAUTIONS', 'both: still a caution' );
    $m = model( policy_eku => 1, revocation => 'revoked' );
    is( $m->{label}, 'NOT VALID', 'a caution never lifts a failure: a revoked leaf stays NOT VALID' );
    $m = model( policy_eku => 1, validity => 'expired' );
    is( $m->{label}, 'NOT VALID', '... and so does an expired one' );
}

#--- 2. the trust panel: when it sets the two inputs ------------------------------------------------
# trust_section with the lookups replaced, as in t/14-trust-table.t; the dates are real.
our ( $HAVE_PK, $VALIDATE_TRUST, $ENFORCE_EKU, $STRICT_CRITICAL_EXT ) = ( 1, 1, 1, 0 );
our $CLIENTAUTH_SUNSET = '2027-03-15';
our ( $stub_eku, $stub_reached, $stub_cap ) = ( {}, 1, [ 398, '2020-09-01' ] );
our %REQ_LEAF_VERDICTS;
{
    no warnings qw(redefine once);
    *main::cert_is_ca  = sub { ( $_[0] // '' ) =~ /CA/ ? 1 : 0 };
    *main::esc         = sub { my $s = shift; $s = '' unless defined $s; $s };
    *main::row         = sub { "<tr><th>$_[0]</th><td>$_[1]</td></tr>\n" };
    *main::chain_label = sub { $_[0] };
    *main::_cn_of_der  = sub { $_[0] };
    *main::_fp         = sub { $_[0] };
    *main::_issuer_present_but_unverified = sub { 0 };
    *main::_sct_timestamps        = sub { () };
    *main::trust_store_ders       = sub { [ $_[0] ] };
    *main::chain_validity         = sub { '' };
    *main::chain_distrust_info    = sub { undef };
    *main::_multipurpose_eku_note = sub { '' };
    *main::_cert_eku_set          = sub { $stub_eku };
    *main::_ymd = sub { my @t = gmtime( $_[0] // 0 ); sprintf '%04d-%02d-%02d', $t[5] + 1900, $t[4] + 1, $t[3] };
    *main::validity_cap_for = sub { @$stub_cap };
    *main::_validity_msg    = sub { "validity of $_[0] days is above the $_[1]-day maximum" };
    *main::trust_stores     = sub { ( { key => 'mozilla', label => 'Mozilla (CCADB)', path => 'm' }, { key => 'chrome', label => 'Chrome Root Store', path => 'c' } ) };
    *main::verify_trust_store = sub { return ( $stub_reached, $stub_reached ? ['LEAF'] : [] ) };
}
main::load_decls( 'sub trust_section', 'sub _combined_verdict_model', 'sub _combined_verdict_html' );

my ( $SA, $CA ) = ( '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2' );
sub day { my ( $y, $m, $d ) = @_; return timegm( 0, 0, 12, $d, $m - 1, $y ) }
sub panel
{
    my ( $nb, $days ) = @_;
    %REQ_LEAF_VERDICTS = ( LEAF => { validity => 'valid' } );
    my @m = ( { der => 'LEAF', cn => 'www.acme.com', selfsigned => 0, subject => 'CN=www.acme.com', issuer => 'CN=Issuing CA',
                not_before => $nb, not_after => $nb + 86400 * ( $days // 90 ) } );
    return main::trust_section( \@m );
}
my $INFO    = qr{<div class="rev-detail eku-outlook">&#9432; Dual-use EKU: };
my $CAUTION = qr{<div class="conv-caution">&#9888; Dual-use EKU: };

{
    local $stub_eku = { $SA => 1, $CA => 1 };
    # issued before the start date: the days up to and including 2027-03-14
    for my $d ( [ 2024, 1, 1 ], [ 2026, 12, 30 ], [ 2027, 1, 1 ], [ 2027, 3, 14 ] )
    {
        my $name = sprintf '%04d-%02d-%02d', @$d;
        my $h = panel( day(@$d) );
        like( $h, $INFO, "issued $name (before the start date): the note is information" );
        unlike( $h, $CAUTION, "$name: ... and no caution" );
        like( $h, qr/a future reissue will drop clientAuth/, "$name: ... it looks ahead to the reissue" );
        ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, "$name: nothing is counted" );
        like( $h, qr/Overall assessment.*?VALID - all checks passed/s, "$name: the assessment stays VALID - all checks passed" );
        unlike( $h, qr/VALID WITH CAUTIONS/, "$name: ... not VALID WITH CAUTIONS" );
    }
    # from the start date on
    for my $d ( [ 2027, 3, 15 ], [ 2027, 3, 16 ], [ 2027, 6, 1 ], [ 2030, 1, 1 ] )
    {
        my $name = sprintf '%04d-%02d-%02d', @$d;
        my $h = panel( day(@$d) );
        like( $h, $CAUTION, "issued $name (start date or later): the note is a caution" );
        unlike( $h, $INFO, "$name: ... not information" );
        like( $h, qr/issued on or after 2027-03-15.*Chrome rejects/s, "$name: ... in the present tense" );
        is( $REQ_LEAF_VERDICTS{LEAF}{policy_eku}, 1, "$name: it is counted" );
        like( $h, qr/Overall assessment.*?VALID WITH CAUTIONS.*?EKU: <span class="rev-unknown">serverAuth with clientAuth/s,
              "$name: the assessment reads VALID WITH CAUTIONS and names the EKU" );
    }
    # the very first second of the start date, and the last one before it
    my $h = panel( timegm( 0, 0, 0, 15, 2, 2027 ) );
    like( $h, $CAUTION, '2027-03-15 00:00:00 UTC: counted' );
    $h = panel( timegm( 59, 59, 23, 14, 2, 2027 ) );
    like( $h, $INFO, '2027-03-14 23:59:59 UTC: not yet' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, '... and nothing counted' );
}
{
    # not publicly anchored (internal mTLS): no note and nothing counted, whatever the date
    local $stub_eku     = { $SA => 1, $CA => 1 };
    local $stub_reached = 0;
    my $h = panel( day( 2027, 6, 1 ) );
    unlike( $h, qr/Dual-use EKU/, 'not publicly anchored, issued after the start date: no note' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, '... and nothing counted' );
}
{
    # serverAuth only: nothing, whatever the date
    local $stub_eku = { $SA => 1 };
    my $h = panel( day( 2027, 6, 1 ) );
    unlike( $h, qr/Dual-use EKU/, 'serverAuth only, issued after the start date: no note' );
    like( $h, qr/VALID - all checks passed/, '... the assessment is VALID - all checks passed' );
}
{
    # validity period above the maximum of the issue date
    local $stub_eku = { $SA => 1 };
    my $h = panel( day( 2026, 6, 1 ), 500 );
    like( $h, qr{<div class="conv-caution">&#9888; validity of 500 days is above the 398-day maximum\.</div>}, 'validity above the maximum: the panel shows its caution' );
    is( $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'above the 398-day maximum for its issue date', '... and it is counted, with the maximum of the issue date' );
    like( $h, qr/Overall assessment.*?VALID WITH CAUTIONS.*?Validity period: <span class="rev-unknown">above the 398-day maximum for its issue date/s,
          '... the assessment reads VALID WITH CAUTIONS and names it' );
    $h = panel( day( 2026, 6, 1 ), 398 );
    ok( !defined $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'exactly the maximum: nothing is counted' );
    like( $h, qr/VALID - all checks passed/, '... VALID - all checks passed' );
    {
        local $stub_reached = 0;
        $h = panel( day( 2026, 6, 1 ), 3000 );
        ok( !defined $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'an internal certificate with a long validity: nothing is counted' );
        like( $h, qr/considered internal; validity-period check skipped/, '... the panel says that the check was skipped' );
    }
}

done_testing;
