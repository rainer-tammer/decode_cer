#!/usr/bin/env perl
#
# t/139-verdict-policy.t - the Overall assessment counts the two policy
# cautions of the trust panel, and the EKU rule only from its start date.
#
# The trust panel prints two cautions for a publicly anchored leaf: a validity
# period above the maximum of its issue date, and more than serverAuth in a leaf
# issued on or after 2027-03-15 ($SERVERAUTH_ONLY_FROM, Chrome Root Program
# Policy). Where the panel shows one of them, the assessment above it reads
# "VALID WITH CAUTIONS". A leaf issued before that day is in order as it is: the
# Outlook in the assessment looks ahead, and the verdict does not change.
#
# A third caution depends on the day the tool runs: a CA key on P-256 in a chain
# that Chrome trusts, from 2027-03-15 on ($CHROME_P256_CA_END). Until that day
# the Outlook names the date. This test sets the clock of the tool for it.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use Time::Local qw(timegm);
# the clock of the code that is loaded below: $FAKE_NOW when it is set
our $FAKE_NOW;
BEGIN { no warnings 'once'; *CORE::GLOBAL::time = sub () { return defined $main::FAKE_NOW ? $main::FAKE_NOW : CORE::time() }; }
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
like( $src, qr/^our \$SERVERAUTH_ONLY_FROM\s*=\s*'2027-03-15';/m, 'the start date of the rule is 2027-03-15' );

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
    is_deeply( $d, [ 'EKU', 1, 'more than serverAuth (see Trust verification)' ], '... with its own input in the row' );
    like( M::_combined_verdict_html($m), qr/VALID WITH CAUTIONS.*EKU: <span class="rev-unknown">more than serverAuth \(see Trust verification\)<\/span>/s,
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
    $m = model( policy_p256 => 1 );
    is( $m->{label}, 'VALID WITH CAUTIONS', 'a CA key on P-256 that counts: VALID WITH CAUTIONS' );
    ($d) = grep { $_->[0] eq 'CA key' } @{ $m->{dims} };
    is_deeply( $d, [ 'CA key', 1, 'on P-256, which Chrome announced to stop trusting (see Trust verification)' ], '... with its own input in the row' );
    ok( !( grep { $_->[0] eq 'CA key' } @{ model()->{dims} } ), '... which is not there without it' );
    $m = model( policy_eku => 1, revocation => 'revoked' );
    is( $m->{label}, 'NOT VALID', 'a caution never lifts a failure: a revoked leaf stays NOT VALID' );
    $m = model( policy_eku => 1, validity => 'expired' );
    is( $m->{label}, 'NOT VALID', '... and so does an expired one' );
}

#--- 1b. validity dates per store, and a certificate of the input that no store uses -----------------
{
    my %row = ( t => { verdict => 'TRUSTED', vstate => 'trusted' },    x => { verdict => 'EXPIRED', vstate => 'invalid' },
                d => { verdict => 'DISTRUSTED', vstate => 'distrusted' }, u => { verdict => 'UNTRUSTED', vstate => 'untrusted' } );
    my $trust = sub {
        my ( $validity, @r ) = @_;
        local %M::REQ_LEAF_VERDICTS = ( L => {%base} );
        return M::_combined_verdict_model( 'L', [ @row{@r} ], $validity );
    };
    my $m = $trust->( '', qw(t x u) );
    is_deeply( $m->{dims}[0], [ 'Trust', 1, 'trusted (path outside its dates in some stores)' ],
               'one store trusted, the path of another outside its dates: a caution, with its reason' );
    is( $m->{label}, 'VALID WITH CAUTIONS', '... VALID WITH CAUTIONS, not NOT VALID' );
    is_deeply( $trust->( '', qw(t u) )->{dims}[0], [ 'Trust', 2, 'trusted' ], 'trusted and a store without a path: trusted, as before' );
    is_deeply( $trust->( '', qw(t d) )->{dims}[0], [ 'Trust', 1, 'trusted (some stores distrust)' ], 'trusted and distrusted: the text of before' );
    is_deeply( $trust->( '', qw(t d x) )->{dims}[0], [ 'Trust', 1, 'trusted (some stores distrust, some paths are outside their dates)' ],
               'trusted, distrusted and outside its dates: both reasons' );
    is_deeply( $trust->( '', qw(d x) )->{dims}[0], [ 'Trust', 0, 'DISTRUSTED or outside its dates in every store that knows the root' ],
               'no store accepts it: a failure' );
    is_deeply( $trust->( 'expired', qw(x x u) )->{dims}[0], [ 'Trust', 0, 'chain expired' ], 'chain-wide: the text of before' );
    is( $trust->( 'expired', qw(x x u) )->{label}, 'NOT VALID', '... NOT VALID' );
    # a row without {vstate}: the verdict text decides
    {
        local %M::REQ_LEAF_VERDICTS = ( L => {%base} );
        my $x = M::_combined_verdict_model( 'L', [ { verdict => 'TRUSTED' }, { verdict => 'EXPIRED' } ], '' );
        is( $x->{dims}[0][2], 'trusted (path outside its dates in some stores)', 'a row without vstate: EXPIRED is read from the verdict' );
    }

    $m = model( stale_cert => 1 );
    is( $m->{label}, 'VALID WITH CAUTIONS', 'the input holds a certificate outside its dates that no store uses: a caution' );
    my ($d) = grep { $_->[0] eq 'Supplied chain' } @{ $m->{dims} };
    is_deeply( $d, [ 'Supplied chain', 1, 'holds a certificate outside its dates that no store uses (see Trust verification)' ], '... with its own input in the row' );
    ok( ( grep { $_->[0] eq 'Trust' && $_->[1] == 2 } @{ $m->{dims} } ), '... and Trust stays "trusted"' );
    ok( !( grep { $_->[0] eq 'Supplied chain' } @{ model()->{dims} } ), 'without such a certificate the input is not there' );

    # dates that cannot be read are a failure of that path, like an expired one
    {
        local %M::REQ_LEAF_VERDICTS = ( L => {%base} );
        my $x = M::_combined_verdict_model( 'L', [ { verdict => 'TRUSTED' }, { verdict => 'DATES UNREADABLE' } ], '' );
        is( $x->{dims}[0][2], 'trusted (path outside its dates in some stores)', 'DATES UNREADABLE in one store: a caution' );
        is_deeply( $trust->( 'dates unreadable', qw(x x) )->{dims}[0], [ 'Trust', 0, 'chain dates unreadable' ], 'dates unreadable chain-wide: a failure' );
    }
    # a path search that was stopped at its limit: the trust result is not complete
    $m = model( walk_stopped => 1 );
    is( $m->{label}, 'VALID WITH CAUTIONS', 'a path search stopped at its limit: a caution' );
    ($d) = grep { $_->[0] eq 'Path search' } @{ $m->{dims} };
    is_deeply( $d, [ 'Path search', 1, 'stopped at its limit, the trust result is incomplete (see Trust verification)' ], '... with its own input in the row' );
    ok( !( grep { $_->[0] eq 'Path search' } @{ model()->{dims} } ), 'no search stopped: the input is not there' );
}

#--- 1b. the model: when it asks for the Outlook, and with which "ok" --------------------------------
{
    no warnings qw(redefine once);
    my @got;
    local *M::_outlook_model = sub { @got = @_; return { lead => 'x', items => ['y'], advice => '' } };
    my $asks = sub { @got = (); my $m = model(@_); return !$m->{outlook} ? 'no' : 'ok=' . {@got}->{ok} };
    is( $asks->(), 'no', 'no outlook data: the Outlook is not asked for' );
    is( $asks->( outlook => { active => 0 } ), 'ok=1', 'a certificate in order: asked, and nothing speaks against it' );
    is( $asks->( outlook => { active => 0 }, validity => 'expiring' ), 'ok=1', 'expires soon: a caution, but no doubt about today' );
    is( $asks->( outlook => { active => 0 }, revocation => 'unchecked' ), 'ok=1', 'revocation not determined: no doubt either' );
    is( $asks->( outlook => { active => 0 }, ct => 'indeterminate' ), 'ok=1', 'CT indeterminate: no doubt' );
    is( $asks->( outlook => { active => 0 }, ct => 'noncompliant' ), 'ok=0', 'CT below the policy: a browser may refuse it today' );
    is( $asks->( outlook => { active => 0 }, hygiene => 1 ), 'ok=0', 'security warnings: the same' );
    is( $asks->( outlook => { active => 0 }, identity => 'fail' ), 'no', 'NOT VALID for another reason: no Outlook' );
    is( $asks->( outlook => { active => 0 }, revocation => 'revoked' ), 'no', 'revoked: no Outlook' );
    is( $asks->( outlook => { active => 1 }, identity => 'fail' ), 'ok=0', 'NOT VALID and the root is distrusted already: the Outlook says what a replacement needs' );
    is( $asks->( outlook => { active => 1 }, revocation => 'revoked' ), 'no', '... but not for a revoked certificate' );
    {
        local %M::REQ_LEAF_VERDICTS = ( L => { %base, outlook => { active => 0 } } );
        ok( !M::_combined_verdict_model( 'L', \@trusted, 'expired' )->{outlook}, 'outside its dates: no Outlook' );
    }
}

#--- 2. the trust panel: when it sets the two inputs ------------------------------------------------
# trust_section with the lookups replaced, as in t/14-trust-table.t; the dates are real.
our ( $HAVE_PK, $VALIDATE_TRUST, $ENFORCE_EKU, $STRICT_CRITICAL_EXT ) = ( 1, 1, 1, 0 );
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
    *main::_ec_curve_info         = sub { return () };
    *main::_cert_eku_set          = sub { $stub_eku };
    *main::validity_cap_for = sub { @$stub_cap };
    *main::_next_validity_cap = sub { return () };
    *main::_validity_msg    = sub { "validity of $_[0] days is above the $_[1]-day maximum" };
    *main::trust_stores     = sub { ( { key => 'mozilla', label => 'Mozilla (CCADB)', path => 'm' }, { key => 'chrome', label => 'Chrome Root Store', path => 'c' } ) };
    *main::verify_trust_store = sub { return ( $stub_reached, $stub_reached ? ['LEAF'] : [] ) };
}
main::load_decls( 'sub trust_section', 'sub _combined_verdict_model', 'sub _combined_verdict_html', 'sub _html_plain',
    '%EKU_NAME', '%STD_EKU_PURPOSE', '$SERVERAUTH_ONLY_FROM', '$CHROME_P256_CA_END',
    map { "sub $_" } qw(_ymd _eku_extras _eku_short _eku_label _eku_desc _and_list _eku_private_use _p256_ca_name _validity_days _outlook_model) );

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
my $CAUTION = qr{<div class="conv-caution">&#9888; EKU: this certificate asserts clientAuth besides serverAuth };

{
    local $stub_eku = { $SA => 1, $CA => 1 };
    # issued before the start date: the days up to and including 2027-03-14
    for my $d ( [ 2024, 1, 1 ], [ 2026, 12, 30 ], [ 2027, 1, 1 ], [ 2027, 3, 14 ] )
    {
        my $name = sprintf '%04d-%02d-%02d', @$d;
        my $h = panel( day(@$d) );
        unlike( $h, $CAUTION, "issued $name (before the start date): no caution" );
        ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, "$name: nothing is counted" );
        like( $h, qr/Overall assessment.*?VALID - all checks passed/s, "$name: the assessment stays VALID - all checks passed" );
        unlike( $h, qr/VALID WITH CAUTIONS/, "$name: ... not VALID WITH CAUTIONS" );
    }
    # from the start date on
    for my $d ( [ 2027, 3, 15 ], [ 2027, 3, 16 ], [ 2027, 6, 1 ], [ 2030, 1, 1 ] )
    {
        my $name = sprintf '%04d-%02d-%02d', @$d;
        my $h = panel( day(@$d) );
        like( $h, $CAUTION, "issued $name (start date or later): a caution" );
        is( $REQ_LEAF_VERDICTS{LEAF}{policy_eku}, 1, "$name: it is counted" );
        like( $h, qr/Overall assessment.*?VALID WITH CAUTIONS.*?EKU: <span class="rev-unknown">more than serverAuth/s,
              "$name: the assessment reads VALID WITH CAUTIONS and names the EKU" );
    }
    # the very first second of the start date, and the last one before it
    my $h = panel( timegm( 0, 0, 0, 15, 2, 2027 ) );
    like( $h, $CAUTION, '2027-03-15 00:00:00 UTC: counted' );
    $h = panel( timegm( 59, 59, 23, 14, 2, 2027 ) );
    unlike( $h, $CAUTION, '2027-03-14 23:59:59 UTC: not yet' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, '... and nothing counted' );

    # a certificate that is valid now, issued before the start date: the Outlook,
    # in the box of the assessment, which stays as it is
    my $nb = time - 10 * 86400;
    if ( _ymd($nb) lt '2027-03-15' )
    {
        $h = panel( $nb, 390 );
        like( $h, qr{VALID - all checks passed</span>.*?<div class="cv-outlook"><strong>&#9432; Outlook:</strong> accepted until it expires on \d{4}-\d\d-\d\d\. It cannot be renewed in this form:<ul><li>clientAuth: not allowed in public certificates issued on or after 2027-03-15 \(Chrome Root Program Policy\)\.</li></ul>For mutual TLS, use a CA outside the browser root programs\.</div>}s,
              'valid today, clientAuth, expires after the start date: the Outlook in a box that stays VALID' );
    }
    else { pass('the start date of the rule has passed: nothing to look ahead to') }
}
{
    # not publicly anchored (internal mTLS): no note and nothing counted, whatever the date
    local $stub_eku     = { $SA => 1, $CA => 1 };
    local $stub_reached = 0;
    my $h = panel( day( 2027, 6, 1 ) );
    unlike( $h, qr/EKU: this certificate/, 'not publicly anchored, issued after the start date: no note' );
    ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_eku}, '... and nothing counted' );
}
{
    # serverAuth only: nothing, whatever the date
    local $stub_eku = { $SA => 1 };
    my $h = panel( day( 2027, 6, 1 ) );
    unlike( $h, qr/EKU: this certificate/, 'serverAuth only, issued after the start date: no note' );
    like( $h, qr/VALID - all checks passed/, '... the assessment is VALID - all checks passed' );
}
{
    # validity period above the maximum of the issue date
    local $stub_eku = { $SA => 1 };
    my $h = panel( day( 2026, 6, 1 ), 499 );        # noon to noon: the 500th day has begun
    like( $h, qr{<div class="conv-caution">&#9888; validity of 500 days is above the 398-day maximum\.</div>}, 'validity above the maximum: the panel shows its caution' );
    is( $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'above the 398-day maximum for its issue date', '... and it is counted, with the maximum of the issue date' );
    like( $h, qr/Overall assessment.*?VALID WITH CAUTIONS.*?Validity period: <span class="rev-unknown">above the 398-day maximum for its issue date/s,
          '... the assessment reads VALID WITH CAUTIONS and names it' );
    $h = panel( day( 2026, 6, 1 ), 397 );           # 398 days as the Baseline Requirements count
    ok( !defined $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'exactly the maximum: nothing is counted' );
    like( $h, qr/VALID - all checks passed/, '... VALID - all checks passed' );
    {
        local $stub_reached = 0;
        $h = panel( day( 2026, 6, 1 ), 3000 );
        ok( !defined $REQ_LEAF_VERDICTS{LEAF}{policy_validity}, 'an internal certificate with a long validity: nothing is counted' );
        like( $h, qr/considered internal; validity-period check skipped/, '... the panel says that the check was skipped' );
    }
}

#--- 3. a CA key on P-256: the Outlook before the day, a caution from the day on -----------------------
like( $src, qr/^our \$CHROME_P256_CA_END\s*=\s*'2027-03-15';/m, 'the day Chrome announced for CA keys on P-256 is 2027-03-15' );
{
    no warnings qw(redefine once);
    local $stub_eku = { $SA => 1 };
    local *main::verify_trust_store = sub { return ( $stub_reached, $stub_reached ? [ 'LEAF', 'Issuing CA' ] : [] ) };
    our $ca_curve = 'P-256';
    local *main::_ec_curve_info = sub { return ( $_[0] // '' ) =~ /CA/ ? ( $ca_curve, 256 ) : () };
    my $P256 = qr{<div class="conv-caution">&#9888; CA key: "Issuing CA" has an ECDSA P-256 key\. Chrome announced to stop trusting CA keys on P-256 from 2027-03-15 in chains that lead to a root of its store, so Chrome may reject this chain\. Ask the CA for a chain whose CA keys are on P-384 or RSA\.</div>};
    my $at = sub { local $FAKE_NOW = shift; return panel( $FAKE_NOW - 10 * 86400, 90 ) };

    for my $t ( [ 'ten weeks before', timegm( 0, 0, 12, 1, 0, 2027 ) ], [ 'the last second before', timegm( 59, 59, 23, 14, 2, 2027 ) ] )
    {
        my $h = $at->( $t->[1] );
        unlike( $h, $P256, "$t->[0] the day: no caution" );
        ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_p256}, '... nothing is counted' );
        like( $h, qr/Overall assessment.*?VALID - all checks passed/s, '... the assessment is VALID - all checks passed' );
        like( $h, qr{Outlook:</strong> accepted until 2027-03-15, when Chrome intends to stop trusting its CA key; it expires on \d{4}-\d\d-\d\d\. It cannot be renewed in this form:<ul><li>CA "Issuing CA" has an ECDSA P-256 key: Chrome intends to stop trusting such CA keys on 2027-03-15\.</li>},
              '... the Outlook names the day' );
    }
    for my $t ( [ 'the first second of', timegm( 0, 0, 0, 15, 2, 2027 ) ], [ 'a year after', timegm( 0, 0, 12, 15, 2, 2028 ) ] )
    {
        my $h = $at->( $t->[1] );
        like( $h, $P256, "$t->[0] the day: a caution" );
        is( $REQ_LEAF_VERDICTS{LEAF}{policy_p256}, 1, '... it is counted' );
        like( $h, qr/Overall assessment.*?VALID WITH CAUTIONS.*?CA key: <span class="rev-unknown">on P-256, which Chrome announced to stop trusting/s, '... the assessment reads VALID WITH CAUTIONS and names the CA key' );
        like( $h, qr{<li>CA "Issuing CA" has an ECDSA P-256 key: Chrome announced to stop trusting such CA keys from 2027-03-15\.</li>}, '... the Outlook does not speak of the future any more' );
        unlike( $h, qr/accepted until|intends to stop/, '... nor does its first line' );
        like( $h, qr{<th>Chrome Root Store</th><td>.*?TRUSTED}s, '... the row of the store is as it was: the store holds the root' );
    }
    {
        local $ca_curve = 'P-384';
        my $h = $at->( timegm( 0, 0, 12, 1, 5, 2027 ) );
        unlike( $h, qr/CA key:/, 'a CA key on P-384, after the day: no caution' );
        like( $h, qr/VALID - all checks passed/, '... VALID - all checks passed' );
    }
    {
        local $stub_reached = 0;
        my $h = $at->( timegm( 0, 0, 12, 1, 5, 2027 ) );
        unlike( $h, qr/CA key:/, 'a private CA with a key on P-256, after the day: no caution' );
        ok( !$REQ_LEAF_VERDICTS{LEAF}{policy_p256}, '... and nothing counted' );
    }
    {
        # a key on P-256 in the server certificate itself is not concerned
        local *main::_ec_curve_info = sub { return ( $_[0] // '' ) eq 'LEAF' ? ( 'P-256', 256 ) : () };
        my $h = $at->( timegm( 0, 0, 12, 1, 5, 2027 ) );
        unlike( $h, qr/CA key:/, 'a server certificate with a key on P-256 under other CA keys: no caution' );
    }
}

done_testing;
