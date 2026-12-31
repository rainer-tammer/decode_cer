#!/usr/bin/env perl
#
# t/87-eku-advisory.t - the Outlook of the Overall assessment (_outlook_model)
# and what it is built from: how long a public server certificate stays
# accepted, and what will not be possible when it is renewed.
#
#   - _eku_extras: the purposes besides serverAuth, read from real certificates
#   - _p256_ca_name: a CA key on P-256 above the leaf
#   - _outlook_model: the root's dates, the P-256 CA key, the EKU rule of the
#     Chrome Root Program and the maximum validity, each only when it applies
#   - the box on the page: information, never a change of the verdict
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Time::Local qw(timegm);
require "$FindBin::Bin/testlib.pl";

our $VALIDITY_PERIODE = '2020-09-01/398;2026-03-15/200;2027-03-15/100;2029-03-15/47';
our ( @VP_TABLE, $VP_SRC ) = ();
$VP_SRC = "\0unparsed";
our %REQ_LEAF_VERDICTS;
main::load_decls( '%EKU_NAME', '%EKU_BY_NAME', '%STD_EKU_PURPOSE', '$SERVERAUTH_ONLY_FROM', '$CHROME_P256_CA_END',
    map { "sub $_" } qw(_ymd _ymd_to_epoch _vp_parse validity_cap_for _next_validity_cap _validity_days _eku_label _eku_desc
                        _eku_extras _eku_short _and_list _eku_private_use _outlook_model
                        _combined_verdict_model _combined_verdict_html) );
{ no warnings qw(redefine once); *main::esc = sub { my $s = shift // ''; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/"/&quot;/g; $s }; *main::_fp = sub { $_[0] }; }

my ( $SA, $CLA, $AMT ) = ( '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2', '2.16.840.1.113741.1.2.3' );
sub t0  { my ( $y, $m, $d ) = split /-/, $_[0]; return timegm( 0,  0,  0,  $d, $m - 1, $y ) }     # 00:00:00
sub t1  { my ( $y, $m, $d ) = split /-/, $_[0]; return timegm( 59, 59, 23, $d, $m - 1, $y ) }     # 23:59:59
my $NOW = t0('2026-12-31');
sub ol  { my ( $from, $to, %o ) = @_; return _outlook_model( nb => t0($from), na => t1($to), now => $NOW, chrome => 1, ok => 1, extra => [], %o ) }

#--- the purposes -----------------------------------------------------------------
is_deeply( [ _eku_extras( { $SA => 1, $AMT => 1, $CLA => 1 } ) ], [ $CLA, $AMT ], 'extras: clientAuth first, then the vendor purpose' );
is_deeply( [ _eku_extras( { $SA => 1 } ) ],  [], 'serverAuth only: none' );
is_deeply( [ _eku_extras( { $CLA => 1 } ) ], [], 'no serverAuth: not a server certificate, none' );
is_deeply( [ _eku_extras(undef) ],           [], 'no Extended Key Usage: none' );
is( _and_list( 'and', 'a' ), 'a', 'list of one' );
is( _and_list( 'and', 'a', 'b' ), 'a and b', 'list of two' );
is( _and_list( 'or', 'a', 'b', 'c' ), 'a, b or c', 'list of three' );
is( _eku_private_use( $CLA, $AMT ), 'For Intel AMT or mutual TLS, use a CA outside the browser root programs.', 'the closing line names the uses' );

#--- a certificate for Intel AMT and mutual TLS, 397 days, below a root that ends ---
{
    my $o = ol( '2026-01-15', '2027-02-15', extra => [ $CLA, $AMT ], root => 'USERTrust RSA', sct => '2026-09-30', off => '2027-04-15' );
    is( $o->{lead}, 'accepted until it expires on 2027-02-15. It cannot be renewed in this form:', 'the lead: accepted to the end, no renewal like this' );
    is_deeply( $o->{items}, [
        'Root "USERTrust RSA": Chrome accepts no certificates logged after 2026-09-30; full distrust 2027-04-15.',
        'clientAuth and Intel AMT Remote Configuration (ACM): not allowed in public certificates issued on or after 2027-03-15 (Chrome Root Program Policy).',
        'Validity 397 days: the maximum is 200 days now, and 100 from 2027-03-15.' ], '... three reasons, each with its date' );
    is( $o->{advice}, 'For Intel AMT or mutual TLS, use a CA outside the browser root programs.', '... and the way out' );
}
#--- serverAuth + clientAuth, 199 days, a root in good standing ------------------------
{
    my $o = ol( '2026-12-25', '2027-07-11', extra => [$CLA] );
    is( $o->{lead}, 'accepted until it expires on 2027-07-11. It cannot be renewed in this form:', 'issued now with clientAuth: accepted to the end' );
    is_deeply( $o->{items}, [ 'clientAuth: not allowed in public certificates issued on or after 2027-03-15 (Chrome Root Program Policy).',
                              'Validity 199 days: the maximum is 100 days from 2027-03-15.' ], '... the EKU rule and the next maximum' );
}
#--- nothing to say ---------------------------------------------------------------------
is( ol( '2026-12-20', '2027-03-19' ), undef, 'serverAuth only, 90 days, root in good standing: no Outlook' );
is( ol( '2027-01-10', '2027-03-19', extra => [$CLA] ), undef, 'not yet valid: no Outlook' );
is( ol( '2026-01-01', '2026-06-01', extra => [$CLA] ), undef, 'expired: no Outlook' );
is( _outlook_model( nb => undef, na => undef, now => $NOW ), undef, 'no dates: no Outlook' );
#--- it can still be renewed once in this form --------------------------------------------
{
    my $o = ol( '2026-12-01', '2027-02-20', extra => [$CLA] );
    is( $o->{lead}, 'accepted until it expires on 2027-02-20. Rules for a renewal:', 'expires before the rule starts: not "cannot be renewed"' );
    is( scalar @{ $o->{items} }, 1, '... with the EKU rule as the only item' );
}
#--- the root goes before the certificate ------------------------------------------------
{
    my $o = ol( '2026-08-01', '2027-08-15', root => 'USERTrust RSA', sct => '2026-09-30', off => '2027-04-15', over => 1 );
    is( $o->{lead}, 'accepted until 2027-04-15, when browsers stop trusting its root; it expires on 2027-08-15. It cannot be renewed in this form:',
        'full distrust before the end: the lead names that day' );
    ok( !( grep { /^Validity/ } @{ $o->{items} } ), '... no validity line when the panel already has its caution on it' );
    $o = ol( '2026-08-01', '2027-08-15', root => 'USERTrust RSA', sct => '2026-09-30', off => '2027-04-15', over => 1, chrome => 0 );
    is_deeply( $o->{items}, ['Root "USERTrust RSA": full distrust 2027-04-15.'], 'Chrome does not trust the chain: none of its own dates' );
}
#--- the distrust applies already: no "accepted" --------------------------------------------
{
    my $o = ol( '2026-10-15', '2027-04-30', extra => [$CLA], root => 'USERTrust RSA', sct => '2026-09-30', off => '2027-04-15', active => 1 );
    is( $o->{lead}, 'A replacement cannot be issued in this form:', 'already distrusted: the Outlook is about the replacement' );
    ok( !( grep { /^Root/ } @{ $o->{items} } ), '... the root has its own note in the panel' );
}
#--- something else is wrong: no promise ------------------------------------------------------
is( ol( '2026-12-25', '2027-07-11', extra => [$CLA], ok => 0 )->{lead}, 'expires on 2027-07-11. It cannot be renewed in this form:',
    'the assessment has a caution: "expires", not "accepted until"' );
#--- a CA key on P-256 -------------------------------------------------------------------------
{
    my $o = ol( '2026-12-20', '2027-03-19', p256_ca => 'Acme CA E1' );
    is( $o->{lead}, 'accepted until 2027-03-15, when Chrome intends to stop trusting its CA key; it expires on 2027-03-19. It cannot be renewed in this form:',
        'CA key on P-256, the day falls into the validity period' );
    is_deeply( $o->{items}, ['CA "Acme CA E1" has an ECDSA P-256 key: Chrome intends to stop trusting such CA keys on 2027-03-15.'], '... an intention, not a verdict' );
    is( ol( '2026-12-20', '2027-03-19', p256_ca => 'Acme CA E1', ok => 0 )->{lead},
        'ends on 2027-03-15 at the latest, when Chrome intends to stop trusting its CA key; it expires on 2027-03-19. It cannot be renewed in this form:',
        '... with a caution in the assessment: no "accepted"' );
    is( ol( '2026-12-20', '2027-03-10', p256_ca => 'Acme CA E1' )->{lead}, 'accepted until it expires on 2027-03-10. Rules for a renewal:', '... the certificate ends before the day' );
    is( ol( '2026-12-20', '2027-03-19', p256_ca => 'Acme CA E1', chrome => 0 ), undef, '... not for a chain that Chrome does not trust (a private CA)' );
}
#--- issued under the new rule: the panel has the caution, the Outlook does not repeat it --------
{
    my $o = _outlook_model( nb => t0('2027-03-20'), na => t1('2027-06-01'), now => t0('2027-04-01'), chrome => 1, ok => 0, extra => [$CLA] );
    is( $o, undef, 'issued on or after 2027-03-15: no Outlook on the EKU' );
}
#--- the next step of the maximum counts only when it is less than a year away -------------------
is( _outlook_model( nb => t0('2027-04-01'), na => t1('2027-07-05'), now => t0('2027-04-02'), chrome => 1, ok => 1, extra => [] ), undef,
    '96 days in 2027: the step to 47 days in 2029 is not mentioned' );

#--- in the assessment: the verdict does not move --------------------------------------------------
{
    my $now  = time;
    my %args = ( nb => $now - 86400, na => $now + 300 * 86400, now => $now, extra => [], chrome => 1, root => 'Old <Root>', off => _ymd( $now + 100 * 86400 ), over => 1 );
    my @ok   = ( { verdict => 'TRUSTED', vstate => 'trusted' } );
    local $REQ_LEAF_VERDICTS{L} = { identity => 'pass', revocation => 'good', validity => 'valid', outlook => {%args} };
    my $m = _combined_verdict_model( 'L', \@ok, '' );
    is( $m->{label}, 'VALID - all checks passed', 'with an Outlook the assessment stays VALID - all checks passed' );
    ok( !( grep { $_->[0] eq 'Outlook' } @{ $m->{dims} } ), '... and it is no dimension of the verdict' );
    my $h = _combined_verdict_html($m);
    like( $h, qr{<div class="cv-outlook"><strong>&#9432; Outlook:</strong> accepted until \d{4}-\d\d-\d\d, when browsers stop trusting its root; it expires on .*<ul><li>Root &quot;Old &lt;Root>&quot;: full distrust \d{4}-\d\d-\d\d\.</li></ul></div>}s,
          'the box on the page, names escaped' );
    # which cautions leave "accepted until" standing: a check without an answer does
    for my $c ( [ 1, revocation => 'unchecked' ], [ 1, ct => 'indeterminate' ], [ 1, validity => 'expiring' ], [ 1, stale_cert => 1 ],
                [ 0, ct => 'noncompliant' ], [ 0, hygiene => 1 ], [ 0, path_warn => 'x' ], [ 0, rev_ca => { all => 0, cn => 'A', src => 'CRL' } ] )
    {
        my ( $yes, $k, $v ) = @$c;
        local $REQ_LEAF_VERDICTS{L} = { %{ $REQ_LEAF_VERDICTS{L} }, $k => $v };
        my $x = _combined_verdict_model( 'L', \@ok, '' );
        is( $x->{worst}, 1, "$k: a caution" );
        is( ( $x->{outlook}{lead} =~ /^accepted until/ ? 1 : 0 ), $yes, '... ' . ( $yes ? 'and still "accepted until"' : 'and no "accepted"' ) );
    }
    $REQ_LEAF_VERDICTS{L}{revocation} = 'revoked';
    ok( !_combined_verdict_model( 'L', \@ok, '' )->{outlook}, 'a revoked certificate has no Outlook' );
    $REQ_LEAF_VERDICTS{L}{revocation} = 'good';
    ok( !_combined_verdict_model( 'L', \@ok, 'expired' )->{outlook}, 'nor has a chain outside its dates' );
    $REQ_LEAF_VERDICTS{L}{outlook} = { %args, active => 1, extra => [$CLA], nb => t0('2026-12-01') } if _ymd($now) lt '2027-03-15';
    my $d = _combined_verdict_model( 'L', [ { verdict => 'DISTRUSTED', vstate => 'distrusted' } ], '' );
    is( $d->{label}, 'NOT VALID', 'a distrusted certificate stays NOT VALID' );
    is( $d->{outlook}{lead}, 'A replacement cannot be issued in this form:', '... and the Outlook says what a replacement must not look like' ) if _ymd($now) lt '2027-03-15';
}

#--- real certificates: the EKU set and a P-256 CA key ------------------------------------------------
SKIP: {
    my $o = find_openssl();
    skip 'openssl not found', 1 unless $o;
    skip 'Crypt::X509 not installed', 1 unless eval { require Crypt::X509; 1 };
    main::load_decls( '%EC_CURVE', '%EC_CURVE_INFO', map { "sub $_" } qw(_tlv _spki_from_cert_der _ec_curve_info _cn_of_der _cert_eku_set _p256_ca_name) );
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my $mk = sub {
        my ( $n, $eku, @key ) = @_;
        open my $e, '>', "$d/$n.ext" or die;
        print $e "basicConstraints=CA:FALSE\n", ( $eku ? "extendedKeyUsage=$eku\n" : '' );
        close $e;
        system("$o @key -out $d/$n.key 2>/dev/null");
        system("$o req -new -key $d/$n.key -subj /CN=$n -out $d/$n.csr 2>/dev/null");
        system("$o x509 -req -in $d/$n.csr -signkey $d/$n.key -days 2 -extfile $d/$n.ext -outform DER -out $d/$n.der 2>/dev/null");
        open my $f, '<:raw', "$d/$n.der" or return undef; local $/; return scalar <$f>;
    };
    my $rsa  = $mk->( 'amt',  'serverAuth,clientAuth,2.16.840.1.113741.1.2.3', 'genrsa' );
    my $p256 = $mk->( 'p256', 'serverAuth', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout' );
    my $p384 = $mk->( 'p384', 'serverAuth', 'ecparam', '-name', 'secp384r1',  '-genkey', '-noout' );
    ok( $rsa && $p256 && $p384, 'three certificates made' ) or skip 'openssl did not make them', 1;
    is_deeply( [ _eku_extras( _cert_eku_set($rsa) ) ], [ $CLA, $AMT ], 'read from a certificate: clientAuth and Intel AMT besides serverAuth' );
    is( _p256_ca_name( [ $rsa, $p384, $p256 ] ), 'p256', 'a CA above the leaf has a P-256 key: its name' );
    is( _p256_ca_name( [ $p256, $p384, $rsa ] ), undef, 'the key of the leaf itself does not count' );
    is( _p256_ca_name( [$p256] ), undef, 'a leaf without a chain' );
    is( _p256_ca_name( [] ),      undef, 'no chain' );
}
done_testing();
