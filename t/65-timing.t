#
# t/65-timing.t - revocation/online timing presentation: the revocation-timing
# line is emitted once (inside the OCSP box, then suppressed for the standalone
# caller), and the protocol/cipher enumeration box reports its own scan time.
#
use strict; use warnings;
use Test::More;
use FindBin ();

no warnings 'redefine', 'once';
*main::esc = sub { my $s = $_[0]; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s };
use warnings 'redefine', 'once';

our ( $CRL_TIME, $CRL_COUNT, $OCSP_TIME, $OCSP_COUNT, $REV_TIMING_SHOWN, $POST_CONTROLS_CONTENT );
require "$FindBin::Bin/testlib.pl";
main::load_decls( map { "sub $_" } qw/_fmt_secs revocation_timing_html tls_enum_section _tls_enum_partial_text _tls_enum_status_text _tls_enum_kx_text/ );

#--- _fmt_secs: ms under a second, seconds above --------------------------------
is( main::_fmt_secs(0.357), '357 ms', 'sub-second time in ms' );
is( main::_fmt_secs(1.5),   '1.50 s', 'over a second in s' );

#--- revocation_timing_html: emitted once, then suppressed ----------------------
{
    local ( $CRL_TIME, $CRL_COUNT )   = ( 0.357, 2 );
    local ( $OCSP_TIME, $OCSP_COUNT ) = ( 0.433, 2 );
    local $REV_TIMING_SHOWN = 0;
    local $POST_CONTROLS_CONTENT = 0;

    my $first = main::revocation_timing_html();
    like( $first, qr/Revocation checks:/,          'first call renders the timing line' );
    like( $first, qr/CRL: 357 ms for 2 certificates/, 'CRL time + count shown' );
    like( $first, qr/OCSP: 433 ms for 2 certificates/, 'OCSP time + count shown' );
    like( $first, qr/total 790 ms/,                'total is the sum' );
    is( $REV_TIMING_SHOWN, 1, 'the shown-flag is set after the first call' );

    my $second = main::revocation_timing_html();
    is( $second, '', 'second call is suppressed (already shown inside the OCSP box)' );
}

#--- revocation_timing_html: CRL-only still shows (no OCSP) ----------------------
{
    local ( $CRL_TIME, $CRL_COUNT )   = ( 0.100, 1 );
    local ( $OCSP_TIME, $OCSP_COUNT ) = ( 0, 0 );
    local $REV_TIMING_SHOWN = 0;
    local $POST_CONTROLS_CONTENT = 0;
    my $h = main::revocation_timing_html();
    like( $h, qr/CRL: 100 ms for 1 certificate\b/, 'CRL-only timing, singular' );
    unlike( $h, qr/OCSP:/, 'no OCSP part when OCSP did not run' );
    unlike( $h, qr/total/, 'no total with a single part' );
}

#--- the time of a fetch without a query belongs to no part that is shown ---------
{
    local ( $CRL_TIME, $CRL_COUNT )   = ( 0.100, 1 );
    local ( $OCSP_TIME, $OCSP_COUNT ) = ( 2.5, 0 );       # a prefetch that answered nothing
    local $REV_TIMING_SHOWN = 0;
    local $POST_CONTROLS_CONTENT = 0;
    my $h = main::revocation_timing_html();
    like( $h, qr/CRL: 100 ms for 1 certificate\b/, 'OCSP time without a query: the CRL part' );
    unlike( $h, qr/total|2\.\d+ s/, '... and no total that the line does not explain' );
}

#--- tls_enum_section: reports its own scan time --------------------------------
{
    my $rows = [
        { id => 'tls1_3', label => 'TLS 1.3', status => 'accepted',
          ciphers => [ 'TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256' ] },
        { id => 'tls1_2', label => 'TLS 1.2', status => 'accepted',
          ciphers => [ 'ECDHE-RSA-AES256-GCM-SHA384' ] },
        { id => 'tls1_1', label => 'TLS 1.1', status => 'refused', ciphers => [] },
    ];
    my $h = main::tls_enum_section( $rows, 0.433 );
    like( $h, qr/Protocol\/cipher scan: 433 ms/, 'scan time shown in the enumeration box' );
    like( $h, qr/2 protocols, 3 cipher suites/,  'counts accepted protocols and total suites' );

    my $h2 = main::tls_enum_section( $rows );   # no elapsed -> no timing line
    unlike( $h2, qr/Protocol\/cipher scan/, 'no scan-time line when elapsed is not given' );
}

done_testing();
