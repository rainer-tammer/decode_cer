#
# t/64-ocsp-outcome.t - the OCSP attempt-outcome classification: which outcomes
# are retried, and how an outcome maps to the (status, detail) the renderer
# shows. The network fetch and openssl verification are exercised live; the
# decision logic is covered here.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( map { "sub $_" } qw/_ocsp_transient _ocsp_outcome/ );

#--- _ocsp_transient: only unreachable / soft statuses are retried --------------
ok(  main::_ocsp_transient( 'transport',  'responder unreachable' ), 'transport error is transient' );
ok(  main::_ocsp_transient( 'respstatus', 'trylater' ),              'tryLater is transient' );
ok(  main::_ocsp_transient( 'respstatus', 'internalerror' ),        'internalError is transient' );
ok( !main::_ocsp_transient( 'respstatus', 'unauthorized' ),         'unauthorized is NOT retried' );
ok( !main::_ocsp_transient( 'verify',     'bad sig' ),              'a verify failure is NOT retried' );
ok( !main::_ocsp_transient( 'good',       'not revoked' ),          'a good answer is NOT retried' );
ok( !main::_ocsp_transient( 'revoked',    'REVOKED' ),              'a revoked answer is NOT retried' );

#--- _ocsp_outcome: status + detail mapping ------------------------------------
is_deeply( [ main::_ocsp_outcome( 'good', 'not revoked', 0 ) ],
           [ 'good', 'not revoked' ], 'good passes through' );
is_deeply( [ main::_ocsp_outcome( 'revoked', 'REVOKED (x)', 0 ) ],
           [ 'revoked', 'REVOKED (x)' ], 'revoked passes through' );

# transient failures become an amber warning, and note the retry
{
    my ( $st, $d ) = main::_ocsp_outcome( 'transport', 'responder unreachable', 1 );
    is( $st, 'warning', 'an unreachable responder is a warning, not unknown' );
    like( $d, qr/could not be reached/, 'warning explains the responder was unreachable' );
    like( $d, qr/after a retry/,        'warning notes the retry happened' );
}
{
    my ( $st, $d ) = main::_ocsp_outcome( 'respstatus', 'trylater', 1 );
    is( $st, 'warning', 'tryLater is a warning' );
    like( $d, qr/tryLater/i,     'warning names the tryLater status' );
    like( $d, qr/try again/i,    'warning suggests trying again' );
}
{
    my ( $st, $d ) = main::_ocsp_outcome( 'respstatus', 'trylater', 0 );
    unlike( $d, qr/after a retry/, 'no retry note when it succeeded first try / retry disabled' );
}

# hard responder statuses stay unknown (not a transient warning)
{
    my ( $st, $d ) = main::_ocsp_outcome( 'respstatus', 'unauthorized', 0 );
    is( $st, 'unknown', 'unauthorized is unknown, not a warning' );
    like( $d, qr/unauthorized/, 'detail names the unauthorized status' );
}

# a signature/verify failure stays unknown
is_deeply( [ main::_ocsp_outcome( 'verify', 'responder signature or validity could not be verified', 0 ) ],
           [ 'unknown', 'responder signature or validity could not be verified' ],
           'a verify failure is reported as unknown' );

done_testing();
