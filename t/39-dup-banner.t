#
# t/39-dup-banner.t - page_banner() levels and dup_cert_banner() detection (the
# stackable warning shown below the title bar when a container carries the same
# certificate more than once; the display itself stays faithful).
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub _fp', 'sub page_banner', 'sub dup_cert_banner' );

#--- page_banner levels ---------------------------------------------------------
like( page_banner( 'warn', 'hi' ), qr/page-banner--warn.*role="alert".*hi/s, 'warn banner' );
like( page_banner( 'error', 'x' ), qr/page-banner--error/, 'error banner' );
like( page_banner( 'info',  'x' ), qr/page-banner--info/,  'info banner' );
like( page_banner( 'bogus', 'x' ), qr/page-banner--info/,  'unknown level -> info' );

#--- dup_cert_banner ------------------------------------------------------------
my ( $a, $b ) = ( 'DER-A', 'DER-B' );
is( dup_cert_banner( [ { der => $a }, { der => $b } ] ), '',
    'all-distinct -> no banner' );
like( dup_cert_banner( [ { der => $a }, { der => $a }, { der => $b } ] ),
      qr/a duplicate certificate\b/, 'one duplicate -> singular banner' );
like( dup_cert_banner( [ { der => $a }, { der => $a }, { der => $b }, { der => $b } ] ),
      qr/2 duplicate certificates/, 'two duplicates -> plural banner' );
is( dup_cert_banner( [] ),    '', 'empty meta -> no banner' );
is( dup_cert_banner( undef ), '', 'undef meta -> no banner' );

done_testing();
