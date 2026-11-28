#
# t/38-crl-openssl.t - the openssl-binary CRL fallback (_parse_crl_text and the
# hex serial helpers). Exercises the parse + serial matching that kicks in when
# the pure-Perl Crypt::X509::CRL cannot handle a (large) CRL, using a canned
# `openssl crl -noout -text` snippet so no openssl binary is needed here.
#
use strict;
use warnings;
use Test::More;
use Time::Local ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    'sub _hexnorm', 'sub _serial_to_hexnorm',
    'sub _parse_openssl_date', 'sub _parse_crl_text',
);

#--- _hexnorm --------------------------------------------------------------------
is( _hexnorm('069F0D'), '69F0D', 'uppercase + strip leading zeros' );
is( _hexnorm('0000'),   '0',     'all-zero serial -> 0' );
is( _hexnorm('abcd'),   'ABCD',  'lowercase -> uppercase' );

#--- _serial_to_hexnorm (decimal serial -> normalised hex) ----------------------
is( _serial_to_hexnorm('4096'), '1000', 'small serial -> hex' );
is( _serial_to_hexnorm('8801218061667162288893406372467989137'),
    '69F0D8D8E069D3C6A3F6F9A33C65A91', '128-bit serial -> hex (no bignum mismatch)' );
is( _serial_to_hexnorm('nope'), undef, 'non-numeric serial -> undef' );

#--- _parse_openssl_date --------------------------------------------------------
is( _parse_openssl_date('Nov 28 17:00:10 2026 GMT'),
    Time::Local::timegm( 10, 0, 17, 28, 10, 2026 - 1900 ),
    'openssl date -> epoch' );
is( _parse_openssl_date('garbage'), undef, 'unparseable date -> undef' );

#--- _parse_crl_text (real `openssl crl -text` shape) ---------------------------
my $text = <<'CRL';
Certificate Revocation List (CRL):
        Version 2 (0x1)
        Signature Algorithm: sha256WithRSAEncryption
        Last Update: Nov 28 16:58:56 2026 GMT
        Next Update: Dec 28 16:58:56 2026 GMT
Revoked Certificates:
    Serial Number: 1000
        Revocation Date: Nov 28 16:58:56 2026 GMT
    Serial Number: 069F0D8D8E069D3C6A3F6F9A33C65A91
        Revocation Date: Nov 28 17:00:10 2026 GMT
CRL

my $idx = _parse_crl_text($text);
is( $idx->{fmt}, 'hex', 'index is tagged hex' );
ok( defined $idx->{nu} && $idx->{nu} > 0, 'nextUpdate parsed to an epoch' );
ok( exists $idx->{list}{'1000'},                             'small serial indexed' );
ok( exists $idx->{list}{'69F0D8D8E069D3C6A3F6F9A33C65A91'},  'large serial normalised + indexed' );

# end-to-end: a decimal cert serial resolves against the hex index
ok( exists $idx->{list}{ _serial_to_hexnorm('8801218061667162288893406372467989137') },
    'decimal cert serial matches the openssl-built hex index (revoked)' );
ok( !exists $idx->{list}{ _serial_to_hexnorm('12345') },
    'an unrevoked serial does not match' );

# a CRL with no revoked entries -> empty list, still a valid index
my $empty = _parse_crl_text("Next Update: Dec 28 16:58:56 2026 GMT\n");
is( scalar keys %{ $empty->{list} }, 0, 'no revoked entries -> empty list' );

done_testing();
