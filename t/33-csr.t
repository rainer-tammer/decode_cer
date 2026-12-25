#
# t/33-csr.t - the CSR generator's pure helpers: validated select defaults,
# Subject/SAN sanitisation (the openssl.cnf / -subj injection defence), and the
# SAN cnf builder. The full openssl round-trip is exercised separately; here we
# pin the input-validation that keeps field values from becoming directives.
#
use strict;
use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( main::limit_decls() );
main::load_decls(
    '%CFG_TYPE', '%CSR_DN_MAX', '%CSR_DN_LABEL', '%CSR_COUNTRY',
    'sub flat', 'sub _looks_like_ip',
    'sub _csr_defaults', 'sub _csr_pick', 'sub _csr_clean_dn', 'sub _csr_dn_check',
    'sub _csr_san_ok', 'sub _csr_write_cnf', 'sub _csr_san_with_cn',
);
our %CFG_TYPE;
our %CSR_COUNTRY;
our ( $CSR_DEFAULT_KEY_ALG, $CSR_DEFAULT_RSA_BITS, $CSR_DEFAULT_EC_CURVE, $CSR_DEFAULT_DIGEST );

#--- config keys whitelisted ----------------------------------------------------
is( $CFG_TYPE{CSR_DEFAULT_KEY_ALG},  's', 'CSR_DEFAULT_KEY_ALG whitelisted' );
is( $CFG_TYPE{CSR_DEFAULT_RSA_BITS}, 'i', 'CSR_DEFAULT_RSA_BITS is int' );
is( $CFG_TYPE{CSR_DEFAULT_EC_CURVE}, 's', 'CSR_DEFAULT_EC_CURVE whitelisted' );
is( $CFG_TYPE{CSR_DEFAULT_DIGEST},   's', 'CSR_DEFAULT_DIGEST whitelisted' );

#--- defaults: valid config honoured, junk falls back ---------------------------
( $CSR_DEFAULT_KEY_ALG, $CSR_DEFAULT_RSA_BITS, $CSR_DEFAULT_EC_CURVE, $CSR_DEFAULT_DIGEST )
    = ( 'ec', 4096, 'P-521', 'sha512' );
is_deeply( _csr_defaults(), { alg => 'ec', bits => 4096, curve => 'P-521', digest => 'sha512' },
    'valid CSR config honoured' );

( $CSR_DEFAULT_KEY_ALG, $CSR_DEFAULT_RSA_BITS, $CSR_DEFAULT_EC_CURVE, $CSR_DEFAULT_DIGEST )
    = ( 'nonsense', 1234, 'P-999', 'md5' );
is_deeply( _csr_defaults(), { alg => 'rsa', bits => 3072, curve => 'P-384', digest => 'sha256' },
    'out-of-range CSR config falls back to safe defaults (3072 / P-384, matching the shipped default)' );

is( _csr_pick( 'sha384', { sha256 => 1, sha384 => 1 }, 'sha256' ), 'sha384', 'pick keeps allowed value' );
is( _csr_pick( 'evil',   { sha256 => 1 },              'sha256' ), 'sha256', 'pick rejects disallowed value' );

#--- _csr_clean_dn: the Subject sanitiser --------------------------------------
is( _csr_clean_dn("ACME AG"), 'ACME AG', 'ordinary value kept' );
is( _csr_clean_dn("a\nb\r\ninjected = 1"), 'abinjected = 1',
    'newlines stripped (no cnf directive injection)' );
is( _csr_clean_dn('$ENV::HOME'), 'ENV::HOME', 'dollar stripped (no cnf variable expansion)' );
is( _csr_clean_dn('a\\b'), 'ab', 'backslash stripped' );

#--- _csr_dn_check: reject bad subject input (ASCII-only + X.509 length bounds) --
is( _csr_dn_check( { CN => 'web01.acme.com', O => 'ACME AG', C => 'DE',
                     email => 'ssl@acme.com' } ), '', 'a clean ASCII subject passes' );
is( _csr_dn_check( { CN => 'Mueller & Co. GmbH', O => 'A/B-Test (eV)' } ), '',
    'printable ASCII punctuation (& . - ( ) /) is allowed' );
# non-ASCII is rejected (CA-safety): generated CSRs stay ASCII to avoid UTF8String
# mis-encoding / CA transliteration.
like( _csr_dn_check( { L => "G\xc3\xb6ppingen" } ), qr/non-ASCII.*ASCII only/s,
      'a UTF-8 umlaut (byte form) in Locality is rejected' );
like( _csr_dn_check( { O => "Caf\x{e9} GmbH" } ), qr/non-ASCII/,
      'a non-ASCII character (char form) in Organization is rejected' );
like( _csr_dn_check( { CN => 'a' x 65 } ), qr/Common Name.*too long.*64/,
      'CN over 64 chars is rejected with the limit' );
like( _csr_dn_check( { O => 'x' x 65 } ), qr/Organization.*too long/, 'O over 64 is rejected' );
like( _csr_dn_check( { ST => 's' x 129 } ), qr/State.*too long.*128/, 'ST over 128 is rejected' );
like( _csr_dn_check( { CN => 'a$b' } ), qr/not allowed/, 'a $ in CN is rejected (cnf-unsafe)' );
like( _csr_dn_check( { CN => "a\x01b" } ), qr/non-ASCII/, 'a control char in CN is rejected' );
like( _csr_dn_check( { C => 'DEU' } ), qr/ISO 3166/, 'a 3-letter country is rejected' );
like( _csr_dn_check( { C => 'D1' } ),  qr/ISO 3166/, 'a non-alpha country is rejected' );
like( _csr_dn_check( { C => 'XX' } ),  qr/ISO 3166/, 'a well-formed but non-existent code is rejected' );
is(   _csr_dn_check( { C => 'de' } ), '', 'a real 2-letter country passes (case-insensitive)' );
is(   _csr_dn_check( { C => 'US' } ), '', 'US is a valid country code' );
ok(   keys(%CSR_COUNTRY) > 200, 'the ISO country table is populated' );
is(   $CSR_COUNTRY{DE}, 'Germany', 'DE maps to Germany' );
like( _csr_dn_check( { email => 'not-an-email' } ), qr/plausible ASCII address/, 'a bad e-mail is rejected' );
like( _csr_dn_check( { email => ('a' x 250) . '@acme.com' } ), qr/too long.*255/, 'an over-long e-mail is rejected' );
is(   _csr_dn_check( { CN => 'web01.acme.com' } ), '', 'empty optional fields are fine' );
is( length( _csr_clean_dn( 'x' x 400 ) ), 256, 'value capped at 256 chars' );
is( _csr_clean_dn(undef), '', 'undef -> empty' );

#--- _csr_san_ok: per-type SAN whitelist ---------------------------------------
is_deeply( [ _csr_san_ok( 'DNS', '*.myacme.com' ) ], [ 'DNS', '*.myacme.com' ], 'wildcard DNS ok' );
is_deeply( [ _csr_san_ok( 'dns', ' host.example.com ' ) ], [ 'DNS', 'host.example.com' ], 'DNS trimmed' );
is_deeply( [ _csr_san_ok( 'IP', '10.0.0.5' ) ], [ 'IP', '10.0.0.5' ], 'IPv4 ok' );
is_deeply( [ _csr_san_ok( 'email', 'ssl@myacme.com' ) ], [ 'email', 'ssl@myacme.com' ], 'email ok' );
is_deeply( [ _csr_san_ok( 'URI', 'https://ca.example.com/x' ) ], [ 'URI', 'https://ca.example.com/x' ], 'URI ok' );
is_deeply( [ _csr_san_ok( 'DNS', 'nodot' ) ], [], 'DNS without a dot rejected' );
is_deeply( [ _csr_san_ok( 'DNS', 'bad host.com' ) ], [], 'DNS with a space rejected' );
is_deeply( [ _csr_san_ok( 'DNS', 'a$x.com' ) ], [], 'DNS with $ rejected (cnf-safe)' );
is_deeply( [ _csr_san_ok( 'IP', '999.1.1.1' ) ], [], 'bad IPv4 rejected' );
is_deeply( [ _csr_san_ok( 'DNS', '' ) ], [], 'empty SAN rejected' );
is_deeply( [ _csr_san_ok( 'DNS', "x.com\ny = 1" ) ], [], 'SAN with a newline rejected' );

#--- _csr_write_cnf: SAN section only, counters per type ------------------------
my $dir = File::Temp::tempdir( CLEANUP => 1 );
my ( $cnf, $have ) = _csr_write_cnf(
    [ [ 'DNS', 'a.example.com' ], [ 'DNS', 'b.example.com' ], [ 'IP', '10.0.0.1' ] ], $dir );
ok( $have, 'SAN present -> have flag set' );
my $txt = do { open my $f, '<', $cnf or die $!; local $/; <$f> };
like( $txt, qr/subjectAltName = \@san_sect/, 'subjectAltName points to the san section' );
like( $txt, qr/^DNS\.1 = a\.example\.com$/m, 'DNS.1 written' );
like( $txt, qr/^DNS\.2 = b\.example\.com$/m, 'DNS.2 counter increments' );
like( $txt, qr/^IP\.1 = 10\.0\.0\.1$/m,      'IP.1 written with its own counter' );
unlike( $txt, qr/CN\s*=|commonName|organizationName/, 'no subject fields in the cnf (they go via -subj)' );
like( $txt, qr/req_extensions = v3_req/, 'req_extensions referenced when SAN present' );
# prompt=no over an empty [ dn ] makes OpenSSL 1.0.2 fail "no objects specified
# in config file"; the DN comes via -subj, so it must never be set.
unlike( $txt, qr/prompt\s*=\s*no/, 'no prompt=no (OpenSSL 1.0.2 safe)' );
like( $txt, qr/distinguished_name = dn/, 'distinguished_name section declared' );

my ( $cnf2, $have2 ) = _csr_write_cnf( [], $dir );
ok( !$have2, 'no SAN -> have flag clear' );
my $txt2 = do { open my $f, '<', $cnf2 or die $!; local $/; <$f> };
unlike( $txt2, qr/subjectAltName/, 'no subjectAltName line when there are no SANs' );
unlike( $txt2, qr/prompt\s*=\s*no/,   'no prompt=no without SAN either (1.0.2 safe)' );
unlike( $txt2, qr/req_extensions/,    'no dangling req_extensions when there is no SAN' );
like(   $txt2, qr/distinguished_name = dn/, 'distinguished_name still declared' );

#--- _csr_san_with_cn: CN folded into the SAN set (browser / CA-B requirement) --
is_deeply( _csr_san_with_cn( 'host.acme.com', [ [ 'DNS', 'www.acme.com' ] ] ),
    [ [ 'DNS', 'host.acme.com' ], [ 'DNS', 'www.acme.com' ] ],
    'CN added as DNS SAN, first' );
is( scalar @{ _csr_san_with_cn( 'host.acme.com', [ [ 'DNS', 'HOST.ACME.COM' ] ] ) }, 1,
    'CN already covered (case-insensitive) -> not duplicated' );
is_deeply( _csr_san_with_cn( '10.0.0.5', [] ), [ [ 'IP', '10.0.0.5' ] ],
    'IP-literal CN added as IP SAN' );
is_deeply( _csr_san_with_cn( '*.acme.com', [] ), [ [ 'DNS', '*.acme.com' ] ],
    'wildcard CN added as DNS SAN' );
is_deeply( _csr_san_with_cn( 'Rainer Tammer', [] ), [],
    'non-hostname CN (e.g. a human name) is left out' );

done_testing();
