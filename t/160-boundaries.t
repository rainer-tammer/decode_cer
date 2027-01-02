#!/usr/bin/perl
#
# t/160-boundaries.t - the values at which a rating, a date state or a limit
# changes, each tested on both sides. A mutation run over the decision
# functions (every comparison turned round, every number moved by one) showed
# where the other tests accept a changed program; this file closes those gaps.
# The expected values come from the reference documents, not from the code:
#
#   - security strength by key size: NIST SP 800-57 Part 1 Rev. 5, table 2
#     (RSA/DSA 1024: 80, 2048: 112, 3072: 128, 7680: 192, 15360: 256 bits;
#     curves of 256, 384 and 512 or more bits: 128, 192, 256; Ed448/X448: 224),
#   - the NIST transition timeline (_nist_key_status) for the states by year,
#   - RFC 5280 for the validity of a certificate (both dates inclusive),
#   - OpenSSH for the validity of an SSH certificate (valid_before exclusive),
#   - RFC 6960 / RFC 5019 for the freshness of an OCSP response.
#
# The clock of the loaded code is $FAKE_NOW.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
our $FAKE_NOW;
BEGIN { $FAKE_NOW = 1798761600; no warnings 'once'; *CORE::GLOBAL::time = sub () { return $main::FAKE_NOW }; }   # 2027-01-01 00:00:00 UTC
require "$FindBin::Bin/testlib.pl";
require Math::BigInt;

my $NOW = $FAKE_NOW;
our ( %PGP_PQ, %PQ_ALG, @VP_TABLE, $VP_SRC, $VALIDITY_PERIODE, $DNS_MAX_NAME, $X520_MAX_CN );

main::load_decls( main::pq_decls() );
%PQ_ALG = main::_pq_table();
main::load_decls( main::limit_decls() );
main::load_decls( '$NIST_TIMELINE_REF', '%PGP_PQ',
                  map { "sub $_" } qw(_nist_key_status _curve256_tier _classic_ok _pgp_curve256 _pgp_key_rating _ssh_key_rating
                                      _ssh_cert_validity _ssh_cert_window _ssh_cert_utc _ocsp_freshness _ocsp_outcome _crl_scope_problem
                                      _pubkey_warnings _ec_size_warning _path_ca_revocation) );
{
    no warnings qw(redefine once);
    *main::_ec_point_off_curve = sub { return 0 };
}

#--- 1. NIST states: sizes and curve names ----------------------------------------------------------
{
    my $st = sub { my @a = @_; $#a = 2 if @a < 3; return ( _nist_key_status( @a, 2027 ) )[0] // 'nothing' };
    is( $st->( 'rsa', 2047 ), 'disallowed', 'RSA 2047: disallowed' );
    is( $st->( 'rsa', 2048 ), 'acceptable', 'RSA 2048: acceptable' );
    is( $st->( 'rsa', 0 ),    'nothing',    'RSA without a size: nothing to say' );
    is( $st->( 'ec', 223, 'secp192r1' ),  'disallowed', 'a NIST curve below 224 bits: disallowed' );
    is( $st->( 'ec', 224, 'secp224r1' ),  'deprecated', 'secp224r1 is the NIST curve P-224: deprecated in 2027' );
    is( $st->( 'ec', 224, 'P-224' ),      'deprecated', '... under its NIST name as well' );
    is( $st->( 'ec', 383, 'P-256' ),      'deprecated', 'a NIST curve of 383 bits: still the group below 384' );
    is( $st->( 'ec', 384, 'secp384r1' ),  'acceptable', 'secp384r1: acceptable' );
    is( $st->( 'ec', 256, 'brainpoolP256r1' ), 'advised', 'brainpoolP256r1: no NIST date, the joint statement applies' );
    is( $st->( 'ec', 383, 'brainpoolP320r1' ), 'advised', 'a curve outside the NIST set below 384 bits: the statement applies' );
    is( $st->( 'ec', 384, 'brainpoolP384r1' ), 'nothing', 'brainpoolP384r1: nothing is said about it' );
    is( $st->( 'ec', 256, 'secp256k1' ),       'advised', 'secp256k1 is no NIST curve: the statement applies' );
    is( ( _nist_key_status( 'ec', 224, 'secp224r1', 2028 ) )[0], 'disallowed', 'secp224r1 in 2028: disallowed' );
    is( _classic_ok(2032), 1, 'classical algorithms of the larger sizes: in order to the end of 2032' );
    is( _classic_ok(2033), 0, '... and no more from 2033' );
}

#--- 2. OpenPGP keys: tier and strength at every step ------------------------------------------------
{
    my $r = sub { my ( $y, %k ) = @_; my @x = _pgp_key_rating( {%k}, $y ); return "$x[0] $x[1]" };
    # RSA, all three algorithm numbers (1 sign and encrypt, 2 encrypt only, 3 sign only)
    for my $a ( 1, 2, 3 )
    {
        is( $r->( 2027, algo => $a, bits => 1023 ),  'weak 0',     "RSA ($a) 1023: weak, no strength to name" );
        is( $r->( 2027, algo => $a, bits => 1024 ),  'weak 80',    "RSA ($a) 1024: weak, 80 bits" );
        is( $r->( 2027, algo => $a, bits => 2047 ),  'weak 80',    "RSA ($a) 2047: weak" );
        is( $r->( 2027, algo => $a, bits => 2048 ),  'legacy 112', "RSA ($a) 2048: legacy, 112 bits" );
        is( $r->( 2027, algo => $a, bits => 3071 ),  'legacy 112', "RSA ($a) 3071: legacy" );
        is( $r->( 2027, algo => $a, bits => 3072 ),  'good 128',   "RSA ($a) 3072: good, 128 bits" );
        is( $r->( 2027, algo => $a, bits => 7679 ),  'good 128',   "RSA ($a) 7679: 128 bits" );
        is( $r->( 2027, algo => $a, bits => 7680 ),  'good 192',   "RSA ($a) 7680: 192 bits" );
        is( $r->( 2027, algo => $a, bits => 15359 ), 'good 192',   "RSA ($a) 15359: 192 bits" );
        is( $r->( 2027, algo => $a, bits => 15360 ), 'good 256',   "RSA ($a) 15360: 256 bits" );
    }
    is( $r->( 2033, algo => 1, bits => 15360 ), 'legacy 256', 'RSA 15360 in 2033: legacy, the strength stays' );
    is( $r->( 2033, algo => 1, bits => 7680 ),  'legacy 192', 'RSA 7680 in 2033: legacy' );
    # DSA (17) and ElGamal (16, and 20 of older software)
    for my $c ( [ 17, 'DSA' ], [ 16, 'ElGamal' ], [ 20, 'ElGamal (20)' ] )
    {
        my ( $a, $n ) = @$c;
        is( $r->( 2027, algo => $a, bits => 1023 ), 'weak 0',     "$n 1023: weak, no strength" );
        is( $r->( 2027, algo => $a, bits => 1024 ), 'weak 80',    "$n 1024: weak, 80 bits" );
        is( $r->( 2027, algo => $a, bits => 2047 ), 'weak 80',    "$n 2047: weak" );
        is( $r->( 2027, algo => $a, bits => 2048 ), 'legacy 112', "$n 2048: legacy, 112 bits" );
        is( $r->( 2027, algo => $a, bits => 3071 ), 'legacy 112', "$n 3071: 112 bits" );
        is( $r->( 2027, algo => $a, bits => 3072 ), 'legacy 128', "$n 3072: legacy, 128 bits" );
    }
    like( ( _pgp_key_rating( { algo => 20, bits => 1024 } ) )[2], qr/ElGamal/, 'algorithm 20 is named ElGamal' );
    # curves: ECDH 18, ECDSA 19, EdDSA 22
    is( $r->( 2027, algo => 19, bits => 384, cx => 'nistp384', curve => 'P-384' ), 'good 192', 'P-384: good, 192 bits' );
    is( $r->( 2027, algo => 19, bits => 521, cx => 'nistp521', curve => 'P-521' ), 'good 256', 'P-521: good, 256 bits' );
    is( $r->( 2027, algo => 18, bits => 512, cx => 'brainpoolp512r1', curve => 'brainpoolP512r1' ), 'good 256', 'brainpoolP512r1: good, 256 bits' );
    is( $r->( 2027, algo => 18, bits => 448, cx => 'x448' ),  'good 224', 'X448 as a curve of algorithm 18: 224 bits' );
    is( $r->( 2027, algo => 22, bits => 448, cx => 'ed448' ), 'good 224', 'Ed448 as a curve of algorithm 22: 224 bits' );
    is( $r->( 2027, algo => 19, bits => 256, cx => 'nistp256', curve => 'P-256' ), 'good 128', 'P-256 in 2027: good, 128 bits' );
    is( $r->( 2028, algo => 19, bits => 256, cx => 'nistp256', curve => 'P-256' ), 'legacy 128', 'P-256 in 2028: legacy' );
    is( $r->( 2027, algo => 19, bits => 383, cx => 'x' ), 'good 128', 'below 384 bits: the 256-bit group' );
    is( $r->( 2027, algo => 19, bits => 384 ), 'none 0', 'a curve this tool does not know: no rating' );
    is( $r->( 2033, algo => 19, bits => 384, cx => 'nistp384', curve => 'P-384' ), 'legacy 192', 'P-384 in 2033: legacy' );
    # the native algorithms of RFC 9580
    is( $r->( 2027, algo => 25 ), 'good 128', 'X25519 (25): 128 bits' );
    is( $r->( 2027, algo => 27 ), 'good 128', 'Ed25519 (27): 128 bits' );
    is( $r->( 2027, algo => 26 ), 'good 224', 'X448 (26): 224 bits' );
    is( $r->( 2027, algo => 28 ), 'good 224', 'Ed448 (28): 224 bits' );
    is( $r->( 2033, algo => 28 ), 'legacy 224', 'Ed448 in 2033: legacy' );
    is( $r->( 2033, algo => 26 ), 'good 224', 'X448 in 2033: NIST has no date for it' );
    is( $r->( 2027, algo => 99 ), 'none 0', 'an unknown algorithm: no rating' );
    is( $r->( 2027, algo => 1, bits => 4096, ver => 3 ), 'weak 0', 'a v3 key: weak whatever its size' );
    is( $r->( 2027, algo => 1, bits => 4096, err => 'x' ), 'none 0', 'a key that could not be read: no rating' );
    # quantum-safe: NIST category 1 and 2 as AES-128, 3 as AES-192, 5 as AES-256
    my %want = ( 1 => 128, 2 => 128, 3 => 192, 5 => 256 );
    my $n = 0;
    for my $a ( sort { $a <=> $b } keys %PGP_PQ )
    {
        my $cat = _pq_alg( $PGP_PQ{$a}{pq} )->{cat};
        is( $r->( 2027, algo => $a ), "good $want{$cat}", "algorithm $a ($PGP_PQ{$a}{pq}, category $cat): good, $want{$cat} bits" );
        $n++;
    }
    ok( $n >= 4, "the quantum-safe algorithms of the table were rated ($n)" );
}

#--- 2b. 256-bit curves: one tier and one year for all, "NIST" only where NIST names the date -------
{
    my @dated = ( 'nistp256', 'secp256r1', 'prime256v1', 'NIST P-256', 'P-256', 'ed25519', 'Ed25519', 'ssh-ed25519', 'sk-ssh-ed25519@openssh.com',
                  'ecdsa-sha2-nistp256', 'ecdh-sha2-nistp256', 'x509v3-ecdsa-sha2-nistp256', 'gss-nistp256-sha256-x' );
    my @other = ( 'x25519', 'X25519', 'curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-curve25519', 'gss-curve25519-sha256-x',
                  'kexAlgoCurve25519SHA256', 'brainpoolp256r1', 'brainpoolP256r1', 'secp256k1' );
    for my $n (@dated)
    {
        is_deeply( [ _curve256_tier( 2027, $n ) ], [ 'good', 'legacy after 2027 (NIST)' ], "$n, 2027: good, the date is NIST's" );
        is_deeply( [ _curve256_tier( 2028, $n ) ], [ 'legacy', '256-bit curve, disallowed by NIST after 2027' ], "$n, 2028: legacy, disallowed by NIST" );
    }
    for my $n (@other)
    {
        is_deeply( [ _curve256_tier( 2027, $n ) ], [ 'good', 'legacy after 2027, as P-256 (NIST names no date for this curve)' ],
                   "$n, 2027: good, rated as P-256, and no NIST date is claimed" );
        is_deeply( [ _curve256_tier( 2028, $n ) ], [ 'legacy', '256-bit curve, rated as P-256, which NIST disallows after 2027 (no NIST date for this curve)' ],
                   "$n, 2028: legacy, with the same statement" );
    }
    is_deeply( [ _curve256_tier(2027) ], [ 'good', 'legacy after 2027, as P-256' ], 'no name: the rule, without a statement about a NIST date' );
    is_deeply( [ _curve256_tier(2028) ], [ 'legacy', '256-bit curve, rated as P-256, which NIST disallows after 2027' ], '... in 2028 as well' );
    is( ( _curve256_tier( 2027, '' ) )[1], 'legacy after 2027, as P-256', 'an empty name counts as none' );
    is( ( _curve256_tier( undef, 'nistp256' ) )[0], 'good', 'no year: the clock of the program decides (2027 here)' );
    # the remark agrees with the NIST status the decode pages show for the same curve
    for my $c ( [ 'ec', 256, 'P-256', 1 ], [ 'ec', 256, 'secp256r1', 1 ], [ 'ed25519', 0, undef, 1 ], [ 'x25519', 0, undef, 0 ],
                [ 'ec', 256, 'brainpoolP256r1', 0 ], [ 'ec', 256, 'secp256k1', 0 ] )
    {
        my ( $type, $bits, $curve, $dated ) = @$c;
        my $name  = $curve // $type;
        my $state = ( _nist_key_status( $type, $bits, $curve, 2027 ) )[0];
        is( $state eq 'advised' ? 0 : 1, $dated, "$name: the NIST status is " . ( $dated ? 'a date' : '"no NIST date"' ) );
        is( ( _curve256_tier( 2027, $name ) )[1] =~ /\(NIST\)\z/ ? 1 : 0, $dated, '... and the remark ' . ( $dated ? 'names NIST' : 'does not name NIST as its source' ) );
    }
    # OpenPGP: the curve of a key is what the rule is asked with
    is( _pgp_curve256( { algo => 27 } ), 'ed25519', 'OpenPGP Ed25519 (27): ed25519' );
    is( _pgp_curve256( { algo => 25 } ), 'x25519',  'OpenPGP X25519 (25): x25519' );
    is( _pgp_curve256( { algo => 19, bits => 256, cx => 'secp256r1' } ), 'secp256r1', 'ECDSA on P-256: its curve' );
    is( _pgp_curve256( { algo => 18, bits => 255, cx => 'x25519' } ), 'x25519', 'ECDH on Curve25519: x25519' );
    is( _pgp_curve256( { algo => 22, bits => 255, cx => 'ed25519' } ), 'ed25519', 'EdDSA (22): ed25519' );
    is( _pgp_curve256( { algo => 19, bits => 384, cx => 'secp384r1' } ), 0, 'P-384: no 256-bit curve' );
    is( _pgp_curve256( { algo => 1, bits => 3072 } ), 0, 'RSA: no curve' );
    is( _pgp_curve256( { algo => 19, bits => 256 } ), 0, 'a curve the tool does not know: not rated by this rule' );
    my $pr = sub { my ( $y, %k ) = @_; return join ' | ', _pgp_key_rating( {%k}, $y ) };
    is( $pr->( 2027, algo => 27 ), 'good | 128 | legacy after 2027 (NIST)', 'rating of Ed25519: the date is NIST\'s' );
    is( $pr->( 2027, algo => 25 ), 'good | 128 | legacy after 2027, as P-256 (NIST names no date for this curve)', 'rating of X25519: the same tier, no NIST date claimed' );
    is( $pr->( 2028, algo => 25 ), 'legacy | 128 | 256-bit curve, rated as P-256, which NIST disallows after 2027 (no NIST date for this curve)', '... in 2028: legacy' );
    is( $pr->( 2027, algo => 18, bits => 256, cx => 'brainpoolp256r1', curve => 'brainpoolP256r1' ),
        'good | 128 | legacy after 2027, as P-256 (NIST names no date for this curve)', 'rating of brainpoolP256r1: the same' );
    is( $pr->( 2027, algo => 19, bits => 256, cx => 'secp256r1', curve => 'NIST P-256' ), 'good | 128 | legacy after 2027 (NIST)', 'rating of P-256: the date is NIST\'s' );
}

#--- 3. SSH keys: tier and strength at every step -----------------------------------------------------
{
    my $r = sub { my @x = _ssh_key_rating(@_); return "$x[0] $x[1]" };
    is( $r->( 'rsa', 1023, 2027 ),  'weak 0',     'RSA 1023: weak, no strength to name' );
    is( $r->( 'rsa', 1024, 2027 ),  'weak 80',    'RSA 1024: weak, 80 bits' );
    is( $r->( 'rsa', 2047, 2027 ),  'weak 80',    'RSA 2047: weak, 80 bits' );
    is( $r->( 'rsa', 2048, 2027 ),  'legacy 112', 'RSA 2048: legacy, 112 bits' );
    is( $r->( 'rsa', 3071, 2027 ),  'legacy 112', 'RSA 3071: legacy' );
    is( $r->( 'rsa', 3072, 2027 ),  'good 128',   'RSA 3072: good, 128 bits' );
    is( $r->( 'rsa', 7679, 2027 ),  'good 128',   'RSA 7679: 128 bits' );
    is( $r->( 'rsa', 7680, 2027 ),  'good 192',   'RSA 7680: 192 bits' );
    is( $r->( 'rsa', 15359, 2027 ), 'good 192',   'RSA 15359: 192 bits' );
    is( $r->( 'rsa', 15360, 2027 ), 'good 256',   'RSA 15360: 256 bits' );
    is( $r->( 'rsa', 15360, 2033 ), 'legacy 256', 'RSA 15360 in 2033: legacy' );
    is( $r->( 'dsa', 1024, 2027 ),  'weak 80',    'DSA: weak, 80 bits' );
    is( $r->( 'ecdsa', 255, 2027 ), 'weak 0',     'a curve below P-256: weak' );
    is( $r->( 'ecdsa', 256, 2027 ), 'good 128',   'P-256: good in 2027' );
    is( $r->( 'ecdsa', 384, 2027 ), 'good 192',   'P-384: 192 bits' );
    is( $r->( 'ecdsa', 521, 2027 ), 'good 256',   'P-521: 256 bits' );
    is( $r->( 'ed448', 0, 2027 ),   'good 224',   'Ed448: 224 bits' );
    is( $r->( 'other', 0, 2027 ),   'weak 0',     'an unknown type: weak' );
    # the same key gets the same tier and strength in the OpenPGP and the SSH tools
    for my $b ( 512, 1024, 2047, 2048, 3071, 3072, 7680, 15360 )
    {
        for my $y ( 2027, 2029, 2033 )
        {
            my @p = _pgp_key_rating( { algo => 1, bits => $b }, $y );
            my @s = _ssh_key_rating( 'rsa', $b, $y );
            is( "$p[0] $p[1]", "$s[0] $s[1]", "RSA $b in $y: the same tier and strength as OpenPGP key and as SSH key" );
        }
    }
    for my $y ( 2027, 2028, 2029, 2033 )
    {
        for my $c ( [ 256, 'nistp256', 'P-256' ], [ 384, 'nistp384', 'P-384' ], [ 521, 'nistp521', 'P-521' ] )
        {
            my @p = _pgp_key_rating( { algo => 19, bits => $c->[0], cx => $c->[1], curve => $c->[2] }, $y );
            my @s = _ssh_key_rating( 'ecdsa', $c->[0], $y );
            is( "$p[0] $p[1]", "$s[0] $s[1]", "$c->[2] in $y: the same tier and strength in both tools" );
        }
        is( join( ' ', ( _pgp_key_rating( { algo => 27 }, $y ) )[ 0, 1 ] ), join( ' ', ( _ssh_key_rating( 'ed25519', 0, $y ) )[ 0, 1 ] ), "Ed25519 in $y: the same in both tools" );
        is( join( ' ', ( _pgp_key_rating( { algo => 28 }, $y ) )[ 0, 1 ] ), join( ' ', ( _ssh_key_rating( 'ed448', 0, $y ) )[ 0, 1 ] ),   "Ed448 in $y: the same in both tools" );
    }
    is( join( ' ', ( _pgp_key_rating( { algo => 17, bits => 1024 }, 2027 ) )[ 0, 1 ] ), join( ' ', ( _ssh_key_rating( 'dsa', 1024, 2027 ) )[ 0, 1 ] ), 'DSA 1024: the same in both tools' );
}

#--- 4. SSH certificates: the window as OpenSSH reads it ---------------------------------------------
{
    my $c = sub { my ( $va, $vb, %f ) = @_; return { valid_after => Math::BigInt->new($va), valid_before => Math::BigInt->new($vb), %f } };
    is( _ssh_cert_validity( $c->( $NOW, $NOW + 10 ) ),      'valid',   'valid_after is this second: valid' );
    is( _ssh_cert_validity( $c->( $NOW + 1, $NOW + 10 ) ),  'notyet',  'valid_after one second ahead: not yet valid' );
    is( _ssh_cert_validity( $c->( $NOW - 10, $NOW + 1 ) ),  'valid',   'valid_before one second ahead: valid' );
    is( _ssh_cert_validity( $c->( $NOW - 10, $NOW ) ),      'expired', 'valid_before is this second: expired (valid to the second before)' );
    is( _ssh_cert_validity( $c->( 0, 0, vb_max => 1 ) ),    'valid',   'always:forever: valid' );
    my $max = '18446744073709551615';
    is( _ssh_cert_validity( $c->( $max, $max, va_max => 1, vb_max => 1 ) ), 'notyet',
        'valid_after holds the largest value: a start that never comes, so never valid' );
    is( _ssh_cert_validity( $c->( $max, $NOW + 10, va_max => 1 ) ), 'notyet', '... also with an end in the future' );
    is_deeply( [ _ssh_cert_window( $c->( 0, $max, vb_max => 1 ) ) ], [ 'always', 'forever (no expiry)' ], 'always:forever is shown as ssh-keygen writes it' );
    is_deeply( [ _ssh_cert_window( $c->( 1798761600, 1798848000 ) ) ], [ '2027-01-01 00:00:00 UTC', '2027-01-02 00:00:00 UTC' ], 'two dates: both in UTC' );
    like( ( _ssh_cert_window( $c->( $max, $max, va_max => 1, vb_max => 1 ) ) )[0], qr/^never \(/, 'the largest value as the start: "never", not "always"' );
}

#--- 5. OCSP: freshness against the clock, 5 minutes of skew -----------------------------------------
{
    my $f = sub { my ( $this, $next ) = @_; my @r = _ocsp_freshness( { this => $this, ( defined $next ? ( next => $next ) : () ) }, $NOW ); $r[1] =~ s/<[^>]+>//g; return "$r[0]: $r[1]" };
    is( $f->( $NOW + 300, $NOW + 9000 ), 'st-success: current (valid for another 2 h)', 'thisUpdate 300 s ahead: inside the allowance' );
    like( $f->( $NOW + 301, $NOW + 9000 ), qr/^st-failed: thisUpdate is in the future/, 'thisUpdate 301 s ahead: refused' );
    is( $f->( $NOW - 10, $NOW - 300 ), 'st-success: current (nextUpdate has just passed, within the 5 minutes allowed for clock differences)',
        'nextUpdate 300 s ago: still inside the allowance, and the text does not promise more time' );
    is( $f->( $NOW - 10, $NOW - 1 ), 'st-success: current (nextUpdate has just passed, within the 5 minutes allowed for clock differences)', 'nextUpdate one second ago: the same' );
    is( $f->( $NOW - 10, $NOW - 301 ), 'st-failed: stale &ndash; past nextUpdate', 'nextUpdate 301 s ago: stale, less than a day' );
    is( $f->( $NOW - 10, $NOW - 86399 ), 'st-failed: stale &ndash; past nextUpdate', '... 86399 s ago: no day count yet' );
    is( $f->( $NOW - 10, $NOW - 86400 ), 'st-failed: stale &ndash; past nextUpdate by 1 day', '... a day ago: "1 day"' );
    is( $f->( $NOW - 10, $NOW - 2 * 86400 ), 'st-failed: stale &ndash; past nextUpdate by 2 days', '... two days ago: "2 days"' );
    is( $f->( $NOW - 10, $NOW ),          'st-success: current (valid for another less than a minute)', 'nextUpdate is this second' );
    is( $f->( $NOW - 10, $NOW + 59 ),     'st-success: current (valid for another less than a minute)', '59 s left' );
    is( $f->( $NOW - 10, $NOW + 60 ),     'st-success: current (valid for another 1 min)', '60 s left: 1 min' );
    is( $f->( $NOW - 10, $NOW + 3599 ),   'st-success: current (valid for another 59 min)', '3599 s left: 59 min' );
    is( $f->( $NOW - 10, $NOW + 3600 ),   'st-success: current (valid for another 1 h)', '3600 s left: 1 h' );
    is( $f->( $NOW - 10, $NOW + 86399 ),  'st-success: current (valid for another 23 h)', '86399 s left: 23 h' );
    is( $f->( $NOW - 10, $NOW + 86400 ),  'st-success: current (valid for another 1 day)', 'a day left: "1 day"' );
    is( $f->( $NOW - 10, $NOW + 172800 ), 'st-success: current (valid for another 2 days)', 'two days left: "2 days"' );
    like( $f->( $NOW - 10, undef ), qr/^rev-unknown: no nextUpdate/, 'no nextUpdate: newer information may exist' );
    # a hard status keeps its own text, anything else names what the responder said
    is_deeply( [ _ocsp_outcome( 'respstatus', 'unauthorized', 0 ) ],     [ 'unknown', 'responder returned unauthorized' ], 'unauthorized: its own text' );
    is_deeply( [ _ocsp_outcome( 'respstatus', 'malformedrequest', 0 ) ], [ 'unknown', 'responder rejected the request (malformed)' ], 'malformedRequest: its own text' );
    is_deeply( [ _ocsp_outcome( 'respstatus', 'sigrequired', 0 ) ],      [ 'unknown', 'responder requires a signed request' ], 'sigRequired: its own text' );
    is_deeply( [ _ocsp_outcome( 'respstatus', 'other', 0 ) ],            [ 'unknown', 'responder returned other' ], 'another status: named as the responder gave it' );
    is_deeply( [ _ocsp_outcome( 'respstatus', 'trylater', 1 ) ],         [ 'warning', 'responder busy (tryLater) (after a retry) - try again later' ], 'tryLater after the retry: a warning' );
    is_deeply( [ _ocsp_outcome( 'respstatus', 'internalerror', 0 ) ],    [ 'warning', 'responder internal error - try again later' ], 'internalError: a warning' );
}

#--- 6. CRL: thisUpdate against the clock ------------------------------------------------------------
{
    is( _crl_scope_problem( { tu => $NOW + 300 } ), undef, 'thisUpdate 300 s ahead: inside the allowance' );
    is( _crl_scope_problem( { tu => $NOW + 301 } ), 'its thisUpdate lies in the future', 'thisUpdate 301 s ahead: not used' );
    is( _crl_scope_problem( { tu => $NOW } ), undef, 'thisUpdate now: used' );
    is( _crl_scope_problem( { only_ca => 1 }, 1 ), undef, 'a CRL for CA certificates and a CA certificate: used' );
    is( _crl_scope_problem( { only_ca => 1 }, 0 ), 'it covers CA certificates only', '... and an end-entity certificate: not used' );
    is( _crl_scope_problem( { only_user => 1 }, 0 ), undef, 'a CRL for end-entity certificates and such a certificate: used' );
    is( _crl_scope_problem( { only_user => 1 }, 1 ), 'it covers end-entity certificates only', '... and a CA certificate: not used' );
    like( _crl_scope_problem( { only_user => 1 }, undef ), qr/the kind of the checked certificate is not known$/, '... and a certificate of unknown kind: not used' );
}

#--- 7. public keys: the sizes at which a warning starts ---------------------------------------------
{
    my $w = sub { return join ' | ', _pubkey_warnings( {@_} ) };
    is( $w->( type => 'RSA', bits => 2048, e => '010001' ), '', 'RSA 2048 with e 65537: no warning' );
    like( $w->( type => 'RSA', bits => 2047, e => '010001' ), qr/^weak RSA key \(2047 bits < 2048\)$/, 'RSA 2047: weak' );
    like( $w->( type => 'RSA', bits => 2048, e => '1' ), qr/^invalid RSA public exponent \(1\)$/, 'e = 1: invalid' );
    like( $w->( type => 'RSA', bits => 2048, e => '010000' ), qr/invalid RSA public exponent/, 'an even e: invalid' );
    is( $w->( type => 'RSA', bits => 2048, e => '03' ), '', 'e = 3: odd, no warning of this kind' );
    like( $w->( type => 'DSA', bits => 2047 ), qr/^weak DSA key \(2047 bits < 2048\) \| DSA key - DSA is no longer approved/, 'DSA 2047: weak, and DSA itself' );
    is( $w->( type => 'DSA', bits => 2048 ), 'DSA key - DSA is no longer approved for new signatures (FIPS 186-5)', 'DSA 2048: only the note on DSA' );
    is( $w->( type => 'DSA' ), 'DSA key - DSA is no longer approved for new signatures (FIPS 186-5)', 'DSA of unknown size: not called weak' );
    is( $w->( type => 'EC', curve => 'P-256', bits => 256, x => '00' x 32 ), '', 'P-256 with a coordinate of 32 bytes: no warning' );
    like( $w->( type => 'EC', curve => 'secp224r1', bits => 224, x => '00' x 28 ), qr/224/, 'a curve of 224 bits: the size is named' );
    unlike( $w->( type => 'EC', curve => 'secp224r1', bits => 224, x => '00' x 28 ), qr/malformed/, '... and its point has the right length' );
    like( $w->( type => 'EC', curve => 'P-256', bits => 256, x => '00' x 31 ), qr/does not have the length of this curve/, 'P-256 with 31 bytes: malformed' );
    is( $w->( type => 'EC', curve => 'P-521', bits => 521, x => '00' x 66 ), '', 'P-521: 66 bytes are right (521 bits rounded up)' );
    is( $w->( type => 'EC', curve => 'P-256', bits => 256 ), '', 'no coordinate given: nothing to compare' );
    like( $w->( type => 'EC', curve_oid => '1.2.3.4', bits => 0 ), qr/^unknown named curve \(1\.2\.3\.4\)$/, 'an unknown curve: named by its OID' );
    is( $w->( type => 'EC', curve_oid => '1.2.840.10045.3.1.7', curve => 'P-256', bits => 256 ), '', 'a known curve: no such warning' );
    for my $c ( [ Ed25519 => 32 ], [ X25519 => 32 ], [ Ed448 => 57 ], [ X448 => 56 ] )
    {
        my ( $t, $n ) = @$c;
        is( $w->( type => $t, pub => '00' x $n ), '', "$t with $n bytes: no warning" );
        is( $w->( type => $t, pub => '00' x ( $n + 1 ) ), "the public key is not $n bytes long - the key is malformed", "$t with " . ( $n + 1 ) . ' bytes: malformed' );
        is( $w->( type => $t, pub => '00' x ( $n - 1 ) ), "the public key is not $n bytes long - the key is malformed", "$t with " . ( $n - 1 ) . ' bytes: malformed' );
    }
    is( $w->( type => 'ML-DSA-65', pq => { pk => 1952 }, subject_key => 'x' x 1952 ), '', 'ML-DSA-65 with 1952 bytes: no warning' );
    is( $w->( type => 'ML-DSA-65', pq => { pk => 1952 }, subject_key => 'x' x 1951 ), 'the public key is not 1952 bytes long - the key is malformed', '... with 1951 bytes: malformed' );
    is( $w->( type => 'Other' ), '', 'a type without rules: no warning' );
}

#--- 8. a revoked CA on the path: which certificates are asked ---------------------------------------
{
    my @asked;
    my $state = sub { push @asked, $_[0]; return $_[0] eq 'TOP' ? ( 'CRL', 'Top CA' ) : () };
    my $run = sub { @asked = (); return _path_ca_revocation( [ map { { reached => $_->[0], chain => [ @{ $_->[1] } ], label => $_->[2] } } @_ ], $state ) };
    is( $run->( [ 1, [qw(LEAF ICA TOP)], 'Mozilla' ] ), undef, 'a store that reached its anchor: the anchor is not asked' );
    is_deeply( \@asked, ['ICA'], '... only the CA between leaf and anchor' );
    is_deeply( $run->( [ 0, [qw(LEAF ICA TOP)], 'Mozilla' ] ), { cn => 'Top CA', src => 'CRL', all => 1, stores => ['Mozilla'] },
               'no store reached an anchor: the top certificate of the input is no anchor and is asked' );
    is_deeply( \@asked, [qw(ICA TOP)], '... after the CA below it' );
    is( $run->( [ 1, ['LEAF'], 'Mozilla' ] ), undef, 'a leaf that is its own path: nothing to ask' );
    is_deeply( \@asked, [], '... and nothing was asked' );
    is( $run->( [ 1, [qw(LEAF TOP)], 'Mozilla' ] ), undef, 'leaf directly under the anchor: nothing between them' );
    is_deeply( $run->( [ 1, [qw(LEAF TOP ROOT)], 'Mozilla' ], [ 1, [qw(LEAF ICA ROOT)], 'Apple' ] ),
               { cn => 'Top CA', src => 'CRL', all => 0, stores => ['Mozilla'] }, 'revoked on the path of one store of two: not on all' );
    is_deeply( $run->( [ 1, [qw(LEAF TOP ROOT)], 'Mozilla' ], [ 0, [qw(LEAF ICA)], 'Apple' ] ),
               { cn => 'Top CA', src => 'CRL', all => 1, stores => ['Mozilla'] }, 'a store that reached nothing does not decide while another did' );
}

#--- 9. the maximum validity: the step that comes within a year --------------------------------------
main::load_decls( '$SERVERAUTH_ONLY_FROM', '$CHROME_P256_CA_END', '%EKU_NAME',
                  map { "sub $_" } qw(_ymd _ymd_to_epoch _vp_parse validity_cap_for _next_validity_cap _validity_days _outlook_model
                                      _and_list _eku_short _eku_label _eku_desc _eku_private_use _cert_date_state host_matches identity_match
                                      _idna_to_ascii _dns_name_problem _looks_like_ip _ip_eq _punycode_encode _puny_adapt _wildcard_suffix_risk) );
sub ep { require Time::Local; return Time::Local::timegm( 0, 0, 0, $_[2], $_[1] - 1, $_[0] - 1900 ) }
{
    local $VALIDITY_PERIODE = '2020-09-01/398;2026-03-15/200;2027-03-15/100;2029-03-15/47'; $VP_SRC = "\0unparsed";
    my $step = ep( 2027, 3, 15 );
    is_deeply( [ _next_validity_cap( $step - 1 ) ], [ 100, '2027-03-15' ], 'a second before the step: it is the next one' );
    is_deeply( [ _next_validity_cap($step) ], [], 'at the step: it is in force, and the one after it is more than a year away' );
    is_deeply( [ _next_validity_cap( $step - 365 * 86400 ) ], [ 100, '2027-03-15' ], 'the step is 365 days away: still within a year' );
    {
        local $VALIDITY_PERIODE = '2020-09-01/398;2027-03-15/100'; $VP_SRC = "\0unparsed";
        is_deeply( [ _next_validity_cap( $step - 365 * 86400 ) ], [ 100, '2027-03-15' ], '... with no other step near' );
        is_deeply( [ _next_validity_cap( $step - 365 * 86400 - 1 ) ], [], '365 days and a second: not yet' );
        $VP_SRC = "\0unparsed";
    }
    is_deeply( [ _next_validity_cap( ep( 2029, 3, 15 ) ) ], [], 'after the last step: none' );

    # the Outlook: the period against the maximum of today (200 days) and of the next step (100 days)
    my $nb = ep( 2026, 12, 1 );                                   # 2027-01-01 is "now"
    my $o = sub { my ( $days, %x ) = @_; my $from = $x{nb} // $nb; return _outlook_model( nb => $from, na => $from + $days * 86400 - 1, now => $NOW, chrome => 1, ok => 1, %x ) };
    is( _validity_days( $nb, $nb + 100 * 86400 - 1 ), 100, 'a period of 100 days to the second is 100 days' );
    is( _validity_days( $nb, $nb + 100 * 86400 ), 101, '... and one second more is a day more (Baseline Requirements 6.3.2)' );
    is( _validity_days( $nb, $nb ), 1, 'notBefore equal to notAfter: the one second counts as a day' );
    is( $o->(100), undef, '100 days: within both maxima, nothing to say' );
    is_deeply( $o->(101)->{items}, ['Validity 101 days: the maximum is 100 days from 2027-03-15.'], '101 days: above the next maximum' );
    is_deeply( $o->(200)->{items}, ['Validity 200 days: the maximum is 100 days from 2027-03-15.'], '200 days: exactly the maximum of today, above the next' );
    is_deeply( $o->(201)->{items}, ['Validity 201 days: the maximum is 200 days now, and 100 from 2027-03-15.'], '201 days: above both' );
    is( $o->(201, over => 1 ), undef, '... not said twice when the panel names the period already' );
    # may it be renewed in this form? The maximum at its end date decides.
    like( $o->( 101, nb => ep( 2026, 10, 1 ) )->{lead}, qr/Rules for a renewal:$/, '101 days ending before the step: a renewal may have as many' );
    like( $o->( 200, nb => ep( 2026, 8, 1 ) )->{lead}, qr/Rules for a renewal:$/, '200 days ending before the step: exactly the maximum, a renewal may have as many' );
    like( $o->( 101, nb => ep( 2026, 12, 20 ) )->{lead}, qr/It cannot be renewed in this form:$/, '101 days ending after the step: a renewal may have 100' );
    like( $o->( 101, nb => ep( 2026, 12, 20 ) )->{lead}, qr/^accepted until it expires on 2027-03-30\./, '... and the lead names the last day' );
    like( $o->( 200, nb => ep( 2026, 12, 20 ) )->{lead}, qr/It cannot be renewed in this form:$/, '200 days ending after the step: the same' );
    is( _outlook_model( nb => $NOW, na => $NOW + 201 * 86400, now => $NOW, chrome => 1 )->{items}[0] =~ /^Validity 202 days/ ? 1 : 0, 1, 'a certificate that starts this second has an Outlook' );
    is( _outlook_model( nb => $NOW + 1, na => $NOW + 201 * 86400, now => $NOW, chrome => 1 ), undef, 'one that starts in a second has none' );
    is( _outlook_model( nb => $NOW - 201 * 86400, na => $NOW, now => $NOW, chrome => 1 ), undef, 'none in the last second of a certificate' );
    ok( _outlook_model( nb => $NOW - 201 * 86400, na => $NOW + 1, now => $NOW, chrome => 1 ), '... one a second before' );
    # the root: may a replacement be issued? Chrome's last SCT date and the day of full distrust, each alone
    my $root = sub { my %x = @_; return _outlook_model( nb => $nb, na => $nb + 90 * 86400 - 1, now => $NOW, chrome => 1, ok => 1, root => 'Old Root', %x ) };
    my $end90 = _ymd( $nb + 90 * 86400 - 1 );                       # 2027-02-28
    like( $root->( sct => '2027-01-31' )->{lead}, qr/It cannot be renewed in this form:$/, 'Chrome accepts no certificate logged after a day before the end: no renewal, also without a distrust date' );
    like( $root->( sct => '2027-06-30' )->{lead}, qr/Rules for a renewal:$/, 'the last SCT date lies after the end, no distrust date: a renewal is possible' );
    like( $root->( off => $end90 )->{lead}, qr/It cannot be renewed in this form:$/, 'full distrust on the last day of the certificate, no SCT date: no renewal' );
    like( $root->( off => $end90 )->{lead}, qr/^accepted until \Q$end90\E, when browsers stop trusting its root/, '... and the lead names that day' );
    like( $root->( off => '2027-06-30' )->{lead}, qr/Rules for a renewal:$/, 'full distrust after the end: a renewal is possible' );
    like( $root->( sct => '2027-01-31', chrome => 0, off => '2027-06-30' )->{lead}, qr/Rules for a renewal:$/, 'the SCT date is a rule of Chrome: without Chrome trust it does not count' );
    $VP_SRC = "\0unparsed";
}

#--- 10. the dates of a certificate: both ends belong to the period (RFC 5280 4.1.2.5) ---------------
{
    no warnings qw(redefine once);
    my ( $nb, $na );
    local *main::_der_validity = sub { return ( $nb, $na ) };
    my $st = sub { ( $nb, $na ) = @_; return _cert_date_state('DER') };
    is( $st->( $NOW, $NOW + 10 ),      '',                 'notBefore is this second: within its dates' );
    is( $st->( $NOW + 1, $NOW + 10 ),  'not yet valid',    'notBefore one second ahead: not yet valid' );
    is( $st->( $NOW - 10, $NOW ),      '',                 'notAfter is this second: within its dates' );
    is( $st->( $NOW - 10, $NOW - 1 ),  'expired',          'notAfter one second ago: expired' );
    is( _cert_date_state(undef),       'dates unreadable', 'no certificate: dates unreadable' );
    is( _cert_date_state(''),          'dates unreadable', 'an empty value: dates unreadable' );
    is( _cert_date_state( ['DER'] ),   'dates unreadable', 'a reference: dates unreadable' );
}

#--- 11. reference identity: the Common Name is looked at within its X.520 bound only ----------------
{
    my $h64 = ( 'a' x 60 ) . '.com';                               # 64 characters, the upper bound of a Common Name
    my $h65 = ( 'a' x 61 ) . '.com';
    is_deeply( [ identity_match( $h64, [], [], $h64, 0 ) ], [ 0, 'cn-ref' ], 'a Common Name of 64 characters that equals the host: named as the reason' );
    is_deeply( [ identity_match( $h65, [], [], $h65, 0 ) ], [ 0, 'none' ], 'one of 65 characters is no Common Name X.520 allows: not looked at' );
    is_deeply( [ identity_match( $h64, [], [], $h64, 1 ) ], [ 0, 'none' ], 'strict mode: the Common Name is not looked at' );
    is_deeply( [ identity_match( $h64, [$h64], [], undef, 1 ) ], [ 1, 'san-dns' ], 'the same name as a DNS entry: a match' );
    is_deeply( [ identity_match( '', [$h64], [], $h64, 0 ) ], [ 0, 'none' ], 'no host: none' );
    is_deeply( [ identity_match( undef, [$h64], [], $h64, 0 ) ], [ 0, 'none' ], 'undefined host: none' );
    is_deeply( [ identity_match( 'x' x 2000, [], [], undef, 0 ) ], [ 0, 'invalid' ], 'a host of 2000 characters: invalid, not a mismatch' );
    is_deeply( [ identity_match( 'www.acme.com', [], [], '', 0 ) ], [ 0, 'none' ], 'an empty Common Name: none' );
}

done_testing();
