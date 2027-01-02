#!/usr/bin/env perl
#
# t/146-nist-dates.t - statements about standards that the tool and the README
# make, and the functions behind them.
#
#   1. _nist_key_status: the NIST transition dates of 2026-12-30, by key type
#   2. _validity_days: the validity period as the Baseline Requirements count it
#   3. _crl_result: no CRL verdict for a self-signed root
#   4. _iso_epoch and _ct_logs: the retirement time of a CT log
#   5. statements that were wrong or are out of date do not come back
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Time::Local qw(timegm);
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
sub esc { my $s = shift // ''; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; return $s }
main::load_decls( '$NIST_TIMELINE_REF', map { "sub $_" } qw(row _nist_key_status _nist_row _classic_ok _nist_csr_args _nist_cert_args _ec_size_warning
                                                             _validity_days _crl_result _iso_epoch _ct_logs) );

#--- 1. NIST -----------------------------------------------------------------------
my %want = (
    'P-256'            => [ 'deprecated', 'ec', 256, 'P-256' ],            'NIST P-256'  => [ 'deprecated', 'ec', 256, 'NIST P-256' ],
    'nistp256'         => [ 'deprecated', 'ec', 256, 'nistp256' ],         'secp256r1'   => [ 'deprecated', 'ec', 256, 'secp256r1' ],
    'prime256v1'       => [ 'deprecated', 'ec', 256, 'prime256v1' ],       'P-224'       => [ 'deprecated', 'ec', 224, 'P-224' ],
    'Ed25519'          => [ 'deprecated', 'Ed25519' ],                     'sect233k1'   => [ 'deprecated', 'ec', 233, 'sect233k1' ],
    'P-192'            => [ 'disallowed', 'ec', 192, 'P-192' ],            'DSA'         => [ 'disallowed', 'DSA', 2048 ],
    'RSA 1024'         => [ 'disallowed', 'RSA', 1024 ],                   'RSA 2047'    => [ 'disallowed', 'RSA', 2047 ],
    'RSA 2048'         => [ 'acceptable', 'RSA', 2048 ],                   'RSA-PSS 4096' => [ 'acceptable', 'RSA-PSS', 4096 ],
    'P-384'            => [ 'acceptable', 'ec', 384, 'P-384' ],            'secp521r1'   => [ 'acceptable', 'ec', 521, 'secp521r1' ],
    'Ed448'            => [ 'acceptable', 'Ed448' ],
    'X25519'           => [ 'advised', 'X25519' ],                         'secp256k1'   => [ 'advised', 'ec', 256, 'secp256k1' ],
    'brainpoolP256r1'  => [ 'advised', 'ec', 256, 'brainpoolP256r1' ] );
# the states of 2027; the year is given, so that the test does not depend on the clock
my $st27 = sub { my @a = @_; $#a = 2 if @a < 3; return _nist_key_status( @a, 2027 ) };
is( ( $st27->( @{ $want{$_} }[ 1 .. $#{ $want{$_} } ] ) )[0], $want{$_}[0], "$_: $want{$_}[0]" ) for sort keys %want;
is( scalar( my @n = $st27->(@$_) ), 0, 'nothing to say: ' . join ' ', map { $_ // 'undef' } @$_ )
    for ['X448'], [ 'ec', 512, 'brainpoolP512r1' ], [ 'ec', 0, 'P-256' ], [ 'rsa', undef ], [''], [undef], [ 'ec', undef, undef ];
is( ( $st27->( 'ec', 256, 'P-256' ) )[2], 'deprecated since 2026-12-30, disallowed after 2027-12-31 for new signatures and key agreement', 'P-256: the dates' );
is( ( $st27->('ed25519') )[2], 'deprecated since 2026-12-30, disallowed after 2027-12-31 for new signatures', 'Ed25519: signatures only' );
is( ( $st27->( 'dsa', 2048 ) )[2], 'disallowed for new signatures', 'DSA: signatures only' );
is( ( $st27->( 'rsa', 3072 ) )[2], 'acceptable through 2028, deprecated from 2029, disallowed from 2033 (planned)', 'RSA: the dates' );
is( _nist_row( 'rsa', 3072, undef, 2027 ), row( 'NIST status', '<span class="rev-detail">acceptable through 2028, deprecated from 2029, disallowed from 2033 (planned)</span>' ),
    'the row is neutral: no warning colour' );

# state and texts follow the year
my $by = sub { my ( $i, @a ) = @_; $#a = 2 if @a < 3; return join ' | ', map { ( _nist_key_status( @a, $_ ) )[$i] } 2027, 2028, 2029, 2032, 2033, 2040 };
is( $by->( 0, @$_ ), 'deprecated | disallowed | disallowed | disallowed | disallowed | disallowed', "@$_: deprecated in 2027, disallowed from 2028 on" )
    for [ 'ec', 256, 'P-256' ], [ 'ec', 224, 'P-224' ], ['ed25519'], [ 'ec', 233, 'sect233k1' ];
is( $by->( 0, @$_ ), 'acceptable | acceptable | deprecated | deprecated | disallowed | disallowed', "@$_: acceptable through 2028, deprecated to 2032, disallowed from 2033 on" )
    for [ 'rsa', 2048 ], [ 'rsa', 4096 ], [ 'rsa-pss', 3072 ], [ 'ec', 384, 'P-384' ], [ 'ec', 521, 'secp521r1' ], ['ed448'];
is( $by->( 0, @$_ ), join( ' | ', ('disallowed') x 6 ), "@$_: disallowed in every year" ) for [ 'rsa', 1024 ], [ 'dsa', 2048 ], [ 'ec', 192, 'P-192' ];
is( $by->( 0, @$_ ), join( ' | ', ('advised') x 6 ), "@$_: no date, the same in every year" ) for ['x25519'], [ 'ec', 256, 'brainpoolP256r1' ], [ 'ec', 256, 'secp256k1' ];
is( $by->( 0, 'ML-DSA-65' ), join( ' | ', ('acceptable') x 6 ), 'ML-DSA-65: no end date' );
is( $by->( 1, 'ec', 256, 'P-256' ), 'deprecated, disallowed after 2027 (NIST) | ' . join( ' | ', ('disallowed since 2028 (NIST)') x 5 ), 'P-256: the short text of each year' );
is( $by->( 2, 'ed25519' ), 'deprecated since 2026-12-30, disallowed after 2027-12-31 for new signatures | ' . join( ' | ', ('disallowed since 2028-01-01 for new signatures') x 5 ), 'Ed25519: the long text' );
is( $by->( 1, 'rsa', 3072 ), join( ' | ', ('acceptable through 2028 (NIST)') x 2, ('deprecated since 2029, disallowed from 2033 (NIST, planned)') x 2, ('disallowed from 2033 on (NIST timeline of 2026)') x 2 ),
    'RSA: the short text of each year' );
is( $by->( 2, 'ec', 384, 'P-384' ), join( ' | ', ('acceptable through 2028, deprecated from 2029, disallowed from 2033 (planned)') x 2,
        ('deprecated since 2029-01-01, disallowed from 2033 (planned) for new signatures and key agreement') x 2,
        ('disallowed from 2033 on for new signatures and key agreement, by the NIST timeline of 2026-12-30') x 2 ), 'P-384: the long text' );
{
    my $now = ( gmtime time )[5] + 1900;
    is_deeply( [ _nist_key_status( 'rsa', 3072 ) ], [ _nist_key_status( 'rsa', 3072, undef, $now ) ], "without a year: the one of the clock ($now)" );
    my ($tool) = main::tool_src() =~ /^(sub _nist_key_status\b.*?^\})/ms;
    like( $tool, qr/\$year \/\/= \( gmtime time \)\[5\] \+ 1900;/, '... read at each call, not kept' );
}
is( _nist_row('X448'), '', 'no status: no row' );
is_deeply( [ _nist_csr_args( { keytype => 'ECC', keylen => 256, curve => 'secp256r1' } ) ], [ 'ec', 256, 'secp256r1' ], 'a signing request: EC key' );
is_deeply( [ _nist_csr_args( { keytype => 'RSA', keylen => 2048 } ) ], [ 'rsa', 2048, undef ], '... RSA key' );
is_deeply( [ _nist_cert_args( { pubkey_oid => '1.2.840.10045.2.1', ec_bits => 384, ec_curve => 'P-384' } ) ], [ 'ec', 384, 'P-384' ], 'a certificate: EC key' );
is_deeply( [ _nist_cert_args( { pubkey_oid => '1.2.840.113549.1.1.1', rsa_bits => 2048 } ) ], [ 'rsa', 2048 ], '... RSA key' );
is_deeply( [ _nist_cert_args( { pubkey_oid => '1.3.6.1.4.1.44363.47.0' } ) ], [''], '... an unknown algorithm' );
like( _ec_size_warning( 'P-224', 224, 2027 ), qr/NIST disallows its elliptic curves below 384 bits after 2027; use P-384 or larger$/, 'the warning for a 224-bit curve names the date' );
like( _ec_size_warning( 'P-192', 192, 2027 ), qr/use P-384 or larger$/, 'the warning for a shorter curve recommends P-384' );
# P-384 is the way out only as long as NIST accepts it
is( join( ' ', map { _classic_ok($_) } 2027, 2028, 2029, 2032, 2033, 2040 ), '1 1 1 1 0 0', 'RSA and P-384 are named as the key to move to until the end of 2032' );
like( _ec_size_warning( 'P-224', 224, 2032 ), qr/; use P-384 or larger$/, '... the warning of 2032' );
like( _ec_size_warning( $_->[0], $_->[1], 2033 ), qr/; use a quantum-safe algorithm$/, "... and of 2033, $_->[0]: a quantum-safe algorithm" ) for [ 'P-224', 224 ], [ 'P-192', 192 ];

#--- 2. days ------------------------------------------------------------------------
my $d0 = timegm( 0, 0, 0, 1, 0, 2027 );
is( _validity_days( $d0, $d0 + 86400 - 1 ),       1,   '00:00:00 to 23:59:59 of the same day: 1 day' );
is( _validity_days( $d0, $d0 + 86400 ),           2,   'one second more: 2 days' );
is( _validity_days( $d0, $d0 + 200 * 86400 - 1 ), 200, '200 days to the last second: 200' );
is( _validity_days( $d0, $d0 + 200 * 86400 ),     201, '200 days and one second, both ends included: 201, above a maximum of 200' );
is( scalar( () = $src =~ /_validity_days\( \$nb, \$na \)/g ), 4, 'the page, the panel and the Outlook count with it' );
unlike( $src, qr/my \$(?:span|life) = int\( \( \$na - \$nb \)/, 'no other count of the validity period' );

#--- 3. CRL ---------------------------------------------------------------------------
is_deeply( [ _crl_result( root => 1, dp => 1, urls => 1 ) ], [ 'rev-detail', 'not applicable', 'a self-signed root is trusted by the store, not by a CRL' ],
           'self-signed root, also one with a distribution point: not applicable, neutral' );
is_deeply( [ _crl_result( root => 0, dp => 0, urls => 0, state => 'unknown', detail => 'no CRL' ) ], [ 'rev-detail', 'not published', 'no CRL' ], 'no distribution point: not published' );
is_deeply( [ ( _crl_result( root => 0, dp => 1, urls => 0, state => 'unknown', detail => '' ) )[ 0, 1 ] ], [ 'rev-unknown', 'unknown' ], 'LDAP only: unknown' );
is_deeply( [ _crl_result( root => 0, dp => 1, urls => 1, state => 'good', detail => undef ) ],    [ 'st-success', 'good (not revoked)', '' ], 'good' );
is_deeply( [ _crl_result( root => 0, dp => 1, urls => 1, state => 'revoked', detail => 'x' ) ],   [ 'st-failed',  'REVOKED', 'x' ], 'revoked' );
is_deeply( [ _crl_result( root => 0, dp => 1, urls => 1, state => 'unknown', detail => 'x' ) ],   [ 'rev-unknown', 'unknown', 'x' ], 'unknown' );
like( $src, qr/my \$is_root = \$is_ca && \$selfsigned && \( !\$HAVE_PK \|\| cert_signed_by\( \$der, \$der \) \) \? 1 : 0;/,
      'a root is a CA certificate whose signature verifies with its own key, not only one with equal names' );
like( $src, qr/\$rcls eq 'rev-detail' && length \$rdetail \? '&ndash; ' : ''/, 'a neutral label and its detail have the same colour: a dash between them' );
SKIP: {
    skip 'Crypt::X509::CRL, Crypt::X509 or CGI not installed', 2
        unless eval { require Crypt::X509::CRL; 1 } && eval { require Crypt::X509; require CGI; require Crypt::OpenSSL::X509; 1 };
    my $w = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$w/$_" for qw(cache crl tmp);
    open my $c, '>', "$w/t.cfg" or die; print $c "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\n"; close $c;
    open my $f, '<', "$FindBin::Bin/data/decode/ca.pem" or die; my $pem = do { local $/; <$f> }; close $f;
    my $h = main::cgi_run( 'POST', [ [ 'p_cert', $pem ], [ 'p_crl', 1 ] ], cfg => "$w/t.cfg", dir => $w );
    skip 'the page did not decode the certificate here', 2 unless $h =~ /Acme Root/ && $h =~ /Revocation \(CRL\)/;
    like( $h, qr{Revocation \(CRL\)</th><td><span class="rev-detail">not applicable</span>}, 'the page: "not applicable" for a root' );
    unlike( $h, qr{Revocation \(CRL\)</th><td><span class="rev-unknown">}, '... no amber "unknown"' );
}

#--- 4. the retirement time of a log ------------------------------------------------------
is( _iso_epoch('2026-06-20T00:00:00Z'),      timegm( 0, 0, 0, 20, 5, 2026 ),   'a UTC time' );
is( _iso_epoch('2026-06-20T01:02:03.456Z'),  timegm( 3, 2, 1, 20, 5, 2026 ),   '... with a fraction of a second' );
is( _iso_epoch($_), undef, 'no time: ' . ( defined $_ ? "'$_'" : 'undef' ) ) for undef, '', '2026-06-20', '2026-13-40T00:00:00Z', '2026-06-20T00:00:00+02:00';
{
    no warnings 'redefine', 'once';
    our ( %CT_LOGS_MEM, $CT_LOGS_LOADED );
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    my %id = map { $_ => ( $_ x 64 ) } qw(a b c d);
    open my $f, '>', "$d/l.tsv" or die;
    print $f join( "\t", $id{a}, 'QUJD', 'usable', 'A', 'Op A' ), "\n", join( "\t", $id{b}, 'QUJD', 'retired', 'B', 'Op B', '2026-06-20T00:00:00Z' ), "\n",
             join( "\t", $id{c}, 'QUJD', 'retired', 'C', 'Op C' ), "\n", join( "\t", $id{d}, 'QUJD', 'usable', 'D', 'Op D', '2026-06-20T00:00:00Z' ), "\n";
    close $f;
    *main::_ct_log_file = sub { "$d/l.tsv" };
    *main::_ref_file_refused = sub { 0 };
    ( $CT_LOGS_LOADED, %CT_LOGS_MEM ) = (0);
    my $l = _ct_logs();
    is( $l->{ $id{b} }{retired}, timegm( 0, 0, 0, 20, 5, 2026 ), 'a retired log: its time' );
    is( $l->{ $id{b} }{operator}, 'Op B', '... and its operator, without the time' );
    is( $l->{ $id{c} }{retired}, undef, 'a list of an older primer: no time' );
    is( $l->{ $id{d} }{retired}, undef, 'a time counts for a retired log only' );
}

#--- 5. statements -------------------------------------------------------------------------
my %doc = ( 'decode_cer.mpl' => $src );
for my $n (qw(README.md Features.md DEVELOPER.md decode_cer.cfg.sample))
{
    open my $f, '<', "$FindBin::Bin/../$n" or next;
    local $/; $doc{$n} = <$f>;
}
my @gone = (
    [ qr/SC-081/,                                                    'the EKU rule is one of the Chrome Root Program, not of ballot SC-081' ],
    [ qr/Chrome (?:Root Program )?rejects (?:it|one)/,               'Chrome acts on the root of the CA, it does not reject the certificate' ],
    [ qr/(?:Microsoft|CA)[ \/]+CA?-?Browser[- ]Forum rule|CA\/Browser-Forum \+\s+Microsoft/, 'EKU nesting is not in the Baseline Requirements' ],
    [ qr/ahead of the 2030/,                                         'the dates of 2030 are superseded' ],
    [ qr/until 2030/,                                                'a 224-bit curve is not allowed until 2030 any more' ],
    [ qr/removed in OpenSSH 9\.8/,                                   'DSA was removed in OpenSSH 10.0' ],
    [ qr/proof that a\s+certificate was logged/,                     'an SCT is a promise, not a proof' ],
    [ qr/RFC 7525/,                                                  'RFC 9325 replaced it' ],
    [ qr/800-131A Rev\. 1/,                                          'Rev. 2 replaced it' ],
    [ qr/Possibly back-doored|unexplained seed/,                     'the advice against P-384 and P-521 contradicts NIST and NSA' ],
    [ qr/development branch has switched/,                           'OpenSSH 10.7 is released' ],
    [ qr/client ID \(RFC 9068\)/,                                    'client_id is registered by RFC 8693' ],
);
for my $g (@gone)
{
    my @in = grep { $doc{$_} =~ $g->[0] } sort keys %doc;
    is( "@in", '', "gone: $g->[1]" );
}
done_testing();
