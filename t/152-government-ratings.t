#!/usr/bin/perl
#
# t/152-government-ratings.t - the government ratings of the online check (BSI,
# NIST, NSA CNSA 2.0, NCSC).
#
# Checked here:
#   - every line of the rule table can be read, and every agency has rules for
#     every kind of value,
#   - the BSI rules against tables 2 to 14 of TR-02102-2, version 2026-01, typed in
#     here a second time with their years,
#   - the NIST rules against the suites of SP 800-52 Rev. 2, the NSA rules against
#     tables I and II of advisory PP-26-4956 and the dates of the CNSA 2.0 FAQ,
#   - the steps of a rule change with the year (acceptable, deprecated, disallowed),
#   - the names of the key-exchange groups from the output of s_client,
#   - the search for the accepted groups, with a server that is only simulated,
#   - four model servers: each agency accepts the one built to its rules,
#   - an agency's result is the worst of all values the server offers, a remark
#     weighs more than a value that is not listed,
#   - a value names the certificates it comes from,
#   - the section of the page and of the PDF report: escaped, complete, and never
#     part of the assessment,
#   - the prompts for the routine check are not part of the package,
#   - the documents in reference-material/ are the ones their README names.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
my $root = "$FindBin::Bin/..";

our ( @GOV_AGENCY, $GOV_RULES, %GOV_PARSED, $GOV_ASOF, $GOV_INTRO, %CAP );
{
    # the tables are plain assignments in the tool: take them as they stand there
    my ($t) = $src =~ /^(\$GOV_ASOF = .*?^GOV\n)/ms or die 'the rule table was not found';
    $t =~ s/^our //mg;
    my ($i) = $src =~ /^(\$GOV_INTRO = .*?;\n)/ms;
    eval "$t$i; 1" or die $@;                        ## no critic
}
main::load_decls( map { "sub $_" } qw(_gov_rules _gov_rate _gov_group_name _tls_group_list _tls_pq_groups _tls_enum_ask _tls_enum_groups _gov_rows gov_rating _gov_where
                                      _gov_words _gov_matrix gov_section row row_text) );
{
    no warnings qw(redefine once);
    *main::openssl_cap = sub { return $CAP{ $_[0] } };
    *main::esc = sub { my $s = shift // ''; my %e = qw(& &amp; < &lt; > &gt; " &quot;); $s =~ s/([&<>"])/$e{$1}/g; return $s };
}
my %ag = map { $_->{id} => $_ } @GOV_AGENCY;
my $rate = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[0] };
my $text = sub { my ( $a, $k, $v, $y ) = @_; return ( _gov_rate( $ag{$a}, $k, $v, $y // 2027 ) )[1] };

#--- 1. the table -----------------------------------------------------------------------------
{
    my @warn; local $SIG{__WARN__} = sub { push @warn, @_ };
    my $r = _gov_rules();
    is_deeply( \@warn, [], 'every rule can be read' );
    my $n = 0; $n += @$_ for map { values %$_ } values %$r;
    is( $n, scalar( grep { /\S/ } split /\n/, $GOV_RULES ), "... and none is lost ($n)" );
    is_deeply( [ sort keys %$r ], [qw(bsi cnsa ncsc nist)], 'rules for the four agencies' );
    for my $a ( sort keys %$r ) { is_deeply( [ sort keys %{ $r->{$a} } ], [qw(csig group hsig key proto suite)], "$a: rules for every kind" ); }
    like( $GOV_ASOF, qr/^20\d\d-\d\d-\d\d$/, 'the rules carry the day they were last compared with the sources' );
    ok( !( grep { $_->{url} !~ m{^https://[\w.]+\.(?:bund\.de|gov|gov\.uk)/} } @GOV_AGENCY ), 'every source is a page of the agency' );
    %GOV_PARSED = ();
    local $GOV_RULES = "bsi | proto | TLSv1.3 | excellent | x\n";
    _gov_rules();
    like( "@warn", qr/rule not understood: bsi/, 'a rule with a mistake is named in the error log' );
    %GOV_PARSED = ();
}

#--- 2. TR-02102-2, version 2026-01 ---------------------------------------------------------------
# value => last year of the recommendation; 2032 stands for "2032+"
my %bsi = (
    proto => { 'TLSv1.3' => 2032, 'TLSv1.2' => 2031 },                                                    # table 2
    suite => {                                                                                            # tables 3, 4, 13
        ( map { $_ => 2031 } qw(ECDHE-ECDSA-AES128-SHA256 ECDHE-ECDSA-AES256-SHA384 ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384
            ECDHE-ECDSA-AES128-CCM ECDHE-ECDSA-AES256-CCM ECDHE-RSA-AES128-SHA256 ECDHE-RSA-AES256-SHA384 ECDHE-RSA-AES128-GCM-SHA256
            ECDHE-RSA-AES256-GCM-SHA384) ),
        ( map { $_ => 2029 } qw(DHE-DSS-AES128-SHA256 DHE-DSS-AES256-SHA256 DHE-DSS-AES128-GCM-SHA256 DHE-DSS-AES256-GCM-SHA384
            DHE-RSA-AES128-SHA256 DHE-RSA-AES256-SHA256 DHE-RSA-AES128-GCM-SHA256 DHE-RSA-AES256-GCM-SHA384 DHE-RSA-AES128-CCM DHE-RSA-AES256-CCM) ),
        ( map { $_ => 2026 } qw(ECDH-ECDSA-AES128-SHA256 ECDH-ECDSA-AES256-SHA384 ECDH-RSA-AES128-GCM-SHA256 ECDH-RSA-AES256-GCM-SHA384
            DH-DSS-AES128-SHA256 DH-RSA-AES256-GCM-SHA384) ),
        ( map { $_ => 2032 } qw(TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_AES_128_CCM_SHA256) ) },
    group => { map { $_ => 2031 } qw(secp256r1 secp384r1 secp521r1 brainpoolP256r1 brainpoolP384r1 brainpoolP512r1 ffdhe3072 ffdhe4096) },   # table 10
    csig  => { ( map { $_ => 2025 } qw(RSA-PKCS1-SHA-256 RSA-PKCS1-SHA-384 RSA-PKCS1-SHA-512) ),            # table 12
               ( map { $_ => 2032 } qw(RSA-PSS-SHA-256 RSA-PSS-SHA-384 RSA-PSS-SHA-512 ECDSA-SHA-256 ECDSA-SHA-384 ECDSA-SHA-512) ) },
    # table 11
    hsig  => { map { $_ => 2032 } qw(rsa_pss_rsae_sha256 rsa_pss_rsae_sha384 rsa_pss_rsae_sha512 rsa_pss_pss_sha256 rsa_pss_pss_sha384
                rsa_pss_pss_sha512 ecdsa_secp256r1_sha256 ecdsa_secp384r1_sha384 ecdsa_secp521r1_sha512 ecdsa_brainpoolp256r1tls13_sha256) },
    key   => { 'RSA-3000' => 2032, 'RSA-4096' => 2032, 'EC-secp256r1' => 2032, 'EC-secp384r1' => 2032, 'EC-brainpoolP512r1' => 2032, 'DSA-3000' => 2029 },   # table 14
);
for my $k ( sort keys %bsi )
{
    my ( @in, @after );
    for my $v ( sort keys %{ $bsi{$k} } )
    {
        my $y = $bsi{$k}{$v};
        push @in, $v if $rate->( 'bsi', $k, $v, $y ) !~ /^(?:ok|warn)$/;
        next if $y == 2032;
        push @after, $v if $rate->( 'bsi', $k, $v, $y + 1 ) ne 'bad' || $text->( 'bsi', $k, $v, $y + 1 ) !~ /recommended only until the end of $y/;
        push @in, "$v (text)" if $text->( 'bsi', $k, $v, $y ) !~ /until the end of $y/;
    }
    is_deeply( \@in, [], "BSI, $k: " . keys( %{ $bsi{$k} } ) . ' values of the tables are recommended to the end of their year' );
    is_deeply( \@after, [], "BSI, $k: ... and not after it" );
}
is( $rate->( 'bsi', 'proto', $_ ), 'bad', "BSI: $_ is not recommended" ) for qw(TLSv1.1 TLSv1.0 SSLv3);
is( $rate->( 'bsi', 'key', $_->[0] ), $_->[1], "BSI, key $_->[0]: $_->[1]" ) for [ 'RSA-2048', 'bad' ], [ 'RSA-2999', 'bad' ], [ 'RSA-3000', 'ok' ], [ 'DSA-2048', 'bad' ];
is( $rate->( 'bsi', 'group', $_ ), 'pq', "BSI: $_ is usable" ) for qw(SecP256r1MLKEM768 SecP384r1MLKEM1024 X25519MLKEM768);
is( $rate->( 'bsi', 'group', 'MLKEM768' ), 'none', 'BSI: ML-KEM alone is not listed, it is recommended only as a hybrid' );
is( $rate->( 'bsi', 'group', 'X25519' ), 'none', 'BSI: X25519 alone is not in the tables' );
is( $rate->( 'bsi', 'suite', $_ ), 'bad', "BSI, suite $_: fails" ) for qw(ECDHE-RSA-AES128-SHA DES-CBC3-SHA ECDHE-RSA-RC4-SHA NULL-SHA256 ADH-AES128-GCM-SHA256);
is( $rate->( 'bsi', 'suite', $_ ), 'none', "BSI, suite $_: not listed" ) for qw(ECDHE-RSA-CHACHA20-POLY1305 TLS_CHACHA20_POLY1305_SHA256 AES128-GCM-SHA256);
is( $rate->( 'bsi', 'suite', 'PSK-AES128-GCM-SHA256' ), 'bad', 'BSI: a pre-shared key alone is not recommended (3.3.1.3)' );
like( $text->( 'bsi', 'suite', 'ECDHE-RSA-AES128-SHA256' ), qr/Encrypt-then-MAC/, 'BSI: a CBC suite only with Encrypt-then-MAC' );

#--- 2a. SP 800-52 Rev. 2 ---------------------------------------------------------------------------
{
    # 3.3.1.1.1 to 3.3.1.1.5, 3.3.1.2 and appendix C, by their OpenSSL names
    my @gcm = ( ( map { ( "ECDHE-ECDSA-$_", "DHE-RSA-$_" ) } qw(AES128-GCM-SHA256 AES256-GCM-SHA384 AES128-CCM AES256-CCM AES128-CCM8 AES256-CCM8) ),
                ( map { ( "ECDHE-RSA-$_", "DHE-DSS-$_", "DH-DSS-$_", "DH-RSA-$_", "ECDH-ECDSA-$_", "ECDH-RSA-$_" ) } qw(AES128-GCM-SHA256 AES256-GCM-SHA384) ),
                qw(TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_AES_128_CCM_SHA256 TLS_AES_128_CCM_8_SHA256) );
    my @cbc = ( ( map { ( "${_}-AES128-SHA256", "${_}-AES256-SHA384" ) } qw(ECDHE-ECDSA ECDHE-RSA ECDH-ECDSA ECDH-RSA) ),
                ( map { ( "${_}-AES128-SHA256", "${_}-AES256-SHA256" ) } qw(DHE-RSA DHE-DSS DH-DSS DH-RSA) ) );
    my @sha = map { ( "${_}-AES128-SHA", "${_}-AES256-SHA" ) } qw(ECDHE-ECDSA ECDHE-RSA DHE-RSA DHE-DSS DH-DSS DH-RSA ECDH-ECDSA ECDH-RSA);
    my @psk = qw(DHE-PSK-AES128-GCM-SHA256 DHE-PSK-AES256-GCM-SHA384 ECDHE-PSK-AES128-CBC-SHA256 ECDHE-PSK-AES256-CBC-SHA384 DHE-PSK-AES128-CCM
                 DHE-PSK-AES256-CCM DHE-PSK-AES128-CCM8 DHE-PSK-AES256-CCM8 DHE-PSK-AES128-CBC-SHA256 DHE-PSK-AES256-CBC-SHA384 PSK-AES128-GCM-SHA256
                 PSK-AES256-GCM-SHA384 PSK-AES128-CCM PSK-AES256-CCM PSK-AES128-CCM8 PSK-AES256-CCM8 PSK-AES128-CBC-SHA256 PSK-AES256-CBC-SHA384
                 ECDHE-PSK-AES128-CBC-SHA ECDHE-PSK-AES256-CBC-SHA DHE-PSK-AES128-CBC-SHA DHE-PSK-AES256-CBC-SHA PSK-AES128-CBC-SHA PSK-AES256-CBC-SHA);
    my $not = sub { my $want = shift; return [ grep { $rate->( 'nist', 'suite', $_, 2027 ) ne $want } @_ ] };
    is_deeply( $not->( 'ok', @gcm ),   [], 'NIST: ' . @gcm . ' suites with GCM or CCM of SP 800-52 are OK' );
    is_deeply( $not->( 'warn', @cbc ), [], '... ' . @cbc . ' with CBC and SHA-2 only with Encrypt-then-MAC (3.4.2, 7)' );
    is_deeply( [ grep { $text->( 'nist', 'suite', $_, 2027 ) !~ /Encrypt-then-MAC/ } @cbc ], [], '... and the text says so' );
    is_deeply( $not->( 'warn', @sha ), [], '... ' . @sha . ' with HMAC-SHA-1 are deprecated' );
    is_deeply( $not->( 'warn', @psk ), [], '... ' . @psk . ' with a pre-shared key are for closed environments' );
    is_deeply( $not->( 'bad', qw(TLS_CHACHA20_POLY1305_SHA256 ECDHE-RSA-CHACHA20-POLY1305 DHE-RSA-CAMELLIA256-SHA ECDHE-ECDSA-ARIA128-GCM-SHA256 AES128-GCM-SHA256
        AES256-SHA DES-CBC3-SHA ECDHE-RSA-RC4-SHA NULL-SHA256 RSA-PSK-AES128-GCM-SHA256 ECDHE-PSK-AES128-GCM-SHA256) ), [], '... any other suite shall not be used' );
    is( $rate->( 'nist', 'proto', $_->[0] ), $_->[1], "NIST, $_->[0]: $_->[1]" ) for [ 'TLSv1.3', 'ok' ], [ 'TLSv1.2', 'ok' ], [ 'TLSv1.1', 'bad' ], [ 'TLSv1.0', 'bad' ], [ 'SSLv3', 'bad' ];
    my %f = ( protos => ['TLSv1.2'], suites => ['ECDHE-RSA-AES128-GCM-SHA256'], keys => ['RSA-2048'], csigs => ['RSA-PKCS1-SHA-256'], hsig => '', year => 2027 );
    my $n = sub { return ( grep { $_->{agency}{id} eq 'nist' } gov_rating( { %f, @_ } ) )[0] };
    my $r = $n->( refused => [ 'TLSv1.3', 'TLSv1.0' ] );
    is( $r->{level}, 'bad', 'NIST: a server that refuses TLS 1.3 fails (3.1)' );
    is_deeply( $r->{rows}[0][1][0], [ 'bad', ['TLSv1.3'], 'not offered, required since 2024-01-01' ], '... and the row says why' );
    is( $n->( refused => ['TLSv1.0'] )->{level}, 'ok', '... TLS 1.3 that could not be tested is not held against it' );
    is( ( grep { $_->{agency}{id} eq 'bsi' } gov_rating( { %f, refused => ['TLSv1.3'] } ) )[0]{rows}[0][1][0][0], 'ok', '... and the BSI does not require it' );
}

#--- 2b. CNSA 2.0 and 1.0: advisory PP-26-4956, tables I and II ------------------------------------------
is( $rate->( 'cnsa', $_->[0], $_->[1] ), $_->[2], "NSA, $_->[1]: $_->[2]" )
    for [ 'proto', 'TLSv1.3', 'ok' ], [ 'proto', 'TLSv1.2', 'warn' ], [ 'proto', 'TLSv1.1', 'bad' ], [ 'suite', 'TLS_AES_256_GCM_SHA384', 'ok' ], [ 'suite', 'TLS_AES_128_GCM_SHA256', 'bad' ],
        # the four suites of RFC 9151
        ( map { [ 'suite', $_, 'warn' ] } qw(ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 DHE-RSA-AES256-GCM-SHA384 AES256-GCM-SHA384) ),
        [ 'suite', 'ECDHE-RSA-AES256-SHA384', 'bad' ], [ 'group', 'ffdhe3072', 'warn' ], [ 'group', 'ffdhe2048', 'bad' ], [ 'group', 'secp521r1', 'warn' ], [ 'group', 'secp256r1', 'bad' ],
        [ 'key', 'ML-DSA-87', 'pq' ], [ 'key', 'ML-DSA-65', 'bad' ], [ 'key', 'RSA-3072', 'warn' ], [ 'key', 'RSA-2048', 'bad' ], [ 'key', 'EC-secp384r1', 'warn' ], [ 'key', 'EC-secp256r1', 'bad' ],
        [ 'csig', 'RSA-PKCS1-SHA-384', 'warn' ], [ 'csig', 'RSA-PKCS1-SHA-256', 'bad' ], [ 'hsig', 'rsa_pkcs1_sha384', 'warn' ], [ 'hsig', 'ecdsa_secp256r1_sha256', 'bad' ];
# CNSA 2.0 FAQ, version 2.2, page 17: CNSA 2.0 is mandated by December 31, 2031
is( join( ' ', map { $rate->( 'cnsa', $_->[0], $_->[1], 2031 ) . '/' . $rate->( 'cnsa', $_->[0], $_->[1], 2032 ) } [ 'proto', 'TLSv1.2' ], [ 'group', 'secp384r1' ],
        [ 'suite', 'ECDHE-RSA-AES256-GCM-SHA384' ], [ 'key', 'RSA-3072' ], [ 'csig', 'ECDSA-SHA-384' ], [ 'hsig', 'rsa_pss_rsae_sha384' ] ),
    join( ' ', ('warn/bad') x 6 ), 'NSA: CNSA 1.0 ends with 2031' );
is( $rate->( 'cnsa', 'group', 'MLKEM1024', 2032 ) . $rate->( 'cnsa', 'key', 'ML-DSA-87', 2032 ) . $rate->( 'cnsa', 'suite', 'TLS_AES_256_GCM_SHA384', 2032 ), 'pqpqok', '... CNSA 2.0 does not' );
like( $text->( 'cnsa', 'key', 'RSA-2048' ), qr/legacy support/, 'NSA: 2048 bits only for legacy support' );
like( $text->( 'cnsa', 'group', 'secp521r1' ), qr/CNSA 1\.0 lists P-384/, 'NSA: table II names P-384 only' );
# RFC 9151, sections 5.2 and 5.3: RSA and DH with 3072 or 4096 bits, no other size
for my $v ( [ 'key', 'RSA-3072', 0 ], [ 'key', 'RSA-4096', 0 ], [ 'key', 'RSA-8192', 1 ], [ 'group', 'ffdhe3072', 0 ], [ 'group', 'ffdhe4096', 0 ], [ 'group', 'ffdhe8192', 1 ] )
{
    is( $rate->( 'cnsa', @$v[ 0, 1 ] ) . ( $text->( 'cnsa', @$v[ 0, 1 ] ) =~ /RFC 9151 names 3072 and 4096 bits/ ? 1 : 0 ), "warn$v->[2]", "NSA, $v->[1]: interim" . ( $v->[2] ? ', with a remark on the size' : '' ) );
}

#--- 3. steps with the years ------------------------------------------------------------------------
my $steps = sub { my ( $a, $k, $v ) = @_; return join ' ', map { $rate->( $a, $k, $v, $_ ) } 2027, 2028, 2029, 2032, 2033 };
is( $steps->( 'nist', 'key', 'EC-secp256r1' ), 'warn bad bad bad bad', 'NIST, P-256: deprecated, disallowed after 2027' );
is( $steps->( 'nist', 'group', 'secp384r1' ),  'ok ok warn warn bad',  'NIST, P-384: acceptable through 2028, deprecated, disallowed from 2033' );
is( $steps->( 'nist', 'key', 'RSA-2048' ),     'ok ok warn warn bad',  'NIST, RSA 2048: the same dates' );
is( $rate->( 'nist', 'key', 'RSA-1024' ), 'bad', 'NIST: RSA below 2048 bits is disallowed' );
is( $steps->( 'nist', 'key', 'ML-DSA-44' ),    'pq pq pq pq pq',       'NIST, ML-DSA: no end date' );
is( $rate->( 'cnsa', 'group', $_->[0] ), $_->[1], "CNSA 2.0, $_->[0]: $_->[1]" ) for [ 'MLKEM1024', 'pq' ], [ 'SecP384r1MLKEM1024', 'pq' ], [ 'X25519MLKEM768', 'bad' ], [ 'secp384r1', 'warn' ];
is( $rate->( 'ncsc', 'group', $_->[0] ), $_->[1], "NCSC, $_->[0]: $_->[1]" ) for [ 'X25519MLKEM768', 'pq' ], [ 'MLKEM768', 'pq' ], [ 'secp256r1', 'ok' ], [ 'secp384r1', 'ok' ], [ 'X25519', 'none' ];
# X25519 is accepted by NIST in a hybrid only
is( $rate->( 'nist', 'group', $_->[0] ), $_->[1], "NIST, $_->[0]: $_->[1]" ) for [ 'X25519MLKEM768', 'pq' ], [ 'X25519', 'bad' ], [ 'X448', 'bad' ];

#--- 4. groups ------------------------------------------------------------------------------------------
is( _gov_group_name( $_->[0] ), $_->[1], "s_client: $_->[0]" )
    for [ 'X25519MLKEM768', 'X25519MLKEM768' ], [ 'X25519, 253 bits', 'X25519' ], [ 'ECDH, prime256v1, 256 bits', 'secp256r1' ], [ 'ECDH, P-384, 384 bits', 'secp384r1' ],
        [ 'ECDH, brainpoolP256r1, 256 bits', 'brainpoolP256r1' ], [ 'DH, 3072 bits', 'ffdhe3072' ], [ 'brainpoolP384r1tls13', 'brainpoolP384r1' ];
{
    %CAP = ( pq => 0, major => 3, version => '3.0.13' );
    is( join( ' ', _tls_group_list() ), 'X25519 secp256r1 secp384r1 secp521r1 X448 ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192', 'OpenSSL 3.0 offers the classical groups' );
    %CAP = ( pq => 0, major => 1, version => '1.1.1w' );
    is( join( ' ', _tls_group_list() ), 'X25519 secp256r1 secp384r1 secp521r1 X448', '... 1.1.1 the curves' );
    %CAP = ( pq => 0, major => 1, version => '1.0.2u' );
    is( scalar( my @none = _tls_group_list() ), 0, '... 1.0.2 has no TLS 1.3' );
    no warnings qw(redefine once);
    *main::_openssl_probe_cached = sub { return 'secp256r1:secp384r1:x25519:ffdhe3072:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024' };
    %CAP = ( pq => 1, major => 3, version => '3.5.10' );
    my @l = _tls_group_list();
    is( join( ' ', @l[ 0 .. 2 ] ), 'X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024', '... 3.5 the hybrids first' );
    ok( !( grep { $_ eq 'ffdhe2048' } @l ), '... and only what it lists itself' );

    # a server that accepts three groups, in its own order of preference
    our ( $HAVE_OPENSSL, $budget, @asked ) = ( 1, 99 );
    *main::_req_over_budget = sub { return $budget-- <= 0 };
    *main::_tls_enum_vet    = sub { return { host => 'x' } };
    my %prints = ( secp384r1 => 'ECDH, secp384r1, 384 bits', X25519MLKEM768 => 'X25519MLKEM768', X25519 => 'X25519, 253 bits' );
    *main::_tls_enum_probe  = sub {
        my ( undef, undef, $args ) = @_;
        push @asked, $args->[2];
        for my $g (qw(secp384r1 X25519MLKEM768 X25519)) { return ( { tls_cipher => 'TLS_AES_256_GCM_SHA384', tls_group => $prints{$g} } ) if ":$args->[2]:" =~ /:\Q$g\E:/; }
        return ( {}, 'error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure', 1, 0 );
    };
    my ( $g, $part ) = _tls_enum_groups( 'x', 443, '', 0, 5, 0 );
    is_deeply( [ $g, $part ], [ [qw(secp384r1 X25519MLKEM768 X25519)], '' ], 'the three groups of a server are found' );
    is( scalar @asked, 4, '... with one connection each and one that ends the search' );
    $budget = 2;
    ( $g, $part ) = _tls_enum_groups( 'x', 443, '', 0, 5, 0 );
    is_deeply( [ scalar @$g, $part ], [ 2, 'budget' ], 'the time budget ends the search, and the caller is told' );
}

#--- 5. model servers --------------------------------------------------------------------------------------
my %s = (
    bsi  => { protos => ['TLSv1.3'], groups => [qw(SecP384r1MLKEM1024 secp384r1)], suites => [qw(TLS_AES_256_GCM_SHA384 TLS_AES_128_GCM_SHA256)],
              keys => ['EC-secp384r1'], csigs => ['RSA-PSS-SHA-384'], hsig => 'ecdsa_secp384r1_sha384' },
    cnsa => { protos => ['TLSv1.3'], groups => ['MLKEM1024'], suites => ['TLS_AES_256_GCM_SHA384'], keys => ['ML-DSA-87'], csigs => ['ML-DSA-87'], hsig => 'mldsa87' },
    ncsc => { protos => [qw(TLSv1.3 TLSv1.2)], groups => [qw(X25519MLKEM768 secp256r1)], suites => [qw(TLS_AES_128_GCM_SHA256 ECDHE-RSA-AES128-GCM-SHA256)],
              keys => ['RSA-2048'], csigs => ['RSA-PKCS1-SHA-256'], hsig => 'rsa_pss_rsae_sha256' },
    old  => { protos => [qw(TLSv1.2 TLSv1.0)], suites => [qw(AES128-SHA DES-CBC3-SHA)], keys => ['RSA-1024'], csigs => ['RSA-PKCS1-SHA-1'], hsig => '' },
);
$_->{year} = 2027 for values %s;
my $model = sub { return { map { $_->{agency}{id} => $_ } gov_rating( $s{ $_[0] } ) } };
my $bad = sub { return join ' ', map { "$_->{agency}{id}=$_->{level}" } gov_rating( $s{ $_[0] } ) };
is( $model->('bsi')->{bsi}{level},   'ok', 'a server built to TR-02102-2 meets the BSI' );
is( $model->('bsi')->{nist}{level},  'ok', '... and NIST' );
is( $model->('cnsa')->{cnsa}{level}, 'ok', 'a server built to CNSA 2.0 meets the NSA' );
is( $model->('ncsc')->{ncsc}{level}, 'ok', 'a server built to the NCSC profiles meets the NCSC' );
is( $bad->('old'), 'bsi=bad nist=bad cnsa=bad ncsc=bad', 'an old server meets none' );
is( $model->('ncsc')->{bsi}{level}, 'bad', 'the worst value counts: RSA with 2048 bits is below the limit of the BSI' );
is( $model->('bsi')->{bsi}{pq}, 1, 'quantum-safe key exchange: yes' );
is( $model->('ncsc')->{cnsa}{pq}, 0, '... no for the NSA, which asks for ML-KEM-1024' );
is( $model->('old')->{ncsc}{pq_text}, 'no - the server does not offer TLS 1.3', '... no without TLS 1.3' );
{
    local $s{x} = { %{ $s{ncsc} }, groups => ['secp256r1'], no_pq => 1 };
    my $m = $model->('x')->{ncsc};
    is( $m->{pq}, undef, 'an OpenSSL without ML-KEM cannot tell' );
    like( $m->{pq_text}, qr/^not tested - this OpenSSL has no ML-KEM/, '... and the page says so instead of "no"' );
}

{
    # the kinds of a key agree in the handshake, too: 256-bit curves get the remark of the BSI
    is( $rate->( 'bsi', 'hsig', $_ ), 'warn', "BSI, $_ in the handshake: the advice on 256-bit curves" ) for qw(ecdsa_secp256r1_sha256 ecdsa_brainpoolp256r1tls13_sha256);
    is( $rate->( 'bsi', 'hsig', $_ ), 'ok', "... $_: no remark" ) for qw(ecdsa_secp384r1_sha384 ecdsa_secp521r1_sha512 ecdsa_brainpoolp384r1tls13_sha384);
    is( $text->( 'bsi', 'hsig', 'ecdsa_secp256r1_sha256' ), $text->( 'bsi', 'key', 'EC-secp256r1' ), '... in the words used for the key' );
}
{
    # the level and the words of the whole: a remark weighs more than a value that is not listed, in any order
    my @v = ( 'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_GCM_SHA256' );           # BSI: not listed, fine
    my %b = ( %{ $s{bsi} }, suites => \@v );
    my $of = sub { return ( grep { $_->{agency}{id} eq 'bsi' } gov_rating( { %b, @_ } ) )[0]{level} };
    is( $of->(), 'none', 'a value that is not listed and no remark' );
    is( $of->( groups => $_ ), 'warn', "... with a remark (@$_)" ) for [qw(secp256r1 X25519)], [qw(X25519 secp256r1)];
    is( $of->( keys => ['RSA-1024'] ), 'bad', '... with a failure' );
    is( _gov_words('warn'), 'meets the recommendation with remarks', 'the words for a remark' );
    is( _gov_words('none'), 'meets the recommendation, but not every value is listed', '... and for a value that is not listed' );
}
{
    # where a value comes from
    my %f = ( %{ $s{bsi} }, csigs => [ 'RSA-PSS-SHA-384', 'RSA-PKCS1-SHA-256' ], of => { csig => { 'RSA-PKCS1-SHA-256' => '#4 cross-certificate', 'RSA-PSS-SHA-384' => '#1, #2' } } );
    my @m = gov_rating( \%f );
    my ($row) = map { @{ $_->[1] } } grep { $_->[0] eq 'Signatures of the certificates' } @{ $m[0]{rows} };
    is_deeply( $row->[1], ['RSA-PKCS1-SHA-256 (#4 cross-certificate)'], 'a value names the certificate behind it' );
    is( _gov_where( \@m ), '#1, #2, ... are the certificates of the server with these numbers. A browser that has the root itself ignores a cross-certificate.', '... and the page explains the number' );
    like( gov_section( \@m, '' ), qr/Every value with its reason, the dates and the source\. #1, #2, \.\.\. are the certificates/, '... in the section' );
    is( _gov_where( [ gov_rating( $s{bsi} ) ] ), '', '... no sentence without numbers (SSH)' );
}
{
    # a search for the groups that was cut short proves no "no"
    my $pq = sub { my ($r) = gov_rating( { %{ $s{ncsc} }, @_ } ); return ( defined $r->{pq} ? $r->{pq} : '-' ) . " $r->{pq_text}" };
    is( $pq->( groups => ['secp256r1'] ), '0 no', 'quantum-safe key exchange: the whole list without a hybrid' );
    is( $pq->( groups => ['secp256r1'], groups_partial => 1 ), '- not found, but the list of the groups is incomplete', '... a list that ends early' );
    is( $pq->( groups => [ 'secp256r1', 'SecP256r1MLKEM768' ], groups_partial => 1 ), '1 yes', '... which has one' );
    is( $pq->( groups => undef, protos => ['TLSv1.2'], untested => ['TLSv1.3'] ), '- not tested', '... and TLS 1.3 without an answer' );
}

#--- 6. page and PDF -------------------------------------------------------------------------------------------
{
    my $h = gov_section( [ gov_rating( { %{ $s{ncsc} }, suites => ['<b>"x"'] } ) ], 'not tested: <i>SSLv3</i>' );
    like( $h, qr/<h2 class="tool-section-title">Government ratings<\/h2>/, 'the section' );
    like( $h, qr/\Q$_->{name}\E/, "... names $_->{id}" ) for @GOV_AGENCY;
    like( $h, qr/Rules as of \Q$GOV_ASOF\E/, '... and the day of the rules' );
    unlike( $h, qr/<b>|<i>/, '... a value from the server is escaped' );
    like( $h, qr/&#9888; Not tested: &lt;i&gt;SSLv3/, '... what could not be tested is said' );
    # the matrix: a column for each agency, a row for each kind, the worst level of each cell
    my %f = ( protos => [qw(TLSv1.3 TLSv1.2)], groups => [qw(X25519MLKEM768 X25519 secp256r1 secp384r1)], keys => ['RSA-2048'], csigs => ['RSA-PKCS1-SHA-256'], hsig => '',
              suites => [qw(TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 ECDHE-RSA-CHACHA20-POLY1305 ECDHE-RSA-AES128-SHA256)], year => 2027 );
    my @mx = _gov_matrix( [ gov_rating( \%f ) ] );
    is( join( '|', map { $_->[0] } @mx ), 'Protocol versions|Key exchange (TLS 1.3)|Cipher suites|Keys of the certificates|Signatures of the certificates', 'matrix: a row for each kind that has values' );
    is( scalar( grep { @{ $_->[1] } != @GOV_AGENCY } @mx ), 0, '... with a cell for each agency' );
    my $cell = sub { my $c = $mx[ $_[0] ][1][ $_[1] ]; return "$c->{level}: " . join( ', ', map { $_->[1] } @{ $c->{parts} } ) . ' (' . join( ' ', @{ $c->{names} } ) . " +$c->{more})" };
    is( $cell->( 0, 0 ), 'ok: OK ( +0)', '... all values fine: OK' );
    is( $cell->( 1, 0 ), 'warn: 1 of 4: remark, 1 of 4 not listed (secp256r1 +0)', '... a remark and a value that is not listed are kept apart' );
    is( $cell->( 2, 2 ), 'bad: 4 of 5 fail (TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 +2)', '... two names and the number of the others' );
    is( $cell->( 3, 0 ), 'bad: fails (RSA-2048 +0)', '... one value: no count' );
    is( ( _gov_matrix( [ gov_rating( $s{cnsa} ) ] ) )[3][1][2]{parts}[0][1], 'quantum-safe', '... a quantum-safe value says so' );
    $h = gov_section( [ gov_rating( \%f ) ], '' );
    my %both; $both{"$1 $2"}++ while $h =~ /<td class="(gov-\w+)"><div class="(tier-\w+)">/g;
    is( join( ', ', sort keys %both ), 'gov-bad tier-weak, gov-none tier-none, gov-ok tier-good, gov-warn tier-legacy', 'page: the background of a cell has the color of its first line, gray for "not listed"' );
    is( scalar( () = $h =~ /<th scope="col">/g ), scalar(@GOV_AGENCY), 'page: the matrix has a column for each agency' );
    is( scalar( () = $h =~ /<details class="gov-detail"/g ), scalar(@GOV_AGENCY), '... and a folded box for each of them' );
    unlike( $h, qr/<details[^>]*\bopen\b/, '... all of them closed' );
    is( scalar( () = $h =~ /<$_\b/g ), scalar( () = $h =~ m{</$_>}g ), "... every <$_> is closed" ) for qw(details div table tr td th span);
    # one option of the form decides, for the page and for the PDF report
    my ($on) = $src =~ /(my \$want_enum = .*?\$page \.= \$gov_html;\n)/s;
    like( $on, qr/\$want_gov\s+= \$query->param\('p_govrate'\) \? 1 : 0;/, 'online check: the option of the form asks for the ratings' );
    is( scalar( () = $on =~ /_gov_run\(/g ), 1, '... they are made at one place' );
    like( $on, qr/if \(\$want_gov\)\s*\{\s*my \( \$model, \$remark \) = _gov_run\(/, '... only when the option is set' );
    unlike( $on, qr/p_pdfreport/, '... a PDF report alone does not ask for them' );
    like( $on, qr/\$PDF_GOV_REMARK = "the protocol and cipher test could not run \(\$eerr\)" if \$want_gov;/, '... and the report says so when they could not be made' );
    like( $src, qr/'Not rated: ' \. \$rem/, '... in its section' );
    my ($run) = $src =~ /^(sub _gov_run\b.*?^\})/ms;
    unlike( $run, qr/REQ_LEAF_VERDICTS/, 'the rating does not touch the assessment of the certificate' );
    like( $src, qr/^sub _pdf_gov\b.*?\$head->\('Government ratings'\)/ms, 'the PDF report has the section' );
    like( $src, qr/gov\s+=> \( \@PDF_GOV_ROWS \? \[ \@PDF_GOV_ROWS \] : undef \)/, '... filled from the same model' );
    my ($rep) = $src =~ /^(sub report_pdf\b.*?^\})/ms;
    cmp_ok( index( $rep, '_pdf_gov( $K, $band, $ctx, $GOV_INTRO )' ), '>', index( $rep, "\$band->('Key / request match')" ), '... behind the sections on the certificate' );
    my ($reset) = $src =~ /^(sub _pdf_rows_reset\b.*?^\})/ms;
    like( $reset, qr/\@PDF_GOV_ROWS = \(\)/, '... and emptied for every request' );
}

#--- 7. the routine check stays in the source repository ------------------------------------------------------------
{
    open my $m, '<', "$root/MANIFEST" or die "MANIFEST: $!";
    my @l = grep { /government-ratings\.md/ } <$m>;
    is_deeply( \@l, [], 'check-government-ratings.md is not in MANIFEST' );
}

#--- 8. the reference documents are the ones their README names -----------------------------------------------------------
{
    require Digest::SHA;
    open my $fh, '<', "$root/reference-material/README.md" or die "reference-material/README.md: $!";
    my $md = do { local $/; <$fh> };
    my %want = $md =~ /^\| `([^`]+\.(?:pdf|json|txt))` \|.*?\| `([0-9a-f]{64})` \|$/mg;
    is( join( ' ', sort keys %want ), join( ' ', sort map { s{.*/}{}r } grep { !/README/ } glob("$root/reference-material/*") ), 'reference-material: the README names every file' );
    ok( -s "$root/reference-material/$_", "... the README as $_" ) for qw(README.html README);
    is( Digest::SHA->new(256)->addfile( "$root/reference-material/$_", 'b' )->hexdigest, $want{$_}, "... $_ is unchanged" ) for sort keys %want;
    open my $c, '<', "$root/COPYING.md" or die "COPYING.md: $!";
    my $cp = do { local $/; <$c> };
    like( $cp, qr{reference-material/\Q$_\E}, "... COPYING.md has the terms of $_" ) for sort keys %want;
    like( $cp, qr/^### BSI TR-02102-$_$/m, "... and those of BSI TR-02102-$_, which is only linked" ) for 2, 4;
}
done_testing();
