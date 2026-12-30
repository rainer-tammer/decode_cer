#
# t/40-sclient-trace.t - _parse_sclient_trace() extracts the groups and
# signature algorithms the client advertised in its ClientHello from
# `s_client -trace` output. Scoped to the first ClientHello so a server
# CertificateRequest's own signature_algorithms (mutual TLS) is not picked up.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::exec_decls() );

main::load_decls('sub _parse_sclient_trace');

# Trimmed but faithful openssl -trace fixture: a ClientHello carrying both
# extensions, then a ServerHello, then a CertificateRequest that ALSO lists
# signature_algorithms (must be ignored - it is not the client's).
my $trace = <<'OUT';
Sent Record
Handshake:
    ClientHello, Length=284
      client_version=0x303 (TLS 1.2)
      extensions, length = 211
        extension_type=supported_groups(10), length=8
          ecdh_x25519 (29)
          ecdh_secp256r1 (23)
          ecdh_secp384r1 (24)
        extension_type=signature_algorithms(13), length=20
          ecdsa_secp256r1_sha256 (0x0403)
          rsa_pss_rsae_sha256 (0x0804)
          rsa_pkcs1_sha256 (0x0401)
        extension_type=key_share(51), length=38
            NamedGroup: ecdh_x25519 (29)
Received Record
Handshake:
    ServerHello, Length=118
      extensions, length = 46
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
    CertificateRequest, Length=50
        extension_type=signature_algorithms(13), length=4
          ed25519 (0x0807)
OUT

my $r = _parse_sclient_trace($trace);
is_deeply( $r->{groups_offered},
           [qw/ecdh_x25519 ecdh_secp256r1 ecdh_secp384r1/],
           'supported_groups offered parsed in order' );
is_deeply( $r->{sigalgs_offered},
           [qw/ecdsa_secp256r1_sha256 rsa_pss_rsae_sha256 rsa_pkcs1_sha256/],
           'signature_algorithms offered parsed from the ClientHello only' );
ok( !grep( { $_ eq 'ed25519' } @{ $r->{sigalgs_offered} } ),
    'CertificateRequest sigalgs (mutual TLS) are not mistaken for the client list' );

# No trace / plain s_client output -> empty hash, no spurious keys.
is_deeply( _parse_sclient_trace("CONNECTED(3)\nSSL-Session:\n  Cipher : X\n"),
           {}, 'non-trace output yields nothing' );
is_deeply( _parse_sclient_trace(''),    {}, 'empty input -> empty hash' );
is_deeply( _parse_sclient_trace(undef), {}, 'undef input -> empty hash' );

# A ClientHello with only one of the two extensions.
my $only_groups = <<'OUT';
    ClientHello, Length=100
        extension_type=supported_groups(10), length=4
          ecdh_x25519 (29)
          ffdhe2048 (256)
    ServerHello, Length=50
OUT
my $g = _parse_sclient_trace($only_groups);
is_deeply( $g->{groups_offered}, [qw/ecdh_x25519 ffdhe2048/], 'groups-only parsed' );
ok( !exists $g->{sigalgs_offered}, 'absent sigalgs extension -> key not set' );

# real openssl prints some groups with a middle alias: "secp256r1 (P-256) (23)".
# The aliased entries must NOT be dropped from the offered list.
my $aliased = <<'OUT';
    ClientHello, Length=100
        extension_type=supported_groups(10), length=18
          X25519MLKEM768 (4588)
          ecdh_x25519 (29)
          secp256r1 (P-256) (23)
          secp384r1 (P-384) (24)
          ffdhe2048 (256)
    ServerHello, Length=50
OUT
is_deeply( _parse_sclient_trace($aliased)->{groups_offered},
           [ 'X25519MLKEM768', 'ecdh_x25519', 'secp256r1 (P-256)',
             'secp384r1 (P-384)', 'ffdhe2048' ],
           'groups with a parenthetical alias are kept, not dropped' );

# server-selected group from the ServerHello key_share. The ClientHello key_share
# (a different NamedGroup) must NOT be picked up - only the server's choice.
my $sel = <<'OUT';
    ClientHello, Length=100
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_secp256r1 (23)
    ServerHello, Length=90
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_x25519 (29)
    EncryptedExtensions, Length=10
OUT
is( _parse_sclient_trace($sel)->{group_selected}, 'ecdh_x25519',
    'server-selected group taken from ServerHello key_share, not ClientHello' );

# KEM / PQC-hybrid: ServerHello carries the hybrid group (no Server Temp Key line
# exists for these, which is why this trace path is the fallback).
my $kem = <<'OUT';
    ClientHello, Length=50
        extension_type=supported_groups(10), length=2
          X25519MLKEM768 (4588)
          ecdh_x25519 (29)
    ServerHello, Length=90
        extension_type=key_share(51), length=36
            NamedGroup: X25519MLKEM768 (4588)
    EncryptedExtensions, Length=10
OUT
is( _parse_sclient_trace($kem)->{group_selected}, 'X25519MLKEM768',
    'hybrid KEM group selected is parsed' );

# HelloRetryRequest then the real ServerHello: take the LAST ServerHello's group.
my $hrr = <<'OUT';
    ClientHello, Length=50
    ServerHello, Length=40
        extension_type=key_share(51), length=2
            NamedGroup: ecdh_secp256r1 (23)
    ClientHello, Length=60
    ServerHello, Length=90
        extension_type=key_share(51), length=36
            NamedGroup: ecdh_secp384r1 (24)
    EncryptedExtensions, Length=10
OUT
is( _parse_sclient_trace($hrr)->{group_selected}, 'ecdh_secp384r1',
    'HelloRetryRequest handled: last ServerHello group wins' );

# offered TLS versions (ClientHello supported_versions) and the negotiated cipher
# suite with its IANA name + wire code (ServerHello cipher_suite). Mirrors the
# real TLS 1.2 capture, where the ServerHello carries no key_share.
my $vc = <<'OUT';
    ClientHello, Length=1495
        extension_type=supported_versions(43), length=5
          TLS 1.3 (772)
          TLS 1.2 (771)
        extension_type=key_share(51), length=1222
            NamedGroup: X25519MLKEM768 (4588)
    ServerHello, Length=53
      cipher_suite {0x00, 0x9F} TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
      extensions, length = 13
    Certificate, Length=1391
OUT
my $v = _parse_sclient_trace($vc);
is_deeply( $v->{versions_offered}, [ 'TLS 1.3', 'TLS 1.2' ],
           'offered TLS versions parsed (labels with spaces)' );
is( $v->{cipher_code}, '0x009F',                            'cipher wire code parsed' );
is( $v->{cipher_iana}, 'TLS_DHE_RSA_WITH_AES_256_GCM_SHA384','cipher IANA name parsed' );
ok( !exists $v->{group_selected},
    'TLS 1.2 ServerHello (no key_share) yields no server-selected group' );

# --- the two handshakes of the live check -------------------------------------
# The Cipher row shows the name from the first handshake. The wire code and the
# IANA name come from the second one (trace option) and may be joined to that
# row only when the second handshake negotiated the same suite: a server or a
# load-balanced pool can answer differently per connection.
{
    our ( $HAVE_OPENSSL, $CIPHER_BY_CODE, @CAP ) = (1);
    my $LIST = <<'L';
          0x13,0x02 - TLS_AES_256_GCM_SHA384         TLSv1.3 Kx=any      Au=any   Enc=AESGCM(256)            Mac=AEAD
          0xC0,0x30 - ECDHE-RSA-AES256-GCM-SHA384    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(256)            Mac=AEAD
          0xC0,0x2F - ECDHE-RSA-AES128-GCM-SHA256    TLSv1.2 Kx=ECDH     Au=RSA   Enc=AESGCM(128)            Mac=AEAD
     0x01,0x00,0x80 - RC4-MD5                 SSLv2 Kx=RSA      Au=RSA  Enc=RC4(128)  Mac=MD5
L
    no warnings 'once';
    *main::openssl_capture = sub { push @CAP, [ @{ $_[0] } ]; return ( $LIST, '', 0 ) };
    main::load_decls( 'sub _cipher_table_parse', 'sub _cipher_name_by_code', 'sub _cipher_hs2_state',
                      'sub server_report_rows' );
    *main::_fmt_secs = sub { "$_[0] s" } unless defined &main::_fmt_secs;

    my $tab = _cipher_table_parse($LIST);
    is( $tab->{'0xC030'}, 'ECDHE-RSA-AES256-GCM-SHA384', 'cipher table: wire code -> OpenSSL name' );
    is( $tab->{'0x1302'}, 'TLS_AES_256_GCM_SHA384',      'cipher table: a TLS 1.3 suite' );
    is( scalar keys %$tab, 3, 'cipher table: a three-byte SSLv2 line is skipped' );
    is_deeply( _cipher_table_parse(undef), {}, 'cipher table: no output -> empty table' );

    is( _cipher_name_by_code('0xc030'), 'ECDHE-RSA-AES256-GCM-SHA384', 'name by code (any letter case)' );
    is( _cipher_name_by_code('0xC02F'), 'ECDHE-RSA-AES128-GCM-SHA256', 'name by code, second lookup' );
    is( _cipher_name_by_code('0x0000'), undef, 'a code the local openssl does not list -> undef' );
    is( _cipher_name_by_code('C030'),   undef, 'a value that is not a wire code -> undef' );
    is( scalar @CAP, 1, 'openssl ciphers runs once, the table is kept' );
    is_deeply( $CAP[0], [ 'ciphers', '-V', 'ALL:COMPLEMENTOFALL' ], 'a local listing, no connection' );

    is( _cipher_hs2_state( 'ECDHE-RSA-AES256-GCM-SHA384', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'ECDHE-RSA-AES256-GCM-SHA384' ),
        'same', 'state: the code maps to the cipher of the first handshake' );
    is( _cipher_hs2_state( 'ECDHE-RSA-AES256-GCM-SHA384', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'ECDHE-RSA-AES128-GCM-SHA256' ),
        'differs', 'state: the second handshake negotiated another suite' );
    is( _cipher_hs2_state( 'TLS_AES_256_GCM_SHA384', 'TLS_AES_256_GCM_SHA384', undef ), 'same',
        'state: TLS 1.3 names are equal, no table needed' );
    is( _cipher_hs2_state( 'TLS_AES_256_GCM_SHA384', 'TLS_AES_128_GCM_SHA256', undef ), 'differs',
        'state: two different TLS 1.3 names, no table needed' );
    is( _cipher_hs2_state( 'ECDHE-RSA-AES256-GCM-SHA384', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', undef ), 'unknown',
        'state: TLS 1.2 without a table entry cannot be compared' );
    is( _cipher_hs2_state( '', 'TLS_AES_256_GCM_SHA384', undef ), 'unknown', 'state: no cipher from the first handshake' );

    my $rows = sub { my %i = @_; my %h = map { $_->[0] => $_ } server_report_rows( \%i, host => 'h', port => 443 ); \%h };
    my %base = ( tls_version => 'TLSv1.2', tls_cipher => 'ECDHE-RSA-AES256-GCM-SHA384', served => 2 );

    my $r = $rows->(%base);
    is( $r->{Cipher}[1], 'ECDHE-RSA-AES256-GCM-SHA384', 'no trace: the cipher name alone' );
    ok( !$r->{'Second handshake'}, 'no trace: no second-handshake row' );

    $r = $rows->( %base, cipher_code => '0xC030', cipher_iana => 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', cipher2_state => 'same' );
    is( $r->{Cipher}[1], 'ECDHE-RSA-AES256-GCM-SHA384 (0xC030, TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)',
        'same suite: code and IANA name are joined to the Cipher row' );
    ok( !$r->{'Second handshake'}, 'same suite: no extra row' );

    $r = $rows->( %base, cipher_code => '0xC02F', cipher_iana => 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
                  cipher2_name => 'ECDHE-RSA-AES128-GCM-SHA256', cipher2_state => 'differs' );
    is( $r->{Cipher}[1], 'ECDHE-RSA-AES256-GCM-SHA384', 'other suite: the Cipher row keeps the first handshake alone' );
    like( $r->{'Second handshake'}[1],
          qr/^negotiated ECDHE-RSA-AES128-GCM-SHA256 \(0xC02F, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\), not the cipher of the first handshake: the server answers differently per connection$/,
          'other suite: a row names what the second handshake negotiated' );
    is( $r->{'Second handshake'}[2], 'warn', 'other suite: the row is a warning' );

    $r = $rows->( %base, cipher_code => '0xC030', cipher_iana => 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', cipher2_state => 'unknown' );
    is( $r->{Cipher}[1], 'ECDHE-RSA-AES256-GCM-SHA384', 'not comparable: the code is not joined to the Cipher row' );
    like( $r->{'Second handshake'}[1], qr/^negotiated TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 \(0xC030\); it could not be compared/,
          'not comparable: a neutral row says so' );
    ok( !$r->{'Second handshake'}[2], 'not comparable: no warning colour' );

    $r = $rows->( %base, cipher_code => '0xC030' );
    is( $r->{Cipher}[1], 'ECDHE-RSA-AES256-GCM-SHA384', 'a code without a state is never joined to the row' );

    $r = $rows->( tls_version => 'TLSv1.3', tls_cipher => 'TLS_AES_256_GCM_SHA384', served => 1,
                  cipher_code => '0x1302', cipher_iana => 'TLS_AES_256_GCM_SHA384', cipher2_state => 'same' );
    is( $r->{Cipher}[1], 'TLS_AES_256_GCM_SHA384 (0x1302)', 'TLS 1.3: the name is not repeated' );

    is( $rows->( %base, tls_group => 'X25519, 253 bits' )->{'Key exchange'}[1], 'X25519, 253 bits',
        'group of the first handshake: shown as it is' );
    is( $rows->( %base, tls_group => 'X25519MLKEM768', tls_group_hs2 => 1 )->{'Key exchange'}[1],
        'X25519MLKEM768 (from the second handshake)', 'group taken from the second handshake: marked' );

    # online_fetch_chain sets the state right after the trace is parsed
    my $src = main::tool_src();
    like( $src, qr/\$info\{cipher2_state\} = _cipher_hs2_state\( \$info\{tls_cipher\}, \$info\{cipher_iana\}, \$n2 \);/,
          'the live check records whether both handshakes negotiated the same suite' );
    like( $src, qr/\$info\{tls_group_hs2\} = 1;/, 'and where a fallback group comes from' );
}

done_testing();
