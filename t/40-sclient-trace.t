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

done_testing();
