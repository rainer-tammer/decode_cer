#
# t/35-sclient-session.t - _parse_sclient_session() pulls the negotiated TLS
# version / cipher and the OCSP-stapling result out of `s_client -status`
# output, data that used to be discarded. Fixtures mirror real openssl output.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls('sub _parse_sclient_session', 'sub _sclient_err');

# stapled, status good. Includes the handshake-summary lines openssl prints
# before SSL-Session: the ephemeral key group and the peer signature type.
my $stapled = <<'OUT';
CONNECTED(00000003)
Server Temp Key: X25519, 253 bits
Peer signature type: RSA-PSS
OCSP response:
======================================
OCSP Response Data:
    OCSP Response Status: successful (0x0)
    Response Type: Basic OCSP Response
    Cert Status: good
    This Update: Nov 27 00:00:00 2026 GMT
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
OUT
my $s = _parse_sclient_session($stapled);
is( $s->{tls_version}, 'TLSv1.3',              'TLS 1.3 version parsed' );
is( $s->{tls_cipher},  'TLS_AES_256_GCM_SHA384','cipher parsed' );
is( $s->{tls_group},   'X25519, 253 bits',     'key-exchange group (Server Temp Key) parsed' );
is( $s->{peer_sig},    'RSA-PSS',              'handshake signature type parsed' );
is( $s->{staple},      'good',                 'stapled OCSP status good' );

# no staple sent
my $nostaple = <<'OUT';
CONNECTED(00000003)
OCSP response: no response sent
---
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES256-GCM-SHA384
OUT
$s = _parse_sclient_session($nostaple);
is( $s->{tls_version}, 'TLSv1.2',    'TLS 1.2 version parsed' );
is( $s->{tls_cipher},  'ECDHE-RSA-AES256-GCM-SHA384', 'cipher parsed' );
is( $s->{staple},      'none',       'no stapled response -> none' );

# newer OpenSSL prints "Negotiated TLS1.3 group:" instead of a Temp Key line
my $neg = <<'OUT';
CONNECTED(00000003)
Negotiated TLS1.3 group: X25519
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_CHACHA20_POLY1305_SHA256
OUT
is( _parse_sclient_session($neg)->{tls_group}, 'X25519',
    'key-exchange group parsed from Negotiated TLS1.3 group line' );

# stapled, revoked
my $revoked = $stapled; $revoked =~ s/Cert Status: good/Cert Status: revoked/;
is( _parse_sclient_session($revoked)->{staple}, 'revoked', 'stapled OCSP status revoked' );

# a real TLS 1.2 DHE summary (openssl 3.x labels it "Peer Temp Key", not
# "Server Temp Key"), plus the hygiene fields and compression.
my $tls12 = <<'OUT';
No ALPN negotiated
Peer signing digest: SHA512
Peer signature type: rsa_pkcs1_sha512
Peer Temp Key: DH, 2048 bits
Secure Renegotiation IS supported
Compression: NONE
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : DHE-RSA-AES256-GCM-SHA384
    Extended master secret: no
OUT
$s = _parse_sclient_session($tls12);
is( $s->{tls_group},    'DH, 2048 bits', 'key exchange parsed from "Peer Temp Key" label' );
is( $s->{peer_sig},     'rsa_pkcs1_sha512', 'handshake signature parsed' );
is( $s->{alpn},         'none',          'no ALPN -> none' );
is( $s->{secure_reneg}, 'supported',     'secure renegotiation parsed' );
is( $s->{ems},          'no',            'extended master secret (TLS 1.2) parsed' );
is( $s->{compression},  'NONE',          'compression method parsed' );

# TLS 1.3 summary without an SSL-Session block: openssl prints only the
# "... Cipher is NAME" line, which must still populate the cipher.
my $cipheris = <<'OUT';
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Peer Temp Key: X25519, 253 bits
Compression: NONE
OUT
$s = _parse_sclient_session($cipheris);
is( $s->{tls_cipher},  'TLS_AES_128_GCM_SHA256', 'cipher parsed from "Cipher is" fallback' );
is( $s->{tls_group},   'X25519, 253 bits',        'key exchange parsed (Peer Temp Key)' );
is( $s->{tls_version}, 'TLSv1.3',                 'version parsed' );

# ALPN negotiated, secure renegotiation NOT supported
my $alpn = <<'OUT';
ALPN protocol: h2
Secure Renegotiation IS NOT supported
Compression: NONE
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES128-GCM-SHA256
OUT
$s = _parse_sclient_session($alpn);
is( $s->{alpn},         'h2',            'ALPN protocol parsed' );
is( $s->{secure_reneg}, 'not supported', 'secure renegotiation NOT supported parsed' );

# failed handshake: null cipher is not reported, no staple key
my $failed = <<'OUT';
CONNECTED(00000003)
140000:error:SSL alert number 40
---
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : 0000
OUT
$s = _parse_sclient_session($failed);
ok( !exists $s->{tls_cipher},     'null cipher (0000) not reported' );
ok( !exists $s->{staple},         'no OCSP section -> no staple key' );
is( $s->{tls_version}, 'TLSv1.2', 'version still parsed on a failed session line' );

# a failed TLS 1.3 handshake (no common group) leaves placeholders - "Negotiated
# TLS1.3 group: <NULL>", "Cipher is (NONE)" - which must NOT become real values.
my $failed13 = <<'OUT';
no peer certificate available
Negotiated TLS1.3 group: <NULL>
New, (NONE), Cipher is (NONE)
Protocol: TLSv1.3
This TLS version forbids renegotiation.
Compression: NONE
No ALPN negotiated
OUT
$s = _parse_sclient_session($failed13);
ok( !exists $s->{tls_group},  'placeholder group "<NULL>" not reported as key exchange' );
ok( !exists $s->{tls_cipher}, '"Cipher is (NONE)" not reported as a cipher' );
is( $s->{compression}, 'NONE', 'compression still parsed on a failed handshake' );

# _sclient_err distinguishes "no shared cipher/group" (a real TLS alert) from
# "port is probably not TLS".
like( _sclient_err('Alert ... description=handshake failure(40) SSL alert number 40'),
      qr/shares no supported protocol, cipher, or key-exchange group/,
      'handshake_failure alert -> no-common-parameters message' );
like( _sclient_err('error:...:wrong version number'),
      qr/may not speak TLS/,
      'wrong version number -> may-not-speak-TLS message' );

# empty input is safe
is_deeply( _parse_sclient_session(''), {}, 'empty input -> empty hash' );
is_deeply( _parse_sclient_session(undef), {}, 'undef input -> empty hash' );

done_testing();
