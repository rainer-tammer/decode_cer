#
# t/35-sclient-session.t - _parse_sclient_session() pulls the negotiated TLS
# version / cipher and the OCSP-stapling result out of `s_client -status`
# output, data that used to be discarded. Fixtures mirror real openssl output.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls('sub _parse_sclient_session', 'sub _sclient_err',
                 'sub _parse_openssl_date', 'sub _staple_verify', 'sub _hexnorm',
                 'sub _staple_revocation_state');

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

# --- D2: stapled OCSP response fields are parsed for verification -----------
my $full = <<'OUT';
CONNECTED(00000003)
OCSP response:
======================================
OCSP Response Data:
    OCSP Response Status: successful (0x0)
    Response Type: Basic OCSP Response
    Cert Status: good
    This Update: Dec 25 00:00:00 2026 GMT
    Next Update: Jan  1 00:00:00 2027 GMT
    Produced At: Dec 25 00:00:00 2026 GMT
    Certificate ID:
      Serial Number: 0A1B2C3D
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
OUT
my $fs = _parse_sclient_session($full);
is( $fs->{staple}, 'good', 'D2: staple status good' );
is( $fs->{staple_serial}, '0A1B2C3D', 'D2: stapled serial parsed' );
is( $fs->{staple_thisupd}, _parse_openssl_date('Dec 25 00:00:00 2026 GMT'),
    'D2: thisUpdate parsed to epoch' );
is( $fs->{staple_nextupd}, _parse_openssl_date('Jan  1 00:00:00 2027 GMT'),
    'D2: nextUpdate parsed to epoch' );
ok( defined $fs->{staple_produced}, 'D2: producedAt parsed' );

# --- D2: _staple_verify validates binding + freshness + status -------------
my $NOW = 1_000_000_000;      # fixed clock for deterministic windows
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0a1b2c3d',
      thisupd => $NOW - 3600, nextupd => $NOW + 86400, now => $NOW );
  ok( $ok, 'D2: matching serial + fresh + good -> verified' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP binding' && $_->[2] eq '' } @$rows ),
      'D2: binding row is OK' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq '' } @$rows ),
      'D2: freshness row is OK' );
}
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => 'DEADBEEF', serial_leaf => '0A1B2C3D',
      thisupd => $NOW - 3600, nextupd => $NOW + 86400, now => $NOW );
  ok( !$ok, 'D2: serial mismatch -> not verified' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP binding' && $_->[2] eq 'bad' } @$rows ),
      'D2: binding row flags the mismatch' );
}
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0A1B2C3D',
      thisupd => $NOW - 200000, nextupd => $NOW - 86400, now => $NOW );
  ok( !$ok, 'D2: past nextUpdate -> not verified (stale)' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq 'bad' } @$rows ),
      'D2: freshness row flags the stale response' );
}
{
  my ( $ok ) = _staple_verify(
      staple => 'revoked', serial_staple => '0A1B2C3D', serial_leaf => '0A1B2C3D',
      thisupd => $NOW - 3600, nextupd => $NOW + 86400, now => $NOW );
  ok( !$ok, 'D2: revoked staple -> not verified' );
}
{
  # No window present: freshness is a caution, not a hard failure, if good+bound.
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0A1B2C3D',
      now => $NOW );
  ok( $ok, 'D2: good + bound but no window -> still verified' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq 'warn' } @$rows ),
      'D2: missing window -> caution' );
}

# --- D2b: _staple_revocation_state reduces a staple to a revocation signal ---
# _staple_verify defaults its clock to time(); use a window that brackets any
# real run time (2001..2096) so freshness passes without stubbing the builtin.
{
  my $info = { staple => 'good', staple_serial => '0A1B2C3D',
               staple_thisupd => 1_000_000_000, staple_nextupd => 4_000_000_000 };
  is( _staple_revocation_state( $info, '0a1b2c3d' ), 'good',
      'staple->rev: validated good staple -> good' );
  # Serial mismatch fails binding -> no usable signal.
  is( _staple_revocation_state( $info, 'DEADBEEF' ), undef,
      'staple->rev: good staple that does not bind -> undef' );
}
is( _staple_revocation_state( { staple => 'revoked' }, '0A1B2C3D' ), 'revoked',
    'staple->rev: a revoked staple is authoritative (no binding needed)' );
is( _staple_revocation_state( { staple => 'none' }, '0A1B2C3D' ), undef,
    'staple->rev: no staple -> undef' );
is( _staple_revocation_state( undef, '0A1B2C3D' ), undef,
    'staple->rev: no info -> undef' );

done_testing();
