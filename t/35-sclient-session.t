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
                 'sub _staple_revocation_state', 'sub _parse_sclient_staple',
                 'sub _sclient_summary');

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
ok( !exists $s->{staple}, 'the session parser no longer reports stapling (separate parser)' );
is( _parse_sclient_staple($stapled)->{staple}, 'good', 'stapled OCSP status good' );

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
is( _parse_sclient_staple($nostaple)->{staple}, 'none', 'no stapled response -> none' );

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
is( _parse_sclient_staple($revoked)->{staple}, 'revoked', 'stapled OCSP status revoked' );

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

# TLS 1.3 has no renegotiation and no extended master secret. OpenSSL before 3.2
# prints both lines for such a connection; they are not a finding about the server.
{
    my $old = <<'OUT';
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Server public key is 2048 bit
Secure Renegotiation IS NOT supported
Compression: NONE
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
    Extended master secret: no
OUT
    my $p = _parse_sclient_session($old);
    is( $p->{tls_version}, 'TLSv1.3', 'TLS 1.3 as OpenSSL 3.0 prints it: version parsed' );
    ok( !exists $p->{secure_reneg}, '... "Secure Renegotiation IS NOT supported" is not kept: TLS 1.3 has no renegotiation' );
    ok( !exists $p->{ems}, '... "Extended master secret: no" is not kept either' );
    is( $p->{compression}, 'NONE', '... the compression line still is' );
    ( my $v12 = $old ) =~ s/TLSv1\.3/TLSv1.2/g;
    $p = _parse_sclient_session($v12);
    is( $p->{secure_reneg}, 'not supported', 'the same lines for TLS 1.2: kept' );
    is( $p->{ems}, 'no', '... both' );
}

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
ok( !exists _parse_sclient_staple($failed)->{staple}, 'no OCSP section -> no staple key' );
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

# --- stapled OCSP response: only the delimited block is read ----------------
# Layout as openssl prints it: the Certificate ID (with ITS serial) precedes the
# status; an embedded responder certificate follows with a serial of its own.
my $full = <<'OUT';
CONNECTED(00000003)
OCSP response:
======================================
OCSP Response Data:
    OCSP Response Status: successful (0x0)
    Response Type: Basic OCSP Response
    Version: 1 (0x0)
    Responder Id: CN = Some Responder
    Produced At: Dec 25 00:00:00 2026 GMT
    Responses:
    Certificate ID:
      Hash Algorithm: sha1
      Issuer Name Hash: 0123456789ABCDEF0123456789ABCDEF01234567
      Issuer Key Hash: 89ABCDEF0123456789ABCDEF0123456789ABCDEF
      Serial Number: 0A1B2C3D
    Cert Status: good
    This Update: Dec 25 00:00:00 2026 GMT
    Next Update: Jan  1 00:00:00 2027 GMT

Certificate:
    Data:
        Serial Number:
            3d:fa:60:03
======================================
---
SSL-Session:
    Protocol  : TLSv1.3
OUT
my $fs = _parse_sclient_staple($full);
is( $fs->{staple}, 'good', 'staple status good' );
is( $fs->{staple_serial}, '0A1B2C3D', 'serial taken from the Certificate ID, not an embedded certificate' );
is( $fs->{staple_thisupd}, _parse_openssl_date('Dec 25 00:00:00 2026 GMT'), 'thisUpdate parsed to epoch' );
is( $fs->{staple_nextupd}, _parse_openssl_date('Jan  1 00:00:00 2027 GMT'), 'nextUpdate parsed to epoch' );
ok( defined $fs->{staple_produced}, 'producedAt parsed' );
is_deeply( _parse_sclient_staple(''),    {}, 'staple parser: empty input' );
is_deeply( _parse_sclient_staple(undef), {}, 'staple parser: undef input' );

# --- _staple_verify: consistency checks that fail closed ---------------------
my $NOW = 1_000_000_000;      # fixed clock for deterministic windows
my %fresh = ( thisupd => $NOW - 3600, nextupd => $NOW + 86400, now => $NOW );
{
  my ( $ok, $rows, $bound ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0a1b2c3d', %fresh );
  ok( $ok,    'matching serial + fresh + good -> consistent' );
  ok( $bound, 'binding reported as verified' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP binding'   && $_->[2] eq '' } @$rows ), 'binding row is OK' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq '' } @$rows ), 'freshness row is OK' );
}
{
  my ( $ok, $rows, $bound ) = _staple_verify(
      staple => 'good', serial_staple => 'DEADBEEF', serial_leaf => '0A1B2C3D', %fresh );
  ok( !$ok && !$bound, 'serial mismatch -> not consistent, not bound' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP binding' && $_->[2] eq 'bad' } @$rows ), 'binding row flags the mismatch' );
}
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0A1B2C3D',
      thisupd => $NOW - 200000, nextupd => $NOW - 86400, now => $NOW );
  ok( !$ok, 'past nextUpdate -> not consistent (stale)' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq 'bad' } @$rows ), 'freshness row flags the stale response' );
}
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B2C3D', serial_leaf => '0A1B2C3D',
      %fresh, produced => $NOW + 7200 );
  ok( !$ok, 'producedAt in the future -> not consistent' );
  ok( ( grep { $_->[1] =~ /producedAt/ && $_->[2] eq 'bad' } @$rows ), 'producedAt is actually checked' );
}
# fail closed: nothing to compare / no complete window is NOT a pass
{
  my ( $ok, $rows, $bound ) = _staple_verify( staple => 'good', serial_staple => '0A1B', %fresh );
  ok( !$ok && !$bound, 'leaf serial unavailable -> fails closed' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP binding' && $_->[2] eq 'warn' } @$rows ), 'binding shown as not checked' );
}
{
  my ( $ok ) = _staple_verify( staple => 'good', serial_leaf => '0A1B', %fresh );
  ok( !$ok, 'response without a serial -> fails closed' );
}
{
  my ( $ok, $rows ) = _staple_verify(
      staple => 'good', serial_staple => '0A1B', serial_leaf => '0A1B', now => $NOW );
  ok( !$ok, 'no validity window -> fails closed' );
  ok( ( grep { $_->[0] eq 'Stapled OCSP freshness' && $_->[2] eq 'warn' } @$rows ), 'freshness shown as not checked' );
}
{
  my ( $ok ) = _staple_verify(
      staple => 'revoked', serial_staple => '0A1B', serial_leaf => '0A1B', %fresh );
  ok( !$ok, 'a revoked staple is never a consistent good' );
}

# --- _staple_revocation_state: a staple can only LOWER the verdict ----------
# s_client does not verify the responder signature, so a stapled "good" must
# never be adopted - whatever it claims and however fresh and well-bound it is.
{
  my %w = ( staple_thisupd => 1_000_000_000, staple_nextupd => 4_000_000_000 );
  is( _staple_revocation_state( { staple => 'good', staple_serial => '0A1B2C3D', %w }, '0a1b2c3d' ), undef,
      'a bound, fresh stapled GOOD is NOT adopted (unauthenticated)' );
  is( _staple_revocation_state( { staple => 'revoked', staple_serial => '0A1B2C3D', %w }, '0A1B2C3D' ), 'revoked',
      'a stapled REVOKED bound to the leaf is reported' );
  is( _staple_revocation_state( { staple => 'revoked', staple_serial => 'DEADBEEF', %w }, '0A1B2C3D' ), undef,
      'a stapled REVOKED for another certificate is not about this leaf' );
  is( _staple_revocation_state( { staple => 'revoked', %w }, undef ), undef,
      'a stapled REVOKED that cannot be bound is not adopted' );
}
is( _staple_revocation_state( { staple => 'none' }, '0A1B2C3D' ), undef, 'no staple -> undef' );
is( _staple_revocation_state( undef, '0A1B2C3D' ), undef,               'no info -> undef' );

# --- _parse_sclient_session: every field is line-anchored --------------------
# The summary echoes certificate names on lines of their own; text inside such
# a name must never be read as a session field.
{
  my $t = <<'OUT';
subject=CN = x Cipher is FAKE-CIPHER No ALPN negotiated Extended master secret: yes Secure Renegotiation IS supported
issuer=CN = y, O = New, TLSv1.3, Cipher is FAKE2
---
New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384
Secure Renegotiation IS NOT supported
ALPN protocol: h2
    Extended master secret: no
OUT
  my $p = _parse_sclient_session($t);
  is( $p->{tls_cipher},   'ECDHE-RSA-AES256-GCM-SHA384', 'cipher from the real summary line, not a name' );
  is( $p->{tls_version},  'TLSv1.2',       'protocol falls back to the "New, ..., Cipher is" line' );
  is( $p->{alpn},         'h2',            'ALPN not spoofed by a name' );
  is( $p->{ems},          'no',            'EMS not spoofed by a name' );
  is( $p->{secure_reneg}, 'not supported', 'renegotiation flag not spoofed by a name' );
}

# --- _sclient_summary: only the genuine post-handshake summary is used -------
{
  my $pem = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n";
  my $out = "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = real\n   i:CN = real\n$pem---\n"
          . "Server certificate\n${pem}subject=CN = real\nissuer=CN = real\n---\n"
          . "New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\nVerify return code: 18 (self-signed certificate)\n---\n"
          # everything below is what a server can send as application data
          . "---\nCertificate chain\n 0 s:CN = forged\n-----BEGIN CERTIFICATE-----\nWFla\n-----END CERTIFICATE-----\n---\n"
          . "New, TLSv1.3, Cipher is FORGED\n    Protocol  : SSLv3\nVerify return code: 0 (ok)\n---\n";
  my $sum = _sclient_summary($out);
  ok( $sum, 'summary located' );
  like(   $sum->{chain},   qr/CN = real/,   'chain section is the first (genuine) one' );
  unlike( $sum->{chain},   qr/forged|WFla/, 'echoed application data is outside the chain section' );
  unlike( $sum->{session}, qr/FORGED|SSLv3/, 'echoed application data is outside the session region' );
  my $p = _parse_sclient_session( $sum->{session} );
  is( $p->{tls_cipher},  'TLS_AES_128_GCM_SHA256', 'cipher from the genuine summary' );
  is( $p->{tls_version}, 'TLSv1.3',                'protocol from the genuine summary' );
  is( _sclient_summary("CONNECTED\nno peer certificate available\n"), undef, 'no chain section -> undef' );
  is( _sclient_summary(undef), undef, 'undef -> undef' );
}

done_testing();
