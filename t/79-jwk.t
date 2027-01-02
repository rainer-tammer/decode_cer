#!/usr/bin/perl
# t/79-jwk.t - the JWK / JWKS viewer: base64url, RFC 7638 thumbprint (known
# answer), key-size derivation, the JWK sniff, tile placement, and per-key
# rendering (public/private/secret detection, x5t verification).
use strict;
use warnings;
use FindBin;
use Test::More;
use Digest::SHA qw/sha1 sha256/;
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

# esc() delegates to CGI::escapeHTML; provide a minimal one if CGI isn't loaded.
*CGI::escapeHTML = sub {
    my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g; return $s;
} unless defined &CGI::escapeHTML;

main::load_decls(
    'sub _b64url_decode', 'sub _b64url_encode', 'sub _int_bits',
    'sub _json_qstr', 'sub _jwk_thumbprint', 'sub _jwk_keysize',
    'sub _looks_like_jwk', 'sub _der_complete', 'sub _x5c_problem',
    'sub _jwk_matches_cert', 'sub _jwk_spki', 'sub _der_int_hex', 'sub _der_len',
    '%EC_CURVE', 'sub _render_jwk_key', 'sub row', 'sub esc',
);

# _jwk_matches_cert pulls the cert SPKI via _spki_from_cert_der; stub it so the
# tests control what "the certificate" contains without a real X.509 parser.
our $STUB_SPKI = '';
{ no warnings 'redefine', 'once';
  *main::_spki_from_cert_der = sub { $STUB_SPKI };
  # the rows that need the key as a SubjectPublicKeyInfo (NIST status, pin,
  # warnings) are tested with the whole key code in t/158
  *main::_spki_info = sub { return undef }; }

sub b64url { my $b = main::_b64url_encode($_[0]); return $b; }

#--- base64url round-trip -----------------------------------------------------
is( main::_b64url_decode( main::_b64url_encode('hello world') ), 'hello world',
    'base64url round-trips' );
is( main::_b64url_encode(''), '', 'empty encodes to empty (no padding)' );

#--- _int_bits ----------------------------------------------------------------
is( main::_int_bits("\xff"),                 8,    '0xff -> 8 bits' );
is( main::_int_bits("\x01\x00"),             9,    '0x0100 -> 9 bits' );
is( main::_int_bits("\x00\x00\x80" . ("\x00" x 31)), 256,
    'leading zero bytes ignored; 32 significant bytes, top bit set -> 256 bits' );

#--- RFC 7638 known-answer thumbprint (the RSA example from the RFC) ----------
my $rsa = {
  kty => 'RSA', e => 'AQAB',
  n => '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4'
     . 'cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn'
     . '64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2Qvz'
     . 'qY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08'
     . 'qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1'
     . 'jF44-csFCur-kEgU8awapJzKnqDKgw',
};
is( main::_jwk_thumbprint($rsa), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs',
    'RFC 7638 RSA thumbprint matches the published value' );

#--- the EC sample the user supplied -----------------------------------------
my $ec = {
  kty => 'EC', crv => 'P-256',
  x => 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y => 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
  use => 'sig', alg => 'ES256', kid => 'example-ec-key-1',
};
like( main::_jwk_thumbprint($ec), qr/^[A-Za-z0-9_-]{43}$/,
      'EC thumbprint is a 43-char base64url SHA-256' );
is( main::_jwk_keysize($ec), 'EC, P-256', 'EC key size names the curve' );
is( main::_jwk_keysize($rsa), 'RSA, 2048-bit', 'RSA modulus sized at 2048-bit' );
is( main::_jwk_keysize({ kty => 'OKP', crv => 'Ed25519' }), 'OKP, Ed25519',
    'OKP names the curve' );

#--- sniff --------------------------------------------------------------------
ok(  main::_looks_like_jwk('{ "kty": "EC" }'),            'a single JWK is sniffed' );
ok(  main::_looks_like_jwk('{ "keys": [ { "kty":"RSA" } ] }'), 'a JWKS is sniffed' );
ok( !main::_looks_like_jwk('-----BEGIN CERTIFICATE-----'), 'a PEM cert is not a JWK' );
ok( !main::_looks_like_jwk('plain text'),                 'prose is not a JWK' );

#--- per-key rendering --------------------------------------------------------
my $pub = main::_render_jwk_key($ec, 1);
like( $pub, qr{<div class="tool-section">},           'key sits in the green result panel' );
like( $pub, qr{<span class="cert-index">Key #1</span>}, 'panel title numbers the key' );
like( $pub, qr{<span class="cn">example-ec-key-1</span>}, 'panel title shows the kid' );
like( $pub, qr/EC, P-256/,                 'type/size shown' );
like( $pub, qr/ES256/,                     'algorithm shown' );
like( $pub, qr/public key/,                'EC public key flagged public' );
unlike( $pub, qr/f83OJ3D2/,                'no private material to leak (public key)' );

my $priv = main::_render_jwk_key({ %$ec, d => 'SECRETSECRETSECRET' }, 2);
like( $priv, qr/PRIVATE key/,              'EC with d flagged private' );
unlike( $priv, qr/SECRETSECRETSECRET/,     'the private d value is never echoed' );

my $oct = main::_render_jwk_key({ kty => 'oct', k => main::_b64url_encode('x' x 32), kid => 'sym' }, 3);
like( $oct, qr/symmetric secret/,          'oct key flagged as a symmetric secret' );
unlike( $oct, qr/[Xx]{10}/,                'the secret k value is never echoed' );

#--- x5t / x5t#S256 verified against x5c[0] ----------------------------------
my $leaf     = "\x30\x03\x02\x01\x05";                  # a complete DER SEQUENCE
my $leaf_b64 = MIME::Base64::encode_base64( $leaf, '' );  # standard base64
my $key_with_x5c = {
  kty => 'RSA', e => 'AQAB', n => $rsa->{n},
  x5c        => [ $leaf_b64 ],
  x5t        => b64url( sha1($leaf) ),
  'x5t#S256' => b64url( sha256($leaf) ),
};
my $xr = main::_render_jwk_key($key_with_x5c, 4);
like( $xr, qr/x5t.*matches x5c\[0\]/s,     'x5t matches the leaf' );

my $bad = { %$key_with_x5c, x5t => b64url( sha1('different') ) };
my $br = main::_render_jwk_key($bad, 5);
like( $br, qr/does NOT match x5c\[0\]/,     'a wrong x5t is flagged' );

#--- x5c validation: precise diagnosis ---------------------------------------
# a well-formed, complete DER SEQUENCE passes the format gate
my $good_der = "\x30\x03\x02\x01\x05";            # SEQUENCE { INTEGER 5 }
is( main::_der_complete($good_der), 1, 'a complete DER SEQUENCE is accepted' );
is( main::_der_complete("\x30\x05\x02\x01\x05"), 0,
    'a SEQUENCE whose length overruns the data is rejected (truncated)' );
is( main::_x5c_problem( MIME::Base64::encode_base64($good_der, '') ), undef,
    'clean standard-base64 complete DER has no x5c problem' );

# the real defect from the user report: base64url chars in x5c
like( main::_x5c_problem('MIIDQj_tSoc-BJECabc'), qr/base64url characters/,
      'x5c with - / _ is flagged as base64url, not standard base64' );
# a stray non-base64 character
like( main::_x5c_problem('MIIDQj!!abcd'), qr/not valid base64/,
      'x5c with an illegal character is flagged' );
# valid alphabet but truncated DER (SEQUENCE claims more than is present)
like( main::_x5c_problem( MIME::Base64::encode_base64("\x30\x82\x01\x00ABC", '') ),
      qr/truncated or malformed/,
      'a truncated DER certificate is flagged' );

# against a broken x5c, x5t is reported unverifiable rather than "mismatch"
my $broken = main::_render_jwk_key(
    { kty => 'RSA', e => 'AQAB', n => $rsa->{n},
      x5c => ['MIIDQj_tSoc-BJEC'], x5t => 'lDpwLQbzRZmu4fjajvn3KWAx1pk' }, 9 );
like( $broken, qr/cannot verify &ndash; x5c\[0\] is not a valid certificate/,
      'x5t against an invalid x5c says "cannot verify", not a false mismatch' );

#--- JWK <-> certificate public-key binding ----------------------------------
# a JWK-built SPKI is canonical DER; feeding it back as "the cert SPKI" is exact
{
  local $STUB_SPKI = main::_jwk_spki($rsa);
  ok( defined $STUB_SPKI && length $STUB_SPKI, '_jwk_spki builds an RSA SPKI' );
  is( main::_jwk_matches_cert($rsa, 'der'), 'exact',
      'identical SPKI -> exact SPKI match' );
}
{
  # the modulus is embedded but the surrounding bytes are not a real SPKI
  local $STUB_SPKI = "PREFIX" . ( main::_b64url_decode($rsa->{n}) =~ s/^\x00+//r ) . "SUFFIX";
  is( main::_jwk_matches_cert($rsa, 'der'), 'material',
      'same key material, non-exact SPKI -> material match' );
}
{
  local $STUB_SPKI = "totally unrelated bytes";
  is( main::_jwk_matches_cert($rsa, 'der'), 'mismatch',
      'key material absent -> mismatch' );
}
{
  local $STUB_SPKI = '';
  is( main::_jwk_matches_cert($rsa, 'der'), undef,
      'no SPKI -> cannot tell' );
}

# the RSA SPKI we build must be exactly what a certificate carries: an SPKI that
# starts 30 <len> 30 0d 06 09 2a8648...01 05 00 (rsaEncryption + NULL AlgId)
like( unpack('H*', main::_jwk_spki($rsa)), qr/^30.{2,6}300d06092a864886f70d0101010500/,
      'the RSA SPKI uses the standard rsaEncryption AlgorithmIdentifier' );

#--- enrichment: exponent, use/key_ops advisory, x5u -------------------------
my $rsa_full = { %$rsa, use => 'sig', key_ops => ['sign','verify'],
                 x5u => 'https://example.com/certs' };
my $rr = main::_render_jwk_key($rsa_full, 1);
like( $rr, qr/Exponent \(e\).*65537 \(F4\)/s, 'RSA exponent shown as 65537 (F4)' );
like( $rr, qr{both <code>use</code> and <code>key_ops</code>},
      'use + key_ops together triggers the RFC 7517 advisory' );
like( $rr, qr{https://example.com/certs}, 'x5u URL is shown' );
unlike( main::_render_jwk_key($ec, 1), qr/Exponent \(e\)/,
        'no exponent row for a non-RSA key' );

#--- catalogue + routing (source) --------------------------------------------
my $defs = main::grab('sub _tool_defs');
my @ids  = $defs =~ /id\s*=>\s*'([a-z0-9]+)'/g;
ok( ( grep { $_ eq 'jwk' } @ids ),  'jwk is in the catalogue' );
is( $ids[-1], 'glossary',           'glossary is still LAST' );
is( $ids[-2], 'refdata',            'refdata sits just before glossary' );
like( $src, qr/avail => \$HAVE_JSON, render => \\&_form_jwk/,
      'the jwk tile is gated on JSON::PP' );
like( $src, qr/return 'jwk'\s+if defined \$query->param\('p_jwk'\)/,
      'a p_jwk submission routes to the jwk tool' );
like( $src, qr/jwk_decode_page\(\$query\)/, 'the dispatch calls jwk_decode_page' );

# An empty JWK submit must warn "No input was provided" (like the certificate
# tools), but a fresh ?tool=jwk form open must not - the warn is gated on the
# hidden p_jwk field that every real submit carries.
{
    my ($body) = $src =~ /(sub jwk_decode_page\b.*?\n\})/s;
    $body = '' unless defined $body;
    like( $body, qr/No input was provided/,
          'jwk_decode_page shows the "No input was provided" warning' );
    like( $body, qr/elsif\s*\(\s*defined \$query->param\('p_jwk'\)\s*\)/,
          'the jwk empty-input warning is gated on a real p_jwk submit' );
}

done_testing();
