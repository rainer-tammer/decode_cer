#
# t/02-asn1.t - ASN.1 / X.509 byte helpers that back SPKI pinning and signature verification.
# Runs the real _tlv / _spki_from_cert_der / cert_sig_parts against an embedded
# certificate fixture (a self-signed EC P-256 cert, ecdsa-with-SHA256).
#
use strict;
use warnings;
use Test::More;
use MIME::Base64 ();
use Digest::SHA ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our %SIGALG;                               # populated by load_decls below

main::load_decls(
    'sub _tlv',
    'sub _spki_from_cert_der',
    'sub cert_sig_parts',
    '%SIGALG',
);

# self-signed EC P-256 cert, SubjectCN=ec.test, sig = ecdsa-with-SHA256
my $CERT_B64 =
    'MIIBejCCAR+gAwIBAgIUSS5ZcvgM+/oD2DsXrU8sz2qa3+4wCgYIKoZIzj0EAwIw'
  . 'EjEQMA4GA1UEAwwHZWMudGVzdDAeFw0yNjExMjQwOTE2MzlaFw0yNjEyMjQwOTE2'
  . 'MzlaMBIxEDAOBgNVBAMMB2VjLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNC'
  . 'AAQLNZ5VXgONFfBzxM6Op61tZ3JcETCLwMnF/8gTTWCjGvfVg5VRPu1hFoxwcgNI'
  . '6z8Rvon+5VtcCWpTQ6DrAsFLo1MwUTAdBgNVHQ4EFgQUCr3yNaoSCQxGFlLYG02t'
  . 'pXIeTeowHwYDVR0jBBgwFoAUCr3yNaoSCQxGFlLYG02tpXIeTeowDwYDVR0TAQH/'
  . 'BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAx9H086DY8F4A+DyPjKQNTgye9y86'
  . 'b0q1oGdbJE+ETiQCIQDIJG2PE5uIQ0AfMLxyDPttRc9t1nmUqDe9DTsDXEGoWw==';
my $DER = MIME::Base64::decode_base64($CERT_B64);

# ---- _tlv: tag / header / content / total of the outer SEQUENCE -----------
my ( $tag, $hl, $len, $tot ) = _tlv( $DER, 0 );
is( $tag, 0x30, '_tlv: outer tag is SEQUENCE (0x30)' );
is( $hl + $len, $tot, '_tlv: total = header_len + content_len' );
is( $tot, length($DER), '_tlv: outer TLV spans the whole certificate' );

# ---- _spki_from_cert_der: must equal openssl's SPKI DER -------------------
my $spki = _spki_from_cert_der($DER);
ok( defined $spki && length $spki, '_spki_from_cert_der: returns bytes' );
is( Digest::SHA::sha256_hex($spki),
    '98cbd3d1f1b888b021bcc9b5d8cd0e7c300159829f6579174b6c27a0328cfa91',
    '_spki_from_cert_der: SPKI SHA-256 matches openssl' );

# ---- cert_sig_parts: tbs / sig-alg OID / signature ------------------------
my ( $tbs, $oid, $sig ) = cert_sig_parts($DER);
ok( defined $tbs && length $tbs, 'cert_sig_parts: tbs extracted' );
is( ord( substr( $tbs, 0, 1 ) ), 0x30, 'cert_sig_parts: tbs is a SEQUENCE' );
is( $oid, '2A8648CE3D040302', 'cert_sig_parts: OID = ecdsa-with-SHA256' );
ok( defined $sig && length $sig, 'cert_sig_parts: signature extracted' );
# the tbs is a strict prefix region of the certificate
is( substr( $DER, $hl, length $tbs ), $tbs, 'cert_sig_parts: tbs sits after the outer header' );

# ---- %SIGALG: the OID maps to the expected (type, hash) -------------------
is_deeply( $SIGALG{$oid}, [ 'ECC', 'SHA256' ],
    '%SIGALG: ecdsa-with-SHA256 -> ECC/SHA256' );
is_deeply( $SIGALG{'2A864886F70D01010B'}, [ 'RSA', 'SHA256' ],
    '%SIGALG: sha256WithRSAEncryption -> RSA/SHA256' );
is_deeply( $SIGALG{'2A864886F70D01010C'}, [ 'RSA', 'SHA384' ],
    '%SIGALG: sha384WithRSAEncryption -> RSA/SHA384 (the R36->R46 case)' );

done_testing();
