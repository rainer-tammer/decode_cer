#
# t/69-sig-alg-parts.t - the "Signature encryption/hashing algorithm" rows must
# be filled in for ECDSA / EdDSA certs, where Crypt::X509's SigEncAlg/SigHashAlg
# return undef. The hash is baked into the ECDSA/RSA composite signature OID, so
# decode_one falls back to %SIG_ALG_PARTS keyed by that OID.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

main::load_decls(
    ( map { "sub $_" } qw/_tlv _der_oid _spki_from_cert_der _ec_curve_info
        _extensions_der _ext_by_oid _policy_label _unotice_text
        _decode_cert_policies _norm_hash/ ),
    '%SIG_ALG_PARTS', '%EC_CURVE', '%EC_CURVE_INFO', '%POLICY_NAME',
);

our ( %SIG_ALG_PARTS, %EC_CURVE_INFO );   # predeclare (silence "used only once")

my $der = do {
    my $pem = join '', <DATA>;
    $pem =~ s/-----(BEGIN|END) CERTIFICATE-----//g;
    $pem =~ s/\s+//g;
    MIME::Base64::decode_base64($pem);
};

#--- the OID -> [ scheme, hash ] map ------------------------------------------
is_deeply( $SIG_ALG_PARTS{'1.2.840.10045.4.3.3'}, [ 'ECDSA', 'SHA-384' ],
           'ecdsa-with-SHA384 -> ECDSA / SHA-384' );
is_deeply( $SIG_ALG_PARTS{'1.2.840.10045.4.3.2'}, [ 'ECDSA', 'SHA-256' ],
           'ecdsa-with-SHA256 -> ECDSA / SHA-256' );
is_deeply( $SIG_ALG_PARTS{'1.2.840.113549.1.1.12'}, [ 'RSA', 'SHA-384' ],
           'sha384WithRSAEncryption -> RSA / SHA-384' );
is( $SIG_ALG_PARTS{'1.3.101.112'}[0], 'Ed25519', 'Ed25519 scheme recognised' );

#--- hash names normalised to the hyphenated FIPS 180-4 form ------------------
is( main::_norm_hash('SHA384'),  'SHA-384', 'SHA384 -> SHA-384 (RSA path, from Crypt::X509)' );
is( main::_norm_hash('SHA-256'), 'SHA-256', 'already-hyphenated form is left as-is' );
is( main::_norm_hash('SHAKE256 (built-in)'), 'SHAKE256 (built-in)', 'SHAKE names untouched' );
is( main::_norm_hash('SHA3-256'), 'SHA3-256', 'SHA-3 names untouched' );

#--- EC key size: curve read from the SPKI, not the RSA-modulus path ----------
is_deeply( [ main::_ec_curve_info($der) ], [ 'P-384', 384 ],
           'the ECDSA P-384 cert resolves to curve P-384 / 384 bits' );
is_deeply( $EC_CURVE_INFO{secp384r1}, [ 'P-384', 384 ], 'secp384r1 -> P-384 / 384' );

#--- certificate policies decoded from DER (not Crypt::X509's junk) -----------
{
    my ( undef, $val ) = main::_ext_by_oid( $der, '0603551D20' );
    ok( defined $val, 'certificatePolicies extension found' );
    my @pl = main::_decode_cert_policies($val);
    is( $pl[0], 'Policy: 1.3.6.1.4.1.4346.2.2.1', 'policyIdentifier rendered cleanly' );
    is( $pl[1], '  CPS: https://devicepki.phoenixcontact.com/CPS.pdf',
        'CPS URI has no leading comma and no stringified structure' );
    unlike( join( "\n", @pl ), qr/ARRAY\(0x|HASH\(0x|policyQualifiers=|=>/,
        'no raw Perl structure leaks into the output' );
}

#--- the rows fall back to the OID map / curve when Crypt::X509 is empty -------
my $src = main::tool_src();
like( $src,
      qr/\$sig_hash = \$sig_parts->\[1\] unless defined \$sig_hash && length \$sig_hash/,
      'the hashing row falls back to the signature-OID map' );
like( $src,
      qr/\$sig_enc = \$sig_parts->\[0\] unless defined \$sig_enc && length \$sig_enc/,
      'the encryption row falls back to the signature-OID map' );
{
    main::load_decls('sub _key_size_text');
    my $kst = sub { main::_key_size_text( {@_}, '' ) };
    is( $kst->( pubkey_oid => '1.2.840.113549.1.1.1',  rsa_bits => 2048 ), '2048 bits (RSA modulus)', 'an RSA key: the size of the modulus' );
    is( $kst->( pubkey_oid => '1.2.840.113549.1.1.10', rsa_bits => 3072 ), '3072 bits (RSA modulus)', '... and the same for an RSASSA-PSS key' );
    is( $kst->( pubkey_oid => '1.2.840.10045.2.1', rsa_bits => 776, ec_bits => 384, ec_curve => 'P-384' ), '384 bits (EC P-384)',
        'EC keys report the curve field size, not the SPKI point length' );
    is( $kst->( pubkey_oid => '1.3.101.112' ), '256 bits (Ed25519)', 'Ed25519' );
    is( $kst->( pubkey_oid => '1.2.3.4', rsa_bits => 100 ), undef, 'an unknown algorithm: no size is claimed' );
}

#--- the real Phoenix Contact ECDSA P-384 root --------------------------------
SKIP: {
    skip 'Crypt::X509 not available', 2 unless eval { require Crypt::X509; 1 };
    my $c   = Crypt::X509->new( cert => $der );
    ok( !defined $c->SigHashAlg || !length $c->SigHashAlg,
        'Crypt::X509 leaves SigHashAlg empty for this ECDSA cert' );
    is( $SIG_ALG_PARTS{ $c->sig_algorithm }[1], 'SHA-384',
        'the OID map supplies SHA-384 for the empty field' );
}

done_testing();

__DATA__
-----BEGIN CERTIFICATE-----
MIIEAjCCA4egAwIBAgIUBlWZGLzqGuwvsXgi9c5O5WfN/j0wCgYIKoZIzj0EAwMw
gZUxLTArBgNVBAMMJEVDRFNBLU5JU1QgUGhvZW5peCBDb250YWN0IFJvb3QtQ0Ew
MjEmMCQGA1UECgwdUGhvZW5peCBDb250YWN0IEdtYkggJiBDby4gS0cxETAPBgNV
BAcMCEJsb21iZXJnMRwwGgYDVQQIDBNOb3JkcmhlaW4tV2VzdGZhbGVuMQswCQYD
VQQGEwJERTAeFw0yMzA5MTUxMjE2MTJaFw00ODA5MDgxMjE2MTFaMIGVMS0wKwYD
VQQDDCRFQ0RTQS1OSVNUIFBob2VuaXggQ29udGFjdCBSb290LUNBMDIxJjAkBgNV
BAoMHVBob2VuaXggQ29udGFjdCBHbWJIICYgQ28uIEtHMREwDwYDVQQHDAhCbG9t
YmVyZzEcMBoGA1UECAwTTm9yZHJoZWluLVdlc3RmYWxlbjELMAkGA1UEBhMCREUw
djAQBgcqhkjOPQIBBgUrgQQAIgNiAARTjBWibTP+7sjJYw9DoYds/p5f+wXIhJX1
/COUneu+P95nWBYL7wxNnHHi2lZT8AQ2qGuWOM4N/wLIRwPUJA/RiET+DAJDRACo
3r3EpE53bzZg+XzQP3RjM2WN9tavwXGjggGUMIIBkDAPBgNVHRMBAf8EBTADAQH/
MFMGA1UdIARMMEowSAYKKwYBBAGhegICATA6MDgGCCsGAQUFBwIBFixodHRwczov
L2RldmljZXBraS5waG9lbml4Y29udGFjdC5jb20vQ1BTLnBkZjCB+AYDVR0fBIHw
MIHtMIHqoEqgSIZGaHR0cDovL2NybC5waG9lbml4Y29udGFjdC5jb20vZGV2aWNl
cGtpL05JU1RQaG9lbml4Q29udGFjdFJvb3RDQTAyLmNybKKBm6SBmDCBlTEtMCsG
A1UEAwwkRUNEU0EtTklTVCBQaG9lbml4IENvbnRhY3QgUm9vdC1DQTAyMSYwJAYD
VQQKDB1QaG9lbml4IENvbnRhY3QgR21iSCAmIENvLiBLRzELMAkGA1UEBhMCREUx
ETAPBgNVBAcMCEJsb21iZXJnMRwwGgYDVQQIDBNOb3JkcmhlaW4tV2VzdGZhbGVu
MB0GA1UdDgQWBBSPiJyU0ONgHiwmyYF4CQdap2NqqTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaQAwZgIxANWFB5A1TfOB4rnebxP3bmxX5AJxW9MQh5YeM9p2
4epg5jYdlSA8TWRojljxPLsOfAIxAO7BBbBwkzl6FOKVumYT7VdGJZZTPsVg6Pez
2/Fk9c3LPSkDI4uJSvCYeiXGu7bDDQ==
-----END CERTIFICATE-----
