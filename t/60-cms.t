#
# t/60-cms.t - CMS / PKCS#7 message decoding (cms_summary) and the signing-time
# formatter. The ASN.1 is read straight from the message DER via _tlv(); real
# SignedData (detached + attached) and EnvelopedData messages are built with the
# openssl binary and decoded back. The _cms_fmt_time unit tests need no openssl.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( '%DN_ATTR', '%CMS_TYPE', '%ALG_OID',
    map { "sub $_" } qw/_tlv _der_oid _dn_string _attr_short _alg_oid _alg_name
      _cms_ct_name _cms_signing_time _cms_sid _cms_signer _cms_recipient
      _cms_signed _cms_enveloped cms_summary _cms_fmt_time/ );

#--- _cms_fmt_time -------------------------------------------------------------
is( main::_cms_fmt_time('261203204222Z'), '2026-12-03 20:42:22 UTC',
    'UTCTime YYMMDDHHMMSSZ -> formatted (2000s pivot)' );
is( main::_cms_fmt_time('990101000000Z'), '1999-01-01 00:00:00 UTC',
    'UTCTime >= 50 pivots to 1900s' );
is( main::_cms_fmt_time('20261203204222Z'), '2026-12-03 20:42:22 UTC',
    'GeneralizedTime YYYYMMDDHHMMSSZ -> formatted' );
is( main::_cms_fmt_time('not-a-time'), 'not-a-time',
    'unrecognised value passes through unchanged' );
is( main::_cms_fmt_time(undef), '', 'undef -> empty string' );

#--- a non-ContentInfo input returns undef -------------------------------------
is( main::cms_summary("\x02\x01\x05"), undef, 'a bare INTEGER is not a ContentInfo' );
is( main::cms_summary(''), undef, 'empty input -> undef' );

#--- functional: real messages via openssl -------------------------------------
SKIP: {
    my $openssl = main::find_openssl();
    skip 'openssl not found', 16 unless $openssl;

    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $key = "$dir/s.key";
    my $crt = "$dir/s.crt";
    my $msg = "$dir/msg.txt";

    # a self-signed signer/recipient certificate
    my $subj = '/C=DE/O=ACME/CN=Alice Signer';
    system( $openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', $key, '-out', $crt, '-days', '2', '-subj', $subj,
        '-sha256' ) == 0 or skip 'openssl req failed', 16;
    open my $mh, '>', $msg or skip 'write msg failed', 16;
    print $mh "hello cms world\n";
    close $mh;

    my $der_of = sub {
        my ( $file, $inform ) = @_;
        local $/;
        open my $fh, '<:raw', $file or return undef;
        my $d = <$fh>;
        close $fh;
        return $d;
    };

    #--- SignedData, detached (-nodetach omitted => detached) -------------------
    SKIP: {
        my $p7 = "$dir/signed.p7m";
        system( $openssl, 'cms', '-sign', '-binary', '-in', $msg,
            '-signer', $crt, '-inkey', $key, '-md', 'sha256',
            '-outform', 'DER', '-out', $p7 ) == 0
            or skip 'openssl cms -sign failed', 8;
        my $der = $der_of->($p7);
        my $s = main::cms_summary($der);
        ok( $s, 'detached SignedData decodes' ) or skip 'no summary', 7;
        is( $s->{type}, 'SignedData', 'type is SignedData' );
        ok( ( grep { /SHA-256/ } @{ $s->{digests} || [] } ), 'SHA-256 digest listed' );
        is( $s->{attached}, 0, 'content is detached' );
        is( scalar @{ $s->{signers} || [] }, 1, 'one signer' );
        my $sg = $s->{signers}[0];
        like( $sg->{issuer} // '', qr/CN=Alice Signer/, 'signer issuer DN parsed' );
        like( $sg->{serial} // '', qr/^0x[0-9A-F]+$/, 'signer serial is hex' );
        like( $sg->{digest} // '', qr/SHA-256/, 'signer digestAlgorithm' );
    }

    #--- SignedData, attached (-nodetach) --------------------------------------
    SKIP: {
        my $p7 = "$dir/signed_att.p7m";
        system( $openssl, 'cms', '-sign', '-binary', '-nodetach', '-in', $msg,
            '-signer', $crt, '-inkey', $key, '-md', 'sha256',
            '-outform', 'DER', '-out', $p7 ) == 0
            or skip 'openssl cms -sign -nodetach failed', 2;
        my $s = main::cms_summary( $der_of->($p7) );
        ok( $s, 'attached SignedData decodes' ) or skip 'no summary', 1;
        is( $s->{attached}, 1, 'content is attached' );
    }

    #--- EnvelopedData ---------------------------------------------------------
    SKIP: {
        my $p7 = "$dir/env.p7m";
        system( $openssl, 'cms', '-encrypt', '-binary', '-aes-256-cbc',
            '-in', $msg, '-outform', 'DER', '-out', $p7, $crt ) == 0
            or skip 'openssl cms -encrypt failed', 4;
        my $s = main::cms_summary( $der_of->($p7) );
        ok( $s, 'EnvelopedData decodes' ) or skip 'no summary', 3;
        is( $s->{type}, 'EnvelopedData', 'type is EnvelopedData' );
        is( scalar @{ $s->{recipients} || [] }, 1, 'one recipient' );
        like( $s->{content_enc} // '', qr/AES-256-CBC/, 'content encryption AES-256-CBC' );
    }
}

# both the CMS and the main-decode file pickers advertise .pkcs7
{
    my $src = main::tool_src();
    like( $src, qr/accept="\.p7,\.p7e,\.ecs\.p7e,\.p7b,\.p7c,\.p7m,\.p7s,\.pkcs7,\.der,\.cms,\.pem"/,
          'CMS upload accept list includes .p7 and .pkcs7' );
    like( $src, qr/accept="\.pem,\.crt,\.cer,\.der,\.key,\.pub,\.txt,\.p7,\.p7b,\.p7c,\.pkcs7,\.chain,\.tpmdevcrt,\.crl,\.ocsp,\.ors,\.resp"/,
          'main decode upload accept list includes .p7, .pkcs7, .tpmdevcrt, .crl, public keys and OCSP responses' );
}

# An empty CMS submit must warn "No input was provided" (like the certificate
# tools), but a fresh ?tool=cms form open must not - the warn is gated on the
# hidden p_cms field that every real submit carries.
{
    my $src = main::tool_src();
    my ($body) = $src =~ /(sub cms_decode_page\b.*?\n\})/s;
    $body = '' unless defined $body;
    like( $body, qr/No input was provided/,
          'cms_decode_page shows the "No input was provided" warning' );
    like( $body, qr/elsif\s*\(\s*defined \$query->param\('p_cms'\)\s*\)/,
          'the cms empty-input warning is gated on a real p_cms submit' );
}

done_testing();
