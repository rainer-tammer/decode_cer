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
      _cms_ct_name _cms_signing_time _cms_signed_attr _der_items _cms_sid _cms_signer _cms_recipient
      _cms_signed _cms_enveloped cms_summary _cms_fmt_time _cms_cert_ders/ );
our %CMS_TYPE;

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

#--- content type names ---------------------------------------------------------
# the two authenticated types sit next to each other and were once swapped
is( $CMS_TYPE{'1.2.840.113549.1.9.16.1.2'},  'AuthenticatedData', 'id-ct-authData (RFC 5652) is AuthenticatedData' );
is( $CMS_TYPE{'1.2.840.113549.1.9.16.1.23'}, 'AuthEnvelopedData', 'id-ct-authEnvelopedData (RFC 5083, AES-GCM S/MIME) is AuthEnvelopedData' );
is( main::_cms_ct_name('1.2.840.113549.1.9.16.1.23'), 'AuthEnvelopedData (1.2.840.113549.1.9.16.1.23)', '... as the page prints it' );

#--- a non-ContentInfo input returns undef -------------------------------------
is( main::cms_summary("\x02\x01\x05"), undef, 'a bare INTEGER is not a ContentInfo' );
is( main::cms_summary(''), undef, 'empty input -> undef' );

#--- functional: real messages via openssl -------------------------------------
SKIP: {
    my $openssl = main::find_openssl();
    skip 'openssl not found', 30 unless $openssl;

    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $key = "$dir/s.key";
    my $crt = "$dir/s.crt";
    my $msg = "$dir/msg.txt";

    # a self-signed signer/recipient certificate
    my $subj = '/C=DE/O=ACME/CN=Alice Signer';
    main::quiet_run( $openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', $key, '-out', $crt, '-days', '2', '-subj', $subj,
        '-sha256' ) == 0 or skip 'openssl req failed', 30;
    open my $mh, '>', $msg or skip 'write msg failed', 30;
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
        main::quiet_run( $openssl, 'cms', '-sign', '-binary', '-in', $msg,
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
        main::quiet_run( $openssl, 'cms', '-sign', '-binary', '-nodetach', '-in', $msg,
            '-signer', $crt, '-inkey', $key, '-md', 'sha256',
            '-outform', 'DER', '-out', $p7 ) == 0
            or skip 'openssl cms -sign -nodetach failed', 2;
        my $s = main::cms_summary( $der_of->($p7) );
        ok( $s, 'attached SignedData decodes' ) or skip 'no summary', 1;
        is( $s->{attached}, 1, 'content is attached' );
    }

    #--- the certificates a SignedData carries ---------------------------------
    # read from the structure, so the form of the signer identifier does not
    # matter: a signer named by its subject key identifier (SignedData version
    # 3, as code-signing and package signatures use it) makes OpenSSL's PKCS#7
    # reader give up ("wrong tag ... PKCS7_ISSUER_AND_SERIAL"), and the
    # certificates of such a message were not listed.
    SKIP: {
        my $crt_der = do { my $pem = do { local $/; open my $f, '<', $crt or skip 'read cert', 13; <$f> };
                           my ($b) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s; MIME::Base64::decode_base64($b) };
        my $sign = sub {
            my ( $name, @extra ) = @_;
            my $pid = fork(); return undef unless defined $pid;
            if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null';
                           exec $openssl, 'cms', '-sign', '-binary', '-in', $msg, '-signer', $crt, '-inkey', $key, '-md', 'sha256',
                                @extra, '-outform', 'DER', '-out', "$dir/$name"; exit 127 }
            waitpid $pid, 0; return $? == 0 ? $der_of->("$dir/$name") : undef;
        };
        my $v1 = $sign->( 'c_v1.p7m', '-nodetach' ) or skip 'openssl cms -sign failed', 13;
        is_deeply( main::_cms_cert_ders($v1), [$crt_der], 'signer named by issuer and serial: the certificate is read from the message' );
        my $det = $sign->('c_det.p7s') or skip 'openssl cms -sign (detached) failed', 12;
        is_deeply( main::_cms_cert_ders($det), [$crt_der], '... also from a detached signature' );
        my $none = $sign->( 'c_none.p7m', '-nodetach', '-nocerts' ) or skip 'openssl cms -sign -nocerts failed', 11;
        is_deeply( main::_cms_cert_ders($none), [], 'a message without certificates: an empty list, not a failure' );
        SKIP: {
            my $kid = $sign->( 'c_kid.p7m', '-nodetach', '-keyid' );
            skip 'openssl cms -sign -keyid failed (signer certificate without a key identifier?)', 5 unless defined $kid;
            my $s = main::cms_summary($kid);
            ok( $s && defined $s->{signers}[0]{ski} && !defined $s->{signers}[0]{issuer}, 'fixture: the signer is named by its subject key identifier' );
            is_deeply( main::_cms_cert_ders($kid), [$crt_der], 'signer named by key identifier: the certificate is read all the same' );
            # this is the message OpenSSL's PKCS#7 reader cannot read; if a later OpenSSL can, the own reader still must
            my $pid = fork();
            skip 'fork failed', 3 unless defined $pid;
            if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null';
                           exec $openssl, 'pkcs7', '-inform', 'DER', '-in', "$dir/c_kid.p7m", '-print_certs', '-noout'; exit 127 }
            waitpid $pid, 0;
            ok( 1, 'for the record: "openssl pkcs7 -print_certs" on this message ' . ( $? == 0 ? 'works with this OpenSSL' : 'fails with this OpenSSL' ) );
            is( main::_cms_cert_ders( substr( $kid, 0, length($kid) - 40 ) ), undef, 'a cut-off message: undef (the caller then asks OpenSSL)' );
            ( my $bad = $kid ) =~ s/\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02/\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03/;
            is( main::_cms_cert_ders($bad), undef, 'a content type other than SignedData: undef' );
        }
        is( main::_cms_cert_ders(''), undef, 'empty input: undef' );
        is( main::_cms_cert_ders("\x30\x03\x02\x01\x05"), undef, 'not a ContentInfo: undef' );
        is( main::_cms_cert_ders( "\x30\x84\x7f\xff\xff\xff" . ( "\x00" x 32 ) ), undef, 'an absurd length: undef, no loop' );
        like( main::tool_src(), qr/push \@certs, substr\( \$d, \$k, \$ktot \) if \$kt == 0x30;/, 'only Certificate elements are listed (attribute certificates and other formats are stepped over)' );
        like( main::tool_src(), qr/\$out \.= _cms_embedded_certs\( \$der, \$r->\{type_oid\} \);/, 'the page asks with the content type, so only a SignedData is looked at' );
    }

    #--- EnvelopedData ---------------------------------------------------------
    SKIP: {
        my $p7 = "$dir/env.p7m";
        main::quiet_run( $openssl, 'cms', '-encrypt', '-binary', '-aes-256-cbc',
            '-in', $msg, '-outform', 'DER', '-out', $p7, $crt ) == 0
            or skip 'openssl cms -encrypt failed', 5;
        my $s = main::cms_summary( $der_of->($p7) );
        ok( $s, 'EnvelopedData decodes' ) or skip 'no summary', 4;
        is( $s->{type}, 'EnvelopedData', 'type is EnvelopedData' );
        is( scalar @{ $s->{recipients} || [] }, 1, 'one recipient' );
        like( $s->{content_enc} // '', qr/AES-256-CBC/, 'content encryption AES-256-CBC' );
        is( main::_cms_cert_ders( $der_of->($p7) ), undef, 'an EnvelopedData has no certificate set to read' );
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
