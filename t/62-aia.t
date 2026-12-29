#
# t/62-aia.t - Authority Information Access: parsing the AIA extension
# (1.3.6.1.5.5.7.1.1) into its OCSP and caIssuers URLs, and parsing the object
# a caIssuers URL returns (a DER certificate or a PKCS#7 .p7c bundle) into
# certificate DERs. The network walk (aia_fetch_chain) needs a live server and
# is validated by hand; the parsers are covered here.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( '%DN_ATTR',
    map { "sub $_" } qw/_tlv _der_oid _general_name _nc_ip _dn_string _attr_short
      _extensions_der _ext_by_oid _decode_aia _aia_urls/ );

sub openssl { main::find_openssl() }

#--- _decode_aia on a synthetic AIA value --------------------------------------
# AccessDescription = SEQ { OID accessMethod, [6] URI }. Build one OCSP and one
# caIssuers entry by hand (lengths < 128).
sub tlv { my ( $tag, $v ) = @_; chr($tag) . chr( length $v ) . $v }
{
    my $ocsp_oid = pack 'C*', 0x2B,0x06,0x01,0x05,0x05,0x07,0x30,0x01;   # 1.3.6.1.5.5.7.48.1
    my $ca_oid   = pack 'C*', 0x2B,0x06,0x01,0x05,0x05,0x07,0x30,0x02;   # 1.3.6.1.5.5.7.48.2
    my $ad_ocsp  = tlv( 0x30, tlv( 0x06, $ocsp_oid ) . tlv( 0x86, 'http://ocsp.test' ) );
    my $ad_ca    = tlv( 0x30, tlv( 0x06, $ca_oid )   . tlv( 0x86, 'http://ca.test/i.p7c' ) );
    my $aia      = tlv( 0x30, $ad_ocsp . $ad_ca );
    my ( $ocsp, $ca ) = main::_decode_aia($aia);
    is_deeply( $ocsp, ['http://ocsp.test'],      'OCSP URL decoded (bare URI)' );
    is_deeply( $ca,   ['http://ca.test/i.p7c'],  'caIssuers URL decoded (bare URI)' );
}

is_deeply( [ main::_decode_aia('') ], [ [], [] ], 'empty value -> two empty lists' );

#--- functional: a real certificate carrying AIA (needs openssl) ----------------
SKIP: {
    my $o = openssl();
    skip 'openssl not found', 4 unless $o;
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $cnf = "$dir/aia.cnf";
    open my $fh, '>', $cnf or die;
    print $fh <<'CNF';
[req]
distinguished_name=dn
x509_extensions=leaf
prompt=no
[dn]
CN=aia.example.com
[leaf]
authorityInfoAccess=OCSP;URI:http://ocsp.example-ca.com,caIssuers;URI:http://certs.example-ca.com/IssuingCA1.p7c
CNF
    my $crt = "$dir/leaf.crt";
    my $der = "$dir/leaf.der";
    system( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/k.pem",
        '-out', $crt, '-days', '2', '-config', $cnf, '-sha256' ) == 0
        or skip 'openssl req failed', 4;
    system( $o, 'x509', '-in', $crt, '-outform', 'DER', '-out', $der ) == 0
        or skip 'openssl der failed', 4;
    local $/; open my $df, '<:raw', $der or skip 'read der', 4; my $d = <$df>; close $df;

    my ( $ocsp, $ca ) = main::_aia_urls($d);
    is( scalar @$ocsp, 1, 'one OCSP URL parsed from the real cert' );
    is( $ocsp->[0], 'http://ocsp.example-ca.com', 'OCSP URL matches' );
    is( scalar @$ca, 1, 'one caIssuers URL parsed' );
    is( $ca->[0], 'http://certs.example-ca.com/IssuingCA1.p7c', 'caIssuers URL matches' );
}

#--- _aia_parse_certs: a caIssuers payload (DER cert or .p7c) -> cert DERs -------
SKIP: {
    my $o = openssl();
    skip 'openssl not found', 3 unless $o;

    # Load just the payload parser plus the normalize/openssl helpers it needs,
    # with small stubs for the environment bits.
    main::load_decls( map { "sub $_" } qw/_aia_parse_certs normalize_blob openssl_run openssl_exec/ );
    # normalize_blob first asks _der_kind (pure-Perl recognition of OCSP
    # responses, public keys and DH / EC parameters) before the openssl tries.
    main::load_decls( qw/%EC_CURVE %EC_CURVE_INFO %SPKI_ALG/,
                      map { "sub $_" } qw/_der_kind _der_items _curve_names _is_ocsp_resp_der _ocsp_resp_parse
                                          _ocsp_exts _der_time _spki_info _int_hex _hex_bits/ );
    no warnings 'redefine', 'once';
    local *main::conv_tmp_dir      = sub { File::Temp::tempdir( CLEANUP => 1 ) };
    local *main::_openssl_child_env = sub { {} };
    local $main::OPENSSL     = $o;
    local $main::HAVE_OPENSSL = 1;

    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    system( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/rk.pem",
        '-out', "$dir/root.crt", '-days', '2', '-subj', '/CN=T Root', '-sha256' ) == 0
        or skip 'root', 3;
    system( $o, 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/ik.pem",
        '-out', "$dir/i.csr", '-subj', '/CN=T Int' ) == 0 or skip 'int csr', 3;
    system( $o, 'x509', '-req', '-in', "$dir/i.csr", '-CA', "$dir/root.crt",
        '-CAkey', "$dir/rk.pem", '-CAcreateserial', '-days', '2', '-out', "$dir/int.crt" ) == 0
        or skip 'int sign', 3;
    system( $o, 'x509', '-in', "$dir/int.crt", '-outform', 'DER', '-out', "$dir/int.der" ) == 0
        or skip 'int der', 3;
    system( $o, 'crl2pkcs7', '-nocrl', '-certfile', "$dir/int.crt", '-certfile', "$dir/root.crt",
        '-outform', 'DER', '-out', "$dir/bundle.p7c" ) == 0 or skip 'p7c', 3;

    my $slurp = sub { local $/; open my $f, '<:raw', $_[0] or return undef; my $x = <$f>; close $f; $x };

    my @c1 = main::_aia_parse_certs( $slurp->("$dir/int.der") );
    is( scalar @c1, 1, 'a single DER certificate payload -> 1 cert' );

    my @c2 = main::_aia_parse_certs( $slurp->("$dir/bundle.p7c") );
    is( scalar @c2, 2, 'a PKCS#7 .p7c bundle payload -> 2 certs' );

    is_deeply( [ main::_aia_parse_certs('') ], [], 'empty payload -> no certs' );
}

#--- safety invariants: gating and the URL-scheme guard ------------------------
our $ENABLE_AIA_FETCH;
main::load_decls( 'sub aia_fetch_chain', 'sub _aia_fetch_one', 'sub _req_over_budget' );

# _aia_fetch_one only ever touches http/https URLs (never ftp/file/etc.)
is_deeply( [ main::_aia_fetch_one('ftp://host/x') ], [], 'non-http(s) caIssuers URL is refused' );
is_deeply( [ main::_aia_fetch_one('file:///etc/passwd') ], [], 'file: URL is refused' );
is_deeply( [ main::_aia_fetch_one('') ],    [], 'empty URL -> no fetch' );
is_deeply( [ main::_aia_fetch_one(undef) ], [], 'undef URL -> no fetch' );

# aia_fetch_chain never fetches unless the feature is enabled
{
    my $fetched = 0;
    no warnings 'redefine', 'once';
    local *main::ca_enabled    = sub { 1 };
    local *main::_aia_fetch_one = sub { $fetched++; () };
    local $ENABLE_AIA_FETCH = 0;
    main::aia_fetch_chain( "\x30\x03\x02\x01\x01", [], 0 );
    is( $fetched, 0, 'aia_fetch_chain is a no-op when ENABLE_AIA_FETCH is off' );
}

# regression: the walk must start at the leaf. A `my (%seen,$cur)=((),$leaf)`
# list assignment let %seen slurp the whole RHS, leaving $cur undef -> the loop
# then called Crypt::X509->new(cert=>undef) (ASN.1 "uninitialized $end" warnings)
# and bailed out, so AIA chasing was a silent no-op whenever enabled.
{
    my $seen_cert = 'UNSET';
    no warnings 'redefine', 'once';
    local $INC{'LWP/UserAgent.pm'} = 1;                 # satisfy the require guard
    local *main::ca_enabled  = sub { 1 };
    local *Crypt::X509::new  = sub { my ( undef, %a ) = @_; $seen_cert = $a{cert}; undef };
    local $ENABLE_AIA_FETCH  = 1;
    main::aia_fetch_chain( 'LEAF-DER-BYTES', [], 0 );
    is( $seen_cert, 'LEAF-DER-BYTES',
        'aia_fetch_chain walks from the leaf ($cur is the leaf, not undef)' );
}

done_testing();
