#
# t/62-aia.t - Authority Information Access: parsing the AIA extension
# (1.3.6.1.5.5.7.1.1) into its OCSP and caIssuers URLs, and parsing the object
# a caIssuers URL returns (a DER certificate or a PKCS#7 .p7c bundle) into
# certificate DERs. The fetch itself needs a live server and is validated by
# hand; the parsers are covered here, and so is what happens with a fetched
# issuer (K13): it completes the chain of the page that fetched it, not only
# of the next request, and it keeps its "fetched via AIA" mark up to the
# decoder. For that part the fetch is replaced by a stand-in that hands back
# a real CA certificate.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";
main::load_decls( main::exec_decls() );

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
    main::quiet_run( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/k.pem",
        '-out', $crt, '-days', '2', '-config', $cnf, '-sha256' ) == 0
        or skip 'openssl req failed', 4;
    main::quiet_run( $o, 'x509', '-in', $crt, '-outform', 'DER', '-out', $der ) == 0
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
    main::load_decls( map { "sub $_" } qw/_aia_parse_certs normalize_blob openssl_run openssl_exec _openssl_reason/ );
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
    main::quiet_run( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/rk.pem",
        '-out', "$dir/root.crt", '-days', '2', '-subj', '/CN=T Root', '-sha256' ) == 0
        or skip 'root', 3;
    main::quiet_run( $o, 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/ik.pem",
        '-out', "$dir/i.csr", '-subj', '/CN=T Int' ) == 0 or skip 'int csr', 3;
    main::quiet_run( $o, 'x509', '-req', '-in', "$dir/i.csr", '-CA', "$dir/root.crt",
        '-CAkey', "$dir/rk.pem", '-CAcreateserial', '-days', '2', '-out', "$dir/int.crt" ) == 0
        or skip 'int sign', 3;
    main::quiet_run( $o, 'x509', '-in', "$dir/int.crt", '-outform', 'DER', '-out', "$dir/int.der" ) == 0
        or skip 'int der', 3;
    main::quiet_run( $o, 'crl2pkcs7', '-nocrl', '-certfile', "$dir/int.crt", '-certfile', "$dir/root.crt",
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

#--- K13: a fetched issuer completes the chain of the same request ----------------
# cache_completion_ders() looks for the issuer (which reads the CA cache list
# of the request), fetches it via AIA and stores it. The list that was already
# read has to learn about the stored certificate.
SKIP: {
    my $o = openssl();
    skip 'openssl not found', 17 unless $o;
    skip 'Crypt::X509 not installed', 17 unless eval { require Crypt::X509; 1 };
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $put = sub { my ( $n, $t ) = @_; open my $f, '>', "$dir/$n" or die; print $f $t; close $f; "$dir/$n" };
    my $quiet = sub { my @c = @_; my $pid = fork(); return 1 unless defined $pid;
                      if ( !$pid ) { open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null'; exec @c; exit 127 }
                      waitpid $pid, 0; return $? };
    $put->( 'ca.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=AIA Test CA\nO=Acme\n"
                    . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $put->( 'leaf.cnf', "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=leaf.acme.com\nO=Acme\n" );
    $put->( 'leaf.ext', "basicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n"
                      . "authorityInfoAccess=caIssuers;URI:http://aia.acme.com/ca.cer\n" );
    $quiet->( $o, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/ca.key", '-out', "$dir/ca.crt",
              '-days', '3', '-config', "$dir/ca.cnf", '-sha256' ) == 0 or skip 'openssl req (CA) failed', 17;
    $quiet->( $o, 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/leaf.key", '-out', "$dir/leaf.csr",
              '-config', "$dir/leaf.cnf" ) == 0 or skip 'openssl req (leaf) failed', 17;
    $quiet->( $o, 'x509', '-req', '-in', "$dir/leaf.csr", '-CA', "$dir/ca.crt", '-CAkey', "$dir/ca.key", '-CAcreateserial',
              '-out', "$dir/leaf.crt", '-days', '2', '-sha256', '-extfile', "$dir/leaf.ext" ) == 0 or skip 'openssl x509 (leaf) failed', 17;
    my $der = sub { my $pem = do { local $/; open my $f, '<', $_[0] or die; <$f> };
                    my ($b) = $pem =~ /-----BEGIN CERTIFICATE-----(.*?)-----END/s; MIME::Base64::decode_base64($b) };
    my ( $ca, $leaf ) = ( $der->("$dir/ca.crt"), $der->("$dir/leaf.crt") );

    main::load_decls(
        map { "sub $_" } qw/cache_completion_ders aia_complete_into_cache ca_cache_harvest ca_cache_list ca_enabled
                            find_issuer_der find_issuer_candidates _cert_subj_ski _self_signed _fp _dnkey
                            cert_pem_from_der cert_der_from_pem order_cert_pairs/ );
    our ( $CA_CACHE, $CA_CACHE_MAX, $HAVE_PK, $REQ_WRITE_OK, $AIA_WANTED, $AIA_FETCH_COUNT, $AIA_MAX_URLS, $AIA_MAX_FETCHES,
          $CA_CACHE_LOADED, @CA_CACHE_CERTS, %AIA_FETCHED, %AIA_WHY, %REQ_SUBJ_SKI );
    my ( $fetches, @asked ) = (0);
    no warnings 'redefine', 'once';
    local $INC{'LWP/UserAgent.pm'} = $INC{'LWP/UserAgent.pm'} // 1;                # the require guard of the walk
    local *main::_aia_fetch_one      = sub { $fetches++; push @asked, $_[0]; return ( undef, $ca ) };
    local *main::customer_trust_ders = sub { [] };
    local *main::ca_bundle_fps       = sub { {} };
    local *main::_req_over_budget    = sub { 0 };
    local *main::cert_is_ca          = sub { $_[0] eq $ca };
    local *main::cert_signed_by      = sub { $_[0] eq $leaf && $_[1] eq $ca };     # the signature check is not the subject here
    local *main::_issuer_reaches_anchor = sub { 1 };
    my $fresh = sub { ( $CA_CACHE_LOADED, $AIA_FETCH_COUNT, $fetches ) = ( 0, 0, 0 ); @CA_CACHE_CERTS = (); %AIA_FETCHED = (); %AIA_WHY = (); %REQ_SUBJ_SKI = (); @asked = () };
    ( $CA_CACHE, $CA_CACHE_MAX, $HAVE_PK, $REQ_WRITE_OK, $AIA_WANTED, $AIA_MAX_URLS, $AIA_MAX_FETCHES ) = ( "$dir/cache", 500, 1, 1, 1, 3, 10 );
    local $ENABLE_AIA_FETCH = 1;
    my $file = "$dir/cache/" . main::_fp($ca) . '.pem';

    # request 1: empty cache
    $fresh->();
    my @add = main::cache_completion_ders( [$leaf] );
    is( $fetches, 1, 'request 1 (empty cache): the issuer is fetched once' );
    is( $asked[0], 'http://aia.acme.com/ca.cer', '... from the caIssuers address of the certificate' );
    ok( -e $file, '... and stored in the CA cache' );
    is( scalar @add, 1, '... and it completes the chain of this very request' );
    ok( @add && $add[0][0] eq $ca, '... with the fetched certificate' );
    is_deeply( [ @add ? @{ $add[0] }[ 1, 2 ] : () ], [ 1, 1 ], '... marked as completed and as fetched via AIA' );
    is( scalar( grep { $_->{der} eq $ca } @CA_CACHE_CERTS ), 1, 'the list of the request holds it once' );
    is( $AIA_WHY{ main::_fp($leaf) }, undef, 'no "issuer not fetched" reason is recorded for a fetch that worked' );

    # the mark survives the ordering, so the decoder can show it
    my $ord = main::order_cert_pairs( [ [ $add[0][0], $add[0][1], $add[0][2] ], [ $leaf, 0 ] ] );
    is_deeply( [ map { [ ( $_->[0] eq $leaf ? 'leaf' : 'ca' ), $_->[1] ? 1 : 0, $_->[2] ? 1 : 0 ] } @$ord ], [ [ 'leaf', 0, 0 ], [ 'ca', 1, 1 ] ],
               'order_cert_pairs: leaf first, and each certificate keeps its marks' );

    # request 2: the issuer is in the cache now
    $fresh->();
    @add = main::cache_completion_ders( [$leaf] );
    is( $fetches, 0, 'request 2: nothing is fetched' );
    is_deeply( [ @add ? ( $add[0][0] eq $ca ? 'ca' : 'other', @{ $add[0] }[ 1, 2 ] ) : () ], [ 'ca', 1, 0 ], '... the issuer comes from the cache and is marked as that' );

    # a certificate harvested twice is in the list once
    main::ca_cache_harvest($ca);
    is( scalar( grep { $_->{der} eq $ca } @CA_CACHE_CERTS ), 1, 'harvesting it again does not add it a second time' );

    # the list mirrors the directory: nothing joins it that was not stored
    unlink $file; $fresh->(); main::ca_cache_list();
    { local $REQ_WRITE_OK = 0; main::ca_cache_harvest($ca); }
    is( scalar @CA_CACHE_CERTS, 0, 'a request that may not write the cache (not same-origin) adds nothing to the list either' );
    { local $CA_CACHE_MAX = 1; $put->( 'cache/' . ( 'a' x 64 ) . '.pem', "x\n" ); main::ca_cache_harvest($ca); unlink "$dir/cache/" . ( 'a' x 64 ) . '.pem'; }
    ok( !-e $file && !@CA_CACHE_CERTS, 'a full cache (CA_CACHE_MAX): not stored, not in the list' );
    { local *Crypt::X509::not_after = sub { 1 }; main::ca_cache_harvest($ca); }
    ok( -e $file, 'an expired CA certificate is stored as before' );
    is( scalar @CA_CACHE_CERTS, 0, '... but does not join the list (the loader drops expired certificates as well)' );
    main::ca_cache_harvest($ca);
    is( scalar @CA_CACHE_CERTS, 1, 'a list that was read before the certificate was stored gets it' );
}
like( main::tool_src(), qr/decode_one\(\s*MIME::Base64::encode_base64\( \$cp->\[0\] \), \+\+\$cert_n, \$do_crl, \$cp->\[1\], 0, \$cp->\[2\] \);/,
      'the decoder page hands the "fetched via AIA" mark to decode_one (the pill on the certificate box)' );

done_testing();
