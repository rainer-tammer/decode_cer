#!/usr/bin/perl
#
# t/151-quantum-safe.t - ML-DSA, SLH-DSA and ML-KEM: names, sizes, signature
# checks, private keys, CMS recipients, JWK / JWT and OpenPGP.
#
# Up to 1.4.12 a correct chain signed with ML-DSA read "NOT VALID: signature does
# NOT verify", although the signature was never checked; the same happened to
# RSASSA-PSS, Ed25519 and Ed448. Checked here:
#   - the table of the algorithms against the list of OpenSSL,
#   - a good signature verifies, a changed one, another key and a wrong length do
#     not, and a signature that cannot be checked is neither,
#   - RSASSA-PSS and EdDSA chains,
#   - private keys: reading, encrypted or not, the match with the certificate and
#     the conversions offered,
#   - the thumbprints of RFC 9964 and a signed token; a private JWK is named so,
#   - the recipients of a CMS message that are not RSA,
#   - the keys and signatures published with RFC 9980,
#   - the stapling output of OpenSSL 4.
#
# What needs ML-DSA in OpenSSL (3.5 or later) is skipped with an older one; the
# test certificates are in t/data, no key of them exists.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 }
        or plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed';
}
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;
my ( $maj, $min ) = `$openssl version` =~ /OpenSSL\s+(\d+)\.(\d+)/;
my $PQ = ( $maj // 0 ) > 3 || ( ( $maj // 0 ) == 3 && $min >= 5 ) ? 1 : 0;

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp cust trust);
sub put { my ( $f, $t ) = @_; open my $h, '>:raw', "$d/$f" or die "$f: $!"; print $h $t; close $h; return "$d/$f" }
sub get { my $f = shift; open my $h, '<:raw', $f or die "$f: $!"; local $/; my $t = <$h>; return $t // '' }
sub sh  { my $c = shift; main::quiet_run("cd \Q$d\E && $openssl $c") == 0 or die "openssl $c failed\n" }
sub pem_of { my ( $t, $n ) = @_; return ( $t =~ /(-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----\n)/sg )[$n] }
sub der { my $p = shift; $p =~ s/-----[^\n]*-----//g; return MIME::Base64::decode_base64($p) }

#--- 1. the table ------------------------------------------------------------------------------
our ( %PQ_ALG, %ALG_OID, %CERT_SIG_WHY, %CERT_SIGNED_MEMO, @REQ_TMP, %CAP );
our ( $HAVE_OPENSSL, $HAVE_PK, $REQ_SIG_RUNS ) = ( 1, 1, 0 );
main::load_decls( main::pq_decls() );
%PQ_ALG = main::_pq_table();                        # before %SPKI_ALG, which takes the names from it
main::load_decls( '%ALG_OID', '%SIGALG', '%HASH_OID', '%EC_CURVE', '%SPKI_ALG',
    map { "sub $_" } qw(_tlv _der_oid _alg_oid _alg_name _spki_info _spki_from_cert_der _hex_bits _int_hex _curve_names
      _sig_run_limit _sig_verify_raw _pss_params _pss_hash _sig_verify_pss _cert_sig_algid cert_sig_parts cert_signed_by
      cert_sig_unchecked cert_signed_by_openssl cert_pubkey cert_pem_from_der _fp _openssl_reason _exec_timed_out _pw_file _jks_der _jks_dlen _jks_oid _der_len _pass_arg _der_items pk_spki_sha256 _nist_key_status) );
$ALG_OID{$_} = $PQ_ALG{$_}{name} for keys %PQ_ALG;
%CAP = ( version => "$maj.$min", pq => $PQ, rawin => $maj >= 3 ? 1 : 0 );
{
    no warnings qw(redefine once);
    *main::openssl_cap       = sub { return $CAP{ $_[0] } };
    *main::conv_tmp_dir      = sub { return "$d/tmp" };
    *main::_kdf_cost_problem = sub { return undef };
    # the openssl runner of the tool has its own tests: here a plain one
    *main::openssl_capture   = sub {
        my ( $args, $stdin ) = @_;
        put( 'run.in', $stdin // '' );
        my $cmd = join ' ', map { quotemeta } $openssl, @$args;
        my $rc  = system("$cmd < $d/run.in > $d/run.out 2> $d/run.err");
        return ( get("$d/run.out"), get("$d/run.err"), $rc >> 8 );
    };
}
is( scalar( keys %PQ_ALG ), 54, 'the table: 3 ML-DSA, 12 SLH-DSA, both with a pre-hash, 3 ML-KEM, 18 composites, 3 stateful' );
is( _pq_oid('ML-DSA-65'),          '2.16.840.1.101.3.4.3.18', 'ML-DSA-65 by name' );
is( _pq_oid('SLH-DSA-SHAKE-256f'), '2.16.840.1.101.3.4.3.31', 'SLH-DSA-SHAKE-256f by name' );
is( $PQ_ALG{'1.3.6.1.5.5.7.6.37'}{name}, 'MLDSA44-RSA2048-PSS-SHA256', 'the first composite of RFC 10073' );
is( $PQ_ALG{'1.3.6.1.5.5.7.6.54'}{name}, 'MLDSA87-ECDSA-P521-SHA512',  'the last one' );
is( _pq_alg('no such thing'), undef, 'an unknown name has no entry' );
is( _pq_size_text( _pq_alg('ML-DSA-65') ), '1952 bytes (ML-DSA-65, NIST security category 3)', 'the size as text' );
like( _pq_size_text( _pq_alg('ML-DSA-65'), 1951 ), qr/^1951 bytes .* malformed$/, '... a key of another length is named malformed' );
is( ( _nist_key_status('ML-DSA-44') )[0], 'acceptable', 'NIST status of ML-DSA' );
is( ( _nist_key_status('SLH-DSA-SHA2-128s') )[2], 'quantum-safe: acceptable, no end date', '... and of SLH-DSA' );
SKIP: {
    skip 'this OpenSSL has no ML-DSA', 2 unless $PQ;
    my $l = `$openssl list -signature-algorithms -kem-algorithms`;
    my %o = map { reverse split /=/ } map { /(2\.16\.840\.1\.101\.3\.4\.[34]\.\d+), .*?((?:ML|SLH)-[\w-]+), ?|(2\.16\.840\.1\.101\.3\.4\.3\.\d+), .*?(SLH-DSA[\w-]+) \}/ ? ( $1 // $3 ) . '=' . ( $2 // $4 ) : () } split /\n/, $l;
    my @mine = grep { $PQ_ALG{$_}{kind} =~ /^(?:sig|kem)$/ } sort keys %PQ_ALG;
    is( scalar @mine, 18, '18 algorithms are verified or named as a key' );
    is_deeply( [ map { "$PQ_ALG{$_}{name} $_" } grep { exists $o{ $PQ_ALG{$_}{name} } } @mine ],
               [ map { "$PQ_ALG{$_}{name} $o{ $PQ_ALG{$_}{name} }" } grep { exists $o{ $PQ_ALG{$_}{name} } } @mine ],
               'the OIDs are those of OpenSSL (' . ( scalar grep { exists $o{ $PQ_ALG{$_}{name} } } @mine ) . ' compared)' );
}

#--- 2. signatures of certificates ---------------------------------------------------------------
my $fix = get("$FindBin::Bin/data/decode/quantum-safe-certs.pem");
my ( $leaf, $ca, $root, $slh, $kem ) = map { der( pem_of( $fix, $_ ) ) } 0 .. 4;
my $bad = $leaf; substr( $bad, -100, 1 ) ^= "\x01";
my $sgn = sub { my ( $c, $i ) = @_; %CERT_SIGNED_MEMO = %CERT_SIG_WHY = (); return [ cert_signed_by( $c, $i ), cert_sig_unchecked( $c, $i ) ] };
SKIP: {
    skip 'this OpenSSL has no ML-DSA', 9 unless $PQ;
    is_deeply( $sgn->( $leaf, $ca ),   [ 1, undef ], 'ML-DSA-65: the CA signed the leaf' );
    is_deeply( $sgn->( $ca,   $root ), [ 1, undef ], '... and the root the CA' );
    is_deeply( $sgn->( $kem,  $ca ),   [ 1, undef ], '... and the CA a certificate with an ML-KEM key' );
    is_deeply( $sgn->( $slh,  $slh ),  [ 1, undef ], 'SLH-DSA: the root signed itself' );
    is_deeply( $sgn->( $bad,  $ca ),   [ 0, undef ], 'one changed bit: checked, and it does not verify' );
    is_deeply( $sgn->( $leaf, $root ), [ 0, undef ], 'another key of the same algorithm: does not verify' );
    my $runs = $REQ_SIG_RUNS;
    is_deeply( $sgn->( $leaf, $slh ),  [ 0, undef ], 'a key of another algorithm: does not verify' );
    is( $REQ_SIG_RUNS, $runs, '... and no program was started for that' );
    $REQ_SIG_RUNS = _sig_run_limit();
    like( $sgn->( $leaf, $ca )->[1], qr/^the limit of 200 such signature checks/, 'above the limit of a request: not checked, with the reason' );
    $REQ_SIG_RUNS = 0;
}
{
    local $CAP{pq} = 0; local $CAP{version} = '3.0.13';
    is_deeply( $sgn->( $leaf, $ca ), [ 0, 'OpenSSL 3.0.13 cannot check a signature with ML-DSA-65, 3.5 or later is needed' ],
               'an OpenSSL without ML-DSA: not checked, with the reason' );
}
{
    my ( $ok, $why ) = _sig_verify_raw( '1.3.6.1.5.5.7.6.45', _spki_from_cert_der($ca), 'x', 'y' );
    is( $why, 'the signature algorithm MLDSA65-ECDSA-P256-SHA512 (1.3.6.1.5.5.7.6.45) is not supported', 'a composite signature is named and not checked' );
}
put( 'x.cnf', "[req]\ndistinguished_name=dn\n[dn]\n[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n"
            . "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.acme.com\n"
            . "authorityKeyIdentifier=keyid\n" );
sh('req -new -newkey rsa:2048 -nodes -keyout l.key -subj /CN=www.acme.com -config x.cnf -out l.csr');
my @sig = ( [ 'PSS, SHA-256, salt 32', 'genrsa -out K 2048', '-sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32' ],
            [ 'PSS, SHA-384, salt 20', 'genrsa -out K 2048', '-sha384 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:20' ] );
push @sig, [ 'RSASSA-PSS key', 'genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -out K', '-sha256 -sigopt rsa_pss_saltlen:32' ],
           [ 'Ed25519', 'genpkey -algorithm ED25519 -out K', '' ], [ 'Ed448', 'genpkey -algorithm ED448 -out K', '' ] if $maj >= 3;
for my $s (@sig)
{
    ( my $gen = $s->[1] ) =~ s/K/ca.key/;
    sh($gen);
    sh("req -x509 -new -key ca.key $s->[2] -days 3000 -subj '/CN=Acme CA' -config x.cnf -extensions v3_ca -out ca.pem");
    sh("x509 -req -in l.csr -CA ca.pem -CAkey ca.key $s->[2] -days 190 -extfile x.cnf -extensions v3_leaf -set_serial 7 -out l.pem");
    my ( $c, $i ) = ( der( get("$d/l.pem") ), der( get("$d/ca.pem") ) );
    my $b = $c; substr( $b, -20, 1 ) ^= "\x01";
    is_deeply( [ $sgn->( $c, $i ), $sgn->( $b, $i ) ], [ [ 1, undef ], [ 0, undef ] ], "$s->[0]: a good signature verifies, a changed one does not" );
    put( 'pss.pem', get("$d/l.pem") . get("$d/ca.pem") ) if $s->[0] =~ /^PSS, SHA-256/;
}

#--- 3. the page: verdict, names, keys -------------------------------------------------------------
put( 't.cfg', "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nTRUSTED_CA_DIR = $d/trust\nCUSTOMER_TRUSTED_CA_DIR = $d/cust\n"
            . "ENABLE_ONLINE_CHECK = 0\nENABLE_AIA_FETCH = 0\nOPENSSL_BIN = $openssl\n" );
sub page
{
    my ( $tool, %f ) = @_;
    my ($out) = main::cgi_run( 'POST', [ map { [ $_, $f{$_} ] } sort keys %f ], cfg => "$d/t.cfg", dir => $d );
    ( my $t = $out ) =~ s/<(script|style)\b.*?<\/\1>//gs;
    $t =~ s{</t[hd]>\s*<td[^>]*>}{: }g; $t =~ s/<[^>]+>//g; $t =~ s/&ndash;/-/g; $t =~ s/&middot;/./g; $t =~ s/&#39;/'/g; $t =~ s/&amp;/&/g;
    return wantarray ? ( $t, $out, get("$d/cgi-req.err") ) : $t;
}
put( 'cust/root.pem', pem_of( $fix, 2 ) );
main::seal_trust( "$d/trust", "$d/cust" );
my $chain = join '', map { pem_of( $fix, $_ ) } 0 .. 2;
{
    my ( $t, undef, $err ) = page( 'decode', p_cert => $chain, p_query => 1 );
    like( $t, qr/Public key algorithm: ML-DSA-44 \(2\.16\.840\.1\.101\.3\.4\.3\.17\)/, 'certificate: the key algorithm by its name' );
    like( $t, qr/Public key size: 1312 bytes \(ML-DSA-44, NIST security category 2\)/, '... and its size' );
    like( $t, qr/Signature encryption algorithm: ML-DSA-65 \(/, '... the signature algorithm by its name' );
    like( $t, qr/NIST status: quantum-safe: acceptable/, '... the NIST status' );
    unlike( $t, qr/does NOT verify/, 'a correct ML-DSA chain is not called forged' );
    if ($PQ) { like( $t, qr/Overall assessment: [^A-Z]*VALID[^\n]{0,40}Trust: trusted/, '... it is trusted through the customer store' ); }
    else     { like( $t, qr/signature of the provided issuer not checked/, '... the assessment says that it was not checked' ); }
    is( $err, '', '... nothing in the error log' );
    my $b64 = MIME::Base64::encode_base64($bad);
    $t = page( 'decode', p_cert => "-----BEGIN CERTIFICATE-----\n$b64-----END CERTIFICATE-----\n" . pem_of( $fix, 1 ) . pem_of( $fix, 2 ), p_query => 1 );
    $PQ ? like( $t, qr/NOT VALID.{0,20}Trust: signature does NOT verify/s, 'a changed signature stays a failure' )
        : like( $t, qr/signature of the provided issuer not checked/, 'a changed signature cannot be told apart here, and the page says so' );
    $t = page( 'decode', p_cert => get("$d/pss.pem"), p_query => 1 );
    unlike( $t, qr/does NOT verify|NOT CHECKED/, 'a chain signed with RSASSA-PSS is checked and not called forged' );
    $t = page( 'decode', p_cert => pem_of( $fix, 4 ), p_query => 1 );
    like( $t, qr/Public key size: 1184 bytes \(ML-KEM-768, NIST security category 3\)/, 'a certificate with an ML-KEM key' );
}
SKIP: {
    skip 'this OpenSSL has no ML-DSA', 17 unless $PQ;
    sh('genpkey -algorithm ML-DSA-65 -out k.key');
    sh('pkcs8 -topk8 -v2 aes-256-cbc -in k.key -passout pass:secret12 -out k.enc');
    sh('pkey -in k.key -pubout -out k.pub');
    sh('req -x509 -new -key k.key -days 3000 -subj /CN=key.acme.com -config x.cnf -extensions v3_leaf -out k.pem');
    my ($methods) = main::tool_src() =~ /^(\{\n  no warnings qw\(redefine once\);\n  \*DecodeCer::PqKey.*?^\})/ms;
    eval $methods; die $@ if $@;                     ## no critic
    my ( $k, $why ) = _pq_key_load( get("$d/k.key") );
    ok( $k && !defined $why, 'a private ML-DSA key is read' );
    is( $k->{name}, 'ML-DSA-65', '... with its name' );
    is( $k->export_key_der('public'), der( get("$d/k.pub") ), '... and the public key that belongs to it' );
    ok( !defined( ( _pq_key_load( get("$d/l.key") ) )[0] ), 'an RSA key is none of them' );
    ok( !defined( ( _pq_key_load( get("$d/k.enc"), 'wrong' ) )[0] ), 'encrypted, wrong passphrase: not read' );
    is( ( ( _pq_key_load( get("$d/k.enc"), 'secret12' ) )[0] || {} )->{name}, 'ML-DSA-65', 'encrypted, right passphrase: read' );
    { local $CAP{pq} = 0; local $CAP{version} = '3.0.13';
      is( ( _pq_key_load( get("$d/k.key") ) )[1], 'OpenSSL 3.0.13 cannot read a key of ML-DSA-65, 3.5 or later is needed', 'an OpenSSL without ML-DSA: the reason' ); }
    my ( $t, $h ) = page( 'decode', p_cert => get("$d/k.pem") . get("$d/k.key"), p_query => 1, p_allowconv => 1 );
    like( $t, qr/Type: ML-DSA-65 private key/, 'page: the private key' );
    like( $t, qr/Private key matches certificate: yes/, '... matches its certificate' );
    my @dl = $h =~ /name="dl" value="(\w+)"/g;
    ok( ( grep { $_ eq 'pfx' } @dl ) && ( grep { $_ eq 'key_pkcs8' } @dl ), '... the conversions to PFX and PKCS#8 are offered' );
    is_deeply( [ grep { /trad/ } @dl ], [], '... a traditional form does not exist and is not offered' );
    my $secret = substr( get("$d/k.key"), 60, 50 );
    ok( index( $h, $secret ) < 0, '... and the private key is not on the page' );
    $t = page( 'csr', p_csr_go => 1, p_csr_new => 1, p_csr_cn => 'new.acme.com', p_csr_keymode => 'new', p_csr_alg => 'ML-DSA-44', p_allowconv => 1 );
    like( $t, qr/Public key algorithm: ML-DSA-44 \(/, 'a new signing request with an ML-DSA key' );
    like( $t, qr/Signature algorithm: ML-DSA-44 \(/, '... signed with it' );

    # RFC 9964, appendix A: the key of an all-zero seed and its thumbprint
    main::load_decls( map { "sub $_" } qw(_jwk_thumbprint _b64url_encode _b64url_decode _json_qstr _jwk_spki _jws_verify _der_int_hex) );
    for my $c ( [ 'ML-DSA-44', 'T4xl70S7MT6Zeq6r9V9fPJGVn76wfnXJ21-gyo0Gu6o' ], [ 'ML-DSA-65', 'Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM' ] )
    {
        sh( "genpkey -algorithm $c->[0] -pkeyopt hexseed:" . ( '00' x 32 ) . ' -out z.key' );
        sh('pkey -in z.key -pubout -out z.pub');
        my $info = _spki_info( der( get("$d/z.pub") ) );
        my $jwk  = { kty => 'AKP', alg => $c->[0], pub => _b64url_encode( $info->{subject_key} ) };
        is( _jwk_thumbprint($jwk), $c->[1], "$c->[0]: the thumbprint of RFC 9964" );
    }
    my $z = _spki_info( der( get("$d/z.pub") ) );
    is( _jwk_spki( { kty => 'AKP', alg => 'ML-DSA-65', pub => _b64url_encode( $z->{subject_key} ) } ), $z->{spki}, 'the JWK gives the same public key' );
}
SKIP: {
    skip 'JSON::PP not installed', 3 unless eval { require JSON::PP; 1 };
    my $info = _spki_info( _spki_from_cert_der($leaf) );
    ( my $pub = MIME::Base64::encode_base64( $info->{subject_key}, '' ) ) =~ tr{+/}{-_}; $pub =~ s/=+$//;
    my $t = page( 'jwk', p_jwk => 1, p_jwk_text => qq({"kty":"AKP","alg":"ML-DSA-44","pub":"$pub"}) );
    like( $t, qr/Type \/ size: AKP, 1312 bytes \(ML-DSA-44/, 'JWK: the key type AKP with its size' );
    like( $t, qr/Visibility: public key/, '... public' );
    $t = page( 'jwk', p_jwk => 1, p_jwk_text => qq({"kty":"AKP","alg":"ML-DSA-44","pub":"$pub","priv":"c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI"}) );
    like( $t, qr/Visibility: PRIVATE key/, 'a private one ("priv") is named so' );
}

#--- 4. CMS recipients -----------------------------------------------------------------------------
{
    my $c = get("$FindBin::Bin/data/decode/cms-recipients.pem");
    my @t = map { scalar page( 'cms', p_cms => 1, p_cms_text => pem_of( $c, $_ ) ) } 0 .. 3;
    like( $t[0], qr/Issuer: O=Acme Test, CN=Acme ML-DSA-65 CA\s+Serial: 0x04\s+Recipient type: key encapsulation\s+Key encapsulation: ML-KEM-768 \(/,
          'an ML-KEM recipient (RFC 9629): issuer, serial and algorithm' );
    like( $t[0], qr/Key derivation: HKDF-SHA256 \(.*?Key wrap: AES-256-WRAP \(/s, '... key derivation and key wrap' );
    like( $t[1], qr/Issuer: CN=EC user\s+Serial: 0x[0-9A-F]+\s+Recipient type: key agreement\s+Key encryption: dhSinglePass/, 'an EC recipient: key agreement' );
    like( $t[2], qr/Recipient type: password/, 'a password' );
    like( $t[3], qr/Recipient type: shared symmetric key\s+Key encryption: AES-128-WRAP/, 'a shared key' );
}

#--- 5. OpenPGP, the keys and signatures published with RFC 9980 -------------------------------------
SKIP: {
    skip 'this OpenSSL has no ML-DSA', 8 unless $PQ;
    skip 'CryptX without Ed25519 or SHA-3', 8 unless eval { require Crypt::PK::Ed25519; require Crypt::Digest::SHA3_256; 1 };
    for my $c ( [ 'rfc9980-mldsa65', 'ML-DSA-65+Ed25519 (30)' ], [ 'rfc9980-slhdsa128s', 'SLH-DSA-SHAKE-128s (32)' ] )
    {
        my ( $key, $sig ) = get("$FindBin::Bin/data/openpgp/$c->[0].asc") =~ /(-----BEGIN PGP PUBLIC.*?-----END PGP PUBLIC[^\n]*\n)(.*)/s;
        my $run = sub {
            my ($data) = @_;
            my ($out) = main::cgi_run( 'POST', [ [ p_pgp => 1 ], [ p_pgp_text => $key ], [ p_pgp_sigtext => $sig ], [ p_pgp_datafile => $data, 'd.txt' ] ],
                                       cfg => "$d/t.cfg", dir => $d );
            $out =~ s/<[^>]+>/ /g; $out =~ s/&ndash;/-/g; $out =~ s/\s+/ /g; return $out };
        my $t = $run->("Testing\n");
        like( $t, qr/\Q$c->[1]\E/, "$c->[1]: named" );
        like( $t, qr/\(SHA\S+, 3 of 3 valid\)/, '... its self-signatures verify' );
        like( $t, qr/VALID - the file was signed by this key/, '... and so does the signature of a file' );
        like( $run->("Testing2\n"), qr/FAILED - the file does not match the signature/, '... but not for another file' );
    }
}

#--- 6. OpenSSL 4 ----------------------------------------------------------------------------------
{
    main::load_decls( 'sub _parse_sclient_staple', 'sub _parse_openssl_date' );
    my $r = "======================================\nOCSP Response Data:\n    OCSP Response Status: successful (0x0)\n    Certificate ID:\n"
          . "      Hash Algorithm: sha1\n      Issuer Name Hash: 00\n      Issuer Key Hash: 00\n      Serial Number: 0A1B\n    Cert Status: good\n"
          . "    This Update: Jan  1 09:19:12 2027 GMT\n    Next Update: Jan  6 09:19:12 2027 GMT\n======================================\n";
    my $get = sub { my $o = _parse_sclient_staple( $_[0] ); return join '/', map { $_ // '-' } @{$o}{qw(staple staple_serial)} };
    is( $get->("OCSP response: \n$r"),                                  'good/0A1B', 'a stapled response, OpenSSL 3' );
    is( $get->("OCSP responses: number of responses: 1\n$r"),           'good/0A1B', '... OpenSSL 4' );
    ( my $second = $r ) =~ s/good/revoked/; $second =~ s/0A1B/0C/;
    is( $get->("OCSP responses: number of responses: 2\n$r\n$second"),  'good/0A1B', '... several: the one of the server certificate' );
    is( $get->("OCSP response: no response sent\n"),                    'none/-',    'nothing stapled, OpenSSL 3' );
    is( $get->("OCSP responses: no responses sent\n"),                  'none/-',    '... OpenSSL 4, TLS 1.3' );
    is( $get->("OCSP response: no OCSP response received\n"),           'none/-',    '... OpenSSL 4, TLS 1.2' );
    is( $get->("OCSP responses: number of responses: 2no OCSP response to print\n\n$second"), 'none/-', '... none for the server certificate, one for a CA' );
}
main::unseal_trust( "$d/trust", "$d/cust" );
done_testing();
