#
# t/109-decode-additions.t - the Decode box's newer block types: bare public
# keys (SPKI and PKCS#1; RSA, EC, DSA, Ed25519, X25519), Ed25519 / Ed448 private
# keys, the OpenSSL trust settings of a TRUSTED CERTIFICATE, DH / X9.42 DH / EC
# parameters (known groups, safe primes, explicit curves), saved OCSP responses
# (parse, certificate match, freshness, signature check) and the recognition of
# uploaded binary DER. Fixtures in t/data/decode/ are public material made with
# OpenSSL 3; the private keys this test needs are generated on the fly.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

BEGIN {
    *CGI::escapeHTML = sub {
        my $s = $_[0]; return '' unless defined $s;
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s =~ s/'/&#39;/g; $s;
    } unless defined &CGI::escapeHTML;
}

plan skip_all => 'CryptX not installed' unless eval { require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::PK::DSA; 1 };

require "$FindBin::Bin/testlib.pl";
main::load_decls( main::kdf_decls() );
require MIME::Base64;
require Digest::SHA;
my $HAVE_X509 = eval { require Crypt::X509; 1 } ? 1 : 0;      # the delegated-responder checks read the EKU with it

our ( $HAVE_PK, $HAVE_OPENSSL, $OPENSSL, @PDF_KEY_ROWS, @REQ_CERT_DERS, %REQ_CERT_AUX ) = ( 1, 0, '' );
our ( %CERT_SIGNED_MEMO, %OCSP_REASON );
main::load_decls(
    ( map { "%$_" } qw(SPKI_ALG DH_KNOWN_GROUP OCSP_RESP_STATUS OCSP_REASON OCSP_CERTID_HASH EC_CURVE EC_CURVE_INFO EKU_NAME SIGALG DN_ATTR) ),
    'sub esc', 'sub row', 'sub row_text', 'sub row_copy', 'sub _tlv', 'sub _der_oid', 'sub _der_len', 'sub _fp',
    'sub _der_items', 'sub _int_hex', 'sub _hex_bits', 'sub _curve_names', 'sub _spki_info', 'sub _pkcs1_pub_to_spki',
    'sub extract_pubkey_blocks', 'sub _pubkey_block_spki', 'sub _pubkey_warnings', 'sub _warn_lines', 'sub _pubkey_headline',
    'sub _nist_key_status', 'sub _nist_row', 'sub _classic_ok',
    'sub decode_pubkey', 'sub _cert_aux_parse', 'sub _aux_purposes', 'sub _cert_aux_rows', 'sub extract_blocks',
    'sub extract_param_blocks', 'sub _dh_safe_prime_check', 'sub decode_dhparams', 'sub decode_ecparams', 'sub _ec_size_warning',
    'sub extract_ocsp_blocks', 'sub _der_time', 'sub _ocsp_exts', 'sub _ocsp_resp_parse', 'sub _is_ocsp_resp_der',
    'sub _cert_ocsp_parts', 'sub _ocsp_hash', 'sub _ocsp_sig_ok', 'sub _ocsp_signer_check', 'sub _ocsp_match_cert',
    'sub _ocsp_freshness', 'sub _ocsp_status_html', 'sub decode_ocsp_resp', 'sub _der_kind', 'sub _attr_short', 'sub _dn_string',
    'sub _spki_from_cert_der', 'sub cert_pubkey', 'sub _pk_edx_classes', 'sub pk_spki_sha256', 'sub ec_spki_sha256',
    'sub key_pem_spki_sha256', 'sub decode_key', 'sub _spki_hex_pin', 'sub cert_sig_parts', 'sub cert_signed_by', 'sub cert_sig_unchecked',
);
no warnings 'redefine', 'once';
*main::ca_cache_list       = sub { [] };
*main::customer_trust_ders = sub { [] };
*main::_pdf_obj_add        = sub { return };   # the rows for the PDF report: t/144
use warnings 'redefine', 'once';

my $D = "$FindBin::Bin/data/decode";
sub slurp { my $f = shift; open my $fh, '<:raw', "$D/$f" or die "$D/$f: $!"; local $/; my $d = <$fh>; return $d; }
sub pemder { my $t = shift; $t =~ s/-----[^-]+-----//g; return MIME::Base64::decode_base64($t); }
sub rows { my $h = shift; my %r; $r{$1} = $2 while $h =~ m{<tr><th>(.*?)</th><td>(.*?)</td></tr>}gs; return \%r; }
sub txt  { my $s = shift // ''; $s =~ s/<[^>]+>//g; $s =~ s/&ndash;/-/g; $s =~ s/&lt;/</g; $s =~ s/&gt;/>/g; $s =~ s/&amp;/&/g; return $s; }

#--- public keys --------------------------------------------------------------
{
    my ($b) = extract_pubkey_blocks( slurp('pub-rsa2048.pem') );
    my $k = _spki_info( _pubkey_block_spki(@$b) );
    is( $k->{type}, 'RSA', 'SPKI: RSA' );
    is( $k->{bits}, 2048, 'SPKI: 2048 bits' );
    is( $k->{e}, '10001', 'SPKI: exponent 65537' );
    is( uc Digest::SHA::sha256_hex( _pubkey_block_spki(@$b) ), '6EE830A114A83ADBAE724C8235026F956148AFE8FFF99892E61EFEFF9338BBFF',
        'SPKI SHA-256 matches openssl (and the leaf certificate)' );
    my $h = decode_pubkey( @$b, 1 );
    like( $h, qr/Public key #1<\/span><span class="cn">RSA 2048-bit/, 'html: Public key #1 RSA 2048-bit' );
    unlike( $h, qr/Security warnings/, 'RSA 2048: no warning' );
    # warnings are shown in the red of the certificate box's warnings
    like( _warn_lines( 'a <b>', 'c' ), qr{\A<span class="st-failed">&#9888; a &lt;b&gt;<br>&#9888; c</span>\z},
          '_warn_lines: red, one line per warning, escaped' );
}
{
    my ($b) = extract_pubkey_blocks( slurp('pub-rsa1024-pkcs1.pem') );
    is( $b->[0], 'RSA PUBLIC KEY', 'PKCS#1 block label' );
    my $k = _spki_info( _pubkey_block_spki(@$b) );
    is( $k->{bits}, 1024, 'PKCS#1 wrapped into an SPKI: 1024 bits' );
    is( uc Digest::SHA::sha256_hex( _pubkey_block_spki(@$b) ), '01D6996A7699ED731BAE34596D0661E968C72436A77846453D80E18D09C7E26F',
        'PKCS#1: SPKI SHA-256 as openssl pkey -pubout' );
    like( decode_pubkey( @$b, 2 ), qr/weak RSA key \(1024 bits &lt; 2048\)/, 'RSA 1024: warning' );
}
{
    my %want = ( 'pub-ec-p256.pem' => [ 'EC', 'NIST P-256', 256 ], 'pub-ed25519.pem' => [ 'Ed25519', undef, 255 ],
                 'pub-x25519.pem' => [ 'X25519', undef, 255 ], 'pub-dsa2048.pem' => [ 'DSA', undef, 2048 ] );
    for my $f ( sort keys %want )
    {
        my ($b) = extract_pubkey_blocks( slurp($f) );
        my $k = _spki_info( _pubkey_block_spki(@$b) );
        is( $k->{type}, $want{$f}[0], "$f: type" );
        is( $k->{curve}, $want{$f}[1], "$f: curve" ) if defined $want{$f}[1];
        is( $k->{bits}, $want{$f}[2], "$f: size" );
    }
    my ($b) = extract_pubkey_blocks( slurp('pub-dsa2048.pem') );
    like( decode_pubkey( @$b, 1 ), qr/DSA is no longer approved/, 'DSA: deprecation warning' );
    ($b) = extract_pubkey_blocks( slurp('pub-x25519.pem') );
    like( decode_pubkey( @$b, 1 ), qr/key agreement only/, 'X25519: key agreement only' );
}

#--- Ed25519 / Ed448 private keys ---------------------------------------------
SKIP: {
    skip 'Crypt::PK::Ed25519 not available', 3 unless eval { require Crypt::PK::Ed25519; 1 };
    my $k = Crypt::PK::Ed25519->new->generate_key;
    my $pem = $k->export_key_pem('private');
    my $h = decode_key( $pem, 'PRIVATE KEY', 1, undef );
    like( $h, qr/Private key #1<\/span><span class="cn">Ed25519/, 'Ed25519 PKCS#8 private key decoded' );
    my $spki = $k->export_key_der('public');
    like( $h, qr/\Q${\ uc Digest::SHA::sha256_hex($spki)}\E/, 'Ed25519: SPKI SHA-256 shown' );
    is( key_pem_spki_sha256($pem), uc Digest::SHA::sha256_hex($spki), 'Ed25519: key SPKI hash for the match section' );
}
SKIP: {
    skip 'Crypt::PK::Ed448 not available', 1 unless eval { require Crypt::PK::Ed448; 1 };
    my $k = Crypt::PK::Ed448->new->generate_key;
    like( decode_key( $k->export_key_pem('private'), 'PRIVATE KEY', 1, undef ), qr/class="cn">Ed448/, 'Ed448 PKCS#8 private key decoded' );
}

#--- TRUSTED CERTIFICATE -------------------------------------------------------
{
    %REQ_CERT_AUX = ();
    my @b = extract_blocks( slurp('ca-trusted.pem') );
    is( scalar @b, 1, 'TRUSTED CERTIFICATE: one block' );
    is( $b[0][0], 'CERTIFICATE', 'passed on as a plain CERTIFICATE' );
    my $der = MIME::Base64::decode_base64( $b[0][1] );
    is( _fp($der), _fp( pemder( slurp('ca.pem') ) ), 'the certificate part equals the plain certificate' );
    my $aux = $REQ_CERT_AUX{ _fp($der) };
    is_deeply( $aux->{trust}, [ '1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2' ], 'trusted uses: serverAuth, clientAuth' );
    is_deeply( $aux->{reject}, [ '1.3.6.1.5.5.7.3.4' ], 'rejected use: emailProtection' );
    is( $aux->{alias}, 'Acme Root', 'alias' );
    my ( $rows, $note ) = _cert_aux_rows($aux);
    like( $rows, qr/TLS Web Server Authentication, TLS Web Client Authentication/, 'html: trusted uses' );
    like( $note, qr/only OpenSSL reads them/, 'html: note' );
}

#--- DH / EC parameters ---------------------------------------------------------
{
    my ($b) = extract_param_blocks( slurp('dh-ffdhe2048.pem') );
    my $r = rows( decode_dhparams( @$b, 1 ) );
    like( txt( $r->{'Known group'} ), qr/^ffdhe2048/, 'ffdhe2048 recognised' );
    is( txt( $r->{'Prime size'} ), '2048 bits', 'ffdhe2048: 2048 bits' );
    ok( !$r->{'Security warnings'}, 'ffdhe2048: no warning' );
    ($b) = extract_param_blocks( slurp('dh-1024.pem') );
    $r = rows( decode_dhparams( @$b, 2 ) );
    like( txt( $r->{'Security warnings'} ), qr/weak DH group \(1024 bits\) - within reach of a one-time precomputation/, '1024-bit DH: warning' );
    like( txt( $r->{'Safe prime'} ), qr/not checked/, 'safe-prime check skipped without OpenSSL' );
    ($b) = extract_param_blocks( slurp('dhx-rfc5114-2048-256.pem') );
    is( $b->[0], 'X9.42 DH PARAMETERS', 'X9.42 label' );
    $r = rows( decode_dhparams( @$b, 3 ) );
    like( txt( $r->{'Known group'} ), qr/RFC 5114 group 24/, 'RFC 5114 group recognised' );
    is( txt( $r->{'Subgroup order q'} ), '256 bits', 'X9.42: q size, divides p-1' );
    like( txt( $r->{'Security warnings'} ), qr/RFC 8247 says not to use it/, 'RFC 5114: warning' );
    ($b) = extract_param_blocks( slurp('ec-p256.pem') );
    $r = rows( decode_ecparams( $b->[1], 1 ) );
    like( txt( $r->{Curve} ), qr/prime256v1 .*NIST P-256 \(1\.2\.840\.10045\.3\.1\.7\)/, 'EC named curve P-256' );
    ($b) = extract_param_blocks( slurp('ec-p256-explicit.pem') );
    $r = rows( decode_ecparams( $b->[1], 2 ) );
    is( txt( $r->{Encoding} ), 'explicit parameters', 'explicit EC parameters' );
    is( txt( $r->{'Field size'} ), '256 bits', 'explicit EC parameters: field size' );
    like( txt( $r->{'Security warnings'} ), qr/CVE-2020-0601/, 'explicit EC parameters: warning' );
}

#--- OCSP responses -----------------------------------------------------------
{
    my $leaf = pemder( slurp('leaf.pem') );
    my $ca   = pemder( slurp('ca.pem') );
    my $meta = [ { idx => 1, cn => 'www.acme.com', der => $leaf }, { idx => 2, cn => 'Acme Root', der => $ca } ];
    my $r = _ocsp_resp_parse( slurp('ocsp-good.der') );
    is( $r->{status}, 0, 'OCSP good: status successful' );
    is( $r->{single}[0]{status}, 'good', 'OCSP good: certificate good' );
    is( $r->{single}[0]{serial}, '28C98F2E7A5A06C281E8E6672424CDA8D85285FD', 'OCSP good: serial' );
    is( _dn_string( $r->{rid_name} ), 'CN=Acme Root', 'OCSP good: responder by name' );
    is( _ocsp_match_cert( $r->{single}[0], $meta )->{idx}, 1, 'OCSP good: matches the leaf (serial + issuer name hash)' );
    is( _ocsp_signer_check( $r, $meta, $meta->[0] )->{verdict}, 'valid', 'OCSP good: signed by the issuing CA, VALID' );
    # the CA certificate travels in the response: that alone proves nothing
    my $alone = _ocsp_signer_check( $r, [] );
    is( $alone->{verdict}, 'unchecked', 'OCSP good, response alone: an embedded CA certificate is not an anchor' );
    like( $alone->{detail}, qr/carried in the response itself/, 'OCSP good, response alone: says why' );
    # with the certificate it is about, the embedded CA is tied to it by the certificate's own signature
    my $lm = [ { idx => 1, cn => 'www.acme.com', der => $leaf } ];
    is( _ocsp_signer_check( $r, $lm, $lm->[0] )->{verdict}, 'valid', 'OCSP good with the leaf only: the embedded CA signed the leaf, VALID' );
    my ( $c, $t ) = _ocsp_freshness( $r->{single}[0], $r->{single}[0]{this} + 3600 );
    is( $c, 'st-success', 'OCSP good: current an hour after thisUpdate' );
    ( $c, $t ) = _ocsp_freshness( $r->{single}[0], $r->{single}[0]{next} + 2 * 86400 );
    like( $t, qr/stale/, 'OCSP good: stale after nextUpdate' );
    $r = _ocsp_resp_parse( slurp('ocsp-revoked.der') );
    is( $r->{single}[0]{status}, 'revoked', 'OCSP revoked: status' );
    is( $OCSP_REASON{ $r->{single}[0]{reason} }, 'keyCompromise', 'OCSP revoked: reason' );
    $r = _ocsp_resp_parse( slurp('ocsp-bad-signature.der') );
    is( _ocsp_signer_check( $r, $meta )->{verdict}, 'failed', 'OCSP with a damaged signature: FAILED' );
    is( _ocsp_signer_check( $r, [] )->{verdict}, 'unchecked', 'OCSP without the issuer: not checked' );
    my $h = decode_ocsp_resp( slurp('ocsp-good.der'), 1, $meta );
    like( $h, qr/OCSP response #1<\/span><span class="cn">good \S+ www\.acme\.com/, 'html: OCSP heading' );
    like( $h, qr/tier-good">VALID/, 'html: VALID' );
    ok( !_ocsp_resp_parse("\x30\x03\x02\x01\x00"), 'not an OCSP response' );

    # a look-alike CA: same name, another key, "good" for the leaf's serial
    $r = _ocsp_resp_parse( slurp('ocsp-lookalike-ca.der') );
    is( _ocsp_match_cert( $r->{single}[0], $meta )->{idx}, 1, 'look-alike CA: serial and issuer name match the leaf' );
    my $v = _ocsp_signer_check( $r, $meta, $meta->[0] );
    is( $v->{verdict}, 'unauthorized', 'look-alike CA: NOT AUTHORISED - its key did not sign the leaf' );
    like( $v->{detail}, qr/did not sign Certificate #1/, 'look-alike CA: reason given' );
    is( _ocsp_signer_check( $r, [] )->{verdict}, 'unchecked', 'look-alike CA, response alone: not checked' );
    like( decode_ocsp_resp( slurp('ocsp-lookalike-ca.der'), 1, $meta ), qr/tier-weak">NOT AUTHORISED/, 'html: look-alike CA is not shown as VALID' );

  SKIP: {
    skip 'Crypt::X509 not installed', 10 unless $HAVE_X509;
    # delegated responder (RFC 6960, 4.2.2.2): OCSP Signing EKU, issued by the CA
    my $resp = pemder( slurp('ocsp-responder.pem') );
    $r = _ocsp_resp_parse( slurp('ocsp-delegated.der') );
    $v = _ocsp_signer_check( $r, $meta, $meta->[0] );
    is( $v->{verdict}, 'valid', 'delegated responder (embedded): VALID' );
    like( $v->{signer}, qr/delegated responder .*Acme OCSP Responder.*embedded in the response.*issued by CN=Acme Root/, 'delegated responder: signer described' );
    is( _ocsp_signer_check( $r, $lm, $lm->[0] )->{verdict}, 'unchecked', 'delegated responder without the CA: not checked' );
    $r = _ocsp_resp_parse( slurp('ocsp-delegated-nocerts.der') );
    $v = _ocsp_signer_check( $r, $meta, $meta->[0] );
    is( $v->{verdict}, 'unchecked', 'delegated responder, certificate nowhere: not checked (not FAILED)' );
    like( $v->{detail}, qr/delegated responder whose certificate is neither in the response nor in the input/, 'delegated responder, certificate nowhere: says so' );
    my $meta3 = [ @$meta, { idx => 3, cn => 'Acme OCSP Responder', der => $resp } ];
    $v = _ocsp_signer_check( $r, $meta3, $meta3->[0] );
    is( $v->{verdict}, 'valid', 'delegated responder given in the input: VALID' );
    like( $v->{signer}, qr/from this input/, 'delegated responder given in the input: described' );
    $r = _ocsp_resp_parse( slurp('ocsp-delegated-noeku.der') );
    $v = _ocsp_signer_check( $r, $meta, $meta->[0] );
    is( $v->{verdict}, 'unauthorized', 'delegated responder without the OCSP Signing EKU: NOT AUTHORISED' );
    # the responder certificate must be valid when the response is produced
    $r = _ocsp_resp_parse( slurp('ocsp-delegated.der') );
    $r->{produced} += 20 * 365 * 86400;
    $v = _ocsp_signer_check( $r, $meta, $meta->[0] );
    is( $v->{verdict}, 'unauthorized', 'delegated responder certificate expired at producedAt: NOT AUTHORISED' );
    like( $v->{detail}, qr/not valid when the response was produced/, 'expired responder certificate: reason given' );
  }

    # a response for many certificates: the table is bounded, the status is never guessed
    is( _ocsp_status_html( { status => 'invalid' } ), '<span class="st-failed">invalid</span> <span class="rev-detail">(the status is none of good, revoked or unknown)</span>',
        'an unrecognised certStatus is shown as invalid, not as revoked' );
}

#--- bounds --------------------------------------------------------------------
{
    my $der = "\x30\x82\x27\x10" . ( "\x05\x00" x 5000 );
    my ($top) = _der_items($der);
    is( scalar( () = _der_items( $top->{c} ) ), 4096, '_der_items stops after 4096 items' );
    like( _aux_purposes( [ map { "1.2.3.$_" } 1 .. 60 ] ), qr/1\.2\.3\.40\)<\/span>.*and 20 more/s, 'trust settings: a long purpose list is cut' );
    unlike( _aux_purposes( [ map { "1.2.3.$_" } 1 .. 60 ] ), qr/1\.2\.3\.41/, 'trust settings: entries past the cut are not printed' );

    # DH parameters with an oversized "prime": size shown, no arithmetic
    sub t_len { my $n = shift; return $n < 128 ? chr($n) : $n < 256 ? "\x81" . chr($n) : $n < 65536 ? "\x82" . pack( 'n', $n ) : "\x83" . substr( pack( 'N', $n ), 1 ); }
    sub t_tlv { my ( $t, $c ) = @_; return chr($t) . t_len( length $c ) . $c; }
    my $bigp = "\x00\xff" . ( "\xab" x 2500 ) . "\x01";                       # 20016 bits
    my $h = decode_dhparams( 'DH PARAMETERS', t_tlv( 0x30, t_tlv( 2, $bigp ) . t_tlv( 2, "\x02" ) ), 1 );
    my $r = rows($h);
    is( txt( $r->{'Prime size'} ), '20016 bits', 'oversized DH prime: size shown' );
    like( txt( $r->{Checks} ), qr/not done: the prime is larger than 16384 bits/, 'oversized DH prime: checks skipped' );
    like( txt( $r->{'Prime p'} ), qr/not shown/, 'oversized DH prime: value not printed' );
    # generator rules: 2 <= g <= p-2
    my $p23 = "\x17";
    for my $c ( [ "\x01", 1 ], [ "\x16", 1 ], [ "\x18", 1 ], [ "\x02", 0 ], [ "\x15", 0 ] )
    {
        my $w = txt( rows( decode_dhparams( 'DH PARAMETERS', t_tlv( 0x30, t_tlv( 2, $p23 ) . t_tlv( 2, $c->[0] ) ), 1 ) )->{'Security warnings'} );
        is( ( $w =~ /invalid generator/ ? 1 : 0 ), $c->[1], 'generator ' . ord( $c->[0] ) . ' with p = 23: ' . ( $c->[1] ? 'invalid' : 'accepted' ) );
    }
    # warning wording by size
    like( _ec_size_warning( 'secp192r1', 192 ), qr/^weak EC curve .* below 112-bit security/, 'EC curve below 224 bits: weak' );
    like( _ec_size_warning( 'NIST P-224', 224 ), qr/^small EC curve .* about 112-bit security/, 'EC P-224: small, not weak' );
    # a public key whose length does not fit its type
    my $ed = pemder( slurp('pub-ed25519.pem') );
    my $short = substr( $ed, 0, 11 ) . "\x00" . ( 'A' x 20 );                  # 20-byte "Ed25519" key
    substr( $short, 1, 1 ) = chr( length($short) - 2 ); substr( $short, 10, 1 ) = chr(21);
    my $k = _spki_info($short);
    like( join( ' | ', _pubkey_warnings($k) ), qr/not 32 bytes long/, 'Ed25519 key of the wrong length: warned' ) if $k;
    ok( $k, 'short Ed25519 SPKI still parses' );
    # DSA parameters ( p, q, g ) are not X9.42 DH parameters ( p, g, q )
    my $p1024 = "\x00\xc1" . ( "\x5a" x 126 ) . "\x0b";
    my $q160  = "\x00\xe9" . ( "\x11" x 19 );
    my $g1023 = "\x7f" . ( "\x33" x 127 );
    ok( !defined _der_kind( t_tlv( 0x30, t_tlv( 2, $p1024 ) . t_tlv( 2, $q160 ) . t_tlv( 2, $g1023 ) ) ), 'DER: DSA parameters (p, q, g) are not taken for X9.42 DH' );
    is( _der_kind( t_tlv( 0x30, t_tlv( 2, $p1024 ) . t_tlv( 2, $g1023 ) . t_tlv( 2, $q160 ) ) ), 'X9.42 DH PARAMETERS', 'DER: X9.42 (p, g, q) recognised' );
    is( _der_kind( t_tlv( 0x30, t_tlv( 2, $p1024 ) . t_tlv( 2, "\x02" ) . t_tlv( 2, $g1023 ) ) ), 'X9.42 DH PARAMETERS', 'DER: X9.42 with a small generator recognised' );
}

#--- binary DER recognition ---------------------------------------------------
{
    is( _der_kind( slurp('ocsp-good.der') ), 'OCSP RESPONSE', 'DER: OCSP response' );
    is( _der_kind( pemder( slurp('pub-rsa2048.pem') ) ), 'PUBLIC KEY', 'DER: SPKI' );
    is( _der_kind( pemder( slurp('pub-rsa1024-pkcs1.pem') ) ), 'RSA PUBLIC KEY', 'DER: PKCS#1 RSA public key' );
    is( _der_kind( pemder( slurp('dh-ffdhe2048.pem') ) ), 'DH PARAMETERS', 'DER: DH parameters' );
    is( _der_kind( pemder( slurp('dhx-rfc5114-2048-256.pem') ) ), 'X9.42 DH PARAMETERS', 'DER: X9.42 DH parameters' );
    is( _der_kind( pemder( slurp('ec-p256.pem') ) ), 'EC PARAMETERS', 'DER: EC named-curve parameters' );
    ok( !defined _der_kind( pemder( slurp('leaf.pem') ) ), 'DER: a certificate is left to openssl' );
    ok( !defined _der_kind("-----BEGIN CERTIFICATE-----\n"), 'text: not DER' );
}

#--- where a private key comes from ----------------------------------------------
# "Stored encrypted" is about a pasted PEM key. A key out of a PFX or a keystore
# reached decode_key() unpacked and read "no", although the file protects it.
{
    my $k = Crypt::PK::RSA->new; $k->generate_key( 256, 65537 );
    my $pem = $k->export_key_pem('private');
    like( decode_key( $pem, 'RSA PRIVATE KEY', 1, undef ), qr{<th>Stored encrypted</th><td><span class="st-success">no</span>}, 'pasted key: "Stored encrypted"' );
    my $h = decode_key( $pem, 'RSA PRIVATE KEY', 1, undef, 'the PKCS#12 / PFX file' );
    like( $h, qr{<th>Source</th><td[^>]*>.*?the PKCS#12 / PFX file}, 'key out of a PFX: its source' );
    unlike( $h, qr/Stored encrypted/, '... and no statement about encryption' );
}

done_testing();
