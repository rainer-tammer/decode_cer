#
# t/110-jwt.t - the JWT / JWS decoder: token splitting (compact, JSON general /
# flattened, JWE, "Bearer" prefix), key input (JWKS, PEM public key,
# certificate; private and symmetric keys refused), signature verification for
# RS256, PS256, ES256 / ES384 / ES512, EdDSA (Ed25519, Ed448) and HS256, kid
# selection, the token's own x5c, time checks, the security notes and the
# rendered HTML. The fixtures in t/data/jwt/ were made with the Node "jose"
# library (an independent implementation); they hold public keys and tokens
# only, plus a dummy HMAC test key.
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

plan skip_all => 'JSON::PP / CryptX not installed'
    unless eval { require JSON::PP; require Crypt::PK::RSA; require Crypt::PK::ECC; require Crypt::Mac::HMAC; 1 };

require "$FindBin::Bin/testlib.pl";
require MIME::Base64;
require Digest::SHA;

our ( $ENABLE_JWT, $HAVE_JSON, $HAVE_PK ) = ( 1, 1, 1 );
our %REQ_CERT_AUX;
my $src = main::tool_src();
my @subs = $src =~ /^sub (_?jw[st]_\w+|_looks_like_jwt)\b/mg;
ok( scalar(@subs) >= 12, 'found the JWT subs (' . scalar(@subs) . ')' );
main::load_decls(
    ( map { "%$_" } qw(JWS_ALG JWS_ES_CURVE JWT_CLAIM JWT_TIME_CLAIM SPKI_ALG EC_CURVE EC_CURVE_INFO EKU_NAME) ),
    '$JWT_MAX_TOKENS', '$JWT_SKEW',
    'sub esc', 'sub row', 'sub row_text', 'sub row_copy', 'sub _issue_notes_section', 'sub _tlv', 'sub _der_oid',
    'sub _der_len', 'sub _der_int_hex', 'sub _b64url_decode', 'sub _b64url_encode', 'sub _json_qstr', 'sub _jwk_thumbprint',
    'sub _jwk_spki', 'sub _der_items', 'sub _int_hex', 'sub _hex_bits', 'sub _curve_names', 'sub _spki_info',
    'sub _pkcs1_pub_to_spki', 'sub extract_pubkey_blocks', 'sub _pubkey_block_spki', 'sub _pubkey_headline',
    'sub extract_blocks', 'sub _spki_from_cert_der', 'sub _cert_aux_parse', 'sub _fp', 'sub _x5c_problem', 'sub _der_complete',
    ( map { "sub $_" } grep { $_ ne 'jwt_decode_page' && $_ ne '_form_jwt' } @subs ),
);
no warnings 'redefine', 'once';
*main::cert_cn_selfsigned = sub { ('jwt-signer.acme.com') };
*main::cert_pem_from_der  = sub { '' };
use warnings 'redefine', 'once';

my $D = "$FindBin::Bin/data/jwt";
my $fx = do { local $/; open my $f, '<', "$D/fixtures.json" or die; JSON::PP->new->decode(<$f>) };
my $T  = $fx->{tokens};
my $jwks = JSON::PP->new->encode( $fx->{jwks} );
my $NOW = 1798497000 + 600;            # 10 minutes after iat: inside the 1 h window

sub tok1 { my ( $toks, $err ) = _jwt_tokens(shift); die $err if $err; return $toks->[0]; }
sub ev   { my ( $tok, $keytxt, $secret, $now ) = @_;
           my ( $keys, $kerr ) = _jwt_keys( $keytxt // '' ); die $kerr if $kerr;
           return _jwt_evaluate( tok1($tok), $keys, $secret, $now // $NOW ); }
sub titles { join ' | ', map { $_->{title} } @{ $_[0]{issues} } }

#--- splitting ----------------------------------------------------------------
{
    my ( $t, $e ) = _jwt_tokens( "Authorization: Bearer $T->{ES256}\n$T->{RS256}" );
    is( scalar @$t, 2, 'two tokens, Bearer prefix dropped' );
    is( $t->[0]{kind}, 'jws', 'compact JWS' );
    ( $t, $e ) = _jwt_tokens( $T->{jwe} );
    is( $t->[0]{kind}, 'jwe', 'five parts: JWE' );
    ( $t, $e ) = _jwt_tokens( JSON::PP->new->encode( $fx->{general} ) );
    is( scalar @$t, 2, 'general JSON serialization: one entry per signature' );
    like( $t->[0]{ser}, qr/general.*signature 1 of 2/, 'general JSON serialization labelled' );
    ( $t, $e ) = _jwt_tokens('hello world');
    like( $e, qr/No token found/, 'no token in plain text' );
    ok( _looks_like_jwt( $T->{ES256} ), '_looks_like_jwt: compact token' );
    ok( !_looks_like_jwt("-----BEGIN CERTIFICATE-----\nMIIB\n"), '_looks_like_jwt: not a PEM block' );
}

#--- keys ---------------------------------------------------------------------
{
    my ( $k, $e ) = _jwt_keys($jwks);
    is( scalar @$k, 7, 'JWKS: seven public keys' );
    ( $k, $e ) = _jwt_keys('{"kty":"oct","k":"c2VjcmV0"}');
    like( $e, qr/symmetric JWK/, 'symmetric JWK refused' );
    ( $k, $e ) = _jwt_keys('{"kty":"EC","crv":"P-256","x":"AA","y":"AA","d":"AA"}');
    like( $e, qr/private JWK/, 'private JWK refused' );
    ( $k, $e ) = _jwt_keys("-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n");
    like( $e, qr/private key/, 'PEM private key refused' );
}

#--- verification, every algorithm --------------------------------------------
for my $name (qw(RS256 PS256 ES256 ES384 ES512 EdDSA EdDSA448))
{
  SKIP: {
    skip 'Crypt::PK::Ed448 not available', 2 if $name eq 'EdDSA448' && !eval { require Crypt::PK::Ed448; 1 };
    my $e = ev( $T->{$name}, $jwks );
    is( $e->{verify}, 'valid', "$name: signature verifies with the JWKS key" );
    is( $e->{verdict}, 'VALID', "$name: assessed VALID" );
  }
}
{
    my $e = ev( $T->{ES256}, $jwks );
    is( $e->{kid_found}, 1, 'kid found in the JWKS' );
    is( $e->{key}{kid}, 'k-ES256', 'the key picked by kid' );
    ( my $bad = $T->{ES256} ) =~ s/(.)$/$1 eq 'A' ? 'B' : 'A'/e;
    $e = ev( $bad, $jwks );
    is( $e->{verify}, 'failed', 'tampered signature: FAILED' );
    is( $e->{verdict}, 'FAILED', 'tampered signature: assessed FAILED' );
    my $pem = do { local $/; open my $f, '<', "$D/rs256-pub.pem"; <$f> };
    $e = ev( $T->{'RS256-nokid'}, $pem );
    is( $e->{verify}, 'valid', 'RS256 token without kid verifies with a PEM public key' );
    $e = ev( $T->{ES256}, $pem );
    like( $e->{verify_txt}, qr/needs an EC key/, 'wrong key type: not checked, with the reason' );
    $e = ev( $T->{ES256} );
    is( $e->{verdict}, 'NOT CHECKED', 'no key: NOT CHECKED' );
    like( titles($e), qr/Signature not checked/, 'no key: security note' );
}
{
    my $e = ev( $T->{HS256}, '', $fx->{hmac_test_key} );
    is( $e->{verify}, 'valid', 'HS256 verifies with the secret' );
    unlike( titles($e), qr/shorter than the hash/, '32-byte HMAC key: no length note' );
    $e = ev( $T->{HS256}, '', 'short' );
    is( $e->{verify}, 'failed', 'HS256 with a wrong secret: FAILED' );
    like( titles($e), qr/HMAC secret shorter than the hash/, 'short secret noted' );
    $e = ev( $T->{HS256} );
    like( $e->{verify_txt}, qr/needs the shared secret/, 'HS256 without a secret: not checked' );
}
{
    my $e = ev( $T->{x5c} );
    is( $e->{verify}, 'valid', 'x5c token verifies with its own certificate' );
    like( titles($e), qr/Key taken from the token itself/, 'own key: noted that it proves nothing' );
}
{
    my $e = ev( JSON::PP->new->encode( $fx->{general} ), JSON::PP->new->encode( $fx->{general_jwks} ) );
    is( $e->{verify}, 'valid', 'general JSON serialization: first signature verifies' );
}

#--- time, unsecured, JWE -------------------------------------------------------
{
    my $e = ev( $T->{ES256}, $jwks, undef, 1798497000 + 7200 );
    is( $e->{time}, 'expired', 'past exp: expired' );
    is( $e->{verdict}, 'EXPIRED', 'past exp with a valid signature: EXPIRED' );
    $e = ev( $T->{ES256}, $jwks, undef, 1798497000 - 3600 );
    is( $e->{time}, 'notyet', 'before nbf: not yet valid' );
    $e = ev( $T->{ES256}, $jwks );
    is( $e->{lifetime}, 3600, 'lifetime 1 h' );
    $e = ev( $T->{none} );
    is( $e->{verdict}, 'UNSECURED', 'alg none: UNSECURED' );
    like( titles($e), qr/Unsecured token .*No expiry|No expiry.*Unsecured token/, 'alg none and no exp: both noted' );
    $e = ev( $T->{jwe} );
    is( $e->{hdr}{enc}, 'A256GCM', 'JWE: header read' );
}

#--- HTML ---------------------------------------------------------------------
{
    my $h = _jwt_render( ev( $T->{ES256}, $jwks ), 1 );
    like( $h, qr/<span class="cert-index">Token #1<\/span><span class="cn">alice\@acme\.com<\/span>/, 'html: token heading' );
    like( $h, qr/tier-good">VALID/, 'html: VALID verdict' );
    like( $h, qr/<code>exp<\/code>/, 'html: claims table' );
    unlike( $h, qr/<script/i, 'html: no script' );
    $h = _jwt_render( ev( $T->{HS256}, '', 'wrong-secret-value' ), 2 );
    unlike( $h, qr/wrong-secret-value/, 'html: the HMAC secret is never shown' );
}

#--- untrusted header and claim values ------------------------------------------
sub b64u { my $x = MIME::Base64::encode_base64( shift, '' ); $x =~ tr{+/}{-_}; $x =~ s/=+$//; return $x; }
sub mk   { my ( $hdr, $pl, $sig ) = @_; return b64u($hdr) . '.' . b64u($pl) . '.' . ( $sig // 'AAAA' ); }
{
    # an unknown "alg" is user text: it must reach the page escaped
    my $e = ev( mk( '{"alg":"<img src=x onerror=alert(1)>"}', '{"sub":"a","exp":2113948800}' ) );
    is( $e->{verdict}, 'NOT CHECKED', 'unknown alg: NOT CHECKED' );
    my $h = _jwt_render( $e, 1 );
    unlike( $h, qr/<img/, 'html: an "alg" holding markup is escaped everywhere' );
    like( $h, qr/unknown algorithm &quot;&lt;img src=x onerror=alert\(1\)&gt;&quot;/, 'html: the unknown alg is shown as text' );

    # header parameters of the wrong JSON type are shown as JSON, never as a Perl reference
    $e = ev( mk( '{"alg":["RS256"],"kid":{"a":1},"typ":true,"cty":[1],"jku":{"u":"x"},"crit":[{"x":1},"exp"]}', '{"sub":["x"],"exp":2113948800}' ) );
    $h = _jwt_render( $e, 1 );
    unlike( $h, qr/(?:ARRAY|HASH)\(0x/, 'html: no Perl reference leaks for array / object header values' );
    like( $h, qr/<code>\[&quot;RS256&quot;\]<\/code>/, 'html: an array "alg" is shown as JSON' );
    is( $e->{verify}, 'unknown', 'an array "alg" is an unknown algorithm' );
    like( titles($e), qr/Critical header parameter/, 'crit with non-string members: noted without an error' );

    # "none" in another spelling
    for my $n (qw(None NONE nOnE))
    {
        $e = ev( mk( qq({"alg":"$n"}), '{"sub":"a","exp":2113948800}', '' ) );
        is( $e->{verdict}, 'UNSECURED', "alg $n: UNSECURED" );
        like( titles($e), qr/Non-standard spelling of "none"/, "alg $n: the spelling is noted" );
    }
    unlike( titles( ev( $T->{none} ) ), qr/Non-standard spelling/, 'alg none: no spelling note' );

    # NumericDate: numbers in range only
    is( _jwt_num(1798497000), 1798497000, '_jwt_num: integer' );
    is( _jwt_num('1798497000.5'), 1798497000.5, '_jwt_num: fraction' );
    is( _jwt_num('1798497000'), 1798497000, '_jwt_num: numeric string' );
    ok( !defined _jwt_num($_), '_jwt_num: ' . ( ref $_ ? 'array' : $_ ) . ' is not a NumericDate' ) for '1e+20', -5, 'tomorrow', '', '99999999999999', [1];
    is( _jwt_date('1e+20'), '', '_jwt_date: nothing for an out-of-range value' );
    my @warn;
    {
        local $SIG{__WARN__} = sub { push @warn, @_ };
        $e = ev( mk( '{"alg":"HS256"}', '{"exp":99999999999999999999,"nbf":-99999999999999999,"iat":"yesterday"}' ) );
        $h = _jwt_render( $e, 1 );
    }
    is( scalar @warn, 0, 'out-of-range time claims: no warning (gmtime is not called)' ) or diag(@warn);
    like( titles($e), qr/Time claim is not a NumericDate \(exp, nbf, iat\)/, 'out-of-range time claims: one note names them' );
    unlike( titles($e), qr/No expiry/, 'an unreadable exp is not reported as a missing exp' );
    like( $h, qr/not a NumericDate<\/span>/, 'html: the claims table marks them' );
    $e = ev( mk( '{"alg":"HS256"}', '{"exp":"2113948800","iat":2113945200}' ) );
    is( $e->{time}, 'valid', 'exp as a numeric string is read' );
    is( $e->{lifetime}, 3600, 'lifetime from a numeric-string exp' );

    # JSON serialization: "protected" / "payload" / "signature" must be strings
    my ( $t, $err ) = _jwt_tokens('{"payload":{"a":1},"signatures":[{"protected":"e30","signature":"AA"}]}');
    like( $err, qr/"payload" member must be a base64url string/, 'JSON serialization: an object payload is refused' );
    ( $t, $err ) = _jwt_tokens( '{"payload":"' . b64u('{"sub":"a"}') . '","signatures":[{"protected":{"alg":"none"},"signature":["x"]}]}' );
    ok( !$err && @$t == 1 && $t->[0]{prot} eq '' && $t->[0]{sig} eq '', 'JSON serialization: non-string "protected" / "signature" count as absent' );
    $e = _jwt_evaluate( $t->[0], [], undef, $NOW );
    like( $e->{err}, qr/header is not valid/, 'JSON serialization: no header left, reported' );

    # x5c entries that are not certificates do not reach the certificate parser
    $e = ev( mk( '{"alg":"RS256","x5c":[{"a":1}]}', '{"sub":"a","exp":2113948800}' ) );
    is( $e->{verify}, 'unchecked', 'x5c with a non-string entry: not checked, no error' );
    $e = ev( mk( '{"alg":"RS256","x5c":["not base64 !!"]}', '{"sub":"a","exp":2113948800}' ) );
    is( $e->{verify}, 'unchecked', 'x5c with a malformed entry: not checked, no error' );
}

#--- the 60 seconds allowed for clock skew: the text says what is the case ------------------------
{
    my $tk = sub { my %c = @_; return mk( '{"alg":"HS256"}', JSON::PP->new->canonical->encode( \%c ) ) };
    my $e = ev( $tk->( iat => $NOW - 60, exp => $NOW - 10 ) );
    is( $e->{time}, 'valid', 'exp 10 s in the past: within the allowance, not expired' );
    like( $e->{time_txt}, qr/^expired 10 s ago, within the 60 s allowed for clock skew$/, '... and the text says that it has passed' );
    like( _jwt_render( $e, 1 ), qr/expired 10 s ago \(within the 60 s allowed for clock skew\)/, '... in the row of the claim as well' );
    $e = ev( $tk->( iat => $NOW - 60, exp => $NOW + 10 ) );
    is( $e->{time_txt}, 'expires in 10 s', 'exp 10 s ahead: "expires in"' );
    $e = ev( $tk->( iat => $NOW - 600, exp => $NOW - 61 ) );
    is( $e->{time}, 'expired', 'exp 61 s in the past: expired' );
    $e = ev( $tk->( iat => $NOW, nbf => $NOW + 30, exp => $NOW + 600 ) );
    is( $e->{time}, 'valid', 'nbf 30 s ahead: within the allowance' );
    like( _jwt_render( $e, 1 ), qr/in 30 s \(within the 60 s allowed for clock skew\)/, '... the row does not say "reached"' );
    unlike( _jwt_render( ev( $tk->( iat => $NOW - 5, nbf => $NOW - 5, exp => $NOW + 600 ) ), 1 ), qr/allowed for clock skew/, 'nbf in the past: reached, no remark' );
    # iat ahead of the clock
    $e = ev( $tk->( iat => $NOW + 7200, exp => $NOW + 9000 ) );
    like( titles($e), qr/Issued in the future \(iat\)/, 'iat 2 h ahead: a note' );
    unlike( titles( ev( $tk->( iat => $NOW + 30, exp => $NOW + 600 ) ) ), qr/Issued in the future/, 'iat 30 s ahead: within the allowance, no note' );
}

#--- "b64": false (RFC 7797): the signing input is another one, so nothing is called FAILED -------
{
    my $e = ev( mk( '{"alg":"HS256","b64":false,"crit":["b64"]}', '{"sub":"a","exp":2113948800}' ), '', 'a-secret-of-32-bytes-0123456789ab' );
    is( $e->{verify}, 'unchecked', 'b64 false with the secret given: not checked' );
    like( $e->{verify_txt}, qr/RFC 7797/, '... with the reason' );
    like( _jwt_render( $e, 1 ), qr/not checked<\/span> \(unencoded payload, RFC 7797\)/, '... and the summary does not ask for the secret' );
    $e = ev( mk( '{"alg":"HS256","b64":true}', '{"sub":"a","exp":2113948800}' ), '', 'a-secret-of-32-bytes-0123456789ab' );
    is( $e->{verify}, 'failed', 'b64 true: checked as ever (a made-up signature fails)' );
}

#--- exact seconds: RFC 7519 4.1.4 / 4.1.5 with the 60 s allowed for clock skew ---------------------
{
    my $hs = sub { my ( $alg, $secret, %c ) = @_;
                   my $in = b64u(qq({"alg":"$alg","typ":"JWT"})) . '.' . b64u( JSON::PP->new->canonical->encode( {%c} ) );
                   my $mac = { HS256 => \&Digest::SHA::hmac_sha256, HS384 => \&Digest::SHA::hmac_sha384, HS512 => \&Digest::SHA::hmac_sha512 }->{$alg}->( $in, $secret );
                   return "$in." . b64u($mac) };
    my $s32 = 'k' x 32;
    my $at  = sub { my %c = @_; return ev( $hs->( 'HS256', $s32, sub => 'a', %c ), '', $s32 ) };

    # exp: "on or after which the JWT MUST NOT be accepted"
    my $e = $at->( iat => $NOW - 10, exp => $NOW + 1 );
    is( $e->{time}, 'valid', 'exp one second ahead: valid' );
    is( $e->{time_txt}, 'expires in 1 s', '... and the text counts the second' );
    is( $e->{verify}, 'valid', '... the signature of the test token verifies' );
    is( $e->{verdict}, 'VALID', '... verdict VALID' );
    unlike( titles($e), qr/Expired token|not yet valid|Issued in the future|No expiry|Long-lived|HMAC secret/, '... and no note about its times or its secret' );
    $e = $at->( iat => $NOW - 10, exp => $NOW );
    is( $e->{time}, 'valid', 'exp is this second: inside the allowance' );
    is( $e->{time_txt}, 'expired 0 s ago, within the 60 s allowed for clock skew', '... but named as passed: it must not be accepted from exp on' );
    $e = $at->( iat => $NOW - 100, exp => $NOW - 59 );
    is( $e->{time}, 'valid', 'exp 59 s ago: the last second of the allowance' );
    unlike( titles($e), qr/Expired token/, '... no note' );
    $e = $at->( iat => $NOW - 100, exp => $NOW - 60 );
    is( $e->{time}, 'expired', 'exp 60 s ago: the allowance is used up, expired' );
    is( $e->{time_txt}, 'expired 1 min ago', '... with the time since exp' );
    like( titles($e), qr/Expired token/, '... and the note' );
    unlike( titles($e), qr/not yet valid/, '... not the one for nbf' );
    isnt( $e->{verdict}, 'VALID', '... the verdict is not VALID' );

    # nbf: "before which the JWT MUST NOT be accepted"
    $e = $at->( nbf => $NOW + 60, exp => $NOW + 600 );
    is( $e->{time}, 'valid', 'nbf 60 s ahead: the allowance reaches it' );
    unlike( titles($e), qr/not yet valid/, '... no note' );
    $e = $at->( nbf => $NOW + 61, exp => $NOW + 600 );
    is( $e->{time}, 'notyet', 'nbf 61 s ahead: not yet valid' );
    is( $e->{time_txt}, 'not valid for another 1 min', '... with the time to wait' );
    like( titles($e), qr/Token not yet valid/, '... and the note' );
    unlike( titles($e), qr/Expired token/, '... not the one for exp' );

    # iat ahead of the clock
    unlike( titles( $at->( iat => $NOW + 60, exp => $NOW + 600 ) ), qr/Issued in the future/, 'iat 60 s ahead: within the allowance' );
    like( titles( $at->( iat => $NOW + 61, exp => $NOW + 600 ) ), qr/Issued in the future/, 'iat 61 s ahead: noted' );

    # lifetime: from iat, else from nbf; more than a day is long
    $e = $at->( iat => $NOW - 10, exp => $NOW - 10 + 86400 );
    is( $e->{lifetime}, 86400, 'lifetime: exp minus iat' );
    unlike( titles($e), qr/Long-lived/, 'a day: not long-lived' );
    like( titles( $at->( iat => $NOW - 10, exp => $NOW - 10 + 86401 ) ), qr/Long-lived token/, 'a day and a second: long-lived' );
    is( $at->( nbf => $NOW - 5, exp => $NOW + 95 )->{lifetime}, 100, 'lifetime without iat: from nbf' );
    is( $at->( iat => $NOW, exp => $NOW )->{lifetime}, 0, 'exp equal to iat: a lifetime of 0' );
    is( $at->( iat => $NOW + 30, exp => $NOW + 20 )->{lifetime}, undef, 'exp before iat: no lifetime' );

    # no exp at all, and an exp that is no number
    $e = $at->( iat => $NOW - 10 );
    is( $e->{time}, 'noexp', 'no exp: noexp' );
    is( $e->{time_txt}, 'no expiry', '... with its text' );
    like( titles($e), qr/No expiry \(exp\)/, '... and the note' );
    $e = $at->( iat => $NOW - 10, exp => 'tomorrow' );
    is( $e->{time_txt}, 'exp unreadable', 'exp that is no number: unreadable, not "no expiry"' );
    like( titles($e), qr/Time claim is not a NumericDate \(exp\)/, '... the note names the claim' );
    unlike( titles($e), qr/No expiry/, '... and the note for a missing exp is not added' );
    $e = $at->( iat => 'x', exp => $NOW + 600 );
    is( $e->{time_txt}, 'expires in 10 min', 'iat that is no number: exp is still read' );
    like( titles($e), qr/Time claim is not a NumericDate \(iat\)/, '... and iat is named' );

    # RFC 7518 3.2: the secret is at least as long as the hash
    for my $c ( [ HS256 => 32 ], [ HS384 => 48 ], [ HS512 => 64 ] )
    {
        my ( $alg, $min ) = @$c;
        my $ok = 's' x $min; my $short = 's' x ( $min - 1 );
        $e = ev( $hs->( $alg, $ok, sub => 'a', iat => $NOW - 10, exp => $NOW + 600 ), '', $ok );
        is( $e->{verify}, 'valid', "$alg with a secret of $min bytes: verified" );
        unlike( titles($e), qr/HMAC secret shorter/, '... and long enough' );
        $e = ev( $hs->( $alg, $short, sub => 'a', iat => $NOW - 10, exp => $NOW + 600 ), '', $short );
        is( $e->{verify}, 'valid', "$alg with a secret of " . ( $min - 1 ) . ' bytes: verified' );
        like( titles($e), qr/HMAC secret shorter than the hash/, '... but noted as too short' );
        like( join( ' ', map { @{ $_->{affected} || [] } } @{ $e->{issues} } ), qr/\b@{[ $min - 1 ]} bytes, $alg needs at least $min\b/, '... with both lengths' );
    }
    $e = ev( $hs->( 'HS256', $s32, sub => 'a', iat => $NOW - 10, exp => $NOW + 600 ), '', 'another-secret-of-32-bytes-012345' );
    is( $e->{verify}, 'failed', 'another secret: the signature fails' );
    like( $e->{verdict_txt} // _jwt_render( $e, 1 ), qr/does not match the secret/, '... and the text speaks of the secret, not of a key' );
    $e = ev( $hs->( 'HS256', $s32, sub => 'a', iat => $NOW - 10, exp => $NOW + 600 ), '', '' );
    is( $e->{verify}, 'unchecked', 'no secret: not checked' );
    like( titles($e), qr/Signature not checked/, '... with the note' );
}

#--- a token in order carries no note, and each note has its own cause ------------------------------
{
    my $all = qr/RSA key below 2048|Algorithm differs|Key taken from the token|Critical header|Signature not checked|Expired token|not yet valid/;
    for my $name (qw(RS256 PS256 ES256 ES384 ES512 EdDSA))
    {
        my $e = ev( $T->{$name}, $jwks );
        unlike( titles($e), $all, "$name with its JWKS key: none of the notes on key, algorithm or time" );
        is( $e->{verdict_txt}, 'signature verified, within its validity window', "$name: the text of the verdict" );
    }
    # RFC 7518 3.3: 2048 bits are enough, and the fixture key has exactly 2048
    is( ev( $T->{RS256}, $jwks )->{key}{bits} // ( _spki_info( ev( $T->{RS256}, $jwks )->{key}{spki} ) || {} )->{bits}, 2048, 'the RS256 key of the fixture has 2048 bits' );

    # the texts of the other verdicts
    ( my $bad = $T->{ES256} ) =~ s/(.)$/$1 eq 'A' ? 'B' : 'A'/e;
    is( ev( $bad, $jwks )->{verdict_txt}, 'the signature does not match the key', 'a signature that fails: "the key", not "the secret"' );
    is( ev( $T->{ES256} )->{verdict_txt}, 'the signature was not checked', 'no key for ES256: not checked' );
    is( ev( $T->{HS256} )->{verdict_txt}, 'no secret given for this HMAC token', 'no secret for HS256: said so' );
    is( ev( $T->{HS256}, '', 'x' x 32 )->{verdict_txt}, 'the signature does not match the secret', 'a wrong secret: "the secret"' );
    my $noexp = b64u('{"alg":"HS256"}') . '.' . b64u('{"sub":"a"}');
    $noexp .= '.' . b64u( Digest::SHA::hmac_sha256( $noexp, 'k' x 32 ) );
    is( ev( $noexp, '', 'k' x 32 )->{verdict_txt}, 'signature verified', 'no exp: verified, and nothing is said about a validity window' );
    my $e = ev( $T->{ES256}, $jwks, undef, $NOW + 86400 );
    is( $e->{verdict}, 'EXPIRED', 'the fixture token a day later: EXPIRED' );
    is( $e->{verdict_txt}, 'signature verified, but the token has expired', '... with its text' );
    $e = ev( $T->{ES256}, $jwks, undef, $NOW - 86400 );
    is( $e->{verdict}, 'NOT YET VALID', '... a day earlier: NOT YET VALID' );
    is( $e->{verdict_txt}, 'signature verified, but nbf lies in the future', '... with its text' );

    # kid: the key it names is tried first; a kid no key has leaves all keys in the run
    my $other = JSON::PP->new->decode($jwks);
    $_->{kid} = "x-$_->{kid}" for @{ $other->{keys} };
    $e = ev( $T->{ES256}, JSON::PP->new->encode($other) );
    is( $e->{kid_found}, 0, 'no key of the set has the kid of the token' );
    is( $e->{verify}, 'valid', '... the fitting key is still found among all' );
    $e = ev( $T->{'RS256-nokid'}, $jwks );
    is( $e->{kid_found}, undef, 'a token without kid: nothing to look up' );
    is( $e->{verify}, 'valid', '... and it verifies with the key that fits' );

    # "alg" of the JWK against the token
    my $alg = JSON::PP->new->decode($jwks);
    $_->{alg} = 'ES384' for grep { $_->{kid} eq 'k-ES256' } @{ $alg->{keys} };
    $e = ev( $T->{ES256}, JSON::PP->new->encode($alg) );
    like( titles($e), qr/Algorithm differs from the key's "alg"/, 'the JWK is published for another algorithm: noted' );
    like( join( ' ', map { @{ $_->{affected} || [] } } @{ $e->{issues} } ), qr/token alg ES256 key alg ES384/, '... with both names' );

    # crit: "b64" is the one entry the tool knows
    $e = ev( mk( '{"alg":"HS256","b64":false,"crit":["b64"]}', '{"sub":"a","exp":2113948800}' ), '', 'k' x 32 );
    unlike( titles($e), qr/Critical header parameter/, 'crit with "b64" alone: no note, the tool knows it' );
    $e = ev( mk( '{"alg":"HS256","crit":["exp"]}', '{"sub":"a","exp":2113948800}' ), '', 'k' x 32 );
    like( titles($e), qr/Critical header parameter/, 'crit with another name: noted' );
    is_deeply( [ map { @{ $_->{affected} || [] } } grep { $_->{title} eq 'Critical header parameter' } @{ $e->{issues} } ], ['crit: exp'], '... and only that name is listed' );
    $e = ev( mk( '{"alg":"HS256","b64":false,"crit":["b64","x"]}', '{"sub":"a","exp":2113948800}' ), '', 'k' x 32 );
    is_deeply( [ map { @{ $_->{affected} || [] } } grep { $_->{title} eq 'Critical header parameter' } @{ $e->{issues} } ], ['crit: x'], 'crit with "b64" and another name: the other one is listed' );

    # a key of its own: the x5c certificate, or a public jwk; a private jwk is not used
    $e = ev( $T->{x5c} );
    like( join( ' ', map { $_->{desc} } grep { $_->{title} =~ /Key taken/ } @{ $e->{issues} } ), qr/inside the token \(x5c\)/, 'x5c: the note names x5c' );
    is( $e->{key}{label}, 'the first x5c certificate of the token', '... and the key is labelled' );
    $e = ev( $T->{x5c}, $jwks );
    unlike( titles($e), qr/Key taken from the token itself/, 'keys given: the x5c of the token is not used' );
}

done_testing();
