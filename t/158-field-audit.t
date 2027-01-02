#!/usr/bin/perl
#
# t/158-field-audit.t - what the comparison of every field with a second
# implementation (OpenSSL, python cryptography, GnuPG, ssh-keygen) found.
#
# Checked here:
#   - object identifiers whose first subidentifier takes more than one octet,
#     and arcs above 64 bits (_der_oid),
#   - names: BMPString, UniversalString and TeletexString become text, control
#     and direction characters become visible (_name_text, _x509_fix_names, the
#     wrapper around Crypt::X509->new),
#   - the structure checks of a certificate: serial numbers that are not DER,
#     a KeyUsage without bits, path lengths, keyCertSign without cA, an
#     extension that is not its structure, keys that cannot work,
#   - the validity dates: only the form RFC 5280 requires counts as "in date",
#   - the overall assessment: a refused block, a key that cannot be used, dates
#     in another form,
#   - the scope of a CRL (delta, CA only, some reasons, indirect, an unknown
#     critical extension, a date in the future), its file beside the index, and
#     the revocation check that passes such a CRL over,
#   - how a PKCS#12 says it is protected (_p12_protection),
#   - signing requests: the text of basicConstraints, the order of the key
#     usages, the self-signature of an Ed25519 request,
#   - CMS: the messageDigest of a signer, CRLs carried in the message,
#   - the texts of parser errors, attribute names, the user notice reference,
#     the choices of the CSR generator, keys with explicit EC parameters.
#
use strict;
use warnings;
our $FAKE_NOW;
BEGIN { $FAKE_NOW = 1798761600; *CORE::GLOBAL::time = sub () { $FAKE_NOW }; }      # 2027-01-01 00:00:00 UTC
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
use Digest::SHA ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
require CGI;
require Crypt::X509;

our ( %REQ_LEAF_VERDICTS, $REQ_REFUSED_CERTS, $NAME_CTRL_SEEN, $X509_NEW_ORIG, %CRL_WHY, %CRL_MEM, $CRL_MAX, $HAVE_OPENSSL, $HAVE_PK );
$HAVE_PK = eval { require Crypt::PK::ECC; require Crypt::PK::RSA; 1 } ? 1 : 0;
$CRL_MAX = 20_000_000;

main::load_decls( main::limit_decls() );
main::load_decls( main::kdf_decls() );
main::load_decls(
    '$MTC_CA_EXT_OID', '%DN_ATTR', '%DN_ATTR_LONG', '%SPKI_ALG', '%EC_CURVE', '%EC_CURVE_INFO', '%ALG_OID', '%CMS_TYPE', '%EXT_NAME',
    map { "sub $_" } qw(
        _tlv _der_oid _der_items _int_hex _hex_bits _curve_names _attr_short _dn_string _dn_show _general_name
        _general_names_display _othername_display _nc_ip _nc_ip_disp _san_display _ext_by_oid _ext_list _extensions_der
        _x509_fix_names _x509_wrap _tbs_names _spki_info _spki_from_cert_der _cert_struct_lints _cert_ext_lints
        _cert_fatal_lints _ec_point_off_curve _der_validity _asn1_time_epoch _cert_date_state _combined_verdict_model
        _fp esc _crl_scope _crl_scope_problem _crl_scope_file crl_status _clean_err _csr_ext_text _csr_san_ok
        _csr_san_problem _looks_like_ip _p12_protection _alg_oid _alg_name _cms_ct_name _cms_signing_time
        _cms_signed_attr _cms_sid _cms_signer _cms_recipient _cms_signed _cms_enveloped cms_summary _der_uris
        _unotice_text _ec_key_explicit pem_body_der ) );
{
    no warnings qw(redefine once);
    *main::_req_over_budget    = sub { return 0 };
    *main::crl_host            = sub { ( my $u = shift ) =~ s{^https?://([^/]+).*}{$1}; return $u };
    *main::_serial_to_hexnorm  = sub { return lc sprintf '%x', shift };
    *main::_outlook_model      = sub { return undef };
}

#--- a small DER writer, so that the cases need no other program -----------------------------------
sub L    { my $n = shift; return chr $n if $n < 128; my $b = ''; while ($n) { $b = chr( $n & 255 ) . $b; $n >>= 8 } return chr( 0x80 | length $b ) . $b }
sub T    { my ( $t, $c ) = @_; $c = '' unless defined $c; return chr($t) . L( length $c ) . $c }
sub SEQ  { return T( 0x30, join '', @_ ) }
sub OID
{
    my @a = split /\./, shift;
    my $out = '';
    for my $v ( $a[0] * 40 + $a[1], @a[ 2 .. $#a ] ) { my @b = ( $v & 0x7f ); while ( $v >>= 7 ) { unshift @b, ( $v & 0x7f ) | 0x80 } $out .= pack 'C*', @b }
    return T( 6, $out );
}
sub INT  { my $h = sprintf '%x', shift; $h = "0$h" if length($h) % 2; $h = "00$h" if hex( substr $h, 0, 2 ) & 0x80; return T( 2, pack 'H*', $h ) }
sub BITS { return T( 3, chr( $_[1] // 0 ) . $_[0] ) }
sub OCT  { return T( 4, $_[0] ) }
sub EXT  { my ( $oid, $val, $crit ) = @_; return SEQ( OID($oid), ( $crit ? T( 1, "\xff" ) : () ), OCT($val) ) }
sub NAME { return SEQ( map { T( 0x31, SEQ( OID( $_->[0] ), ref $_->[1] ? ${ $_->[1] } : T( 0x0c, $_->[1] ) ) ) } @_ ) }
my $RSA_N = T( 2, "\x00" . ( "\xC3" x 256 ) );                                       # 2048 bits, odd
sub RSAKEY { my ( $n, $e ) = @_; return SEQ( SEQ( OID('1.2.840.113549.1.1.1'), T(5) ), BITS( SEQ( $n // $RSA_N, $e // INT(65537) ) ) ) }
sub CERT
{
    my %a = @_;
    my $alg = SEQ( OID('1.2.840.113549.1.1.11'), T(5) );
    my $tbs = SEQ( T( 0xA0, INT(2) ), $a{serial} // INT(0x1234), $alg, $a{issuer} // NAME( [ '2.5.4.3', 'Test CA' ] ),
                   SEQ( $a{nb} // T( 0x17, '260101000000Z' ), $a{na} // T( 0x17, '360101000000Z' ) ),
                   $a{subject} // NAME( [ '2.5.4.3', 'leaf.acme.com' ] ), $a{spki} // RSAKEY(),
                   ( $a{exts} ? T( 0xA3, SEQ( @{ $a{exts} } ) ) : () ) );
    return SEQ( $tbs, $alg, BITS( "\x01" x 256 ) );
}
my $SAN = EXT( '2.5.29.17', SEQ( T( 0x82, 'leaf.acme.com' ) ) );
my $has = sub { my ( $re, @w ) = @_; return scalar grep { $_ =~ $re } @w };

#--- 1. object identifiers -------------------------------------------------------------------------
is( _der_oid( pack 'H*', '2a864886f70d01010b' ), '1.2.840.113549.1.1.11', 'OID: an ordinary one' );
is( _der_oid( pack 'H*', '883701' ),             '2.999.1', 'OID: 2.999.1, the first subidentifier in two octets' );
is( _der_oid( pack 'H*', '5504' ),               '2.5.4',   'OID: 2.5.4 (85 = 2 * 40 + 5)' );
is( _der_oid( pack 'H*', '0992268993f22c640119' ), '0.9.2342.19200300.100.1.25', 'OID: the first arc 0' );
is( _der_oid( pack 'H*', '2b06' ),               '1.3.6', 'OID: the first arc 1' );
{
    my $uuid = '329800735698586629295641978511506172918';                             # a UUID under 2.25, 128 bits
    my ($tlv) = OID("2.25.1") =~ /^\x06.(.*)$/s;
    require Math::BigInt;
    my $v = Math::BigInt->new($uuid);
    my @b; while ( !$v->is_zero ) { unshift @b, ( $v % 128 )->numify | ( @b ? 0x80 : 0 ); $v = $v / 128; }
    is( _der_oid( "\x69" . pack( 'C*', @b ) ), "2.25.$uuid", 'OID: an arc of 128 bits is not cut to 0' );
}
is( _der_oid( pack 'H*', '2a86' ), '1.2', 'OID: a last subidentifier without its end is left out' );
is( _der_oid(''), '', 'OID: empty content' );

#--- 2. names: string types and characters nobody sees ---------------------------------------------
{
    require Encode;
    my $txt = "M\x{fc}ller \x{682a}";
    is( _name_text( 0x1E, Encode::encode( 'UTF-16BE', $txt ) ), Encode::encode( 'UTF-8', $txt ), 'BMPString: read as UTF-16' );
    is( _name_text( 0x1C, Encode::encode( 'UTF-32BE', $txt ) ), Encode::encode( 'UTF-8', $txt ), 'UniversalString: read as UTF-32' );
    is( _name_text( 0x14, "M\xfcller" ), Encode::encode( 'UTF-8', "M\x{fc}ller" ), 'TeletexString: read as Latin-1' );
    is( _name_text( 0x0C, Encode::encode( 'UTF-8', $txt ) ), Encode::encode( 'UTF-8', $txt ), 'UTF8String: stays as it is' );
    is( _name_text( 0x0C, "M\xfcller" ), Encode::encode( 'UTF-8', "M\x{fc}ller" ), 'a UTF8String that is no UTF-8: shown as Latin-1, the page stays valid' );
    local $NAME_CTRL_SEEN = 0;
    is( _name_text( 0x0C, "good.acme.com\x00.evil\r\nX\x1b[0m" ), 'good.acme.com\x00.evil\x0D\x0AX\x1B[0m', 'NUL, CR, LF and ESC are written out' );
    is( $NAME_CTRL_SEEN, 4, '... and counted' );
    is( _name_text( 0x0C, Encode::encode( 'UTF-8', "ACME \x{202e}gro" ) ), 'ACME \u{202E}gro', 'a direction override is written out' );
    is( _name_text( 0x0C, Encode::encode( 'UTF-8', "a\x{200b}b\x{85}c" ) ), 'a\u{200B}b\x85c', 'zero width space and a C1 control as well' );
    $NAME_CTRL_SEEN = 0;
    is( _name_text( 0x13, 'ACME GmbH & Co. KG' ), 'ACME GmbH & Co. KG', 'an ordinary name is untouched' );
    is( $NAME_CTRL_SEEN, 0, '... nothing counted' );
    # the tree of Crypt::X509
    my $rdn = [ [ { type => '2.5.4.10', value => { bmpString => Encode::encode( 'UTF-16BE', $txt ) } } ],
                [ { type => '2.5.4.11', value => { teletexString => "M\xfcller" } } ],
                [ { type => '2.5.4.3',  value => { printableString => 'plain.acme.com' } } ],
                [ { type => '2.5.4.7',  value => { utf8String => "a\x00b" } } ] ];
    _x509_fix_names($rdn);
    is( $rdn->[0][0]{value}{bmpString}, $txt, 'tree: a BMPString becomes characters' );
    is( $rdn->[1][0]{value}{teletexString}, "M\x{fc}ller", 'tree: a TeletexString becomes characters' );
    ok( !utf8::is_utf8( $rdn->[2][0]{value}{printableString} ), 'tree: plain ASCII is left as it is' );
    is( $rdn->[3][0]{value}{utf8String}, 'a\x00b', 'tree: a control character is written out' );
    ok( eval { _x509_fix_names(undef); _x509_fix_names( [ 'x', [ {} ] ] ); 1 }, 'tree: anything else is ignored' );
}
{
    # through the wrapper: every certificate the tool parses
    require Encode;
    ok( _x509_wrap(), 'the wrapper around Crypt::X509->new is in place' );
    my $orig = $X509_NEW_ORIG;
    _x509_wrap();
    is( $X509_NEW_ORIG, $orig, '... once: a second call does not wrap the wrapper' );
    my $der = CERT( subject => NAME( [ '2.5.4.10', \T( 0x1E, Encode::encode( 'UTF-16BE', "\x{dc}n\x{ef}code \x{682a}" ) ) ], [ '2.5.4.3', "bmp\x00.acme.com" ] ) );
    my $c = Crypt::X509->new( cert => $der );
    ok( !$c->error, 'a certificate with a BMPString name is parsed' );
    my $dn = join ', ', @{ $c->Subject };
    is( $dn, "O=\x{dc}n\x{ef}code \x{682a}, CN=bmp\\x00.acme.com", 'its DN is text, the NUL is visible' );
    my $page = esc($dn);
    ok( utf8::decode( my $copy = $page ), 'the escaped DN is valid UTF-8' );
    unlike( $page, qr/\x00/, '... without a NUL byte' );
    like( esc("a\x00b\x1bc\td\r\ne"), qr/^a\\x00b\\x1Bc\td\r\ne$/, 'esc(): NUL and ESC never reach the page, tab and line ends stay' );
    # a KeyUsage without any bit, in both forms: the accessor of the module reads it without a warning
    my @warn;
    local $SIG{__WARN__} = sub { push @warn, @_ };
    for my $ku ( BITS(''), T( 3, '' ) )
    {
        my $k = Crypt::X509->new( cert => CERT( exts => [ $SAN, EXT( '2.5.29.15', $ku, 1 ) ] ) );
        is_deeply( [ grep { $_ ne 'critical' } @{ $k->KeyUsage || [] } ], [], 'KeyUsage without bits: no usage' );
    }
    my $empty = Crypt::X509->new( cert => CERT( serial => T( 2, '' ) ) );          # an empty serial number
    ok( $empty, 'a certificate with an empty serial number is parsed' );
    is( scalar @warn, 0, '... and the parser wrote no warning for any of them' ) or diag "@warn";
}
like( $src, qr/^_x509_wrap\(\);[^\n]*\nmy \$query = CGI->new;/m, 'the wrapper is installed before a request is read' );

#--- 3. the structure checks -----------------------------------------------------------------------
{
    my $lint = sub { my $d = CERT(@_); return ( _cert_struct_lints( $d, Crypt::X509->new( cert => $d ) ) ) };
    my @w = $lint->( exts => [$SAN] );
    is( scalar @w, 0, 'a plain certificate: no finding' ) or diag "@w";
    ok( $has->( qr/not in its shortest form \(not DER/, $lint->( serial => T( 2, "\x00\x00\x01" ), exts => [$SAN] ) ), 'serial 00 00 01: not DER' );
    ok( $has->( qr/not in its shortest form/, $lint->( serial => T( 2, "\xff\xff" ), exts => [$SAN] ) ), 'serial FF FF: not DER' );
    ok( !$has->( qr/shortest form/, $lint->( serial => T( 2, "\x00\x80" ), exts => [$SAN] ) ), 'serial 00 80: the zero is needed' );
    ok( $has->( qr/serial number is empty/, $lint->( serial => T( 2, '' ), exts => [$SAN] ) ), 'an empty serial number' );
    ok( $has->( qr/keyUsage extension without any usage/, $lint->( exts => [ $SAN, EXT( '2.5.29.15', BITS(''), 1 ) ] ) ), 'KeyUsage 03 01 00: no usage' );
    ok( $has->( qr/keyUsage extension without any usage/, $lint->( exts => [ $SAN, EXT( '2.5.29.15', BITS( "\x00", 7 ), 1 ) ] ) ), 'KeyUsage with a zero octet: no usage' );
    ok( !$has->( qr/keyUsage/, $lint->( exts => [ $SAN, EXT( '2.5.29.15', BITS( "\xa0", 5 ), 1 ) ] ) ), 'KeyUsage with two bits: nothing to say' );
    ok( $has->( qr/keyUsage extension is not the structure/, $lint->( exts => [ $SAN, EXT( '2.5.29.15', OCT('x'), 1 ) ] ) ), 'KeyUsage that is no bit string' );
    ok( $has->( qr/path length constraint is negative/, $lint->( exts => [ EXT( '2.5.29.19', SEQ( T( 1, "\xff" ), T( 2, "\xff" ) ), 1 ) ] ) ), 'pathLen -1' );
    ok( $has->( qr/path length constraint in a certificate that is not a CA/, $lint->( exts => [ $SAN, EXT( '2.5.29.19', SEQ( INT(2) ), 1 ) ] ) ), 'pathLen without cA' );
    ok( !$has->( qr/path length/, $lint->( exts => [ EXT( '2.5.29.19', SEQ( T( 1, "\xff" ), INT(0) ), 1 ) ] ) ), 'cA TRUE with pathLen 0: nothing to say' );
    ok( $has->( qr/keyCertSign is set, but the certificate is not a CA/, $lint->( exts => [ $SAN, EXT( '2.5.29.15', BITS( "\x84", 2 ), 1 ) ] ) ), 'keyCertSign without cA' );
    ok( !$has->( qr/keyCertSign/, $lint->( exts => [ EXT( '2.5.29.19', SEQ( T( 1, "\xff" ) ), 1 ), EXT( '2.5.29.15', BITS( "\x06", 1 ), 1 ) ] ) ), 'keyCertSign with cA: nothing to say' );
    ok( $has->( qr/basicConstraints extension is not the structure/, $lint->( exts => [ $SAN, EXT( '2.5.29.19', OCT('xx'), 1 ) ] ) ), 'basicConstraints that is no sequence' );
    ok( $has->( qr/authorityKeyIdentifier extension is not the structure/, $lint->( exts => [ $SAN, EXT( '2.5.29.35', OCT('xx') ) ] ) ), 'authorityKeyIdentifier that is no sequence' );
    ok( $has->( qr/certificatePolicies extension is not the structure/, $lint->( exts => [ $SAN, EXT( '2.5.29.32', INT(5) ) ] ) ), 'certificatePolicies that is no sequence' );
    ok( $has->( qr/public key algorithm 1\.2\.3\.4\.5 is not known/, $lint->( exts => [$SAN], spki => SEQ( SEQ( OID('1.2.3.4.5') ), BITS("\x01\x02") ) ) ), 'a key type nobody knows' );
    ok( $has->( qr/RSA public exponent is 3/, $lint->( exts => [$SAN], spki => RSAKEY( undef, INT(3) ) ) ), 'RSA with e = 3: a caution' );
    ok( $has->( qr/holds control or direction characters/, $lint->( exts => [$SAN], subject => NAME( [ '2.5.4.3', "a\x00b" ] ) ) ), 'NUL in the subject' );
    ok( $has->( qr/holds control or direction characters/, $lint->( exts => [ EXT( '2.5.29.17', SEQ( T( 0x82, "good.acme.com\x00.evil.example" ) ) ) ] ) ), 'NUL in an alternative name' );
    is( ( _san_display( CERT( exts => [ EXT( '2.5.29.17', SEQ( T( 0x82, "good.acme.com\x00.evil.example" ) ) ) ] ) ) )[0],
        'DNS:good.acme.com\x00.evil.example', '... which is shown with the NUL written out' );
    # what makes a key unusable
    my $fatal = sub { return ( _cert_fatal_lints( CERT(@_) ) ) };
    is( scalar( $fatal->() ), 0, 'an ordinary RSA key: usable' );
    ok( $has->( qr/exponent is 1/,       $fatal->( spki => RSAKEY( undef, INT(1) ) ) ),     'RSA with e = 1' );
    ok( $has->( qr/exponent is even/,    $fatal->( spki => RSAKEY( undef, INT(65536) ) ) ), 'RSA with an even exponent' );
    ok( !$has->( qr/exponent/,           $fatal->( spki => RSAKEY( undef, INT(3) ) ) ),     'RSA with e = 3 is no such case' );
    ok( $has->( qr/modulus is even/,     $fatal->( spki => RSAKEY( T( 2, "\x00" . ( "\xC3" x 255 ) . "\xC2" ) ) ) ), 'RSA with an even modulus' );
    ok( $has->( qr/modulus is negative/, $fatal->( spki => RSAKEY( T( 2, "\xC3" x 256 ) ) ) ), 'RSA with a modulus whose first bit is set' );
  SKIP: {
        skip 'CryptX (Crypt::PK::ECC) not available', 3 unless $HAVE_PK;
        my $k = Crypt::PK::ECC->new; $k->generate_key('secp256r1');
        my $spki = $k->export_key_der('public_short');                          # with the name of the curve
        is( scalar( $fatal->( spki => $spki ) ), 0, 'an EC key on its curve: usable' );
        ( my $bad = $spki ) =~ s/(.)\z/chr( ord($1) ^ 1 )/se;
        ok( $has->( qr/not a point on its curve/, $fatal->( spki => $bad ) ), 'an EC point that is not on the curve' );
        is( _ec_point_off_curve( _spki_info($bad) ), 1, '_ec_point_off_curve says the same for the public key views' );
    }
}

#--- 4. dates: only the form RFC 5280 requires is "in date" ----------------------------------------
{
    is( _cert_date_state( CERT() ), '', 'UTCTime in UTC with seconds: within its dates' );
    is( _cert_date_state( CERT( nb => T( 0x17, '260101000000+0100' ) ) ), 'dates unreadable', 'UTCTime with an offset: not within its dates' );
    is( _cert_date_state( CERT( na => T( 0x18, '20360101000000.5Z' ) ) ), 'dates unreadable', 'GeneralizedTime with a fraction: the same' );
    is( _cert_date_state( CERT( na => T( 0x17, '2601010000Z' ) ) ), 'dates unreadable', 'UTCTime without seconds: the same' );
    is( _cert_date_state( CERT( na => T( 0x17, '260101000000Z' ), nb => T( 0x17, '250101000000Z' ) ) ), 'expired', 'an end that has passed is expired' );
    is( _cert_date_state( CERT( nb => T( 0x17, '300101000000Z' ) ) ), 'not yet valid', 'a start that is ahead is not yet valid' );
    like( $src, qr/\( \$vtxt, \$vcls \) = \( 'not judged: a validity date is not in the form RFC 5280 requires[^\n]*unless \$date_form;/,
          'decode page: the validity row of such a certificate reads "not judged"' );
    like( $src, qr/: !\$date_form\s+\? 'malformed'/, '... and its state is "malformed"' );
    like( $src, qr/return 'NOT JUDGED - a validity date is not in the form RFC 5280 requires[^\n]*unless \$f->\{date_form\} \/\/ 1;/, 'PDF report: the same words' );
}

#--- 5. the overall assessment ---------------------------------------------------------------------
{
    my $d = CERT();
    my @ok = ( { verdict => 'TRUSTED', vstate => 'trusted' } );
    my $m = sub { local %REQ_LEAF_VERDICTS = ( _fp($d) => {@_} ); return _combined_verdict_model( $d, \@ok, '' ) };
    local $REQ_REFUSED_CERTS = 0;
    is( $m->( validity => 'valid' )->{label}, 'VALID - all checks passed', 'the starting point: VALID' );
    my $r = $m->( validity => 'malformed' );
    is( $r->{label}, 'NOT VALID', 'dates in another form: NOT VALID' );
    is( ( grep { $_->[0] eq 'Validity' } @{ $r->{dims} } )[0][2], 'dates not in the form RFC 5280 requires', '... with the reason' );
    $r = $m->( validity => 'valid', hygiene => 1, broken => 'the public key cannot be used (see the security warnings)' );
    is( $r->{label}, 'NOT VALID', 'a key that cannot be used: NOT VALID' );
    is( scalar( grep { $_->[0] eq 'Certificate' } @{ $r->{dims} } ), 1, '... one line for the certificate, not two' );
    is( $m->( validity => 'valid', hygiene => 1 )->{label}, 'VALID WITH CAUTIONS', 'a warning alone stays a caution' );
    $REQ_REFUSED_CERTS = 1;
    $r = $m->( validity => 'valid' );
    is( $r->{label}, 'NOT VALID', 'a block of the input was refused: NOT VALID' );
    like( ( grep { $_->[0] eq 'Input' } @{ $r->{dims} } )[0][2], qr/^a certificate block of the input could not be read/, '... with the reason' );
    $REQ_REFUSED_CERTS = 3;
    like( ( grep { $_->[0] eq 'Input' } @{ $m->( validity => 'valid' )->{dims} } )[0][2], qr/^3 certificate blocks/, 'three blocks: counted' );
    my ($one) = $src =~ /^(sub decode_one\b.*?^\})/ms;
    is( scalar( () = $one =~ /\$REQ_REFUSED_CERTS\+\+;\n\s+return qq\{<div class="cert-error">Certificate #\$n:/g ), 4, 'decode_one counts each of its four refusals' );
    like( $src, qr/\$REQ_REFUSED_CERTS = 0;[^\n]*\n\$REQ_DER_UPLOADS/, 'the count starts at zero with every request' );
}

#--- 6. the scope of a CRL -------------------------------------------------------------------------
sub CRL
{
    my %a = @_;
    my $alg = SEQ( OID( $a{sig} // '1.2.840.113549.1.1.11' ), T(5) );
    my $tbs = SEQ( INT(1), $alg, NAME( [ '2.5.4.3', 'Test CA' ] ), T( 0x17, $a{tu} // '261231000000Z' ), T( 0x17, '270108000000Z' ),
                   SEQ( SEQ( INT(0x1001), T( 0x17, '261230000000Z' ) ) ),
                   ( $a{exts} ? T( 0xA0, SEQ( @{ $a{exts} } ) ) : () ) );
    return SEQ( $tbs, $alg, BITS( "\x01" x 256 ) );
}
{
    my $num = EXT( '2.5.29.20', INT(7) );
    my $s = _crl_scope( CRL( exts => [$num] ) );
    is( $s->{version}, 2, 'CRL: version 2' );
    is( $s->{sig_oid}, '1.2.840.113549.1.1.11', 'CRL: signature algorithm' );
    is( $s->{tu}, 1798675200, 'CRL: thisUpdate' );
    is( _crl_scope_problem( $s, 0 ), undef, 'a complete CRL answers for an end entity' );
    is( _crl_scope_problem( $s, 1 ), undef, '... and for a CA' );
    is( _crl_scope_problem( undef, 0 ), undef, 'no scope on file (an older index): nothing is known against the CRL' );
    my $idp = sub { return EXT( '2.5.29.28', SEQ(@_), 1 ) };
    my %case = (
        'a delta CRL'               => [ [ $num, EXT( '2.5.29.27', INT(3), 1 ) ], qr/^it is a delta CRL/ ],
        'for CA certificates only'  => [ [ $num, $idp->( T( 0x82, "\xff" ) ) ], qr/^it covers CA certificates only$/ ],
        'for some reasons only'     => [ [ $num, $idp->( T( 0x83, "\x07\x60" ) ) ], qr/^it covers only some of the revocation reasons/ ],
        'an indirect CRL'           => [ [ $num, $idp->( T( 0x84, "\xff" ) ) ], qr/^it is an indirect CRL/ ],
        'for attribute certificates' => [ [ $num, $idp->( T( 0x85, "\xff" ) ) ], qr/^it covers attribute certificates only/ ],
        'an unknown critical extension' => [ [ $num, EXT( '1.3.6.1.4.1.99999.8.1', OCT('x'), 1 ) ], qr/^it has a critical extension this tool does not know \(1\.3\.6\.1\.4\.1\.99999\.8\.1\)/ ],
    );
    like( _crl_scope_problem( _crl_scope( CRL( exts => $case{$_}[0] ) ), 0 ), $case{$_}[1], "$_: not used for an end entity" ) for sort keys %case;
    is( _crl_scope_problem( _crl_scope( CRL( exts => [ $num, $idp->( T( 0x82, "\xff" ) ) ] ) ), 1 ), undef, 'a CRL for CA certificates only answers for a CA' );
    like( _crl_scope_problem( _crl_scope( CRL( exts => [ $num, $idp->( T( 0x81, "\xff" ) ) ] ) ), 1 ), qr/^it covers end-entity certificates only$/, 'one for end entities only does not' );
    like( _crl_scope_problem( _crl_scope( CRL( exts => [ $num, $idp->( T( 0x81, "\xff" ) ) ] ) ), undef ), qr/the kind of the checked certificate is not known$/,
          '... and not when the kind of the certificate is not known' );
    is( _crl_scope_problem( _crl_scope( CRL( exts => [ $num, $idp->( T( 0xA0, T( 0xA0, T( 0x86, 'http://crl.acme.com/a.crl' ) ) ) ) ] ) ), 0 ), undef,
        'an Issuing Distribution Point that only names the address limits nothing' );
    is( _crl_scope_problem( _crl_scope( CRL( exts => [ $num, EXT( '1.3.6.1.4.1.99999.8.1', OCT('x') ) ] ) ), 0 ), undef, 'an unknown extension that is not critical: used' );
    like( _crl_scope_problem( _crl_scope( CRL( tu => '270102000000Z' ) ), 0 ), qr/^its thisUpdate lies in the future$/, 'thisUpdate a day ahead: not used' );
    $FAKE_NOW = 1798675200 - 200;
    is( _crl_scope_problem( _crl_scope( CRL() ), 0 ), undef, 'thisUpdate 200 s ahead: within the clock skew' );
    $FAKE_NOW = 1798761600;
    is( _crl_scope( CRL( exts => [ $num, EXT( '2.5.29.27', INT(3), 1 ) ] ) )->{base}, 3, 'delta CRL: the number of its base' );
    is( _crl_scope( CRL( exts => [ EXT( '2.5.29.35', SEQ( T( 0x80, "\xab\xcd\xef" ) ) ) ] ) )->{aki}, 'AB:CD:EF', 'the authority key identifier' );
    is( _crl_scope('garbage'), undef, 'no CRL: no scope' );
    is( _crl_scope(''), undef, 'empty: no scope' );
    my $pem = "-----BEGIN X509 CRL-----\n" . MIME::Base64::encode_base64( CRL( exts => [ $num, EXT( '2.5.29.27', INT(3), 1 ) ] ) ) . "-----END X509 CRL-----\n";
    is( _crl_scope($pem)->{delta}, 1, 'a CRL in PEM form is read too' );

    # the file beside the index
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $idx = { nu => 1799366400, list => {}, v => 1 };
    my $sc  = _crl_scope( CRL( exts => [ $num, EXT( '2.5.29.27', INT(3), 1 ), EXT( '1.2.3.4', OCT('x'), 1 ), EXT( '2.5.29.35', SEQ( T( 0x80, "\xab\xcd" ) ) ) ] ) );
    ok( _crl_scope_file( "$dir/x", $idx, $sc ), 'the scope is written beside the index' );
    ok( -f "$dir/x.scope" && !-e "$dir/x.idx", '... in a file of its own; no index file is touched' );
    is( sprintf( '%04o', ( stat "$dir/x.scope" )[2] & 07777 ), '0600', '... readable by the web server user only' );
    my $back = _crl_scope_file( "$dir/x", $idx );
    is_deeply( [ map { $back->{$_} } qw(delta base version tu sig_oid aki) ], [ map { $sc->{$_} } qw(delta base version tu sig_oid aki) ], 'read back: the same values' );
    is_deeply( $back->{crit}, ['1.2.3.4'], '... and the same critical extensions' );
    is( _crl_scope_file( "$dir/x", { %$idx, nu => 1799366401 } ), undef, 'an index of another CRL (another nextUpdate): the file does not count' );
    is( _crl_scope_file( "$dir/none", $idx ), undef, 'no file: no scope' );
    { open my $fh, '>', "$dir/x.scope" or die $!; print {$fh} "for_nu=$idx->{nu}\ndelta=1; rm -rf /\nonly_ca=1\nsig_oid=\$(id)\nfoo=1\ncrit=1.2 7 3.4\n"; close $fh; }
    $back = _crl_scope_file( "$dir/x", $idx );
    is_deeply( [ map { $back->{$_} } qw(delta only_ca sig_oid foo) ], [ undef, 1, undef, undef ], 'a line that is no "name=value" of a known name is ignored' );
    is_deeply( $back->{crit}, [ '1.2', '3.4' ], '... and only object identifiers count as such' );
    # the primer writes the same file for the same CRL
  SKIP: {
        my $pt = "$FindBin::Bin/../prime_trust.pl";
        skip 'prime_trust.pl not found', 14 unless -f $pt;
        my $psrc = do { open my $f, '<', $pt or die $!; local $/; <$f> };
        {
            package PT158;
            for my $n (qw(_der_tlv _der_list _der_oid_text _crl_scope_text))
            {
                my ($code) = $psrc =~ /^(sub \Q$n\E\b.*?^\})/sm or die "primer: sub $n not found";
                eval "$code\n1" or die "load $n: $@";                        ## no critic
            }
        }
        my %crls = ( %case, 'a complete CRL' => [ [$num] ], 'a CRL without extensions' => [undef],
                     'for CA certificates, with its key identifier' => [ [ $num, $idp->( T( 0x82, "\xff" ) ), EXT( '2.5.29.35', SEQ( T( 0x80, "\xab\xcd" ) ) ) ] ],
                     'for end entities' => [ [ $num, $idp->( T( 0x81, "\xff" ) ) ] ],
                     'a flag that is FALSE' => [ [ $num, $idp->( T( 0x82, "\x00" ), T( 0x84, "\x00" ) ) ] ],
                     'an extension with a long object identifier' => [ [ $num, EXT( '2.999.1.18446744073709551616.5', OCT('x'), 1 ) ] ] );
        for my $n ( sort keys %crls )
        {
            my $crl = CRL( $crls{$n}[0] ? ( exts => $crls{$n}[0] ) : () );
            unlink "$dir/p.scope";
            _crl_scope_file( "$dir/p", $idx, _crl_scope($crl) );
            my $web = do { open my $fh, '<', "$dir/p.scope" or die $!; local $/; <$fh> };
            is( PT158::_crl_scope_text( $crl, $idx->{nu} ), $web, "primer and web tool write the same scope: $n" );
        }
        is( PT158::_crl_scope_text( $pem, $idx->{nu} ), PT158::_crl_scope_text( CRL( exts => [ $num, EXT( '2.5.29.27', INT(3), 1 ) ] ), $idx->{nu} ), 'primer: a CRL in PEM form gives the same text' );
        is( PT158::_crl_scope_text( 'garbage', $idx->{nu} ), undef, 'primer: no CRL, no scope' );
        is( PT158::_crl_scope_text( CRL(), undef ), undef, 'primer: no nextUpdate, no scope' );
        like( $psrc, qr/my \$scope = _crl_scope_text\( \$der, \$idx->\{nu\} \);\s+_crl_store_file\( "\$base\.scope"[^\n]*\n[^\n]*\n\s+if \( _crl_store_idx\( \$idxf, \$idx \) \)/,
              'primer: the scope is written before the index' );
    }
    my ($sfile) = $src =~ /^(sub _crl_scope_file\b.*?^\})/ms;
    unlike( $sfile, qr/Storable/, 'the scope file is not a Storable file' );
    my ($load) = $src =~ /^(sub _crl_load\b.*?^\})/ms;
    like( $load, qr/Storable::store_fd\( \$idx, \$sfh \);.*?\$idx->\{scope\} = \$scope;\s+# after the index is written/s, 'the scope joins the index in memory after the index file is written' );

    # the revocation check
    no warnings qw(redefine once);
    my %crl;
    local *main::crl_get = sub { return $crl{ $_[0] } };
    my $list = { '4097' => 1798588800 };
    my $full = { nu => 1799366400, list => $list, scope => _crl_scope( CRL( exts => [$num] ) ) };
    %crl = ( 'http://a.acme.com/x.crl' => $full );
    is( ( crl_status( 'issuer', { serial => '4097', is_ca => 0 }, 'http://a.acme.com/x.crl' ) )[0], 'revoked', 'a complete CRL: a listed serial is revoked' );
    is( ( crl_status( 'issuer', { serial => '4098', is_ca => 0 }, 'http://a.acme.com/x.crl' ) )[0], 'good', '... another one is good' );
    is( ( crl_status( 'issuer', '4097', 'http://a.acme.com/x.crl' ) )[0], 'revoked', '... also with the serial alone' );
    for my $c ( sort keys %case )
    {
        %crl = ( 'http://a.acme.com/x.crl' => { %$full, scope => _crl_scope( CRL( exts => $case{$c}[0] ) ) } );
        my ( $st, $why ) = crl_status( 'issuer', { serial => '4098', is_ca => 0 }, 'http://a.acme.com/x.crl' );
        is( $st, 'unknown', "$c: the answer is unknown, not good" );
        like( $why, qr/^CRL not checked - a\.acme\.com: the CRL was not used, it /, '... with the reason' ) if $c eq 'a delta CRL';
        ( $st ) = crl_status( 'issuer', { serial => '4097', is_ca => 0 }, 'http://a.acme.com/x.crl' );
        is( $st, 'unknown', "$c: a listed serial is not called revoked either" ) if $c eq 'an indirect CRL';
    }
    %crl = ( 'http://a.acme.com/d.crl' => { %$full, scope => _crl_scope( CRL( exts => [ $num, EXT( '2.5.29.27', INT(3), 1 ) ] ) ) }, 'http://b.acme.com/x.crl' => $full );
    is( ( crl_status( 'issuer', { serial => '4097', is_ca => 0 }, 'http://a.acme.com/d.crl', 'http://b.acme.com/x.crl' ) )[0], 'revoked',
        'a delta CRL at the first address: the next distribution point answers' );
    %crl = ( 'http://a.acme.com/x.crl' => { %$full, scope => _crl_scope( CRL( exts => [ $num, $idp->( T( 0x82, "\xff" ) ) ] ) ) } );
    is( ( crl_status( 'issuer', { serial => '4098', is_ca => 1 }, 'http://a.acme.com/x.crl' ) )[0], 'good', 'a CRL for CA certificates only, asked for a CA: good' );
    is( ( crl_status( 'issuer', '4098', 'http://a.acme.com/x.crl' ) )[0], 'unknown', '... asked with a bare serial: unknown, the kind is not known' );
    %crl = ( 'http://a.acme.com/x.crl' => { nu => 1799366400, list => $list } );
    is( ( crl_status( 'issuer', { serial => '4098', is_ca => 0 }, 'http://a.acme.com/x.crl' ) )[0], 'good', 'an index without a scope (older version, primer): as before' );
    like( $src, qr/crl_status\( \$crl_issuer, \{ serial => \$decoded->serial, is_ca => \$is_ca \? 1 : 0 \}, \@urls \)/, 'decode_one tells the check what kind of certificate it asks for' );
}

#--- 7. how a PKCS#12 is protected -----------------------------------------------------------------
SKIP: {
    my $ossl = main::find_openssl();
    skip 'no openssl binary', 14 unless length $ossl;
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $run = sub { my $o = `"$ossl" @_ 2>&1`; return $? == 0 };
    $run->(qq{req -x509 -newkey rsa:2048 -nodes -keyout "$dir/k.pem" -subj /CN=p12.acme.com -days 30 -out "$dir/c.pem"}) or skip 'openssl could not make a certificate', 14;
    my $p12 = sub {
        my ( $name, @opt ) = @_;
        $run->(qq{pkcs12 -export -inkey "$dir/k.pem" -in "$dir/c.pem" -passout pass:geheim -out "$dir/$name" @opt}) or return undef;
        open my $fh, '<:raw', "$dir/$name" or return undef;
        local $/; my $d = <$fh>; return \$d;
    };
    my $d = $p12->('a.p12');
    skip 'openssl could not make a PKCS#12', 14 unless $d;
    my $p = _p12_protection($d);
    ok( defined $p->{mac}, 'a PKCS#12 of OpenSSL: the integrity check is found (' . ( $p->{mac} // '?' ) . ')' );
    ok( $p->{mac_iter} >= 1, '... with its iteration count' );
    ok( scalar @{ $p->{enc} } >= 1, '... and the encryption of its bags: ' . join( '; ', map { $_->[0] } @{ $p->{enc} } ) );
    ok( defined $p->{iter} && $p->{iter} >= 1, '... and the smallest key-derivation count' );
  SKIP: {
        my $n = $p12->( 'n.p12', '-nomac' );
        skip 'this openssl has no -nomac', 2 unless $n;
        $p = _p12_protection($n);
        is( $p->{mac}, undef, 'written without a MAC: none is reported' );
        like( $src, qr/!defined \$prot->\{mac\} \? qq\{<span class="st-failed">&#9888; no MAC<\/span>/, '... and the page says "no MAC", not "verified"' );
    }
  SKIP: {
        my $i = $p12->( 'i.p12', '-iter 1 -maciter' );
        skip 'this openssl has no -iter', 2 unless $i;
        $p = _p12_protection($i);
        is( $p->{mac_iter}, 1, 'written with one iteration: the MAC says 1' );
        is( $p->{iter}, 1, '... and so does the key derivation' );
    }
  SKIP: {
        my $u = $p12->( 'u.p12', '-keypbe NONE -certpbe NONE' );
        skip 'this openssl cannot write unencrypted bags', 1 unless $u;
        is( scalar @{ _p12_protection($u)->{enc} }, 0, 'written without encryption: no scheme is reported' );
    }
  SKIP: {
        my $a = $p12->( 'e.p12', '-keypbe aes-256-cbc -certpbe aes-256-cbc -macalg sha256' );
        skip 'this openssl cannot write AES bags', 3 unless $a;
        $p = _p12_protection($a);
        is( $p->{mac}, 'SHA-256', 'AES-256 with a SHA-256 MAC: the MAC is named' );
        is_deeply( $p->{enc}, [ [ 'PBES2 with AES-256-CBC', 'ok', '' ] ], '... the scheme is PBES2 with AES-256-CBC, rated ok' );
        is( scalar( grep { $_->[1] ne 'ok' } @{ $p->{enc} } ), 0, '... nothing weak' );
    }
  SKIP: {
        my $l = $p12->( 'l.p12', '-legacy' ) || $p12->( 'l.p12', '-keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-RC2-40 -macalg sha1' );
        skip 'this openssl cannot write the old format', 3 unless $l;
        $p = _p12_protection($l);
        is( $p->{mac}, 'SHA-1', 'the old format: a SHA-1 MAC' );
        ok( scalar( grep { $_->[0] eq 'pbeWithSHA1And40BitRC2-CBC' && $_->[1] eq 'bad' } @{ $p->{enc} } ), '... RC2 with 40 bits is rated bad' );
        ok( scalar( grep { $_->[0] eq 'pbeWithSHA1And3-KeyTripleDES-CBC' && $_->[1] eq 'weak' } @{ $p->{enc} } ), '... 3DES is rated weak' );
    }
}
is_deeply( _p12_protection( \'no pkcs12' ), { enc => [] }, 'something else: nothing is reported, nothing fails' );
like( $src, qr/\$mac_bad\s+\? qq\{<span class="st-failed">&#9888; the MAC does NOT match<\/span>/, 'a MAC that does not fit is named as such' );
like( $src, qr/not verified<\/span>\$how\}\s*\n\s*#[^\n]*\n\s*\. \( \( \$prot->\{mac\} \/\/ '' \) eq 'PBMAC1'\s*\n\s*\? ' &ndash; the OpenSSL of this server cannot compute a PBMAC1 integrity check \(RFC 9579\); OpenSSL 3\.4 or later can'/,
      'a PBMAC1 check that could not be made says why' );

#--- 8. signing requests ---------------------------------------------------------------------------
is( _csr_ext_text( 'basicConstraints', { CA => 'FALSE' } ), 'CA:FALSE', 'request: basicConstraints is text, not a hash address' );
is( _csr_ext_text( 'basicConstraints', { CA => 'TRUE', pathLenConstraint => 0 } ), 'CA:TRUE, path length 0', '... with its path length' );
is( _csr_ext_text( 'keyUsage', [ 'keyEncipherment', 'digitalSignature' ] ), 'digitalSignature, keyEncipherment', 'the key usages in the order of their bits' );
is( _csr_ext_text( 'extKeyUsage', [ 'serverAuth', 'clientAuth' ] ), 'serverAuth, clientAuth', 'other lists keep their order' );
is( _csr_ext_text( 'x', undef ), undef, 'no value: none' );
is( _csr_ext_text( 'x', 'abc' ), 'abc', 'a string stays' );
unlike( _csr_ext_text( 'x', { a => 1 } ), qr/HASH\(/, 'an unknown hash is spelled out too' );
like( $src, qr/\$sig_ok = _csr_sig_openssl\(\$der\) unless defined \$sig_ok;/, 'a signature Crypt::PKCS10 cannot check goes to OpenSSL' );
like( $src, qr/'present, not shown \(it travels in clear text inside the request\)'/, 'a challenge password is named, not shown' );
SKIP: {
    my $ossl = main::find_openssl();
    skip 'no openssl binary', 3 unless length $ossl;
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    system(qq{"$ossl" genpkey -algorithm ed25519 -out "$dir/k.pem" 2>/dev/null}) == 0
        && system(qq{"$ossl" req -new -key "$dir/k.pem" -subj /CN=ed.acme.com -outform DER -out "$dir/r.der" 2>/dev/null}) == 0
        or skip 'this openssl has no Ed25519', 3;
    my $der = do { open my $fh, '<:raw', "$dir/r.der" or die $!; local $/; <$fh> };
    main::load_decls( main::exec_decls(), 'sub _csr_sig_openssl' );
    no warnings qw(redefine once);
    local *main::openssl_exec = sub {
        my ( $args, $stdin ) = @_;
        open my $fh, '>:raw', "$dir/in.der" or die $!; print {$fh} $stdin; close $fh;
        my $out = `"$ossl" @$args -in "$dir/in.der" 2>&1`;
        return ( '', $out, $? >> 8 );
    };
    local $HAVE_OPENSSL = 1;
    is( _csr_sig_openssl($der), 1, 'an Ed25519 request: its self-signature verifies' );
    ( my $bad = $der ) =~ s/(.)\z/chr( ord($1) ^ 0xff )/se;
    is( _csr_sig_openssl($bad), 0, '... a changed one does not' );
    is( _csr_sig_openssl('no request'), undef, '... and something else gives no answer' );
}

#--- 9. CMS ----------------------------------------------------------------------------------------
{
    my $content = "Hello audit\r\n";
    my $md      = Digest::SHA::sha256($content);
    my $sha256  = SEQ( OID('2.16.840.1.101.3.4.2.1') );
    my $attrs   = T( 0xA0, SEQ( OID('1.2.840.113549.1.9.3'), T( 0x31, OID('1.2.840.113549.1.7.1') ) )
                         . SEQ( OID('1.2.840.113549.1.9.5'), T( 0x31, T( 0x17, '270101000000Z' ) ) )
                         . SEQ( OID('1.2.840.113549.1.9.4'), T( 0x31, OCT($md) ) ) );
    my $signer  = SEQ( INT(1), SEQ( NAME( [ '2.5.4.3', 'Test CA' ] ), INT(0x1006) ), $sha256, $attrs, SEQ( OID('1.2.840.113549.1.1.1'), T(5) ), OCT( 'S' x 256 ) );
    my $sd = sub { my %a = @_; return SEQ( OID('1.2.840.113549.1.7.2'), T( 0xA0, SEQ( INT(1), T( 0x31, $a{signer} ? $sha256 : '' ),
                       SEQ( OID('1.2.840.113549.1.7.1'), ( $a{content} ? T( 0xA0, OCT( $a{content} ) ) : () ) ),
                       ( $a{crls} ? T( 0xA1, join '', @{ $a{crls} } ) : () ), T( 0x31, $a{signer} // '' ) ) ) ) };
    my $r = cms_summary( $sd->( signer => $signer, content => $content ) );
    is( $r->{signers}[0]{md}, $md, 'SignedData: the messageDigest of the signer is read' );
    is( $r->{signers}[0]{digest_oid}, '2.16.840.1.101.3.4.2.1', '... with the digest it was made with' );
    is( $r->{attached}, 1, '... the content is attached' );
    my $bundle = cms_summary( $sd->( crls => [ CRL(), CRL() ] ) );
    is( $bundle->{n_crls}, 2, 'a bundle: the CRLs it carries are counted' );
    ok( !$bundle->{attached} && !@{ $bundle->{signers} || [] }, '... no content, no signer' );
    like( $src, qr/'none &ndash; a certificate bundle: nothing is signed'/, '... and the page calls that a certificate bundle, not a detached signature' );
    like( $src, qr/the content does NOT have the hash this signer signed/, 'the page compares the content with the messageDigest' );
    is( cms_summary( SEQ( OID('1.2.840.113549.1.9.16.1.23'), T( 0xA0, SEQ( INT(0), T( 0x31, '' ),
            SEQ( OID('1.2.840.113549.1.7.1'), SEQ( OID('2.16.840.1.101.3.4.1.46'), T(5) ) ) ) ) ) )->{content_enc},
        'AES-256-GCM (2.16.840.1.101.3.4.1.46)', 'AuthEnvelopedData: the content encryption is read and named' );
    my $dg = cms_summary( SEQ( OID('1.2.840.113549.1.7.5'), T( 0xA0, SEQ( INT(0), SEQ( OID('1.3.14.3.2.26') ), SEQ( OID('1.2.840.113549.1.7.1') ), OCT( 'd' x 20 ) ) ) ) );
    is( $dg->{inner_alg}, 'SHA-1 (1.3.14.3.2.26)', 'DigestedData: the digest algorithm' );
    like( $src, qr/Content-Type:\\s\*application\/\(\?:x-\)\?pkcs7-\(\?:mime\|signature\)/, 'a message in its S/MIME wrapper is unpacked' );
}

#--- 10. texts and small things --------------------------------------------------------------------
is( _clean_err('decode error 871 878 at /usr/share/perl5/Convert/ASN1.pm line 5.'), 'the structure ends after 871 of 878 bytes: 7 more follow it', 'parser error with two numbers: put into words' );
is( _clean_err('decode error 900 878'), 'the structure is longer than the data (878 bytes)', '... the other way round' );
is( _clean_err("Day '30' out of range 1..28 at x.pm line 3."), 'a date of the certificate does not exist (day 30)', 'a date that does not exist' );
is( _clean_err('some other error at /x/y.pm line 12.'), 'some other error', 'any other error: the place is cut off, as before' );
is( _dn_show( '1.3.6.1.4.1.311.60.2.1.3=DE', '2.5.4.15=Private Organization', '2.5.4.97=NTRDE-1', 'O=ACME', '1.2.3=x' ),
    'jurisdictionC=DE, businessCategory=Private Organization, organizationIdentifier=NTRDE-1, O=ACME, 1.2.3=x', 'attributes of EV certificates get their names' );
is_deeply( [ _der_uris( SEQ( SEQ( T( 0xA0, T( 0xA0, T( 0x86, 'http://crl.acme.com/d.crl' ) ) ) ), SEQ( T( 0xA0, T( 0xA0, T( 0x86, 'http://b.acme.com/d.crl' ) ) ) ) ) ) ],
           [ 'http://crl.acme.com/d.crl', 'http://b.acme.com/d.crl' ], 'Freshest CRL: the addresses are found' );
{
    my $un = SEQ( SEQ( T( 0x0c, 'ACME' ), SEQ( INT(1), INT(2) ) ), T( 0x0c, 'for test purposes' ) );
    is( _unotice_text( $un, 0 ), '[ACME notice 1, 2] for test purposes', 'user notice: the reference stands in front of the text' );
    is( _unotice_text( SEQ( T( 0x0c, 'text only' ) ), 0 ), 'text only', '... a notice without one is as before' );
    is( _unotice_text( SEQ( SEQ( T( 0x0c, 'ACME' ), SEQ( INT(7) ) ) ), 0 ), '[ACME notice 7]', '... a reference alone is shown too' );
}
like( _csr_san_problem( 'RID', '1.2.3' ), qr/^Subject alternative name "1\.2\.3": its type is not one of DNS, IP, email, URI\./, 'CSR generator: a name type that is none of the choices is refused' );
is( scalar( () = _csr_san_ok( 'RID', '1.2.3' ) ), 0, '... and does not go into the request as a DNS name' );
is( _csr_san_problem( 'DNS', 'www.acme.com' ), '', '... a DNS name is fine' );
is_deeply( [ _csr_san_ok( 'dns', 'www.acme.com' ) ], [ 'DNS', 'www.acme.com' ], '... in any case of the type' );
like( $src, qr/is not one of the choices of this form \(\} \. join\( ', ', \@\{ \$c->\[2\] \} \) \. '\)\. Nothing was generated\.'/, 'a key size, curve, digest or key type outside the lists is refused' );
{
    my $named = SEQ( INT(1), OCT( 'k' x 32 ), T( 0xA0, OID('1.2.840.10045.3.1.7') ) );
    my $expl  = SEQ( INT(1), OCT( 'k' x 32 ), T( 0xA0, SEQ( INT(1), SEQ( OID('1.2.840.10045.1.1'), INT(23) ) ) ) );
    my $pem   = sub { "-----BEGIN $_[0]-----\n" . MIME::Base64::encode_base64( $_[1] ) . "-----END $_[0]-----\n" };
    is( _ec_key_explicit( $pem->( 'EC PRIVATE KEY', $named ) ), 0, 'EC key with a named curve' );
    is( _ec_key_explicit( $pem->( 'EC PRIVATE KEY', $expl ) ),  1, 'EC key with explicit parameters (SEC1)' );
    is( _ec_key_explicit( $pem->( 'PRIVATE KEY', SEQ( INT(0), SEQ( OID('1.2.840.10045.2.1'), SEQ( INT(1) ) ), OCT('x') ) ) ), 1, '... in PKCS#8' );
    is( _ec_key_explicit( $pem->( 'PRIVATE KEY', SEQ( INT(0), SEQ( OID('1.2.840.10045.2.1'), OID('1.2.840.10045.3.1.7') ), OCT('x') ) ) ), 0, '... PKCS#8 with a named curve' );
    is( _ec_key_explicit('no key'), 0, 'something else' );
}
like( $src, qr/'the SubjectAltName holds no DNS name and no IP address - rejected by modern browsers for a server/, 'a SAN without a DNS name or IP address is called that' );
like( $src, qr/push \@r, \$from_page->\(qr\/\^Other extensions\$\/\);/, 'the PDF report has the row "Other extensions" of the page' );
like( $src, qr/binary file\} \. \( \$REQ_DER_UPLOADS == 1 \? '' : 's' \) \. qq\{ read as DER\)/, 'a binary upload is not called a PEM block' );
like( $src, qr/key_pem_spki_sha256\( \$_->\[1\], \$pass \), enc =>/, 'key match: an encrypted key is opened with the passphrase' );
like( $src, qr/'the passphrase does not open this encrypted key' : 'the key is encrypted - enter its passphrase to compare'/, '... and the row says why when it cannot be' );
like( $src, qr/of the configuration could not be read as a certificate: \}/, 'Cisco: a block that is no certificate is named' );
like( $src, qr/nomodule\s+=> '<span class="muted">not verified \(Crypt::Argon2 is not installed on this server\)<\/span>'/, 'PuTTY v3 without the module: the row does not ask for the passphrase' );

done_testing();
