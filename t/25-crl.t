#
# t/25-crl.t - decode_crl() rendering + _clean_err().
# Crypt::X509::CRL isn't in the test environment, so a fake stands in for it,
# returning the exact accessor shapes the real module gives (confirmed against
# its source): Issuer = arrayref of "type=value"; this/next_update = epoch;
# crl_number = scalar; revocation_list = hashref keyed by decimal serial ->
# { revocationDate (epoch), crlReason, ... }.
#
use strict;
use warnings;
use Test::More;
use FindBin ();

our $FAKE_ERR = '';
our %FAKE;
{
    package Crypt::X509::CRL;
    sub new { bless {}, shift }
    sub error           { $main::FAKE_ERR }
    sub Issuer          { $main::FAKE{Issuer} }
    sub this_update     { $main::FAKE{this_update} }
    sub next_update     { $main::FAKE{next_update} }
    sub crl_number      { $main::FAKE{crl_number} }
    sub revocation_list { $main::FAKE{revocation_list} }
}
$INC{'Crypt/X509/CRL.pm'} = 1;

require "$FindBin::Bin/testlib.pl";

# Light stubs for the rendering helpers decode_crl calls.
no warnings 'redefine', 'once';
*main::esc = sub { my $s = shift; $s = '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s; };
*main::row      = sub { my ($l,$h)=@_; "ROW|$l|$h\n"; };
*main::row_text = sub { my ($l,$t)=@_; "ROW|$l|".main::esc($t)."\n"; };
*main::pem_body_der = sub { "DERPLACEHOLDER" };
# The placeholder is no CRL, so it has no scope to read; the rows that come
# from the scope are tested with real CRLs in t/158.
*main::_crl_scope   = sub { return undef };
*main::_num_grp     = sub { return $_[0] };
*main::_pdf_obj_add = sub { return };          # the rows for the PDF report: t/144
*main::_crl_spool_der = sub { 'a' x 64 };   # pretend the DER spooled, fixed key
use warnings 'redefine';

main::load_decls( 'sub decode_crl', 'sub _clean_err', 'sub _csv_field' );

#--- _csv_field RFC 4180 quoting ------------------------------------------
is( _csv_field('plain'),        'plain',          'no quoting for a plain value' );
is( _csv_field('a,b'),          '"a,b"',          'comma forces quoting' );
is( _csv_field('he said "hi"'), '"he said ""hi"""', 'embedded quotes doubled' );
is( _csv_field("x\ny"),         qq{"x\ny"},       'newline forces quoting' );
is( _csv_field(undef),          '',               'undef -> empty field' );

#--- _clean_err strips the Perl die location ------------------------------
is( _clean_err('decode error at /usr/opt/perl5/lib/Convert/ASN1/_decode.pm line 61.'),
    'decode error', '_clean_err strips " at FILE line N."' );
is( _clean_err('bad at Foo.pm line 10, <GEN1> line 3.'), 'bad',
    '_clean_err strips the ", <HANDLE> line N" variant' );
is( _clean_err(undef), '', '_clean_err tolerates undef' );

#--- a good CRL with revoked entries --------------------------------------
{
    local $FAKE_ERR = '';
    local %FAKE = (
        Issuer      => [ 'O=Sample Signer Organization', 'OU=Sample Signer Unit',
                         'CN=Sample Signer Cert' ],
        this_update => 1361183520,      # 2013-02-18 10:32:00 UTC
        next_update => 1361184120,      # 2013-02-18 10:42:00 UTC (past -> expired)
        crl_number  => 3,
        revocation_list => {
            '1341767' => { revocationDate => 1361182932, crlReason => 'affiliationChanged' },
            '1341770' => { revocationDate => 1361182962, crlReason => 'keyCompromise' },
        },
    );
    my $html = decode_crl( "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----", 1 );

    like( $html, qr/CRL #1/,                              'renders CRL #1' );
    like( $html, qr/Issuer\|.*Sample Signer Organization/, 'shows the issuer DN' );
    like( $html, qr/CRL number\|3/,                       'shows the CRL number' );
    like( $html, qr/CRL status\|.*EXPIRED/,               'past next_update -> EXPIRED' );
    like( $html, qr/Revoked certificates\|2/,             'counts revoked certs' );
    like( $html, qr/147947 \(1341767\)/,                  'serial shown HEX (decimal)' );
    like( $html, qr/14794A \(1341770\)/,                  'second serial in hex' );
    like( $html, qr/affiliationChanged/,                  'shows the revocation reason' );
    like( $html, qr/crlcsv=a{64}/,                        'CSV download link present' );
    like( $html, qr/Download CSV \(2 entries\)/,          'CSV link labelled with count' );
}

#--- a CRL with no revoked entries ----------------------------------------
{
    local $FAKE_ERR = '';
    local %FAKE = (
        Issuer => [ 'CN=Empty CRL' ], this_update => 1700000000,
        next_update => 2000000000, crl_number => 7, revocation_list => undef,
    );
    my $html = decode_crl( "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----", 2 );
    like( $html, qr/Revoked certificates\|0/, 'zero revoked when list is empty' );
    unlike( $html, qr/Revoked serials/,       'no serials row when none revoked' );
    unlike( $html, qr/crlcsv=/,               'no CSV link when none revoked' );
    like( $html, qr/CRL status\|.*current/,   'future next_update -> current' );
}

#--- the error path shows a clean message (no module path) ----------------
{
    local $FAKE_ERR = 'decode error at /usr/opt/perl5/lib/site_perl/5.28.1/Convert/ASN1/_decode.pm line 61.';
    my $html = decode_crl( "-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----", 3 );
    like  ( $html, qr/not a valid CRL/,            'clean error headline' );
    like  ( $html, qr/ASN\.1 decode failed/,       '"decode error" mapped to a clearer phrase' );
    unlike( $html, qr{_decode\.pm|line 61},        'internal module path is stripped' );
}

done_testing();
