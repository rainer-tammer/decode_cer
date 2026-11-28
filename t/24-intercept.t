#
# t/24-intercept.t - INTERCEPT_CA detection:
#   _ic_parse / _ic_match_cn  (config parsing + case-insensitive CN match)
#   cert_is_intercepted($der) (Issuer CN or Subject CN match)
#
use strict;
use warnings;
use Test::More;
use FindBin ();

# Functional fake parser (the harness ships only a no-op Crypt::X509 stub).
# A synthetic DER is "S:<subject CN>|I:<issuer CN>".
{
    package Crypt::X509;
    sub new {
        my ( $c, %a ) = @_;
        my $d = $a{cert} // '';
        my ( $s ) = $d =~ /S:([^|]*)/; my ( $i ) = $d =~ /I:([^|]*)/;
        bless { s => ( $s // '' ), i => ( $i // '' ) }, $c;
    }
    sub error      { '' }
    sub subject_cn { $_[0]{s} }
    sub issuer_cn  { $_[0]{i} }
}

require "$FindBin::Bin/testlib.pl";

our ( $INTERCEPT_CA, @IC_NAMES, $IC_SRC );
$IC_SRC = "\0unparsed";

main::load_decls(
    'sub _ic_parse', 'sub _ic_match_cn', 'sub cert_is_intercepted', 'sub intercept_banner',
);
sub reparse { $IC_SRC = "\0unparsed"; }
sub der { my ( $s, $i ) = @_; "S:$s|I:$i" }

#--- parsing + CN matching ------------------------------------------------
$INTERCEPT_CA = '"ACME Proxy CA"; "ABC CA"'; reparse();
ok(  _ic_match_cn('ACME Proxy CA'), 'quoted name matches' );
ok(  _ic_match_cn('acme proxy ca'), 'match is case-insensitive' );
ok(  _ic_match_cn('ABC CA'),                'second entry matches' );
ok( !_ic_match_cn('ACME Group Root CA 1'), 'non-listed CA does not match' );
ok( !_ic_match_cn(''),                      'empty CN never matches' );
ok( !_ic_match_cn(undef),                   'undef CN never matches' );

$INTERCEPT_CA = 'Foo CA ; Bar CA'; reparse();     # unquoted, spaced
ok( _ic_match_cn('Foo CA'), 'unquoted entry matches' );
ok( _ic_match_cn('Bar CA'), 'unquoted second entry matches' );

$INTERCEPT_CA = ''; reparse();
ok( !_ic_match_cn('Foo CA'), 'empty INTERCEPT_CA disables matching' );

#--- cert_is_intercepted: Issuer CN (leaf) and Subject CN (the CA itself) --
$INTERCEPT_CA = '"ACME Proxy CA"'; reparse();
ok(  cert_is_intercepted( der( 'foobar.fugazi.com', 'ACME Proxy CA' ) ),
     'leaf issued by the proxy CA is flagged' );
ok(  cert_is_intercepted( der( 'ACME Proxy CA', 'ACME Group Root CA 1' ) ),
     'the proxy CA cert itself is flagged (subject CN)' );
ok( !cert_is_intercepted( der( 'www.example.com', 'DigiCert TLS RSA SHA256 2020 CA1' ) ),
     'ordinary public leaf is not flagged' );

#--- banner over a list ---------------------------------------------------
{
    my @chain = (
        der( 'foobar.fugazi.com',      'ACME Proxy CA' ),
        der( 'ACME Proxy CA',  'ACME Group Root CA 1' ),
        der( 'ACME Group Root CA 1','ACME Group Root CA 1' ),
    );
    like( intercept_banner( \@chain ), qr/intercepting proxy/,
          'banner fires when an interception cert is in the chain' );

    $INTERCEPT_CA = ''; reparse();
    is( intercept_banner( \@chain ), '', 'no banner when INTERCEPT_CA is empty' );
}

done_testing();
