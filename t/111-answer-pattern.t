#
# t/111-answer-pattern.t - every tool answers a submission in one of three
# ways, with the "New query" and "<- Tools" buttons in the same places:
#
#   * the tool's form again, for a submission that cannot be run: "<- Tools" at
#     the top, a yellow "No input was provided" banner (empty submission) or a
#     red banner naming the problem (input that was refused), the form, and no
#     "New query" button - the form is on the page;
#   * a result page: the <h1>, "New query" + "<- Tools" at the top and again at
#     the bottom;
#   * a tool that cannot run here (plain HTTP): a red banner, no form.
#
# Runs the real CGI, so it needs the tool's runtime; it skips where that is
# missing. The SSH tools and the live checks answer only over HTTPS and to a
# same-origin POST, which the environment below provides.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; require JSON::PP; require Crypt::PK::RSA; require Crypt::Digest; 1 }
        or plan skip_all => 'tool runtime (Crypt::OpenSSL::X509, JSON::PP, CryptX) not installed';
}
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;
my $openssl = find_openssl();

my $dir = File::Temp::tempdir( CLEANUP => 1 );
open my $cf, '>', "$dir/t.cfg" or die;
print $cf "ENABLE_ONLINE_CHECK = 1\nSSH_AUDIT_ENABLE = 1\nENABLE_SSH_KEY = 1\nENABLE_JWT = 1\nENABLE_OPENPGP = 1\n"
        . "CA_CACHE = $dir/cache\nCRL_CACHE = $dir/crl\nCONV_TMP = $dir/tmp\nTRUSTED_CA_DIR = $dir/trust\n";
close $cf;

# POST form fields to the CGI (HTTPS and same-origin unless told otherwise)
sub post
{
    my ( $fields, %opt ) = @_;
    my $enc = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };
    my $body = join '&', map { "$_=" . $enc->( $fields->{$_} ) } sort keys %$fields;
    open my $bf, '>', "$dir/req.body" or die; print $bf $body; close $bf;
    local %ENV = ( %ENV,
        REQUEST_METHOD => 'POST', CONTENT_TYPE => 'application/x-www-form-urlencoded', CONTENT_LENGTH => length $body,
        GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
        SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
        HTTPS => ( $opt{http} ? 'off' : 'on' ), DECODE_CER_CFG => "$dir/t.cfg" );
    delete $ENV{DECODE_CER_BASE_CFG};
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $out = main::tool_out( qq{$^X $inc \Q$script\E < \Q$dir\E/req.body}, $dir );
    $out =~ s/^.*?\r?\n\r?\n//s;                            # drop the HTTP header
    return $out;
}

# where the buttons are: ( top-nav buttons, foot-row buttons, number of "New query" )
sub nav
{
    my $h = shift;
    my ($top)  = $h =~ m{<div class="tool-topnav">(.*?)</div>}s;
    my ($foot) = $h =~ m{<div class="action-row action-row-foot">(.*?)</div>}s;
    my $b = sub { my $x = shift // ''; join '+', ( $x =~ /New query/ ? 'New' : () ), ( $x =~ /Tools/ ? 'Tools' : () ) };
    my $nq = () = $h =~ /<a class="btn"[^>]*>New query<\/a>/g;   # buttons; the page header's menu link is not one
    return ( $b->($top), $b->($foot), $nq );
}
sub is_form_again
{
    my ( $h, $level, $what ) = @_;
    my ( $top, $foot, $nq ) = nav($h);
    is( $top, 'Tools', "$what: only \"Tools\" at the top" );
    is( $foot, '', "$what: no foot row" );
    is( $nq, 0, "$what: no \"New query\" - the form is on the page" );
    like( $h, qr/<div class="page-banner page-banner--$level" role="alert">/, "$what: a $level banner" );
    like( $h, qr/<form\b/, "$what: the form is shown again" );
    unlike( $h, qr/<h1>/, "$what: no result heading" );
    unlike( $h, qr/Back to SSH/, "$what: no button of its own" );
}

#--- an empty submission: the form again with the "No input" banner -------------
my %empty = (
    'Decode'            => { p_query => 'Decode', p_cert => '' },
    'Cisco config'      => { p_cisco => 1 },
    'JWK / JWKS'        => { p_jwk => 1 },
    'JWT / JWS'         => { p_jwt => 1 },
    'OpenPGP'           => { p_pgp => 1 },
    'SSH Key-tools (decode)'  => { p_sshkey_decode => 1 },
    'SSH Key-tools (convert)' => { p_sshkey_conv => 1 },
    'SSH Cert-tools'    => { p_sshcert_decode => 1 },
    'SSH cipher test'   => { p_sshaudit => 1, p_ssh_host => '' },
    ( $openssl ? ( 'CMS / PKCS#7' => { p_cms => 1 }, 'Check a live server' => { p_onlinebtn => 1, p_host => '' } ) : () ),
);
for my $t ( sort keys %empty )
{
    my $h = post( $empty{$t} );
    is_form_again( $h, 'warn', "$t, empty submission" );
    like( $h, qr/No input was provided &ndash; add your input below and try again\./, "$t, empty submission: the same wording everywhere" );
}

#--- input that is refused: the form again with a red banner ---------------------
my %bad = (
    'JWK / JWKS'      => { p_jwk => 1, p_jwk_text => '{"kty":"RSA"' },
    'JWT / JWS'       => { p_jwt => 1, p_jwt_text => 'this is not a token' },
    'OpenPGP'         => { p_pgp => 1, p_pgp_text => 'this is not a key' },
    'SSH Key-tools'   => { p_sshkey_decode => 1, p_sshkey_dtext => 'this is not a key' },
    'SSH Cert-tools'  => { p_sshcert_decode => 1, p_sshcert_dtext => 'this is not a certificate' },
    'SSH cipher test (host)' => { p_sshaudit => 1, p_ssh_host => 'bad host!' },
    'SSH cipher test (port)' => { p_sshaudit => 1, p_ssh_host => 'host.acme.com', p_ssh_port => '99999' },
    ( $openssl ? ( 'CMS / PKCS#7' => { p_cms => 1, p_cms_text => 'this is not a message' },
                   'Check a live server' => { p_onlinebtn => 1, p_host => 'bad host!' } ) : () ),
);
is_form_again( post( $bad{$_} ), 'error', "$_, refused input" ) for sort keys %bad;

#--- a result page: heading, both buttons at the top and at the bottom ------------
{
    my $tok = 'eyJhbGciOiJub25lIn0.eyJzdWIiOiJhIn0.';       # {"alg":"none"} . {"sub":"a"}
    my $h = post( { p_jwt => 1, p_jwt_text => $tok } );
    my ( $top, $foot, $nq ) = nav($h);
    like( $h, qr/<h1>JWT \/ JWS decoder<\/h1>/, 'result page: heading' );
    is( $top, 'New+Tools', 'result page: "New query" and "Tools" at the top' );
    is( $foot, 'New+Tools', 'result page: "New query" and "Tools" at the bottom' );
    is( $nq, 2, 'result page: exactly two "New query" buttons' );
    like( $h, qr/href="\/cgi-bin\/decode_cer\.mpl\?tool=jwt">New query/, 'result page: "New query" reopens the tool, not the tile picker' );
}

#--- a tool that cannot run here: a red banner, no form ---------------------------
for my $t ( [ 'SSH Key-tools', { p_sshkey_decode => 1, p_sshkey_dtext => 'x' } ], [ 'SSH cipher test', { p_sshaudit => 1, p_ssh_host => 'host.acme.com' } ] )
{
    my $h = post( $t->[1], http => 1 );
    my ( $top, $foot, $nq ) = nav($h);
    is( $top, 'Tools', "$t->[0] over plain HTTP: \"Tools\" at the top" );
    like( $h, qr/page-banner--error/, "$t->[0] over plain HTTP: a red banner" );
    unlike( $h, qr/<form\b/, "$t->[0] over plain HTTP: no form" );
}
# the PKCS#12 and keystore error pages: the two buttons of the shared rows only
{
    my $h = post( { p_pfx => 'x.pfx' }, http => 1 );
    my ( $top, $foot, $nq ) = nav($h);
    is( "$top / $foot / $nq", 'New+Tools / New+Tools / 2', 'PKCS#12 over plain HTTP: one top row, one foot row, no third "New query"' );
}

done_testing();
