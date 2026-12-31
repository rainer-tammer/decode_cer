#!/usr/bin/env perl
#
# t/118-trust-writable.t - a trust store the web server user can write is not
# used, and every page says so.
#
# "The web server user" is whoever runs the tool: here the user running the
# test. A store is in order when that user cannot write the directory or the
# files read from it (testlib: seal_trust); otherwise it is refused, with no
# switch to turn that off, and each page carries a red banner that names the
# store: public (TRUSTED_CA_DIR), customer (CUSTOMER_TRUSTED_CA_DIR) or both.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 }
        or plan skip_all => 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed';
}
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

my $d = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/$_" for qw(cache crl tmp pub cust);
sub sh { my $c = shift; system("cd \Q$d\E && $openssl $c >/dev/null 2>&1") == 0 or die "openssl $c failed\n" }
sub put { my ( $f, $t ) = @_; open my $h, '>', "$d/$f" or die; print $h $t; close $h }
sub get { my $f = shift; open my $h, '<', "$d/$f" or die "$f: $!"; local $/; <$h> }

# a root in the public store, another one in the customer store, a leaf under the first
put( 'ca.cnf', "[v3_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
             . "[v3_leaf]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:www.acme.com\n" );
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout root.key -out root.pem -days 3000 -subj "/O=Acme Test/CN=Acme Public Root" -extensions v3_ca -config ca.cnf});
sh(qq{req -x509 -newkey rsa:2048 -nodes -keyout corp.key -out corp.pem -days 3000 -subj "/O=Acme Test/CN=Acme Corporate Root" -extensions v3_ca -config ca.cnf});
sh(qq{req -new -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/O=Acme Test/CN=www.acme.com" -config ca.cnf});
sh(qq{x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 200 -extfile ca.cnf -extensions v3_leaf -out leaf.pem});
put( 'pub/mozilla_trust.pem', get('root.pem') );
put( 'cust/corp.pem',         get('corp.pem') );
put( 't.cfg', "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"
            . "TRUSTED_CA_DIR = $d/pub\nCUSTOMER_TRUSTED_CA_DIR = $d/cust\n" );

# run the CGI: a GET with a query string, or a POST of form fields
sub run
{
    my ( $qs, $fields ) = @_;
    my $enc  = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };
    my $body = $fields ? join( '&', map { "$_=" . $enc->( $fields->{$_} ) } sort keys %$fields ) : '';
    put( 'req.body', $body );
    local %ENV = ( %ENV,
        GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
        SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
        HTTPS => 'on', DECODE_CER_CFG => "$d/t.cfg", QUERY_STRING => ( defined $qs ? $qs : '' ),
        $fields ? ( REQUEST_METHOD => 'POST', CONTENT_TYPE => 'application/x-www-form-urlencoded',
                    CONTENT_LENGTH => length $body )
                : ( REQUEST_METHOD => 'GET' ) );
    delete $ENV{DECODE_CER_BASE_CFG};
    delete @ENV{qw(CONTENT_TYPE CONTENT_LENGTH)} unless $fields;
    my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
    my $out = `$^X $inc \Q$script\E < \Q$d\E/req.body 2>\Q$d\E/stderr`;
    main::check_tool_stderr("$d/stderr");
    $out =~ s/^.*?\r?\n\r?\n//s;
    return $out;
}
sub banner { my $h = shift; return $h =~ m{<div class="page-banner page-banner--error"[^>]*>(&\#9888; Trust store.*?)</div>}s ? $1 : '' }
my %decode = ( p_query => 1, p_cert => get('leaf.pem') );

#--- 1. both stores in order: used, and no banner anywhere -----------------------
main::seal_trust( "$d/pub", "$d/cust" );
my $h = run( undef, \%decode );
plan skip_all => 'the tool did not render a trust section here' unless $h =~ /Trust verification/ && $h =~ /Mozilla \(CCADB\)/;
is( banner($h), '', 'sealed stores: no banner on the result page' );
like( $h, qr{<th>Mozilla \(CCADB\)</th><td>.*?>TRUSTED</span>}s, 'sealed stores: the public store is used (TRUSTED)' );
like( $h, qr{<th>Customer / Enterprise</th>}, 'sealed stores: the customer store is used' );
is( banner( run('') ), '', 'sealed stores: no banner on the start page' );
is( get('stderr') =~ /trust store is not used/ ? 1 : 0, 0, 'sealed stores: nothing in the error log' );

#--- 2. the public store is writable -----------------------------------------------
chmod 0755, "$d/pub";
$h = run( undef, \%decode );
my $b = banner($h);
like( $b, qr{^&\#9888; Trust store public \(<code>TRUSTED_CA_DIR</code>\) is WEB server writable! It is not used},
      'writable public store: the banner names it' );
unlike( $b, qr/customer/, '... and only it' );
unlike( $h, qr{<th>Mozilla \(CCADB\)</th>}, '... the public store is not in the trust table' );
like(   $h, qr{<th>Customer / Enterprise</th><td>.*?>UNTRUSTED</span>}s, '... the customer store still is, and does not know the root' );
unlike( $h, qr{<th>[^<]+</th><td>(?:(?!</td>).)*?>TRUSTED</span>}s,
        '... so no store row says TRUSTED on the word of a writable store' );
like( get('stderr'), qr/the public trust store is not used: directory \Q$d\E\/pub is owned by the web server user and writable/,
      '... and the error log has the path and the reason' );
for my $page ( [ '', 'start page' ], [ 'tool=csr', 'CSR tool' ], [ 'tool=convert', 'converter' ], [ 'config', 'configuration view' ] )
{
    my $p = run( $page->[0] );
    next unless $p =~ /<main>/;                     # a page this configuration does not offer
    like( banner($p), qr/Trust store public/, "the banner is on every page: $page->[1]" );
}

#--- 3. both stores are writable: both are named -----------------------------------
chmod 0755, "$d/cust";
$h = run( undef, \%decode );
like( banner($h), qr{^&\#9888; Trust stores public \(<code>TRUSTED_CA_DIR</code>\) and customer \(<code>CUSTOMER_TRUSTED_CA_DIR</code>\) are WEB server writable! They are not used},
      'both writable: the banner names both' );
unlike( $h, qr{<th>Mozilla \(CCADB\)</th>|<th>Customer / Enterprise</th>}, '... and neither store is in a trust table' );
like( banner( run('') ), qr/Trust stores public .* and customer /, '... on the start page as well' );

#--- 4. only the customer store: a writable certificate file is enough -------------
main::seal_trust( "$d/pub", "$d/cust" );
chmod 0664, "$d/cust/corp.pem";
$h = run( undef, \%decode );
$b = banner($h);
like(   $b, qr{^&\#9888; Trust store customer \(<code>CUSTOMER_TRUSTED_CA_DIR</code>\) is WEB server writable!}, 'writable customer file: the banner names the customer store' );
unlike( $b, qr/public/, '... and only it' );
like( $h, qr{<th>Mozilla \(CCADB\)</th><td>.*?>TRUSTED</span>}s, '... the public store is still used' );

#--- 5. in order again: the banner is gone -----------------------------------------
main::seal_trust("$d/cust");
is( banner( run( undef, \%decode ) ), '', 'sealed again: no banner' );

done_testing();
