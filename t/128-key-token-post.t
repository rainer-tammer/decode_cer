#!/usr/bin/env perl
#
# t/128-key-token-post.t - a token for private key material counts only in the
# body of a POST.
#
# A page that offers a private key for download carries a token; the key
# itself waits on the server. Whoever holds the token can fetch the key while
# the bundle lives. In a GET the token would stand in the URL, and from there
# it reaches the access log of the web server and of any proxy, the browser
# history and a Referer header. So the tool takes such a token from a POST
# body only: for every other request method the parameters dl, cv_token,
# cv_from, p_mail_keytok and cv_discard are removed before anything reads
# them, the request gets the ordinary page and the bundle is not touched.
#
# The one place that used a link with the token, "Convert this key" on the
# decoded SSH key, is a small POST form now.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

#--- 1. the rule itself --------------------------------------------------------------------
{
    package FakeQ;
    sub new { my ( $c, $m, %p ) = @_; return bless { m => $m, p => {%p} }, $c }
    sub request_method { return $_[0]{m} }
    sub param  { my ( $s, $k ) = @_; return defined $k ? $s->{p}{$k} : keys %{ $s->{p} } }
    sub delete { my ( $s, $k ) = @_; delete $s->{p}{$k}; return }
}
main::load_decls('sub _key_tokens_post_only');
my %tok = ( dl => 'key_pkcs8', cv_token => 'a' x 32, cv_from => 'b' x 32, p_mail_keytok => 'c' x 32, cv_discard => 1 );
for my $m (qw(GET HEAD PUT DELETE OPTIONS))
{
    my $q = FakeQ->new( $m, %tok, p_query => 1, tool => 'sshkey' );
    is( _key_tokens_post_only($q), 5, "$m: the five token parameters are removed" );
    is( join( ' ', sort $q->param ), 'p_query tool', "$m: everything else stays" );
}
{
    my $q = FakeQ->new( 'POST', %tok, p_query => 1 );
    is( _key_tokens_post_only($q), 0, 'POST: nothing is removed' );
    is( scalar( () = $q->param ), 6, 'POST: all parameters are still there' );
    $q = FakeQ->new( 'post', %tok );
    is( _key_tokens_post_only($q), 0, 'the method name is compared without regard to case' );
    $q = FakeQ->new( '', cv_token => 'a' x 32 );
    { local $ENV{REQUEST_METHOD} = 'GET'; is( _key_tokens_post_only($q), 1, 'no method from the request object: the environment decides' ); }
    $q = FakeQ->new( '', cv_token => 'a' x 32 );
    { local $ENV{REQUEST_METHOD}; delete $ENV{REQUEST_METHOD}; is( _key_tokens_post_only($q), 1, 'no method at all counts as not POST' ); }
    is( _key_tokens_post_only( FakeQ->new( 'GET', p_query => 1 ) ), 0, 'a GET without such a parameter: nothing to remove' );
}
like( $src, qr/^\$REQ_WRITE_OK = _same_origin_post\(\$query\);[^\n]*\n_key_tokens_post_only\(\$query\);/m,
      'the rule runs once at the start of the request, before any handler' );
ok( index( $src, "\n_key_tokens_post_only(\$query);" ) < index( $src, "\nif ( handle_download(\$query) )" ),
    'in front of the download handler' );
ok( index( $src, "\n_key_tokens_post_only(\$query);" ) < index( $src, "\nif ( handle_discard(\$query) )" ),
    'and of the discard handler' );
{
    # no link is built with a token; a token goes into a hidden field of a form
    my @hits = grep { !/^\s*#/ } $src =~ /^(.*(?:href=|\?)[^\n]*\bcv_(?:from|token)=.*)$/mg;
    is( scalar @hits, 0, 'the tool builds no URL that carries cv_from or cv_token' ) or diag( join "\n", @hits );
    like( $src, qr/<input type="hidden" name="tool" value="sshkey">\}\s*\n\s*\. qq\{<input type="hidden" name="cv_from" value="\$tok">\}/,
          '"Convert this key" is a POST form with the token in a hidden field' );
}

#--- 2. through the tool ------------------------------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::Ed25519; require Crypt::Digest; 1 } ? 1 : 0; }
my $openssl = find_openssl();
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) or openssl not installed', 31 unless $main::RT && $openssl;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    system("cd \Q$d\E && \Q$openssl\E req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 30 -subj '/O=Acme Test/CN=www.acme.com' >/dev/null 2>&1") == 0
        or skip 'openssl could not make a test certificate', 31;
    my $slurp = sub { open my $h, '<', "$d/$_[0]" or die "$_[0]: $!"; local $/; scalar <$h> };
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"; close $c; }
    my $run     = sub { main::cgi_run( @_, cfg => "$d/t.cfg", dir => $d ) };
    my $bundles = sub { opendir my $h, "$d/tmp" or return -1; my @f = grep { /^cvb_.*\.dat$/ } readdir $h; closedir $h; return scalar @f };

    # a certificate with its key: the conversion panel
    my $page = $run->( 'POST', [ [ p_query => 1 ], [ p_cert => $slurp->('k.pem') . $slurp->('c.pem') ], [ p_allowconv => 1 ] ] );
    my ($tok) = $page =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $tok, 'certificate with key: the page carries a download token' ) or skip 'no conversion panel', 30;
    unlike( $page, qr/href="[^"]*(?:cv_token|cv_from)/, 'and no link with a token' );
    is( $bundles->(), 1, 'one bundle waits on the server' );
    my @get = ( [ dl => 'key_pkcs8' ], [ cv_token => $tok ], [ p_allowconv => 1 ] );
    my ( $body, $head ) = $run->( 'GET', \@get );
    unlike( $body, qr/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'GET with dl and the token: no key in the answer' );
    unlike( $head, qr/attachment/i, 'no download' );
    like( $head, qr{Content-Type: text/html}i, 'the answer is an ordinary page' );
    like( $body, qr/Certificate Toolbox/, 'of the tool' );
    is( $bundles->(), 1, 'the bundle is untouched' );
    ( $body, $head ) = $run->( 'HEAD', \@get );
    unlike( $body . $head, qr/-----BEGIN [A-Z ]*PRIVATE KEY-----|attachment/, 'HEAD: the same' );
    ( $body, $head ) = $run->( 'POST', \@get );
    like( $head, qr/attachment/i, 'POST with the same fields: a download' );
    like( $body, qr/\A-----BEGIN PRIVATE KEY-----\n/, 'of the key' );
    # a POST with the token in the URL instead of the body is a POST all the same;
    # the tool's own forms never send it that way
    ( $body, $head ) = $run->( 'GET', [ [ pdf => $tok ] ] );
    unlike( $head, qr/attachment/i, 'the token is of no use as a report token in a GET either' );

    # SSH key tools: generate, download, decode, hand over to Convert
    my $gen = $run->( 'POST', [ [ p_sshkey_gen => 1 ], [ p_ssh_type => 'eddsa' ], [ p_ssh_eddsa => 'ed25519' ],
                                [ p_ssh_comment => 'user@acme' ], [ p_ssh_pass => '' ], [ p_ssh_ppkver => 3 ], [ p_allowconv => 1 ] ] );
    my ($st) = $gen =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $st, 'SSH key generated: the page carries a token' ) or skip 'no SSH result panel', 18;
    my @sget = ( [ dl => 'ssh_priv' ], [ cv_token => $st ], [ p_allowconv => 1 ] );
    unlike( scalar $run->( 'GET', \@sget ), qr/OPENSSH PRIVATE KEY/, 'GET dl=ssh_priv: no key' );
    my $priv = $run->( 'POST', \@sget );
    like( $priv, qr/\A-----BEGIN OPENSSH PRIVATE KEY-----\n/, 'POST dl=ssh_priv: the key' );

    my $dec = $run->( 'POST', [ [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $priv ], [ p_sshkey_dpass => '' ] ] );
    my ($from) = $dec =~ /name="cv_from" value="([0-9a-f]{32})"/;
    ok( defined $from, 'Decode key: a hand-off token is on the page' ) or skip 'no hand-off', 15;
    unlike( $dec, qr/href="[^"]*cv_from/, 'not in a link' );
    my $form = '<form method="post" action="/cgi-bin/decode_cer.mpl#ssh-convert" class="inline-post">'
             . '<input type="hidden" name="tool" value="sshkey"><input type="hidden" name="cv_from" value="' . $from . '">'
             . '<button type="submit" class="btn">Convert this key &rarr;</button></form>';
    ok( index( $dec, $form ) >= 0, 'but in a POST form whose button reads "Convert this key"' );
    my $conv = $run->( 'GET', [ [ tool => 'sshkey' ], [ cv_from => $from ] ] );
    like( $conv, qr/id="ssh-convert"/, 'GET ?tool=sshkey&cv_from=...: the SSH key tools page' );
    unlike( $conv, qr/name="cv_from"|already loaded/, 'without a loaded key' );
    $conv = $run->( 'POST', [ [ tool => 'sshkey' ], [ cv_from => $from ] ] );
    like( $conv, qr/id="ssh-convert"/, 'the same as POST: the SSH key tools page' );
    like( $conv, qr/name="cv_from" value="$from"/, 'its Convert form carries the token' );
    like( $conv, qr/The key you just decoded is already loaded/, 'and says that the key is loaded' );
    my $res = $run->( 'POST', [ [ p_sshkey_conv => 1 ], [ cv_from => $from ], [ p_ssh_pass2 => 'output-pass1' ], [ p_ssh_ppkver2 => 3 ], [ p_allowconv => 1 ] ] );
    my ($rt) = $res =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $rt, 'Convert with the handed-over key gives a result page' ) or skip 'no convert result', 7;
    like( scalar $run->( 'POST', [ [ dl => 'ssh_ppk' ], [ cv_token => $rt ], [ p_allowconv => 1 ] ] ),
          qr/\APuTTY-User-Key-File-[23]: ssh-ed25519\r?\nEncryption: aes256-cbc/, 'whose PuTTY file is the handed-over key, now with a passphrase' );
    # a token whose bundle is gone is not shown as a loaded key
    require Digest::SHA;
    unlink "$d/tmp/cvb_" . Digest::SHA::sha256_hex($from) . '.dat' or die $!;
    $conv = $run->( 'POST', [ [ tool => 'sshkey' ], [ cv_from => $from ] ] );
    unlike( $conv, qr/name="cv_from"|already loaded/, 'hand-off with a token whose key is gone: the plain Convert form' );
    $res = $run->( 'POST', [ [ p_sshkey_conv => 1 ], [ cv_from => $from ], [ p_ssh_pass2 => '' ], [ p_ssh_ppkver2 => 3 ], [ p_allowconv => 1 ] ] );
    like( $res, qr/The decoded key has expired - decode it again, then convert\./, 'Convert with it: the page says the key has expired' );

    # CSR generator: the key of a new request
    my $csr = $run->( 'POST', [ [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_o => 'Acme Test' ], [ p_csr_c => 'DE' ],
                                [ p_csr_keymode => 'new' ], [ p_csr_alg => 'EC' ], [ p_csr_curve => 'prime256v1' ], [ p_allowconv => 1 ] ] );
    my ($ct) = $csr =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $ct, 'CSR with a new key: the page carries a key token' ) or skip 'no CSR key panel', 3;
    my @cget = ( [ dl => 'key_pkcs8' ], [ cv_token => $ct ], [ p_allowconv => 1 ] );
    unlike( scalar $run->( 'GET', \@cget ), qr/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'GET: no key' );
    like( scalar $run->( 'POST', \@cget ), qr/\A-----BEGIN PRIVATE KEY-----\n/, 'POST: the key' );
    opendir my $h, "$d/tmp" or die; my @other = grep { !/^\.\.?$/ && !/^cvb_.*\.dat$/ } readdir $h; closedir $h;
    is( "@other", '', 'after all of this the temp directory holds bundles only' );
}

done_testing;
