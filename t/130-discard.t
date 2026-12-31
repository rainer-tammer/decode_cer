#!/usr/bin/env perl
#
# t/130-discard.t - "Discard now": the server copy of private key material can
# be deleted at once, without waiting for its time to run out.
#
# Every panel that offers a private key for download has the button: the key
# conversion panel of a decoded certificate, the key panel of the CSR
# generator, the result panel of the SSH key tools and the decoded SSH key
# that waits for Convert. The button is one more submit button of the form
# that carries the token (or a one-button form of its own); the request
# deletes the bundle of that token, only that one, and answers with a short
# page. No script is involved. The PDF report and the "all certificates"
# download hold no private key and have no such button.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Digest::SHA ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
our $CONV_TMP        = File::Temp::tempdir( CLEANUP => 1 );
our $CONV_BUNDLE_TTL = 600;
our $HAVE_JSON       = eval { require JSON::PP; 1 } ? 1 : 0;
chmod 0700, $CONV_TMP;
plan skip_all => 'JSON::PP not installed (no download bundle can be written)' unless $HAVE_JSON;
main::load_decls( 'sub conv_tmp_dir', 'sub conv_rand_token', 'sub _bundle_crypt', 'sub _bundle_pack', 'sub _bundle_unpack',
                  'sub conv_bundle_store', 'sub conv_bundle_load', 'sub conv_bundle_discard', 'sub conv_bundle_remaining' );
sub bfile { return "$CONV_TMP/cvb_" . Digest::SHA::sha256_hex(shift) . '.dat' }
sub files { opendir my $h, $CONV_TMP or return 'unreadable'; my @f = sort grep { !/^\.\.?$/ } readdir $h; closedir $h; return scalar @f }

#--- 1. the routine ---------------------------------------------------------------------------
{
    my $a = conv_bundle_store( { key => 'KEY A', cn => 'a' } );
    my $b = conv_bundle_store( { key => 'KEY B', cn => 'b' } );
    is( files(), 2, 'two bundles' );
    is( conv_bundle_discard($a), 1, 'discard: 1 when the bundle was deleted' );
    ok( !-e bfile($a), 'its file is gone' );
    ok( -f bfile($b), 'the other bundle is still there' );
    is( conv_bundle_load($a), undef, 'the discarded bundle no longer loads' );
    is( conv_bundle_remaining($a), undef, 'and has no time left' );
    is( conv_bundle_load($b)->{key}, 'KEY B', 'the other one does' );
    is( conv_bundle_discard($a), 0, 'discard again: 0, there is nothing' );
    is( conv_bundle_discard( 'f' x 32 ), 0, 'a token nobody was given: 0' );
    is( conv_bundle_discard($_), undef, 'not a token: undef (' . ( defined $_ ? "'$_'" : 'undef' ) . ')' )
        for undef, '', 'abc', 'F' x 32, ( 'a' x 31 ) . '/', '../' . ( 'a' x 29 ), ( 'a' x 32 ) . "\n", 'a' x 33;
    is( files(), 1, 'none of this touched another file' );

    # only a regular file of this user is removed
    my $t = conv_rand_token(16);
    mkdir bfile($t) or die $!;
    is( conv_bundle_discard($t), 0, 'a directory under the bundle name is left alone' );
    ok( -d bfile($t), 'it is still there' );
    rmdir bfile($t);
    my $victim = "$CONV_TMP/victim.txt";
    { open my $o, '>', $victim or die $!; print $o "x\n"; close $o; }
    symlink $victim, bfile($t) or die $!;
    is( conv_bundle_discard($t), 0, 'a link under the bundle name is left alone' );
    ok( -l bfile($t) && -f $victim, 'the link and its target are still there' );
    unlink bfile($t), $victim;
    conv_bundle_discard($b);
    is( files(), 0, 'the directory is empty at the end' );
}

#--- 2. the wiring ------------------------------------------------------------------------------
{
    my ($h) = $src =~ /(sub handle_discard\b.*?\n\}\n)/s;
    like( $h, qr/return 0 unless defined \$query->param\('cv_discard'\);/, 'the handler acts on cv_discard only' );
    like( $h, qr/conv_bundle_discard\( scalar \$query->param\('cv_token'\) \)/, 'and deletes the bundle of the token in cv_token' );
    like( $h, qr/page_head\( \$query, no_store => 1 \);/, 'its page is not to be stored' );
    like( $src, qr/^if \( handle_discard\(\$query\) \) \{ %CRL_MEM = \(\); exit 0; \}\nif \( handle_download\(\$query\) \)/m,
          'it runs in front of the download handler' );
    like( $src, qr/for my \$k \(qw\(dl cv_token cv_from p_mail_keytok cv_discard\)\)/, 'cv_discard counts in a POST only, like the token (t/128)' );
    for my $panel (qw(conversion_panel _csr_key_dl_section sshkey_result_page))
    {
        my ($s) = $src =~ /(sub \Q$panel\E\b.*?\n\}\n)/s;
        like( $s, qr/print _discard_item\(\);\n\s*print \$query->end_form;/, "$panel: the button is the last row of the download form" );
    }
    my ($dec) = $src =~ /(sub _sshkey_result_section\b.*?\n\}\n)/s;
    like( $dec, qr/print _discard_form\(\$tok\)/, 'decoded SSH key (_sshkey_result_section): a one-button form next to "Convert this key"' );
    for my $no (qw(emit_pdf_report_button emit_all_certs_button pdf_export_form))
    {
        my ($s) = $src =~ /(sub \Q$no\E\b.*?\n\}\n)/s;
        ok( defined $s && $s !~ /_discard_/, "$no: no button (no private key in that bundle)" );
    }
    my ($item) = $src =~ /(sub _discard_item\b.*?\n\}\n)/s;
    like( $item, qr/name="cv_discard" value="1" class="btn conv-btn" formnovalidate>Discard now</, 'the button skips the field checks of the form' );
    # the page script checks the fields only for a download button
    like( $src, qr/btn\.name === 'dl'/, 'the script of the page validates for download buttons only, so "Discard now" is not held up' );
    open my $c, '<', "$FindBin::Bin/../decode_cer.css" or die $!;
    my $css = do { local $/; <$c> };
    like( $css, qr/^\.conv-discard\{/m, 'stylesheet: the discard row' );
    like( $css, qr/^form\.inline-post\{display:inline;/m, 'stylesheet: the one-button form sits in the row like a link button' );
}

#--- 3. through the tool ------------------------------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::Ed25519; require Crypt::Digest; 1 } ? 1 : 0; }
my $openssl = find_openssl();
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) or openssl not installed', 31 unless $main::RT && $openssl;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    for my $n (qw(a b))
    {
        system("cd \Q$d\E && \Q$openssl\E req -x509 -newkey rsa:2048 -nodes -keyout $n.key -out $n.crt -days 30 -subj '/O=Acme Test/CN=$n.acme.com' >/dev/null 2>&1") == 0
            or skip 'openssl could not make a test certificate', 31;
    }
    my $slurp = sub { open my $h, '<', "$d/$_[0]" or die "$_[0]: $!"; local $/; scalar <$h> };
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"; close $c; }
    my $run     = sub { main::cgi_run( @_, cfg => "$d/t.cfg", dir => $d ) };
    my $bundles = sub { opendir my $h, "$d/tmp" or return -1; my @f = grep { /^cvb_.*\.dat$/ } readdir $h; closedir $h; return scalar @f };
    my $button  = qr/<button type="submit" name="cv_discard" value="1" class="btn conv-btn" formnovalidate>Discard now<\/button>/;

    my $pa = $run->( 'POST', [ [ p_query => 1 ], [ p_cert => $slurp->('a.key') . $slurp->('a.crt') ], [ p_allowconv => 1 ] ] );
    my $pb = $run->( 'POST', [ [ p_query => 1 ], [ p_cert => $slurp->('b.key') . $slurp->('b.crt') ], [ p_allowconv => 1 ] ] );
    my ($ta) = $pa =~ /name="cv_token" value="([0-9a-f]{32})"/;
    my ($tb) = $pb =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $ta && defined $tb, 'two pages with a key each' ) or skip 'no conversion panel', 30;
    like( $pa, $button, 'conversion panel: the "Discard now" button' );
    is( scalar( () = $pa =~ /name="cv_discard"/g ), 1, 'once' );
    like( $pa, qr/Delete the server copy of this key material now\./, 'with a line that says what it does' );
    is( $bundles->(), 2, 'two bundles on the server' );

    my $get = $run->( 'GET', [ [ cv_discard => 1 ], [ cv_token => $ta ] ] );
    unlike( $get, qr/Download data discarded/, 'a GET does not discard' );
    is( $bundles->(), 2, 'both bundles are still there' );

    my ( $info, $head ) = $run->( 'POST', [ [ p_allowconv => 1 ], [ cv_token => $ta ], [ cv_discard => 1 ] ] );
    like( $info, qr/Download data discarded/, 'POST: a page titled "Download data discarded"' );
    like( $info, qr/The server copy of the key material has been deleted\./, 'it says the copy is deleted' );
    like( $info, qr/Files you have already downloaded, and whatever your browser still shows, are not\s+affected\./, 'and what is not affected' );
    like( $head, qr/Cache-control: no-store/i, 'the page is not to be stored' );
    unlike( $info, qr/-----BEGIN|<input[^>]*name="cv_token"/, 'it carries neither key material nor a token' );
    is( $bundles->(), 1, 'exactly one bundle is gone' );
    like( scalar $run->( 'POST', [ [ dl => 'key_pkcs8' ], [ cv_token => $tb ], [ p_allowconv => 1 ] ] ),
          qr/\A-----BEGIN PRIVATE KEY-----\n/, 'the other page still downloads its key' );
    my $late = $run->( 'POST', [ [ dl => 'key_pkcs8' ], [ cv_token => $ta ], [ p_allowconv => 1 ] ] );
    unlike( $late, qr/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'a download from the discarded page: no key' );
    like( $late, qr/This download link has expired or is no longer valid\./, 'but the note that the download is no longer valid' );
    like( scalar $run->( 'POST', [ [ cv_discard => 1 ], [ cv_token => $ta ] ] ),
          qr/There was nothing left to delete\./, 'discard a second time: "nothing left to delete"' );
    like( scalar $run->( 'POST', [ [ cv_discard => 1 ], [ cv_token => '../../etc/passwd' ] ] ),
          qr/There was nothing left to delete\./, 'a value that is no token: the same answer' );
    like( scalar $run->( 'POST', [ [ cv_discard => 1 ] ] ), qr/There was nothing left to delete\./, 'no token at all: the same answer' );
    is( $bundles->(), 1, 'and nothing else was deleted' );
    # the download wins when a request names both? No: discard is looked at first.
    $run->( 'POST', [ [ cv_discard => 1 ], [ dl => 'key_pkcs8' ], [ cv_token => $tb ], [ p_allowconv => 1 ] ] );
    is( $bundles->(), 0, 'a request with both a download and discard: discard is done, nothing is sent' );

    # the other panels
    my $csr = $run->( 'POST', [ [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_o => 'Acme Test' ], [ p_csr_c => 'DE' ],
                                [ p_csr_keymode => 'new' ], [ p_csr_alg => 'EC' ], [ p_csr_curve => 'prime256v1' ], [ p_allowconv => 1 ] ] );
    my ($tc) = $csr =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $tc, 'CSR generator: a key token' ) or skip 'no CSR key panel', 9;
    like( $csr, $button, 'CSR key panel: the button' );
    like( scalar $run->( 'POST', [ [ cv_discard => 1 ], [ cv_token => $tc ], [ p_allowconv => 1 ] ] ), qr/has been deleted/, 'it deletes the key of the request' );
    is( $bundles->(), 0, 'no bundle left' );

    my $gen = $run->( 'POST', [ [ p_sshkey_gen => 1 ], [ p_ssh_type => 'eddsa' ], [ p_ssh_eddsa => 'ed25519' ],
                                [ p_ssh_comment => 'user@acme' ], [ p_ssh_pass => '' ], [ p_ssh_ppkver => 3 ], [ p_allowconv => 1 ] ] );
    my ($ts) = $gen =~ /name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $ts, 'SSH key tools: a result token' ) or skip 'no SSH result panel', 5;
    like( $gen, $button, 'SSH result panel: the button' );
    my $priv = $run->( 'POST', [ [ dl => 'ssh_priv' ], [ cv_token => $ts ], [ p_allowconv => 1 ] ] );
    my $dec  = $run->( 'POST', [ [ p_sshkey_decode => 1 ], [ p_sshkey_dtext => $priv ], [ p_sshkey_dpass => '' ] ] );
    my ($tf) = $dec =~ /name="cv_from" value="([0-9a-f]{32})"/;
    my $form = '<form method="post" action="/cgi-bin/decode_cer.mpl" class="inline-post"><input type="hidden" name="cv_token" value="' . ( $tf // '' ) . '">'
             . '<button type="submit" name="cv_discard" value="1" class="btn" title="Delete the server copy of this key now">Discard now</button></form>';
    ok( defined $tf && index( $dec, $form ) >= 0, 'decoded SSH key: a one-button form for the key that waits for Convert' );
    is( $bundles->(), 2, 'two bundles: the generated files and the decoded key' );
    like( scalar $run->( 'POST', [ [ cv_token => $tf ], [ cv_discard => 1 ] ] ), qr/has been deleted/, 'that form deletes the waiting key' );
    is( $bundles->(), 1, 'and only that' );
}

done_testing;
