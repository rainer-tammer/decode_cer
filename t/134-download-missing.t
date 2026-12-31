#!/usr/bin/env perl
#
# t/134-download-missing.t - a download is never an empty file.
#
# The buttons of a page ask only for what the page holds. A request built by
# hand can ask for anything: the OpenSSH private key of an SSH result that
# has none (an EdDSA key with a passphrase is given as .ppk only), a chain
# file from the key panel of a generated CSR, an SSH file with the token of a
# certificate page. Such a request used to get an attachment of 0 bytes, a
# file with one line end, or a valid PKCS#7 without a certificate. Now it gets
# a page that says what is missing, and the message does not carry OpenSSL's
# raw text or the path of a temp file.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

#--- 1. the wiring -----------------------------------------------------------------------------
{
    my ($h) = $src =~ /(sub handle_download\b.*?\n\}\n)/s;
    like( $h, qr/unless \( defined \$data && \$data =~ \/\\S\/ \)/, 'an SSH file is sent only when it has content' );
    like( $h, qr/if \( defined \$err \|\| !defined \$bytes \|\| \$bytes !~ \/\\S\/ \)/, 'any other file as well; a lone line end is no content' );
    like( $h, qr/\$need_key\{\$act\}  && \$key  !~ \/\\S\/ \) \{ \$err = 'this page holds no private key'; \}/, 'a file that needs the key is refused in words when the page has none' );
    like( $h, qr/\$need_cert\{\$act\} && \$leaf !~ \/\\S\/ \) \{ \$err = 'this page holds no certificate'; \}/, 'the same for a file that needs the certificate' );
    my @streams = $h =~ /(stream_download\([^;]*;)/g;
    is( scalar @streams, 2, 'the handler sends a file in two places, both behind such a check' );
    my ($run) = $src =~ /(sub openssl_run\b.*?\n\}\n)/s;
    like( $run, qr/_openssl_reason\(\$e\) \|\| 'conversion failed'/, 'a failed conversion reports OpenSSL\'s reason without paths' );
    my ($pfx) = $src =~ /(sub make_pfx\b.*?\n\}\n)/s;
    is( scalar( () = $pfx =~ /_openssl_reason\(\$err\)/g ), 2, 'so does the PKCS#12 builder, in both of its failure branches' );
}

#--- 2. through the tool -----------------------------------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::PK::Ed25519; require Crypt::Digest; require JSON::PP; 1 } ? 1 : 0; }
my $openssl = find_openssl();
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX, JSON::PP) or openssl not installed', 56 unless $main::RT && $openssl;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"; close $c; }
    my $A   = [ p_allowconv => 1 ];
    my @pw  = ( [ out_keypass => 'output-pw1' ], [ out_derpass => 'output-pw1' ], [ out_pfxpass => 'output-pw1' ], [ out_jkspass => 'output-pw1' ] );
    my $run = sub { main::cgi_run( 'POST', $_[0], cfg => "$d/t.cfg", dir => $d ) };
    my $ask = sub                                     # -> ( 'file', bytes ) or ( 'page', the message )
    {
        my ( $tok, $act ) = @_;
        my ( $b, $h ) = $run->( [ [ dl => $act ], [ cv_token => $tok ], $A, @pw ] );
        return ( 'file', $b ) if $h =~ /attachment/i;
        my ($m) = $b =~ /<div class="conv-caution">(.*?)<\/div>/s;
        return ( 'page', defined $m ? $m : '' );
    };
    my @all = qw(cert cert_der key_trad key_pkcs8 key_enc key_der_trad key_der_pkcs8 key_der_enc chain_p7b chain_p7b_root
                 inter inter_root fullchain bundle pfx pfx_root jks jks_root ssh_ppk ssh_priv ssh_pub);

    my %res;                                          # token => action => [ kind, content or message ]
    my $try = sub { my ( $tok, @acts ) = @_; $res{$tok}{$_} = [ $ask->( $tok, $_ ) ] for @acts; return };

    # an SSH result that has no OpenSSH private key file: Ed448 with a passphrase (OpenSSH
    # has no Ed448, so there is no encrypted OpenSSH form of it; the other types get one)
    my $gen = $run->( [ [ p_sshkey_gen => 1 ], [ p_ssh_type => 'eddsa' ], [ p_ssh_eddsa => 'ed448' ], [ p_ssh_comment => 'user@acme' ],
                        [ p_ssh_pass => 'ssh-pass-1' ], [ p_ssh_ppkver => 2 ], $A ] );
    my ($ts) = $gen =~ /<input[^>]*name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $ts, 'SSH key with a passphrase: a result page' ) or skip 'no SSH result', 55;
    is( join( ' ', $gen =~ /name="dl" value="([^"]+)"/g ), 'ssh_ppk ssh_pub', 'it offers the .ppk and the public key, no OpenSSH private key' );
    $try->( $ts, qw(ssh_ppk ssh_priv ssh_pub key_trad key_pkcs8 pfx jks chain_p7b cert bundle nonsense) );
    my $r = $res{$ts};
    is( $r->{ssh_priv}[0], 'page', 'a request for the private key file all the same: a page, no download' );
    like( $r->{ssh_priv}[1], qr/\AThis file is not part of the result\. The result page lists the files that can be downloaded for this key, and says why one is missing\.\z/,
          'which says that the file is not part of the result' );
    ok( $r->{ssh_ppk}[0] eq 'file' && $r->{ssh_ppk}[1] =~ /\APuTTY-User-Key-File-2: ssh-ed448/, 'the .ppk it offers still downloads' );
    ok( $r->{ssh_pub}[0] eq 'file' && $r->{ssh_pub}[1] =~ /\Assh-ed448 \S+ user\@acme/, 'so does the public key' );
    is( join( ' | ', map { "$r->{$_}[0]: $r->{$_}[1]" } qw(key_trad key_pkcs8 pfx jks) ),
        join( ' | ', ('page: Conversion failed: this page holds no private key') x 4 ),
        'certificate and keystore files asked for with the token of that SSH page: "this page holds no private key"' );
    is( join( ' | ', map { "$r->{$_}[0]: $r->{$_}[1]" } qw(chain_p7b cert bundle) ),
        'page: Conversion failed: this page holds no certificate | page: Conversion failed: this page holds no certificate | '
      . 'page: Conversion failed: this page has nothing to put into that file',
        'a chain or certificate file: "no certificate"; a bundle: "nothing to put into that file"' );

    # the key panel of a generated CSR: a key and nothing else
    my $csr = $run->( [ [ p_csr_go => 1 ], [ p_csr_new => 1 ], [ p_csr_cn => 'www.acme.com' ], [ p_csr_keymode => 'new' ], [ p_csr_alg => 'EC' ], [ p_csr_curve => 'P-256' ], $A ] );
    my ($tc) = $csr =~ /<input[^>]*name="cv_token" value="([0-9a-f]{32})"/;
    ok( defined $tc, 'CSR with a new key: a key panel' ) or skip 'no CSR key panel', 47;
    $try->( $tc, @all, 'nonsense' );
    $r = $res{$tc};
    my %want = (
        ( map { $_ => qr/\AConversion failed: this page holds no certificate\z/ } qw(cert cert_der chain_p7b chain_p7b_root fullchain pfx pfx_root jks jks_root) ),
        inter      => qr/\AConversion failed: no intermediate certificates\z/,
        inter_root => qr/\AConversion failed: no root certificate available\z/,
        ( map { $_ => qr/\AThis file is not part of the result\./ } qw(ssh_ppk ssh_priv ssh_pub) ),
    );
    for my $act (@all)
    {
        if ( $want{$act} )
        {
            is( $r->{$act}[0], 'page', "key panel, $act: no download" );
            like( $r->{$act}[1], $want{$act}, '... and the page says what is missing' );
        }
        else
        {
            is( $r->{$act}[0], 'file', "key panel, $act: a download" );
            cmp_ok( length $r->{$act}[1], '>', 100, '... with content' );
        }
    }
    # whatever was asked: no temp path and no raw OpenSSL text on any of these pages
    my @pages = map { values %$_ } values %res;
    cmp_ok( scalar @pages, '>=', 33, 'looked at ' . scalar(@pages) . ' answers' );
    my @leaks = grep { $_->[0] eq 'page' && $_->[1] =~ /\Q$d\E|cvcnv|cvpfx|cvp7b|:error:|\.c:\d+:/ } @pages;
    is( scalar @leaks, 0, 'no message names a temp file or quotes the error queue' ) or diag( join "\n", map { $_->[1] } @leaks );
    is( scalar( grep { $_->[0] eq 'file' && $_->[1] !~ /\S/ } @pages ), 0, 'no download is empty' );
    is( scalar( grep { $_->[0] eq 'page' && $_->[1] eq '' } @pages ), 0, 'every refusal carries a message' );
    opendir my $h, "$d/tmp" or die; my @other = grep { !/^\.\.?$/ && !/^cvb_.*\.dat$/ } readdir $h; closedir $h;
    is( "@other", '', 'no temp file is left by the refused requests' );
}

done_testing;
