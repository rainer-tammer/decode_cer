#!/usr/bin/env perl
#
# t/122-conv-tmp-fallback.t - K8: a CONV_TMP that cannot be used never ends the
# request, and the page says what is wrong.
#
# conv_tmp_dir() uses the configured CONV_TMP only when it belongs to the user
# the tool runs as and is not group- or world-writable (F7); otherwise a
# private directory under the system temp directory takes its place. One case
# slipped through: a CONV_TMP that cannot be examined at all (it is missing and
# cannot be created, or a directory above it is closed) was returned as it was,
# the first temp file could not be created, and the page ended right after
# <body>. Now that case falls back like the others, and for every fallback
#
#   - $CONV_TMP_PROBLEM holds the reason for the request,
#   - the error log gets one line per worker with the path, the reason and the
#     directory used instead,
#   - every page carries a banner (conv_tmp_banner, printed by page_head).
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use File::Spec ();
# esc() of the tool uses CGI::escapeHTML
BEGIN { eval { require CGI; 1 } or plan skip_all => 'CGI.pm not installed' }

# the "system temp directory" of this test is a directory of its own
my $d;
BEGIN {
    $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/systmp", 0700 or die;
    $ENV{TMPDIR} = "$d/systmp";
}
require "$FindBin::Bin/testlib.pl";
plan skip_all => 'the system temp directory cannot be redirected with TMPDIR here'
    unless File::Spec->tmpdir eq "$d/systmp";

main::load_decls( 'sub conv_tmp_dir', 'sub conv_tmp_banner', 'sub page_banner', 'sub esc' );
our ( $CONV_TMP, $CONV_TMP_RANDOM, $CONV_TMP_PROBLEM, %CONV_TMP_WARNED );
my @warned;
$SIG{__WARN__} = sub { my $m = shift; if ( $m =~ /^decode_cer: CONV_TMP / ) { push @warned, $m; return; } main::pass_warning($m); };
my $FALLBACK = "$d/systmp/decode_cer-$>";
sub mode  { return sprintf '%04o', ( stat shift )[2] & 07777 }
sub owner { return ( stat shift )[4] }
sub can_write_temp
{
    my $dir = shift;
    my ( $fh, $f ) = eval { File::Temp::tempfile( 'cvxXXXXXX', DIR => $dir, SUFFIX => '.in', UNLINK => 0 ) };
    return 0 unless $fh;
    close $fh; unlink $f;
    return 1;
}

#--- 1. the ordinary cases: nothing to report ----------------------------------------
$CONV_TMP = '';
is( conv_tmp_dir(), "$d/systmp", 'CONV_TMP empty: the system temp directory' );
is( $CONV_TMP_PROBLEM, '', '... and no problem' );
$CONV_TMP = "$d/ok";
is( conv_tmp_dir(), "$d/ok", 'CONV_TMP missing but creatable: it is created and used' );
is( mode("$d/ok"), '0700', '... with mode 0700' );
is( $CONV_TMP_PROBLEM, '', '... and no problem' );
is( conv_tmp_banner(), '', '... no banner' );
is( scalar @warned, 0, '... nothing in the error log' );

#--- 2. K8: a CONV_TMP that cannot be examined -------------------------------------------
{ open my $f, '>', "$d/file" or die; print $f "x\n"; close $f; }
$CONV_TMP = "$d/file/sub";                     # a regular file stands where a directory would have to be
my $got = conv_tmp_dir();
is( $got, $FALLBACK, 'CONV_TMP that cannot be created or examined: the private fallback directory is used' );
ok( -d $FALLBACK, '... it exists' );
is( mode($FALLBACK), '0700', '... with mode 0700' );
is( owner($FALLBACK), $>, '... and belongs to the user the tool runs as' );
ok( can_write_temp($got), '... and a temp file can be created in it (this ended the request before)' );
is( $CONV_TMP_PROBLEM, 'it does not exist or cannot be reached', '... the reason is kept for the page' );
is( scalar @warned, 1, '... and one line went to the error log' );
like( $warned[0], qr{^decode_cer: CONV_TMP \(\Q$d\E/file/sub\) is not used: it does not exist or cannot be reached \(.+\)\. Temporary files go to \Q$FALLBACK\E instead\. Create \Q$d\E/file/sub for the web server user \(owner only, mode 0700\) or correct CONV_TMP\.$},
      '... with the path, the reason, the system error, the directory used instead and what to do' );
is( conv_tmp_dir(), $FALLBACK, 'the next call returns the same directory' );
is( scalar @warned, 1, '... without a second line in the error log (once per worker)' );
my $b = conv_tmp_banner();
like( $b, qr{^<div class="page-banner page-banner--error" role="alert">&\#9888; Temporary directory <code>CONV_TMP</code> cannot be used: it does not exist or cannot be reached\. A private directory under the system temp directory is used instead\. },
      'the banner says what is wrong and that the tool works on' );
like( $b, qr{Create the configured directory for the web server user \(owner only, mode 0700\) or correct <code>CONV_TMP</code>; the error log names the path\.</div>},
      '... and what to do' );
unlike( $b, qr/\Q$d\E/, '... without a path on the page' );

#--- 3. the cases that fell back before are reported the same way -----------------------------
mkdir "$d/wide" or die; chmod 0777, "$d/wide";
$CONV_TMP = "$d/wide";
is( conv_tmp_dir(), $FALLBACK, 'world-writable CONV_TMP: fallback' );
is( $CONV_TMP_PROBLEM, 'it is group- or world-writable', '... with its reason' );
chmod 0770, "$d/wide";
is( conv_tmp_dir(), $FALLBACK, 'group-writable CONV_TMP: fallback' );
$CONV_TMP = "$d/file";
is( conv_tmp_dir(), $FALLBACK, 'CONV_TMP that is a file: fallback' );
is( $CONV_TMP_PROBLEM, 'it is not a directory', '... with its reason' );
SKIP: {
    skip 'changing the owner of a directory needs root', 3 unless $> == 0;
    mkdir "$d/foreign", 0700 or die;
    chown 65534, 65534, "$d/foreign" or skip 'chown failed', 3;
    $CONV_TMP = "$d/foreign";
    is( conv_tmp_dir(), $FALLBACK, 'CONV_TMP of another user: fallback' );
    is( $CONV_TMP_PROBLEM, 'it does not belong to the web server user', '... with its reason' );
    like( $warned[-1], qr/is not used: it does not belong to the web server user\. Temporary files go to/, '... and its line in the error log' );
}
$CONV_TMP = "$d/ok";
is( conv_tmp_dir(), "$d/ok", 'a CONV_TMP in order is used again at once' );
is( $CONV_TMP_PROBLEM, '', '... and the problem is gone' );
is( conv_tmp_banner(), '', '... and so is the banner' );

#--- 4. the fallback itself is not taken on trust -----------------------------------------------
$CONV_TMP = "$d/file/sub";
chmod 0777, $FALLBACK;                            # as if another local user had planted it
$got = conv_tmp_dir();
isnt( $got, $FALLBACK, 'a fallback directory that is world-writable is not used' );
like( $got, qr{^\Q$d\E/systmp/decode_cer-[A-Za-z0-9_]{6}$}, '... a fresh private directory is' );
is( mode($got), '0700', '... with mode 0700' );
is( conv_tmp_dir(), $got, '... and the same one on the next call' );
ok( can_write_temp($got), '... usable for temp files' );
chmod 0700, $FALLBACK;

#--- 5. through the tool: the page is complete and carries the banner ---------------------------------
SKIP: {
    my $script = "$FindBin::Bin/../decode_cer.mpl";
    my $openssl = find_openssl();
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) or openssl not available', 8
        unless $openssl && -f $script
            && eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 };
    system( "$openssl req -x509 -newkey rsa:2048 -nodes -keyout \Q$d\E/k.pem -out \Q$d\E/c.pem -days 3 -subj /CN=tmp.acme.com >/dev/null 2>&1" );
    skip 'openssl could not create a certificate', 8 unless -s "$d/c.pem";
    my $pem = do { open my $f, '<', "$d/c.pem" or die; local $/; <$f> };
    my $run = sub {
        my $conv = shift;
        open my $c, '>', "$d/t.cfg" or die;
        print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nTRUSTED_CA_DIR = $d/none\nCONV_TMP = $conv\n";
        close $c;
        ( my $v = $pem ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge;
        my $body = "p_query=1&p_cert=$v";
        open my $bf, '>', "$d/req.body" or die; print $bf $body; close $bf;
        local %ENV = ( %ENV,
            REQUEST_METHOD => 'POST', CONTENT_TYPE => 'application/x-www-form-urlencoded', CONTENT_LENGTH => length $body,
            GATEWAY_INTERFACE => 'CGI/1.1', SERVER_NAME => 'certtool.acme.com', HTTP_HOST => 'certtool.acme.com',
            SERVER_PORT => 443, SCRIPT_NAME => '/cgi-bin/decode_cer.mpl', HTTP_ORIGIN => 'https://certtool.acme.com',
            HTTPS => 'on', DECODE_CER_CFG => "$d/t.cfg" );
        delete $ENV{DECODE_CER_BASE_CFG};
        my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;
        my $page = `$^X $inc \Q$script\E < \Q$d\E/req.body 2>\Q$d\E/stderr`;
        main::check_tool_stderr("$d/stderr");
        return $page;
    };
    my $h = $run->("$d/file/sub");
    like( $h, qr{</html>\s*\z}, 'unusable CONV_TMP: the page is complete' );
    like( $h, qr/tmp\.acme\.com/, '... the certificate is decoded' );
    like( $h, qr{<main>\s*<div class="page-banner page-banner--error" role="alert">&\#9888; Temporary directory <code>CONV_TMP</code> cannot be used: it does not exist or cannot be reached\.},
          '... and the banner stands at the top of the page' );
    my $log = do { open my $f, '<', "$d/stderr" or die; local $/; <$f> };
    like( $log, qr{decode_cer: CONV_TMP \(\Q$d\E/file/sub\) is not used: it does not exist or cannot be reached},
          '... the error log names the path' );
    is( scalar( () = $log =~ /CONV_TMP \(/g ), 1, '... once for the request' );
    $h = $run->("$d/ok");
    like( $h, qr{</html>\s*\z}, 'usable CONV_TMP: the page is complete' );
    unlike( $h, qr/Temporary directory <code>CONV_TMP<\/code> cannot be used/, '... without the banner' );
    $log = do { open my $f, '<', "$d/stderr" or die; local $/; <$f> };
    unlike( $log, qr/CONV_TMP \(/, '... and nothing in the error log' );
}

done_testing();
