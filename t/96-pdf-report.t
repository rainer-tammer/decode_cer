#
# t/96-pdf-report.t - end-to-end test of the optional PDF report export.
#
# Decodes a certificate with the "Generate PDF report" checkbox (p_pdfreport=1),
# extracts the token from the "Export PDF" form of the rendered page (a POST
# form with a hidden field; the token is in no URL), posts it, then
# fetches that URL and asserts a real PDF is streamed back. Exercises the whole
# path: cert_fields() -> report_pdf() -> conv_bundle_store() -> POST download.
#
# Needs the tool runtime (Crypt::OpenSSL::X509), an openssl binary for fixtures,
# and PDF::API2 (the feature's gate). Any missing -> skip; the HTML decode path
# is covered by t/89 regardless.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    eval { require Crypt::X509; require Crypt::OpenSSL::X509; 1 }
        or plan skip_all => 'Crypt::OpenSSL::X509 not installed (tool runtime absent)';
    eval { require PDF::API2; 1 }
        or plan skip_all => 'PDF::API2 not installed (PDF report feature is gated off)';
}
my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;
my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "missing $script" unless -f $script;

my $dir = File::Temp::tempdir( CLEANUP => 1 );

# a private CONV_TMP so the two CGI processes share the same token store
mkdir "$dir/convtmp", 0700;
my $cfg = "$dir/decode_cer.cfg";
open my $cf, '>', $cfg or die; print $cf "CONV_TMP = $dir/convtmp\n"; close $cf;

# a self-contained leaf cert (CA:FALSE, with a SAN)
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/ca.key "
     . "-subj /CN=Test-CA -days 90 -out $dir/ca.pem 2>/dev/null");
system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/leaf.key "
     . "-subj /CN=leaf.example -out $dir/leaf.csr 2>/dev/null");
open my $e, '>', "$dir/leaf.ext" or die;
print $e "basicConstraints=CA:FALSE\nsubjectAltName=DNS:leaf.example\n"; close $e;
system("$openssl x509 -req -in $dir/leaf.csr -CA $dir/ca.pem -CAkey $dir/ca.key "
     . "-CAcreateserial -days 90 -extfile $dir/leaf.ext -out $dir/leaf.pem 2>/dev/null");
my $leaf = do { local $/; open my $f, '<', "$dir/leaf.pem" or die; <$f> };
my $ca   = do { local $/; open my $f, '<', "$dir/ca.pem"   or die; <$f> };
plan skip_all => 'fixture build failed'
    unless $leaf && $leaf =~ /BEGIN CERTIFICATE/ && $ca =~ /BEGIN CERTIFICATE/;
# submit the leaf + its CA so the report's per-certificate loop renders both
my $pem = $leaf . $ca;

my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;

# run the CGI: POST body in $in for a submission, or a GET query string.
sub run_cgi {
    my (%a) = @_;
    local $ENV{GATEWAY_INTERFACE} = 'CGI/1.1';
    local $ENV{DECODE_CER_CFG}      = $cfg;
    local $ENV{DECODE_CER_BASE_CFG} = $cfg;
    if ( defined $a{body} ) {
        open my $bf, '>', "$dir/body" or die; print $bf $a{body}; close $bf;
        local $ENV{REQUEST_METHOD} = 'POST';
        local $ENV{CONTENT_TYPE}   = 'application/x-www-form-urlencoded';
        local $ENV{CONTENT_LENGTH} = -s "$dir/body";
        return scalar main::tool_out( qq{$^X $inc \Q$script\E < \Q$dir\E/body}, $dir );
    }
    local $ENV{REQUEST_METHOD} = 'GET';
    local $ENV{QUERY_STRING}   = $a{query} // '';
    return scalar main::tool_out( qq{$^X $inc \Q$script\E}, $dir );
}

my $enc = sub { ( my $v = shift ) =~ s/([^A-Za-z0-9_.~-])/sprintf('%%%02X',ord $1)/ge; $v };

# 1) decode with the PDF checkbox ticked -> the Export PDF pill appears
my $html = run_cgi( body => 'p_cert=' . $enc->($pem) . '&p_pdfreport=1' );
like( $html, qr/Certificate Toolbox/, 'decode page rendered' );
like( $html, qr/Export PDF/,          'Export PDF pill shown when p_pdfreport is set' );

# K7: the button is a POST form with the token in a hidden field
my ($form) = $html =~ m{(<form method="post" action="/cgi-bin/decode_cer\.mpl" class="action-row pdf-export">.*?</form>)}s;
ok( $form, 'Export PDF is a POST form' ) or BAIL_OUT('no Export PDF form in the rendered page');
like( $form, qr{<button type="submit" class="btn">Export PDF</button>}, '... with a submit button' );
my ($tok) = $form =~ /<input type="hidden" name="pdf" value="([a-f0-9]{32})">/;
ok( $tok, '... and the token in a hidden field' )
    or BAIL_OUT('no PDF token in the rendered page');
unlike( $html, qr/[?&]pdf=/, 'the page holds no URL with the token' );

# 2) post the token -> a real PDF is streamed
my $out = run_cgi( body => "pdf=$tok" );
like( $out, qr/Content-Type:\s*application\/pdf/i, 'download sends application/pdf' );
like( $out, qr/%PDF-1\./,                          'body is a PDF document' );
like( $out, qr/%%EOF/,                             'PDF is complete (has EOF marker)' );
cmp_ok( length $out, '>', 1500, 'PDF payload is non-trivial' );

# 3) without the checkbox, no report is generated and no pill appears
my $plain = run_cgi( body => 'p_cert=' . $enc->($pem) );
unlike( $plain, qr/Export PDF/, 'no pill when the PDF checkbox is unticked' );

# 3b) ticked, but nothing to report on: the page says so instead of just lacking the button
{
    my $csr = do { local $/; open my $f, '<', "$dir/leaf.csr" or die; <$f> };
    my $no  = run_cgi( body => 'p_cert=' . $enc->($csr) . '&p_pdfreport=1' );
    unlike( $no, qr/Export PDF/, 'a request alone: no Export PDF button' );
    like( $no, qr/There is no PDF report for this input: it needs at least one certificate/, '... and the page says why' );
    my $q = run_cgi( body => 'p_cert=' . $enc->($csr) );
    unlike( $q, qr/There is no PDF report/, '... not when no report was asked for' );
}

# 4) a malformed / unknown token yields no PDF (graceful, not a crash)
my $bad = run_cgi( body => 'pdf=' . ( 'f' x 32 ) );
unlike( $bad, qr/%PDF-1\./, 'unknown token does not stream a PDF' );

# 4b) K7: the token is not accepted in a URL (it would end up in the access log)
my $get = run_cgi( query => "pdf=$tok" );
unlike( $get, qr/%PDF-1\./, 'a GET with ?pdf=<token> does not stream the report' );
like( $get, qr/Certificate Toolbox/, '... it gets the ordinary page' );
my $again = run_cgi( body => "pdf=$tok" );
like( $again, qr/%PDF-1\./, '... and the token still works in a POST afterwards (the GET did not use it up)' );

# 5) the SAN internal-identifier warning wraps one DNS: entry per line in the PDF
#    (the report wrapper honours the hard "\n" breaks the note carries, instead
#    of reflowing the identifiers into one run-on paragraph).
SKIP: {
    my $pdftotext = do { my $p = `sh -c 'command -v pdftotext' 2>/dev/null`; chomp $p; $p };
    skip 'pdftotext not available', 3 unless $pdftotext && -x $pdftotext;

    # a leaf with several single-label SANs -> triggers _tls_leaf_hygiene
    open my $ie, '>', "$dir/int.ext" or die;
    print $ie "basicConstraints=CA:FALSE\n"
            . "subjectAltName=DNS:smail,DNS:owa,DNS:spgex01,DNS:spgex02\n"; close $ie;
    system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/int.key "
         . "-subj /CN=smail -out $dir/int.csr 2>/dev/null");
    system("$openssl x509 -req -in $dir/int.csr -CA $dir/ca.pem -CAkey $dir/ca.key "
         . "-CAcreateserial -days 90 -extfile $dir/int.ext -out $dir/int.pem 2>/dev/null");
    my $intpem = do { local $/; open my $f, '<', "$dir/int.pem" or die; <$f> };
    skip 'internal-SAN fixture build failed', 3 unless $intpem =~ /BEGIN CERTIFICATE/;

    my $ih = run_cgi( body => 'p_cert=' . $enc->($intpem) . '&p_pdfreport=1' );
    my ($itok) = $ih =~ /name="pdf" value="([a-f0-9]{32})"/;
    skip 'no PDF token for the internal-SAN cert', 3 unless $itok;
    my $ipdf = run_cgi( body => "pdf=$itok" );
    my $i = index( $ipdf, '%PDF' );
    skip 'no PDF streamed for the internal-SAN cert', 3 if $i < 0;

    open my $pf, '>:raw', "$dir/int.pdf" or die; print $pf substr( $ipdf, $i ); close $pf;
    my $txt = `\Q$pdftotext\E -layout \Q$dir\E/int.pdf - 2>/dev/null`;

    like( $txt, qr/^\s*DNS:owa\b/m,    'in the PDF, DNS:owa starts its own line' );
    like( $txt, qr/^\s*DNS:spgex01\b/m, 'in the PDF, DNS:spgex01 starts its own line' );
    # the fix: smail and owa are no longer on the same physical line
    unlike( $txt, qr/DNS:smail\b[^\n]*DNS:owa\b/, 'identifiers are not reflowed onto one run-on line' );
}

done_testing();
