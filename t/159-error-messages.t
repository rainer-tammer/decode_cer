#!/usr/bin/perl
#
# t/159-error-messages.t - a read, execution or decode error ends in a message
# that says what happened. What the run of 299 bad inputs and of four broken
# environments (no OpenSSL, an OpenSSL that fails, one that hangs, directories
# that cannot be written) found.
#
# Checked here:
#   - a binary upload that cannot be converted says why, in place of "No PEM
#     block found": no OpenSSL, OpenSSL timed out (and is not tried in four more
#     forms), none of the kinds the page reads; a PKCS#7 bundle likewise,
#   - an uploaded file that is neither PEM text nor binary DER, or empty, is
#     named as not read and not counted as "binary file read as DER",
#   - an RSA-PSS key that OpenSSL did not read is named as such,
#   - the live check tells a failed openssl program from a server that served
#     no certificate,
#   - a CRL entry without a date gets none (it read "1 January 1970"),
#   - a report, a list of certificates or the list of a CRL that is no longer
#     on the server: a page that says so, not the start page,
#   - a tool that is not there or switched off: a line above the tiles,
#   - an empty form: "No input was provided".
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
our ( $HAVE_OPENSSL, @REQ_UPLOAD_WHY, %CRL_WHY, $CRL_MAX );
$CRL_MAX = 8_000_000;

#--- 1. uploads that cannot be converted ------------------------------------------------------------
main::load_decls( main::exec_decls(), map { "sub $_" } qw(normalize_blob _upload_name _upload_check _tlv _der_items _der_oid _pem_is_pss_key) );
{
    no warnings qw(redefine once);
    my ( @calls, $mode );
    *main::_der_kind         = sub { return undef };
    *main::_is_enc_pkcs8_der = sub { return 0 };
    *main::cert_pem_from_der = sub { return "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n" };
    *main::openssl_exec      = sub { push @calls, $_[0][0];
                                     return $mode eq 'slow' ? ( undef, '', -2 ) : $mode eq 'crl' && $_[0][0] eq 'crl' ? ( "-----BEGIN X509 CRL-----\nx\n-----END X509 CRL-----\n", '', 0 ) : ( '', 'unable to load', 1 ) };
    *main::openssl_run       = sub { my ( $o, $e, $rc ) = main::openssl_exec(@_); return $rc ? ( undef, 'unable to load PKCS7 object' ) : ( $o, undef ) };
    my $der = "\x30\x82\x01\x00" . ( "\x05" x 256 );
    my $run = sub { ( $mode, $HAVE_OPENSSL ) = @_[ 0, 1 ]; @calls = @REQ_UPLOAD_WHY = (); return normalize_blob( $_[2] // $der ) };

    is( $run->( 'fail', 1 ), '', 'a binary file OpenSSL reads as nothing: no PEM' );
    is( scalar @calls, 5, '... after the five kinds were tried' );
    like( $REQ_UPLOAD_WHY[0], qr/^a binary \(DER\) file is none of the kinds this page reads \(certificate, CRL, signing request, private or public key, parameters, OCSP response, PKCS#7 bundle\), or it is damaged$/,
          '... and the reason is kept for the page' );
    like( $run->( 'crl', 1 ), qr/BEGIN X509 CRL/, 'a binary CRL: converted' );
    is( scalar @REQ_UPLOAD_WHY, 0, '... without a reason' );
    is( $run->( 'slow', 1 ), '', 'OpenSSL hangs: no PEM' );
    is( scalar @calls, 1, '... and it is not started four more times' );
    like( $REQ_UPLOAD_WHY[0], qr/^a binary \(DER\) file was not read: OpenSSL timed out after \d+ s and was stopped \(EXEC_TIMEOUT\)$/, '... the reason names the time limit' );
    is( $run->( 'fail', 0 ), '', 'no OpenSSL, and the file is no certificate: no PEM' );
    is( scalar @calls, 0, '... nothing is started' );
    like( $REQ_UPLOAD_WHY[0], qr/is read with the openssl program, which is not available on this server; paste the object as PEM text instead$/, '... the reason says what is missing' );
    my $p7 = "-----BEGIN PKCS7-----\nMAA=\n-----END PKCS7-----\n";
    is( $run->( 'fail', 1, $p7 ), '', 'a PKCS#7 bundle OpenSSL cannot read: no PEM' );
    is( $REQ_UPLOAD_WHY[0], 'a PKCS#7 bundle could not be read (unable to load PKCS7 object)', '... with what OpenSSL said' );
    $run->( 'fail', 0, $p7 );
    like( $REQ_UPLOAD_WHY[0], qr/^a PKCS#7 bundle is read with the openssl program, which is not available/, '... or that there is no OpenSSL' );
    is( $run->( 'fail', 1, "plain text\n" ), "plain text\n", 'text passes through' );
    is( scalar @REQ_UPLOAD_WHY, 0, '... without a reason' );
    is( $run->( 'fail', 1, '' ), '', 'empty input: empty' );
}
like( $src, qr/print qq\{<div class="cert-error">\} \. esc\( ucfirst \$_ \) \. qq\{\.<\/div>\\n\} for \@REQ_UPLOAD_WHY;\n\s+print qq\{<div class="login-notice">No PEM block found/,
      'the reasons stand in front of "No PEM block found"' );
like( $src, qr/^\@REQ_UPLOAD_WHY = \(\);$/m, 'the reasons are emptied with every request' );

#--- 2. an RSA-PSS key ------------------------------------------------------------------------------
{
    my $T = sub { my ( $t, $c ) = @_; return chr($t) . chr( length $c ) . $c };
    my $p8 = sub { my $oid = shift; return "-----BEGIN PRIVATE KEY-----\n" . MIME::Base64::encode_base64( $T->( 0x30, $T->( 2, "\x00" ) . $T->( 0x30, $T->( 6, $oid ) ) . $T->( 4, 'key' ) ) ) . "-----END PRIVATE KEY-----\n" };
    is( _pem_is_pss_key( $p8->( pack 'H*', '2a864886f70d01010a' ) ), 1, 'a PKCS#8 key of the type id-RSASSA-PSS is recognised without OpenSSL' );
    is( _pem_is_pss_key( $p8->( pack 'H*', '2a864886f70d010101' ) ), 0, 'an ordinary RSA key is not' );
    is( _pem_is_pss_key("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMAA=\n-----END ENCRYPTED PRIVATE KEY-----\n"), 0, 'an encrypted key gives no answer' );
    is( _pem_is_pss_key(undef), 0, 'undef' );
    is( _pem_is_pss_key('garbage'), 0, 'something else' );
    like( $src, qr/: _pem_is_pss_key\(\$pem\)\n\s+\? 'an RSA-PSS key is read with the openssl program, which ' \. \( \$HAVE_OPENSSL \? 'did not read this one' : 'is not available on this server' \)/,
          'the key box names the reason in place of "could not parse private key"' );
}

#--- 3. the live check: the program failed, or the server served nothing ----------------------------
main::load_decls( 'sub _sclient_err', 'sub _openssl_reason' );
is( _sclient_err("CONNECTED(00000003)\n---\nno peer certificate available\n---\n"), 'no certificate was served', 'a connection without a certificate: "no certificate was served"' );
like( _sclient_err("error while loading shared libraries: libssl.so.3: cannot open shared object file\n"),
      qr/^the openssl program did not make a connection \(it said: .*libssl\.so\.3/, 'the program did not start: its own words' );
is( _sclient_err(''), 'no certificate was served', 'no output at all' );
is( _sclient_err("connect:errno=111\n"), 'connection refused', 'the known causes are as before' );
like( _sclient_err( 'x' x 500 ), qr/^the openssl program did not make a connection \(it said: x{160} \.\.\.\)$/, 'a long text is cut' );
like( $src, qr/my \$why = _exec_timed_out\(\$rc1\) \? 'OpenSSL timed out' : \( _openssl_reason\(\$e1\) \/\/ '' \);/, 'an OCSP request that was not built says why' );
like( $src, qr/Crypt::PKCS10 cannot verify this signature algorithm, and the openssl program is not available/, 'request without OpenSSL: the row does not speak of "this OpenSSL"' );
like( $src, qr/\( \$HAVE_OPENSSL \? 'this host runs ' \. esc\(\$v\) : 'this host has no openssl program' \)/, 'PKCS#12 note without OpenSSL' );

#--- 4. a CRL entry without a date ------------------------------------------------------------------
main::load_decls( main::limit_decls(), map { "sub $_" } qw(crl_status _crl_scope_problem) );
{
    no warnings qw(redefine once);
    *main::_req_over_budget   = sub { return 0 };
    *main::crl_host           = sub { return 'crl.acme.com' };
    *main::_serial_to_hexnorm = sub { return $_[0] };
    my $list;
    *main::crl_get = sub { return { nu => time + 86400, list => $list } };
    $list = { 4097 => 1798588800 };
    is( ( crl_status( 'i', { serial => 4097, is_ca => 0 }, 'http://crl.acme.com/a.crl' ) )[1], 'listed in CRL crl.acme.com on Wed Dec 30 00:00:00 2026 GMT', 'a revoked entry with its date' );
    $list = { 4097 => 1 };
    my ( $st, $why ) = crl_status( 'i', { serial => 4097, is_ca => 0 }, 'http://crl.acme.com/a.crl' );
    is( $st, 'revoked', 'an entry whose date was not read: revoked' );
    is( $why, 'listed in CRL crl.acme.com', '... without a date, not "1 January 1970"' );
    *main::crl_get = sub { return 'TOOBIG' };
    ( $st, $why ) = crl_status( 'i', { serial => 4097, is_ca => 0 }, 'http://crl.acme.com/a.crl' );
    is( $st, 'unknown', 'a CRL above the size limit: unknown' );
    unlike( $why, qr/signature/, '... and the reason is not that of a wrong signature' );
    like( $why, qr/8 MB|larger|size/i, '... it names the size limit' );
    *main::crl_get = sub { return 'UNVERIFIED' };
    like( ( crl_status( 'i', { serial => 4097, is_ca => 0 }, 'http://crl.acme.com/a.crl' ) )[1], qr/signature does not verify/, 'a CRL whose signature is wrong: said so' );
}

#--- 5. pages for what is no longer there, through the script ---------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; 1 } ? 1 : 0; }
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 17 unless $main::RT;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\nENABLE_SSH_KEY = 0\n"; close $c; }
    my $run = sub { main::cgi_run( @_, cfg => "$d/t.cfg", dir => $d ) };
    my ( $body, $head ) = $run->( 'POST', [ [ pdf => 'a' x 32 ] ] );
    like( $body, qr/Report no longer available/, 'a report token that has run out: a page that says so' );
    like( $body, qr/This PDF report is no longer on the server\. A report is kept for 10 minutes after its page was made/, '... with the time a report is kept' );
    like( $head, qr{Content-Type: text/html}i, '... as an ordinary page' );
    like( scalar $run->( 'POST', [ [ pdf => '<script>' ] ] ), qr/Report no longer available/, 'a token that is none: the same page' );
    unlike( scalar $run->( 'GET', [ [ pdf => 'a' x 32 ] ] ), qr/Report no longer available/, 'a GET is not a request for a report' );
    like( scalar $run->( 'POST', [ [ certs => 'b' x 32 ] ] ), qr/This list of certificates is no longer on the server/, 'the list of certificates of a keystore' );
    $body = $run->( 'GET', [ [ crlcsv => 'c' x 64 ] ] );
    like( $body, qr/CRL list no longer available/, 'the list of a CRL whose copy is gone' );
    like( $body, qr/Decode the CRL again to get the list of its entries/, '... with what to do' );
    like( scalar $run->( 'GET', [ [ crlcsv => '../../etc/passwd' ] ] ), qr/CRL list no longer available/, 'a name that is no fingerprint: the same page, no file is opened' );
    $body = $run->( 'GET', [ [ tool => 'nope' ] ] );
    like( $body, qr/There is no tool "nope"\. The tools of this server are below\./, 'a tool that does not exist' );
    $body = $run->( 'GET', [ [ tool => '<script>alert(1)</script>' ] ] );
    like( $body, qr/There is no tool "\?script\?alert\?1\?\?\?script\?"/, 'its name is shown without markup' );
    unlike( $body, qr/<script>alert\(1\)/, '... none of it reaches the page' );
    like( scalar $run->( 'GET', [ [ tool => 'sshkey' ] ] ), qr/The tool "sshkey" is not available on this server: it is switched off in the configuration, or something it needs is missing\./,
          'a tool that is switched off' );
    unlike( scalar $run->( 'GET', [] ), qr/There is no tool|is not available on this server/, 'the start page has no such line' );
    unlike( scalar $run->( 'GET', [ [ tool => 'decode' ] ] ), qr/There is no tool/, 'nor has the page of a tool' );
    like( scalar $run->( 'POST', [ [ p_query => 1 ], [ p_cert => '' ] ] ), qr/No input was provided &ndash; add your input below and try again\./, 'the decode form sent empty' );
    like( scalar $run->( 'POST', [ [ p_query => 1 ], [ p_cert => "hello\n" ] ] ), qr/No PEM block found in the input/, 'text without a PEM block' );

    # more uploaded files than objects allowed per request: none is read, and the page says so
    { open my $c, '>>', "$d/t.cfg" or die; print $c "MAX_BLOCKS = 3\n"; close $c; }
    my $junk = "\x30\x03\x02\x01\x05";
    $body = $run->( 'POST', [ [ p_query => 1 ], map { [ p_pemfiles => $junk, "f$_.der" ] } 1 .. 4 ] );
    like( $body, qr/4 files were uploaded, and the limit is 3 objects per request \(MAX_BLOCKS\): none of the files was read\. Upload fewer files at a time\./,
          'four files with a limit of three: refused with the numbers' );
    like( $body, qr/No PEM block found in the input/, '... and nothing was read' );
    $body = $run->( 'POST', [ [ p_query => 1 ], map { [ p_pemfiles => $junk, "f$_.der" ] } 1 .. 3 ] );
    unlike( $body, qr/files were uploaded, and the limit/, 'three files: read' );
    like( $body, qr/The binary \(DER\) file &quot;f1\.der&quot; (?:is none of the kinds this page reads|that is no certificate is read with the openssl program)/, '... and each that gives nothing has its reason, with its name' );
    like( $body, qr/The binary \(DER\) file &quot;f3\.der&quot; /, '... the third one as the first' );
}

#--- 6. one file of several gives nothing: the page says so next to what it read ---------------------
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 21 unless $main::RT;
    my $pem = "$FindBin::Bin/data/decode/ca.pem";
    my $cert = $pem ? do { local $/; open my $f, '<', $pem or die; <$f> } : '';
    skip 'no sample certificate in t/data', 21 unless $cert =~ /BEGIN CERTIFICATE/;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"; close $c; }
    my $body = main::cgi_run( 'POST', [ [ p_query => 1 ], [ p_pemfiles => $cert, 'a.pem' ], [ p_pemfiles => "\x30\x03\x02\x01\x05", 'b.der' ] ], cfg => "$d/t.cfg", dir => $d );
    like( $body, qr/Found \d+ PEM blocks? in the input/, 'a certificate and a file that is nothing: the certificate is read' );
    unlike( $body, qr/binary files? read as DER/, '... the file that gave nothing is not counted as read' );
    like( $body, qr/<div class="cert-error">Not read, and not part of the result below: the binary \(DER\) file &quot;b\.der&quot; (?:is none of the kinds|that is no certificate)/,
          '... and the page says which file was not read' );
    unlike( $body, qr/No PEM block found/, '... without the notice for an empty input' );
    $body = main::cgi_run( 'POST', [ [ p_query => 1 ], [ p_pemfiles => $cert, 'a.pem' ] ], cfg => "$d/t.cfg", dir => $d );
    unlike( $body, qr/Not read, and not part of the result below/, 'the certificate alone: no such line' );

    # a file that is neither PEM text nor DER (it does not start with a SEQUENCE): read as nothing, and said so
    my $run  = sub { return scalar main::cgi_run( 'POST', [ [ p_query => 1 ], @_ ], cfg => "$d/t.cfg", dir => $d ) };
    my $junk = "\x89PNG\r\n\x1a\n" . join '', map { chr( ( $_ * 37 + 11 ) % 256 ) } 1 .. 600;
    my $why  = 'is neither PEM text nor binary DER: it holds nothing this page reads\.';
    $body = $run->( [ p_cert => $cert ], [ p_pemfiles => $junk, 'logo.png' ] );
    like( $body, qr/Found 1 PEM block in the input\./, 'a certificate as text and a picture as file: the certificate is read' );
    unlike( $body, qr/binary files? read as DER/, '... and the picture is not counted as a binary file that was read' );
    like( $body, qr/<div class="cert-error">Not read, and not part of the result below: the file &quot;logo\.png&quot; $why<\/div>/, '... it is named as not read' );
    ( my $der = $cert ) =~ s/-----[^-]+-----//g;
    $der = MIME::Base64::decode_base64($der);
    $body = $run->( [ p_pemfiles => $der, 'ca.cer' ], [ p_pemfiles => $junk, 'logo.png' ] );
    like( $body, qr/Found 1 object in the input \(1 binary file read as DER\)\./, 'a DER certificate and the picture: one binary file was read' );
    like( $body, qr/Not read, and not part of the result below: the file &quot;logo\.png&quot; $why/, '... the other one is named' );
    $body = $run->( [ p_pemfiles => $junk, 'logo.png' ] );
    like( $body, qr/<div class="cert-error">The file &quot;logo\.png&quot; $why<\/div>\s*<div class="login-notice">No PEM block found/, 'the picture alone: the reason, above the notice' );
    $body = $run->( [ p_cert => $cert ], [ p_pemfiles => "just a note\n", 'C:\\tmp\\<b>read me.txt' ] );
    like( $body, qr/Not read, and not part of the result below: the file &quot;&lt;b&gt;read me\.txt&quot; $why/, 'a text file without a block: named without its path and without markup' );
    $body = $run->( [ p_cert => $cert ], [ p_pemfiles => '', 'zero.cer' ] );
    like( $body, qr/Not read, and not part of the result below: the file &quot;zero\.cer&quot; is empty\.<\/div>/, 'an empty file is named too' );
    like( $run->( [ p_pemfiles => '', 'zero.cer' ] ), qr/The file &quot;zero\.cer&quot; is empty\.<\/div>\s*<div class="login-notice">No PEM block found/, '... also when it is all that was sent' );
    $body = $run->( [ p_cert => $cert ], [ p_pemfiles => '', '' ] );
    like( $body, qr/Found 1 PEM block in the input\./, 'the form sent without a file (an upload field without a name): read as before' );
    unlike( $body, qr/Not read, and not part of the result below/, '... and no line about a file' );
    like( $run->( [ p_cert => '' ], [ p_pemfiles => '', '' ] ), qr/No input was provided &ndash; add your input below and try again\./, '... and the empty form is still the empty form' );
    $body = $run->( [ p_cert => $cert ], [ p_pemfiles => $junk, "Pr\xc3\xbcfung.bin" ], [ p_pemfiles => $junk, 'x' x 80 . '.bin' ] );
    like( $body, qr/the file &quot;Pr\xc3\xbcfung\.bin&quot; is neither/, 'a name with an umlaut stays UTF-8' );
    like( $body, qr/the file &quot;x{60}\.\.\.&quot; is neither/, 'a long name is cut' );
}

#--- 6b. the name of an upload, and what is said about one file ---------------------------------------
{
    is( main::_upload_name('a.cer'),                   'a.cer',      '_upload_name: a plain name' );
    is( main::_upload_name('C:\\Users\\me\\a.cer'),     'a.cer',      '... without a Windows path' );
    is( main::_upload_name('/home/me/a.cer'),          'a.cer',      '... without a Unix path' );
    is( main::_upload_name("a\"b\x07c\n.cer"),         'a?b?c?.cer', '... quotes and control characters as "?"' );
    is( main::_upload_name("a\xe2\x80\xaeb.cer"),      'a?b.cer',    '... a direction character too' );
    is( main::_upload_name("Pr\xfcfung.cer"),          'Pr?fung.cer', '... bytes that are not UTF-8 as "?"' );
    is( main::_upload_name("Pr\xc3\xbcfung.cer"),      "Pr\x{fc}fung.cer", '... UTF-8 as characters' );
    is( main::_upload_name(''),                        '',           '... no name' );
    is( main::_upload_name(undef),                     '',           '... no handle' );
    is( main::_upload_name( \*STDIN ),                 '',           '... a handle that is no upload of CGI.pm' );
    my $chk = sub { @REQ_UPLOAD_WHY = @{ $_[4] || [] }; my $r = main::_upload_check( @_[ 0 .. 2 ], scalar @REQ_UPLOAD_WHY - ( $_[3] // 0 ) ); return ( $r, @REQ_UPLOAD_WHY ) };
    my $pem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----\n";
    is_deeply( [ $chk->( 'a.pem', $pem, $pem ) ],            [0], '_upload_check: PEM text is not a binary file, and has no reason' );
    is_deeply( [ $chk->( 'a.cer', "\x30\x03", $pem ) ],      [1], '... a binary file that gave a block counts' );
    is_deeply( [ $chk->( 'a.bin', "\x01\x02", "\x01\x02" ) ], [ 0, 'the file "a.bin" is neither PEM text nor binary DER: it holds nothing this page reads' ], '... content passed on as text: the reason' );
    is_deeply( [ $chk->( 'a.bin', '', undef ) ],             [ 0, 'the file "a.bin" is empty' ], '... an empty file' );
    is_deeply( [ $chk->( '', '', undef ) ],                  [0], '... no file chosen: nothing' );
    is_deeply( [ $chk->( 'a.der', "\x30\x03", '', 1, [ 'earlier', 'a binary (DER) file is none of the kinds' ] ) ],
               [ 0, 'earlier', 'the binary (DER) file "a.der" is none of the kinds' ], '... the reason of normalize_blob gets the name, an earlier one stays' );
    is_deeply( [ $chk->( 'a.p7b', $pem, '', 1, ['a PKCS#7 bundle holds no certificate'] ) ],
               [ 0, 'the PKCS#7 bundle "a.p7b" holds no certificate' ], '... a PKCS#7 bundle as well' );
    is_deeply( [ $chk->( 'a.x', "\x30", '', 1, ['something else'] ) ], [ 0, 'something else (file "a.x")' ], '... any other reason has the name at its end' );
    like( $src, qr/\$REQ_DER_UPLOADS\+\+ if _upload_check\( \$fh, \$d, \$pem, \$seen \);/, 'the decoder counts a file only when _upload_check says it was read' );
}

#--- 7. the time limit of the web server must not take the place of the tool's message ---------------
# As plain CGI, Apache ends a request that gives no output for "Timeout" seconds (default 60). The tool
# lets one OpenSSL run take 60 s and the lookups of a request REQ_BUDGET, so the sample vhosts give more.
{
    my $src = main::tool_src();
    my ($budget) = $src =~ /^our \$REQ_BUDGET\s*=\s*(\d+);/m;
    my @exec = $src =~ /timeout\s*=>\s*(\d+)/g;
    my ($long) = sort { $b <=> $a } @exec, $budget // 0;
    ok( $long >= 60, "the longest limit inside the tool is known ($long s)" );
    for my $name (qw(certtool.conf-sample-apache-2.2.x certtool.conf-sample-apache-2.4.x))
    {
        open my $fh, '<', "$FindBin::Bin/../$name" or die "$name: $!";
        my $c = do { local $/; <$fh> };
        close $fh;
        my @t = $c =~ /^[ \t]*Timeout[ \t]+(\d+)[ \t]*$/mg;
        is( scalar @t, 1, "$name: one Timeout line" );
        ok( @t && $t[0] > $long, "$name: it is above the longest limit of the tool" );
        like( $c, qr/^  Timeout 300\n/m, "$name: the line stands in the HTTPS vhost" );
        ok( index( $c, 'Timeout 300' ) > index( $c, '<VirtualHost *:443>' ), '... after its opening tag' );
    }
    open my $fh, '<', "$FindBin::Bin/../README.md" or die "README.md: $!";
    my $readme = do { local $/; <$fh> };
    close $fh;
    like( $readme, qr/^Timeout 300\n<IfModule cgid_module>\n    CGIDScriptTimeout 300\n<\/IfModule>/m, 'README, Web server limits: the same line, and the one of mod_cgid' );
    like( $readme, qr/SetHandler cgi-script.*?\nTimeout 300\n```/s, 'README, Running under mod_perl: the plain CGI fallback names it' );
}

done_testing();
