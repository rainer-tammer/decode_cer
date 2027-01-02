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
main::load_decls( main::exec_decls(), map { "sub $_" } qw(normalize_blob _tlv _der_items _der_oid _pem_is_pss_key) );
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
    like( $body, qr/A binary \(DER\) file (?:is none of the kinds this page reads|that is no certificate is read with the openssl program)/, '... and each that gives nothing has its reason' );
}

#--- 6. one file of several gives nothing: the page says so next to what it read ---------------------
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 5 unless $main::RT;
    my $pem = "$FindBin::Bin/data/decode/ca.pem";
    my $cert = $pem ? do { local $/; open my $f, '<', $pem or die; <$f> } : '';
    skip 'no sample certificate in t/data', 5 unless $cert =~ /BEGIN CERTIFICATE/;
    my $d = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$d/$_" for qw(cache crl tmp);
    chmod 0700, "$d/tmp";
    { open my $c, '>', "$d/t.cfg" or die; print $c "CA_CACHE = $d/cache\nCRL_CACHE = $d/crl\nCONV_TMP = $d/tmp\n"; close $c; }
    my $body = main::cgi_run( 'POST', [ [ p_query => 1 ], [ p_pemfiles => $cert, 'a.pem' ], [ p_pemfiles => "\x30\x03\x02\x01\x05", 'b.der' ] ], cfg => "$d/t.cfg", dir => $d );
    like( $body, qr/Found \d+ PEM blocks? in the input/, 'a certificate and a file that is nothing: the certificate is read' );
    unlike( $body, qr/binary files? read as DER/, '... the file that gave nothing is not counted as read' );
    like( $body, qr/<div class="cert-error">Not read, and not part of the result below: a binary \(DER\) file /, '... and the page says that a file was not read' );
    unlike( $body, qr/No PEM block found/, '... without the notice for an empty input' );
    $body = main::cgi_run( 'POST', [ [ p_query => 1 ], [ p_pemfiles => $cert, 'a.pem' ] ], cfg => "$d/t.cfg", dir => $d );
    unlike( $body, qr/Not read, and not part of the result below/, 'the certificate alone: no such line' );
}

done_testing();
