#!/usr/bin/env perl
#
# t/126-failure-messages.t - what the page says when a program run or a lookup
# fails.
#
# Two rules, checked here:
#   1. A check that did not run never reads like a negative result. "The
#      signature does not verify" is said only when the signature was checked
#      and is wrong; when OpenSSL failed, timed out or does not know the
#      algorithm, the page says "not checked" and why.
#   2. A lookup that failed names the host and the cause (name not resolved,
#      connection refused, timed out, HTTP status, proxy, time budget), not
#      just that it failed.
# Covered: the signature check through OpenSSL and its callers, the CRL
# signature check, the CRL lookup, the issuer (AIA) fetch, the CMS helper
# step, the PKCS#12 reader and the DH parameter check.
#
# The failing programs are shell scripts standing in for openssl.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

plan skip_all => 'no /bin/sh to stand in for a failing program' unless -x '/bin/sh';

main::load_decls(
    '$EXEC_TIMEOUT', '$HAVE_HIRES', 'sub _now', 'sub _exec_limit', 'sub _exec_timed_out',
    'sub openssl_exec', 'sub openssl_capture', 'sub conv_tmp_dir', 'sub _clean_err', 'sub _openssl_reason',
    'sub _conn_failed', 'sub _fetch_fail_reason', 'sub crl_status', 'sub _crl_verify',
    'sub cert_signed_by_openssl', 'sub _dh_safe_prime_check', 'sub _cms_embedded_certs', 'sub _cms_cert_ders',
    'sub _tlv', 'sub _der_oid',
);
our ( $EXEC_TIMEOUT, $HAVE_OPENSSL, $OPENSSL, $CONV_TMP, $CONV_TMP_RANDOM, $CRL_MAX, %CRL_WHY, $PEM_CERT_RE );
{ no warnings 'redefine'; sub _openssl_child_env { return {} } sub openssl_cap { return 1 } sub cert_pem_from_der { return "PEM\n" }
  sub esc { my $s = shift; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; return $s } }

my $src = main::tool_src();
my $d   = File::Temp::tempdir( CLEANUP => 1 );
mkdir "$d/tmp", 0700 or die;
$CONV_TMP = "$d/tmp";
( $HAVE_OPENSSL, $EXEC_TIMEOUT, $CRL_MAX ) = ( 1, 5, 6_000_000 );
sub script
{
    my ( $name, $body ) = @_;
    open my $f, '>', "$d/$name" or die; print $f "#!/bin/sh\n$body\n"; close $f;
    chmod 0755, "$d/$name";
    return "$d/$name";
}
sub leftovers { opendir my $dh, "$d/tmp" or return 'unreadable'; my @f = grep { !/^\.\.?$/ } readdir $dh; closedir $dh; return join ' ', sort @f }

#--- 1. the signature check through OpenSSL: three outcomes, not two --------------------
# the stand-in answers "x509 -pubkey" with a key and "dgst" as the case says
my $key = 'echo "-----BEGIN PUBLIC KEY-----"; echo "AAAA"; echo "-----END PUBLIC KEY-----"';
sub sig_case { my $dgst = shift; $OPENSSL = script( 'sig-openssl', qq{case "\$1" in x509) $key;; *) $dgst;; esac} ); return cert_signed_by_openssl( 'child', 'issuer', 'tbs', 'sig', 'SHA256' ) }
{
    my ( $ok, $why ) = sig_case('echo "Verified OK"; exit 0');
    is_deeply( [ $ok, $why ], [ 1, undef ], 'OpenSSL says "Verified OK": verified, nothing to explain' );
    ( $ok, $why ) = sig_case('echo "Verification Failure"; exit 1');
    is_deeply( [ $ok, $why ], [ 0, undef ], 'OpenSSL says "Verification Failure": checked and wrong, a real negative' );
    ( $ok, $why ) = sig_case('echo "Verification failure" >&2; exit 1');
    is_deeply( [ $ok, $why ], [ 0, undef ], '... in the wording of OpenSSL 3 as well' );
    ( $ok, $why ) = sig_case('echo "Error setting context: unsupported algorithm" >&2; exit 1');
    is( $ok, 0, 'OpenSSL fails for another reason: not verified' );
    is( $why, 'OpenSSL could not run the signature check (Error setting context: unsupported algorithm)', '... and the reason says that the check did not run' );
    ( $ok, $why ) = sig_case('exit 3');
    is( $why, 'OpenSSL could not run the signature check', '... also when OpenSSL says nothing' );
    {
        local $EXEC_TIMEOUT = 5;
        no warnings 'redefine';
        local *main::_exec_limit = sub { 1 };
        ( $ok, $why ) = sig_case('exec sleep 20');
        ok( !$ok, 'OpenSSL does not come back: not verified' );
        like( $why, qr/^OpenSSL timed out after 1 s and was stopped \(EXEC_TIMEOUT\)$/, '... and the reason is the time limit' );
    }
    $OPENSSL = script( 'nokey-openssl', 'echo "unable to load certificate" >&2; exit 1' );
    ( $ok, $why ) = cert_signed_by_openssl( 'child', 'issuer', 'tbs', 'sig', 'SHA256' );
    is_deeply( [ $ok, $why ], [ 0, 'OpenSSL could not read the key of the issuer certificate' ], 'the issuer key cannot be read: not checked, with the reason' );
    is( leftovers(), '', 'no temporary file is left by any of these' );
}
# cert_signed_by keeps the reason, and the three places that state a negative ask for it
like( $src, qr/my \( \$ok, \$why \) = cert_signed_by_openssl\( \$child_der, \$issuer_der, \$tbs, \$sig, \$hash \);\n  \$CERT_SIG_WHY\{\$mk\} = \$why if defined \$why;/,
      'cert_signed_by keeps why a check did not run' );
like( $src, qr/^sub _sig_verify_raw\b.*?'the signature algorithm ' \. _alg_name\(\$oid\) \. ' is not supported'.*?^\}/ms, '... an unknown signature algorithm is such a reason' );
like( $src, qr/_sig_verify_raw\( \$dot, _spki_from_cert_der\(\$issuer_der\), \$tbs, \$sig \);\n    \$CERT_SIG_WHY\{\$mk\} = \$why if defined \$why;/, '... and cert_signed_by keeps it' );
like( $src, qr/my \$why = cert_sig_unchecked\( \$m->\{der\}, \$byidx\{\$pidx\}\{der\} \);\n\s+\$status = defined \$why \? "signature NOT CHECKED: \#\$cur against \#\$pidx \(\$why\)"\n\s+: "signature does NOT verify: \#\$cur is not signed by \#\$pidx";/,
      'chain view: "does NOT verify" only for a signature that was checked, else "NOT CHECKED" with the reason' );
like( $src, qr/: defined cert_sig_unchecked\( \$subject->\{der\}, \$issuer->\{der\} \) \? 'unknown' : 'no';/, 'OCSP response: an unchecked tie to the CA is "unknown", not "no"' );
like( $src, qr/detail => 'the responder certificate could not be checked against the CA of the checked certificate: ' \. esc\(\$why\) \}\n\s+if defined \$why;/,
      'OCSP responder certificate: "could not be checked" in place of "was not issued by" when the check did not run' );
like( $src, qr/^%CERT_SIG_WHY = \(\); %CRL_WHY = \(\); %AIA_WHY = \(\);/m, 'the reasons belong to one request and are reset with it' );

#--- 2. why a lookup gave nothing ------------------------------------------------------------
SKIP: {
    skip 'HTTP::Response not installed', 22 unless eval { require HTTP::Response; 1 };
    my $made = sub { my ( $msg, $old ) = @_; my $r = HTTP::Response->new( 500, $msg ); $r->header( 'Client-Warning' => $old ? 'Redirect loop detected (max_redirect = 0)' : 'Internal response' ); $r };
    is( _fetch_fail_reason( $made->("Can't connect to crl.acme.com:80 (Connection refused)") ), 'connection refused', 'refused connection' );
    is( _fetch_fail_reason( $made->("Can't connect to crl.acme.com:80 (Name or service not known)") ), 'the host name could not be resolved', 'name that does not resolve' );
    is( _fetch_fail_reason( $made->("Can't connect to crl.acme.com:80 (Bad hostname 'crl.acme.com')") ), 'the host name could not be resolved', '... in the older wording' );
    is( _fetch_fail_reason( $made->('read timeout') ), 'timed out', 'time-out' );
    is( _fetch_fail_reason( $made->("Can't connect to 192.0.2.1:80 (No route to host)") ), 'no route to the host', 'no route' );
    is( _fetch_fail_reason( $made->("Can't connect to crl.acme.com:443 (certificate verify failed)") ), 'the TLS connection failed', 'TLS failure' );
    is( _fetch_fail_reason( $made->('establishing SSL tunnel failed: 403 Forbidden') ), 'the proxy refused the connection', 'proxy that refuses the tunnel' );
    is( _fetch_fail_reason( $made->('something else') ), 'no answer from the server', 'any other failure to connect' );
    is( _fetch_fail_reason( $made->( "Can't connect to crl.acme.com:80 (Connection refused)", 1 ) ), 'connection refused', 'the same with LWP before 6.45 (overwritten mark, no peer address)' );
    my $srv = sub { my ( $code, $msg ) = @_; my $r = HTTP::Response->new( $code, $msg ); $r->header( 'Client-Peer' => '192.0.2.7:80' ); $r };
    is( _fetch_fail_reason( $srv->( 404, 'Not Found' ) ), 'HTTP 404 Not Found', 'an answer from a server: its HTTP status' );
    is( _fetch_fail_reason( $srv->( 503, "Service\x01\x02 Unavailable <b>" . ( 'x' x 100 ) ) ), 'HTTP 503 Service Unavailable b ' . ( 'x' x 38 ), '... plain characters only (no markup), and cut' );
    is( _fetch_fail_reason( $srv->( 500, '' ) ), 'HTTP 500', '... a status without text' );
    my $cut = $srv->( 200, 'OK' ); $cut->header( 'Client-Aborted' => 'max_size' );
    is( _fetch_fail_reason($cut), 'the answer was cut off', 'an answer that was cut off' );
    is( _fetch_fail_reason( undef, 'blocked URL (host does not resolve (direct egress cannot be vetted))' ), 'the host name could not be resolved',
        'a request that was not sent because the name does not resolve: said as that, not as a blocked address' );
    is( _fetch_fail_reason( undef, 'blocked URL (resolves to blocked address: 127.0.0.1)' ), 'blocked by the SSRF guard (the name resolves to a loopback, link-local or reserved address)',
        'a name that resolves to an address that is never fetched: the guard, without the address' );
    is( _fetch_fail_reason( undef, 'blocked URL (resolves to blocked address: 10.1.2.3 (not in LOCAL_NETWORK))' ),
        'blocked by the SSRF guard (the name resolves to an internal address that is not in LOCAL_NETWORK)', '... to an internal address outside the list: says what is missing' );
    is( _fetch_fail_reason( undef, 'blocked URL (blocked address: 127.0.0.1)' ), 'blocked by the SSRF guard (loopback, link-local or reserved address)', 'loopback' );
    is( _fetch_fail_reason( undef, 'blocked URL (blocked address: 10.1.2.3 (not in LOCAL_NETWORK))' ), 'blocked by the SSRF guard (internal address, not in LOCAL_NETWORK)', 'an internal address outside the list' );
    is( _fetch_fail_reason( undef, 'blocked URL (internal host name)' ), 'blocked by the SSRF guard (loopback, link-local or reserved address)', 'localhost' );
    is( _fetch_fail_reason( undef, 'blocked URL (internal host name (not in LOCAL_NETWORK))' ), 'blocked by the SSRF guard (internal address, not in LOCAL_NETWORK)', 'a name of an internal domain outside the list' );
    is( _fetch_fail_reason( undef, 'blocked URL (embedded credentials not allowed)' ), 'blocked by the SSRF guard (this kind of address is not fetched)', 'credentials in the address' );
    is( _fetch_fail_reason( undef, 'something new' ), 'blocked by the SSRF guard', 'any other refusal of the guard' );
    is( _fetch_fail_reason( HTTP::Response->new( 302, 'Found' ), 'too many redirects' ), 'too many redirects', 'a redirect chain that does not end' );
    unlike( join( ' ', map { _fetch_fail_reason( $made->($_) ) } "Can't connect to internal.acme.com:80 (Connection refused)", 'read timeout' ), qr/acme|internal/,
            'the cause is named in fixed words: nothing from the message is passed on' );
    like( $src, qr/\$CRL_WHY\{\$url\} = _fetch_fail_reason\( \$res, \$ssrf_err \) unless \$res && \$res->is_success;/, 'the CRL loader keeps the cause per distribution point' );
}

#--- 3. the CRL status line -----------------------------------------------------------------------
{
    no warnings 'redefine', 'once';
    our ( %GET, $OVER );
    local *main::crl_get          = sub { return $GET{ $_[0] } };
    local *main::_req_over_budget = sub { return $OVER };
    local *main::crl_host         = sub { my $u = shift; return $u =~ m{^https?://([^/:]+)} ? $1 : $u };
    my $st = sub { %CRL_WHY = %{ shift() }; return join ' | ', crl_status( 'issuer', '4711', @_ ) };

    is( $st->( { 'http://crl1.acme.com/a.crl' => 'connection refused' }, 'http://crl1.acme.com/a.crl' ),
        'unknown | CRL not checked - crl1.acme.com: connection refused', 'a failed fetch: the host and the cause' );
    is( $st->( { 'http://crl1.acme.com/a.crl' => 'the host name could not be resolved', 'http://crl2.acme.com/a.crl' => 'HTTP 404 Not Found' },
               'http://crl1.acme.com/a.crl', 'http://crl2.acme.com/a.crl' ),
        'unknown | CRL not checked - crl1.acme.com: the host name could not be resolved; crl2.acme.com: HTTP 404 Not Found', 'two distribution points: each with its cause' );
    is( $st->( {}, 'http://crl1.acme.com/a.crl' ), 'unknown | CRL not checked - crl1.acme.com: no CRL could be read', 'no cause on record: said plainly' );
    is( $st->( {}, 'ldap://dir.acme.com/cn=crl' ), 'unknown | CRL not checked - not an http(s) address (ldap)', 'an LDAP distribution point is named as what it is' );
    is( $st->( { 'http://crl1.acme.com/a.crl' => 'the CRL could not be parsed' }, 'http://crl1.acme.com/a.crl' ),
        'unknown | CRL not checked - crl1.acme.com: the CRL could not be parsed', 'a CRL that was fetched and cannot be read' );
    $GET{'http://crl4.acme.com/a.crl'} = 'BLOCKED';
    is( $st->( { 'http://crl4.acme.com/a.crl' => 'the host name could not be resolved', 'http://crl2.acme.com/a.crl' => 'timed out' },
               'http://crl4.acme.com/a.crl', 'http://crl2.acme.com/a.crl' ),
        'unknown | CRL not checked - crl4.acme.com: the host name could not be resolved; crl2.acme.com: timed out',
        'a distribution point that was not fetched has its cause, and the next one is still tried' );
    is( $st->( {}, 'http://crl4.acme.com/a.crl' ), 'unknown | CRL not checked - crl4.acme.com: blocked by the SSRF guard', '... with no cause on record it is the guard' );
    $OVER = 1;
    is( $st->( {}, 'http://crl1.acme.com/a.crl' ), 'unknown | CRL not checked - the time budget of this request was used up before a CRL could be fetched',
        'the time budget of the request: said as the cause, not as a failed fetch' );
    $OVER = 0;
    $GET{'http://crl3.acme.com/a.crl'} = 'UNVERIFIED';
    is( $st->( {}, 'http://crl3.acme.com/a.crl' ), 'unknown | CRL not checked - its signature does not verify against the issuer (crl3.acme.com)', 'a CRL whose signature is wrong' );
    is( $st->( { 'http://crl3.acme.com/a.crl' => 'its signature check did not finish: OpenSSL timed out after 180 s and was stopped (EXEC_TIMEOUT)' }, 'http://crl3.acme.com/a.crl' ),
        'unknown | CRL not checked - its signature check did not finish: OpenSSL timed out after 180 s and was stopped (EXEC_TIMEOUT) (crl3.acme.com)',
        'a signature check that did not finish is not called a wrong signature' );
    is( $st->( { 'http://crl3.acme.com/a.crl' => 'the server sent it with a content encoding, which is not accepted' }, 'http://crl3.acme.com/a.crl' ),
        'unknown | CRL not checked - the server sent it with a content encoding, which is not accepted (crl3.acme.com)', 'a content encoding is named, not passed off as a signature problem' );
    is( join( ' | ', crl_status( undef, '4711', 'http://crl1.acme.com/a.crl' ) ), 'unknown | CRL not checked - issuer certificate not available to verify the CRL', 'no issuer: as before' );
    is( join( ' | ', crl_status( 'issuer', '4711' ) ), 'unknown | no CRL distribution point', 'no distribution point: as before' );
    unlike( $src, qr/CRL fetch\/parse failed for all distribution points/, 'the line without a cause is gone' );
}

#--- 4. the CRL signature check: wrong, not finished, not run ------------------------------------------
{
    $OPENSSL = script( 'crl-ok', 'echo "verify OK" >&2; exit 0' );
    is_deeply( [ _crl_verify( "\x30\x03abc", 'issuer' ) ], [ 1, undef ], 'CRL signature: "verify OK" is verified' );
    $OPENSSL = script( 'crl-bad', 'echo "verify failure" >&2; exit 1' );
    is_deeply( [ _crl_verify( "\x30\x03abc", 'issuer' ) ], [ 0, undef ], '"verify failure": checked and wrong' );
    $OPENSSL = script( 'crl-mute', 'exit 1' );
    is_deeply( [ _crl_verify( "\x30\x03abc", 'issuer' ) ], [ 0, 'OpenSSL could not run its signature check' ], 'no answer from OpenSSL: the check did not run' );
    {
        no warnings 'redefine';
        local *main::_exec_limit = sub { 1 };
        $OPENSSL = script( 'crl-slow', 'exec sleep 20' );
        my ( $ok, $why ) = _crl_verify( "\x30\x03abc", 'issuer' );
        ok( !$ok, 'OpenSSL does not come back: not verified' );
        like( $why, qr/^its signature check did not finish: OpenSSL timed out after 1 s and was stopped \(EXEC_TIMEOUT\)$/, '... and the reason is the time limit' );
    }
    is( leftovers(), '', 'no temporary file is left' );
}

#--- 5. the DH parameter check and the CMS helper step ----------------------------------------------------
{
    no warnings 'redefine';
    local *main::_exec_limit = sub { 1 };
    $OPENSSL = script( 'dh-slow', 'exec sleep 20' );
    my ( $verdict, $text ) = _dh_safe_prime_check( 'der', 2048 );
    is( $verdict, undef, 'DH check that does not finish: no verdict' );
    is( $text, 'not checked (OpenSSL timed out after 1 s and was stopped (EXEC_TIMEOUT))', '... and the reason is the time limit, not "could not read the parameters"' );
    my $h = _cms_embedded_certs('der');
    like( $h, qr{^<p class="rev-detail note-bad">The certificates embedded in this message could not be listed: OpenSSL timed out after 1 s and was stopped \(EXEC_TIMEOUT\)\.</p>$},
          'CMS: a stopped helper run is said on the page' );
}
{
    $OPENSSL = script( 'cms-fail', 'echo "unable to load PKCS7 object" >&2; exit 1' );
    like( _cms_embedded_certs('der'), qr{could not be listed: the certificate set of the message could not be read\.</p>},
          'CMS: when neither the own reader nor OpenSSL can read the certificate set, that is said' );
    $PEM_CERT_RE = qr/-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----/s;
    $OPENSSL = script( 'cms-none', 'exit 0' );
    is( _cms_embedded_certs('der'), '', 'CMS: a message without certificates gives no line (that is no failure)' );
    # only a SignedData has a certificate set to list: no run, and no line, for any other type
    $OPENSSL = script( 'cms-mark', 'echo run >> "' . $d . '/cms-ran"; exit 1' );
    is( _cms_embedded_certs( 'der', '1.2.840.113549.1.7.3' ), '', 'CMS: an EnvelopedData is not asked for certificates (no "could not be listed" line)' );
    is( _cms_embedded_certs( 'der', '1.2.840.113549.1.9.16.1.23' ), '', '... nor an AuthEnvelopedData' );
    ok( !-e "$d/cms-ran", '... and OpenSSL is not started for them' );
    like( _cms_embedded_certs( 'der', '1.2.840.113549.1.7.2' ), qr/could not be listed/, 'a SignedData that cannot be read still gets the line' );
    ok( -e "$d/cms-ran", '... after OpenSSL was asked' );
    # the tool's own reader comes first: a readable SignedData needs no OpenSSL
    unlink "$d/cms-ran";
    my $none = "\x30\x1e\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x11\x30\x0f\x02\x01\x01\x31\x00\x30\x06\x06\x04\x2a\x03\x04\x05\x31\x00";
    is_deeply( _cms_cert_ders($none), [], 'fixture: a minimal SignedData without certificates, read by the own reader' );
    is( _cms_embedded_certs( $none, '1.2.840.113549.1.7.2' ), '', 'CMS: a SignedData without certificates: no line' );
    ok( !-e "$d/cms-ran", '... and no OpenSSL run' );
}
( my $dhsrc ) = $src =~ /\nsub _dh_safe_prime_check\b(.*?)\n\}/s;
like( $dhsrc, qr/return \( undef, "not checked \(\$err\)" \) if _exec_timed_out\(\$rc\);/, 'the DH check tells a time-out from unreadable parameters' );
like( $src, qr/The content of this message could not be extracted: \}\s+\. esc\(\$oe\) \. qq\{\.<\/p>\\n\} if _exec_timed_out\(\$orc\);/, 'CMS content: a stopped extraction is said (no content at all is the normal case and is not)' );

#--- 6. the issuer (AIA) fetch and the PKCS#12 reader -----------------------------------------------------
like( $src, qr/return \( _fetch_fail_reason\( \$res, \$ssrf_err \) \) unless \$res && \$res->is_success;/, '_aia_fetch_one hands back why it got nothing' );
like( $src, qr/return \@certs \? \( undef, \@certs \) : \('the answer holds no certificate'\);/, '... also when the answer holds no certificate' );
like( $src, qr/\$AIA_WHY\{ _fp\(\$cur\) \} = join\( '; ', \@why \) if !\@fetched && \@why;/, 'the fetch loop keeps the causes for the certificate whose issuer is missing' );
like( $src, qr/if \( \$url !~ m\{\^https\?:\/\/\}i \)[^\n]*\n\s+\{\n\s+push \@why, 'not an http\(s\) address \('[^\n]*\n\s+next;/, '... an LDAP address is named as what it is, and not counted as a fetch' );
like( $src, qr/push \@why, "the limit of \$max_fetches issuer fetches per request was reached"/, '... the fetch limit of the request is such a cause' );
like( $src, qr/\$status \.= "  \[issuer not fetched - \$AIA_WHY\{ _fp\( \$m->\{der\} \) \}\]"/, 'the chain view adds it to "issuer not provided"' );
like( $src, qr/return \$buttons \. _aia_note\(\$meta\) \. \$chain \. \$trust;/, 'and the page says it in a visible line (the chain view is hidden, and absent for one certificate)' );
{
    main::load_decls( 'sub _aia_note', 'sub chain_label' );
    our ( $AIA_WANTED, %AIA_WHY );
    no warnings 'redefine';
    local *main::_fp = sub { return "fp:$_[0]" };
    my @meta = ( { idx => 1, cn => 'www.acme.com <b>', der => 'A' }, { idx => 2, cn => 'Acme CA', der => 'B' }, { idx => 3, cn => 'no der' } );
    ( $AIA_WANTED, %AIA_WHY ) = ( 1, 'fp:A' => 'aia.acme.com: the host name could not be resolved' );
    is( _aia_note( \@meta ), qq{<p class="rev-detail note-bad">Issuer not fetched (AIA) for #1 www.acme.com b - aia.acme.com: the host name could not be resolved.</p>\n},
        '_aia_note: certificate, host and cause, as text' );
    $AIA_WHY{'fp:B'} = 'the certificate names no address for its issuer';
    like( _aia_note( \@meta ), qr/for #1 www\.acme\.com b - .*?; #2 Acme CA - the certificate names no address for its issuer\.<\/p>/, '... one entry per certificate' );
    $AIA_WANTED = 0;
    is( _aia_note( \@meta ), '', '... nothing when the fetch was not asked for' );
    ( $AIA_WANTED, %AIA_WHY ) = ( 1 );
    is( _aia_note( \@meta ), '', '... and nothing when no fetch failed' );
}
like( $src, qr/\$said = qq\{<br><span class="rev-detail">OpenSSL: \} \. esc\(\$t\) \. qq\{<\/span>\} if length \$t;[\s\S]{0,200}?wrong password, or unsupported encryption\.\$said<\/div>/,
      'PKCS#12: when nothing could be read, the page adds what OpenSSL said' );

done_testing();
