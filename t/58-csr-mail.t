#
# t/58-csr-mail.t - "Email this request" (opt-in CSR mail composer).
# Covers: the config keys are whitelisted; the flow is wired into the dispatch
# and the generated-CSR page; SMTP host/port precedence; address validation and
# header-injection stripping; the AUTH password file; the multipart/mixed build
# (octet-stream attachment, CRLF headers, requester Cc); the pre-flight gate;
# no-plaintext-fallback; and the send log. A guarded block exercises the CSR
# summary with a real generated request when Crypt::PKCS10 + openssl are present.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";
our $VERSION = '9.9.9';
our $LOGO_PNG_BASE64 = 'QUJD';   # dummy inline logo so the related part is built

# esc() calls CGI::escapeHTML; the running app always has CGI, but the test
# harness need not (SLES ships no CGI.pm). Provide a minimal stand-in so the
# HTML-building helpers can be exercised here.
unless ( defined &CGI::escapeHTML ) {
  no warnings 'once';
  *CGI::escapeHTML = sub {
    my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
    return $s;
  };
}

# a minimal CGI-like object: ->param(name) returns the stored scalar
{ package MockQ;
  sub new   { my ( $c, $h ) = @_; bless { %{ $h || {} } }, $c }
  sub param { my ( $s, $k ) = @_; return $s->{$k}; }
}

my $src = do { local $/; open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$fh> };

#--- config + wiring are present in the source --------------------------------
like( $src, qr/ALLOW_CSR_MAIL\s+=>\s+'b'/,        'ALLOW_CSR_MAIL is a boolean config key' );
like( $src, qr/SMTP_ENVELOPE_FROM\s+=>\s+'s'/,    'SMTP_ENVELOPE_FROM is a config key' );
like( $src, qr/SMTP_PORT\s+=>\s+'i'/,             'SMTP_PORT is an integer config key' );
like( $src, qr/SMTP_PASSWORD_FILE\s+=>\s+'s'/,    'SMTP_PASSWORD_FILE is a config key' );
like( $src, qr/EMAIL_LOG\s+=>\s+'s'/,             'EMAIL_LOG is a config key' );
like( $src, qr/if \( defined \$query->param\('p_mail'\) \)/, 'p_mail dispatch is wired in' );
like( $src, qr/if \(\$ALLOW_CSR_MAIL\)/,          'generated-CSR page gates the mail section on ALLOW_CSR_MAIL' );
like( $src, qr/application\/octet-stream; name=/, 'attachment is application/octet-stream' );
like( $src, qr/the requester is always Cc'd/,     'the requester is Cc\'d by design' );
like( $src, qr/refusing to send in clear/,        'no plaintext fallback for starttls' );
like( $src, qr/Net::SMTP 3\.00\+ with SSL/,       'implicit-TLS needs a modern Net::SMTP' );
# CSP: the mail flow is plain POST - it must not emit inline on* handlers
unlike( $src, qr/name="p_mail".*onclick=/s,       'no inline onclick in the mail flow' );

#--- SMTP host/port precedence ------------------------------------------------
main::load_decls( 'sub _smtp_target' );
our ( $SMTP_SERVER, $SMTP_PORT, $SMTP_TLS );

{
  local $SMTP_SERVER = 'mail.acme.com:587'; local $SMTP_PORT = 0; local $SMTP_TLS = 'off';
  is_deeply( [ main::_smtp_target() ], [ 'mail.acme.com', 587 ], 'host:port in SMTP_SERVER is used' );
}
{
  local $SMTP_SERVER = 'mail.acme.com:587'; local $SMTP_PORT = 2525; local $SMTP_TLS = 'off';
  is( ( main::_smtp_target() )[1], 2525, 'explicit SMTP_PORT overrides a host:port' );
}
{
  local $SMTP_SERVER = 'mail.acme.com'; local $SMTP_PORT = 0; local $SMTP_TLS = 'ssl';
  is( ( main::_smtp_target() )[1], 465, 'ssl default port is 465' );
}
{
  local $SMTP_SERVER = 'mail.acme.com'; local $SMTP_PORT = 0; local $SMTP_TLS = 'off';
  is( ( main::_smtp_target() )[1], 25,  'off default port is 25' );
}

#--- address validation + header-injection stripping --------------------------
main::load_decls( main::limit_decls() );
main::load_decls( 'sub _addr_ok', 'sub _hdr_clean' );
ok(  main::_addr_ok('r.tammer@acme.com'),        'a plain address is accepted' );
ok( !main::_addr_ok('r.tammer@acme'),            'a dotless domain is rejected' );
ok( !main::_addr_ok("a\@b.com\nBcc: x\@y.com"),  'a newline (injection) is rejected' );
ok( !main::_addr_ok('a@b.com, c@d.com'),         'two addresses in one field are rejected' );
is( main::_hdr_clean("Subject\r\nBcc: evil\@x"), 'Subject Bcc: evil@x', 'CR/LF collapses to a space' );

#--- AUTH password: file wins, trailing newline stripped, spaces kept ----------
main::load_decls( 'sub _smtp_password' );
our ( $SMTP_PASSWORD, $SMTP_PASSWORD_FILE );
{
  local $SMTP_PASSWORD = 'inline-pw'; local $SMTP_PASSWORD_FILE = '';
  is( main::_smtp_password(), 'inline-pw', 'inline password used when no file' );

  my ( $fh, $pf ) = File::Temp::tempfile( UNLINK => 1 );
  print $fh "s3cret with spaces\n"; close $fh;
  local $SMTP_PASSWORD_FILE = $pf;
  is( main::_smtp_password(), 's3cret with spaces',
      'password file wins; trailing newline stripped, inner spaces kept' );
}

#--- multipart build: HTML + inline logo + attachment, multi-recipient To ------
main::load_decls( 'sub _mail_build', 'sub _mail_date', 'sub _mail_hostname',
                  'sub conv_rand_token', 'sub _csr_mail_text', 'sub _csr_mail_html',
                  'sub _csr_mail_card', 'sub _csr_rows_text', 'sub esc',
                  'sub _mime_hdr_encode' );
{
  my $msg = {
    env_from => 'noreply@acme.com', from => 'r.tammer@acme.com',
    to => 'pki@acme.com, ca@acme.com', to_list => [ 'pki@acme.com', 'ca@acme.com' ],
    cc => 'r.tammer@acme.com', replyto => 'r.tammer@acme.com',
    subject => 'Certificate request for CN=web01.acme.com',
    body => "Hello,\n\nplease sign.\n",
    summary_rows => [ [ 'Subject DN', '/CN=web01.acme.com' ], [ 'Key size', 'RSA, 2048 bits' ] ],
    att_name => 'web01.acme.com.csr',
    att_bytes => "-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----\n",
  };
  my $raw = main::_mail_build($msg);
  like( $raw, qr/Content-Type: multipart\/mixed; boundary="dcbmix-/,     'top level is multipart/mixed' );
  like( $raw, qr/Content-Type: multipart\/related; boundary="dcbrel-/,   'nested multipart/related (for the inline logo)' );
  like( $raw, qr/Content-Type: multipart\/alternative; boundary="dcbalt-/, 'nested multipart/alternative (text + html)' );
  like( $raw, qr/Content-Type: text\/html; charset=UTF-8/,               'an HTML part is present' );
  like( $raw, qr/Content-ID: <ctblogo>/,                                 'the inline logo part is present' );
  like( $raw, qr/^To: pki\@acme\.com, ca\@acme\.com\r$/m,                'To header carries both recipients' );
  like( $raw, qr/^Cc: r\.tammer\@acme\.com\r$/m,                         'Cc header carries the requester' );
  like( $raw, qr/Content-Disposition: attachment; filename="web01\.acme\.com\.csr"/, 'attachment filename set' );
  unlike( $raw, qr/(?<!\r)\n[A-Z][\w-]*: /, 'header lines are CRLF-terminated (no bare LF)' );

  # the HTML card carries the branding and the decoded details table
  my $card = main::_csr_mail_card( $msg, 'cid:ctblogo' );
  like( $card, qr/Certificate Toolbox/,        'card shows the Certificate Toolbox brand' );
  like( $card, qr/certificate request/,        'card subtitle names the request' );
  like( $card, qr/RSA, 2048 bits/,             'card table shows a decoded CSR field' );
  # the plain-text alternative still lists the details for non-HTML clients
  like( main::_csr_mail_text($msg), qr/Request details:.*RSA, 2048 bits/s,
        'text alternative lists the request details' );
}

#--- UTF-8 in the mail builders: faithful, never double-encoded ----------------
# Generated CSRs are ASCII-only (see t/33), but a decoded value that reaches the
# mail builders as a real character must still come out as correct single UTF-8.
# (esc, _mime_hdr_encode, _csr_mail_card, _csr_rows_text already loaded above.)
{
  my $umlaut = "G\x{f6}ppingen"; utf8::upgrade($umlaut);   # real char string, ö = U+00F6
  my $card = main::_csr_mail_card(
      { body => 'x', summary_rows => [ [ 'Locality', $umlaut ] ], att_name => 'r.csr' },
      'cid:ctblogo' );
  like(   $card, qr/G\xc3\xb6ppingen/,   'card renders a real character as correct UTF-8' );
  unlike( $card, qr/G\xc3\x83\xc2\xb6/,  'card is never double-encoded (no GÃ¶)' );

  is( main::_mime_hdr_encode('Certificate request'), 'Certificate request',
      'an ASCII subject is left as-is' );
  like( main::_mime_hdr_encode($umlaut), qr/^=\?UTF-8\?B\?[A-Za-z0-9+\/=]+\?=$/,
        'a non-ASCII subject is RFC 2047 base64-encoded' );
}

#--- recipient-list validation ------------------------------------------------
main::load_decls( 'sub _addr_list_ok' );
is_deeply( [ main::_addr_list_ok('a@x.com, b@y.com ; c@z.com') ],
           [ 'a@x.com', 'b@y.com', 'c@z.com' ], 'splits comma/semicolon recipient lists' );
is_deeply( [ main::_addr_list_ok('a@x.com, bogus') ], [],
           'one bad address rejects the whole field' );

#--- collect + validate -------------------------------------------------------
main::load_decls( main::pq_decls(), 'sub _spki_from_csr_der', 'sub _spki_info', 'sub _tlv', 'sub _alg_name', 'sub _der_oid',
                  'sub _nist_key_status', 'sub _nist_csr_args',
                  'sub _mail_collect', 'sub _csr_text_summary', 'sub safe_name',
    'sub _csr_pem_parses', 'sub _tlv', 'sub _csr_mail_sender_domains',
    'sub _csv_list', 'sub _rcpt_allowed' );
our ( $SMTP_ENVELOPE_FROM, $SMTP_REPLY_TO,
      $CSR_MAIL_SENDER_DOMAINS, $CSR_MAIL_RECIPIENTS, $CSR_MAIL_MAX_RCPT );
# A real generated CSR: the server-side re-parse (S3) now rejects anything that
# is not a structurally valid PKCS#10 request between the BEGIN/END markers.
my $pem = <<'CSR';
-----BEGIN CERTIFICATE REQUEST-----
MIICmzCCAYMCAQAwVjEWMBQGA1UEAwwNdGVzdC5hY21lLmNvbTENMAsGA1UECgwE
QWNtZTELMAkGA1UEBhMCVVMxIDAeBgkqhkiG9w0BCQEWEXIudGFtbWVyQGFjbWUu
Y29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtrwSoj8ga8vLPfqn
mSQE3m7CLXe3o3C/h+VwS3QvxDGdYO6lXjmlvWrFuQK1Ci+YTl4SpVFo/JQqsP+i
SoPiS4yRaQbVgwtwjWCMLXN2RVYM9VgKQy1hyb3uKltNz0O/ijbn+lMokG4W78Nx
09xfdTeXbfvoyr488emy0RUSFYqAUW2E9cMcVthN4RAmnsqD/EOhJUJlvnun1W5Q
Zd4CzyAl1gsBDnmybLt3wh0QVgDWIxdHODxgh5ru5Qkvt/3UzN63pno1NJK5VPh6
bxF1VyXqX5vdocSbdpH27hNFlk4vP5pCVO66am+4IRP2yfUoncZFbl2bbl2vqprA
PnVSJQIDAQABoAAwDQYJKoZIhvcNAQELBQADggEBABhuEo3PyZfwfKRISOskPpfJ
rIQXPtXhSCKjHlkFKTg4dB9dDgb7Et5HMGQ+QfGJuAPZ/kCg3WSTl2RFhxMPUKtE
NrYVor2gYt6tZL+u8/yOXDJJhvPULSYKGdCI+UN6j4sfppVsgAuU1qUHMDjASwhq
aIEeiYAcRkL97oPga8reHUSq7le+2n3lk1iUukfbIwWnU3hT+dYWf3e9DYJFmgqk
Odw9Fqq7MG6o5gSoyrr74ZdqAigf/B5Cg7FTsDukuVes/yvPdOrvEk+so1vdls22
Ntu5ESGJcVK8v8RgVlsE2e5M/dZLF/9MAi9+H34qRbgy+fNnRmS1OxA1QHaFksY=
-----END CERTIFICATE REQUEST-----
CSR
{
  local $SMTP_ENVELOPE_FROM = 'noreply@acme.com';
  local $SMTP_REPLY_TO = 'from';
  my $q = MockQ->new( { p_mail_from => 'r.tammer@acme.com', p_mail_to => 'pki@acme.com',
                        p_mail_subject => 'Certificate request', p_mail_body => 'body text' } );
  my ( $f, $err ) = main::_mail_collect( $q, $pem );
  ok( !$err, 'a well-formed compose passes validation' ) or diag $err;
  is( $f->{cc},      'r.tammer@acme.com', 'Cc is the From address' );
  is( $f->{replyto}, 'r.tammer@acme.com', 'Reply-To=from uses the requester (SMTP_REPLY_TO=from)' );
  is( $f->{env_from},'noreply@acme.com',  'envelope sender is SMTP_ENVELOPE_FROM' );

  # several To addresses -> header string + to_list for RCPT
  my $qm = MockQ->new( { p_mail_from => 'r.tammer@acme.com',
                         p_mail_to => 'pki@acme.com, ca@acme.com',
                         p_mail_subject => 'x', p_mail_body => 'b' } );
  my ( $fm ) = main::_mail_collect( $qm, $pem );
  is( $fm->{to}, 'pki@acme.com, ca@acme.com', 'multiple To addresses join into the header' );
  is_deeply( $fm->{to_list}, [ 'pki@acme.com', 'ca@acme.com' ], 'to_list holds every recipient' );

  local $SMTP_REPLY_TO = 'envelope';
  ( $f ) = main::_mail_collect( $q, $pem );
  is( $f->{replyto}, 'noreply@acme.com', 'Reply-To=envelope uses the service mailbox' );

  my $bad = MockQ->new( { p_mail_from => "x\@y.com\nBcc: e\@v.com", p_mail_to => 'pki@acme.com',
                          p_mail_subject => 's', p_mail_body => 'b' } );
  my ( undef, $e2 ) = main::_mail_collect( $bad, $pem );
  like( $e2, qr/valid From/, 'an injected From address is rejected' );
}

#--- S3: server-side CSR re-parse ---------------------------------------------
{
  local $SMTP_ENVELOPE_FROM = 'noreply@acme.com';
  local $SMTP_REPLY_TO      = 'from';
  # arbitrary text between the markers is no longer accepted as an attachment
  my $junk = "-----BEGIN CERTIFICATE REQUEST-----\nbm90IGEgQ1NS\n-----END CERTIFICATE REQUEST-----\n";
  my $q = MockQ->new( { p_mail_from => 'r@acme.com', p_mail_to => 'pki@acme.com',
                        p_mail_subject => 's', p_mail_body => 'b' } );
  my ( $f, $err ) = main::_mail_collect( $q, $junk );
  ok( !$f && $err =~ /valid certificate signing request/,
      'a non-CSR payload between the markers is refused' );
  ok( main::_csr_pem_parses($pem),   '_csr_pem_parses accepts a real CSR' );
  ok( !main::_csr_pem_parses($junk), '_csr_pem_parses rejects non-CSR text' );
}

#--- S3: recipient allow-list + cap -------------------------------------------
{
  local $SMTP_ENVELOPE_FROM = 'noreply@acme.com';
  local $SMTP_REPLY_TO      = 'from';

  # cap
  local $CSR_MAIL_MAX_RCPT = 2;
  my $q3 = MockQ->new( { p_mail_from => 'r@acme.com',
                         p_mail_to => 'a@acme.com, b@acme.com, c@acme.com',
                         p_mail_subject => 's', p_mail_body => 'b' } );
  my ( undef, $ecap ) = main::_mail_collect( $q3, $pem );
  like( $ecap, qr/Too many recipients/, 'recipient cap is enforced' );

  # domain allow-list
  local $CSR_MAIL_MAX_RCPT = 5;
  local $CSR_MAIL_RECIPIENTS = 'acme.com, ca@partner.com';
  ok(  main::_rcpt_allowed('pki@acme.com'),    'allow-list: domain match' );
  ok(  main::_rcpt_allowed('ca@partner.com'),  'allow-list: fixed address match' );
  ok( !main::_rcpt_allowed('x@evil.com'),      'allow-list: other domain refused' );
  ok( !main::_rcpt_allowed('other@partner.com'),'allow-list: wrong local part refused' );

  my $qbad = MockQ->new( { p_mail_from => 'r@acme.com', p_mail_to => 'x@evil.com',
                           p_mail_subject => 's', p_mail_body => 'b' } );
  my ( undef, $eallow ) = main::_mail_collect( $qbad, $pem );
  like( $eallow, qr/not permitted/, 'a recipient outside the allow-list is refused' );

  my $qok = MockQ->new( { p_mail_from => 'r@acme.com', p_mail_to => 'pki@acme.com',
                          p_mail_subject => 's', p_mail_body => 'b' } );
  my ( $fok ) = main::_mail_collect( $qok, $pem );
  ok( $fok, 'an allow-listed recipient passes' );
}

#--- S3: sender-domain mode ---------------------------------------------------
{
  local $SMTP_ENVELOPE_FROM     = 'noreply@acme.com';
  local $SMTP_REPLY_TO          = 'from';
  local $CSR_MAIL_SENDER_DOMAINS = 'acme.com, acme.de';

  # the server rebuilds From from the local part + an allow-listed domain
  my $q = MockQ->new( { p_mail_fromlocal => 'r.tammer', p_mail_fromdomain => 'acme.de',
                        p_mail_to => 'pki@acme.com', p_mail_subject => 's', p_mail_body => 'b' } );
  my ( $f, $err ) = main::_mail_collect( $q, $pem );
  ok( !$err, 'sender-domain compose passes' ) or diag $err;
  is( $f->{from}, 'r.tammer@acme.de', 'From is rebuilt as localpart@chosen-domain' );

  # a domain outside the list is refused even if posted directly
  my $qbad = MockQ->new( { p_mail_fromlocal => 'r', p_mail_fromdomain => 'evil.com',
                           p_mail_to => 'pki@acme.com', p_mail_subject => 's', p_mail_body => 'b' } );
  my ( undef, $ebad ) = main::_mail_collect( $qbad, $pem );
  like( $ebad, qr/sender domain/i, 'a sender domain outside the list is refused' );

  # a free-form p_mail_from is ignored in domain mode (cannot smuggle a domain)
  my $qsmug = MockQ->new( { p_mail_from => 'ceo@victim.com',
                            p_mail_fromlocal => 'r', p_mail_fromdomain => 'acme.com',
                            p_mail_to => 'pki@acme.com', p_mail_subject => 's', p_mail_body => 'b' } );
  my ( $fs ) = main::_mail_collect( $qsmug, $pem );
  is( $fs->{from}, 'r@acme.com', 'free-form From cannot smuggle a domain in sender-domain mode' );
}

#--- S3: single-use send token ------------------------------------------------
{
  main::load_decls( 'sub _csr_mail_field_hash', 'sub _const_eq' );
  our $CSR_MAIL_SECRET;
  local $CSR_MAIL_SECRET = 'a' x 64;      # fixed key so HMAC is deterministic
  main::load_decls( 'sub _csr_mail_issue_token' );

  no warnings 'redefine', 'once';
  local *main::_csr_mail_secret = sub { 'a' x 64 };
  my %claimed;
  local *main::_csr_mail_claim_token = sub { my $m = shift; $claimed{$m}++ ? 0 : 1 };
  main::load_decls( 'sub _csr_mail_check_token' );
  our $CSR_MAIL_TOKEN_TTL; local $CSR_MAIL_TOKEN_TTL = 3600;

  my $f = { from => 'r@acme.com', to => 'pki@acme.com', subject => 's',
            body => 'b', pem => $pem };
  my $tok = main::_csr_mail_issue_token($f);
  like( $tok, qr/^\d+:[0-9a-f]{64}$/, 'issue_token returns issued:hmac' );

  my ( $ok1, $w1 ) = main::_csr_mail_check_token( $tok, $f );
  ok( $ok1, 'a fresh token for the previewed fields verifies' ) or diag $w1;

  my ( $ok2 ) = main::_csr_mail_check_token( $tok, $f );
  ok( !$ok2, 'the same token cannot be used twice (single-use)' );

  # tamper: change a field after preview -> token no longer matches
  my $f2 = { %$f, to => 'attacker@evil.com' };
  my ( $ok3, $w3 ) = main::_csr_mail_check_token( $tok, $f2 );
  ok( !$ok3, 'a token does not verify once a field is changed' );
  like( $w3, qr/changed after preview/, 'tamper is reported as a field change' );

  my ( $ok4 ) = main::_csr_mail_check_token( 'garbage', $f );
  ok( !$ok4, 'a malformed token is refused' );
}

#--- pre-flight gate ----------------------------------------------------------
main::load_decls( 'sub mail_enabled', 'sub _smtp_tls_ok' );
our ( $ALLOW_CSR_MAIL, $HAVE_PKCS10 );
{
  local $ALLOW_CSR_MAIL = 0;
  is( ( main::mail_enabled() )[0], 0, 'disabled by default (ALLOW_CSR_MAIL=0)' );

  local $ALLOW_CSR_MAIL = 1;
  local $HAVE_PKCS10 = 1;                       # pretend the decoder is present
  local $SMTP_ENVELOPE_FROM = 'noreply@acme.com';
  local $SMTP_TLS = 'off';                      # normalised at load in the app
  local $SMTP_SERVER = '';
  is( ( main::mail_enabled() )[0], 0, 'refused when SMTP_SERVER is unset' );

  local $SMTP_SERVER = 'mail.acme.com';
  local $SMTP_TLS = 'off';
  is( ( main::mail_enabled() )[0], 1, 'enabled when the mandatory keys are set (TLS off)' );

  # Force the TLS modules "missing" regardless of what is installed on the test
  # host, so the gate is exercised deterministically (IO::Socket::SSL may well be
  # present here).
  {
    no warnings 'redefine';
    local *main::_smtp_tls_ok = sub { 0 };
    local $SMTP_TLS = 'ssl';
    my ( $ok, $why ) = main::mail_enabled();
    is( $ok, 0, 'refused when a TLS mode is set but its modules are missing' );
    like( $why, qr/IO::Socket::SSL/, 'the reason names the missing TLS module' );
  }
}

#--- spool dir + log path derivation ------------------------------------------
main::load_decls( 'sub _spool_dir', 'sub _email_log_path' );
our ( $SPOOL_DIR, $EMAIL_LOG, $CRL_CACHE );
{
  local $SPOOL_DIR = ''; local $EMAIL_LOG = ''; local $CRL_CACHE = '/www/certcache/crl';
  is( main::_spool_dir(), '/www/certcache/spool',
      'spool is a sibling of the crl dir, not nested under it' );
  is( main::_email_log_path(), '/www/certcache/spool/email.log',
      'the log defaults under the spool dir' );

  local $SPOOL_DIR = '/var/spool/decode_cer';
  is( main::_email_log_path(), '/var/spool/decode_cer/email.log', 'SPOOL_DIR overrides the derivation' );

  local $SPOOL_DIR = ''; local $EMAIL_LOG = '/tmp/custom.log';
  is( main::_email_log_path(), '/tmp/custom.log', 'EMAIL_LOG wins over everything' );
}

#--- send log -----------------------------------------------------------------
main::load_decls( 'sub email_log' );
{
  my $dir = File::Temp::tempdir( CLEANUP => 1 );
  local $EMAIL_LOG = "$dir/spool/email.log";
  local $CRL_CACHE = $dir;
  main::email_log( { env_from => 'noreply@acme.com', from => 'r@acme.com',
                     to => 'pki@acme.com', cc => 'r@acme.com', subject => 'test' },
                   'ok', '' );
  ok( -f $EMAIL_LOG, 'the log file (and its dir) is created' );
  open my $lf, '<', $EMAIL_LOG or die;
  my $line = <$lf>; close $lf;
  my @col = split /\t/, $line;
  is( $col[7], 'ok', 'the result column records the outcome' );
  like( $col[0], qr/^\d{4}-\d\d-\d\dT/, 'the first column is an ISO timestamp' );
}

#--- functional: real CSR summary (needs Crypt::PKCS10 + openssl) --------------
SKIP: {
  my $openssl = find_openssl();
  skip 'openssl not found', 2 unless $openssl;
  skip 'Crypt::PKCS10 not available', 2 unless eval { require Crypt::PKCS10; 1 };
  Crypt::PKCS10->setAPIversion(1);              # as the app does at load
  local $HAVE_PKCS10 = 1;                        # _csr_text_summary gates on this (declared above)
  my $dir = File::Temp::tempdir( CLEANUP => 1 );
  system( "$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/k.pem "
        . "-out $dir/r.csr -subj '/CN=web01.acme.com/O=ACME Inc/C=DE' >/dev/null 2>&1" );
  skip 'CSR generation failed', 2 unless -s "$dir/r.csr";
  my $csr = do { local $/; open my $c, '<', "$dir/r.csr" or die; <$c> };

  main::load_decls( 'sub _mail_defaults', 'sub flat' );
  my ( $summary, $dn, $cn ) = main::_csr_text_summary($csr);
  like( $cn, qr/web01\.acme\.com/, 'the CN is parsed from the generated CSR' );
  my ( $subj ) = main::_mail_defaults($csr);
  like( $subj, qr/^Certificate request for .*web01\.acme\.com/,
        'the default subject carries the subject DN' );
}

done_testing();
