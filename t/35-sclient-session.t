#
# t/35-sclient-session.t - _parse_sclient_session() pulls the negotiated TLS
# version / cipher and the OCSP-stapling result out of `s_client -status`
# output, data that used to be discarded. Fixtures mirror real openssl output.
#
use strict; use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls('sub _parse_sclient_session');

# stapled, status good
my $stapled = <<'OUT';
CONNECTED(00000003)
OCSP response:
======================================
OCSP Response Data:
    OCSP Response Status: successful (0x0)
    Response Type: Basic OCSP Response
    Cert Status: good
    This Update: Nov 27 00:00:00 2026 GMT
---
SSL-Session:
    Protocol  : TLSv1.3
    Cipher    : TLS_AES_256_GCM_SHA384
OUT
my $s = _parse_sclient_session($stapled);
is( $s->{tls_version}, 'TLSv1.3',              'TLS 1.3 version parsed' );
is( $s->{tls_cipher},  'TLS_AES_256_GCM_SHA384','cipher parsed' );
is( $s->{staple},      'good',                 'stapled OCSP status good' );

# no staple sent
my $nostaple = <<'OUT';
CONNECTED(00000003)
OCSP response: no response sent
---
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : ECDHE-RSA-AES256-GCM-SHA384
OUT
$s = _parse_sclient_session($nostaple);
is( $s->{tls_version}, 'TLSv1.2',    'TLS 1.2 version parsed' );
is( $s->{tls_cipher},  'ECDHE-RSA-AES256-GCM-SHA384', 'cipher parsed' );
is( $s->{staple},      'none',       'no stapled response -> none' );

# stapled, revoked
my $revoked = $stapled; $revoked =~ s/Cert Status: good/Cert Status: revoked/;
is( _parse_sclient_session($revoked)->{staple}, 'revoked', 'stapled OCSP status revoked' );

# failed handshake: null cipher is not reported, no staple key
my $failed = <<'OUT';
CONNECTED(00000003)
140000:error:SSL alert number 40
---
SSL-Session:
    Protocol  : TLSv1.2
    Cipher    : 0000
OUT
$s = _parse_sclient_session($failed);
ok( !exists $s->{tls_cipher},     'null cipher (0000) not reported' );
ok( !exists $s->{staple},         'no OCSP section -> no staple key' );
is( $s->{tls_version}, 'TLSv1.2', 'version still parsed on a failed session line' );

# empty input is safe
is_deeply( _parse_sclient_session(''), {}, 'empty input -> empty hash' );
is_deeply( _parse_sclient_session(undef), {}, 'undef input -> empty hash' );

done_testing();
