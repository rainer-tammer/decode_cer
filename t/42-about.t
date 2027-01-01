#
# t/42-about.t - the About dialog (opened from the title-bar logo) and the
# server run-mode detection behind it. The dialog shows the tool version, the
# OpenSSL version, the run mode and the copyright, plus the GPLv3 licence note.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
    no warnings 'redefine';
    *CGI::escapeHTML = sub {
        my $s = $_[0];
        return '' unless defined $s;
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
        return $s;
    } unless defined &CGI::escapeHTML;
}

main::load_decls(
    'sub esc',
    'sub openssl_version_string',
    'sub openssl_capabilities',
    'sub openssl_cap',
    'sub _run_mode',
    'sub _deploy_env',
    'sub _rwprobe_enabled',   # about_modal_html gates the File-system probe link on it
    'sub about_modal_html',
);

our ( $HAVE_OPENSSL, $OPENSSL, $_OPENSSL_CAP_FOR, $VERSION, $CSP_NONCE );
our %OPENSSL_CAP;

#--- run-mode detection --------------------------------------------------------
{
    local %ENV = ();                                   # plain CGI: none of the markers
    is( _run_mode(), 'plain CGI', 'no markers -> plain CGI' );

    local %ENV = ( MOD_PERL => 'mod_perl/2.0.12' );
    is( _run_mode(), 'mod_perl 2.0.12', 'MOD_PERL env -> mod_perl with version' );

    local %ENV = ( GATEWAY_INTERFACE => 'CGI-Perl/1.1' );
    is( _run_mode(), 'mod_perl', 'Perl gateway interface -> mod_perl (no version)' );

    # Only CGI and mod_perl are supported. An FCGI/fcgid environment is NOT a
    # recognised mode: it must fall through to plain CGI, so the About dialog
    # never advertises an unsupported "FastCGI" mode.
    local %ENV = ( FCGI_ROLE => 'RESPONDER' );
    is( _run_mode(), 'plain CGI', 'FCGI_ROLE is not special-cased -> plain CGI' );

    local %ENV = ( SERVER_SOFTWARE => 'Apache/2.4 mod_fcgid/2.3.9' );
    is( _run_mode(), 'plain CGI', 'fcgid banner is not special-cased -> plain CGI' );
}

#--- container vs native detection ---------------------------------------------
{
    local %ENV = ( DECODE_CER_IN_CONTAINER => '0' );
    is( _deploy_env(), 'Native', 'DECODE_CER_IN_CONTAINER=0 -> Native (overrides probe)' );

    local %ENV = ( DECODE_CER_IN_CONTAINER => '1' );
    like( _deploy_env(), qr/^Container/, 'DECODE_CER_IN_CONTAINER=1 -> Container' );
}

#--- About dialog content ------------------------------------------------------
$VERSION   = '9.9.9';
$CSP_NONCE = 'TESTNONCE';
$OPENSSL   = '/usr/bin/openssl';
$HAVE_OPENSSL = 1;
%OPENSSL_CAP = ( version => '3.5.9', major => 3 );
$_OPENSSL_CAP_FOR = $OPENSSL;

{
    local %ENV = ( MOD_PERL => 'mod_perl/2.0.12' );
    my $h = about_modal_html();
    like( $h, qr/id="app-about"/,              'dialog container present' );
    like( $h, qr/About Certificate Toolbox/,   'dialog title present' );
    like( $h, qr/decode_cer v9\.9\.9/,         'tool version shown' );
    like( $h, qr/OpenSSL 3\.5\.9/,             'openssl version shown' );
    like( $h, qr/mod_perl 2\.0\.12/,           'run mode shown' );
    like( $h, qr{<th>Environment</th><td>(?:Container[^<]*|Native)</td>},
          'Environment row shows Container or Native' );
    like( $h, qr/Copyright \(C\) 2021-2027 by Rainer Tammer/, 'copyright shown' );
    like( $h, qr{<a href="https://github\.com/rainer-tammer/decode_cer" target="_blank" rel="noopener noreferrer">}, 'link to the source code, without a referrer' );
    like( $h, qr/to decode, check and convert certificates.*keystores.*OpenPGP and SSH keys.*test live TLS and SSH servers/s, 'the text covers all tools, not only X.509' );
    like( $h, qr/GPLv3\+/,                     'GPLv3 licence note shown' );
    like( $h, qr/<script nonce="TESTNONCE">/,  'inline script carries the CSP nonce' );
    like( $h, qr/app-about-open/,              'script wires the title-bar opener' );
}

#--- OpenSSL absent ------------------------------------------------------------
{
    local $HAVE_OPENSSL = 0;
    my $h = about_modal_html();
    like( $h, qr/<td>not available<\/td>/, 'openssl "not available" when the binary is absent' );
}

done_testing();
