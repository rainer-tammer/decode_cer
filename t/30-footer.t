#
# t/30-footer.t - the page footer: contact address is configurable
# ($CONTACT_EMAIL, HTML-escaped into text + mailto) and the "openssl vX.Y.Z"
# segment appears only when the binary is present with a detected version.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

# esc() delegates to CGI::escapeHTML; provide a minimal one if CGI isn't loaded.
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
    '%CFG_TYPE',
    'sub esc',
    'sub openssl_version_string',
    'sub openssl_capabilities',
    'sub openssl_cap',
    'sub footer_html',
);

our %CFG_TYPE;
our ( $CONTACT_EMAIL, $HAVE_OPENSSL, $OPENSSL, $OPENSSL_VER,
      $OPENSSL_VER_DETECTED, $_OPENSSL_CAP_FOR, $VERSION );
our %OPENSSL_CAP;

ok( exists $CFG_TYPE{CONTACT_EMAIL}, 'CONTACT_EMAIL is a whitelisted config key' );

$OPENSSL = '/usr/bin/openssl';
$VERSION = '9.9.9';                              # footer shows the tool version first

# seed the capability cache so footer_html never forks a real binary
sub _seed_ver {
    my $v = shift;
    %OPENSSL_CAP = ( version => $v, major => ( $v =~ /^(\d+)/ ? $1 : 0 ) );
    $_OPENSSL_CAP_FOR = $OPENSSL;
}

#--- no openssl: contact only ---------------------------------------------------
$HAVE_OPENSSL  = 0;
$CONTACT_EMAIL = 'ops@acme.com';
my $f = footer_html();
like( $f, qr/Questions\? Contact/,         'contact line present' );
like( $f, qr{<a href="mailto:ops\@acme\.com">ops\@acme\.com</a>}, 'mailto + visible address' );
unlike( $f, qr/openssl v/,                 'no openssl version when binary absent' );

#--- openssl 3.5.9 present: version segment shown -------------------------------
$HAVE_OPENSSL = 1;
_seed_ver('3.5.9');
$f = footer_html();
like( $f, qr/openssl v3\.5\.9/,            'openssl version shown when detected' );
like( $f, qr/foot-sep/,                    'separator between version and contact' );
like( $f, qr/ops\@acme\.com/,              'contact still shown alongside version' );
like( $f, qr/decode_cer v9\.9\.9/,         'tool version shown in the footer' );
like( $f, qr/decode_cer v9\.9\.9.*openssl v3\.5\.9.*Questions/s,
                                           'order: tool version, then openssl, then contact' );

#--- empty CONTACT_EMAIL falls back to the default ------------------------------
$HAVE_OPENSSL  = 0;
$CONTACT_EMAIL = '';
$f = footer_html();
like( $f, qr/change\.me\@acme\.com/,       'empty CONTACT_EMAIL -> default placeholder' );

#--- the address is HTML-escaped (defensive; no raw & into the markup) ----------
$HAVE_OPENSSL  = 0;
$CONTACT_EMAIL = 'a&b@acme.com';
$f = footer_html();
like( $f, qr/a&amp;b\@acme\.com/,          'ampersand in address is escaped' );
unlike( $f, qr/a&b\@/,                      'no raw unescaped ampersand emitted' );

done_testing();
