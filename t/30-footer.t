#
# t/30-footer.t - the page footer: "decode_cer vX.Y.Z | openssl vX.Y.Z". The
# tool version is always shown first; the openssl segment appears only when the
# binary is present with a detected version. Contact details and the licence
# moved to the About dialog, so the footer no longer carries a mailto link.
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
    'sub esc',
    'sub openssl_version_string',
    'sub openssl_capabilities',
    'sub openssl_cap',
    'sub footer_html',
);

our ( $HAVE_OPENSSL, $OPENSSL, $OPENSSL_VER,
      $OPENSSL_VER_DETECTED, $_OPENSSL_CAP_FOR, $VERSION );
our %OPENSSL_CAP;

$OPENSSL = '/usr/bin/openssl';
$VERSION = '9.9.9';                              # footer shows the tool version first

# seed the capability cache so footer_html never forks a real binary
sub _seed_ver {
    my $v = shift;
    %OPENSSL_CAP = ( version => $v, major => ( $v =~ /^(\d+)/ ? $1 : 0 ) );
    $_OPENSSL_CAP_FOR = $OPENSSL;
}

#--- no openssl: just the tool version -----------------------------------------
$HAVE_OPENSSL = 0;
my $f = footer_html();
like(   $f, qr/decode_cer v9\.9\.9/, 'tool version shown' );
unlike( $f, qr/openssl v/,           'no openssl version when binary absent' );

#--- no contact / mailto anywhere in the footer (moved to About) ---------------
unlike( $f, qr/Questions\? Contact/, 'no contact line in the footer' );
unlike( $f, qr/mailto:/,             'no mailto link in the footer' );

#--- openssl 3.5.9 present: version segment shown, after the tool version ------
$HAVE_OPENSSL = 1;
_seed_ver('3.5.9');
$f = footer_html();
like( $f, qr/openssl v3\.5\.9/,                         'openssl version shown when detected' );
like( $f, qr/foot-sep/,                                 'separator between the two segments' );
like( $f, qr/decode_cer v9\.9\.9.*openssl v3\.5\.9/s,   'order: tool version, then openssl' );
unlike( $f, qr/mailto:/,                                'still no mailto with openssl present' );

done_testing();
