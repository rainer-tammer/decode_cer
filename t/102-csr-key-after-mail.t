#
# t/102-csr-key-after-mail.t - the generated private key must stay downloadable
# after the CSR has been e-mailed, and a "back to the generated CSR" button must
# re-render the full result page from carried state (no regeneration, no send).
#
# Covers: (1) _csr_key_tok_state against a real server-side key bundle
# (live / expired / malformed / absent); (2) the source wiring that threads the
# key-download token (p_mail_keytok) through compose -> preview -> send and
# re-shows the download panel, plus the p_csr_result re-render path and its
# dispatch. The behaviour of the token bundle itself (encryption, TTL, 0600) is
# covered elsewhere; here we only assert the "after mail" reachability.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = do { local $/; open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$fh> };

#============================================================================#
# 1. _csr_key_tok_state: a real store/load round-trip                        #
#============================================================================#
# A private, uid-owned 0700 temp dir so conv_bundle_store/_load round-trips.
our $CONV_TMP        = File::Temp::tempdir( CLEANUP => 1 );
our $CONV_BUNDLE_TTL = 600;
our $HAVE_JSON       = eval { require JSON::PP; 1 } ? 1 : 0;
chmod 0700, $CONV_TMP;

main::load_decls(
  'sub conv_rand_token', 'sub conv_tmp_dir', 'sub _bundle_crypt', 'sub _bundle_pack', 'sub _bundle_unpack',
  'sub conv_bundle_store', 'sub conv_bundle_load', 'sub _csr_key_tok_state',
);

my $tok = main::conv_bundle_store( { key => "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                                     cn  => 'host.acme.com' } );
ok( defined $tok && $tok =~ /\A[a-f0-9]{32}\z/, 'conv_bundle_store minted a 32-hex key token' );

is( main::_csr_key_tok_state($tok),            'live',    'live bundle with a key -> live' );
is( main::_csr_key_tok_state('f0' x 16),       'expired', 'well-formed token, no bundle -> expired' );
is( main::_csr_key_tok_state('not-a-token'),   '',        'malformed token -> no panel' );
is( main::_csr_key_tok_state(''),              '',        'empty token -> no panel' );
is( main::_csr_key_tok_state(undef),           '',        'undef token -> no panel' );

# A key-less bundle (e.g. a PDF/cert bundle) must not be offered as a key.
my $nokey = main::conv_bundle_store( { cn => 'x', cert => 'PEM' } );
is( main::_csr_key_tok_state($nokey), 'expired', 'bundle without a key is not offered as live' );

#============================================================================#
# 2. Source wiring: the token is threaded and the panel/back button re-shown  #
#============================================================================#
# Shared result renderer, used by both the fresh generate page and the re-render.
like( $src, qr/sub _csr_result_render\b/,            '_csr_result_render exists' );
like( $src, qr/_csr_result_render\( \$query, \$csr_pem, \$key_tok/, 'generate page delegates to _csr_result_render' );
like( $src, qr/sub csr_result_page\b/,               'csr_result_page (back-to-result) exists' );
like( $src, qr/_csr_result_render\( \$query, \$pem, \$keytok/, 'csr_result_page re-renders from carried state' );

# The compose form carries the key token forward to the next step.
like( $src, qr/name="p_mail_keytok" value="\} \. esc\(\$keytok\)/, 'compose form emits p_mail_keytok' );
# The preview step carries it on both Confirm and Edit.
like( $src, qr/\$hid->\( 'p_mail_keytok',  \$keytok \)/,           'preview Confirm carries p_mail_keytok' );

# The shared footer offers the way back and the key panel.
like( $src, qr/sub _csr_mail_followups\b/,           '_csr_mail_followups exists' );
like( $src, qr/name="p_csr_result" value="1"/,       'back button posts p_csr_result' );
like( $src, qr/Back to the generated CSR/,           'back button is labelled' );

# Dispatch + tool detection for the re-render path.
like( $src, qr/if \( defined \$query->param\('p_csr_result'\) \) \{ csr_result_page/, 'p_csr_result is dispatched' );
like( $src, qr/defined \$query->param\('p_csr_result'\);/,  'p_csr_result maps to the csr tool' );

# The re-render must NOT generate or send anything.
my ($body) = $src =~ /^sub csr_result_page\b(.*?)^}/sm;
$body //= '';
unlike( $body, qr/\bcsr_build\b|\b_csr_newkey\b|\bsmtp_send\b/, 'csr_result_page neither builds a key/CSR nor sends mail' );

# The key is never put into the e-mail itself (defence-in-depth: the panel is a
# sibling download form, the token only references the server-side bundle).
unlike( $src, qr/name="p_mail_body"[^>]*\$key_pem/, 'the private key is never injected into the mail body' );

#============================================================================#
# 3. _csr_mail_followups renders ONE back button and terminates              #
#    (guards against the render loop a self-recursive tail call once caused)  #
#============================================================================#
{
  no warnings 'redefine', 'once';
  # Minimal stand-ins so the renderer can be exercised in isolation.
  *main::esc = sub { my $s = shift; $s = '' unless defined $s; $s =~ s/&/&amp;/g; $s };
  my @panel_calls;
  *main::_csr_mail_key_panel = sub { push @panel_calls, [@_]; return; };
  { package MockQ2;
    sub new        { bless {}, shift }
    sub param      { return undef }
    sub start_form { return "<form method=\"POST\">" }
    sub end_form   { return "</form>" }
  }
  our $ProgName = 'decode_cer.mpl';
  main::load_decls( 'sub _csr_mail_followups', 'sub _form_action' );

  my $q = MockQ2->new;
  my $out = '';
  # alarm guard: an accidental self-recursion would loop forever; fail instead.
  my $looped = 0;
  eval {
    local $SIG{ALRM} = sub { die "ALARM\n" };
    alarm 5;
    open my $cap, '>', \$out or die;
    my $old = select $cap;
    main::_csr_mail_followups( $q, "-----BEGIN CERTIFICATE REQUEST-----\nx\n-----END CERTIFICATE REQUEST-----\n", 'a' x 32 );
    select $old;
    alarm 0;
    1;
  } or $looped = ( $@ =~ /ALARM/ ) ? 1 : 0;

  ok( !$looped, '_csr_mail_followups terminates (no render loop)' );
  my $n = () = $out =~ /Back to the generated CSR/g;
  is( $n, 1, 'exactly one back button is rendered' );
  like( $out, qr/name="p_csr_result" value="1"/, 'back button posts the re-render param' );
  is( scalar @panel_calls, 1, 'the key panel is rendered exactly once after the button' );
}

#============================================================================#
# 4. The TTL countdown reflects the bundle's REAL remaining life, so moving   #
#    to another screen does not reset the timer to a fresh 10:00.             #
#============================================================================#
{
  main::load_decls( 'sub conv_bundle_remaining' );
  require Digest::SHA;

  my $t0   = time;
  my $ktok = main::conv_bundle_store( { key => "-----BEGIN PRIVATE KEY-----\nQQ==\n-----END PRIVATE KEY-----\n",
                                        cn => 'h' } );
  my $store_err = "$!";
  my $path = $CONV_TMP . '/cvb_' . Digest::SHA::sha256_hex( $ktok // '' ) . '.dat';

  my $fresh = main::conv_bundle_remaining($ktok);
  my $t1    = time;
  ok( defined $fresh && $fresh > $CONV_BUNDLE_TTL - 5 && $fresh <= $CONV_BUNDLE_TTL,
      'a fresh bundle reports ~full TTL remaining' )
    or do {
      # Everything needed to tell the two ways this can fail apart: no bundle
      # was written (token or file missing), or the check came too late / the
      # file time is off (compare mtime with the clock and the elapsed time).
      my @st  = defined $ktok ? stat $path : ();
      my $dir = $CONV_TMP;
      diag( "remaining      : " . ( defined $fresh ? $fresh : 'undef' ) . " (expected "
            . ( $CONV_BUNDLE_TTL - 4 ) . " .. $CONV_BUNDLE_TTL)" );
      diag( "token          : " . ( defined $ktok ? $ktok : "undef - conv_bundle_store failed (\$! = $store_err)" ) );
      diag( "bundle file    : $path" );
      diag( "file exists    : " . ( @st ? "yes, size $st[7], mode " . sprintf( '%04o', $st[2] & 07777 ) : 'no' ) );
      diag( "file mtime     : " . ( @st ? "$st[9] (" . scalar( gmtime $st[9] ) . " UTC)" : '-' ) );
      diag( "clock (time)   : before store $t0, after check $t1, elapsed " . ( $t1 - $t0 ) . ' s' );
      diag( "mtime vs clock : " . ( @st ? ( $t1 - $st[9] ) . ' s old at the check' : '-' ) );
      diag( "CONV_TMP       : $dir (" . ( -d $dir ? 'exists' : 'MISSING' ) . ', '
            . ( -w $dir ? 'writable' : 'NOT writable' ) . ')' );
      diag( "TTL            : $CONV_BUNDLE_TTL" );
    };

  # The kernel can stamp a new file a second ahead of time(); that counts as
  # age 0, so the remaining time never exceeds the TTL.
  utime( time + 1, time + 1, $path ) or die "utime: $!";
  is( main::conv_bundle_remaining($ktok), $CONV_BUNDLE_TTL,
      'a bundle whose mtime leads the clock reports the TTL, not TTL + 1' );

  # Age the bundle by backdating its mtime: the remaining time must drop, NOT
  # reset - this is exactly what re-rendering the panel on another screen hits.
  utime( time - 540, time - 540, $path ) or die "utime: $!";
  my $aged = main::conv_bundle_remaining($ktok);
  ok( $aged >= 55 && $aged <= 65, "an aged bundle reports the real remaining (~60s), got $aged" );

  utime( time - ( $CONV_BUNDLE_TTL + 100 ), time - ( $CONV_BUNDLE_TTL + 100 ), $path ) or die;
  is( main::conv_bundle_remaining($ktok), 0, 'a bundle past its TTL reports 0 remaining' );

  is( main::conv_bundle_remaining('zz'),    undef, 'malformed token -> undef (widget falls back)' );
  is( main::conv_bundle_remaining('a'x32),  undef, 'absent bundle -> undef (widget falls back)' );

  # The widget seeds its JS countdown from the value it is given (real remaining),
  # falling back to the full TTL only when none is supplied. (Source-checked: the
  # sub body carries a heredoc that the declaration-loader cannot eval.)
  my ($ttl) = $src =~ /(sub ttl_countdown_html\b.*?\n\}\n)/s;
  like( $ttl, qr/my \$rem = shift;/,                         'ttl_countdown_html takes a remaining-seconds argument' );
  like( $ttl, qr/\$rem =~ \/\\A\\d\+\\z\/.*int\(\$rem\).*int\(\$CONV_BUNDLE_TTL\)/s,
        'it seeds from the real remaining and falls back to the full TTL only when unknown' );
  like( $ttl, qr/var sec = \$sec;/,                          'the JS countdown is seeded from that value' );

  # Every download panel feeds the widget the bundle's real remaining life.
  my $n = () = $src =~ /ttl_countdown_html\(\s*conv_bundle_remaining\(/g;
  is( $n, 3, 'all three download panels seed the countdown from conv_bundle_remaining' );
  # (the function header box names the sub as "ttl_countdown_html()" - not a call)
  unlike( $src, qr/(?<!function name: )ttl_countdown_html\(\s*\)/, 'no panel seeds a bare (fresh-10:00) countdown' );
}

done_testing();
