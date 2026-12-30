#
# t/57-viewers.t - Trust Store Viewer & Cached CA Viewer.
# Covers: the two tools are registered; the summary index round-trips and is
# reused from its on-disk file (so lists do not re-decode every certificate);
# and the fingerprint abbreviation helpers. A guarded functional block builds
# the custom-store rows from real generated roots when openssl is present.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

#--- the source wires the two tools in (registry, normaliser, icons, dispatch) -
my $src = do { local $/; open my $fh, '<', "$FindBin::Bin/../decode_cer.mpl" or die; <$fh> };
like( $src, qr/id => 'truststore'.*render => \\&_form_truststore/s, 'Trust Store Viewer registered in _tool_defs' );
like( $src, qr/id => 'cachedca'.*render => \\&_form_cachedca/s,     'Cached CA Viewer registered in _tool_defs' );
like( $src, qr/decode\|csr\|pfx\|jks\|online\|cms\|truststore\|cachedca/, '_norm_tool accepts the viewer and cms ids' );
like( $src, qr/_norm_tool[\s\S]{0,200}\|cisco\|/,    '_norm_tool accepts the cisco id' );
like( $src, qr/truststore => '<path/,                 'Trust Store tile icon defined' );
like( $src, qr/cachedca\s*=> '<ellipse/,              'Cached CA tile icon defined' );
like( $src, qr/if \( viewer_pem_download\(\$query\) \)/, 'PEM download wired into the early dispatch' );
# decode_one returns ($html,$meta); the detail must capture only the HTML, or the
# meta hashref prints as a stray "HASH(0x..)" at the foot of the page.
like( $src, qr/my \(\$html\) = decode_one\(/,  'viewer detail captures only decode_one\'s HTML (no stray HASH print)' );
unlike( $src, qr/^\s*print decode_one\(/m,     'viewer detail does not print decode_one in list context' );
# The page has a strict CSP (script-src 'self' 'nonce-..'); the viewer script must
# carry the nonce and must not rely on inline on* handlers (both would be blocked).
like( $src, qr/<script nonce="\$CSP_NONCE">.*?addEventListener/s,
      'viewer JS carries the CSP nonce and wires events with addEventListener' );
unlike( $src, qr/onclick="tsTab/,     'no inline onclick handler on the viewer tabs' );
unlike( $src, qr/onchange="tsDistrust/, 'no inline onchange handler on the distrust toggle' );
# "Back to list" must return to the tab the cert was opened from (custom vs public)
like( $src, qr/&vtab=cust">View/,        'custom-tab View links carry the tab (vtab=cust)' );
like( $src, qr/vtab=' \. esc\(\$tab\)/,   'the detail back-link carries the originating tab' );
like( $src, qr/\$vtab eq 'cust' \? ' class="on"'/, 'the list opens on the requested tab' );
# a "Clear filter" button beside each filter box, wired (CSP-safe) to reset it
like( $src, qr/class="btn btn-tools ts-clear"/,    '"Clear filter" button is rendered' );
like( $src, qr/\.ts-clear'\)\.forEach.*addEventListener/s, 'Clear filter button is wired via addEventListener' );
# a legend under the public table explains the M/C/MS/A letters and badge colours
like( $src, qr/sub _ts_legend/,                 'badge legend helper exists' );
like( $src, qr/_ts_legend\(\) if \@\$pub/,       'legend is rendered under the public table' );
like( $src, qr/<b class="mono">MS<\/b> Microsoft/, 'legend maps the store letters' );
like( $src, qr/class="sb dis">C<\/span> distrusted/, 'legend explains the distrusted (red struck) badge' );

#--- index helpers: encode/decode round-trip ----------------------------------
main::load_decls(
    'sub _vidx_clean', 'sub _vidx_enc', 'sub _vidx_dec',
    'sub _vidx_file', 'sub _vidx', 'sub _fp_colon', 'sub _fp_short',
);
# load_decls extracts sub bodies, not the top-level `our @VIDX_COLS = (...)`
# assignment, so set the column list the loaded subs read.
our @VIDX_COLS = qw(fp cn org issuer_cn expires expired selfsigned role key stores);
our ( $CA_CACHE );
our %VIEWER_MEMO;

my $row = { fp => 'ab'x32, cn => 'ACME Root CA', org => 'ACME, Inc.',
            issuer_cn => '', expires => '2035-01-01', expired => 0,
            selfsigned => 1, role => 'Root', key => 'RSA 4096',
            stores => { mozilla => 1, chrome => 1, apple => 1 } };
my $dec = main::_vidx_dec( main::_vidx_enc($row) );
is( $dec->{cn},  'ACME Root CA', 'index row round-trips the CN' );
is( $dec->{key}, 'RSA 4096',     'index row round-trips the key string' );
is( $dec->{expired}, 0,          'expired flag round-trips' );
is_deeply( [ sort keys %{ $dec->{stores} } ], [qw/apple chrome mozilla/],
           'store set round-trips' );

# a value with embedded tabs/newlines cannot corrupt the TSV row
my $dirty = main::_vidx_dec( main::_vidx_enc( { %$row, cn => "a\tb\nc" } ) );
is( $dec->{stores}{mozilla}, 1, 'sanity' );
like( $dirty->{cn}, qr/^a b c$/, 'tabs/newlines in a field are neutralised' );

#--- _vidx: memo + on-disk reuse ----------------------------------------------
{
  %VIEWER_MEMO = ();
  local $CA_CACHE = File::Temp::tempdir( CLEANUP => 1 );
  my $calls = 0;
  my $build = sub { $calls++; return [ { %$row } ] };

  my $a = main::_vidx( 'unit', 'sig-1', $build );
  is( $calls, 1, 'builder runs on first call (cold)' );
  my $b = main::_vidx( 'unit', 'sig-1', $build );
  is( $calls, 1, 'builder NOT re-run - served from the per-process memo' );
  ok( -f "$CA_CACHE/.viewer_unit.idx", 'on-disk index file was written' );

  %VIEWER_MEMO = ();                                   # simulate a fresh worker
  my $c = main::_vidx( 'unit', 'sig-1', $build );
  is( $calls, 1, 'builder NOT re-run - served from the on-disk index' );
  is( $c->[0]{cn}, 'ACME Root CA', 'on-disk index returns the stored row' );

  %VIEWER_MEMO = ();
  my $d = main::_vidx( 'unit', 'sig-2', $build );      # signature changed
  is( $calls, 2, 'builder re-runs when the source signature changes' );
}

#--- fingerprint abbreviation -------------------------------------------------
is( main::_fp_colon('ABcd'), 'ab:cd', 'colon-groups and lower-cases the hex' );
like( main::_fp_short( 'ab' x 32 ), qr/^(?:[0-9a-f]{2}:){4}[0-9a-f]{2}&hellip;/,
      'long fingerprint is abbreviated head&hellip;tail' );

#--- viewer surfaces ALL Chrome SCTNotAfter distrusts, not only curated CNs -----
{
  main::load_decls( 'sub _viewer_distrust', 'sub _distrust_info',
                    'sub _distrust_entry', 'sub _ymd' );
  our ( %CHROME_SCT_NA, %CHROME_SCT_VER, %CT_DISTRUST );
  local %CT_DISTRUST  = ();                              # no curated entries
  my $fp = 'aa' x 32;
  local %CHROME_SCT_NA  = ( $fp => 1_000_000_000 );      # 2001 - well in the past
  local %CHROME_SCT_VER = ( $fp => '153' );
  my $d = main::_viewer_distrust( 'Some Non-Curated Root', uc $fp );
  ok( $d->{active},            'a non-curated root in chrome_distrust.tsv is flagged distrusted' );
  ok( $d->{stores}{chrome},    'the distrust is attributed to Chrome' );
  like( $d->{label}, qr/Chrome SCTNotAfter/, 'status label names the Chrome SCTNotAfter constraint' );

  local %CHROME_SCT_NA = ( $fp => time + 86400 * 3650 ); # ~10 years in the future
  my $f = main::_viewer_distrust( 'Future Root', uc $fp );
  ok( !$f->{active}, 'a future SCTNotAfter date is not yet an active distrust' );
}

#--- functional: custom-store rows from real roots (needs openssl) -------------
SKIP: {
  my $openssl = find_openssl();
  skip 'openssl not found', 2 unless $openssl;
  skip 'Crypt::X509 not available', 2 unless eval { require Crypt::X509; 1 };
  main::load_decls(
      'sub _viewer_summary', 'sub _viewer_keystr', 'sub _custom_trust_rows',
      'sub _vidx_sig_customer', 'sub customer_trust_ders', 'sub trust_store_ders',
      'sub cert_der_from_pem', 'sub split_pem', 'sub _fp',
      'sub _self_signed', 'sub cert_is_ca', 'sub _bc_is_ca', 'sub cert_pubkey',
      'sub _spki_from_cert_der', 'sub _trust_path_safe', 'sub _web_writable',
  );
  our ( $CUSTOMER_TRUSTED_CA_DIR, $HAVE_PK );
  our %TRUST_DER_CACHE;

  my $dir = File::Temp::tempdir( CLEANUP => 1 );
  system( "$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/r.key "
        . "-subj /CN=ACME-Root/O=ACME -days 2 -out $dir/acme-root.pem 2>/dev/null" );
  main::seal_trust($dir);             # a store is used only when the web user cannot write it
  local $CUSTOMER_TRUSTED_CA_DIR = $dir;
  local $CA_CACHE = '';                 # force compute (no on-disk index here)
  %VIEWER_MEMO = (); %TRUST_DER_CACHE = ();

  my $rows = eval { main::_custom_trust_rows() };
  skip "parse stack unavailable: $@", 2 unless ref $rows eq 'ARRAY';
  is( scalar @$rows, 1, 'one enterprise root is listed' );
  like( $rows->[0]{cn}, qr/ACME-Root/, 'row carries the root CN' );
}

done_testing();
