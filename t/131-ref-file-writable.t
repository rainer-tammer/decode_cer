#!/usr/bin/env perl
#
# t/131-ref-file-writable.t - a reference file the web server user can write is
# not used, and every page says so.
#
# Three lists are downloaded by prime_trust.pl and only read by the tool: the
# CT log list (ct-logs.tsv), the Chrome distrust list (chrome_distrust.tsv) and
# the Mozilla TLS policy (mozilla-tls.json). They decide what a page says:
# which CT log signed an SCT, from when Chrome distrusts a root, how a cipher
# suite rates. The rule is the one for trust stores (t/118): a copy that the
# user running the tool can write, or that lies in a directory that user can
# write, is not read. The check it feeds falls back to "not primed" (SCT
# signatures not checked, built-in Chrome dates, no cipher rating), a red
# banner on every page names the file, and the Reference data page shows
# "not used". There is no switch for it.
#
# "The web server user" is whoever runs the tool: here the user running the
# test. testlib's seal_trust() makes a directory look like a root-owned one.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();
our ( $TRUSTED_CA_DIR, $CT_LOG_LIST, $CHROME_DISTRUST, $CIPHER_POLICY_FILE, $VERIFY_SCT, $RATE_CIPHERS, $HAVE_JSON,
      %CT_LOGS_MEM, $CT_LOGS_LOADED, %CHROME_SCT_NA, %CHROME_SCT_VER, $CHROME_SCT_LOADED,
      $CIPHER_POLICY_MEM, $CIPHER_POLICY_TRIED, %REF_UNSAFE, %REF_FILE_WARNED );
main::load_decls( map { "sub $_" } qw(
    _web_writable _ref_file_refused ref_file_problems ref_unsafe_banner page_banner
    _ct_log_file _ct_logs _chrome_distrust_file load_chrome_distrust _cipher_policy_path _cipher_policy ) );
{ no warnings 'redefine'; sub esc { my $s = shift; $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; return $s } }
$HAVE_JSON = eval { require JSON::PP; 1 } ? 1 : 0;
( $VERIFY_SCT, $RATE_CIPHERS ) = ( 1, 1 );
( $CT_LOG_LIST, $CHROME_DISTRUST, $CIPHER_POLICY_FILE ) = ( '', '', '' );

my $d = File::Temp::tempdir( CLEANUP => 1 );
sub put { my ( $f, $t ) = @_; open my $h, '>', $f or die "$f: $!"; print $h $t; close $h; return $f }
my $LOGID  = 'ab' x 32;
my $ANCHOR = 'cd' x 32;
sub fill
{
    my $dir = shift;
    put( "$dir/ct-logs.tsv",         "$LOGID\tQUJD\tusable\tAcme Test Log\tAcme\n" );
    put( "$dir/chrome_distrust.tsv", "$ANCHOR\t1700000000\t127\n" );
    put( "$dir/mozilla-tls.json",    '{"version":6.0,"configurations":{"modern":{"ciphersuites":["TLS_AES_128_GCM_SHA256"],"tls_versions":["TLSv1.3"]}}}' );
}
sub new_request { %REF_UNSAFE = (); return }                     # what the tool does at the start of each request
sub forget      { %CT_LOGS_MEM = (); $CT_LOGS_LOADED = 0; %CHROME_SCT_NA = (); %CHROME_SCT_VER = (); $CHROME_SCT_LOADED = 0;
                  $CIPHER_POLICY_MEM = undef; $CIPHER_POLICY_TRIED = 0; return }
my @warned;
local $SIG{__WARN__} = sub { push @warned, shift };

mkdir "$d/ref" or die $!;
fill("$d/ref");
$TRUSTED_CA_DIR = "$d/ref";

#--- 1. in order: read ---------------------------------------------------------------------------
main::seal_trust("$d/ref");
new_request();
is( scalar( () = ref_file_problems() ), 0, 'sealed directory and files: nothing is refused' );
is( _ct_logs()->{$LOGID}{desc}, 'Acme Test Log', 'the CT log list is read' );
load_chrome_distrust();
is( $CHROME_SCT_NA{$ANCHOR}, 1700000000, 'the Chrome distrust list is read' );
SKIP: { skip 'JSON::PP not installed', 1 unless $HAVE_JSON;
        ok( _cipher_policy()->{profiles}{modern}, 'the TLS policy is read' ); }
is( ref_unsafe_banner(), '', 'no banner' );
is( scalar @warned, 0, 'nothing in the error log' );

#--- 2. a file that became writable: not used, and the copy in memory is dropped -----------------
chmod 0666, "$d/ref/ct-logs.tsv";
is( scalar keys %{ _ct_logs() }, 1, 'within the same request the answer does not change' );
new_request();
is( scalar keys %{ _ct_logs() }, 0, 'world-writable CT log list, next request: not used, although it was loaded before' );
is( $CT_LOGS_LOADED, 0, 'it will be looked at again' );
load_chrome_distrust();
is( $CHROME_SCT_NA{$ANCHOR}, 1700000000, 'the other files are not affected' );
is( join( ',', map { $_->{key} } ref_file_problems() ), 'ct_logs', 'ref_file_problems names the CT log list' );
my $b = ref_unsafe_banner();
like( $b, qr/^<div class="page-banner page-banner--error" role="alert">/, 'a red banner' );
like( $b, qr/Reference file <code>ct-logs\.tsv<\/code> \(SCT verification\) is WEB server writable! It is not used until the file and its directory belong to root and the web server user cannot write them\./,
      'that names the file and the check it feeds' );
is( scalar @warned, 1, 'one line in the error log' );
like( $warned[0], qr/the CT log list is not used: file \Q$d\E\/ref\/ct-logs\.tsv is group- or world-writable\./, 'with the file and the reason' );
new_request(); _ct_logs(); _ct_logs();
is( scalar @warned, 1, 'not repeated for every request of the worker' );

chmod 0444, "$d/ref/ct-logs.tsv";
new_request();
is( _ct_logs()->{$LOGID}{desc}, 'Acme Test Log', 'put right again: read on the next request' );
is( ref_unsafe_banner(), '', 'and the banner is gone' );

#--- 3. the three ways a file is writable for the web server user --------------------------------
@warned = ();
my @case = (
    [ 'the file is group-writable',                          sub { chmod 0464, "$d/ref/chrome_distrust.tsv" }, sub { chmod 0444, "$d/ref/chrome_distrust.tsv" }, qr/file .* is group- or world-writable/ ],
    [ 'the file belongs to the web server user and has the owner write bit', sub { chmod 0644, "$d/ref/chrome_distrust.tsv" }, sub { chmod 0444, "$d/ref/chrome_distrust.tsv" }, qr/file .* is owned by the web server user and writable/ ],
    [ 'the directory can be written by the web server user', sub { chmod 0755, "$d/ref" }, sub { chmod 0555, "$d/ref" }, qr/directory \Q$d\E\/ref is owned by the web server user and writable/ ],
    [ 'the directory is world-writable',                     sub { chmod 0557, "$d/ref" }, sub { chmod 0555, "$d/ref" }, qr/directory \Q$d\E\/ref is group- or world-writable/ ],
);
for my $c (@case)
{
    my ( $name, $break, $mend, $why ) = @$c;
    $break->(); new_request(); forget(); %REF_FILE_WARNED = (); @warned = ();
    load_chrome_distrust();
    is( scalar keys %CHROME_SCT_NA, 0, "$name: the Chrome distrust list is not used" );
    like( $warned[0] // '', $why, '... and the error log says why' );
    $mend->(); new_request();
    load_chrome_distrust();
    is( $CHROME_SCT_NA{$ANCHOR}, 1700000000, '... put right: used again' );
}
SKIP: {
    skip 'JSON::PP not installed', 3 unless $HAVE_JSON;
    chmod 0644, "$d/ref/mozilla-tls.json"; new_request(); forget();
    is( _cipher_policy(), undef, 'a writable TLS policy gives no policy (cipher suites are not rated)' );
    is( $CIPHER_POLICY_TRIED, 0, 'it will be looked at again' );
    chmod 0444, "$d/ref/mozilla-tls.json"; new_request();
    ok( _cipher_policy(), 'put right: the policy is back' );
}

#--- 4. what is listed, and how the banner reads for several files -------------------------------
chmod 0755, "$d/ref";                                   # the whole directory: all three are refused
new_request(); forget(); @warned = ();
is( join( ',', map { $_->{key} } ref_file_problems() ), 'ct_logs,chrome_distrust,mozilla_tls', 'a writable directory: all three files' );
like( ref_unsafe_banner(), qr/Reference files <code>ct-logs\.tsv<\/code> \(SCT verification\), <code>chrome_distrust\.tsv<\/code> \(Chrome distrust dates\) and <code>mozilla-tls\.json<\/code> \(cipher rating\) are WEB server writable! They are not used until each file and its directory belong to root/,
      'the banner names all three' );
{
    local $VERIFY_SCT = 0;
    is( join( ',', map { $_->{key} } ref_file_problems() ), 'chrome_distrust,mozilla_tls', 'VERIFY_SCT off: the CT log list is not needed and not named' );
    is( scalar keys %{ _ct_logs() }, 0, 'it is not read all the same' );
}
{
    local $RATE_CIPHERS = 0;
    is( join( ',', map { $_->{key} } ref_file_problems() ), 'ct_logs,chrome_distrust', 'RATE_CIPHERS off: the TLS policy is not named' );
}
chmod 0555, "$d/ref";

# a file that is not there is simply not primed
{
    local $CT_LOG_LIST = "$d/ref/none.tsv";
    new_request(); forget(); @warned = ();
    is( _ref_file_refused( 'CT log list', $CT_LOG_LIST ), 0, 'a missing file is not refused' );
    is( scalar keys %{ _ct_logs() }, 0, 'there is just nothing to read' );
    is( join( ',', map { $_->{key} } ref_file_problems() ), '', 'and no banner for it' );
    is( scalar @warned, 0, 'nor a line in the error log' );
    is( _ref_file_refused( 'x', '' ) . _ref_file_refused( 'x', undef ), '00', 'an empty path is not refused either' );
}
# a configured path outside the trust directory follows the same rule
{
    mkdir "$d/open" or die $!;                           # a directory the web server user owns
    put( "$d/open/logs.tsv", "$LOGID\tQUJD\tusable\tElsewhere\tAcme\n" );
    chmod 0444, "$d/open/logs.tsv";
    local $CT_LOG_LIST = "$d/open/logs.tsv";
    new_request(); forget();
    is( scalar keys %{ _ct_logs() }, 0, 'CT_LOG_LIST in a directory the web server user can write: not used, read-only file or not' );
    like( ref_unsafe_banner(), qr/Reference file <code>logs\.tsv<\/code> \(SCT verification\)/, 'the banner names the configured file' );
    main::seal_trust("$d/open");
    new_request();
    is( _ct_logs()->{$LOGID}{desc}, 'Elsewhere', 'in a sealed directory: used' );
}

#--- 5. the wiring ------------------------------------------------------------------------------
like( $src, qr/print trust_unsafe_banner\(\);\n[^\n]*\n\s*print ref_unsafe_banner\(\);/, 'every page prints the banner, right after the one for trust stores' );
like( $src, qr/^%REF_UNSAFE\s+= \(\);/m, 'the answers are forgotten at the start of each request' );
for my $r ( [ _ct_logs => 'CT log list' ], [ load_chrome_distrust => 'Chrome distrust list' ], [ _cipher_policy => 'Mozilla TLS policy' ] )
{
    my ($s) = $src =~ /(sub \Q$r->[0]\E\b.*?\n\}\n)/s;
    like( $s, qr/\A[^\n]*\n\{\n\s*my \$f = \w+\(\);\n\s*if \( _ref_file_refused\( '\Q$r->[1]\E', \$f \) \)/, "$r->[0] asks before it looks at its copy in memory" );
}
unlike( $src, qr/ALLOW_WRITABLE_REF|REF_FILE_CHECK\s*=/, 'there is no switch to turn the rule off' );

#--- 6. through the tool ------------------------------------------------------------------------
BEGIN { $main::RT = eval { require Crypt::X509; require Crypt::OpenSSL::X509; require Crypt::PK::RSA; require Crypt::Digest; 1 } ? 1 : 0; }
SKIP: {
    skip 'tool runtime (Crypt::X509, Crypt::OpenSSL::X509, CryptX) not installed', 14 unless $main::RT;
    my $w = File::Temp::tempdir( CLEANUP => 1 );
    mkdir "$w/$_" for qw(cache crl tmp pub);
    chmod 0700, "$w/tmp";
    fill("$w/pub");
    put( "$w/t.cfg", "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\nTRUSTED_CA_DIR = $w/pub\n" );
    my $run  = sub { main::cgi_run( 'GET', $_[0], cfg => "$w/t.cfg", dir => $w ) };
    my $row  = sub { my ( $page, $file ) = @_; my ($r) = $page =~ /(<tr><th>[^<]*<div class="refdata-file v-mono">\Q$file\E<\/div>.*?<\/tr>)/s; return $r // '' };
    my $bann = qr/<div class="page-banner page-banner--error" role="alert">&#9888; Reference file/;

    main::seal_trust("$w/pub");
    my $home = $run->( [] );
    unlike( $home, $bann, 'all in order: no banner on the start page' );
    my $ref = $run->( [ [ tool => 'refdata' ] ] );
    like( $row->( $ref, 'ct-logs.tsv' ), qr/<span class="st-success">current<\/span>/, 'Reference data: the CT log list is current' );
    like( $row->( $ref, 'chrome_distrust.tsv' ), qr/<span class="st-success">current<\/span>/, 'so is the Chrome distrust list' );

    chmod 0644, "$w/pub/ct-logs.tsv";                      # one file writable for the user running the tool
    for my $p ( [ 'start page', [] ], [ 'Reference data', [ [ tool => 'refdata' ] ] ], [ 'SSH key tools', [ [ tool => 'sshkey' ] ] ] )
    {
        like( $run->( $p->[1] ), qr/$bann <code>ct-logs\.tsv<\/code> \(SCT verification\) is WEB server writable!/, "one writable file: the banner is on the $p->[0]" );
    }
    $ref = $run->( [ [ tool => 'refdata' ] ] );
    like( $row->( $ref, 'ct-logs.tsv' ), qr/<span class="st-failed">not used: web server writable<\/span>/, 'Reference data: the row reads "not used: web server writable"' );
    like( $row->( $ref, 'chrome_distrust.tsv' ), qr/<span class="st-success">current<\/span>/, 'the other rows are unchanged' );
    $home = $run->( [] );
    unlike( $home, qr/reference datasets? need priming/, 'the start page does not ask for priming: the file is there, it is its mode that is wrong' );
    open my $e, '<', "$w/cgi-req.err" or die $!;
    my $log = do { local $/; <$e> };
    like( $log, qr/decode_cer: the CT log list is not used: file \Q$w\E\/pub\/ct-logs\.tsv is owned by the web server user and writable\./, 'the error log has the reason' );

    chmod 0444, "$w/pub/ct-logs.tsv";
    unlike( $run->( [] ), $bann, 'mode corrected: the banner is gone' );

    main::unseal_trust("$w/pub");                          # the whole directory writable: trust store and files
    $home = $run->( [] );
    like( $home, qr/Trust store public \(<code>TRUSTED_CA_DIR<\/code>\) is WEB server writable!|Reference files/, 'a writable directory is reported' );
    like( $home, qr/Reference files <code>ct-logs\.tsv<\/code> \(SCT verification\), <code>chrome_distrust\.tsv<\/code> \(Chrome distrust dates\) and <code>mozilla-tls\.json<\/code> \(cipher rating\) are WEB server writable!/,
          'with all three reference files in one banner' );
    main::seal_trust("$w/pub");
    put( "$w/t.cfg", "CA_CACHE = $w/cache\nCRL_CACHE = $w/crl\nCONV_TMP = $w/tmp\nTRUSTED_CA_DIR = $w/pub\nVERIFY_SCT = 0\n" );
    chmod 0644, "$w/pub/ct-logs.tsv";
    unlike( $run->( [] ), $bann, 'VERIFY_SCT = 0: the CT log list is not needed, so its mode raises no banner' );
}

done_testing;
