#
# t/93-config-view.t - the ?config read-only configuration viewer.
#
# Runs the real CGI with QUERY_STRING=config and a base config (DECODE_CER_BASE_CFG)
# and checks: (1) it is OFF unless ALLOW_CONFIG_DISPLAY=1; (2) when on it lists the
# whitelisted variables with current/default columns; and (3) - the security point -
# that secret values (passwords, proxy auth) never appear in the output.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();
use File::Temp qw(tempdir);

my $script = "$FindBin::Bin/../decode_cer.mpl";
plan skip_all => "decode_cer.mpl not found" unless -f $script;

my $dir = tempdir( CLEANUP => 1 );
my $inc = join ' ', map { '-I' . quotemeta($_) } @INC;

sub run_q
{
    my ($cfg_text, $qs) = @_;
    my $cfg = "$dir/cfg";
    open my $f, '>', $cfg or die "write cfg: $!"; print $f $cfg_text; close $f;
    local $ENV{REQUEST_METHOD}      = 'GET';
    local $ENV{QUERY_STRING}        = $qs;
    local $ENV{GATEWAY_INTERFACE}   = 'CGI/1.1';
    local $ENV{DECODE_CER_BASE_CFG} = $cfg;
    local $ENV{DECODE_CER_CFG}      = $cfg;   # admin config = this cfg, so a host /etc/decode_cer.cfg can't override the test (AIX)
    return scalar main::tool_out( qq{$^X $inc \Q$script\E}, $dir );
}
sub run_config { run_q( $_[0], 'config' ) }

my $probe = run_config("CONTACT_EMAIL = admin\@example.test\n");
plan skip_all => "CGI did not render (no CSPRNG / Perl modules here)"
    unless defined $probe && $probe =~ /<html/i;

#--- 1. OFF by default --------------------------------------------------------
like  ( $probe, qr/configuration viewer is disabled/i,
        'viewer is disabled without ALLOW_CONFIG_DISPLAY' );
unlike( $probe, qr/<th>Current value<\/th>/,
        'no config table is rendered when disabled' );
like  ( $probe, qr/class="btn btn-tools"[^>]*>[^<]*Tools<\/a>/,
        'disabled viewer still offers the back-nav to Tools' );

#--- 2 + 3. ON, with secrets --------------------------------------------------
my $on = run_config(
      "ALLOW_CONFIG_DISPLAY = 1\n"
    . "CRL_CACHE = /tmp/mycrl\n"
    . "PROXY = http://bob:s3cr3t\@proxy.acme:3128\n"
    . "PROXY_PASSWD = pr0xypw\n"
    . "SMTP_PASSWORD = hunter2\n"
);

like( $on, qr/<th>Current value<\/th>/, 'config table rendered when enabled' );
like( $on, qr/<th>Default<\/th>/,       'default column present' );
like( $on, qr/class="btn btn-tools"[^>]*>[^<]*Tools<\/a>/,
      'config viewer offers the back-nav to Tools' );
like( $on, qr/\bCRL_CACHE\b/,           'lists a whitelisted variable' );
like( $on, qr{/tmp/mycrl},              'shows the current (overridden) value' );
like( $on, qr/\*\*\*/,                  'a set secret is masked as ***' );

# the security assertions: no secret value may ever appear in the page
unlike( $on, qr/hunter2/,     'SMTP_PASSWORD value never appears' );
unlike( $on, qr/pr0xypw/,     'PROXY_PASSWD value never appears' );
unlike( $on, qr/s3cr3t/,      'proxy password never appears' );
unlike( $on, qr/bob:s3cr3t/,  'proxy userinfo never appears' );

# list-type values (e.g. @menu holds [label, url] pairs) must be dumped, not
# stringified as a ref - regression for the "ARRAY(0x..)" viewer bug.
unlike( $on, qr/ARRAY\(0x/,   'list values are never rendered as ARRAY(0x..)' );
like  ( $on, qr/New query/,   'the MENU list value is dumped (label visible)' );

#--- 3b. request size limits: CGI.pm's variable and Apache's directive ---------
like( $on, qr/<h3[^>]*>Request size limits<\/h3>/, 'request size limits table present' );
like( $on, qr/\$CGI::POST_MAX<\/span><\/td><td><span class="v-mono">4194304 bytes \(4\.0 MiB\)/,
      '$CGI::POST_MAX shown with the value set from MAX_POST' );
like( $on, qr/A variable of the Perl module CGI\.pm, not an Apache directive/, '$CGI::POST_MAX: said to be CGI.pm\'s' );
like( $on, qr/LimitRequestBody<\/span><\/td><td><span class="v-mono"><span class="cfg-empty">not readable under plain CGI/,
      'LimitRequestBody: not readable under plain CGI' );
like( $on, qr/An Apache directive, set in the web server configuration/, 'LimitRequestBody: said to be Apache\'s' );
unlike( $probe, qr/Request size limits/, 'no limits table when the viewer is disabled' );
{
    my $big = run_config("ALLOW_CONFIG_DISPLAY = 1\nMAX_POST = 6_000_000\n");
    like( $big, qr/\$CGI::POST_MAX<\/span><\/td><td><span class="v-mono">6000000 bytes \(5\.7 MiB\)/,
          '$CGI::POST_MAX follows a MAX_POST from the config file' );
}

#--- 4. the About dialog links to ?config only when the viewer is enabled ------
my $home_on  = run_q( "ALLOW_CONFIG_DISPLAY = 1\n", '' );
my $home_off = run_q( "ALLOW_CONFIG_DISPLAY = 0\n", '' );
SKIP: {
    skip 'home page did not render', 2 unless $home_on =~ /app-about-title/;
    like  ( $home_on,  qr/href="[^"]*\?config"/, 'About dialog shows the config link when enabled' );
    unlike( $home_off, qr/href="[^"]*\?config"/, 'About dialog hides the config link when disabled' );
}

#--- 5. the About dialog links to ?rwprobe=1 only in a container with the switch on
{
    my $cfg = "$dir/cfg";
    open my $f, '>', $cfg or die "write cfg: $!"; print $f "\n"; close $f;
    local $ENV{REQUEST_METHOD}      = 'GET';
    local $ENV{QUERY_STRING}        = '';
    local $ENV{GATEWAY_INTERFACE}   = 'CGI/1.1';
    local $ENV{DECODE_CER_BASE_CFG} = $cfg;
    local $ENV{DECODE_CER_CFG}      = $cfg;
    local $ENV{DECODE_CER_IN_CONTAINER} = 1;        # make _deploy_env() report a container
    local $ENV{DECODE_CER_RWPROBE}  = 1;
    my $rw_on  = main::tool_out( qq{$^X $inc \Q$script\E}, $dir );
    local $ENV{DECODE_CER_RWPROBE}  = 0;
    my $rw_off = main::tool_out( qq{$^X $inc \Q$script\E}, $dir );
    SKIP: {
        skip 'home page did not render', 2 unless $rw_on =~ /app-about-title/;
        like  ( $rw_on,  qr/href="[^"]*\?rwprobe=1"/, 'About dialog shows the rwprobe link in a container with the switch on' );
        unlike( $rw_off, qr/href="[^"]*\?rwprobe=1"/, 'About dialog hides the rwprobe link when the switch is off' );
    }
}

#--- 6. the probe also works natively, gated by the ALLOW_RWPROBE config var ----
my $rw_cfg_on  = run_q( "ALLOW_RWPROBE = 1\n", '' );
my $rw_cfg_off = run_q( "ALLOW_RWPROBE = 0\n", '' );
SKIP: {
    skip 'home page did not render', 2 unless $rw_cfg_on =~ /app-about-title/;
    like  ( $rw_cfg_on,  qr/href="[^"]*\?rwprobe=1"/, 'ALLOW_RWPROBE enables the About rwprobe link natively' );
    unlike( $rw_cfg_off, qr/href="[^"]*\?rwprobe=1"/, 'the rwprobe link is hidden when ALLOW_RWPROBE is 0' );
}
# the native probe page renders and omits the container-only fixed paths.
# Force the native code path even when this suite runs inside the container
# image (make container_test): DECODE_CER_IN_CONTAINER=0 makes _deploy_env()
# report Native, overriding the /run/.containerenv autodetect, so the native
# title + path set is what we actually exercise here (on AIX the var is unset
# and the result is the same).
my $probe_pg = do {
    local $ENV{DECODE_CER_IN_CONTAINER} = 0;
    run_q( "ALLOW_RWPROBE = 1\n", 'rwprobe=1' );
};
like  ( $probe_pg, qr/permission probe/,  'native rwprobe page renders (permission-probe title)' );
unlike( $probe_pg, qr{/opt/decode_cer},   'native rwprobe page omits the container-only paths' );

done_testing();
