#!/usr/bin/perl
#
# t/155-tls-scan-failures.t - the protocol and cipher scan of the online check
# when connections fail: "not offered by the server" is said only when the server
# has answered or still answers other handshakes.
#
# Checked here:
#   - one question of the scan (_tls_enum_ask): alert, closed connection, time-out,
#     overloaded server, version ruled out by the local OpenSSL, request budget,
#     and how many connections each of them costs,
#   - the whole scan with a program in the place of openssl that plays a server:
#     complete answers, a server that closes the connection instead of sending an
#     alert, and one that stops answering after some connections,
#   - the texts on the page, in the PDF report and in the government ratings.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

our ( $HAVE_OPENSSL, $OPENSSL, $TLS_ENUM_OPENSSL_CONF, $TLS_ENUM_MAX_CIPHERS, @TLS_ENUM_PROTOS, @TLS13_SUITES, @REQ_TMP ) = ( 1, '', '', 128 );
our ( $budget, %CAP ) = ( 1e9, pq => 0, version => '3.5.10' );
{
    no warnings qw(redefine once);
    *main::esc = sub { my $s = shift // ''; my %e = qw(& &amp; < &lt; > &gt; " &quot;); $s =~ s/([&<>"])/$e{$1}/g; return $s };
    *main::_req_over_budget    = sub { return $budget-- <= 0 };
    *main::_tls_enum_vet       = sub { return { route => 'direct', host => 'www.acme.com', ip => '192.0.2.1', port => 443 } };
    *main::_tls_proto_compiled = sub { return $_[0] ne 'ssl3' };
    *main::openssl_cap         = sub { return $CAP{ $_[0] } };
    *main::_openssl_child_env  = sub { return {} };
    *main::_tls_groups_legacy  = sub { return '' };          # an OpenSSL before 3.5: no search for the key exchanges of TLS 1.2
}
main::load_decls( '@TLS_ENUM_PROTOS', '@TLS13_SUITES', map { "sub $_" } qw(_tls_enum_ask _tls_more_groups _tls_enum_kx_legacy _tls_enum_kx_text _gov_kx_name _gov_group_name _tls_enum_env _tls_enum_cipher_spec
    _tls_enum_ciphers_legacy _tls_enum_ciphers_13 tls_enumerate _tls_enum_partial_text _tls_enum_status_text tls_enum_section _fmt_secs _looks_like_ip) );

#--- 1. one question ------------------------------------------------------------------------
# the script: what each connection answers, in order; "ok" for all that follow
my ( @script, @args );
my %e = (
    alert    => 'error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:ssl/record/rec_layer_s3.c:916:SSL alert number 70',
    nocipher => 'error:0A0000B9:SSL routines:SSL_CTX_set_cipher_list:no cipher match:ssl/ssl_lib.c:3488:',
    wrongver => 'error:0A000102:SSL routines:ssl_choose_client_version:unsupported protocol:ssl/statem/statem_lib.c:2094:',
    local    => 'error:0A0000BF:SSL routines:tls_setup_handshake:no protocols available:ssl/statem/statem_lib.c:155:',
    internal => 'error:0A000438:SSL routines:ssl3_read_bytes:tlsv1 alert internal error:ssl/record/rec_layer_s3.c:916:SSL alert number 80',
    eof      => 'error:0A000126:SSL routines::unexpected eof while reading:ssl/record/rec_layer_s3.c:691:',
    reset    => 'write:errno=104',
    http     => 'error:0A00010B:SSL routines:tls_validate_record_header:wrong version number:ssl/record/methods/tlsany_meth.c:80:',
    tcp      => 'error:8000006F:system library:BIO_connect:Connection refused:crypto/bio/bio_sock2.c:178:calling connect()',
    tunnel   => 'tunnel failed: proxy answered 503',
);
{
    no warnings qw(redefine once);
    *main::_tls_enum_probe = sub {
        my ( undef, undef, $x ) = @_;
        push @args, join ' ', @$x;
        my $s = @script ? shift @script : 'ok';
        return ( { tls_cipher => 'TLS_AES_256_GCM_SHA384' }, '', 0, 0 ) if $s eq 'ok';
        return ( {}, '', -1, 1 ) if $s eq 'silent';
        return ( {}, $e{$s} // die("no script $s"), 1, 0 );
    };
}
my %ctx;
my $ask = sub { @script = @_; @args = (); my ($a) = _tls_enum_ask( \%ctx, '', ['-tls1_2'], 5 ); return "$a " . @args };

%ctx = ( pause => 0.01 );
is( $ask->('ok'),       'ok 1',      'a handshake: accepted, one connection' );
is( $ask->('alert'),    'refused 1', 'an alert: refused, one connection' );
is( $ask->('wrongver'), 'refused 1', 'an answer in another version: refused' );
is( $ask->('nocipher'), 'refused 1', 'no cipher is left to ask for: the end of the list' );
is( $ask->('local'),    'blocked 1', 'the version is ruled out by the local OpenSSL: not an answer of the server' );
for my $how (qw(eof reset http tcp tunnel internal))
{
    %ctx = ( pause => 0.01 );
    is( $ask->( $how, 'ok', 'ok' ), 'ok 3', "$how, then the control connection works: the question is asked again, and accepted" );
    is( $args[1], '', '... the control connection offers the default' );
    %ctx = ( pause => 0.01 );
    is( $ask->( $how, 'ok', $how ), 'refused 3', "$how twice while the server answers others: refused" );
    is( $ask->( $how, 'ok' ), 'refused 2', '... known by now, so the next one costs one connection less' );
    %ctx = ( pause => 0.01 );
    is( $ask->( $how, $how, $how, 'ok' ), 'failed 3', "$how for every offer: nothing is said about the server" );
    is( $ask->(), 'failed 0', '... and no further connection is made' );
}
%ctx = ( pause => 0.01 );
is( $ask->( 'silent', 'ok' ), 'refused 2', 'no answer until the time-out, while others are answered: refused, without waiting a second time' );
%ctx = ( pause => 0.01 );
is( $ask->( 'silent', 'silent', 'silent' ), 'failed 3', 'no answer at all: failed' );
%ctx = ( pause => 0.01 );
is( $ask->( 'eof', 'eof', 'ok', 'ok' ), 'ok 4', 'a short fault of the network: the control connection is tried twice' );
%ctx = ( pause => 0.01 );
is( $ask->( 'eof', 'alert', 'eof' ), 'refused 3', 'an alert to the control connection is an answer, too' );
%ctx = ( pause => 0.01 );
$budget = 0;
is( $ask->('eof'), 'budget 1', 'the time of the request is used up: no control connection' );
$budget = 1e9;

#--- 2. the whole scan with a program that plays the server ------------------------------------
main::load_decls( 'sub _tls_enum_probe', 'sub _parse_sclient_session', 'sub openssl_sclient', main::exec_decls() );
my $dir = File::Temp::tempdir( CLEANUP => 1 );
{
    no warnings qw(redefine once);
    *main::conv_tmp_dir = sub { return $dir };
}
{
    # TLS 1.3 with two suites, TLS 1.2 with three; the file "mode" says how it behaves:
    # "<how it refuses> <number of connections it takes> <what follows>"
    open my $fh, '>', "$dir/server.pl" or die $!;
    print $fh <<'SERVER';
use strict; use warnings;
my $dir = shift @ARGV;
open my $m, '<', "$dir/mode" or die; my ( $refuse, $limit, $then ) = split ' ', <$m>; close $m;
open my $l, '>>', "$dir/log" or die; print $l "@ARGV\n"; close $l;
open $l, '<', "$dir/log" or die; my $n = () = <$l>; close $l;
my $args = " @ARGV ";
my $end = sub {
    my $how = shift;
    sleep 30 if $how eq 'stall';
    print STDERR $how eq 'alert' ? "error:0A00042E:SSL routines:ssl3_read_bytes:tlsv1 alert protocol version:x.c:1:SSL alert number 70\n"
                                 : "error:0A000126:SSL routines::unexpected eof while reading:x.c:1:\n";
    print "---\nno peer certificate available\n---\nNew, (NONE), Cipher is (NONE)\n"; exit 1;
};
$end->($then) if $n > $limit;
my $ok = sub { my ( $v, $c ) = @_; print "CONNECTED(00000003)\nPeer Temp Key: X25519, 253 bits\nNew, $v, Cipher is $c\n"; exit 0 };
if ( $args =~ / -ciphersuites (\S+) / )
{
    my $c = $1;
    $c =~ /^TLS_AES_(?:256_GCM_SHA384|128_GCM_SHA256)$/ ? $ok->( 'TLSv1.3', $c ) : $end->($refuse);
}
if ( $args =~ / -tls1_2 / )
{
    my ($spec) = $args =~ / -cipher (\S+) /;
    for my $c (qw(ECDHE-RSA-AES256-GCM-SHA384 ECDHE-RSA-AES128-GCM-SHA256 AES128-SHA)) { $ok->( 'TLSv1.2', $c ) if index( ":$spec:", ":!$c:" ) < 0 }
    $end->($refuse);
}
$end->($refuse) if $args =~ / -(?:tls1|tls1_1|ssl3) /;
$ok->( 'TLSv1.3', 'TLS_AES_256_GCM_SHA384' );
SERVER
    close $fh or die $!;
    open $fh, '>', "$dir/openssl" or die $!;
    print $fh qq{#!/bin/sh\nexec "$^X" "$dir/server.pl" "$dir" "\$@"\n};
    close $fh or die $!;
    chmod 0755, "$dir/openssl";
}
$OPENSSL = "$dir/openssl";
my $conn;
my $scan = sub {
    my ( $mode, $timeout ) = @_;
    unlink "$dir/log";
    open my $fh, '>', "$dir/mode" or die $!; print $fh "$mode\n"; close $fh or die $!;
    my ( $rows, $err ) = tls_enumerate( 'www.acme.com', 443, '', 0, $timeout // 20, 0 );
    die $err if defined $err;
    open $fh, '<', "$dir/log" or die $!; $conn = () = <$fh>; close $fh;
    return $rows;
};
my $line = sub { return join '; ', map { "$_->{id} $_->{status}" . ( @{ $_->{ciphers} } ? ' ' . @{ $_->{ciphers} } : '' ) . ( length( $_->{partial} // '' ) ? " $_->{partial}" : '' ) } @{ $_[0] } };

my $full = 'tls1_3 accepted 2; tls1_2 accepted 3; tls1_1 refused; tls1 refused; ssl3 unavailable';
is( $line->( $scan->('alert 999 drop') ), $full, 'scan: a server that refuses with alerts' );
my $plain = $conn;
is( $line->( $scan->('drop 999 drop') ), $full, 'scan: a server that closes the connection instead gives the same result' );
cmp_ok( $conn, '<=', 2 * $plain + 1, "... with a control connection for each refusal at most ($plain and $conn connections)" );

my $r = $scan->('alert 4 drop');
is( $line->($r), 'tls1_3 accepted 2 failed; tls1_2 failed; tls1_1 failed; tls1 failed; ssl3 unavailable',
    'scan: the server stops answering during TLS 1.3: that list is marked, the other versions are not judged' );
is( $conn, 7, '... and the scan ends there, after two control connections' );
$r = $scan->( 'alert ' . ( 1 + @TLS13_SUITES + 1 ) . ' drop' );
is( $line->($r), 'tls1_3 accepted 2; tls1_2 accepted 1 failed; tls1_1 failed; tls1 failed; ssl3 unavailable', 'scan: ... and during TLS 1.2' );
# Three seconds for a connection: the stand-in for openssl is a Perl program, and
# on a busy host its start alone can take more than one second. A connection
# that is answered late counts as not answered, which failed this test once.
is( $line->( $scan->( 'alert ' . ( 1 + @TLS13_SUITES ) . ' stall', 3 ) ), 'tls1_3 accepted 2; tls1_2 failed; tls1_1 failed; tls1 failed; ssl3 unavailable',
    'scan: the same when the connections are not answered any more' );

#--- 3. what the page, the report and the ratings say --------------------------------------------
my $h = tls_enum_section($r);
like( $h, qr{<th>TLS 1\.1</th><td><span class="rev-unknown">not checked &ndash; connections to the server failed during the scan</span>}, 'page: a version without an answer' );
like( $h, qr/list may be incomplete: connections to the server failed/, '... and the list that ends early' );
unlike( $h, qr/not offered by the server/, '... nothing is called "not offered"' );
is( _tls_enum_status_text('blocked'), 'not checked - ruled out by the OpenSSL configuration of this host', 'page: a version that the local OpenSSL does not send' );
{
    my $src = main::tool_src();
    my ($pdf) = $src =~ /^(sub report_pdf\b.*?^\})/ms;
    like( $pdf, qr/my \$msg = _tls_enum_status_text\( \$r->\{status\} \);/, 'PDF report: the same texts' );
    my ($run) = $src =~ /^(sub _gov_run\b.*?^\})/ms;
    no warnings qw(redefine once);
    local *main::_gov_cert_facts  = sub { return ( ['RSA-3072'], ['RSA-PKCS1-SHA-256'], {} ) };
    local *main::_tls_enum_groups = sub { return ( [], 'failed' ) };
    our %FACTS;
    local *main::gov_rating = sub { %FACTS = %{ $_[0] }; return };
    eval "$run; 1" or die $@;                              ## no critic
    my ( undef, $remark ) = _gov_run( $r, [], {} );
    is( $remark, 'the groups of TLS 1.3 could not be tested: connections to the server failed during the scan; the list of the cipher suites may be incomplete; '
      . 'the list of the key exchanges of TLS 1.2 and older may be incomplete; not tested: TLS 1.1, TLS 1.0, SSLv3', 'ratings: what could not be tested is said' );
    is_deeply( $FACTS{refused}, [], '... a version without an answer is not taken for refused' );
    local *main::_tls_enum_groups = sub { return ( ['X25519'], 'failed' ) };
    ( undef, $remark ) = _gov_run( $r, [], {} );
    like( $remark, qr/^the list of the groups may be incomplete: connections to the server failed during the scan;/, '... nor a list of groups that ends early for a complete one' );
    is( $FACTS{groups_partial}, 1, '... and the ratings know it' );
}

#--- 4. the overall assessment is above the scan ------------------------------------------------------
{
    my $src = main::tool_src();
    my ($live) = $src =~ /(my \@srv = server_report_rows\(.*?emit_pdf_report_button\()/s;
    my @print = $live =~ /^\s*(print .*?);$/mg;
    is_deeply( \@print, ['print _live_assessment_html( $served ? $served->{combined} : undef ), $page, $controls'], 'live check: the assessment is printed first, then the rest of the page' );
    main::load_decls( 'sub _combined_verdict_html', 'sub _live_assessment_html' );
    is( _live_assessment_html(undef), '', '... nothing when the chain was not validated' );
    my $m = { worst => 1, label => 'VALID WITH CAUTIONS', dims => [ [ 'Trust', 2, 'trusted' ], [ 'Validity', 1, 'expires <soon>' ] ], outlook => { lead => 'Later', items => ['x'], advice => '' } };
    my $box = _live_assessment_html($m);
    like( $box, qr{<table class="kv cv-combined">.*Overall assessment.*VALID WITH CAUTIONS.*Trust: .*trusted.*Validity: .*expires &lt;soon&gt;}s, '... the verdict with its dimensions' );
    unlike( $box, qr/Outlook/, '... the outlook stays in the trust section' );
    like( _combined_verdict_html($m), qr/Outlook:.*Aggregate of the checks/s, '... whose box is unchanged' );
}
done_testing();
