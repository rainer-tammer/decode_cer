#
# t/99-sshaudit.t - SSH cipher test (server audit): port allow-list, SSRF
# address filtering, ratings-table loading, and KEXINIT parsing. The live
# network probe is not exercised here (it needs a reachable SSH server); these
# tests cover every piece of logic around it.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use Socket;
require "$FindBin::Bin/testlib.pl";

our ( $SSH_AUDIT_PORTS, $SSH_AUDIT_BLOCK_EXTRA, $SSH_AUDIT_TARGET_CIDRS, $SSH_AUDIT_DB );
# The real file keeps this as a lexical; mirror it here so the extracted subs see it.
our @SSH_AUDIT_BLOCK = qw(
    0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 240.0.0.0/4 255.255.255.255/32
    ::/128 ::1/128 fe80::/10 ff00::/8 2001:db8::/32 64:ff9b::/96 );
$SSH_AUDIT_PORTS        = '22';
$SSH_AUDIT_BLOCK_EXTRA  = '';
$SSH_AUDIT_TARGET_CIDRS = '';
$SSH_AUDIT_DB           = "$FindBin::Bin/../data/ssh_audit_db.txt";

main::load_decls( main::limit_decls() );
main::load_decls( '$NIST_TIMELINE_REF', 'sub _ssh_alg_name_ok' );
main::load_decls( main::pdf_decls() );
main::load_decls( map { "sub $_" } qw(
    _ssh_audit_port_ok _ssh_in_cidr _ssh_audit_ip_blocked
    _ssh_audit_db _ssh_audit_db_path _ssh_audit_rate
    _ssh_audit_uniq _ssh_audit_parse_kexinit
    _ssh_audit_probe _ssh_audit_read _ssh_audit_read_banner _ssh_audit_v2_packet
    _ssh_audit_v2_hostkey _ssh_wstr _ssh_v2_wire
    _ssh_audit_issue_defs _ssh_audit_issues ssh_report_pdf ) );

sub p4 { Socket::inet_pton( Socket::AF_INET(),  $_[0] ) }
sub p6 { Socket::inet_pton( Socket::AF_INET6(), $_[0] ) }

# ---- port allow-list: exact ports + N-M ranges -----------------------------
ok(  main::_ssh_audit_port_ok(22),    'port 22 allowed by "22"' );
ok( !main::_ssh_audit_port_ok(2222),  'port 2222 not allowed by "22"' );
ok( !main::_ssh_audit_port_ok(0),     'port 0 invalid' );
ok( !main::_ssh_audit_port_ok(70000), 'port 70000 invalid' );
{
    local $SSH_AUDIT_PORTS = '22,2200-2299,8022';
    ok(  main::_ssh_audit_port_ok(22),   'exact 22 in list' );
    ok(  main::_ssh_audit_port_ok(2250), '2250 in range' );
    ok(  main::_ssh_audit_port_ok(2299), '2299 range boundary' );
    ok( !main::_ssh_audit_port_ok(2300), '2300 out of range' );
    ok(  main::_ssh_audit_port_ok(8022), 'exact 8022 in list' );
}

# ---- CIDR membership -------------------------------------------------------
ok(  main::_ssh_in_cidr( p4('10.0.0.5'),   '10.0.0.0/8' ),   '10.0.0.5 in 10/8' );
ok( !main::_ssh_in_cidr( p4('11.0.0.5'),   '10.0.0.0/8' ),   '11.0.0.5 not in 10/8' );
ok(  main::_ssh_in_cidr( p4('172.16.5.1'), '172.16.0.0/12' ),'172.16 in /12' );
ok( !main::_ssh_in_cidr( p4('172.32.5.1'), '172.16.0.0/12' ),'172.32 not in /12' );
ok(  main::_ssh_in_cidr( p6('fe80::1'),    'fe80::/10' ),    'fe80::1 in fe80::/10' );

# ---- SSRF filter: RFC1918 allowed, special ranges blocked ------------------
is( main::_ssh_audit_ip_blocked( p4('10.1.2.3'),    'x' ), undef, 'RFC1918 10.x allowed' );
is( main::_ssh_audit_ip_blocked( p4('192.168.1.1'), 'x' ), undef, 'RFC1918 192.168 allowed' );
is( main::_ssh_audit_ip_blocked( p4('172.20.0.9'),  'x' ), undef, 'RFC1918 172.20 allowed' );
is( main::_ssh_audit_ip_blocked( p6('fc00::1'),     'x' ), undef, 'IPv6 ULA allowed' );
ok( main::_ssh_audit_ip_blocked( p4('127.0.0.1'),       'x' ), 'loopback blocked' );
ok( main::_ssh_audit_ip_blocked( p4('169.254.169.254'), 'x' ), 'APIPA / cloud metadata blocked' );
ok( main::_ssh_audit_ip_blocked( p4('224.0.0.1'),       'x' ), 'multicast blocked' );
ok( main::_ssh_audit_ip_blocked( p4('0.0.0.0'),         'x' ), 'this-network blocked' );
ok( main::_ssh_audit_ip_blocked( p6('::1'),             'x' ), 'IPv6 loopback blocked' );
ok( main::_ssh_audit_ip_blocked( p6('fe80::1'),         'x' ), 'IPv6 link-local blocked' );
ok( main::_ssh_audit_ip_blocked( p6('::ffff:127.0.0.1'),'x' ), 'IPv4-mapped loopback blocked' );

# ---- positive target allow-list --------------------------------------------
{
    local $SSH_AUDIT_TARGET_CIDRS = '10.20.0.0/16';
    is( main::_ssh_audit_ip_blocked( p4('10.20.5.5'), 'x' ), undef, 'inside target CIDR allowed' );
    ok( main::_ssh_audit_ip_blocked( p4('10.99.5.5'), 'x' ), 'outside target CIDR blocked' );
    ok( main::_ssh_audit_ip_blocked( p4('192.168.0.1'), 'x' ), 'RFC1918 outside target CIDR blocked' );
}

# ---- extra block list ------------------------------------------------------
{
    local $SSH_AUDIT_BLOCK_EXTRA = '10.5.0.0/16';
    ok( main::_ssh_audit_ip_blocked( p4('10.5.1.1'), 'x' ), 'extra-blocked CIDR blocked' );
    is( main::_ssh_audit_ip_blocked( p4('10.6.1.1'), 'x' ), undef, 'outside extra block allowed' );
}

# ---- ratings table + rating ------------------------------------------------
SKIP: {
    my ($db) = main::_ssh_audit_db();
    skip 'ratings table not generated (run tools/gen_ssh_audit_db.pl)', 7 unless %$db;
    is( ( main::_ssh_audit_rate( 'key', ['ssh-ed25519'] ) )[1], 'good', 'ssh-ed25519 good' );
    is( ( main::_ssh_audit_rate( 'key', ['ssh-rsa'] ) )[1],     'weak', 'ssh-rsa (SHA-1 sig) weak' );
    is( ( main::_ssh_audit_rate( 'key', ['ssh-dss'] ) )[1],     'weak', 'ssh-dss weak' );
    is( ( main::_ssh_audit_rate( 'enc', ['3des-cbc'] ) )[1],    'weak', '3des-cbc weak' );
    is( ( main::_ssh_audit_rate( 'enc', ['aes256-gcm@openssh.com'] ) )[1], 'good', 'aes256-gcm good' );
    is( ( main::_ssh_audit_rate( 'mac', ['hmac-sha1'] ) )[1],   'weak', 'hmac-sha1 weak' );
    is( ( main::_ssh_audit_rate( 'ssh1', ['protocol'] ) )[1],   'weak', 'SSHv1 protocol weak' );
}
# worst-tier roll-up and unknown-name handling
# an algorithm the table does not know is UNRATED - neutral, counted, never "good"
{
    my ( $rows, $worst, $unrated ) = main::_ssh_audit_rate( 'enc', [ 'aes256-gcm@openssh.com', 'made-up-cipher' ] );
    is( $worst, 'good', 'an unrated algorithm does not worsen the roll-up' );
    is( $unrated, 1,    '... but it is counted' );
    is( $rows->[1]{tier}, 'unrated', '... and shown as unrated, not as good' );
    is( $rows->[0]{tier}, 'good',    'a rated algorithm keeps its tier' );
}
# negotiation markers are not algorithms
{
    my ( $rows, $worst, $unrated ) = main::_ssh_audit_rate( 'kex', [ 'ext-info-s', 'kex-strict-s-v00@openssh.com' ] );
    is_deeply( [ map { $_->{tier} } @$rows ], [ 'info', 'info' ], 'ext-info / kex-strict are markers (info)' );
    is( $unrated, 0, 'markers are not counted as unrated algorithms' );
}
# RFC 4251 s6: a name is at most 64 printable US-ASCII characters, no comma, one '@' at most
ok(  main::_ssh_alg_name_ok('curve25519-sha256@libssh.org'), 'alg name: ordinary name ok' );
ok(  main::_ssh_alg_name_ok( 'a' x 64 ),                     'alg name: 64 characters ok' );
ok( !main::_ssh_alg_name_ok( 'a' x 65 ),                     'alg name: 65 characters rejected' );
ok( !main::_ssh_alg_name_ok('a@b@c'),                        'alg name: two @ rejected' );
ok( !main::_ssh_alg_name_ok("bad name"),                     'alg name: whitespace rejected' );
ok( !main::_ssh_alg_name_ok("x\x01y"),                       'alg name: control character rejected' );
{
    my ( $rows, undef, $unrated ) = main::_ssh_audit_rate( 'enc', [ 'x' x 300 ] );
    is( $rows->[0]{tier}, 'unrated', 'an over-long name is not rated' );
    like( $rows->[0]{reason}, qr/RFC 4251/, '... and says why' );
    cmp_ok( length $rows->[0]{name}, '<=', 67, '... and is shown shortened' );
}

# ---- KEXINIT parsing (the real _ssh_audit_parse_kexinit) -------------------
{
    my @nl = (
        'curve25519-sha256,diffie-hellman-group14-sha1',
        'ssh-ed25519,rsa-sha2-512,ssh-rsa',
        'chacha20-poly1305@openssh.com,3des-cbc',
        'chacha20-poly1305@openssh.com,3des-cbc',
        'hmac-sha2-256-etm@openssh.com,hmac-sha1',
        'hmac-sha2-256-etm@openssh.com,hmac-sha1',
        'none', 'none', '', '' );
    my $payload = chr(20) . ( "\x00" x 16 );
    $payload .= pack( 'N', length $_ ) . $_ for @nl;
    $payload .= chr(0) . pack( 'N', 0 );
    my $p = main::_ssh_audit_parse_kexinit($payload);
    is_deeply( $p->{kex}, [ 'curve25519-sha256', 'diffie-hellman-group14-sha1' ], 'kex list parsed' );
    is_deeply( $p->{hostkey}, [ 'ssh-ed25519', 'rsa-sha2-512', 'ssh-rsa' ], 'host-key list parsed' );
    is( scalar @{ $p->{enc} }, 2, 'cipher list merged + de-duplicated' );
    is_deeply( $p->{mac}, [ 'hmac-sha2-256-etm@openssh.com', 'hmac-sha1' ], 'MAC list parsed' );
}

# --- a peer that hangs up mid-probe must not end the request (SIGPIPE) -------
# The server sends its banner and KEXINIT and closes at once; the probe then
# writes its own banner, KEXINIT and KEX init into a closed connection. With
# the default SIGPIPE action that would kill the process with a half-written
# page.
SKIP: {
    my $have = eval { require IO::Socket::IP; require IO::Select; require Socket; require POSIX; 1 };
    skip 'IO::Socket::IP not available', 3 unless $have;
    my $srv = IO::Socket::IP->new( LocalHost => '127.0.0.1', LocalPort => 0, Listen => 2,
                                   Proto => 'tcp', ReuseAddr => 1 );
    skip 'cannot open a loopback listener here', 3 unless $srv;
    my $port = $srv->sockport;
    my $pid  = fork();
    skip 'fork not available', 3 unless defined $pid;
    if ( !$pid )
    {
        alarm 20;
        for ( 1 .. 2 )
        {
            my $c = $srv->accept or last;
            my $ws  = sub { pack( 'N', length $_[0] ) . $_[0] };
            my $kex = chr(20) . ( "\0" x 16 )
                    . $ws->('curve25519-sha256') . $ws->('ssh-ed25519')
                    . $ws->('aes256-ctr') x 2 . $ws->('hmac-sha2-256') x 2
                    . $ws->('none') x 2 . $ws->('') x 2 . chr(0) . pack( 'N', 0 );
            my $pad = 8 - ( ( length($kex) + 5 ) % 8 ); $pad += 8 if $pad < 4;
            syswrite $c, "SSH-2.0-HangsUp_1.0\r\n"
                       . pack( 'NC', length($kex) + $pad + 1, $pad ) . $kex . ( "\0" x $pad );
            close $c;                             # gone before the client writes
        }
        POSIX::_exit(0);
    }
    close $srv;
    our ( $SSH_AUDIT_CONNECT_TIMEOUT, $SSH_AUDIT_READ_TIMEOUT ) = ( 3, 3 );
    my $got_pipe = 0;
    local $SIG{PIPE} = sub { $got_pipe++ };       # would be the fatal default in the CGI
    my $r = eval { main::_ssh_audit_probe( Socket::inet_aton('127.0.0.1'), Socket::AF_INET(), $port ) };
    kill 'TERM', $pid; waitpid $pid, 0;
    ok( ref $r eq 'HASH', 'probe returns normally when the server hangs up' );
    is( $got_pipe, 0, '... without a SIGPIPE reaching the request' );
    is_deeply( $r->{kex}, ['curve25519-sha256'], '... and still reports what the server offered' );
}

# --- grouped security-issue advisories (ssh-audit-style) --------------------
{
  my $res = {
    hostkey => [qw(ssh-ed25519 rsa-sha2-512 ssh-rsa ecdsa-sha2-nistp256)],
    kex     => [qw(curve25519-sha256 ecdh-sha2-nistp256 diffie-hellman-group14-sha1
                   diffie-hellman-group1-sha1 ext-info-s)],
    enc     => [qw(chacha20-poly1305@openssh.com aes256-gcm@openssh.com aes128-ctr
                   3des-cbc aes256-cbc arcfour)],
    mac     => [qw(hmac-sha2-256-etm@openssh.com hmac-sha2-512 hmac-sha2-256 hmac-sha1 hmac-md5)],
  };
  my %by = map { $_->{id} => $_ } main::_ssh_audit_issues($res);
  is_deeply( $by{ec256}{affected}, [qw(ssh-ed25519 ecdsa-sha2-nistp256 curve25519-sha256 ecdh-sha2-nistp256)],
             'issues: 256-bit curves grouped from host-key and kex' );
  is_deeply( $by{sha1}{affected},
             [qw(ssh-rsa diffie-hellman-group14-sha1 diffie-hellman-group1-sha1 hmac-sha1)],
             'issues: SHA-1 (incl. ssh-rsa) grouped across categories' );
  is_deeply( $by{'3des'}{affected}, [qw(3des-cbc)], 'issues: 3DES' );
  is_deeply( $by{cbc}{affected},  [qw(3des-cbc aes256-cbc)], 'issues: CBC-mode ciphers' );
  is_deeply( $by{rc4}{affected},  [qw(arcfour)], 'issues: RC4/arcfour' );
  is_deeply( $by{md5}{affected},  [qw(hmac-md5)], 'issues: MD5 MAC' );
  is_deeply( $by{dhgroup1}{affected}, [qw(diffie-hellman-group1-sha1)], 'issues: weak DH group1' );
  # encrypt-and-MAC: every non-ETM hmac/umac, and ONLY those
  is_deeply( $by{eam}{affected}, [qw(hmac-sha2-512 hmac-sha2-256 hmac-sha1 hmac-md5)],
             'issues: encrypt-and-MAC lists non-ETM MACs only (ETM excluded)' );
  is( $by{ec256}{sev}, 'warn', 'issues: 256-bit curves are advisory (warn)' );
  is( $by{sha1}{sev},  'weak', 'issues: SHA-1 is weak' );
  ok( @{ $by{sha1}{refs} } >= 1 && $by{sha1}{refs}[0][1] =~ m{^https://},
      'issues: each note carries a reference URL' );
}
# a clean, modern offer raises no advisories
{
  my $res = {
    hostkey => [qw(ecdsa-sha2-nistp384 ecdsa-sha2-nistp521 rsa-sha2-512)],
    kex     => [qw(mlkem768x25519-sha256 sntrup761x25519-sha512@openssh.com ecdh-sha2-nistp384 ecdh-sha2-nistp521
                   diffie-hellman-group16-sha512)],
    enc     => [qw(chacha20-poly1305@openssh.com aes256-gcm@openssh.com)],
    mac     => [qw(hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com)],
  };
  is_deeply( [ main::_ssh_audit_issues($res) ], [], 'issues: a modern offer raises no advisories (P-384, P-521 and the hybrids with X25519 are no 256-bit curves)' );
}
# the note on 256-bit curves: every spelling of such a host key and key exchange
{
  my @hk = qw(ssh-ed25519 ssh-ed25519-cert-v01@openssh.com sk-ssh-ed25519@openssh.com sk-ssh-ed25519-cert-v01@openssh.com
              ecdsa-sha2-nistp256 ecdsa-sha2-nistp256-cert-v01@openssh.com sk-ecdsa-sha2-nistp256@openssh.com
              webauthn-sk-ecdsa-sha2-nistp256@openssh.com x509v3-ecdsa-sha2-nistp256);
  my @kx = qw(curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-curve25519);
  my ($n) = grep { $_->{id} eq 'ec256' } main::_ssh_audit_issues( { hostkey => \@hk, kex => \@kx } );
  is_deeply( $n->{affected}, [ @hk, @kx ], 'issues: every 256-bit host key and key exchange is named' );
  # an advice must not name what another note warns of
  for my $i ( main::_ssh_audit_issue_defs() )
  {
    my @bad = grep { !/^(?:mlkem|sntrup)/ } $i->{sol} =~ /([\w.-]*(?:25519|nistp256)[\w.-]*)/g;
    is( "@bad", '', "issues: the advice of '$i->{id}' does not recommend a 256-bit curve" );
  }
}

# --- PDF report of a scan ---------------------------------------------------
SKIP: {
  skip 'PDF::API2 not installed', 4 unless eval { require PDF::API2; 1 };
  our ( $HAVE_PDF, $VERSION );
  local $HAVE_PDF = 1; local $VERSION = '1.4.8';
  my $res = {
    proto => '2', banner => 'SSH-2.0-OpenSSH_8.0',
    hostkey => [qw(ssh-rsa ssh-ed25519)],
    kex     => [qw(curve25519-sha256 diffie-hellman-group1-sha1)],
    enc     => [qw(aes256-gcm@openssh.com 3des-cbc)],
    mac     => [qw(hmac-sha2-256-etm@openssh.com hmac-sha1)],
  };
  my $pdf = main::ssh_report_pdf( $res, { host => 'ssh01.example:22', banner => $res->{banner},
      versions => 'SSHv2', hostkey => 'RSA 3072-bit', worst => 'weak', unrated => 0,
      generated => 'Sat Dec 26 00:00:00 2026 UTC' } );
  ok( defined $pdf && length $pdf > 800, 'ssh_report_pdf returns PDF bytes' );
  like( substr( $pdf, 0, 5 ), qr/^%PDF-/, '... with a PDF header' );
  like( $pdf, qr/%%EOF\s*\z/, '... and a PDF trailer' );
  is( main::ssh_report_pdf( undef, {} ), undef, 'ssh_report_pdf: no result -> undef' );
}

#--- the ratings table is re-read when the file changes (mod_perl) ---------------
{
    require File::Temp;
    my $td = File::Temp::tempdir( CLEANUP => 1 );
    my $f  = "$td/ssh_audit_db.txt";
    my $wr = sub {
        my ( $gen, $tier, $mtime ) = @_;
        open my $w, '>', $f or die $!;
        print $w "# generated: $gen\nenc|aes128-ctr|$tier||\n";
        close $w;
        utime $mtime, $mtime, $f;
    };
    local $SSH_AUDIT_DB = $f;
    $wr->( '2026-12-01T00:00:00Z', 'good', time - 1000 );
    my ( $db, $meta ) = main::_ssh_audit_db();
    is( $db->{enc}{'aes128-ctr'}{tier}, 'good',                 'table loaded from the configured path' );
    is( $meta->{generated},             '2026-12-01T00:00:00Z', 'generated header read' );
    ok( !exists $db->{kex}, 'the previously cached table was dropped, not merged' );
    $wr->( '2026-12-08T00:00:00Z', 'weak', time - 10 );
    ( $db, $meta ) = main::_ssh_audit_db();
    is( $db->{enc}{'aes128-ctr'}{tier}, 'weak',                 'a refreshed table is picked up without a restart' );
    is( $meta->{generated},             '2026-12-08T00:00:00Z', 'and so is its generated header' );
}

done_testing();
