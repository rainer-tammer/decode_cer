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
    _ssh_audit_db _ssh_audit_db_path _ssh_audit_rate _ssh_aead_only _ssh_curve256 _curve256_tier _ssh_classic _classic_ok _nist_key_status _ssh_rating
    _ssh_audit_verdict _ssh_audit_verdict_html _ssh_audit_badge _tier_class
    _ssh_audit_uniq _ssh_audit_parse_kexinit
    _ssh_audit_probe _ssh_audit_read _ssh_audit_read_banner _ssh_audit_v2_packet
    _ssh_audit_v2_kex _ssh_wstr _ssh_v2_wire
    _ssh_audit_issue_defs _ssh_audit_issues ssh_report_pdf _ssh_db_note ) );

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
    is( ( main::_ssh_audit_rate( 'key', ['rsa-sha2-512'] ) )[1], 'good', 'rsa-sha2-512 good' );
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
# MACs beside ciphers that protect the data themselves are never used: not rated, no note, no effect on the result
{
  my @mac  = qw(umac-64-etm@openssh.com hmac-sha1 hmac-md5 hmac-sha2-512 made-up-mac);
  my $of   = sub { return { hostkey => [], kex => [], enc => [ split ' ', $_[0] ], mac => \@mac } };
  for my $enc ( 'aes256-gcm@openssh.com', 'aes128-gcm@openssh.com chacha20-poly1305@openssh.com', 'AEAD_AES_256_GCM' )
  {
    my ( $rows, $worst, $unrated ) = main::_ssh_audit_rate( 'mac', \@mac, $of->($enc) );
    is( join( '|', map { $_->{tier} } @$rows ) . " $worst $unrated", join( '|', ('not used') x @mac ) . ' good 0', "ciphers $enc: the MACs are not used" );
    is( $rows->[1]{reason}, 'every cipher offered has its own integrity check', '... with the reason' );
    is_deeply( [ main::_ssh_audit_issues( $of->($enc) ) ], [], '... and no security note on them' );
  }
  is( ( main::_ssh_audit_rate( 'mac', ['AEAD_AES_256_GCM'], { enc => ['AEAD_AES_256_GCM'] } ) )[0][0]{tier}, 'good', 'RFC 5647: AEAD_AES_256_GCM is used as the MAC too' );
  for my $enc ( 'aes256-gcm@openssh.com aes256-ctr', 'aes256-cbc', 'none', 'aes256-gcm@openssh.com none', 'aes256-gcm@example.com', '' )
  {
    my ( $rows, $worst, $unrated ) = main::_ssh_audit_rate( 'mac', \@mac, $of->($enc) );
    is( "$rows->[1]{tier} $worst $unrated", 'weak weak 1', 'ciphers ' . ( $enc || '(none read)' ) . ': the MACs count' );
    ok( scalar( grep { $_->{id} eq 'md5' } main::_ssh_audit_issues( $of->($enc) ) ), '... and so do the notes' );
  }
  is( ( main::_ssh_audit_rate( 'mac', ['hmac-sha1'] ) )[1], 'weak', 'without the result of a probe a MAC is rated as in the table' );
}
# 256-bit curves: good with a remark to the end of 2027, legacy from 2028 on, without an update of the tool
{
  my ($db) = main::_ssh_audit_db();
  my $pq = 'does not provide protection against post-quantum attacks';
  # P-256 and Ed25519: the date is NIST's
  for my $n ( [ key => 'ssh-ed25519' ], [ key => 'sk-ssh-ed25519@openssh.com' ], [ key => 'x509v3-ecdsa-sha2-nistp256' ], [ kex => 'ecdh-sha2-nistp256' ] )
  {
    my $e = $db->{ $n->[0] }{ $n->[1] };
    is( join( ': ', main::_ssh_rating( $n->[1], $e, $_ ) ), "good: legacy after 2027 (NIST); $pq", "$n->[1], $_: good" ) for 2026, 2027;
    is( join( ': ', main::_ssh_rating( $n->[1], $e, $_ ) ), 'legacy: 256-bit curve, disallowed by NIST after 2027', "$n->[1], $_: legacy" ) for 2028, 2035;
  }
  # Curve25519: the same tier and the same year, but NIST names no date for it, and the remark does not claim one
  for my $n ( [ kex => 'curve25519-sha256' ], [ kex => 'curve25519-sha256@libssh.org' ] )
  {
    my $e = $db->{ $n->[0] }{ $n->[1] };
    is( join( ': ', main::_ssh_rating( $n->[1], $e, $_ ) ), "good: legacy after 2027, as P-256 (NIST names no date for this curve); $pq", "$n->[1], $_: good" ) for 2026, 2027;
    is( join( ': ', main::_ssh_rating( $n->[1], $e, $_ ) ), 'legacy: 256-bit curve, rated as P-256, which NIST disallows after 2027 (no NIST date for this curve)',
        "$n->[1], $_: legacy" ) for 2028, 2035;
  }
  for my $n ( [ kex => 'mlkem768x25519-sha256' ], [ kex => 'mlkem768nistp256-sha256' ], [ kex => 'sntrup761x25519-sha512@openssh.com' ], [ kex => 'ecdh-sha2-nistp384' ], [ kex => 'curve448-sha512' ], [ key => 'ssh-mldsa44-ed25519' ], [ key => 'ssh-ed448' ], [ key => 'ecdsa-sha2-nistp384' ], [ key => 'rsa-sha2-512' ] )
  {
    my $e = $db->{ $n->[0] }{ $n->[1] } or next;
    is_deeply( [ main::_ssh_rating( $n->[1], $e, $_ ) ], [ @$e{qw(tier reason)} ], "$n->[1], $_: as in the table" ) for 2027, 2028;
  }
  # ssh-audit calls every ECDSA host key legacy; here P-256 is rated like the other 256-bit curves
  for my $n (qw(ecdsa-sha2-nistp256 ecdsa-sha2-nistp256-cert-v01@openssh.com sk-ecdsa-sha2-nistp256@openssh.com sk-ecdsa-sha2-nistp256-cert-v01@openssh.com))
  {
    my $e = $db->{key}{$n};
    is( join( ': ', main::_ssh_rating( $n, $e, 2027 ) ), 'good: legacy after 2027 (NIST); 128 bits of security; needs a good random number generator', "$n, 2027: good" );
    is( join( ': ', main::_ssh_rating( $n, $e, 2028 ) ), 'legacy: 256-bit curve, disallowed by NIST after 2027', "$n, 2028: legacy" );
  }
  # the year of the clock is used when none is given
  my $now = ( gmtime time )[5] + 1900;
  is_deeply( [ main::_ssh_audit_rate( 'kex', ['curve25519-sha256'] ) ]->[0][0]{tier}, $now > 2027 ? 'legacy' : 'good', "the test rates by the year of the clock ($now)" );

  # RSA, Diffie-Hellman, P-384, P-521 and Ed448: good as in the table as long as NIST accepts
  # them, legacy from 2033 on, as the keys are in the SSH Key-tools
  for my $n ( [ key => 'rsa-sha2-512' ], [ key => 'rsa-sha2-256-cert-v01@openssh.com' ], [ key => 'x509v3-ecdsa-sha2-nistp384' ], [ key => 'ssh-ed448' ], [ key => 'x509v3-sign-rsa-sha256@ssh.com' ],
              [ kex => 'ecdh-sha2-nistp384' ], [ kex => 'ecdh-sha2-nistp521' ], [ kex => 'diffie-hellman-group16-sha512' ], [ kex => 'diffie-hellman-group-exchange-sha256' ], [ kex => 'diffie-hellman_group17-sha512' ] )
  {
    my $e = $db->{ $n->[0] }{ $n->[1] } or die "not in the table: $n->[1]";
    is( $e->{tier}, 'good', "$n->[1]: good in the table" );
    is_deeply( [ main::_ssh_rating( $n->[1], $e, $_ ) ], [ @$e{qw(tier reason)} ], "... $_: as in the table" ) for 2027, 2028, 2029, 2032;
    is( join( ': ', main::_ssh_rating( $n->[1], $e, $_ ) ), 'legacy: disallowed by NIST from 2033 on', "... $_: legacy" ) for 2033, 2040;
  }
  # quantum-safe ones, ciphers and MACs have no such date; an entry that is not good stays as it is
  for my $n ( [ kex => 'mlkem768x25519-sha256' ], [ kex => 'mlkem1024nistp384-sha384' ], [ kex => 'sntrup761x25519-sha512' ], [ kex => 'curve448-sha512' ], [ key => 'ssh-mldsa-65' ],
              [ enc => 'aes256-gcm@openssh.com' ], [ mac => 'hmac-sha2-512-etm@openssh.com' ], [ key => 'ssh-rsa' ], [ kex => 'diffie-hellman-group14-sha1' ] )
  {
    my $e = $db->{ $n->[0] }{ $n->[1] } or next;
    is_deeply( [ main::_ssh_rating( $n->[1], $e, $_ ) ], [ @$e{qw(tier reason)} ], "$n->[1], $_: as in the table" ) for 2032, 2033;
  }
  ok( !main::_ssh_classic($_), "not a classical algorithm alone: $_" ) for qw(mlkem768x25519-sha256 mlkem1024nistp384-sha384 ecdh-nistp384-kyber-768r3-sha384-d00@openquantumsafe.org
      ssh-ed25519 ecdh-sha2-nistp256 curve25519-sha256 curve448-sha512 ssh-mldsa44-ed25519 aes256-ctr hmac-sha2-256);
  # every name of the table that the rule covers is an RSA, DH, ECDH/ECDSA or Ed448 name
  my @hit = grep { main::_ssh_classic($_) } map { keys %{ $db->{$_} } } qw(key kex);
  cmp_ok( scalar @hit, '>=', 40, 'the rule covers ' . @hit . ' names of the table' );
  is_deeply( [ grep { !/rsa|diffie-hellman|nistp(?:384|521)|ECDH(?:384|521)|ed448/ } @hit ], [], '... all of them RSA, Diffie-Hellman, P-384, P-521 or Ed448' );
  is_deeply( [ grep { /mlkem|kyber|sntrup|mldsa|25519|nistp256/i } @hit ], [], '... no hybrid and no 256-bit curve among them' );
  # the advice of the notes names classical algorithms only as long as NIST accepts them
  {
    no warnings 'redefine';
    my %sol = map { my $ok = $_; local *main::_classic_ok = sub { $ok }; ( $ok => join ' ', map { $_->{sol} } main::_ssh_audit_issue_defs() ) } 1, 0;
    like( $sol{1}, qr/ecdh-sha2-nistp384 or diffie-hellman-group16-sha512.*add RSA with 3072 bits/s, 'notes before 2033: P-384, DH group 16 and RSA are named' );
    unlike( $sol{0}, qr/ecdh-sha2-nistp384|diffie-hellman-group16|RSA with 3072/, 'notes from 2033 on: they are not' );
    like( $sol{0}, qr/mlkem1024nistp384-sha384.*ML-DSA/s, '... a hybrid key exchange and ML-DSA host keys are' );
  }
}
# the overall assessment, the same for the page and the PDF report
{
  my $v = sub { my $r = main::_ssh_audit_verdict( { proto => '2', @_ } ); return "$r->{tier}: $r->{text} | " . join( ', ', map { "$_->[0] $_->[1]" . ( length $_->[2] ? " ($_->[2])" : '' ) } @{ $r->{dims} } ) };
  my @good = ( hostkey => ['ecdsa-sha2-nistp384'], kex => [qw(ecdh-sha2-nistp384 ext-info-s kex-strict-s-v00@openssh.com)], enc => ['aes256-ctr'], mac => ['hmac-sha2-512-etm@openssh.com'] );
  is( $v->(@good), 'good: All rated algorithms good | Host keys good, Key exchange good, Ciphers good, MACs good', 'verdict: good, the markers are no algorithms' );
  is( $v->( @good, mac => [qw(hmac-sha2-512-etm@openssh.com hmac-sha2-512)] ), 'legacy: Legacy algorithms present | Host keys good, Key exchange good, Ciphers good, MACs legacy (1 of 2)', 'verdict: legacy, with the number' );
  is( $v->( @good, mac => [qw(hmac-sha1 hmac-sha2-512 hmac-md5)], hostkey => [qw(rsa-sha2-512 rsa-sha2-256 ecdsa-sha2-nistp384)], rsa_bits => 2048 ), 'weak: Weak algorithms present | Host keys legacy (2 of 3), Key exchange good, Ciphers good, MACs weak (2 of 3)', 'verdict: weak, the sizes count' );
  is( $v->( @good, enc => ['aes256-gcm@openssh.com'], mac => [qw(hmac-sha1 hmac-md5)] ), 'good: All rated algorithms good | Host keys good, Key exchange good, Ciphers good, MACs not used', 'verdict: MACs that are not used do not count' );
  is( $v->( @good, enc => [qw(aes256-ctr made-up-cipher)] ), 'good: All rated algorithms good (1 algorithm not in the ratings table) | Host keys good, Key exchange good, Ciphers good (1 of 2), MACs good', 'verdict: an unrated algorithm is named' );
  # nothing to judge by must never read "good"
  is( $v->(), 'not rated: The algorithms could not be read | ', 'verdict: no algorithms read' );
  is( $v->( hostkey => [], kex => [], enc => [], mac => [] ), 'not rated: The algorithms could not be read | ', '... empty lists' );
  is( $v->( kex => ['made-up-1'], enc => [qw(made-up-2 made-up-3)] ), 'not rated: None of the algorithms is in the ratings table | Key exchange unrated, Ciphers unrated', '... none of them in the table' );
  { local $SSH_AUDIT_DB = '/nonexistent/table'; like( $v->(@good), qr/^not rated: None of the algorithms/, '... no ratings table at all' ); }
  like( $v->( @good, proto => '1.99' ), qr/^weak: Weak algorithms present \| .*, SSHv1 weak \(offered\)$/, 'verdict: SSHv1 beside SSHv2 is weak' );
  is( $v->( proto => '1', ssh1_ciphers => ['3des'] ), 'weak: Weak algorithms present | SSHv1 weak (offered)', '... and alone' );

  no warnings qw(redefine once);
  local *main::esc = sub { my $s = shift // ''; my %e = qw(& &amp; < &lt; > &gt; " &quot;); $s =~ s/([&<>"])/$e{$1}/g; return $s };
  my $h = main::_ssh_audit_verdict_html( main::_ssh_audit_verdict( { proto => '2', @good, mac => ['hmac-sha1'] } ) );
  like( $h, qr{<th>Overall assessment</th><td><div class="cv-verdict"><span class="verdict-badge verdict-weak">WEAK</span> Weak algorithms present</div><div class="cv-dims">Host keys: <span class="tier-good">good</span>.*MACs: <span class="tier-weak">weak</span> \(1 of 1\)</div>}s, 'page: the box with the badge' );
  like( main::_ssh_audit_verdict_html( main::_ssh_audit_verdict( {} ) ), qr{verdict-none">NOT RATED</span> The algorithms could not be read</div></td>}, '... without lists' );
  my ($page) = main::tool_src() =~ /^(sub ssh_audit_page\b.*?^\})/ms;
  like( $page, qr{_ssh_audit_verdict_html\(\$verdict\).*<th>Target</th>}s, 'page: it stands first, before the target' );
  my ($pdf) = main::tool_src() =~ /^(sub ssh_report_pdf\b.*?^\})/ms;
  like( $pdf, qr/my \$v\s+= _ssh_audit_verdict\(\$res\);/, 'PDF: the same assessment' );
  open my $css, '<', "$FindBin::Bin/../decode_cer.css" or die $!;
  my $c = do { local $/; <$css> };
  like( $c, qr/^\.verdict-\Q$_\E\{background:/m, "style sheet: the badge has a color for $_" ) for qw(good legacy weak);
}
# ECDSA host keys are good, as in the SSH Key-tools; for P-256 the year is added when it is shown (see above)
{
  my ($db) = main::_ssh_audit_db();
  for my $c ( [ 384, 'good', '192 bits of security; needs a good random number generator' ], [ 521, 'good', '256 bits of security; needs a good random number generator' ], [ 256, 'good', '128 bits of security; needs a good random number generator' ] )
  {
    is_deeply( [ @{ $db->{key}{"ecdsa-sha2-nistp$c->[0]$_"} }{qw(tier reason)} ], [ @$c[ 1, 2 ] ], "ecdsa-sha2-nistp$c->[0]$_: $c->[1]" ) for '', '-cert-v01@openssh.com';
  }
  # only this reason of ssh-audit is overruled: if a new table calls them weak, or names another reason, it counts
  require File::Temp;
  my ( $fh, $tmp ) = File::Temp::tempfile( UNLINK => 1 );
  print $fh "key|ecdsa-sha2-nistp384|weak|5.7|using weak random number generator could reveal the key\nkey|ecdsa-sha2-nistp521|legacy|5.7|another reason\nkex|ecdsa-sha2-nistp384|legacy||random number generator\n"; close $fh;
  local $SSH_AUDIT_DB = $tmp;
  ($db) = main::_ssh_audit_db();
  is( join( ' ', map { $_->{tier} } $db->{key}{'ecdsa-sha2-nistp384'}, $db->{key}{'ecdsa-sha2-nistp521'}, $db->{kex}{'ecdsa-sha2-nistp384'} ), 'weak legacy legacy', 'another rating of a newer table is kept' );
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
  my @kx = qw(curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256 ecdh-sha2-curve25519
              gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g== gss-nistp256-sha256-toWM5Slw5Ew8Mqkay+al2g==);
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
  skip 'PDF::API2 not installed', 11 unless eval { require PDF::API2; 1 };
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
      versions => 'SSHv2', hostkey => 'RSA 3072-bit',
      generated => 'Sat Dec 26 00:00:00 2026 UTC' } );
  ok( defined $pdf && length $pdf > 800, 'ssh_report_pdf returns PDF bytes' );
  like( substr( $pdf, 0, 5 ), qr/^%PDF-/, '... with a PDF header' );
  like( $pdf, qr/%%EOF\s*\z/, '... and a PDF trailer' );
  is( main::ssh_report_pdf( undef, {} ), undef, 'ssh_report_pdf: no result -> undef' );

  # the report has what the page has: the row "Software" and the line on the ratings table
  my @text;
  no warnings qw(redefine once);
  my $tx = \&PDF::API2::Content::text;
  local *PDF::API2::Content::text = sub { push @text, $_[1]; goto &$tx };
  my $all = sub {
    my ($r) = @_;
    @text = ();
    main::ssh_report_pdf( $r, { host => 'ssh01.example:22', banner => $r->{banner}, versions => 'SSHv2' } );
    return join "\n", @text;
  };
  my $t = $all->( { %$res, software => 'OpenSSH_8.0' } );
  like( $t, qr/^Banner\nSSH-2\.0-OpenSSH_8\.0\nSoftware\nOpenSSH_8\.0\nSSH versions$/m, 'report: the row "Software" after the banner, as on the page' );
  my $note = main::_ssh_db_note();
  like( $note, qr/\ARatings table: generated \d{4}-\d\d-\d\dT[\d:]+Z from ssh-audit \(jtesta\) - MIT, \(C\) Joe Testa; see COPYING\.md\.\z/,
        '_ssh_db_note: time and source of the table in the package' );
  ( my $flat = $t ) =~ s/\n/ /g;
  ok( index( $flat, $note ) > index( $flat, 'Security notes (' ) && index( $flat, 'Security notes (' ) > 0,
      'report: the line on the ratings table, word for word, after the security notes' );
  unlike( $all->($res), qr/^Software$/m, 'report: no row "Software" without a value' );
  {
    local $SSH_AUDIT_DB = '/nonexistent/table';
    is( main::_ssh_db_note(), '', '_ssh_db_note: empty without a table' );
    unlike( $all->($res), qr/Ratings table:/, '... and no line in the report' );
  }
  my ($page) = main::tool_src() =~ /^(sub ssh_audit_page\b.*?^\})/ms;
  like( $page, qr/my \$db_note = _ssh_db_note\(\);\s+print qq\{<p class="rev-detail ssh-db-foot">\} \. esc\(\$db_note\)\s+\. qq\{ <a href=/,
        'page: the same line, from the same function' );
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
