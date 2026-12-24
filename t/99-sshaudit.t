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

main::load_decls( map { "sub $_" } qw(
    _ssh_audit_port_ok _ssh_in_cidr _ssh_audit_ip_blocked
    _ssh_audit_db _ssh_audit_db_path _ssh_audit_rate
    _ssh_audit_uniq _ssh_audit_parse_kexinit ) );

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
is( ( main::_ssh_audit_rate( 'enc', [ 'aes256-gcm@openssh.com', 'made-up-cipher' ] ) )[1],
    'good', 'unknown algorithm defaults to good (not failed)' );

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

done_testing();
