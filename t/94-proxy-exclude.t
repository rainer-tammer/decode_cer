#
# t/94-proxy-exclude.t - prime_trust.pl --proxy-exclude / LOCAL_NETWORK routing.
#
# The primer must reach the SAME internal hosts directly that the web app does,
# so an internal CA's CRL is fetched instead of being thrown at the proxy. This
# pins: (1) the exclude parser (globs, single IPs, CIDRs, comma OR semicolon),
# (2) host matching for names and literal IPs, and (3) that _apply_proxy routes an
# excluded host DIRECT and a public host via the proxy - but only when a proxy is
# configured at all.
#
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $src_file = "$FindBin::Bin/../prime_trust.pl";
plan skip_all => "prime_trust.pl not found" unless -f $src_file;

my $src = do { open my $f, '<', $src_file or die $!; local $/; <$f> };

# Pull a sub out of the primer source. A one-line sub closes mid-line, so match
# that first; otherwise take the multi-line body up to its column-0 brace (which a
# one-line grab would overrun, swallowing the next sub).
sub grab_sub {
    my $name = shift;
    return "$1\n" if $src =~ /^(sub \Q$name\E\b[^\n]*\})[ \t]*$/m;   # one-liner
    $src =~ /^sub \Q$name\E\b.*?^\}/sm or die "sub $name not found";
    return "$&\n";
}

our ( @PX_GLOBS, @PX_NETS );
our $PX_SRC = "\0";
our $proxy  = '';

eval
      "no strict 'vars';\n"
    . join( '', map { grab_sub($_) }
        qw/_px_pack _px_looks_like_ip _px_parse _px_net_match _px_ip_in_nets
           _url_host _px_host_is_local _apply_proxy/ );
die "load primer subs: $@" if $@;

#--- 1. host extraction -------------------------------------------------------
is( _url_host('http://crl.sectigo.com/x.crl'), 'crl.sectigo.com', 'host from URL' );
is( _url_host('http://user:pw@idmca01.corp.example:8080/ca.crl'),
    'idmca01.corp.example', 'strips userinfo and port' );
is( _url_host('http://[2001:db8::1]/x.crl'), '2001:db8::1', 'IPv6 literal host' );

#--- 2. parse + match: the user's mixed list ----------------------------------
_px_parse('*.example.com,*.example.net,*.corp.example,198.51.100.0/24,172.31.0.0/16;192.168.0.0/16;10.0.0.0/8');

ok(  _px_host_is_local('idmca01.corp.example'), 'glob *.corp.example matches internal CA' );
ok(  _px_host_is_local('host.example.com'),          'glob *.example.com matches' );
ok( !_px_host_is_local('crl.sectigo.com'),          'public host does not match' );
ok(  _px_host_is_local('10.1.2.3'),                 'CIDR 10.0.0.0/8 matches literal IP' );
ok(  _px_host_is_local('192.168.5.9'),              'semicolon-separated CIDR matches' );
ok( !_px_host_is_local('8.8.8.8'),                  'public IP does not match' );

#--- 3. routing: _apply_proxy with a recording UA -----------------------------
{
    package MockUA;
    sub new { bless { calls => [] }, shift }
    sub proxy     { push @{ $_[0]{calls} }, 'proxy';     }
    sub no_proxy  { push @{ $_[0]{calls} }, 'no_proxy';  }
    sub env_proxy { push @{ $_[0]{calls} }, 'env_proxy'; }
}

# proxy configured: excluded host -> direct (no proxy call), public -> proxy.
$proxy = 'http://web.example:3128';
{
    my $ua = MockUA->new;
    is( _apply_proxy( $ua, 'http://idmca01.corp.example/ca.crl' ), 'direct',
        'internal host routed direct' );
    is_deeply( $ua->{calls}, [], 'no proxy set on the UA for an internal host' );
}
{
    my $ua = MockUA->new;
    is( _apply_proxy( $ua, 'http://crl.sectigo.com/x.crl' ), 'proxy',
        'public host routed via proxy' );
    is_deeply( $ua->{calls}, ['proxy'], 'proxy set on the UA for a public host' );
}

# no proxy configured: always env_proxy (direct), never a hard proxy.
$proxy = '';
{
    my $ua = MockUA->new;
    is( _apply_proxy( $ua, 'http://crl.sectigo.com/x.crl' ), 'env',
        'no proxy configured -> env_proxy' );
    is_deeply( $ua->{calls}, ['env_proxy'], 'env_proxy used when no proxy set' );
}

done_testing();
