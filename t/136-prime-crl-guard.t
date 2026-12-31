#!/usr/bin/env perl
#
# t/136-prime-crl-guard.t - prime_trust.pl takes nothing on trust from the
# directories of the web user.
#
# The primer runs as root; the CA cache, the CRL cache and the CRL manifest
# belong to the web user. Three rules follow, and each is checked here:
#
#   1. Only a regular file is read there (_open_regular): no link is followed
#      and a named pipe does not hold up the job.
#   2. A CRL index is a Storable file, and reading one runs code of the class
#      it names. Root does not read it: _crl_idx_fresh leaves that to a child
#      process that has given up root. (Not root: the file is read directly.)
#   3. A CRL address from the cache or the manifest comes from an upload in the
#      end. It passes the address guard (_crl_url_refused) before it is
#      fetched, and so does every redirect. An address of PRIME_CRL_URLS is the
#      administrator's own and is fetched as it is.
#
# What the guard refuses:
#   - always: a loopback, link-local or reserved address, a user name in the
#     address, anything that is not http or https;
#   - an internal (private) address only when a list of internal destinations
#     is set (LOCAL_NETWORK or --proxy-exclude) and neither covers the host nor
#     the address comes from a certificate of a trusted CA. With no list
#     nothing internal is refused: an installation with thousands of internal
#     networks is not asked to list them.
#   - an address in PRIVATE_NETWORK under the same conditions, list or no list.
#
# With a proxy: an internal host the proxy does not deliver is asked once
# directly, so a site with a proxy does not have to list its networks either.
# The exclude list comes first: a host in it is asked directly, and through the
# proxy only when it cannot be reached.
#
# The web tool's side: it writes every CRL address of a checked certificate
# into the manifest, and adds "trusted-ca" when the certificate leads to a CA
# of a trust store (the customer store or a public one). An internal CA in the
# customer store is the case this is for: its CRL is fetched and the validity
# of its certificates can be checked.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use POSIX ();
require "$FindBin::Bin/testlib.pl";

my $src_file = "$FindBin::Bin/../prime_trust.pl";
plan skip_all => 'prime_trust.pl not found' unless -f $src_file;
my $src = do { open my $f, '<', $src_file or die $!; local $/; <$f> };

sub grab_sub
{
    my $name = shift;
    return "$1\n" if $src =~ /^(sub \Q$name\E\b[^\n]*\})[ \t]*$/m;   # one-liner
    $src =~ /^sub \Q$name\E\b.*?^\}/sm or die "sub $name not found";
    return "$&\n";
}

our ( @PX_GLOBS, @PX_NETS, @PN_NETS, %CRL_URL_SRC, %CRL_URL_TRUSTED, %CRLCFG );
our ( $PX_SRC, $PN_SRC ) = ( "\0", "\0" );
our ( $proxy, $timeout, $VERSION, $dir, $OPENSSL ) = ( '', 5, 'test', '', '' );

eval "no strict 'vars';\n"
   . join( '', map { grab_sub($_) }
       qw/_px_pack _px_looks_like_ip _px_parse _px_net_match _px_ip_in_nets _url_host _px_host_is_local
          _apply_proxy _open_regular _pn_in _crl_addr_kind _crl_host_ips _crl_url_refused _crl_get_once _crl_body _conn_failed _crl_other_route _crl_fetch_der
          _other_groups _crl_idx_read_fresh _crl_idx_fresh _crl_harvest_urls/ );
die "load primer subs: $@" if $@;
{ no warnings 'redefine'; *main::_ossl_stdin = sub { return (undef) }; }     # no certificate is parsed here

# one rule for "no answer of a server", in both programs
{
    my $body = sub { my ($f) = @_; open my $h, '<', "$FindBin::Bin/../$f" or die "$f: $!"; local $/; my $t = <$h>;
                     my ($c) = $t =~ /\nsub _conn_failed\n\{\n(.*?)\n\}\n/s; $c //= "none in $f"; $c =~ s/^\s+//mg; $c };
    is( $body->('prime_trust.pl'), $body->('decode_cer.mpl'), '_conn_failed() is the same in prime_trust.pl and decode_cer.mpl' );
}

my $td = File::Temp::tempdir( CLEANUP => 1 );
sub put { my ( $f, $c ) = @_; open my $h, '>', $f or die "$f: $!"; binmode $h; print $h $c; close $h; return $f }

#--- 1. regular files only ---------------------------------------------------------------------
{
    put( "$td/plain.pem", "content\n" );
    my $fh = _open_regular("$td/plain.pem");
    ok( $fh, 'a regular file is opened' );
    is( $fh ? scalar <$fh> : undef, "content\n", '... and read' );
    close $fh if $fh;

    symlink "$td/plain.pem", "$td/link.pem" or die "symlink: $!";
    is( _open_regular("$td/link.pem"), undef, 'a link to a regular file is not followed' );
    symlink '/etc/passwd', "$td/far.pem" or die "symlink: $!";
    is( _open_regular("$td/far.pem"), undef, 'nor is a link that leads out of the directory' );

    is( _open_regular($td),              undef, 'a directory: no handle' );
    is( _open_regular("$td/missing"),    undef, 'a missing file: no handle' );
    is( _open_regular(''),               undef, 'an empty name: no handle' );
    is( _open_regular(undef),            undef, 'no name: no handle' );

  SKIP: {
        skip 'no named pipes here', 2 unless eval { POSIX::mkfifo( "$td/pipe.pem", 0600 ) };
        my ( $got, $done ) = ( 'x', 0 );
        my $t0 = time;
        eval {
            local $SIG{ALRM} = sub { die "blocked\n" };
            alarm 10;
            $got = _open_regular("$td/pipe.pem");
            alarm 0;
            $done = 1;
        };
        alarm 0;
        ok( $done, 'a named pipe does not make the open wait' ) or diag("after @{[ time - $t0 ]} s: $@");
        is( $got, undef, '... and gives no handle' );
    }
}
{
    # the rule does not rest on O_NOFOLLOW / O_NONBLOCK alone (a system or a Perl without them):
    # the name is judged with lstat first, and the opened file must be that very file
    my $body = grab_sub('_open_regular');
    like( $body, qr/my \@l = lstat \$path;\s+return undef unless \@l && -f _;/, '_open_regular looks at the name with lstat before it opens' );
    like( $body, qr/-f _ && \$st\[0\] == \$l\[0\] && \$st\[1\] == \$l\[1\]/, '... and compares device and inode of what it opened' );
    no warnings 'redefine';
    local *Fcntl::O_NOFOLLOW = sub { die "not here\n" };
    local *Fcntl::O_NONBLOCK = sub { die "not here\n" };
    is( _open_regular("$td/link.pem"), undef, 'without O_NOFOLLOW: a link is still not followed' );
    is( _open_regular("$td/pipe.pem"), undef, 'without O_NONBLOCK: a named pipe is still not opened' ) if -p "$td/pipe.pem";
    my $fh = _open_regular("$td/plain.pem");
    ok( $fh, '... and a regular file is still read' );
    close $fh if $fh;
}
like( $src, qr/sub write_file\b[\s\S]{0,2500}?_open_regular\(\$path\)/, 'write_file reads the old content through _open_regular' );
like( $src, qr/sub _crl_build_cafile\b[\s\S]{0,2500}?_open_regular\(/, '_crl_build_cafile reads the cache through it' );
unlike( $src, qr/^[^#\n]*\bopen\s*\(?\s*my \$\w+\s*,\s*'<'\s*,\s*"\$dir\//m, 'no plain open of a file in the CA cache is left' );

#--- 2. root does not read a CRL index -----------------------------------------------------------
{
    require Storable;
    my $now = time;
    Storable::nstore( { v => 1, exp => $now + 3600, nu => $now + 7200, list => {}, fmt => 'hex' }, "$td/fresh.idx" );
    Storable::nstore( { v => 1, exp => $now - 10,   nu => $now - 5,    list => {}, fmt => 'hex' }, "$td/stale.idx" );
    Storable::nstore( { exp => $now + 3600, list => {} }, "$td/nov.idx" );
    Storable::nstore( [ 1, 2, 3 ], "$td/array.idx" );
    put( "$td/junk.idx", "this is no Storable file\n" );
    symlink "$td/fresh.idx", "$td/link.idx" or die "symlink: $!";
    # the test user must be able to read as the child does (root drops to the owner of the file)
    chmod 0755, $td; chmod 0644, glob("$td/*.idx");

    # As root the index is read by a child that gives up root first. Where that is not possible
    # (a container without CAP_SETUID / CAP_SETGID, a user namespace that forbids setgroups),
    # nothing is read and every index counts as not fresh: the CRL is fetched again.
    # the group check behind it: AIX writes the group of 'nobody' as 4294967294 and as -2
    is( _other_groups( 4294967294, '-2 4294967294 -2' ), 0, 'group list: -2 and 4294967294 are the same group' );
    is( _other_groups( -2, '4294967294 -2' ),            0, '... whichever way it is asked' );
    is( _other_groups( 65534, '65534 65534' ),           0, 'group list: only the group asked for' );
    is( _other_groups( 4294967294, '-2 4294967294 0' ),  1, 'group list: the group of root is left: counted' );
    is( _other_groups( 65534, '65534 65534 10 0' ),      2, 'group list: two others are left: both counted' );
    my $can_drop = 1;
    if ( $> == 0 )
    {
        my @nb = getpwnam('nobody');
        my ( $u, $g ) = @nb ? @nb[ 2, 3 ] : ( 65534, 65534 );
        my $pid = fork();
        if ( defined $pid && !$pid )
        {
            my $ok = eval { $) = "$g $g"; POSIX::setgid($g); POSIX::setuid($u);
                            my $extra = _other_groups( $g, "$( $)" );
                            ( $> != 0 && $< != 0 && !POSIX::setuid(0) && !$extra ) ? 1 : 0 };
            POSIX::_exit( $ok ? 0 : 3 );
        }
        waitpid $pid, 0 if $pid;
        $can_drop = ( defined $pid && $? == 0 ) ? 1 : 0;
        diag('root cannot be given up in this environment: the index is not read, and that is what is checked') unless $can_drop;
    }
    is( _crl_idx_fresh("$td/fresh.idx"), $can_drop ? 1 : 0,
        $can_drop ? 'an index inside its lifetime: fresh' : 'root cannot be given up here: an index is not read and counts as not fresh' );
    is( _crl_idx_fresh("$td/stale.idx"), 0, 'an index past it: not fresh' );
    is( _crl_idx_fresh("$td/nov.idx"),   0, 'an index without the version field: not fresh' );
    is( _crl_idx_fresh("$td/array.idx"), 0, 'a Storable file that is no index: not fresh' );
    is( _crl_idx_fresh("$td/junk.idx"),  0, 'a file that is no Storable file: not fresh' );
    is( _crl_idx_fresh("$td/link.idx"),  0, 'a link to a fresh index: not fresh (not followed)' );
    is( _crl_idx_fresh("$td/missing.idx"), 0, 'no file: not fresh' );

    my $body = grab_sub('_crl_idx_fresh');
    like( $body, qr/return _crl_idx_read_fresh\(\$idxf\) if \$> != 0;/, 'not root: the index is read directly' );
    like( $body, qr/fork\(\)[\s\S]+?POSIX::setgid\(\$gid\);\s+POSIX::setuid\(\$uid\);[\s\S]+?POSIX::_exit\(3\) unless \$ok;[\s\S]+?_crl_idx_read_fresh\(\$idxf\)/,
          'root: a child gives up group and user, and only then reads' );
    like( $body, qr/my \$extra = _other_groups\( \$gid, "\$\( \$\)" \);\s+\( \$> != 0 && \$< != 0 && !POSIX::setuid\(0\) && !\$extra \)/,
          '... after checking that root cannot be had back and that no other group is left' );
    unlike( $body, qr/Storable/, 'the parent part holds no Storable call' );
    my ($pc) = $src =~ /^(sub prime_crls\b.*?^\})/sm;
    like( $pc, qr/!\$force_crl && _crl_idx_fresh\(\$idxf\)/, 'prime_crls asks _crl_idx_fresh' );
    unlike( $pc, qr/Storable::(?:retrieve|fd_retrieve)/, '... and reads no index itself' );
    is( scalar( () = $src =~ /^[^#\n]*Storable::(?:retrieve|fd_retrieve)\b/mg ), 1, 'one place in the primer reads a Storable file' );
    like( grab_sub('_crl_idx_read_fresh'), qr/_open_regular\(\$idxf\)[\s\S]+?Storable::fd_retrieve\(\$fh\)/, '... through _open_regular' );

  SKIP: {
        skip 'not root: the child path is not taken', 3 if $> != 0;
        skip 'root cannot be given up in this environment', 3 unless $can_drop;
        # a class whose objects leave a mark when they are freed: thawing the planted index runs that code
        my $mark = "$td/mark";
        { package Planted; sub DESTROY { my $s = shift; if ( open my $m, '>', $s->{mark} ) { print $m "uid=$>\n"; close $m } } }
        {
            my $obj = bless { mark => $mark }, 'Planted';
            Storable::nstore( { v => 1, exp => $now + 3600, list => {}, fmt => 'hex', x => $obj }, "$td/planted.idx" );
            $obj->{mark} = "$td/none";          # the copy in this process leaves no mark
        }
        unlink $mark;
        my @nb = getpwnam('nobody');
        skip 'no user nobody', 3 unless @nb;
        chown $nb[2], $nb[3], $td, "$td/planted.idx";
        is( _crl_idx_fresh("$td/planted.idx"), 1, 'root: a planted index is judged by the child' );
        ok( -f $mark, 'its code ran' ) or skip 'no mark', 1;
        my $who = do { open my $m, '<', $mark or die $!; local $/; <$m> };
        like( $who, qr/\Auid=$nb[2]\n\z/, '... as the owner of the file, not as root' );
    }
}

#--- 3. the address guard --------------------------------------------------------------------------
{
    my %kind = (
        '127.0.0.1' => 'never', '127.9.9.9' => 'never', '0.0.0.0' => 'never', '169.254.169.254' => 'never',
        '224.0.0.1' => 'never', '255.255.255.255' => 'never', '192.0.0.8' => 'never', '198.18.0.1' => 'never',
        '::1' => 'never', '::' => 'never', 'fe80::1' => 'never', 'ff02::1' => 'never', '::ffff:127.0.0.1' => 'never',
        '2002:7f00:1::' => 'never', '64:ff9b::7f00:1' => 'never', 'not-an-address' => 'never', '' => 'never',
        '10.1.2.3' => 'private', '172.16.0.1' => 'private', '172.31.255.254' => 'private', '192.168.1.1' => 'private',
        '100.64.0.1' => 'private', 'fd00::1' => 'private', '::ffff:10.0.0.1' => 'private',
        '8.8.8.8' => 'public', '172.32.0.1' => 'public', '198.51.100.7' => 'public', '2001:db8::1' => 'public',
    );
    is( _crl_addr_kind($_), $kind{$_}, "address class of '$_': $kind{$_}" ) for sort keys %kind;
    is( _crl_addr_kind(undef), 'never', 'no address: never' );

    $CRLCFG{PRIVATE_NETWORK} = '198.51.100.0/24; 2001:db8:100::/48';
    is( _crl_addr_kind('198.51.100.7'),   'listed',  'PRIVATE_NETWORK: an address in it has a class of its own' );
    is( _crl_addr_kind('2001:db8:100::9'), 'listed', '... IPv6 too' );
    is( _crl_addr_kind('198.51.101.7'),   'public',  '... one outside stays public' );
    is( _crl_addr_kind('127.0.0.1'),      'never',   '... and it cannot turn loopback into anything else' );
    $CRLCFG{PRIVATE_NETWORK} = '';
    is( _crl_addr_kind('198.51.100.7'), 'public', 'PRIVATE_NETWORK empty again: public' );

    _px_parse('');
    my %why = (
        'ftp://crl.acme.com/a.crl'               => qr/\Anot an http or https address\z/,
        'file:///etc/passwd'                     => qr/\Anot an http or https address\z/,
        'http://user@10.1.2.3/a.crl'             => qr/\Aaddress with a user name\z/,
        'http://user:pw@crl.acme.com/a.crl'      => qr/\Aaddress with a user name\z/,
        'http://127.0.0.1:8080/a.crl'            => qr/\Atarget address not allowed: 127\.0\.0\.1\z/,
        'http://[::1]/a.crl'                     => qr/\Atarget address not allowed: ::1\z/,
        'http://169.254.169.254/latest/meta'     => qr/\Atarget address not allowed: 169\.254\.169\.254\z/,
        'http://10.1.2.3/a.crl'                  => qr/\A\z/,
        'https://192.168.7.7/a.crl'              => qr/\A\z/,
        'http://172.20.1.1/a.crl'                => qr/\A\z/,
        'http://100.64.9.9/a.crl'                => qr/\A\z/,
        'http://[fd00::10]/a.crl'                => qr/\A\z/,
        'http://8.8.8.8/a.crl'                   => qr/\A\z/,
        'http://[2001:db8::1]/a.crl'             => qr/\A\z/,
    );
    for my $u ( sort keys %why )
    {
        my ( $r, $ips ) = _crl_url_refused($u);
        like( $r, $why{$u}, "guard, no LOCAL_NETWORK: $u" . ( length $r ? ' is refused' : ' passes' ) );
        is( ref $ips, 'ARRAY', '... with the list of judged addresses' );
    }
    like( ( _crl_url_refused(undef) )[0], qr/not an http/, 'guard: no address at all is refused' );

    {
        # no list, PRIVATE_NETWORK set: its ranges are limited, everything else internal is not
        local $CRLCFG{PRIVATE_NETWORK} = '198.51.100.0/24';
        like( ( _crl_url_refused('http://198.51.100.7/a.crl') )[0], qr/\Ainternal address 198\.51\.100\.7: LOCAL_NETWORK does not cover it/, 'no list, PRIVATE_NETWORK set: an address in it is limited' );
        is( ( _crl_url_refused( 'http://198.51.100.7/a.crl', 1 ) )[0], '', '... not for a certificate of a trusted CA' );
        is( ( _crl_url_refused('http://10.1.2.3/a.crl') )[0], '', '... and a private address outside it passes' );
    }

    # a list is set: internal addresses are limited to what it covers ...
    _px_parse('10.0.0.0/8, *.corp.acme.com');
    my $REF = qr/\Ainternal address 192\.168\.7\.7: LOCAL_NETWORK does not cover it and no certificate of a trusted CA names this address\z/;
    is( ( _crl_url_refused('http://10.1.2.3/a.crl') )[0], '', 'LOCAL_NETWORK covers 10.0.0.0/8: the internal host passes' );
    like( ( _crl_url_refused('https://192.168.7.7/a.crl') )[0], $REF, '... another private range does not, and the reason says what is missing' );
    like( ( _crl_url_refused( 'https://192.168.7.7/a.crl', 0 ) )[0], $REF, '... the same with the mark given as false' );
    is( ( _crl_url_refused('http://8.8.8.8/a.crl') )[0], '', '... a public address passes as before' );
    # ... and to addresses from a certificate of a trusted CA
    is( ( _crl_url_refused( 'https://192.168.7.7/a.crl', 1 ) )[0], '', 'the same address marked trusted-ca: passes without being listed' );
    is( ( _crl_url_refused( 'http://[fd00::10]/a.crl', 1 ) )[0], '', '... an IPv6 unique local address too' );
    like( ( _crl_url_refused( 'http://127.0.0.1/a.crl', 1 ) )[0], qr/target address not allowed: 127\.0\.0\.1/, 'the mark does not open loopback' );
    like( ( _crl_url_refused( 'http://169.254.169.254/x', 1 ) )[0], qr/target address not allowed/, '... nor link-local' );
    like( ( _crl_url_refused( 'http://user@192.168.7.7/a.crl', 1 ) )[0], qr/address with a user name/, '... nor a user name in the address' );
    {
        local $CRLCFG{PRIVATE_NETWORK} = '198.51.100.0/24';
        like( ( _crl_url_refused('http://198.51.100.7/a.crl') )[0], qr/\Ainternal address 198\.51\.100\.7: LOCAL_NETWORK does not cover it/,
              'a list and PRIVATE_NETWORK: an address in PRIVATE_NETWORK is internal and limited' );
        is( ( _crl_url_refused( 'http://198.51.100.7/a.crl', 1 ) )[0], '', '... unless it is marked trusted-ca' );
    }
    $CRLCFG{PRIVATE_NETWORK} = ''; _pn_in('8.8.8.8');
    # a list that holds names only limits as well
    _px_parse('*.corp.acme.com');
    like( ( _crl_url_refused('http://10.1.2.3/a.crl') )[0], qr/LOCAL_NETWORK does not cover it/, 'a list of names only: an internal address outside it is limited' );
    _px_parse('10.0.0.0/8, *.corp.acme.com');
    like( ( _crl_url_refused('http://127.0.0.1/a.crl') )[0], qr/not allowed/, '... and loopback never does' );
    _px_parse('127.0.0.0/8');
    like( ( _crl_url_refused('http://127.0.0.1/a.crl') )[0], qr/not allowed/, 'loopback listed in LOCAL_NETWORK: still refused' );
    _px_parse('');
}

#--- 4. where an address comes from, and what the fetch does with it ---------------------------------
{
    put( "$td/manifest", "http://127.0.0.1:1/m.crl\nhttp://crl.acme.com/both.crl\nnot a url\nhttp://crl.acme.com/man.crl\n" );
    symlink "$td/manifest", "$td/manifest.link" or die "symlink: $!";
    %CRLCFG = ( PRIME_CRL_URLS => 'http://crl.acme.com/static.crl, http://crl.acme.com/both.crl',
                CRL_URL_MANIFEST => "$td/manifest", PRIVATE_NETWORK => '' );
    my @u = _crl_harvest_urls();
    is_deeply( \@u, [ map { "http://$_" } qw(crl.acme.com/static.crl crl.acme.com/both.crl 127.0.0.1:1/m.crl crl.acme.com/man.crl) ],
               'harvest: the static list first, then the manifest, each address once' );
    is( $CRL_URL_SRC{'http://crl.acme.com/static.crl'}, 'static',   'origin of a listed address: static' );
    is( $CRL_URL_SRC{'http://crl.acme.com/both.crl'},   'static',   'an address that is in both keeps static' );
    is( $CRL_URL_SRC{'http://127.0.0.1:1/m.crl'},       'manifest', 'origin of a manifest line: manifest' );
    $CRLCFG{CRL_URL_MANIFEST} = "$td/manifest.link";
    is_deeply( [ _crl_harvest_urls() ], [ map { "http://$_" } qw(crl.acme.com/static.crl crl.acme.com/both.crl) ],
               'a manifest that is a link is not read' );
    # the mark
    put( "$td/manifest2", join( "\n", 'http://10.9.9.9/int.crl trusted-ca', 'http://10.8.8.8/plain.crl', 'http://crl.acme.com/static.crl trusted-ca',
                                'http://10.7.7.7/x.crl  trusted-ca', 'http://10.6.6.6/y.crl trusted-ca extra', 'http://10.5.5.5/z.crl TRUSTED-CA',
                                "http://10.4.4.4/q.crl\ttrusted-ca", 'trusted-ca', ' trusted-ca http://10.3.3.3/r.crl', 'http://10.8.8.8/plain.crl trusted-ca',
                                "http://10.2.2.2/b\x{e4}d.crl trusted-ca", "http://10.1.1.1/cr.crl trusted-ca\r" ) . "\n" );
    $CRLCFG{CRL_URL_MANIFEST} = "$td/manifest2";
    my @m = _crl_harvest_urls();
    is_deeply( \@m, [ map { "http://$_" } qw(crl.acme.com/static.crl crl.acme.com/both.crl 10.9.9.9/int.crl 10.8.8.8/plain.crl 10.5.5.5/z.crl 10.1.1.1/cr.crl) ],
               'manifest with marks: an entry is an address, or an address, one blank and trusted-ca; other lines are no entries' );
    ok( $CRL_URL_TRUSTED{'http://10.9.9.9/int.crl'},  'a marked address is recorded as coming from a certificate of a trusted CA' );
    ok( $CRL_URL_TRUSTED{'http://10.8.8.8/plain.crl'}, 'an address that is listed plain and marked counts as marked' );
    ok( $CRL_URL_TRUSTED{'http://10.5.5.5/z.crl'},     'the mark is read in any case of letters' );
    ok( $CRL_URL_TRUSTED{'http://10.1.1.1/cr.crl'},    'a line ending of another system does not hide it' );
    is( $CRL_URL_SRC{'http://crl.acme.com/static.crl'}, 'static', 'an address of the static list stays static (it is not guarded anyway)' );
    is( join( ' ', sort grep { /10\.[234679]\./ } keys %CRL_URL_TRUSTED ), 'http://10.9.9.9/int.crl', 'no malformed line set a mark' );
    put( "$td/manifest3", "http://10.9.9.9/int.crl\n" );
    $CRLCFG{CRL_URL_MANIFEST} = "$td/manifest3";
    _crl_harvest_urls();
    ok( !$CRL_URL_TRUSTED{'http://10.9.9.9/int.crl'}, 'the marks are read anew on each run: an address that lost its mark is not trusted' );
    like( grab_sub('_crl_harvest_urls'), qr/_open_regular\("\$dir\/\$e"\)[\s\S]+?length \$pem <= 32_768[\s\S]+?_ossl_stdin\( \$pem,/,
          'a cache certificate is read as a regular file of limited size and handed to openssl on stdin' );
}

SKIP: {
    skip 'LWP::UserAgent not installed', 21 unless eval { require LWP::UserAgent; require IO::Socket::INET; 1 };
    local @ENV{qw(http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY)};
    delete @ENV{qw(http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY)};
    # a small web server on loopback: /crl answers a body, /hop redirects to /crl, /loop to itself;
    # every request is noted in a file
    my $srv = IO::Socket::INET->new( LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 5, ReuseAddr => 1 )
        or skip "no listening socket: $!", 21;
    my $port = $srv->sockport;
    my $log  = "$td/requests";
    put( $log, '' );
    my $pid = fork();
    skip 'fork failed', 21 unless defined $pid;
    if ( !$pid )
    {
        $SIG{ALRM} = sub { POSIX::_exit(0) };
        alarm 60;
        while ( my $c = $srv->accept )
        {
            my $req = <$c> // '';
            while ( defined( my $l = <$c> ) ) { last if $l =~ /^\r?\n$/ }
            my ($path) = $req =~ m{^GET (\S+)};
            $path //= '';
            if ( open my $h, '>>', $log ) { print $h "$path\n"; close $h }
            if    ( $path eq '/crl' )  { print $c "HTTP/1.0 200 OK\r\nContent-Type: application/pkix-crl\r\n\r\n0CRLBYTES" }
            elsif ( $path eq '/hop' )  { print $c "HTTP/1.0 302 Found\r\nLocation: http://127.0.0.1:$port/crl\r\n\r\n" }
            elsif ( $path eq '/loop' ) { print $c "HTTP/1.0 302 Found\r\nLocation: /loop\r\n\r\n" }
            elsif ( $path eq '/away' ) { print $c "HTTP/1.0 302 Found\r\nLocation: http://localhost:$port/crl\r\n\r\n" }
            else                       { print $c "HTTP/1.0 404 Not Found\r\n\r\n" }
            close $c;
        }
        POSIX::_exit(0);
    }
    close $srv;
    my $seen = sub { open my $h, '<', $log or return ''; local $/; my $t = <$h>; put( $log, '' ); return $t // '' };
    my $base = "http://127.0.0.1:$port";

    %CRL_URL_SRC = ( "$base/crl" => 'manifest', "$base/hop" => 'cache' );
    my ( $b, $why ) = _crl_fetch_der("$base/crl");
    is( $b, undef, 'an address of the manifest that points to loopback: nothing is returned' );
    like( $why, qr/\Arefused: target address not allowed: 127\.0\.0\.1\z/, '... with the reason' );
    ( $b, $why ) = _crl_fetch_der("$base/hop");
    like( $why // '', qr/\Arefused: /, 'the same for an address from a cached certificate' );
    ( $b, $why ) = _crl_fetch_der("$base/unknown-origin");
    like( $why // '', qr/\Arefused: /, 'an address without a recorded origin is guarded as well' );
    is( $seen->(), '', 'none of the three reached the server' );

    %CRL_URL_SRC = ( "$base/crl" => 'static', "$base/hop" => 'static' );
    ( $b, $why ) = _crl_fetch_der("$base/crl");
    is( $b, '0CRLBYTES', 'the same address in PRIME_CRL_URLS is fetched' );
    is( $why, undef, '... without a reason' );
    is( $seen->(), "/crl\n", '... with one request' );
    ( $b, $why ) = _crl_fetch_der("$base/hop");
    is( $b, '0CRLBYTES', 'a listed address may redirect' );
    $seen->();

    # a guarded address that passes, and whose answer is a redirect: the target is judged again.
    # 127.0.0.1 can only pass when the guard is told so; the redirect then leads to 'localhost'.
    {
        no warnings 'redefine';
        my $real = \&main::_crl_url_refused;
        my @asked;
        local *main::_crl_url_refused = sub {
            push @asked, $_[0];
            return ( '', ['127.0.0.1'] ) if @asked == 1;       # the first hop is let through
            return $real->( $_[0] );
        };
        %CRL_URL_SRC = ( "$base/hop" => 'manifest' );
        ( $b, $why ) = _crl_fetch_der("$base/hop");
        is( $b, undef, 'a guarded address that redirects to loopback: nothing is returned' );
        like( $why, qr/\Aredirect to \Q$base\E\/crl refused: target address not allowed/, '... the redirect is named as refused' );
        is_deeply( \@asked, [ "$base/hop", "$base/crl" ], '... and each hop was put to the guard' );
        is( $seen->(), "/hop\n", '... so only the first request was made' );

        @asked = ();
        local *main::_crl_url_refused = sub { push @asked, $_[0]; return ( '', ['127.0.0.1'] ) };
        %CRL_URL_SRC = ( "$base/loop" => 'manifest' );
        ( $b, $why ) = _crl_fetch_der("$base/loop");
        is( $why, 'too many redirects', 'a redirect loop ends after five redirects' );
        is( scalar @asked, 6, '... six addresses were judged' );
    }
    # The mark of the manifest, with a real fetch. No private address is at hand in a test, so
    # the test server is declared to be an internal host; the list is set and does not cover it.
    {
        no warnings 'redefine';
        local *main::_crl_addr_kind = sub { 'private' };
        _px_parse('*.corp.acme.com');
        %CRL_URL_SRC = map { ( "$base/$_" => 'manifest' ) } qw(crl hop away);
        %CRL_URL_TRUSTED = ();
        $seen->();
        ( $b, $why ) = _crl_fetch_der("$base/crl");
        like( $why // '', qr/\Arefused: internal address 127\.0\.0\.1: LOCAL_NETWORK does not cover it and no certificate of a trusted CA names this address\z/,
              'a list is set, the internal host is outside it, no mark: refused' );
        is( $seen->(), '', '... without a request' );
        %CRL_URL_TRUSTED = map { ( "$base/$_" => 1 ) } qw(crl hop away);
        ( $b, $why ) = _crl_fetch_der("$base/crl");
        is( $b, '0CRLBYTES', 'the same address marked trusted-ca: fetched' );
        ( $b, $why ) = _crl_fetch_der("$base/hop");
        is( $b, '0CRLBYTES', 'a marked address that redirects on its own host: followed' ) or diag( $why // '' );
        $seen->();
      SKIP: {
            skip 'the name localhost does not resolve here', 2 unless _crl_host_ips('localhost');
            ( $b, $why ) = _crl_fetch_der("$base/away");
            like( $why // '', qr/\Aredirect to http:\/\/localhost:$port\/crl refused: internal address /,
                  'a marked address that redirects to another host: the mark does not go along' );
            is( $seen->(), "/away\n", '... only the first request was made' );
        }
        # no list: nothing internal is refused, mark or not
        _px_parse('');
        %CRL_URL_TRUSTED = ();
        ( $b, $why ) = _crl_fetch_der("$base/crl");
        is( $b, '0CRLBYTES', 'no list set: the internal host is fetched without a mark' ) or diag( $why // '' );
        ( $b, $why ) = _crl_fetch_der("$base/hop");
        is( $b, '0CRLBYTES', '... and its redirect is followed' ) or diag( $why // '' );
    }
    kill 'TERM', $pid; waitpid $pid, 0;
}

#--- 4b. a proxy that does not reach internal hosts ------------------------------------------------------
SKIP: {
    skip 'LWP::UserAgent not installed', 28 unless eval { require LWP::UserAgent; require IO::Socket::INET; 1 };
    local %ENV = %ENV;
    delete @ENV{qw(http_proxy https_proxy HTTP_PROXY HTTPS_PROXY no_proxy NO_PROXY)};
    my $log = put( "$td/requests2", '' );
    my @pid;
    # a server: $answer->($path) gives the whole response; the request line goes to the log
    my $serve = sub
    {
        my ( $name, $answer ) = @_;
        my $s = IO::Socket::INET->new( LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 5, ReuseAddr => 1 ) or return;
        my $p = fork();
        return unless defined $p;
        if ( !$p )
        {
            $SIG{ALRM} = sub { POSIX::_exit(0) };
            alarm 60;
            while ( my $c = $s->accept )
            {
                my $req = <$c> // '';
                while ( defined( my $l = <$c> ) ) { last if $l =~ /^\r?\n$/ }
                my ($path) = $req =~ m{^GET (?:http://[^/ ]+)?(\S+)};
                if ( open my $h, '>>', $log ) { print $h "$name $path\n"; close $h }
                print $c $answer->( $path // '' );
                close $c;
            }
            POSIX::_exit(0);
        }
        push @pid, $p;
        return $s->sockport;
    };
    my $cport = $serve->( 'host', sub {
        return "HTTP/1.0 302 Found\r\nLocation: /int.crl\r\n\r\n" if $_[0] eq '/moved';
        return "HTTP/1.0 404 Not Found\r\n\r\n"                    if $_[0] eq '/gone';
        return "HTTP/1.0 200 OK\r\n\r\n0CRLBYTES";
    } );
    my $pport = $serve->( 'proxy', sub {
        return "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n<html>blocked</html>" if $_[0] eq '/page';
        return "HTTP/1.0 200 OK\r\n\r\n0FROMPROXY"                                      if $_[0] eq '/via';
        return "HTTP/1.0 502 Bad Gateway\r\n\r\nno route";
    } );
    skip 'no listening socket', 28 unless $cport && $pport;
    my $seen = sub { open my $h, '<', $log or return ''; local $/; my $t = <$h> // ''; close $h; put( $log, '' ); return join ', ', split /\n/, $t };
    my $u    = "http://127.0.0.1:$cport";
    our $kind = 'private';                      # the test server plays an internal host
    no warnings 'redefine';
    local *main::_crl_addr_kind = sub { $kind };
    %CRL_URL_TRUSTED = ();
    %CRL_URL_SRC = map { ( "$u/$_" => 'manifest' ) } qw(int.crl page via gone moved);
    $proxy = "http://127.0.0.1:$pport";
    _px_parse('');

    my ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $b, '0CRLBYTES', 'proxy set, no list, the proxy cannot reach the internal host: the CRL is fetched' ) or diag( $why // '' );
    is( $seen->(), 'proxy /int.crl, host /int.crl', '... first through the proxy, then once directly' );
    ( $b, $why ) = _crl_fetch_der("$u/page");
    is( $b, '0CRLBYTES', 'the proxy answers with an HTML page (200): that is no CRL, the host is asked directly' ) or diag( $why // '' );
    $seen->();
    ( $b, $why ) = _crl_fetch_der("$u/via");
    is( $b, '0FROMPROXY', 'the proxy delivers the CRL: taken from there' );
    is( $seen->(), 'proxy /via', '... and the host is not asked' );
    ( $b, $why ) = _crl_fetch_der("$u/moved");
    is( $b, '0CRLBYTES', 'the direct answer is a redirect on the same host: followed' ) or diag( $why // '' );
    $seen->();
    ( $b, $why ) = _crl_fetch_der("$u/gone");
    is( $b, undef, 'neither route has the CRL: not fetched' );
    like( $why, qr/\Athrough the proxy: 502 Bad Gateway; directly: 404 Not Found\z/, '... and the reason names both routes' );
    $seen->();

    # the administrator's own list
    %CRL_URL_SRC = ( "$u/int.crl" => 'static' );
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $b, '0CRLBYTES', 'an internal address of PRIME_CRL_URLS: fetched directly as well' ) or diag( $why // '' );
    $seen->();

    # a public host is not tried directly
    $kind = 'public';
    %CRL_URL_SRC = ( "$u/int.crl" => 'manifest' );
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $why, '502 Bad Gateway', 'a public host the proxy does not reach: not fetched, with the answer of the proxy' );
    is( $seen->(), 'proxy /int.crl', '... and not asked directly' );
    $kind = 'private';

    # a list is set: the rule for internal hosts holds before any request, the direct try comes after it
    _px_parse('*.corp.acme.com');
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    like( $why // '', qr/\Arefused: internal address /, 'a list that does not cover the host, no mark: refused' );
    is( $seen->(), '', '... no request on either route' );
    %CRL_URL_TRUSTED = ( "$u/int.crl" => 1 );
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $b, '0CRLBYTES', 'the same host, the address marked trusted-ca: fetched, past a proxy that cannot reach it' ) or diag( $why // '' );
    $seen->();
    _px_parse('127.0.0.0/8');
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $seen->(), 'host /int.crl', 'a list that covers the host: directly at once, the proxy is not asked' );

    # the exclude list is evaluated first; a host that cannot be reached directly is then tried through the proxy
    my $free = IO::Socket::INET->new( LocalAddr => '127.0.0.1', LocalPort => 0, Listen => 1 );
    my $dead = $free->sockport; close $free;                       # nothing listens there now
    my $d    = "http://127.0.0.1:$dead";
    %CRL_URL_SRC = map { ( $_ => 'manifest' ) } "$d/via", "$d/int.crl", "$u/gone";
    ( $b, $why ) = _crl_fetch_der("$d/via");
    is( $b, '0FROMPROXY', 'an excluded host that cannot be reached directly: fetched through the proxy' ) or diag( $why // '' );
    is( $seen->(), 'proxy /via', '... (the direct try reached nobody)' );
    ( $b, $why ) = _crl_fetch_der("$d/int.crl");
    is( $b, undef, '... and when the proxy does not have it either: not fetched' );
    like( $why, qr/\Adirectly: 500 .+; through the proxy: 502 Bad Gateway\z/, '... the reason names both routes, in the order they were tried' );
    $seen->();
    ( $b, $why ) = _crl_fetch_der("$u/gone");
    is( $why, '404 Not Found', 'an excluded host that answers with a status has answered' );
    is( $seen->(), 'host /gone', '... the proxy is not asked' );
    %CRL_URL_SRC = ( "$d/via" => 'static' );
    ( $b, $why ) = _crl_fetch_der("$d/via");
    is( $b, '0FROMPROXY', 'the same for an address of PRIME_CRL_URLS' ) or diag( $why // '' );
    $seen->();
    {
        local $kind = 'never';
        %CRL_URL_SRC = ( "$d/via" => 'manifest' );
        ( $b, $why ) = _crl_fetch_der("$d/via");
        like( $why // '', qr/\Arefused: /, 'a refused address stays refused' );
        is( $seen->(), '', '... the proxy is no way round the guard' );
    }
    {
        local $proxy = '';
        ( $b, $why ) = _crl_fetch_der("$d/via");
        like( $why // '', qr/\A500 /, 'no proxy configured: one try, and its reason' );
        is( $seen->(), '', '... no other request' );
    }

    # LWP before 6.45 (SLES 15) writes the same Client-Warning into every response of
    # an agent with max_redirect(0): unreachable and answered have to be told apart there too
    {
        my $req = \&LWP::UserAgent::request;
        local *LWP::UserAgent::request = sub {
            my $r = $req->(@_);
            $r->header( 'Client-Warning' => 'Redirect loop detected (max_redirect = 0)' ) if defined $_[0]->max_redirect && !$_[0]->max_redirect;
            return $r;
        };
        %CRL_URL_SRC = map { ( $_ => 'manifest' ) } "$d/via", "$d/int.crl", "$u/gone";
        ( $b, $why ) = _crl_fetch_der("$d/via");
        is( $b, '0FROMPROXY', 'LWP < 6.45: an excluded host that cannot be reached directly: fetched through the proxy' ) or diag( $why // '' );
        ( $b, $why ) = _crl_fetch_der("$d/int.crl");
        like( $why, qr/\Adirectly: 500 .+; through the proxy: 502 Bad Gateway\z/, 'LWP < 6.45: the reason names both routes' );
        $seen->();
        ( $b, $why ) = _crl_fetch_der("$u/gone");
        is( $why, '404 Not Found', 'LWP < 6.45: a host that answers with a status has answered' );
        is( $seen->(), 'host /gone', '... the proxy is not asked' );
    }

    # the proxy comes from the environment
    _px_parse(''); %CRL_URL_TRUSTED = (); $proxy = '';
    $ENV{http_proxy} = "http://127.0.0.1:$pport";
    ( $b, $why ) = _crl_fetch_der("$u/int.crl");
    is( $b, '0CRLBYTES', 'a proxy from the environment: the same' ) or diag( $why // '' );
    is( $seen->(), 'proxy /int.crl, host /int.crl', '... first through the proxy, then directly' );
    kill 'TERM', @pid; waitpid $_, 0 for @pid;
}

#--- 5. the run reports a refusal, and the web tool feeds the manifest only what its guard accepts ---
{
    my ($pc) = $src =~ /^(sub prime_crls\b.*?^\})/sm;
    like( $pc, qr/refused => 0/, 'prime_crls counts refused addresses' );
    like( $pc, qr/if \( \$why =~ \/refused\/ \)\s+\{ \$st\{refused\}\+\+; warn "crl-cache: not fetched \(\$why\): \$url\\n"; \}/,
          '... and names each one with its reason' );
    like( $src, qr/LOCAL_NETWORK PRIVATE_NETWORK\//, 'the primer reads PRIVATE_NETWORK from the config' );
    like( grab_sub('_crl_fetch_der'), qr/my \$trusted = \( \$CRL_URL_TRUSTED\{\$url\} && lc _url_host\(\$cur\) eq lc _url_host\(\$url\) \) \? 1 : 0;\s+\( my \$why, \$ips \) = _crl_url_refused\( \$cur, \$trusted \);/,
          'the fetch hands the mark to the guard, for the address itself and for a redirect on the same host only' );
    my $tool = main::tool_src();
    like( $tool, qr/_crl_manifest_feed\( \$der, \@urls \) if length \$CRL_URL_MANIFEST && \@urls;/, 'web tool: a checked certificate hands its CRL addresses to the manifest' );
    is( scalar( () = $tool =~ /^[^#\n]*\b_crl_manifest_add\(/mg ), 1, '... through _crl_manifest_feed, the only caller of the writer' );
}

done_testing();
