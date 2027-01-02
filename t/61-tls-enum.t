#
# t/61-tls-enum.t - the opt-in TLS protocol/cipher enumeration helpers: the
# relaxed-policy cipher spec, the permissive-OPENSSL_CONF override, and the
# inventory HTML, and the wait for openssl s_client (with a script in its
# place). The network probes themselves need a live server and are exercised
# by hand; the pure logic and the HTML are covered here.
#
use strict;
use warnings;
use Test::More;
use FindBin ();
use File::Temp ();

BEGIN {
    *CGI::escapeHTML = sub {
        my $s = $_[0]; return '' unless defined $s;
        $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g; $s;
    } unless defined &CGI::escapeHTML;
}

require "$FindBin::Bin/testlib.pl";
main::load_decls( main::exec_decls() );

no warnings 'redefine', 'once';
*main::esc = sub { my $s = $_[0]; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s };
use warnings 'redefine', 'once';

our $TLS_ENUM_OPENSSL_CONF = '';
our ( $OPENSSL, $_TLS_PROTO_FOR, %_TLS_PROTO_COMPILED );
sub openssl_cap { return 0 }                  # no quantum-safe groups to add
main::load_decls( 'sub _tls_more_groups', 'sub _tls_enum_cipher_spec', 'sub _tls_enum_env',
                  'sub _tls_proto_compiled', 'sub tls_enum_section',
                  'sub _tls_enum_partial_text', 'sub _tls_enum_status_text', 'sub _tls_enum_kx_text' );

#--- _tls_proto_compiled caches per binary: at most one shell-out per id --------
{
    my %calls;
    no warnings 'redefine', 'once';
    local *main::openssl_capture = sub {
        my $args = shift; my $flag = $args->[1] // '';
        $calls{$flag}++;
        return ( '', '', ( $flag eq '-ssl3' ? 1 : 0 ) );   # ssl3 "not compiled"
    };
    local $OPENSSL = '/usr/bin/openssl';
    local $_TLS_PROTO_FOR;
    local %_TLS_PROTO_COMPILED;

    is( main::_tls_proto_compiled('tls1'), 1, 'tls1 reported compiled (rc 0)' );
    is( main::_tls_proto_compiled('tls1'), 1, 'tls1 second call -> cached' );
    is( main::_tls_proto_compiled('ssl3'), 0, 'ssl3 reported not compiled (rc 1)' );
    is( $calls{'-tls1'}, 1, 'tls1 shelled out exactly once' );
    is( $calls{'-ssl3'}, 1, 'ssl3 shelled out exactly once' );

    local $OPENSSL = '/opt/other/openssl';                 # binary changed
    is( main::_tls_proto_compiled('tls1'), 1, 'tls1 re-probed for the new binary' );
    is( $calls{'-tls1'}, 2, 'cache invalidated when $OPENSSL changes' );
}

#--- _tls_enum_cipher_spec: a broad list pinned to SECLEVEL 0 so a policy floor
#    does not hide legacy suites the build can still negotiate
is( main::_tls_enum_cipher_spec(''), 'ALL:COMPLEMENTOFALL:@SECLEVEL=0',
    'base cipher spec drops the security level' );
is( main::_tls_enum_cipher_spec(':!AES256-SHA'),
    'ALL:COMPLEMENTOFALL:!AES256-SHA:@SECLEVEL=0',
    'exclusions precede the @SECLEVEL token' );
is( main::_tls_enum_cipher_spec(undef), 'ALL:COMPLEMENTOFALL:@SECLEVEL=0',
    'undef exclusion is treated as empty' );

#--- _tls_enum_env: the permissive OPENSSL_CONF override, only when configured
#    and readable
{
  local $TLS_ENUM_OPENSSL_CONF = '';
  is( main::_tls_enum_env(), undef, 'no config set -> no env override' );
}
{
  local $TLS_ENUM_OPENSSL_CONF = '/nonexistent/decode_cer/permissive.cnf';
  is( main::_tls_enum_env(), undef, 'unreadable config -> no env override' );
}
{
  my $tmp = File::Temp->new( SUFFIX => '.cnf' );
  print {$tmp} "openssl_conf = openssl_init\n"; $tmp->flush;
  local $TLS_ENUM_OPENSSL_CONF = "$tmp";
  is_deeply( main::_tls_enum_env(), { OPENSSL_CONF => "$tmp" },
             'readable config -> OPENSSL_CONF override for the probe child' );
}

#--- tls_enum_section: the three row states ------------------------------------
is( main::tls_enum_section(undef), '', 'no rows -> empty string' );
is( main::tls_enum_section([]),    '', 'empty rows -> empty string' );

{
    my $html = main::tls_enum_section([
        { id => 'tls1_3', label => 'TLS 1.3', status => 'accepted',
          ciphers => [ 'TLS_AES_256_GCM_SHA384', 'TLS_CHACHA20_POLY1305_SHA256' ] },
        { id => 'tls1_2', label => 'TLS 1.2', status => 'accepted',
          ciphers => [ 'ECDHE-RSA-AES256-GCM-SHA384' ] },
        { id => 'tls1_1', label => 'TLS 1.1', status => 'refused',  ciphers => [] },
        { id => 'ssl3',   label => 'SSLv3',   status => 'unavailable', ciphers => [] },
    ]);
    like( $html, qr/Supported protocols &amp; ciphers/, 'section heading present' );
    like( $html, qr/TLS 1\.3.*accepted/s,               'accepted protocol shown' );
    like( $html, qr/TLS_AES_256_GCM_SHA384/,            'a TLS 1.3 suite listed' );
    like( $html, qr/ECDHE-RSA-AES256-GCM-SHA384/,       'a TLS 1.2 suite listed' );
    like( $html, qr/TLS 1\.1.*<span class="tier-none">not offered by the server/s, 'refused protocol labelled, without the color of a caution' );
    like( $html, qr/SSLv3.*not compiled into this OpenSSL build/s, 'not-compiled protocol labelled' );
    like( $html, qr/class="tls-enum-ciphers"/,          'cipher chips wrapper present' );
    like( $html, qr/tls-enum-note/,                     'not-compiled info note emitted' );
    like( $html, qr/not checked/,                       'note says the protocol was not checked' );
    like( $html, qr/enable-ssl3-method/,                'note names the build remedy' );
    unlike( $html, qr/\b(insecure|vulnerable|deprecated|not recommended|letter grade|security (?:grade|rating))\b/i,
            'inventory carries no security rating/grading language' );
}

#--- openssl_sclient: a fast answer is returned at once, a silent server ends at the timeout --------------
{
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $fake = sub {
        my ( $name, $body ) = @_;
        open my $fh, '>', "$dir/$name" or die "$dir/$name: $!";
        print $fh "#!/bin/sh\n$body\n";
        close $fh;
        chmod 0755, "$dir/$name";
        return "$dir/$name";
    };
    our ( $HAVE_OPENSSL, @REQ_TMP ) = (1);
    no warnings 'redefine', 'once';
    local *main::conv_tmp_dir       = sub { return $dir };
    local *main::_openssl_child_env = sub { return {} };
    main::load_decls('sub openssl_sclient');
    require Time::HiRes;

    local $OPENSSL = $fake->( 'fast', 'echo "args: $*"; echo problem >&2; exit 3' );
    my ( $best, @r ) = (99);
    for ( 1 .. 8 )                             # the best of some runs: the host may be busy
    {
        my $t0 = Time::HiRes::time();
        @r = main::openssl_sclient( [ 's_client', '-connect', '192.0.2.1:443' ], 5 );
        my $d = Time::HiRes::time() - $t0;
        $best = $d if $d < $best;
    }
    is_deeply( \@r, [ "args: s_client -connect 192.0.2.1:443\n", "problem\n", 3, 0 ], 'openssl_sclient: output, messages and return code' );
    cmp_ok( $best, '<', 0.19, '... without a fixed pause after a fast handshake' );

    local $OPENSSL = $fake->( 'silent', 'exec sleep 30' );
    my $t0 = Time::HiRes::time();
    @r = main::openssl_sclient( ['s_client'], 1 );
    is( "$r[2] $r[3]", '-1 1', '... a server that does not answer: timed out' );
    cmp_ok( Time::HiRes::time() - $t0, '<', 15, '... and the process is ended' );
    is( scalar( () = glob("$dir/cvsc*") ), 0, '... no temp file is left' );
}

done_testing();
