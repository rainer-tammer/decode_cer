#!/usr/bin/perl
#
# t/149-uri-email-constraints.t - name constraints on URIs and mail addresses,
# as RFC 5280 4.2.1.10 defines them.
#
# Up to 1.4.11 a URI was matched by the text after "scheme://" up to the first
# "/", ":", "?" or "#", and by the whole URI when that found nothing. So
#   - a URI without an authority (urn:..., mailto:...) passed a permitted
#     subtree when its text happened to end like the base,
#   - userinfo was taken for the host (https://good.acme.com:pw@evil.example/),
#   - a URI without a host name, or with userinfo, slipped past an excluded
#     subtree.
# And a base without a leading period covered the hosts below it as well, for
# URIs and for mail addresses; the RFC says it names one host.
#
# Checked here: the host of a URI (_nc_uri_host), the base rule
# (_nc_base_host_match), the two matchers, and whole paths through
# rfc5280_validate with certificates made by openssl. Nothing is fetched.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

BEGIN {
  no warnings 'once';
  *CGI::escapeHTML = sub {
    my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
    return $s;
  };
}

main::load_decls(
    ( map { "sub $_" } qw/
        _tlv _der_oid _der_int _attr_short _dn_string _extensions_der _ext_by_oid
        _tbs_names _dn_rdns _cert_self_issued _cert_san _nc_ip_pair _nc_struct
        _nc_nonempty _bc_pathlen _nc_host_match _nc_base_host_match _nc_email_match
        _nc_uri_host _nc_uri_match
        _nc_dn_prefix _nc_ip_match _nc_ip_disp _nc_name_disp _nc_base_disp
        _nc_mask_bits _cn_of_der _bc_is_ca esc rfc5280_validate _ku_malformed
        _ext_list _cert_eku_set _eku_label _cert_policies _policy_label
        _policy_check _policy_names _decode_policy_constraints _decode_policy_mappings
        _decode_inhibit_anypolicy/ ),
    '%DN_ATTR', '%KNOWN_CRIT_EXT', '%EKU_NAME', '%EKU_BY_NAME', '%POLICY_NAME',
);

#--- 1. the host of a URI ------------------------------------------------------------
for my $c ( [ 'https://www.acme.com/x',                  'www.acme.com',  'scheme://host/path' ],
            [ 'HTTPS://WWW.Acme.COM',                    'www.acme.com',  'case does not matter' ],
            [ 'https://www.acme.com:8443/x?y#z',         'www.acme.com',  'port, query and fragment are not the host' ],
            [ 'https://www.acme.com.',                   'www.acme.com',  'one trailing dot is the same host' ],
            [ 'ldap://dir.acme.com/cn=x',                'dir.acme.com',  'any scheme with an authority' ],
            [ 'https://user@evil.example/',              'evil.example',  'userinfo is not the host' ],
            [ 'https://good.acme.com:pw@evil.example/',  'evil.example',  'userinfo that looks like a host and a port' ],
            [ 'https://a@b@evil.example/',               undef,           'two @: parsers disagree about the host, so there is none' ],
            [ 'https://www.acme.com\\@evil.example/',     undef,           'a backslash before the @: the same' ],
            [ 'https://us%40er:p%3Aw@www.acme.com/',     'www.acme.com',  'percent-encoded userinfo is in order' ],
            [ 'spiffe://acme.com/ns/prod/sa/web',        'acme.com',      'a SPIFFE id has a host' ],
            [ 'urn:example:host.acme.com',               undef,           'no authority: no host' ],
            [ 'mailto:someone@mail.acme.com',            undef,           'mailto: no authority' ],
            [ 'https:///path',                           undef,           'empty authority' ],
            [ 'https://:443/',                           undef,           'port only' ],
            [ 'https://192.0.2.7/',                      undef,           'an IPv4 address is no host name' ],
            [ 'https://192.0.2.7:8443/',                 undef,           '... with a port' ],
            [ 'https://[2001:db8::1]/',                  undef,           'an IPv6 literal is no host name' ],
            [ 'https://0x7f.1/',                         undef,           'a number in another notation is an address too' ],
            [ 'https://%65vil.example/',                 undef,           'a percent-encoded host is not taken at its word' ],
            [ 'https://evil.example\\@www.acme.com/',     undef,           'a backslash has no place in a host name' ],
            [ 'www.acme.com',                            undef,           'no scheme: not a URI with a host' ],
            [ '//www.acme.com/x',                        undef,           'a relative reference' ],
            [ '',                                        undef,           'empty' ] )
{
    is( main::_nc_uri_host( $c->[0] ), $c->[1], "host of '$c->[0]': $c->[2]" );
}
is( main::_nc_uri_host(undef), undef, 'host of nothing: none, and no warning' );
is( main::_nc_uri_host( [] ),  undef, 'host of a reference: none' );

#--- 2. the base rule for URIs and mail hosts -------------------------------------------
ok(  main::_nc_base_host_match( 'www.acme.com',     '.acme.com' ), 'base with a period: a host below it' );
ok(  main::_nc_base_host_match( 'a.b.acme.com',     '.acme.com' ), '... any number of labels in front' );
ok( !main::_nc_base_host_match( 'acme.com',         '.acme.com' ), '... but not the name itself' );
ok( !main::_nc_base_host_match( 'notacme.com',      '.acme.com' ), '... and only at a label boundary' );
ok(  main::_nc_base_host_match( 'acme.com',         'acme.com'  ), 'base without a period: that host' );
ok( !main::_nc_base_host_match( 'www.acme.com',     'acme.com'  ), '... and no host below it' );
ok(  main::_nc_base_host_match( 'WWW.Acme.com.',    '.ACME.com' ), 'case and a trailing dot do not matter' );
ok(  main::_nc_base_host_match( 'anything.example', ''          ), 'an empty base covers the whole name form' );
ok( !main::_nc_base_host_match( '',                 ''          ), 'no host matches nothing' );
ok( !main::_nc_base_host_match( undef,              '.acme.com' ), 'a missing host: no match, no warning' );
ok( !main::_nc_base_host_match( 'www.acme.com',     undef       ), 'a missing base: no match' );
ok(  main::_nc_host_match( 'www.acme.com', 'acme.com' ) && main::_nc_host_match( 'acme.com', 'acme.com' ),
     'a dNSName base is another rule: the name and everything below it, as before' );
ok( !main::_nc_host_match( undef, 'acme.com' ) && !main::_nc_host_match( 'acme.com', undef ), '... and it does not match a missing argument' );

#--- 3. the URI matcher: never by the text of the URI --------------------------------------
ok(  main::_nc_uri_match( 'https://www.acme.com/x',                 '.acme.com' ),    'URI: host under the base' );
ok( !main::_nc_uri_match( 'https://www.evil.example/x',             '.acme.com' ),    'URI: another host' );
ok( !main::_nc_uri_match( 'urn:example:host.acme.com',              '.acme.com' ),    'URI without authority: no match, although its text ends like the base' );
ok( !main::_nc_uri_match( 'mailto:someone@mail.acme.com',           '.acme.com' ),    'mailto: no match' );
ok( !main::_nc_uri_match( 'https://good.acme.com:pw@evil.example/', '.acme.com' ),    'userinfo that looks like a permitted host: no match' );
ok(  main::_nc_uri_match( 'https://user@evil.example/',             'evil.example' ), 'userinfo does not hide the host from an excluded base' );
ok(  main::_nc_uri_match( 'https://evil.example./',                 'evil.example' ), 'nor does a trailing dot' );
ok( !main::_nc_uri_match( undef, '.acme.com' ) && !main::_nc_uri_match( 'https://www.acme.com/', undef ), 'missing arguments: no match' );

#--- 4. the mail matcher ----------------------------------------------------------------------
ok(  main::_nc_email_match( 'user@acme.com',      'acme.com'  ),      'mail: base is a host, address at that host' );
ok( !main::_nc_email_match( 'user@mail.acme.com', 'acme.com'  ),      'mail: ... not at a host below it' );
ok(  main::_nc_email_match( 'user@mail.acme.com', '.acme.com' ),      'mail: base is a domain, address at a host in it' );
ok( !main::_nc_email_match( 'user@acme.com',      '.acme.com' ),      'mail: ... not at the host of that name' );
ok(  main::_nc_email_match( 'User@ACME.com',      'acme.COM'  ),      'mail: the host is compared without regard to case' );
ok(  main::_nc_email_match( 'Boss@Acme.com',      'Boss@acme.com' ),  'mail: base is a mailbox, the same mailbox' );
ok( !main::_nc_email_match( 'boss@acme.com',      'Boss@acme.com' ),  'mail: ... the local part is compared exactly' );
ok( !main::_nc_email_match( 'boss@evil.example',  'boss@acme.com' ),  'mail: ... and the host has to be the same' );
ok( !main::_nc_email_match( 'no-at-sign',         'acme.com'  ),      'mail: an address without a host matches nothing' );
ok( !main::_nc_email_match( '@acme.com',          'acme.com'  ),      'mail: nor one without a local part' );
ok( !main::_nc_email_match( undef, 'acme.com' ) && !main::_nc_email_match( 'user@acme.com', undef ), 'mail: missing arguments: no match' );

#--- 5. whole paths (needs openssl) ---------------------------------------------------------------
SKIP: {
    my $o = main::find_openssl();
    skip 'openssl not found', 1 unless $o;
    skip 'Crypt::X509 not available', 1 unless eval { require Crypt::X509; 1 };
    my $dir = File::Temp::tempdir( CLEANUP => 1 );
    my $w = sub { open my $f, '>', "$dir/$_[0]" or die $!; print $f $_[1]; close $f };
    my $ossl = sub {
        my @a = @_;
        my $pid = open my $kid, '-|';
        return 0 unless defined $pid;
        if ( !$pid ) { open STDERR, '>', File::Spec->devnull; exec $o, @a; exit 127; }
        local $/; my $junk = <$kid>; close $kid; return $? == 0;
    };
    my $slurp = sub { local $/; open my $f, '<:raw', "$dir/$_[0]" or return undef; my $x = <$f>; close $f; $x };

    $w->( 'root.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=T Root\n"
        . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    skip 'root gen failed', 1 unless $ossl->( 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/root.key",
                                              '-out', "$dir/root.crt", '-days', '2', '-config', "$dir/root.cnf", '-sha256' );
    # one key and one request for all CAs, one for all leaves: only the extensions differ
    skip 'request failed', 1 unless
           $ossl->( 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/ca.key",   '-out', "$dir/ca.csr",   '-subj', '/CN=Constrained CA' )
        && $ossl->( 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/leaf.key", '-out', "$dir/leaf.csr", '-subj', '/CN=leaf' );
    my $n = 0;
    my $cert = sub {                         # ( request, signer certificate, signer key, extension lines ) -> ( DER, id )
        my ( $csr, $by, $key, @ext ) = @_;
        my $id = 'c' . ++$n;
        $w->( "$id.cnf", "[v3]\n" . join( "\n", @ext ) . "\n" );
        $ossl->( 'x509', '-req', '-in', "$dir/$csr.csr", '-CA', "$dir/$by.crt", '-CAkey', "$dir/$key.key", '-set_serial', 100 + $n,
                 '-days', '2', '-sha256', '-extfile', "$dir/$id.cnf", '-extensions', 'v3', '-out', "$dir/$id.crt" ) or return;
        $ossl->( 'x509', '-in', "$dir/$id.crt", '-outform', 'DER', '-out', "$dir/$id.der" ) or return;
        return ( $slurp->("$id.der"), $id );
    };
    $ossl->( 'x509', '-in', "$dir/root.crt", '-outform', 'DER', '-out', "$dir/root.der" );
    my $root = $slurp->('root.der');
    my %ca;                                   # constraint -> [ DER, id ] of the CA certificate that carries it
    my $path = sub {                         # ( constraint of the CA, subjectAltName of the leaf ) -> result of rfc5280_validate
        my ( $nc, $san ) = @_;
        $ca{$nc} ||= [ $cert->( 'ca', 'root', 'root', 'basicConstraints=critical,CA:TRUE', 'keyUsage=critical,keyCertSign,cRLSign',
                                ( length $nc ? "nameConstraints=critical,$nc" : () ) ) ];
        my ( $cader, $caid ) = @{ $ca{$nc} };
        return undef unless defined $cader;
        my ($leaf) = $cert->( 'leaf', $caid, 'ca', 'basicConstraints=CA:FALSE', "subjectAltName=$san" );
        return undef unless defined $leaf;
        return main::rfc5280_validate( [ $leaf, $cader, $root ] );
    };
    my $nc_row = sub { my $r = shift; return '' unless $r; my ($c) = grep { $_->{name} =~ /name constraints/i } @{ $r->{checks} }; return $c ? $c->{detail} : '' };
    my $probe = $path->( 'permitted;URI:.acme.com', 'URI:https://www.acme.com/x' );
    skip 'certificates could not be made here', 1 unless $probe;

    my @case = (
      # constraint of the CA,            subjectAltName of the leaf,                       ok, detail, what
      [ 'permitted;URI:.acme.com',       'URI:https://www.acme.com/x',                     1, undef, 'permitted domain, host in it' ],
      [ 'permitted;URI:.acme.com',       'URI:https://www.evil.example/x',                 0, qr/is outside the permitted subtree/, 'permitted domain, another host' ],
      [ 'permitted;URI:.acme.com',       'URI:https://acme.com/',                          0, qr/is outside the permitted subtree/, 'permitted domain, the host of that name itself' ],
      [ 'permitted;URI:.acme.com',       'URI:urn:example:host.acme.com',                  0, qr/URI:urn:example:host\.acme\.com has no host name, so the URI constraint of &laquo;Constrained CA&raquo; cannot be applied to it \(RFC 5280 4\.2\.1\.10\)/, 'permitted domain, URI without authority' ],
      [ 'permitted;URI:.acme.com',       'URI:https://good.acme.com:pw@evil.example/',     0, qr/is outside the permitted subtree/, 'permitted domain, userinfo that looks like a host in it' ],
      [ 'permitted;URI:.acme.com',       'URI:https://192.0.2.7/',                         0, qr/has no host name/, 'permitted domain, IP address as host' ],
      [ 'permitted;URI:acme.com',        'URI:https://acme.com/',                          1, undef, 'permitted host, that host' ],
      [ 'permitted;URI:acme.com',        'URI:https://www.acme.com/',                      0, qr/is outside the permitted subtree/, 'permitted host, a host below it' ],
      [ 'excluded;URI:evil.example',     'URI:https://www.acme.com/',                      1, undef, 'excluded host, another host' ],
      [ 'excluded;URI:evil.example',     'URI:https://evil.example/',                      0, qr/is excluded by/, 'excluded host, that host' ],
      [ 'excluded;URI:evil.example',     'URI:https://user@evil.example/',                 0, qr/is excluded by/, 'excluded host, hidden behind userinfo' ],
      [ 'excluded;URI:evil.example',     'URI:urn:example:thing',                          0, qr/has no host name/, 'excluded host, URI without authority' ],
      [ 'excluded;URI:evil.example',     'URI:https://192.0.2.7/',                         0, qr/has no host name/, 'excluded host, IP address as host' ],
      [ 'permitted;DNS:.acme.com',       'DNS:www.acme.com,URI:urn:example:thing',         1, undef, 'no URI constraint: a URI without a host is nobody\'s business' ],
      [ '',                              'URI:urn:example:thing',                          1, undef, 'no name constraints at all' ],
      [ 'permitted;email:acme.com',      'email:user@acme.com',                            1, undef, 'mail: permitted host, address at it' ],
      [ 'permitted;email:acme.com',      'email:user@mail.acme.com',                       0, qr/is outside the permitted subtree/, 'mail: permitted host, address at a host below it' ],
      [ 'permitted;email:.acme.com',     'email:user@mail.acme.com',                       1, undef, 'mail: permitted domain, address in it' ],
      [ 'permitted;email:.acme.com',     'email:user@acme.com',                            0, qr/is outside the permitted subtree/, 'mail: permitted domain, address at the host of that name' ],
      [ 'excluded;email:.evil.example',  'email:user@mail.evil.example',                   0, qr/is excluded by/, 'mail: excluded domain' ],
    );
    for my $c (@case)
    {
        my ( $nc, $san, $ok, $detail, $what ) = @$c;
        my $r = $path->( $nc, $san );
        if ( !$r ) { fail("$what: certificates made"); next; }
        is( $r->{ok} ? 1 : 0, $ok, "$what: path " . ( $ok ? 'valid' : 'rejected' ) . " ($san under '$nc')" );
        like( $nc_row->($r), $detail, '... with the reason' ) if $detail;
    }

    # rfc5280_validate itself: no chain, or something that is none, is not a valid path
    for my $bad ( undef, [], 'text', [undef], [ '', $root ], [ {}, $root ] )
    {
        my $r = main::rfc5280_validate($bad);
        ok( ref $r eq 'HASH' && !$r->{ok}, 'rfc5280_validate with ' . ( !defined $bad ? 'nothing' : ref $bad ? 'a list that holds no certificates' : 'a string' ) . ': not valid, no error' );
    }
}

done_testing();
