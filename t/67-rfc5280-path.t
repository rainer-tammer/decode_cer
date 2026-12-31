#
# t/67-rfc5280-path.t - RFC 5280 path validation (rfc5280_validate):
#   #1 name constraints  - a SAN outside a permitted subtree is rejected
#   #2 path length        - more intermediates than a CA's pathLenConstraint fails
#   #3 CA key usage       - an issuer whose KeyUsage omits keyCertSign is rejected
# Chains are built with openssl (signing does not itself enforce these, which is
# exactly why the validator must). The helpers are also unit-checked.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use File::Spec ();
require "$FindBin::Bin/testlib.pl";

# esc() calls CGI::escapeHTML; the running app always has CGI, but the test
# harness need not (SLES ships no CGI.pm). Provide a minimal stand-in.
unless ( defined &CGI::escapeHTML ) {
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
        _nc_nonempty _bc_pathlen _nc_host_match _nc_base_host_match _nc_email_match _nc_uri_host _nc_uri_match
        _nc_dn_prefix _nc_ip_match _nc_ip_disp _nc_name_disp _nc_base_disp
        _nc_mask_bits _cn_of_der _bc_is_ca esc rfc5280_validate _ku_malformed
        _ext_list _cert_eku_set _eku_label _cert_policies _policy_label
        _policy_check _policy_names _decode_policy_constraints _decode_policy_mappings
        _decode_inhibit_anypolicy/ ),
    '%DN_ATTR', '%KNOWN_CRIT_EXT', '%EKU_NAME', '%EKU_BY_NAME', '%POLICY_NAME',
);

#--- pure matcher unit checks (no openssl) -------------------------------------
ok(  main::_nc_host_match( 'vpn.corp.example', '.corp.example' ), 'host under .corp.example' );
ok(  main::_nc_host_match( 'corp.example',     'corp.example'  ), 'exact host matches base' );
ok( !main::_nc_host_match( 'vpn.evil.test',    '.corp.example' ), 'host outside subtree rejected' );
ok( !main::_nc_host_match( 'notcorp.example',  'corp.example'  ), 'label-boundary enforced (no suffix trick)' );
ok(  main::_nc_dn_prefix(  [qw/c=de o=corp cn=x/], [qw/c=de o=corp/] ), 'DN prefix within subtree' );
ok( !main::_nc_dn_prefix(  [qw/c=de o=evil/],      [qw/c=de o=corp/] ), 'DN outside subtree rejected' );
ok(  main::_nc_ip_match( pack('C4',10,1,2,3), [ pack('C4',10,1,0,0), pack('C4',255,255,0,0) ] ), 'IP inside CIDR' );
ok( !main::_nc_ip_match( pack('C4',10,2,2,3), [ pack('C4',10,1,0,0), pack('C4',255,255,0,0) ] ), 'IP outside CIDR' );

#--- S5: _dn_rdns parses the DER, so a comma inside a value is not an RDN split -
{
    my $atv = sub {                                  # SEQ { OID, PrintableString }
        my ( $oid_hex, $str ) = @_;
        my $oid = pack( 'H*', $oid_hex );
        my $seq = "\x06" . chr( length $oid ) . $oid . "\x13" . chr( length $str ) . $str;
        return "\x30" . chr( length $seq ) . $seq;
    };
    my $rdn  = sub { "\x31" . chr( length $_[0] ) . $_[0] };    # SET OF one ATV
    # O = "ParentCo, OU=Eng" (comma + "OU=" inside the value), then CN = leaf
    my $body = $rdn->( $atv->( '55040a', 'ParentCo, OU=Eng' ) )
             . $rdn->( $atv->( '550403', 'leaf' ) );
    my $name = "\x30" . chr( length $body ) . $body;
    my @rdns = main::_dn_rdns($name);
    is( scalar @rdns, 2, 'a comma inside an attribute value does not forge extra RDNs' );
    like( $rdns[0], qr/2\.5\.4\.10=parentco, ou=eng/, '  value kept whole, keyed by OID' );
    ok( !main::_nc_dn_prefix( \@rdns, [ '2.5.4.10=parentco', '2.5.4.3=eng' ] ),
        '  a split-value base does not prefix-match the real RDN sequence' );
}

#--- functional chains (needs openssl) ----------------------------------------
SKIP: {
    my $o = main::find_openssl();
    skip 'openssl not found', 29 unless $o;
    # rfc5280_validate uses Crypt::X509 (keyCertSign / CN lookups); skip the
    # functional chains when it is absent rather than aborting the whole file.
    skip 'Crypt::X509 not available', 29 unless eval { require Crypt::X509; 1 };
    my $dir = File::Temp::tempdir( CLEANUP => 1 );

    my $w = sub { open my $f, '>', "$dir/$_[0]" or die $!; print $f $_[1]; close $f };
    my $slurp = sub { local $/; open my $f, '<:raw', "$dir/$_[0]" or return undef; my $x=<$f>; close $f; $x };

    # Run openssl with stderr muted, no shell (exec list form).
    my $ossl = sub {
        my @a = @_;
        my $pid = open my $kid, '-|';
        return 0 unless defined $pid;
        if ( !$pid ) { open STDERR, '>', File::Spec->devnull; exec $o, @a; exit 127; }
        local $/; my $junk = <$kid>; close $kid; return $? == 0;
    };
    my $der = sub {   # crt -> der
        $ossl->( 'x509', '-in', "$dir/$_[0]", '-outform', 'DER', '-out', "$dir/$_[1]" );
    };

    # --- extension config files ---
    $w->( 'root.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=T Root\n"
        . "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $w->( 'rootpl0.cnf', "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=T Root PL0\n"
        . "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $w->( 'int_nc.cnf', "[v3]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n"
        . "nameConstraints=critical,permitted;DNS:.corp.example\nsubjectKeyIdentifier=hash\n" );
    $w->( 'int_plain.cnf', "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $w->( 'int_nokcs.cnf', "[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature\nsubjectKeyIdentifier=hash\n" );
    # S5: a mis-issued "CA" - keyCertSign but basicConstraints CA:FALSE.
    $w->( 'int_cafalse.cnf', "[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n" );
    $w->( 'leaf_good.cnf', "[v3]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        . "subjectAltName=DNS:vpn.corp.example\nextendedKeyUsage=serverAuth\n" );
    $w->( 'leaf_bad.cnf', "[v3]\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        . "subjectAltName=DNS:vpn.evil.test\nextendedKeyUsage=serverAuth\n" );
    $w->( 'leaf_plain.cnf', "[v3]\nbasicConstraints=CA:FALSE\nsubjectAltName=DNS:host.plain.test\n" );

    # --- self-signed roots ---
    my $mkroot = sub {
        my ( $cnf, $key, $crt ) = @_;
        $ossl->( 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/$key",
                 '-out', "$dir/$crt", '-days', '2', '-config', "$dir/$cnf", '-sha256' );
    };
    skip 'root gen failed', 29 unless $mkroot->( 'root.cnf',    'root.key', 'root.crt' );
    skip 'root gen failed', 29 unless $mkroot->( 'rootpl0.cnf', 'r0.key',   'r0.crt'  );

    # --- CA-signed cert: CSR then x509 -req with an extfile ---
    my $sign = sub {
        my ( $subj, $cakey, $cacrt, $extcnf, $key, $crt ) = @_;
        my $csr = "$crt.csr";
        $ossl->( 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', "$dir/$key",
                 '-out', "$dir/$csr", '-subj', $subj ) or return 0;
        $ossl->( 'x509', '-req', '-in', "$dir/$csr", '-CA', "$dir/$cacrt", '-CAkey', "$dir/$cakey",
                 '-CAcreateserial', '-days', '2', '-sha256',
                 '-extfile', "$dir/$extcnf", '-extensions', 'v3', '-out', "$dir/$crt" );
    };

    skip 'sign failed', 29 unless
         $sign->( '/CN=Corp Issuing CA', 'root.key', 'root.crt', 'int_nc.cnf',    'inc.key', 'intnc.crt' )
      && $sign->( '/CN=Plain Sub CA',    'r0.key',   'r0.crt',   'int_plain.cnf', 'ip.key',  'intpl.crt' )
      && $sign->( '/CN=NoKCS Sub CA',    'root.key', 'root.crt', 'int_nokcs.cnf', 'ik.key',  'intnokcs.crt' )
      && $sign->( '/CN=vpn.corp.example','inc.key',  'intnc.crt','leaf_good.cnf', 'lg.key',  'leafgood.crt' )
      && $sign->( '/CN=vpn.evil.test',   'inc.key',  'intnc.crt','leaf_bad.cnf',  'lb.key',  'leafbad.crt' )
      && $sign->( '/CN=app.plen.test',   'ip.key',   'intpl.crt','leaf_plain.cnf','la.key',  'leafpl.crt' )
      && $sign->( '/CN=app.nokcs.test',  'ik.key',   'intnokcs.crt','leaf_plain.cnf','lc.key','leafnokcs.crt' )
      && $sign->( '/CN=CAFalse Sub',     'root.key', 'root.crt', 'int_cafalse.cnf','icf.key','intcaf.crt' )
      && $sign->( '/CN=app.caf.test',    'icf.key',  'intcaf.crt','leaf_plain.cnf','lcf.key','leafcaf.crt' )
      && $sign->( '/CN=host.plain.test', 'root.key', 'root.crt', 'leaf_plain.cnf','lp.key',  'leafplain.crt' );

    for my $p (qw/root r0 intnc intpl intnokcs intcaf leafgood leafbad leafpl leafnokcs leafcaf leafplain/) {
        skip "der $p failed", 29 unless $der->( "$p.crt", "$p.der" );
    }
    my %D = map { $_ => $slurp->("$_.der") } qw/root r0 intnc intpl intnokcs intcaf leafgood leafbad leafpl leafnokcs leafcaf leafplain/;

    #--- helper unit checks on the real certs ---
    is( main::_bc_pathlen( $D{r0} ),   0, 'pathLenConstraint 0 read from the root' );
    is( main::_bc_pathlen( $D{root} ), undef, 'no pathLenConstraint -> undef' );
    ok( main::_cert_self_issued( $D{root} ), 'self-signed root is self-issued' );
    ok( !main::_cert_self_issued( $D{intnc} ), 'an intermediate is not self-issued' );
    is_deeply( main::_cert_san( $D{leafgood} )->{dns}, ['vpn.corp.example'], 'SAN dNSName extracted' );
    my $nc = main::_nc_struct( $D{intnc}, 'Corp Issuing CA' );
    ok( $nc->{present}, 'name-constraints extension detected' );
    is_deeply( $nc->{permitted}{dns}, ['.corp.example'], 'permitted dNSName subtree parsed' );

    #--- #1 name constraints ---
    my $good = main::rfc5280_validate( [ $D{leafgood}, $D{intnc}, $D{root} ] );
    ok( $good->{ok}, 'in-subtree leaf: path valid' );
    ok( $good->{checks}[0]{ok}, '  name-constraints check passes' );

    my $bad = main::rfc5280_validate( [ $D{leafbad}, $D{intnc}, $D{root} ] );
    ok( !$bad->{ok}, 'out-of-subtree leaf: path REJECTED' );
    ok( !$bad->{checks}[0]{ok}, '  name-constraints check fails' );
    like( $bad->{checks}[0]{detail}, qr/outside the permitted subtree/, '  reason names the subtree' );
    like( $bad->{checks}[0]{detail}, qr/vpn\.evil\.test/, '  reason names the offending SAN' );
    ok( $bad->{checks}[1]{ok} && $bad->{checks}[2]{ok}, '  only the NC check fails' );

    #--- #2 path length ---
    my $pl = main::rfc5280_validate( [ $D{leafpl}, $D{intpl}, $D{r0} ] );
    ok( !$pl->{ok}, 'pathlen:0 root over an intermediate: REJECTED' );
    ok( !$pl->{checks}[1]{ok}, '  path-length check fails' );
    like( $pl->{checks}[1]{detail}, qr/pathlen:0/, '  reason names the pathlen' );
    ok( $pl->{checks}[0]{ok} && $pl->{checks}[2]{ok}, '  only the pathlen check fails' );

    #--- #3 CA key usage ---
    my $ku = main::rfc5280_validate( [ $D{leafnokcs}, $D{intnokcs}, $D{root} ] );
    ok( !$ku->{ok}, 'issuer without keyCertSign: REJECTED' );
    ok( !$ku->{checks}[2]{ok}, '  CA-key-usage check fails' );
    like( $ku->{checks}[2]{detail}, qr/keyCertSign/, '  reason names keyCertSign' );
    ok( $ku->{checks}[0]{ok} && $ku->{checks}[1]{ok}, '  only the key-usage check fails' );

    #--- #3b CA basicConstraints: a cA:FALSE issuer is not a CA (S5) ---
    my $caf = main::rfc5280_validate( [ $D{leafcaf}, $D{intcaf}, $D{root} ] );
    ok( !$caf->{ok}, 'issuer with basicConstraints cA:FALSE: REJECTED' );
    ok( !$caf->{checks}[2]{ok}, '  CA-certificate check fails' );
    like( $caf->{checks}[2]{detail}, qr/not a CA|cA:TRUE/, '  reason names the missing cA:TRUE' );

    #--- unconstrained chain: all three pass, with "none in chain" wording ---
    my $plain = main::rfc5280_validate( [ $D{leafplain}, $D{root} ] );
    ok( $plain->{ok}, 'plain leaf+root: path valid' );
    like( $plain->{checks}[0]{detail}, qr/no name constraints/, '  NC detail says none in chain' );
    like( $plain->{checks}[1]{detail}, qr/no path-length constraint/, '  pathlen detail says none in chain' );
    like( $plain->{checks}[2]{detail}, qr/basicConstraints cA:TRUE/, '  CA-cert detail confirms issuers' );
}

done_testing();
