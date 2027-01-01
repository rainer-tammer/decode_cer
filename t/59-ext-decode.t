#
# t/59-ext-decode.t - DER-level decoding of the extra v3 extensions that
# Crypt::X509 does not expose: Name Constraints, Policy Constraints,
# inhibit-anyPolicy, Policy Mappings and Qualified-Certificate Statements.
# All are read straight from the certificate DER via _tlv()/_ext_by_oid().
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( '%DN_ATTR', '%QC_OID', '%POLICY_NAME',
    map { "sub $_" } qw/_tlv _extensions_der _ext_by_oid _der_int _der_oid _nc_ip
      _attr_short _dn_string _general_name _decode_name_constraints
      _decode_policy_constraints _decode_inhibit_anypolicy _decode_policy_mappings
      _decode_qc_statements _policy_label _qc_name/ );

# small DER TLV builder for the synthetic cases (lengths < 128)
sub tlv { my ( $tag, $v ) = @_; return chr($tag) . chr( length $v ) . $v; }

#--- primitive decoders --------------------------------------------------------
is( main::_der_oid( pack 'C*', 0x2A, 0x03, 0x04 ), '1.2.3.4', '_der_oid: short arcs' );
is( main::_der_oid( pack 'C*', 0x55, 0x1D, 0x1E ), '2.5.29.30', '_der_oid: nameConstraints OID' );
is( main::_der_oid( pack 'C*', 0x04, 0x00, 0x8E, 0x46, 0x01, 0x01 ), '0.4.0.1862.1.1',
    '_der_oid: multi-byte arc (1862)' );
is( main::_der_int("\x03"), 3, '_der_int' );
is( main::_nc_ip("\x0a\0\0\0\xff\0\0\0"), '10.0.0.0/8', '_nc_ip: IPv4 addr+mask -> CIDR' );

#--- Policy Mappings (synthetic) -----------------------------------------------
{
  my $pm = tlv( 0x30, tlv( 0x30,
      tlv( 0x06, pack 'C*', 0x2A, 0x03, 0x04 ) . tlv( 0x06, pack 'C*', 0x2A, 0x03, 0x05 ) ) );
  my @p = main::_decode_policy_mappings($pm);
  is_deeply( \@p, [ [ '1.2.3.4', '1.2.3.5' ] ], 'policy mappings: issuer -> subject pair' );
}

#--- qcStatements (synthetic) + the friendly-name map --------------------------
{
  my $qc = tlv( 0x30, tlv( 0x30, tlv( 0x06, pack 'C*', 0x04, 0x00, 0x8E, 0x46, 0x01, 0x01 ) ) );
  my @ids = main::_decode_qc_statements($qc);
  is_deeply( \@ids, ['0.4.0.1862.1.1'], 'qcStatements: statement OID extracted' );
  like( main::_qc_name('0.4.0.1862.1.1'), qr/QcCompliance/, 'qc OID maps to a friendly name' );
}

#--- functional: a real CA cert with name/policy constraints (needs openssl) ---
SKIP: {
  my $openssl = find_openssl();
  skip 'openssl not found', 7 unless $openssl;
  my $dir = File::Temp::tempdir( CLEANUP => 1 );
  my $cnf = "$dir/nc.cnf";
  open my $fh, '>', $cnf or die;
  print $fh <<'CNF';
[req]
distinguished_name=dn
x509_extensions=ca_ext
prompt=no
[dn]
CN=Test Constrained CA
O=ACME
C=DE
[ca_ext]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign,cRLSign
nameConstraints=critical,permitted;DNS:.example.com,permitted;email:.corp.example,excluded;IP:10.0.0.0/255.0.0.0,permitted;dirName:dsect
policyConstraints=requireExplicitPolicy:3,inhibitPolicyMapping:1
inhibitAnyPolicy=2
[dsect]
O=ACME Internal
C=DE
CNF
  close $fh;
  system( "$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/k.pem "
        . "-out $dir/nc.crt -days 365 -config $cnf >/dev/null 2>&1" );
  skip 'cert generation failed', 7 unless -s "$dir/nc.crt";

  my $pem = do { local $/; open my $c, '<', "$dir/nc.crt" or die; <$c> };
  my ($b64) = $pem =~ /-----BEGIN[^-]+-----(.*?)-----END/s;
  $b64 =~ s/\s+//g;
  my $der = MIME::Base64::decode($b64);

  my ( $nc_crit, $nc ) = main::_ext_by_oid( $der, '0603551D1E' );
  is( $nc_crit, 1, 'Name Constraints is marked critical' );
  my ( $perm, $excl ) = main::_decode_name_constraints($nc);
  is_deeply( $perm, [ 'DNS:.example.com', 'email:.corp.example', 'DirName:O=ACME Internal, C=DE' ],
             'permitted subtrees: DNS, email and a directoryName' );
  is_deeply( $excl, ['IP:10.0.0.0/8'], 'excluded subtree: IP range as CIDR' );

  my ( $pc_crit, $pc ) = main::_ext_by_oid( $der, '0603551D24' );
  is_deeply( [ main::_decode_policy_constraints($pc) ], [ 3, 1 ],
             'policy constraints: requireExplicitPolicy=3, inhibitPolicyMapping=1' );

  my ( undef, $ia ) = main::_ext_by_oid( $der, '0603551D36' );
  is( main::_decode_inhibit_anypolicy($ia), 2, 'inhibit anyPolicy: skipCerts=2' );

  ok( !defined( ( main::_ext_by_oid( $der, '0603551D21' ) )[1] ),
      'an absent extension (policyMappings) returns nothing' );
  ok( defined $der && length $der > 100, 'the fixture certificate parsed' );
}

#--- BasicConstraints boolean is shown as TRUE/FALSE, not Crypt::X509's 1/0 ----
{
    my $src = main::tool_src();
    like( $src, qr/\$\{1\}TRUE/,  'BasicConstraints maps "cA = 1" to "cA = TRUE"' );
    like( $src, qr/\$\{1\}FALSE/, 'BasicConstraints maps "cA = 0" to "cA = FALSE"' );
    like( $src, qr/'cA = FALSE'/, 'critical cA:FALSE fallback reads "cA = FALSE"' );
}

#--- BasicConstraints components render in a stable, canonical order -----------
# Crypt::X509 yields cA / pathLenConstraint in randomised hash-key order, so the
# same cert could print either order (seen when a PKCS#12 carries it twice).
# _bc_canonical_order fixes cA first, then pathLenConstraint, deterministically.
{
    main::load_decls('sub _bc_canonical_order');
    is( join( ', ', _bc_canonical_order( 'cA = TRUE', 'pathLenConstraint = 1' ) ),
        'cA = TRUE, pathLenConstraint = 1', 'already-ordered input is preserved' );
    is( join( ', ', _bc_canonical_order( 'pathLenConstraint = 1', 'cA = TRUE' ) ),
        'cA = TRUE, pathLenConstraint = 1', 'reversed input is canonicalised (cA first)' );
    is( join( ', ', _bc_canonical_order( 'pathLenConstraint = 0', 'cA = TRUE' ) ),
        'cA = TRUE, pathLenConstraint = 0', 'the same two components always print cA first' );
}

done_testing();
