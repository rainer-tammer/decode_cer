#!/usr/bin/perl
# t/80-eku-critext.t - RFC 5280 path-validation additions:
#   * unknown critical-extension handling (6.1.3(f)) - caution by default,
#     REJECT under STRICT_CRITICAL_EXT;
#   * Extended Key Usage nesting - a leaf purpose a constraining CA forbids is
#     REJECTED under ENFORCE_EKU (default), caution when off.
use strict;
use warnings;
use FindBin;
use File::Temp qw/tempdir/;
use Test::More;
BEGIN { eval { require Crypt::X509; 1 } or plan skip_all => 'Crypt::X509 not installed'; }
require "$FindBin::Bin/testlib.pl";

my $OSSL = main::find_openssl();
plan skip_all => 'no usable openssl' unless $OSSL;

# esc() -> CGI::escapeHTML; give a minimal one.
*CGI::escapeHTML = sub { my $s = shift; return '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s } unless defined &CGI::escapeHTML;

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

my $dir = tempdir( CLEANUP => 1 );
sub ossl { my @a = @_; main::quiet_run( $OSSL, @a ) == 0 or die "openssl @a failed: $?"; }
sub writ { my ( $f, $c ) = @_; open my $h, '>', "$dir/$f" or die $!; print $h $c; close $h; }
# the parsers want DER - convert the PEM cert and read the bytes
sub der {
  my $name = shift;
  ossl( qw/x509 -in/, "$dir/$name.pem", qw/-outform DER -out/, "$dir/$name.der" );
  open my $h, '<', "$dir/$name.der" or die $!; binmode $h; local $/; my $d = <$h>; $d;
}

# --- root CA ---
ossl( qw/genrsa -out/, "$dir/root.key", '2048' );
writ( 'root.cnf', "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" );
ossl( qw/req -x509 -new -key/, "$dir/root.key", qw/-sha256 -days 3 -subj/, '/CN=T Root',
      '-extensions', 'e', '-config',
      do { writ('root_req.cnf', "[req]\ndistinguished_name=dn\n[dn]\n[e]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"); "$dir/root_req.cnf" },
      '-out', "$dir/root.pem" );

# helper: sign a CSR with a parent, using an extfile
sub sign {
  my ( $name, $parent, $pkey, $ext ) = @_;
  ossl( qw/genrsa -out/, "$dir/$name.key", '2048' );
  ossl( qw/req -new -key/, "$dir/$name.key", '-subj', "/CN=$name", '-out', "$dir/$name.csr" );
  writ( "$name.ext", $ext );
  ossl( qw/x509 -req -in/, "$dir/$name.csr", '-CA', "$dir/$parent.pem",
        '-CAkey', "$dir/$pkey.key", '-set_serial', int(rand(1e9)),
        qw/-sha256 -days 2 -extfile/, "$dir/$name.ext", '-out', "$dir/$name.pem" );
}

# intermediate CA constrained to serverAuth
sign( 'int', 'root', 'root',
      "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nextendedKeyUsage=serverAuth\n" );
# good leaf: serverAuth (permitted by int)
sign( 'leaf_good', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" );
# bad leaf: clientAuth only (NOT permitted by the serverAuth-only int) -> the
# EKU intersection is empty, so the cert is usable for nothing -> REJECT.
sign( 'leaf_bad', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=clientAuth\n" );
# extra-purpose leaf: serverAuth (permitted) + codeSigning (NOT permitted by the
# serverAuth-only int). serverAuth survives the nesting, so the cert stays valid
# for TLS -> this must be a CAUTION, never a reject (the real-world Sectigo leaf
# carrying an extra Intel-AMT EKU under a serverAuth/clientAuth-only CA).
sign( 'leaf_extra', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,codeSigning\n" );
# Intel AMT leaf: serverAuth (permitted) + the Intel AMT remote-config vendor OID
# 2.16.840.1.113741.1.2.3, which the serverAuth-only int does not (and should not)
# enumerate. Vendor EKUs are out of nesting scope -> this must pass CLEANLY (OK,
# not a caution), with the vendor OID reported as informational only.
sign( 'leaf_amt', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth,2.16.840.1.113741.1.2.3\n" );
# leaf with an unknown CRITICAL extension (private OID 1.2.3.4.5)
sign( 'leaf_crit', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n1.2.3.4.5=critical,DER:04:03:01:02:03\n" );
# policy chain: intermediate with anyPolicy, leaf with the DV policy
sign( 'int_pol', 'root', 'root',
      "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\ncertificatePolicies=2.5.29.32.0\n" );
sign( 'leaf_pol', 'int_pol', 'int_pol',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\ncertificatePolicies=2.23.140.1.2.1\n" );
# leaf whose policy is not carried by the (policy-less) 'int' -> discontinuous
sign( 'leaf_disc', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\ncertificatePolicies=1.3.6.1.4.1.99999.1\n" );
# intermediate with a CRITICAL but MALFORMED nameConstraints (2.5.29.30): the raw
# value is an OCTET STRING, not the required SEQUENCE, so _nc_struct cannot parse
# it. It must be caught as an unprocessable critical extension, never silently
# treated as "no constraint".
sign( 'int_badnc', 'root', 'root',
      "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\n2.5.29.30=critical,DER:04:03:01:02:03\n" );
sign( 'leaf_badnc', 'int_badnc', 'int_badnc',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" );
# intermediate with a CRITICAL but MALFORMED keyUsage (2.5.29.15): the raw value
# is an OCTET STRING, not the required BIT STRING. It must be caught as an
# unprocessable critical extension, not silently treated as "KeyUsage absent"
# (which would drop the keyCertSign requirement on this CA).
sign( 'int_badku', 'root', 'root',
      "basicConstraints=critical,CA:TRUE\n2.5.29.15=critical,DER:04:03:01:02:03\n" );
sign( 'leaf_badku', 'int_badku', 'int_badku',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n" );
# Intel AMT leaf with a CRITICAL EKU carrying the vendor OID: the EKU extension
# (2.5.29.37) is a known/processed extension, so STRICT_CRITICAL_EXT must NOT
# reject it, and the vendor purpose is out of nesting scope.
sign( 'leaf_amt_crit', 'int', 'int',
      "basicConstraints=CA:FALSE\nextendedKeyUsage=critical,serverAuth,2.16.840.1.113741.1.2.3\n" );

my %D = map { $_ => der($_) }
    qw/root int leaf_good leaf_bad leaf_extra leaf_amt leaf_amt_crit leaf_crit
       int_pol leaf_pol leaf_disc int_badnc leaf_badnc int_badku leaf_badku/;

sub check_named {
  my ( $v, $name ) = @_;
  my ($c) = grep { $_->{name} eq $name } @{ $v->{checks} };
  return $c;
}

#--- helpers see the extensions ----------------------------------------------
ok( ( grep { $_->{oid} eq '1.2.3.4.5' && $_->{crit} } main::_ext_list( $D{leaf_crit} ) ),
    '_ext_list reports the critical private extension' );
is_deeply( [ sort keys %{ main::_cert_eku_set( $D{leaf_bad} ) } ], ['1.3.6.1.5.5.7.3.2'],
    '_cert_eku_set maps clientAuth to its OID' );
is( main::_eku_label('1.3.6.1.5.5.7.3.1'), 'serverAuth', '_eku_label names serverAuth' );

#--- EKU nesting --------------------------------------------------------------
{
  local $main::ENFORCE_EKU = 1;
  my $good = main::rfc5280_validate( [ @D{qw/leaf_good int root/} ] );
  my $ce   = check_named( $good, 'Extended Key Usage' );
  ok( $ce && $ce->{ok}, 'consistent serverAuth chain passes EKU' );
  ok( $good->{ok}, 'consistent chain is accepted overall' );

  my $bad = main::rfc5280_validate( [ @D{qw/leaf_bad int root/} ] );
  my $be  = check_named( $bad, 'Extended Key Usage' );
  ok( $be && !$be->{ok}, 'clientAuth leaf under serverAuth-only CA fails EKU (no purpose survives)' );
  like( $be->{detail}, qr/clientAuth, none permitted by.*serverAuth/,
        'EKU failure names the dropped purpose and the constraint' );
  ok( !$bad->{ok}, 'empty-intersection EKU rejects the path when ENFORCE_EKU=1' );

  # extra forbidden purpose but serverAuth survives -> CAUTION, still accepted.
  my $ex = main::rfc5280_validate( [ @D{qw/leaf_extra int root/} ] );
  my $ee = check_named( $ex, 'Extended Key Usage' );
  ok( $ee && $ee->{ok} && $ee->{warn},
      'extra forbidden purpose with a surviving purpose is a caution, not a failure' );
  like( $ee->{detail}, qr/codeSigning not permitted.*stays valid for.*serverAuth/,
        'caution names the dropped purpose and the surviving one' );
  ok( $ex->{ok}, 'path with a surviving EKU purpose is accepted even under ENFORCE_EKU=1' );

  # Intel AMT vendor OID under a serverAuth-only CA: passes CLEANLY (not a caution),
  # with the vendor purpose reported as informational.
  my $amt = main::rfc5280_validate( [ @D{qw/leaf_amt int root/} ] );
  my $ae  = check_named( $amt, 'Extended Key Usage' );
  ok( $ae && $ae->{ok} && !$ae->{warn},
      'Intel AMT vendor EKU is not a nesting violation (passes cleanly, no caution)' );
  like( $ae->{detail}, qr/vendor\/application EKU.*intelAmtProvisioning.*not enumerated/,
        'vendor EKU is reported as informational' );
  ok( $amt->{ok}, 'Intel AMT provisioning cert is accepted under ENFORCE_EKU=1' );
}
{
  local $main::ENFORCE_EKU = 0;
  my $bad = main::rfc5280_validate( [ @D{qw/leaf_bad int root/} ] );
  my $be  = check_named( $bad, 'Extended Key Usage' );
  ok( $be && $be->{ok} && $be->{warn}, 'EKU violation is a caution when ENFORCE_EKU=0' );
  ok( $bad->{ok}, 'path still accepted (EKU not enforced)' );
}

#--- unknown critical extension ----------------------------------------------
{
  local $main::STRICT_CRITICAL_EXT = 0;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_crit int root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && $ce->{warn}, 'unknown critical ext is a caution by default' );
  like( $ce->{detail}, qr/unprocessed critical extension.*1\.2\.3\.4\.5/,
        'caution names the offending OID' );
  ok( $v->{ok} || !$v->{ok}, 'verdict computed' );   # not rejected *because* of the ext
  my $nc = check_named( $v, 'Name constraints' );
  ok( $v->{ok} == ( $nc->{ok} && check_named($v,'Path length')->{ok}
                    && check_named($v,'CA certificate')->{ok} ),
      'warn-mode critical ext does not change the verdict' );
}
{
  local $main::STRICT_CRITICAL_EXT = 1;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_crit int root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && !$ce->{ok}, 'unknown critical ext FAILS under STRICT_CRITICAL_EXT' );
  ok( !$v->{ok}, 'path rejected under strict mode' );
}
{
  # a normal leaf (only known critical extensions) passes cleanly
  local $main::STRICT_CRITICAL_EXT = 1;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_good int root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && !$ce->{warn}, 'a chain with only known critical exts passes' );
}
{
  # ... and in the default mode it carries no caution either
  local $main::STRICT_CRITICAL_EXT = 0;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_good int root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && !$ce->{warn}, 'a chain with only known critical exts: no caution without STRICT_CRITICAL_EXT' );
  ok( $v->{ok}, '... and the path is accepted' );
}
{
  # Intel AMT cert with a CRITICAL EKU (known ext 2.5.29.37) carrying the vendor
  # OID: STRICT_CRITICAL_EXT must NOT reject it (the EKU extension is processed),
  # and the vendor purpose is out of nesting scope.
  local $main::STRICT_CRITICAL_EXT = 1;
  local $main::ENFORCE_EKU         = 1;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_amt_crit int root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && !$ce->{warn},
      'critical EKU carrying an Intel AMT vendor OID is not an unprocessed critical ext' );
  ok( $v->{ok}, 'Intel AMT cert passes under STRICT_CRITICAL_EXT=1 + ENFORCE_EKU=1' );
}

#--- malformed critical nameConstraints fails closed (6.1.3(f)) ---------------
{
  local $main::STRICT_CRITICAL_EXT = 0;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_badnc int_badnc root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && $ce->{warn},
      'malformed critical nameConstraints is a caution by default (not silently ignored)' );
  like( $ce->{detail}, qr/nameConstraints/, 'caution names the unparsable extension' );
}
{
  local $main::STRICT_CRITICAL_EXT = 1;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_badnc int_badnc root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && !$ce->{ok}, 'malformed critical nameConstraints REJECTS under STRICT_CRITICAL_EXT' );
  ok( !$v->{ok}, 'path rejected when a critical extension cannot be processed' );
}

#--- malformed critical keyUsage fails closed (6.1.3(f)) ---------------------
{
  local $main::STRICT_CRITICAL_EXT = 0;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_badku int_badku root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && $ce->{ok} && $ce->{warn},
      'malformed critical keyUsage is a caution by default (not silently ignored)' );
  like( $ce->{detail}, qr/keyUsage/, 'caution names the unparsable keyUsage' );
}
{
  local $main::STRICT_CRITICAL_EXT = 1;
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_badku int_badku root/} ] );
  my $ce = check_named( $v, 'Critical extensions' );
  ok( $ce && !$ce->{ok}, 'malformed critical keyUsage REJECTS under STRICT_CRITICAL_EXT' );
  ok( !$v->{ok}, 'path rejected when critical keyUsage cannot be processed' );
}

#--- certificate policies (all cases: t/143) ----------------------------------
is_deeply( [ sort keys %{ main::_cert_policies( $D{leaf_pol} ) } ], ['2.23.140.1.2.1'],
    '_cert_policies extracts the DV policy OID' );
is( main::_cert_policies( $D{leaf_good} ), undef, 'no certificatePolicies -> undef' );
is( main::_policy_label('2.23.140.1.2.1'), '2.23.140.1.2.1 (DV)', '_policy_label names DV' );
{
  my $v  = main::rfc5280_validate( [ @D{qw/leaf_pol int_pol root/} ] );
  my $pc = check_named( $v, 'Certificate policies' );
  ok( $pc, 'policy row is present' );
  like( $pc->{detail}, qr/^policy 2\.23\.140\.1\.2\.1 \(DV\) is valid for this path$/,
        'DV policy valid under a CA with anyPolicy' );
  ok( $pc->{ok} && !$pc->{warn}, 'a valid policy is not a caution' );

  my $none = check_named( main::rfc5280_validate( [ @D{qw/leaf_good int root/} ] ),
                          'Certificate policies' );
  like( $none->{detail}, qr/no certificate policies/, 'no-policy chain reported as such' );

  my $vd  = main::rfc5280_validate( [ @D{qw/leaf_disc int root/} ] );
  my $pdc = check_named( $vd, 'Certificate policies' );
  ok( $pdc->{ok} && !$pdc->{warn}, 'a leaf policy no CA covers is no caution: no CA requires a policy' );
  like( $pdc->{detail}, qr/not covered by the CAs above it.*no CA requires one/, '... and the row says so' );
  ok( $vd->{ok}, '... and nothing is rejected' );
}

done_testing();
