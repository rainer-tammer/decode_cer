#
# t/90-identity-purpose.t - two decode_cer building blocks:
#   * identity matching - _ip_eq (IPv4/IPv6 equality across spellings),
#     _looks_like_ip, host_matches / identity_match (hostname vs SAN/CN,
#     wildcards);
#   * _purpose_verdict - EKU purpose suitability for a target purpose
#     (serverAuth): the leaf's EKU/KeyUsage and chain-nested EKU constraints
#     decide suitable / not, with a human-readable detail. No EKU is
#     unrestricted, anyExtendedKeyUsage is suitable, and an absent KeyUsage
#     imposes no limit.
#
use strict;
use warnings;
use Test::More;
use FindBin;
require "$FindBin::Bin/testlib.pl";

# esc() is used by _purpose_verdict; stub it to identity for these unit tests.
sub esc { my $s = shift; defined $s ? $s : '' }

load_decls(
    'sub _ip_eq', 'sub _looks_like_ip', 'sub host_matches',
    'sub identity_match', 'sub _purpose_verdict',
    '%PURPOSE_OID', '%PURPOSE_KU', '%KU_BIT',
);

# --- _ip_eq ----------------------------------------------------------------
ok(  _ip_eq('127.0.0.1','127.0.0.1'),            'IPv4 equal' );
ok(  _ip_eq('::1','0:0:0:0:0:0:0:1'),            'IPv6 different spellings equal' );
ok( !_ip_eq('192.0.2.1','192.0.2.2'),            'IPv4 different not equal' );
ok( !_ip_eq('127.0.0.1','::1'),                  'IPv4 vs IPv6 not equal' );

# --- identity_match: DNS ---------------------------------------------------
is_deeply([identity_match('www.example.com',['www.example.com'],[],undef,0)],
          [1,'san-dns'], 'DNS exact via SAN');
is_deeply([identity_match('a.example.com',['*.example.com'],[],undef,0)],
          [1,'san-dns'], 'single-label wildcard matches one label');
is((identity_match('a.b.example.com',['*.example.com'],[],undef,0))[0],
          0, 'wildcard does NOT match two labels');
is((identity_match('example.com',['*.example.com'],[],undef,0))[0],
          0, 'wildcard does NOT match the bare domain');

# --- identity_match: IP ----------------------------------------------------
is_deeply([identity_match('192.0.2.10',[],['192.0.2.10'],undef,0)],
          [1,'san-ip'], 'IPv4 via IP SAN');
is_deeply([identity_match('::1',[],['0:0:0:0:0:0:0:1'],undef,0)],
          [1,'san-ip'], 'IPv6 via IP SAN (normalised)');
is((identity_match('192.0.2.10',['192.0.2.10'],[],undef,0))[0],
          0, 'IP reference never matches a DNS SAN');
is((identity_match('192.0.2.10',[],['192.0.2.11'],undef,0))[0],
          0, 'IP reference does not match a different IP SAN');

# --- identity_match: CN fallback + strict ----------------------------------
is_deeply([identity_match('legacy.example.com',[],[],'legacy.example.com',0)],
          [1,'cn'], 'CN fallback matches when not strict');
is((identity_match('legacy.example.com',[],[],'legacy.example.com',1))[0],
          0, 'strict mode disables the CN fallback');
is((identity_match('other.example.net',['www.example.com'],[],'cn.example.com',0))[0],
          0, 'no match reported when nothing matches');

# --- _purpose_verdict ------------------------------------------------------
my $SA = '1.3.6.1.5.5.7.3.1';   # serverAuth
my $CA = '1.3.6.1.5.5.7.3.2';   # clientAuth
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$SA=>1},{digitalsignature=>1},'serverAuth');
  ok($ok, 'serverAuth: asserted, survives, KU ok -> suitable');
  like($d, qr/suitable for serverAuth/, '  detail says suitable');
}
{
  my ($ok,$d) = _purpose_verdict({$CA=>1},{$CA=>1},{digitalsignature=>1},'serverAuth');
  ok(!$ok, 'serverAuth: leaf asserts only clientAuth -> not suitable');
  like($d, qr/does not assert serverAuth/, '  detail names the missing EKU');
}
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$CA=>1},{digitalsignature=>1},'serverAuth');
  ok(!$ok, 'serverAuth dropped by chain nesting -> not suitable');
  like($d, qr/excluded by an intermediate/, '  detail names nesting');
}
{
  my ($ok,$d) = _purpose_verdict({$SA=>1},{$SA=>1},{crlsign=>1},'serverAuth');
  ok(!$ok, 'serverAuth: KU has only cRLSign -> not suitable');
  like($d, qr/KeyUsage asserts none/, '  detail names the KU mismatch');
}
{
  my ($ok,$d) = _purpose_verdict(undef,{},{digitalsignature=>1},'serverAuth');
  ok($ok, 'no EKU extension -> unrestricted, suitable');
  like($d, qr/no EKU extension/, '  detail notes absent EKU');
}
{
  my ($ok,$d) = _purpose_verdict({'2.5.29.37.0'=>1},{},{digitalsignature=>1},'serverAuth');
  ok($ok, 'anyExtendedKeyUsage -> suitable');
  like($d, qr/anyExtendedKeyUsage/, '  detail notes anyEKU');
}
{
  my ($ok) = _purpose_verdict({$SA=>1},{$SA=>1},undef,'serverAuth');
  ok($ok, 'no KeyUsage extension -> KU imposes no limit, suitable');
}

done_testing();
