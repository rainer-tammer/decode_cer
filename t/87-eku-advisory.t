#
# t/87-eku-advisory.t - _multipurpose_eku_note(): the single-purpose-root advisory
# for a multi-purpose TLS server leaf (serverAuth + clientAuth and/or a vendor EKU
# such as Intel AMT). Chrome's single-purpose-root policy makes TLS roots
# serverAuth-only, so such a cert comes from a legacy multi-purpose hierarchy that
# is being distrusted. Two forms: cause+fix when the chain is already at a
# distrust-listed root, forward-looking otherwise.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use Crypt::X509 ();
require "$FindBin::Bin/testlib.pl";

my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

# Minimal EKU tables as fixtures (the app's %EKU_NAME is large and its closing
# paren is indented, so it is not load_decls-grabbable; only the purposes this
# test exercises are needed). The loaded subs resolve these package globals.
our %EKU_NAME = (
  '1.3.6.1.5.5.7.3.1'       => [ 'serverAuth', 'TLS Web Server Authentication' ],
  '1.3.6.1.5.5.7.3.2'       => [ 'clientAuth', 'TLS Web Client Authentication' ],
  '2.16.840.1.113741.1.2.3' => [ 'intelAmtProvisioning', 'Intel AMT Remote Configuration (ACM)' ],
);
our %EKU_BY_NAME     = map { lc( $EKU_NAME{$_}[0] ) => $_ } keys %EKU_NAME;
our %STD_EKU_PURPOSE = ( '1.3.6.1.5.5.7.3.2' => 'clientAuth' );

main::load_decls(
  'sub _eku_label', 'sub _eku_desc', 'sub _cert_eku_set', 'sub _multipurpose_eku_note',
);

my $dir = File::Temp::tempdir( CLEANUP => 1 );
# Build a self-signed leaf via CSR + `x509 -req -signkey -extfile` (portable to
# OpenSSL 1.0.2 - `-addext` needs 1.1.1+, which AIX's system openssl is not).
sub mkcert
{
  my ( $name, $eku ) = @_;
  system("$openssl genrsa -out $dir/$name.key 2048 2>/dev/null");
  system("$openssl req -new -key $dir/$name.key -subj /CN=$name -out $dir/$name.csr 2>/dev/null");
  open my $e, '>', "$dir/$name.ext" or die;
  print $e "basicConstraints=CA:FALSE\n", ( $eku ? "extendedKeyUsage=$eku\n" : '' );
  close $e;
  system("$openssl x509 -req -in $dir/$name.csr -signkey $dir/$name.key -days 2 "
       . "-extfile $dir/$name.ext -outform DER -out $dir/$name.der 2>/dev/null");
  local $/; open my $fh, '<:raw', "$dir/$name.der" or die "no $name.der"; my $d = <$fh>; close $fh; $d;
}

my $amt     = mkcert( 'amt',    'serverAuth,2.16.840.1.113741.1.2.3' );
my $client  = mkcert( 'client', 'serverAuth,clientAuth' );
my $srvonly = mkcert( 'srv',    'serverAuth' );
my $nosrv   = mkcert( 'nosrv',  'clientAuth' );

# a distrust verdict hashref (as chain_distrust_info would return at a legacy root)
my $AT = { msg => '"USERTrust RSA Certification Authority" ... distrusted in Chrome' };

# --- EKU set parsing ----------------------------------------------------------
my $set = _cert_eku_set($amt);
ok( $set && $set->{'1.3.6.1.5.5.7.3.1'} && $set->{'2.16.840.1.113741.1.2.3'},
    'EKU set carries serverAuth + the Intel AMT OID' );

# --- #1 cause + fix (multi-purpose leaf, chain at a distrusted root) -----------
my $n1 = _multipurpose_eku_note( $amt, $AT );
like( $n1, qr/multi-purpose/,                       'cause+fix: flags multi-purpose' );
like( $n1, qr/Intel AMT Remote Configuration \(ACM\)/, 'cause+fix: names the AMT purpose' );
like( $n1, qr/single-purpose-root policy/,          'cause+fix: cites the policy' );
like( $n1, qr/reissue as a serverAuth-only certificate from a single-purpose/,
      'cause+fix: gives the serverAuth-only reissue fix' );

# --- #4 forward-looking (multi-purpose vendor EKU, not yet distrusted) ---------
my $n4 = _multipurpose_eku_note( $amt, { msg => '' } );
like( $n4, qr/prefer a serverAuth-only certificate/, 'forward-looking: advises serverAuth-only' );
unlike( $n4, qr/anchored at a legacy/,               'forward-looking: not the at-root wording' );

# --- noise control: serverAuth+clientAuth alone is common ---------------------
is( _multipurpose_eku_note( $client, { msg => '' } ), '',
    'serverAuth+clientAuth alone does not trigger the forward-looking advisory' );
like( _multipurpose_eku_note( $client, $AT ), qr/multi-purpose/,
    'serverAuth+clientAuth AT a distrusted root still gets the cause+fix note' );

# --- never for a clean or non-TLS leaf ----------------------------------------
is( _multipurpose_eku_note( $srvonly, $AT ), '', 'serverAuth-only leaf: no note' );
is( _multipurpose_eku_note( $nosrv,   $AT ), '', 'leaf without serverAuth: no note' );

done_testing();
