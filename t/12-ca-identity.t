#
# t/12-ca-identity.t - the chain-diagram de-dup key: cache completion collapses
# a self-signed root and its cross-signed twin to one node by SPKI (same key).
# complete_meta_with_cache() keys on _spki_fp(), so a self-signed root and a
# cross-signed twin (same key, different issuer) must share the SPKI while an
# unrelated key differs. (The self-signed/cross-signed Let's Encrypt "Root YR"
# orphan-node case.)
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $openssl = '/usr/bin/openssl';
plan skip_all => 'openssl not found' unless -x $openssl;

main::load_decls( 'sub _tlv', 'sub _spki_from_cert_der', 'sub _spki_fp' );

my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub der { my $f = shift; local $/; open my $fh, '<:raw', $f or die; my $d = <$fh>; close $fh; $d }

# an "old root" to do the cross-signing
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/old.key -subj /CN=OldRoot -days 2 -out $dir/old.pem 2>/dev/null");
# the new root key, self-signed as CN=RootYR
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/yr.key -subj /CN=RootYR -days 2 -outform DER -out $dir/yr_self.der 2>/dev/null");
# cross-sign the SAME key from OldRoot (same subject, different issuer)
system("$openssl req -new -key $dir/yr.key -subj /CN=RootYR -out $dir/yr.csr 2>/dev/null");
system("$openssl x509 -req -in $dir/yr.csr -CA $dir/old.pem -CAkey $dir/old.key -CAcreateserial -days 2 -outform DER -out $dir/yr_cross.der 2>/dev/null");
# an unrelated key, same subject
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/o.key -subj /CN=RootYR -days 2 -outform DER -out $dir/other.der 2>/dev/null");

my $id_self  = _spki_fp( der("$dir/yr_self.der") );
my $id_cross = _spki_fp( der("$dir/yr_cross.der") );
my $id_other = _spki_fp( der("$dir/other.der") );

like( $id_self, qr/^[0-9a-f]{64}$/, 'SPKI fingerprint is a sha256 hex string' );
is( $id_self, $id_cross,
    'self-signed root and cross-signed twin share one identity (collapsed, no orphan)' );
isnt( $id_self, $id_other,
    'same subject but a different key -> different identity (not collapsed)' );

done_testing();
