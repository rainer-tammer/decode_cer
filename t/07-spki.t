#
# t/07-spki.t - _spki_fp(): two certificates that share a public key (the
# cross-signing case: self-signed root vs cross-signed intermediate) must
# produce the same SPKI fingerprint; different keys must differ.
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
sub der { my $f = shift; local $/; open my $fh,'<:raw',$f or die; my $d=<$fh>; close $fh; $d }

# one key, two different self-signed certs (same key -> same SPKI)
system("$openssl genrsa -out $dir/k1.pem 2048 2>/dev/null");
system("$openssl req -x509 -key $dir/k1.pem -subj /CN=RootA -days 2 -outform DER -out $dir/a.der 2>/dev/null");
system("$openssl req -x509 -key $dir/k1.pem -subj /CN=InterB -days 2 -outform DER -out $dir/b.der 2>/dev/null");
# a different key
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/k2.pem -subj /CN=Other -days 2 -outform DER -out $dir/c.der 2>/dev/null");

my $fa = _spki_fp( der("$dir/a.der") );
my $fb = _spki_fp( der("$dir/b.der") );
my $fc = _spki_fp( der("$dir/c.der") );

like( $fa, qr/^[0-9a-f]{64}$/, '_spki_fp returns a sha256 hex string' );
is( $fa, $fb, 'same key, different subject -> same SPKI fingerprint (cross-sign recognised)' );
isnt( $fa, $fc, 'different key -> different SPKI fingerprint' );

done_testing();
