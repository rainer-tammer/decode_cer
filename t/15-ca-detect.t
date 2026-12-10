#
# t/15-ca-detect.t - _bc_is_ca(): CA detection from the basicConstraints cA
# BOOLEAN in the DER, which is authoritative and present even when KeyUsage is
# absent. The old keyCertSign-only check missed a root with CA:TRUE but no
# KeyUsage; this proves the DER path catches it, and that leaves are rejected.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

main::load_decls( 'sub _tlv', 'sub _extensions_der', 'sub _bc_is_ca' );

my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub der { my $f = shift; local $/; open my $fh, '<:raw', $f or die; my $d = <$fh>; close $fh; $d }

# 1. self-signed root with basicConstraints CA:TRUE and NO KeyUsage extension
#    -> a CA the old keyCertSign-only check would have missed. Build it explicitly
#    (CSR + `x509 -req -signkey -extfile`) rather than relying on `req -x509` to add
#    CA:TRUE: that depends on the openssl.cnf in use, and the app's minimal container
#    cnf has no [req]/v3_ca section, so `req -x509` there would emit no
#    basicConstraints at all. The -extfile path is config-independent and works on
#    openssl 1.0.2.
{ open my $fh, '>', "$dir/ca_noku.ext" or die; print {$fh} "basicConstraints=critical,CA:TRUE\n"; close $fh; }
system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/ca.key -subj /CN=NoKU-Root -out $dir/ca.csr 2>/dev/null");
system("$openssl x509 -req -in $dir/ca.csr -signkey $dir/ca.key -days 2 -extfile $dir/ca_noku.ext -outform DER -out $dir/ca_noku.der 2>/dev/null");
is( _bc_is_ca( der("$dir/ca_noku.der") ), 1,
    'CA:TRUE root with no KeyUsage is detected as a CA' );

# 2. an end-entity leaf with basicConstraints CA:FALSE
{ open my $fh, '>', "$dir/leaf.ext" or die; print {$fh} "basicConstraints=critical,CA:FALSE\n"; close $fh; }
system("$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/o.key -subj /CN=OtherRoot -days 2 -out $dir/o.pem 2>/dev/null");
system("$openssl req -new -newkey rsa:2048 -nodes -keyout $dir/leaf.key -subj /CN=leaf.example -out $dir/leaf.csr 2>/dev/null");
system("$openssl x509 -req -in $dir/leaf.csr -CA $dir/o.pem -CAkey $dir/o.key -CAcreateserial -days 2 -extfile $dir/leaf.ext -outform DER -out $dir/leaf.der 2>/dev/null");
is( _bc_is_ca( der("$dir/leaf.der") ), 0, 'CA:FALSE leaf is not a CA' );

# 3. a cert with no basicConstraints extension at all
system("$openssl x509 -req -in $dir/leaf.csr -CA $dir/o.pem -CAkey $dir/o.key -CAcreateserial -days 2 -outform DER -out $dir/plain.der 2>/dev/null");
is( _bc_is_ca( der("$dir/plain.der") ), 0, 'no basicConstraints -> not a CA' );

done_testing();
