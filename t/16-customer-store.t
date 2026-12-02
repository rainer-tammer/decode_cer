#
# t/16-customer-store.t - $CUSTOMER_TRUSTED_CA_DIR: a drop-in directory of *.pem
# enterprise roots that acts as a trust store AND a chain-completion source.
# Proves it registers as the 'customer' store only when it holds >=1 readable
# anchor, that trust_store_ders() concatenates every accepted file
# (.pem/.crt/.cer/.cert/.der, PEM or raw DER; other extensions ignored), and
# that customer_trust_ders() mirrors it / is empty when unset.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
use MIME::Base64 ();           # cert_der_from_pem() calls decode_base64
require "$FindBin::Bin/testlib.pl";

my $openssl = find_openssl();
plan skip_all => 'openssl not found' unless $openssl;

main::load_decls(
    'sub trust_stores', 'sub trust_store_ders', 'sub customer_trust_ders',
    'sub split_pem', 'sub cert_der_from_pem', 'sub _trust_path_safe',
);

# Running `make test` as root makes the File::Temp trust dir owned and writable
# by the test runner, so _trust_path_safe() emits its expected L1 "writable by
# the web user" notice. Swallow only that line; pass every other warning through.
$SIG{__WARN__} = sub {
    my $m = shift;
    warn $m unless $m =~ /writable by the web user/;
};

# package globals the subs read
our ( $TRUST_CA, $CHROME_CA, $MICROSOFT_CA, $APPLE_CA, $CA_CACHE,
      $CUSTOMER_TRUSTED_CA_DIR );
our %TRUST_DER_CACHE;

$TRUST_CA = ''; $CHROME_CA = ''; $MICROSOFT_CA = ''; $APPLE_CA = '';
$CA_CACHE = '';

sub gen_root {
    my ( $dir, $cn ) = @_;
    my $pem = "$dir/$cn.pem";
    system( "$openssl req -x509 -newkey rsa:2048 -nodes -keyout $dir/$cn.key "
          . "-subj /CN=$cn -days 2 -out $pem 2>/dev/null" );
    return $pem;
}
sub keys_of { join ',', map { $_->{key} } trust_stores() }
sub reset_cache { %TRUST_DER_CACHE = () }

# --- unset: no customer store, helper returns empty ---------------------------
$CUSTOMER_TRUSTED_CA_DIR = '';
reset_cache();
is( keys_of(), '', 'unset -> no stores at all' );
is( scalar @{ customer_trust_ders() }, 0, 'customer_trust_ders() empty when unset' );

# --- empty directory: not a store --------------------------------------------
my $dir = File::Temp::tempdir( CLEANUP => 1 );
$CUSTOMER_TRUSTED_CA_DIR = $dir;
reset_cache();
is( keys_of(), '', 'empty dir is not a store' );

# --- two roots + a non-.pem file ---------------------------------------------
gen_root( $dir, 'Enterprise_Root_A' );
gen_root( $dir, 'Enterprise_Root_B' );
{ open my $fh, '>', "$dir/README.txt" or die; print {$fh} "ignore me\n"; close $fh; }
reset_cache();

is( keys_of(), 'customer', 'dir with roots registers as the customer store' );
my ($st) = trust_stores();
is( $st->{label}, 'Customer / Enterprise', 'store label' );
is( $st->{dir}, 1, 'store is flagged as a directory' );
is( $st->{path}, $dir, 'store path is the directory' );

reset_cache();
is( scalar @{ trust_store_ders($dir) }, 2,
    'both *.pem roots are loaded; README.txt ignored' );
reset_cache();
is( scalar @{ customer_trust_ders() }, 2, 'customer_trust_ders() returns the two roots' );

# --- a file with two PEM blocks counts as two anchors ------------------------
my $multi = File::Temp::tempdir( CLEANUP => 1 );
$CUSTOMER_TRUSTED_CA_DIR = $multi;
my $r1 = gen_root( $multi, 'R1' );
my $r2 = gen_root( $multi, 'R2' );
{
    local $/;
    open my $a, '<', $r1 or die; my $pa = <$a>; close $a;
    open my $b, '<', $r2 or die; my $pb = <$b>; close $b;
    unlink $r1, $r2;
    open my $out, '>', "$multi/bundle.pem" or die; print {$out} $pa, $pb; close $out;
}
reset_cache();
is( scalar @{ trust_store_ders($multi) }, 2,
    'a single *.pem with two blocks yields two anchors' );

# --- extensions beyond .pem, and raw DER -------------------------------------
# The loader also accepts .crt/.cer/.cert/.der and falls back to raw DER when a
# file carries no PEM block; a still-unrelated extension (.txt) stays ignored.
my $ext = File::Temp::tempdir( CLEANUP => 1 );
$CUSTOMER_TRUSTED_CA_DIR = $ext;
my $pcrt = gen_root( $ext, 'Ext_Root_CRT' );       # PEM content, .crt name
rename $pcrt, "$ext/Ext_Root_CRT.crt" or die;
my $pder = gen_root( $ext, 'Ext_Root_DER' );       # convert to binary DER, .der name
system( "$openssl x509 -in $pder -outform der -out $ext/Ext_Root_DER.der 2>/dev/null" );
unlink $pder;
{ open my $fh, '>', "$ext/notes.txt" or die; print {$fh} "ignore me\n"; close $fh; }
reset_cache();
is( scalar @{ trust_store_ders($ext) }, 2,
    '.crt (PEM) and .der (raw DER) are both loaded; .txt ignored' );

done_testing();
