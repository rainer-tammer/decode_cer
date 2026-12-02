#
# t/10-truststore.t - trust_stores(): the available-store registry. The form no
# longer picks one store; "Validate trust" validates each leaf against EVERY
# store trust_stores() lists, so what matters is that it reports exactly the
# stores whose bundles are present, in a stable order.
#
use strict; use warnings;
use Test::More;
use FindBin ();
use File::Temp ();
require "$FindBin::Bin/testlib.pl";

main::load_decls( 'sub trust_stores', 'sub _trust_path_safe' );

# When `make test` runs as root, the File::Temp trust dir is owned and writable
# by the test runner, so _trust_path_safe() emits its (correct) L1 "writable by
# the web user" notice. That is expected here; swallow only that line so the
# test output stays clean, and let every other warning through unchanged.
$SIG{__WARN__} = sub {
    my $m = shift;
    warn $m unless $m =~ /writable by the web user/;
};

# package globals the sub reads (resolved in main:: under no strict 'vars')
our ( $TRUST_CA, $MOZILLA_CA, $CHROME_CA, $MICROSOFT_CA, $APPLE_CA, $CA_CACHE, $TRUSTED_CA_DIR );

my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub touch { my $f = shift; open my $fh, '>', $f or die; print {$fh} "x\n"; close $fh; $f }
sub keys_of { join ',', map { $_->{key} } trust_stores() }

# the primed bundles live in $TRUSTED_CA_DIR; only the Mozilla bundle present
$TRUSTED_CA_DIR = $dir; $CA_CACHE = $dir;
$TRUST_CA = ''; $MOZILLA_CA = ''; $CHROME_CA = ''; $MICROSOFT_CA = ''; $APPLE_CA = '';
my $moz = touch("$dir/mozilla_trust.pem");
is( keys_of(), 'mozilla', 'only Mozilla present' );
my ($m) = trust_stores();
is( $m->{path}, $moz, 'store carries its bundle path' );

# add Chrome, Microsoft, Apple -> all four, in fixed order
touch("$dir/chrome_trust.pem");
touch("$dir/microsoft_trust.pem");
touch("$dir/apple_trust.pem");
is( keys_of(), 'mozilla,chrome,microsoft,apple', 'all four public stores, in order' );
my %label = map { $_->{key} => $_->{label} } trust_stores();
is( $label{microsoft}, 'Microsoft (CCADB)', 'Microsoft label' );
is( $label{apple},     'Apple (CCADB)',     'Apple label' );

# a configured store ($TRUST_CA) sorts first
$TRUST_CA = touch("$dir/corp-ca.pem");
is( keys_of(), 'configured,mozilla,chrome,microsoft,apple', 'configured store sorts first' );
$TRUST_CA = '';

# $CHROME_CA overrides the default chrome bundle path
my $alt = touch("$dir/alt-chrome.pem");
$CHROME_CA = $alt;
my ($ce) = grep { $_->{key} eq 'chrome' } trust_stores();
is( $ce->{path}, $alt, '$CHROME_CA overrides the default chrome bundle path' );
$CHROME_CA = '';

# nothing primed -> empty registry (trust section hidden)
$TRUSTED_CA_DIR = File::Temp::tempdir( CLEANUP => 1 );
is( keys_of(), '', 'no bundles -> no stores' );

done_testing();
