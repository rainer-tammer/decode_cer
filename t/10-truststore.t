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

main::load_decls( 'sub trust_stores', 'sub _trust_path_safe', 'sub _web_writable',
                  'sub _trust_store_candidates', 'sub trust_store_problems' );

# A store is used only when the user running this cannot write it, so every
# store built here is sealed (testlib: seal_trust) the way a root-owned store
# looks to the web server user. The refusals further down are expected; their
# error-log line is collected, not printed.
my @warned;
$SIG{__WARN__} = sub {
    my $m = shift;
    if ( $m =~ /trust store is not used/ ) { push @warned, $m; return; }
    main::pass_warning($m);        # printed, and checked by testlib
};

# package globals the sub reads (resolved in main:: under no strict 'vars')
our ( $TRUST_CA, $MOZILLA_CA, $CHROME_CA, $MICROSOFT_CA, $APPLE_CA, $CA_CACHE, $TRUSTED_CA_DIR,
      $CUSTOMER_TRUSTED_CA_DIR );
our ( %TRUST_UNSAFE, %TRUST_DIR_WARNED );
$CUSTOMER_TRUSTED_CA_DIR = '';

my $dir = File::Temp::tempdir( CLEANUP => 1 );
sub touch
{
    my $f = shift;
    ( my $d = $f ) =~ s{/[^/]+$}{};
    main::unseal_trust($d);
    open my $fh, '>', $f or die; print {$fh} "x\n"; close $fh;
    main::seal_trust($d);
    return $f;
}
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
is( scalar @warned, 0, 'sealed stores are used without a word in the error log' );

#--- a store the web server user can write is not used (fail closed) ------------
# "the web server user" is whoever runs the tool: here the user running the test
sub problems { %TRUST_UNSAFE = (); return join ',', trust_store_problems() }
my $w = File::Temp::tempdir( CLEANUP => 1 );
$TRUSTED_CA_DIR = $w;
touch("$w/${_}_trust.pem") for qw(mozilla chrome);
is( keys_of(), 'mozilla,chrome', 'a sealed directory with sealed bundles: used' );
is( problems(), '', '... and nothing to report' );

chmod 0755, $w;                                   # owned by this user and writable
is( keys_of(), '', 'directory owned by the web server user and writable: no store is used' );
is( problems(), 'public', '... and the public store is reported' );
like( $warned[-1], qr/the public trust store is not used: directory \Q$w\E is owned by the web server user and writable/,
      '... with the path and the reason in the error log' );
my $n = @warned;
keys_of();
is( scalar @warned, $n, 'the error-log line is written once per worker, not per request' );

chmod 0575, $w;                                   # group-writable, whoever owns it
is( keys_of(), '', 'group-writable directory: refused' );
chmod 0557, $w;
is( keys_of(), '', 'world-writable directory: refused' );
like( $warned[-1], qr/is group- or world-writable/, '... named as group- or world-writable' );

chmod 0555, $w;                                   # directory in order, one bundle is not
chmod 0644, "$w/chrome_trust.pem";
is( keys_of(), 'mozilla', 'a writable bundle is refused, the sealed one beside it is still used' );
is( problems(), 'public', '... and the store is still reported' );
like( $warned[-1], qr/file \Q$w\E\/chrome_trust\.pem is owned by the web server user and writable/,
      '... naming the file' );
chmod 0464, "$w/chrome_trust.pem";
is( keys_of(), 'mozilla', 'a group-writable bundle is refused as well' );
chmod 0444, "$w/chrome_trust.pem";
is( keys_of(), 'mozilla,chrome', 'sealed again: both are used' );

# the extra bundle ($TRUST_CA) is its own kind
my $x = File::Temp::tempdir( CLEANUP => 1 );
$TRUST_CA = touch("$x/corp-ca.pem");
is( keys_of(), 'configured,mozilla,chrome', 'a sealed extra bundle is used' );
chmod 0755, $x;
is( keys_of(), 'mozilla,chrome', 'an extra bundle in a writable directory is refused' );
is( problems(), 'configured', '... and reported as the configured store' );
$TRUST_CA = '';

# a store that does not exist is not a problem, and nothing is reported for it
$TRUSTED_CA_DIR = "$w/absent";
is( problems(), '', 'a missing store directory is not reported' );

done_testing();
