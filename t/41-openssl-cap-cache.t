#
# t/41-openssl-cap-cache.t - _openssl_probe_cached() persists a probe's result in
# $CA_CACHE keyed on the openssl binary's path + mtime + size, so a fresh process
# skips the exec until the binary changes. Verifies: the probe runs once then is
# served from disk; a size/mtime change re-probes; and with no writable $CA_CACHE
# it degrades to probing every time (no persistence) without error.
#
use strict; use warnings;
use Test::More;
use File::Temp ();
use FindBin ();
require "$FindBin::Bin/testlib.pl";

our ( $OPENSSL, $CA_CACHE );
our %_OSSL_PROBE_MEMO;
main::load_decls('sub _openssl_probe_cached');

# a stand-in "binary" we can stat and mutate, and a cache dir
my $dir = File::Temp::tempdir( CLEANUP => 1 );
my $bin = "$dir/openssl";
open my $b, '>', $bin or die; print $b "x"; close $b;
$OPENSSL  = $bin;
$CA_CACHE = "$dir/cache"; mkdir $CA_CACHE;

my $calls = 0;
my $probe = sub { $calls++; return "result-$calls" };

# first call probes and persists
is( _openssl_probe_cached( 't', $probe ), 'result-1', 'first call runs the probe' );
is( $calls, 1, 'probe invoked once' );
ok( -f "$CA_CACHE/.osslcap-t", 'cache file written' );

# second call in a FRESH process: clear the in-process memo, keep the disk file
%_OSSL_PROBE_MEMO = ();
is( _openssl_probe_cached( 't', $probe ), 'result-1', 'served from disk, not re-probed' );
is( $calls, 1, 'probe NOT invoked again (disk hit)' );

# changing the binary (size + mtime) invalidates the key -> re-probe
%_OSSL_PROBE_MEMO = ();
open my $b2, '>', $bin or die; print $b2 "xxxxxx"; close $b2;
utime( time - 100, time - 100, $bin );              # also move mtime
is( _openssl_probe_cached( 't', $probe ), 'result-2', 'binary change re-probes' );
is( $calls, 2, 'probe invoked after binary changed' );

# no writable CA_CACHE: still works, just never persists (probe each time)
%_OSSL_PROBE_MEMO = ();
local $CA_CACHE = '';
my $c0 = $calls;
is( _openssl_probe_cached( 't', $probe ), "result-" . ( $c0 + 1 ), 'runs with no cache dir' );
%_OSSL_PROBE_MEMO = ();
is( _openssl_probe_cached( 't', $probe ), "result-" . ( $c0 + 2 ), 'probes again (no persistence)' );

# un-stat-able binary: degrades to probing, no crash
%_OSSL_PROBE_MEMO = ();
local $OPENSSL = "$dir/does-not-exist";
my $c1 = $calls;
is( _openssl_probe_cached( 't', $probe ), "result-" . ( $c1 + 1 ), 'runs when binary not stat-able' );

done_testing();
