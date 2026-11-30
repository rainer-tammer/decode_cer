#!/usr/bin/perl
# t/50-container-config.t - lint the shipped container configuration files so a
# regression like the 1.0.4 Apache syntax error (N2) or a stale kube ConfigMap
# (N3) is caught here instead of at deploy time.
use strict;
use warnings;
use Test::More;
use FindBin ();

my $dir = "$FindBin::Bin/..";
sub slurp { my $p = shift; open my $f, '<', $p or return undef; local $/; <$f> }

#--- N2: no Apache directive line carries a trailing comment --------------------
my $httpd = slurp("$dir/container/httpd-decode_cer.conf");
SKIP: {
    skip 'no httpd conf', 2 unless defined $httpd;
    my @bad;
    for my $line ( split /\n/, $httpd ) {
        next if $line =~ /^\s*#/;               # a full-line comment is fine
        next if $line =~ /^\s*$/;
        # a directive is Word + args; Apache rejects a trailing '#...' on it
        next unless $line =~ /^\s*[A-Za-z][A-Za-z0-9_]*\s+\S/;
        push @bad, $line if $line =~ /\S\s+#/;  # non-comment text then '#'
    }
    is( scalar @bad, 0, 'no Apache directive line has a trailing comment (N2)' )
        or diag( "offending line(s):\n" . join( "\n", @bad ) );
    like( $httpd, qr/^\s*LimitRequestBody\s+\d+\s*$/m,
          'LimitRequestBody stands alone on its line' );
}

#--- N3: the kube ConfigMap is migrated to the 1.0.x trust-dir layout -----------
my $kube = slurp("$dir/container/decode_cer-kube.yaml");
SKIP: {
    skip 'no kube manifest', 3 unless defined $kube;
    unlike( $kube, qr/PFX_EXPORT_LEGACY\s*=\s*1\b/,
          'kube ConfigMap does not enable legacy PFX export (N3)' );
    unlike( $kube, qr/^\s*CA_CACHE\s*=\s*\/www\/certcache\s*$/m,
          'kube CA_CACHE points at the web-writable cache subdir, not the root (N3)' );
    unlike( $kube, qr/:1\.0\.3\b/,
          'kube image tags are not left at 1.0.3 (N3)' );
}

done_testing();
