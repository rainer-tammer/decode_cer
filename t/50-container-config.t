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

#--- entrypoint must NOT create a customer-trusted-ca.d inside the cache volume -
# The internal-CA trust anchors are a read-only admin bind-mount at
# /etc/decode_cer/customer-trusted-ca.d, read directly by the app. The entrypoint
# once created a stray $CACHE_DIR/customer-trusted-ca.d, leaving a confusing empty
# dir in the persistent volume. Guard against that returning.
my $entry = slurp("$dir/container/entrypoint.sh");
SKIP: {
    skip 'no entrypoint', 2 unless defined $entry;
    unlike( $entry, qr/\bCUSTOMER_DIR\b/,
          'entrypoint has no CUSTOMER_DIR (no customer dir created in the cache volume)' );
    unlike( $entry, qr{CACHE_DIR/customer-trusted-ca\.d|/www/certcache/customer-trusted-ca\.d},
          'entrypoint never creates customer-trusted-ca.d under the cache volume' );
}

# The config's CUSTOMER_TRUSTED_CA_DIR is the read-only /etc bind-mount, not the volume
for my $cfgfile (qw(container/decode_cer.cfg.container container/decode_cer-kube.yaml)) {
    my $c = slurp("$dir/$cfgfile") or next;
    next unless $c =~ /CUSTOMER_TRUSTED_CA_DIR/;
    like( $c, qr{CUSTOMER_TRUSTED_CA_DIR\s*=\s*/etc/decode_cer/customer-trusted-ca\.d},
          "$cfgfile points CUSTOMER_TRUSTED_CA_DIR at the /etc bind-mount, not the volume" );
}

#--- Quadlet ContainerName must match decode_cer-ctl.sh's NAME default ----------
# Otherwise Quadlet names the container "systemd-decode_cer" and
# `decode_cer-ctl.sh {prime,status,logs,reload}` fail with "no such container".
my $quadlet = slurp("$dir/container/decode_cer.container");
my $ctl     = slurp("$dir/container/decode_cer-ctl.sh");
SKIP: {
    skip 'no quadlet/ctl', 2 unless defined $quadlet && defined $ctl;
    my ($ctlname) = $ctl =~ /NAME="\$\{NAME:-([A-Za-z0-9_.-]+)\}"/;
    $ctlname ||= 'decode_cer';
    like( $quadlet, qr/^\s*ContainerName\s*=\s*\Q$ctlname\E\s*$/m,
          "Quadlet unit sets ContainerName=$ctlname (matches decode_cer-ctl.sh)" );
    is( $ctlname, 'decode_cer', 'decode_cer-ctl.sh NAME default is decode_cer' );
}

#--- runtime env template ships and the ctl script honours its email vars -------
my $envc = slurp("$dir/container/decode_cer.env.container");
SKIP: {
    skip 'no env template', 3 unless defined $envc && defined $ctl;
    like( $envc, qr/^SERVER_NAME=/m, 'env template sets SERVER_NAME (active, the config surface)' );
    like( $envc, qr/MUST CHANGE/,      'env template flags the must-change setting' );
    like( $ctl,  qr/-e PRIME_ARGS=/,   'decode_cer-ctl.sh forwards PRIME_ARGS into the container' );
}

#--- the env file is the single config surface: Quadlet loads it, ctl sources it,
#--- and the manual prime (podman exec) still gets PRIME_ARGS --------------------
my $primec = slurp("$dir/container/decode_cer-prime.container");
my $entry2 = slurp("$dir/container/entrypoint.sh");
SKIP: {
    skip 'no container files', 6 unless defined $quadlet && defined $primec
                                      && defined $ctl && defined $entry2;
    like( $quadlet, qr{^\s*EnvironmentFile\s*=\s*/etc/decode_cer/decode_cer\.env\s*$}m,
          'decode_cer.container loads decode_cer.env via EnvironmentFile' );
    like( $primec,  qr{^\s*EnvironmentFile\s*=\s*/etc/decode_cer/decode_cer\.env\s*$}m,
          'decode_cer-prime.container loads decode_cer.env via EnvironmentFile' );
    unlike( $quadlet, qr/^\s*Environment\s*=\s*PRIME_ARGS=/m,
          'PRIME_ARGS is NOT hard-set inline in the unit (comes from the env file)' );
    like( $ctl, qr/podman exec -u root[\s\\]+.*-e PRIME_ARGS=/s,
          'decode_cer-ctl.sh prime forwards PRIME_ARGS into the exec' );
    like( $entry2, qr{/proc/1/environ}, 'entrypoint recovers PRIME_ARGS from PID 1 on the exec path' );
    unlike( "$quadlet$primec$ctl", qr/:1\.0\.5\b/,
          'container unit/ctl image tags are not left at 1.0.5' );
}

#--- the GNU-make-only container targets are omitted on non-Linux (AIX make
#--- cannot parse `?=`, so emitting them there breaks `make` / `make test`) ------
my $mpl = slurp("$dir/Makefile.PL");
SKIP: {
    skip 'no Makefile.PL', 2 unless defined $mpl;
    like( $mpl, qr/return \$doc if \$\^O ne 'linux'/,
          'Makefile.PL emits the container postamble only on Linux' );
    like( $mpl, qr/WITH_JAVA\s+\?=/,
          'the Linux-only block still carries the GNU-make knobs' );
}

#--- the container subnet is configurable (no hard dependence on 10.88/16) -------
my $net = slurp("$dir/container/decode_cer.network");
SKIP: {
    skip 'no container files', 4 unless defined $net && defined $quadlet && defined $ctl;
    like( $net, qr/^\s*\[Network\]\s*$/m,          'decode_cer.network is a Quadlet [Network] unit' );
    like( $net, qr/^\s*Subnet\s*=\s*\S+/m,          'decode_cer.network sets an editable Subnet=' );
    like( $quadlet, qr/^\s*Network\s*=\s*decode_cer\.network\s*$/m,
          'decode_cer.container joins the dedicated network' );
    like( $ctl, qr/\bSUBNET\b/,                     'ctl honours a configurable SUBNET' );
}

done_testing();
