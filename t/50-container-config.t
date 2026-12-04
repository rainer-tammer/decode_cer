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
    like( $httpd, qr/^\s*ErrorDocument\s+413\s+"/m,
          'a friendly ErrorDocument replaces the bare 413 page' );
    like( $httpd, qr/ErrorDocument 413 .*Upload too large/,
          'the 413 document names the problem and a way out' );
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

#--- TLS enumeration: legacy-protocol build + permissive probe config wiring -----
my $cfile  = slurp("$dir/container/Containerfile");
my $ofile  = slurp("$dir/container/Containerfile.openssl");
my $enumc  = slurp("$dir/container/openssl-tls-enum.cnf");
my $cfgc   = slurp("$dir/container/decode_cer.cfg.container");
SKIP: {
    skip 'no container files', 6 unless defined $cfile && defined $ofile
                                     && defined $enumc && defined $cfgc;
    like( $ofile, qr/enable-ssl3\b.*enable-ssl3-method\b/s,
          'OpenSSL build enables the SSLv3 method for legacy-protocol probing' );
    like( $ofile, qr/enable-weak-ssl-ciphers\b/,
          'OpenSSL build enables the weak (legacy) ciphers' );
    like( $cfile, qr{COPY\s+openssl-tls-enum\.cnf\s+/usr/local/openssl/ssl/openssl-tls-enum\.cnf},
          'the permissive enumeration config is installed into the image' );
    like( $cfgc, qr{^\s*TLS_ENUM_OPENSSL_CONF\s*=\s*/usr/local/openssl/ssl/openssl-tls-enum\.cnf\s*$}m,
          'the container cfg points TLS_ENUM_OPENSSL_CONF at the shipped config' );
    like( $enumc, qr/MinProtocol\s*=\s*None/,
          'the enumeration config lifts the MinProtocol floor' );
    like( $enumc, qr/\@SECLEVEL=0/,
          'the enumeration config drops the security level for the probes' );
}

#--- every bare COPY source in the Containerfile is staged into the build
#    context by build.sh. (A Containerfile `COPY openssl-tls-enum.cnf ...` whose
#    file build.sh never copied into the context failed `make container` with
#    "no such file or directory" only at build time - catch it here instead.)
{
    my $cf  = slurp("$dir/container/Containerfile");
    my $bsh = slurp("$dir/container/build.sh");
    SKIP: {
        skip 'no Containerfile / build.sh', 1 unless defined $cf && defined $bsh;
        # the config-staging loop: `for f in <names...>; do cp -f "$HERE/$f" ...`
        my ($list) = $bsh =~
            /for f in\s+(.+?);\s*do\s*\n\s*cp -f "\$HERE\/\$f" "\$BUILD\/\$f"/s;
        $list //= '';
        $list =~ s/\\\s*\n/ /g;                      # fold line continuations
        my %staged = map { $_ => 1 } grep { length } split /\s+/, $list;
        my @missing;
        for my $line ( split /\n/, $cf ) {
            next unless $line =~ /^\s*COPY\s+(.+)$/;
            my $args = $1;
            next if $args =~ /--from/;              # from another image, not the context
            my ($src) = split ' ', $args;           # first token is the source
            next if $src =~ m{/};                    # app/... and dirs: staged by the app loop
            # staged either by the config `for f` loop, or written to $BUILD/<src>
            # directly (e.g. cpanm via an explicit cp/curl)
            next if $staged{$src} || index( $bsh, qq{"\$BUILD/$src"} ) >= 0;
            push @missing, $src;
        }
        is( scalar @missing, 0,
            'every bare COPY source in the Containerfile is in build.sh\'s staging loop' )
            or diag( "referenced by COPY but not staged into the context:\n  "
                     . join( "\n  ", @missing ) );
    }
}

#--- no shipped container unit hardcodes a stale decode_cer:<version> image tag.
#    build.sh tags the image :<VERSION> *and* :latest; the Quadlet units / ctl /
#    kube must track :latest so the tag never drifts from the source (a pinned
#    1.0.9 in the units made systemd try to pull a nonexistent image).
{
    my @stale;
    for my $f (qw(decode_cer.container decode_cer-prime.container decode_cer-ctl.sh
                  decode_cer-kube.yaml decode_cer.env.container)) {
        my $c = slurp("$dir/container/$f");
        next unless defined $c;
        push @stale, "$f: $1" while $c =~ m{(localhost/decode_cer:\d+\.\d+\.\d+)}g;
    }
    is( scalar @stale, 0,
        'no container unit pins a stale decode_cer:<version> image tag' )
        or diag( "pinned version tags (use :latest):\n  " . join( "\n  ", @stale ) );

    my $mu = slurp("$dir/container/decode_cer.container");
    SKIP: {
        skip 'no decode_cer.container', 1 unless defined $mu;
        like( $mu, qr{^Image=localhost/decode_cer:latest\s*$}m,
              'the main Quadlet unit tracks the :latest image tag' );
    }
}

done_testing();
