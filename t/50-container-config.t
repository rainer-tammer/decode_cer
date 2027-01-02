#!/usr/bin/perl
# t/50-container-config.t - lint the shipped container configuration files so a
# regression like the 1.0.4 Apache syntax error (N2) or a stale kube ConfigMap
# (N3) is caught here instead of at deploy time.
use strict;
use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();
use File::Temp ();

my $dir = "$FindBin::Bin/..";
sub slurp { my $p = shift; open my $f, '<', $p or return undef; local $/; <$f> }

# These are text-lint checks on the shipped container/ configuration files
# (Containerfile, Apache conf, Quadlet units, kube manifest, entrypoint, ...)
# and on the container targets of the generated Makefile. Two gates:
#
#  1. Linux only. The image can only be built on Linux (container/preflight.sh
#     refuses anything else) and Makefile.PL emits the container targets on
#     Linux only, because they use GNU make's `?=`, which AIX make cannot parse.
#     On a native-only platform such as AIX the generated Makefile therefore has
#     no `container` / `container_test` target and these checks do not apply -
#     `make test` must still pass there.
#  2. The container config must be in the tree. Do NOT gate on podman being in
#     PATH: `make container_test` runs this suite inside the image, where podman
#     is deliberately absent, and the lint has to run exactly there.
if ( $^O ne 'linux' ) {
    plan skip_all => "container tests apply to Linux only (this is $^O)";
}
unless ( -d "$dir/container" && -f "$dir/container/httpd-decode_cer.conf" ) {
    plan skip_all => 'container configuration files are not present in this tree';
}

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
    # mod_cgid: without a limit of its own for the script, TimeOut ends a page that is still being worked on
    my ($script) = $httpd =~ /^\s*CGIDScriptTimeout\s+(\d+)\s*$/m;
    my ($budget) = main::tool_src() =~ /^our \$REQ_BUDGET\s*=\s*(\d+);/m;
    cmp_ok( $script // 0, '>', $budget, "the web server waits longer for the script than the request budget ($budget s)" );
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
for my $cfgfile (qw(container/decode_cer.base.cfg container/decode_cer-kube.yaml)) {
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
    skip 'no Makefile.PL', 4 unless defined $mpl;
    like( $mpl, qr/return \$doc if \$\^O ne 'linux'/,
          'Makefile.PL emits the container postamble only on Linux' );
    like( $mpl, qr/BUILD_FORMAT\s+\?=/,
          'the Linux-only block still carries the GNU-make knobs' );
    # the tool needs no Java: no JRE in the image, no knob for one
    unlike( $mpl, qr/WITH_JAVA/, 'Makefile.PL has no WITH_JAVA knob any more' );
    my $cf = slurp("$dir/container/Containerfile") // '';
    my $bs = slurp("$dir/container/build.sh") // '';
    unlike( "$cf\n$bs", qr/WITH_JAVA|openjdk|jks_probe/, 'the image is built without a JRE and without the keytool probe' );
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
my $basec  = slurp("$dir/container/decode_cer.base.cfg");
SKIP: {
    skip 'no container files', 6 unless defined $cfile && defined $ofile
                                     && defined $enumc && defined $cfgc && defined $basec;
    like( $ofile, qr/enable-ssl3\b.*enable-ssl3-method\b/s,
          'OpenSSL build enables the SSLv3 method for legacy-protocol probing' );
    like( $ofile, qr/enable-weak-ssl-ciphers\b/,
          'OpenSSL build enables the weak (legacy) ciphers' );
    like( $cfile, qr{COPY\s+openssl-tls-enum\.cnf\s+/usr/local/openssl/ssl/openssl-tls-enum\.cnf},
          'the permissive enumeration config is installed into the image' );
    like( $basec, qr{^\s*TLS_ENUM_OPENSSL_CONF\s*=\s*/usr/local/openssl/ssl/openssl-tls-enum\.cnf\s*$}m,
          'the base cfg points TLS_ENUM_OPENSSL_CONF at the shipped config' );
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

#--- S8 hardening is present in the shipped container files -------------------
{
    for my $f (qw(decode_cer.container decode_cer-prime.container)) {
        my $c = slurp("$dir/container/$f");
        SKIP: {
            skip "no $f", 2 unless defined $c;
            like( $c, qr/^NoNewPrivileges=true/m, "$f sets NoNewPrivileges" );
            like( $c, qr/^DropCapability=all/m,   "$f drops all capabilities by default" );
        }
    }

    my $ep = slurp("$dir/container/entrypoint.sh");
    SKIP: {
        skip 'no entrypoint.sh', 1 unless defined $ep;
        my @rchown = grep { /^\s*[^#]*\bchown\s+-R/ } split /\n/, $ep;
        is( scalar @rchown, 0, 'entrypoint.sh has no root-run recursive chown command' )
            or diag( "recursive chown still present:\n  " . join( "\n  ", @rchown ) );
    }

    my $bs = slurp("$dir/container/build.sh");
    SKIP: {
        skip 'no build.sh', 5 unless defined $bs;
        like( $bs, qr/refusing to build/, 'build.sh refuses an unverified OpenSSL tarball' );
        unlike( $bs, qr/skipping checksum verification/,
                'build.sh no longer skips checksum verification' );

        # S8 base-image digest pinning: build.sh resolves the base tag to a
        # registry digest (RepoDigests) and pins BASE_IMAGE before building.
        like( $bs, qr/pin_base_image\s*\(\)/,
              'build.sh defines pin_base_image' );
        like( $bs, qr/RepoDigests/,
              'build.sh resolves the base image via RepoDigests (digest pin)' );
        like( $bs, qr/PIN_BASE/,
              'build.sh honours PIN_BASE (opt-out)' );
        # A pre-pinned @sha256 BASE_IMAGE is used verbatim (no lookup).
        like( $bs, qr/\*\@sha256:\*/,
              'build.sh passes a pre-pinned @sha256 base image through unchanged' );
        # The base image identity (repo:tag, with the volatile @sha256 digest
        # deliberately stripped - see build.sh) is folded into the OpenSSL
        # base-image cache key as BASE_ID, so changing the base tag or family
        # rebuilds the OpenSSL layer while a moved UBI patch digest reuses it.
        like( $bs, qr/RECIPE_HASH=.*[\s\S]{0,200}BASE_ID/,
              'the OpenSSL recipe hash includes the base image identity (BASE_ID)' );
    }

    my $mk = slurp("$dir/Makefile");
    SKIP: {
        skip 'no Makefile', 2 unless defined $mk;
        like( $mk, qr/container ::[\s\S]{0,400}BASE_IMAGE=.*PIN_BASE=/,
              'make container forwards BASE_IMAGE and PIN_BASE to build.sh' );
        like( $mk, qr/container_test ::[\s\S]{0,300}prove -Ilib/,
              'make container_test runs the suite inside the image with prove' );
    }

    # install.sh: after an update over a RUNNING service, the "Next" steps must
    # advise a restart (scope-aware), not a start, since a running service keeps
    # its old container until restarted.
    my $ins = slurp("$dir/container/install.sh");
    SKIP: {
        skip 'no install.sh', 2 unless defined $ins;
        like( $ins, qr/is-active --quiet "\$SERVICE"/,
              'install.sh checks whether the service is already running' );
        like( $ins, qr/\$SCTL restart \$SERVICE/,
              'the restart hint uses the scope-aware $SCTL (systemctl / --user)' );
    }

    # S8 read-only root FS: the Quadlet unit enables it with tmpfs for the three
    # root-FS paths that must stay writable, and the entrypoint recreates the
    # Apache runtime dir that a tmpfs /run masks.
    my $unit = slurp("$dir/container/decode_cer.container");
    my $ent  = slurp("$dir/container/entrypoint.sh");
    SKIP: {
        skip 'no unit/entrypoint', 3 unless defined $unit && defined $ent;
        like( $unit, qr/^ReadOnly=true$/m, 'Quadlet unit sets ReadOnly=true' );
        ok( $unit =~ /^Tmpfs=\/run$/m
             && $unit =~ /^Tmpfs=\/tmp$/m
             && $unit =~ /^Tmpfs=\/var\/log\/httpd$/m,
            'tmpfs mounts for /run, /tmp and /var/log/httpd are all present' );
        like( $ent, qr{install -d[^\n]*\/run\/httpd},
              'entrypoint recreates /run/httpd (masked by a tmpfs /run)' );
    }

    # The read-only-FS probe's container gate needs these env vars at the CGI,
    # and the probe master switch ships disabled.
    my $hc  = slurp("$dir/container/httpd-decode_cer.conf");
    my $env = slurp("$dir/container/decode_cer.env.container");
    SKIP: {
        skip 'no httpd conf / env file', 2 unless defined $hc && defined $env;
        like( $hc, qr/PassEnv\s+DECODE_CER_IN_CONTAINER\s+DECODE_CER_RWPROBE/,
              'httpd forwards IN_CONTAINER and RWPROBE to the CGI' );
        like( $env, qr/^DECODE_CER_RWPROBE=0$/m,
              'the probe master switch ships at 0 (off) in the env file' );
    }
}

#--- every way to run the primer sees the customer store --------------------------
# CRL priming verifies the CRL of an internal CA with the certificate in the
# customer store. The host-timer unit is a container of its own and needs the
# mount as the web container has it. (The in-container schedule and
# "decode_cer-ctl.sh prime" run inside the web container.)
{
    my $target = '/etc/decode_cer/customer-trusted-ca.d';
    for my $u (qw(decode_cer.container decode_cer-prime.container))
    {
        my $c = slurp("$dir/container/$u");
        like( $c, qr{^Volume=\Q$target\E:\Q$target\E:ro,z$}m, "$u mounts the customer store, read-only" );
    }
}

#--- SELinux labels: shared for what more than one container mounts ----------------
# With :Z Podman labels the files for the container that started last; the web
# container would lose the cache and the configuration as soon as the prime
# unit ran. Only a mount no other unit has may be private.
{
    my ( %by, %opt );
    for my $u (qw(decode_cer.container decode_cer-prime.container decode_cer-ssh-audit.container))
    {
        my $c = slurp("$dir/container/$u");
        while ( $c =~ /^Volume=(\S+?):(\S+?):(\S+)$/mg ) { $by{$2}{$u} = 1; $opt{"$u $2"} = $3 }
    }
    is( scalar( keys %{ $by{'/www/certcache'} } ), 3, 'all three units mount the cache volume' );
    for my $k ( sort keys %opt )
    {
        my ( $u, $t ) = split ' ', $k;
        my $want = keys %{ $by{$t} } > 1 ? 'z' : 'Z';
        my ($lab) = $opt{$k} =~ /(?:^|,)([zZ])(?:,|$)/;
        is( $lab // 'none', $want, "$u, $t: " . ( $want eq 'z' ? 'shared label (another unit mounts it)' : 'private label (this unit only)' ) );
    }
}

# The control script, run with a stand-in for podman that prints its arguments:
# the volumes on a host with and without SELinux.
SKIP: {
    my $ctl = "$dir/container/decode_cer-ctl.sh";
    skip 'no POSIX sh', 8 unless -x '/bin/sh' && -f $ctl;
    my $bin = File::Temp::tempdir( CLEANUP => 1 );
    my $put = sub { my ( $n, $t ) = @_; open my $h, '>', "$bin/$n" or die "$bin/$n: $!"; print $h $t; close $h; chmod 0755, "$bin/$n" };
    $put->( 'podman', qq{#!/bin/sh\n[ "\$1" = run ] || exit 0\nfor a in "\$@"; do echo "\$a"; done\n} );
    for my $se ( 1, 0 )
    {
        $put->( 'selinuxenabled', "#!/bin/sh\nexit " . ( $se ? 0 : 1 ) . "\n" );
        my $out = do { local $ENV{PATH} = "$bin:$ENV{PATH}"; local $ENV{ENV_FILE} = "$bin/none"; `/bin/sh \Q$ctl\E start 2>&1` };
        my @l = split /\n/, $out;
        my %v = map { my ( $s, $t, @o ) = split /:/, $l[ $_ + 1 ]; ( $t => join ':', @o ) } grep { $l[$_] eq '-v' } 0 .. $#l;
        my $name = $se ? 'SELinux host' : 'host without SELinux';
        is( $v{'/www/certcache'} // 'missing',       $se ? 'z' : '',         "ctl script, $name: cache volume" );
        is( $v{'/etc/decode_cer.cfg'} // 'missing',  $se ? 'ro,z' : 'ro',    "ctl script, $name: configuration" );
        is( $v{'/etc/decode_cer/customer-trusted-ca.d'} // 'missing', $se ? 'ro,z' : 'ro', "ctl script, $name: customer store" );
        is( $v{'/etc/decode_cer/tls'} // 'missing',  $se ? 'ro,Z' : 'ro',    "ctl script, $name: TLS key and certificate" );
    }
}

#--- what is fetched at container start: one switch, PRIME_ON_START, for the trust stores and the SSH
#--- ratings table. The block of the entrypoint is run with stand-ins for the three functions it calls.
SKIP: {
    my $ep = slurp("$dir/container/entrypoint.sh");
    skip 'no entrypoint.sh', 17 unless defined $ep;
    my ($block) = $ep =~ /^(#--- in-container download schedule .*?)^if \[ -n "\$\{PRIME_SCHEDULE:-\}" \]; then$/ms;
    ok( defined $block, 'the startup block of the entrypoint is found' ) or skip 'no startup block', 16;
    unlike( $block, qr/^if ssh_audit_enabled; then/m, 'the ratings refresh is not a block of its own beside PRIME_ON_START' );
    require File::Temp;
    my $run = sub {
        my ( $on_start, $ssh ) = @_;
        my $tmp = File::Temp->new( SUFFIX => '.sh' );
        print {$tmp} "run_prime() { echo PRIME; }\nrun_ssh_audit_db() { echo SSHDB; }\nssh_audit_enabled() { [ \"\$SAE\" = 1 ]; }\n$block";
        close $tmp;
        local $ENV{SAE} = $ssh;
        local $ENV{PRIME_ON_START} = $on_start if defined $on_start;
        delete local $ENV{PRIME_ON_START} unless defined $on_start;
        my $out = qx{sh "$tmp" 2>&1};
        $out =~ s/\s+\z//;
        return join ' | ', split /\n/, $out;
    };
    my $used = 'SSH cipher test enabled - using the ratings table of the cache volume (PRIME_ON_START=0: nothing is fetched at startup)';
    my $refr = 'SSH cipher test enabled - refreshing the ratings table at startup (PRIME_ON_START=1)';
    is( $run->( '0', 1 ),   $used, 'PRIME_ON_START=0, SSH cipher test on: nothing is fetched, and the log says which table is used' );
    is( $run->( undef, 1 ), $used, 'PRIME_ON_START not set: the same, 0 is the default' );
    is( $run->( '', 1 ),    $used, 'PRIME_ON_START empty: the same' );
    is( $run->( 'yes', 1 ), $used, 'a value other than 1: the same' );
    is( $run->( '0', 0 ),   '',    'PRIME_ON_START=0, SSH cipher test off: nothing at all' );
    is( $run->( '1', 1 ),   "PRIME | $refr | SSHDB", 'PRIME_ON_START=1, SSH cipher test on: the trust stores, then the ratings table' );
    is( $run->( '1', 0 ),   'PRIME', 'PRIME_ON_START=1, SSH cipher test off: the trust stores only' );
    # a failing download does not stop the start
    {
        my $tmp = File::Temp->new( SUFFIX => '.sh' );
        print {$tmp} "set -e\nrun_prime() { echo PRIME; return 1; }\nrun_ssh_audit_db() { echo SSHDB; return 3; }\nssh_audit_enabled() { true; }\n${block}echo STARTED\n";
        close $tmp;
        local $ENV{PRIME_ON_START} = '1';
        my $out = qx{sh "$tmp" 2>/dev/null};
        is( join( ' ', split /\n/, $out ), 'PRIME SSHDB STARTED', 'both downloads fail: the container still starts' );
    }
    # the seed from the image is independent of the switch
    ok( index( $ep, q{if [ ! -f "$SSH_RATING_DIR/ssh_audit_db.txt" ] && [ -f /opt/decode_cer/data/ssh_audit_db.txt ]; then} ) >= 0,
        'a new cache volume gets the table of the image, whatever PRIME_ON_START says' );
    ok( index( $ep, 'Seed the SSH ratings table' ) < index( $ep, '#--- in-container download schedule' ), '... and before the startup block' );
    # the documents and the sample files say the same
    my $guide = slurp("$dir/CONTAINER.install.md") // '';
    like( $guide, qr/`PRIME_ON_START=1`, also run the downloads once at container start: the\s+trust stores and, while the SSH cipher test is enabled, the SSH ratings\s+table/,
          'CONTAINER.install.md 7.1: the switch covers both downloads' );
    like( $guide, qr/\*\*At startup:\*\* the table follows `PRIME_ON_START`, like the trust stores\./, 'CONTAINER.install.md 7.5: the ratings table follows it' );
    unlike( $guide, qr/refreshes the table\s+once as the container starts, so a freshly started container/, '... and the old rule is gone' );
    like( slurp("$dir/container/decode_cer.env.container") // '', qr/^#PRIME_ON_START=0$/m, 'the env template names the switch with its default' );
    like( slurp("$dir/container/decode_cer-kube.yaml") // '', qr/name: PRIME_ON_START\s+# "1": also fetch at container start \(trust stores, SSH ratings table\)/,
          'the kube manifest describes it' );
}

done_testing();
