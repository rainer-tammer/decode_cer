#!/usr/bin/perl
#
# Makefile.PL for decode_cer - a Perl CGI / mod_perl X.509 tool.
#
# This is NOT a CPAN module: there is nothing to compile and nothing to
# install into the Perl library tree.  The Makefile exists only to provide
# convenient targets:
#
#   perl Makefile.PL     generate the Makefile
#   make                 (no-op build; present so the usual flow works)
#   make test            syntax-check every Perl source file
#   make doc             render README.md + CHANGELOG.md -> .html + plain text
#   make install         print where to copy the files (copies nothing)
#
# Copyright (C) 2021-2026 Rainer Tammer.  GPLv3 or later.

use strict;
use warnings;
use ExtUtils::MakeMaker;

# --- single source of truth for the non-core modules decode_cer loads directly.
# HARD    = the tool will not start without them (also fed to PREREQ_PM, so
#           MakeMaker flags them like any CPAN distribution).
# FEATURE = each enables one feature and the tool degrades gracefully without it
#           (also fed to runtime `recommends`).
# The post-WriteMakefile block (Linux) reports any that are missing, so a native
# non-container install sees the gaps that `recommends` modules otherwise hide.
my @HARD = (
    [ 'CGI'                  => 'CGI / mod_perl request handling' ],
    [ 'Crypt::X509'          => 'pure-Perl certificate parser' ],
    [ 'Crypt::OpenSSL::X509' => 'serial / modulus / fingerprints' ],
);
my @FEATURE = (
    [ 'CryptX'                 => 'private-key decode, trust verify, CSPRNG' ],
    [ 'Crypt::OpenSSL::PKCS12' => 'PKCS#12 / PFX read + build' ],
    [ 'Crypt::PKCS10'          => 'CSR (PKCS#10) decode' ],
    [ 'Crypt::X509::CRL'       => 'CRL decode' ],
    [ 'LWP::UserAgent'         => 'CRL / OCSP / AIA / online-check fetch' ],
    [ 'URI'                    => 'SSRF guard + IP pinning on outbound fetches' ],
    [ 'Math::BigInt'           => 'large CRL serial numbers' ],
);

sub _module_available {
    my ($mod) = @_;
    ( my $pm = $mod ) =~ s{::}{/}g;
    return eval { require "$pm.pm"; 1 } ? 1 : 0;
}

WriteMakefile(
    NAME             => 'decode_cer',
    VERSION_FROM     => 'decode_cer.mpl',     # single source: our $VERSION
    ABSTRACT         => 'X.509 certificate / CSR / CRL / private-key decoder and '
                      . 'PEM<->PFX converter (Perl CGI / mod_perl)',
    AUTHOR           => 'Rainer Tammer <tammer@tammer.net>',
    LICENSE          => 'gpl_3',
    MIN_PERL_VERSION => '5.014',              # uses the s///r non-destructive subst
    PL_FILES         => {},
    EXE_FILES        => [],
    PM               => {},                    # nothing installed into site_perl

    CONFIGURE_REQUIRES => {
        'ExtUtils::MakeMaker' => '6.64',       # for TEST_REQUIRES / META_MERGE 2.0
    },

    # Hard runtime requirements - the tool will not start without these.
    # `perl Makefile.PL` warns about any that are missing, just like a normal
    # CPAN distribution. (MIME::Base64, Digest::*, Storable, File::*, POSIX,
    # Socket, IO::* and Time::* are Perl core and are not listed.)
    PREREQ_PM => { map { $_->[0] => 0 } @HARD },

    TEST_REQUIRES => {
        'Test::More' => 0,
        'File::Temp' => 0,
    },

    # Optional modules: each enables a feature and the tool degrades gracefully
    # without it. Install them with  cpanm --installdeps --with-recommends .
    META_MERGE => {
        'meta-spec' => { version => 2 },
        resources   => {
            homepage   => 'https://github.com/rainer-tammer/decode_cer',
            repository => {
                type => 'git',
                url  => 'https://github.com/rainer-tammer/decode_cer.git',
                web  => 'https://github.com/rainer-tammer/decode_cer',
            },
            bugtracker => {
                web => 'https://github.com/rainer-tammer/decode_cer/issues',
            },
        },
        prereqs => {
            runtime => {
                recommends => { map { $_->[0] => 0 } @FEATURE },
            },
        },
    },

    test      => { TESTS => 't/*.t' },
    dist      => { COMPRESS => 'gzip -9f', SUFFIX => 'gz' },
    clean     => { FILES => 'Makefile.old decode_cer-*.tar.gz' },

    # Empty-by-default macros so the openssl-backed tests can be pointed at a
    # specific binary (e.g. the AIX /usr/local/openssl 3.5.x build):
    #     make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl
    # MY::test (below) forwards them into the test-harness environment.
    macro     => { DECODE_CER_OPENSSL => '', DECODE_CER_KEYTOOL => '' },
);

# --- native-install module check (Linux) -----------------------------------
# After the Makefile is written, report every direct non-core module that is not
# installed. MakeMaker already warns about the hard PREREQ_PM ones, but the
# `recommends` feature modules are NOT checked by `perl Makefile.PL`, so a native
# (non-container) install would otherwise miss them silently. Informational only:
# it never aborts - the tool degrades gracefully, and the container image ships
# the full set regardless. Gated to Linux, where native non-container installs
# are expected; AIX and other platforms are left untouched.
if ( $^O eq 'linux' ) {
    my @miss_hard    = grep { !_module_available( $_->[0] ) } @HARD;
    my @miss_feature = grep { !_module_available( $_->[0] ) } @FEATURE;

    if ( @miss_hard || @miss_feature ) {
        my $bar = '-' x 70;
        print "\n$bar\n";
        print "decode_cer: missing Perl modules (not installed on this host)\n";
        print "$bar\n";
        if (@miss_hard) {
            print "\nREQUIRED (the tool will not start until these are installed):\n";
            printf "  %-24s  %s\n", $_->[0], $_->[1] for @miss_hard;
        }
        if (@miss_feature) {
            print "\nOPTIONAL (each missing one disables only its own feature):\n";
            printf "  %-24s  %s\n", $_->[0], $_->[1] for @miss_feature;
        }
        print "\nInstall the complete set (required + recommended) with:\n";
        print "    cpanm --installdeps --with-recommends .\n";
        print "or install the modules listed above via your OS packager or cpan.\n";
        print "$bar\n\n";
    }
    else {
        print "\ndecode_cer: all required and optional Perl modules are present.\n\n";
    }
}

# Forward the DECODE_CER_OPENSSL / DECODE_CER_KEYTOOL make-macros into the
# environment of the test harness, so `make test DECODE_CER_OPENSSL=/path` runs
# the openssl-backed tests against that binary. Empty values are harmless (the
# resolver in t/testlib.pl treats '' as "not set" and falls back to the usual
# locations / $PATH). The env-prefix form works without this override too:
#     DECODE_CER_OPENSSL=/path prove -I. t/
{
    package MY;        # so SUPER:: resolves against MakeMaker's MM class
    sub test
    {
        my $self = shift;
        my $out  = $self->SUPER::test(@_);
        $out =~ s/(PERL_DL_NONLAZY=1 )/${1}DECODE_CER_OPENSSL="\$(DECODE_CER_OPENSSL)" DECODE_CER_KEYTOOL="\$(DECODE_CER_KEYTOOL)" /g;
        return $out;
    }
}

# --- extra target: make doc ------------------------------------------------
sub MY::postamble
{
    my $doc = <<'MAKE';
# Render the documentation with the bundled Perl renderer (core modules only):
# README.md -> README.html + README, and CHANGELOG.md -> CHANGELOG.html + CHANGELOG.
doc ::
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer README.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer CHANGELOG.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer CONTAINER.install.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer Features.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer INSTALL-additional-Perl-modules-SLES15-SP7.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer help-pdf.md

# Optional: regenerate the printable A3 diagram PDFs under ./help from the
# mermaid blocks in README.md. Guarded - needs mermaid-cli (mmdc) + a Chrome
# binary on the build host (NOT on AIX/SLES or the container runtime); it is
# skipped with a notice otherwise. The committed ./help/*.pdf are shipped as-is;
# run this only after changing the README diagrams. See help-pdf.md.
help-pdf ::
	sh tools/gen-help-pdf.sh
MAKE

    # The container build/deploy targets are Linux + podman only (preflight.sh
    # enforces that at run time). They also use GNU make's `?=` operator, which
    # AIX make cannot parse - emitting them on AIX would break `make`, `make test`
    # and `make install` for the native build. So add them only on Linux; every
    # other platform (AIX included) gets a Makefile with just the `doc` target.
    return $doc if $^O ne 'linux';

    return $doc . <<'MAKE';

# Optional: build the Podman container image. Purely additive - it does not
# affect the normal AIX/Linux install of the tool. Assembles its build context
# and output under ./container/build (safe to delete). Needs podman + curl.
#
# Pass-through knobs, so `make container` mirrors calling ./build.sh directly.
# Override on the command line or via the environment:
#     make container WITH_JAVA=0           # omit the JRE (no JKS tab, smaller image)
#     make container OPENSSL_SHA256=<hex>  # verify the OpenSSL source checksum
#     make container BUILD_FORMAT=oci      # OCI image (drops the HEALTHCHECK)
#
# The ubi9 base image is pinned to an immutable digest automatically: `make
# container` pulls the base tag, resolves its current registry digest and builds
# every layer against that snapshot (shown as "pinned: ...@sha256:..." in the
# log). Override the pinning:
#     make container BASE_IMAGE=registry.access.redhat.com/ubi9/ubi@sha256:<hex>
#                                          # build against an exact digest you chose
#     make container PIN_BASE=0            # no pinning (build straight from :latest,
#                                          # e.g. an air-gapped host with a local base)
WITH_JAVA      ?= 1
OPENSSL_SHA256 ?=
BUILD_FORMAT   ?= docker
BASE_IMAGE     ?=
PIN_BASE       ?=
SCOPE          ?=
PURGE          ?=

container ::
	cd container && TAG=$(VERSION) WITH_JAVA=$(WITH_JAVA) OPENSSL_SHA256='$(OPENSSL_SHA256)' BUILD_FORMAT=$(BUILD_FORMAT) BASE_IMAGE='$(BASE_IMAGE)' PIN_BASE='$(PIN_BASE)' ./build.sh

# Deploy the container service: create /etc/decode_cer (config + env, kept if
# already present), install the Quadlet units + the control script, daemon-reload.
# SCOPE=system (/etc/containers/systemd + systemctl) or SCOPE=user (~/.config +
# systemctl --user); default is system when root, user otherwise. It does NOT
# build the image (run `make container` first) or start the service (provide the
# TLS cert and edit the config first - the installer prints the next steps).
container_install ::
	cd container && SCOPE='$(SCOPE)' ./install.sh install

# Interactively set the important values in /etc/decode_cer/decode_cer.env and
# decode_cer.cfg (shows the current/default for each; Enter keeps it). Seeds the
# files from the templates first if missing. Run it after container_install.
container_configure ::
	cd container && ./configure.sh

# Undo container_install: stop the service, remove the units + control script.
# Your config, certs and the cache volume are KEPT unless PURGE=1.
#     make container_uninstall PURGE=1    # also delete /etc/decode_cer + the volume
container_uninstall ::
	cd container && SCOPE='$(SCOPE)' PURGE='$(PURGE)' ./install.sh uninstall

MAKE
}

# --- make install: print instructions, install nothing ---------------------
sub MY::install
{
    return <<'MAKE';
install ::
	@$(NOECHO) $(FULLPERL) -e 'local(@ARGV,$$/) = ("INSTALL"); print <>;'

MAKE
}
