#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : Makefile.PL                                                         #
# Purpose: - generate the Makefile for the test, doc, help-pdf and container   #
#            targets (nothing is compiled or installed)                        #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2021-2027 by Rainer Tammer.                                    #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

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
    [ 'PDF::API2'              => 'PDF report export (decode / PFX / JKS / online)' ],
    [ 'Crypt::Argon2'          => 'encrypted PuTTY PPK v3 files in the SSH Key-tools, to write and to read (ENABLE_SSH_KEY)' ],
);

#------------------------------------------------------------------------------#
# function name: _module_available()                                           #
#                                                                              #
# True when a Perl module can be loaded.                                       #
#------------------------------------------------------------------------------#
sub _module_available {
    my ($mod) = @_;
    ( my $pm = $mod ) =~ s{::}{/}g;
    return eval { require "$pm.pm"; 1 } ? 1 : 0;
}

WriteMakefile(
    NAME             => 'decode_cer',
    VERSION_FROM     => 'decode_cer.mpl',     # single source: our $VERSION
    ABSTRACT         => 'Self-hosted inspection toolbox for X.509 certificates, keystores '
                      . '(PFX, JKS/JCEKS), JOSE (JWK/JWT), OpenPGP public keys, SSH '
                      . 'keys/certificates and live TLS/SSH handshakes (Perl CGI / mod_perl)',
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

    # Empty-by-default macro so the openssl-backed tests can be pointed at a
    # specific binary (e.g. the AIX /usr/local/openssl 3.5.x build):
    #     make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl
    # MY::test (below) forwards it into the test-harness environment.
    macro     => { DECODE_CER_OPENSSL => '' },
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

# --- openssl probe (advisory) ----------------------------------------------
# Report which openssl the test suite will resolve, and - when it is old - nudge
# the admin to install a modern build at the recommended AIX location. This is
# purely informational: the suite still runs on an old openssl via its portable
# fixtures (CSR + `x509 -req -extfile`), and the runtime resolver in
# t/testlib.pl auto-picks /usr/local/openssl/bin/openssl ahead of the system
# binary, so this never changes how tests find openssl - it only advises. The
# recommended build is OpenSSL >= 3.5.10 at /usr/local/openssl (see the README
# "Building a private OpenSSL 3.x on AIX" chapter); `-addext`, tlsfeature names
# and the 3.x provider model need >= 1.1.1 / 3.x, and AIX 7.2 ships only 1.0.2.
{
    my ($REC_MAJ, $REC_MIN, $REC_PATCH) = (3, 5, 10);  # recommended minimum: what the container image carries
    # Resolve the same order as t/testlib.pl find_openssl(), private build first.
    my $bin = '';
    for my $c ( $ENV{DECODE_CER_OPENSSL}, $ENV{OPENSSL},
                '/usr/local/openssl/bin/openssl', '/usr/bin/openssl',
                '/opt/freeware/bin/openssl', '/usr/local/bin/openssl' ) {
        next unless defined $c && length $c && -x $c;
        $bin = $c; last;
    }
    if ( !$bin ) {
        my $w = `which openssl 2>/dev/null`;
        $bin = $1 if defined $w && $w =~ /(\S+)/ && -x $1;
    }

    my ( $ver, $maj, $min, $patch );
    if ( $bin ) {
        my $v = `"$bin" version 2>/dev/null`;
        if ( defined $v && $v =~ /OpenSSL\s+(\d+)\.(\d+)\.(\d+)/ ) {
            ( $maj, $min, $patch ) = ( $1, $2, $3 );
            $ver = "$1.$2.$3";
        }
    }

    # Two tiers. A build older than 1.1.1 (AIX 7.2's 1.0.2) cannot do -addext /
    # tlsfeature at all - the real problem, worth a loud block. A modern build
    # that is merely older than the deployed 3.5.10 only gets a one-line parity
    # note; >= 3.5.10 (or anything new enough) is confirmed quietly.
    my $cmp = sub { my ($a,$b,$c,$x,$y,$z)=@_; $a<=>$x || $b<=>$y || $c<=>$z };
    my $too_old = defined $maj ? $cmp->($maj,$min,$patch, 1,1,1) < 0 : 1;  # < 1.1.1 or unknown
    my $below_rec = defined $maj
                  ? $cmp->($maj,$min,$patch, $REC_MAJ,$REC_MIN,$REC_PATCH) < 0 : 1;
    my $rec = "$REC_MAJ.$REC_MIN.$REC_PATCH";

    if ( $too_old ) {
        my $bar  = '-' x 70;
        my $have = $bin ? ( $ver ? "$ver at $bin" : "an unrecognised build at $bin" )
                        : 'none found on this host';
        print "\n$bar\n";
        print "decode_cer: no modern openssl for the test suite (have: $have)\n";
        print "$bar\n";
        print "Recommended: install OpenSSL >= $rec to /usr/local/openssl\n";
        print "(AIX 7.2 ships only 1.0.2, which lacks -addext / tlsfeature; see the README\n";
        print "\"Building a private OpenSSL 3.x on AIX\" chapter). The runtime resolver prefers\n";
        print "/usr/local/openssl/bin/openssl automatically once it is installed.\n";
        print "The test suite still passes on 1.0.2 (it uses portable fixtures), but some\n";
        print "version-sensitive checks have reduced fidelity. You can also point the suite\n";
        print "at a specific build:\n";
        print "    make test DECODE_CER_OPENSSL=/usr/local/openssl/bin/openssl\n";
        print "$bar\n\n";
    }
    elsif ( $below_rec ) {
        print "decode_cer: the test suite is using openssl $ver (at $bin).\n";
        print "Deployment uses OpenSSL >= $rec. Installing $rec or newer to\n";
        print "/usr/local/openssl would let the suite use it automatically (the resolver\n";
        print "prefers /usr/local/openssl/bin/openssl when present), so the tests run\n";
        print "against the same openssl as production. Optional - the suite also passes\n";
        print "on $ver.\n\n";
    }
    else {
        print "decode_cer: test openssl is $ver at $bin (>= $rec).\n\n";
    }
}

# Forward the DECODE_CER_OPENSSL make-macro into the
# environment of the test harness, so `make test DECODE_CER_OPENSSL=/path` runs
# the openssl-backed tests against that binary. Empty values are harmless (the
# resolver in t/testlib.pl treats '' as "not set" and falls back to the usual
# locations / $PATH). The env-prefix form works without this override too:
#     DECODE_CER_OPENSSL=/path prove -I. t/
{
    package MY;        # so SUPER:: resolves against MakeMaker's MM class

#------------------------------------------------------------------------------#
# function name: MY::test()                                                    #
#                                                                              #
# MakeMaker override of the test target: passes DECODE_CER_OPENSSL through to  #
# the test run.                                                                #
#------------------------------------------------------------------------------#
    sub test
    {
        my $self = shift;
        my $out  = $self->SUPER::test(@_);
        $out =~ s/(PERL_DL_NONLAZY=1 )/${1}DECODE_CER_OPENSSL="\$(DECODE_CER_OPENSSL)" /g;
        return $out;
    }
}

# --- extra target: make doc ------------------------------------------------

#------------------------------------------------------------------------------#
# function name: MY::postamble()                                               #
#                                                                              #
# Extra targets appended to the generated Makefile: doc (render the            #
# documentation) and help-pdf (the A3 diagram PDFs); on Linux also container,  #
# container_test, container_install, container_configure and                   #
# container_uninstall.                                                         #
#------------------------------------------------------------------------------#
sub MY::postamble
{
    my $doc = <<'MAKE';
# Render the documentation with the bundled Perl renderer (core modules only):
# README.md -> README.html + README, and CHANGELOG.md -> CHANGELOG.html + CHANGELOG.
doc ::
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help README.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help DEVELOPER.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help CHANGELOG.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help COPYING.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help CONTAINER.install.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help CONTAINER.publish.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help Features.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help SECURITY.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help style.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help INSTALL-additional-Perl-modules-SLES15-SP7.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help help-pdf.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help test-cert/README-test-cert.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer --served-in=help reference-material/README-reference-material.md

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
OPENSSL_SHA256 ?=
BUILD_FORMAT   ?= docker
BASE_IMAGE     ?=
PIN_BASE       ?=
SCOPE          ?=
PURGE          ?=
IMAGE          ?= decode_cer
CONTAINER_ENGINE ?= podman

container ::
	cd container && TAG=$(VERSION) OPENSSL_SHA256='$(OPENSSL_SHA256)' BUILD_FORMAT=$(BUILD_FORMAT) BASE_IMAGE='$(BASE_IMAGE)' PIN_BASE='$(PIN_BASE)' ./build.sh

# Run the full test suite INSIDE the built image, against the real runtime it
# ships (the Perl modules linked as deployed, OpenSSL 3.5.x, perl-core's prove).
# This is where the end-to-end tests that need Crypt::OpenSSL::X509 (t/89) and the
# live decode pipeline actually exercise - `make test` on a build host only runs
# the module-free checks. Build the image first (`make container`). The source
# tree is mounted at /src; nothing in the image is modified. On SELinux hosts add
# :Z to the mount if the bind is denied. Override the image/engine if needed:
#     make container_test IMAGE=decode_cer CONTAINER_ENGINE=podman
container_test ::
	$(CONTAINER_ENGINE) run --rm -v "$(CURDIR)":/src -w /src --entrypoint /bin/sh \
	  $(IMAGE):$(VERSION) -c 'PATH=/usr/local/openssl/bin:$$PATH exec prove -Ilib t/'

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

#------------------------------------------------------------------------------#
# function name: MY::install()                                                 #
#                                                                              #
# Replace make install: print INSTALL.md instead of installing anything.       #
#------------------------------------------------------------------------------#
sub MY::install
{
    return <<'MAKE';
install ::
	@$(NOECHO) $(FULLPERL) -e 'local(@ARGV,$$/) = ("INSTALL.md"); print <>;'

MAKE
}
