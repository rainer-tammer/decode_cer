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
    PREREQ_PM => {
        'CGI'                   => 0,          # CGI / mod_perl request handling
        'Crypt::X509'           => 0,          # pure-Perl certificate parser
        'Crypt::OpenSSL::X509'  => 0,          # serial/modulus/fingerprints
    },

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
                recommends => {
                    'Crypt::OpenSSL::PKCS12' => 0,  # PKCS#12 / PFX read + build
                    'Crypt::PKCS10'          => 0,  # decode certificate requests
                    'Crypt::X509::CRL'       => 0,  # decode CRLs
                    'CryptX'                 => 0,  # Crypt::PK::* trust verify + Crypt::PRNG CSPRNG
                    'LWP::UserAgent'         => 0,  # CRL / OCSP / online-check fetch
                    'URI'                    => 0,  # SSRF guard + IP pinning
                    'Math::BigInt'           => 0,  # large CRL serials
                },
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
    return <<'MAKE';
# Render the documentation with the bundled Perl renderer (core modules only):
# README.md -> README.html + README, and CHANGELOG.md -> CHANGELOG.html + CHANGELOG.
doc ::
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer README.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer CHANGELOG.md
	$(FULLPERL) render-doc.pl --version=$(VERSION) --brand=decode_cer CONTAINER.install.md

# Optional: build the Podman container image. Purely additive - it does not
# affect the normal AIX/Linux install of the tool. Assembles its build context
# and output under ./container/build (safe to delete). Needs podman + curl.
container ::
	cd container && TAG=$(VERSION) ./build.sh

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
