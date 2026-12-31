#
# t/00-compile.t - Syntax-check every Perl source file in the distribution with "perl -c".
# A file whose compilation fails only because an optional runtime module is
# not installed on this host is skipped (not failed), so "make test" is
# meaningful both on the deployment server and on a bare build box.
#

use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file

my @files = qw(
    decode_cer.mpl
    diag_cache.pl
    prime_trust.pl
    crl_proxy_test.pl
    render-doc.pl
    Makefile.PL
);

# What this run is made with, once at its start: a report of a failure should
# carry it.
{
    my $o = main::find_openssl();
    my ($v) = $o ? ( `"$o" version 2>&1` // '' ) =~ /^([^\r\n]+)/ : ();
    my $m = sub { my ($n) = @_; ( my $p = "$n.pm" ) =~ s{::}{/}g; no strict 'refs';
                  return "$n " . ( eval { require $p; ${"${n}::VERSION"} } // 'not installed' ) };
    diag( sprintf "Perl %vd on %s, %s", $^V, $^O, join ', ', map { $m->($_) } qw(CryptX Crypt::X509 Crypt::OpenSSL::X509 PDF::API2) );
    diag( $o ? "OpenSSL of the tests: $o (" . ( $v // 'does not run' ) . ')' : 'OpenSSL of the tests: none found' );
}

for my $f (@files)
{
    if ( !-e $f )
    {
        fail("$f exists");
        next;
    }
    my $out = `"$^X" -c "$f" 2>&1`;
  SKIP: {
        skip( "$f: a required module is not installed on this host", 1 )
            if $out =~ /Can't locate \S+ in \@INC/;
        like( $out, qr/syntax OK/, "$f compiles" )
            or diag($out);
    }
}

done_testing();
