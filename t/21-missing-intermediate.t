#
# t/21-missing-intermediate.t - _missing_intermediates(): the online check's
# "server did not send the full chain" detector. Given what a server served and
# what had to be backfilled from the cache, it must flag every NON-self-signed
# backfilled cert (a missing intermediate) and name who still needs it, while
# ignoring a backfilled self-signed root (clients ship roots).
#
# The production code parses with Crypt::X509; the harness ships only a no-op
# stub, so this test supplies a small functional fake keyed off a synthetic DER
# string of the form  "S:<subject DN>|I:<issuer DN>".
#
use strict;
use warnings;
use Test::More;
use FindBin ();

# Functional fake parser - defined before load_decls so the extracted subs bind
# to it. Only the accessors _missing_intermediates / _self_signed / _cn_of_der
# touch are implemented.
{
    package Crypt::X509;
    sub new {
        my ( $class, %a ) = @_;
        my $der = $a{cert} // '';
        my ( $s ) = $der =~ /S:([^|]*)/;
        my ( $i ) = $der =~ /I:([^|]*)/;
        $s = '' unless defined $s;
        $i = '' unless defined $i;
        return bless { s => $s, i => $i }, $class;
    }
    sub error   { return '' }
    sub Subject { my $s = $_[0]{s}; return length $s ? [ split /,/, $s ] : [] }
    sub Issuer  { my $i = $_[0]{i}; return length $i ? [ split /,/, $i ] : [] }
    sub subject_cn {
        my $s = $_[0]{s};
        return $1 if $s =~ /CN=([^,]+)/i;
        return '';
    }
}

require "$FindBin::Bin/testlib.pl";

main::load_decls(
    'sub _missing_intermediates',
    'sub _self_signed',
    'sub _cn_of_der',
    'sub _dnkey',
);

# DER builder for the fake.
sub der { my ( $subj, $iss ) = @_; "S:$subj|I:$iss" }

my $leaf  = der( 'CN=www.example.com', 'CN=Example Intermediate CA' );
my $inter = der( 'CN=Example Intermediate CA', 'CN=Example Root CA' );
my $root  = der( 'CN=Example Root CA', 'CN=Example Root CA' );          # self-signed

#--- server sent leaf only; intermediate (and root) backfilled ------------
{
    my $m = _missing_intermediates( [ $leaf ], [ $inter, $root ] );
    is( scalar @$m, 1, 'one missing intermediate flagged (root ignored)' );
    is( $m->[0]{cn}, 'Example Intermediate CA', 'names the missing intermediate' );
    is( $m->[0]{needed_by}, 'www.example.com',
        'names the served cert that still needs it' );
}

#--- server sent leaf + intermediate; only root backfilled ----------------
{
    my $m = _missing_intermediates( [ $leaf, $inter ], [ $root ] );
    is( scalar @$m, 0, 'complete chain (bar the root) -> no warning' );
}

#--- server sent the whole chain incl. root; nothing backfilled -----------
{
    my $m = _missing_intermediates( [ $leaf, $inter, $root ], [] );
    is( scalar @$m, 0, 'full chain served -> no warning' );
}

#--- two intermediates both missing --------------------------------------
{
    my $leaf2  = der( 'CN=host', 'CN=Sub CA' );
    my $sub    = der( 'CN=Sub CA', 'CN=Mid CA' );
    my $mid    = der( 'CN=Mid CA', 'CN=Root' );
    my $root2  = der( 'CN=Root', 'CN=Root' );
    my $m = _missing_intermediates( [ $leaf2 ], [ $sub, $mid, $root2 ] );
    is( scalar @$m, 2, 'both missing intermediates flagged' );
    my %cn = map { $_->{cn} => $_->{needed_by} } @$m;
    is( $cn{'Sub CA'}, 'host', 'Sub CA is the issuer of the served leaf' );
    ok( exists $cn{'Mid CA'}, 'Mid CA flagged too' );
    is( $cn{'Mid CA'}, '', 'Mid CA has no served child (needed_by empty)' );
}

#--- a backfilled self-signed cert is never a "missing intermediate" -------
{
    my $m = _missing_intermediates( [ $leaf ], [ $root ] );
    is( scalar @$m, 0, 'a lone backfilled root is not reported' );
}

done_testing();
