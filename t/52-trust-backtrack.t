#!/usr/bin/perl
# t/52-trust-backtrack.t - F6: _trust_climb must explore EVERY signing candidate
# and backtrack, so a planted look-alike issuer (same subject+key as the genuine
# intermediate, but issued by an unrelated root) cannot flip a TRUSTED verdict to
# UNTRUSTED. The cert graph is mocked so the pure climb logic is tested without
# openssl.
use strict;
use warnings;
use Test::More;
use FindBin ();
require "$FindBin::Bin/testlib.pl";

main::load_decls('sub _trust_climb');

# --- mock the crypto/lookup helpers _trust_climb calls -------------------------
# treat each certificate as an opaque tag string; _fp is the identity.
no warnings qw(redefine once);
*main::_fp      = sub { $_[0] };
*main::_spki_fp = sub { '' };               # no SPKI shortcut in this scenario

# issuer graph: child tag -> [ issuer tags that sign it ]
our %GRAPH;
our %SELF;                                   # tag -> self-signed?
*main::find_issuer_candidates = sub {
    my ( $cur, $pool ) = @_;
    return @{ $GRAPH{$cur} || [] };
};
use warnings 'redefine';

my $self_signed = sub { $SELF{ $_[0] } ? 1 : 0 };

sub climb {
    my ($leaf, $trusted, $order, $budget) = @_;
    local %GRAPH = %$order;
    local %SELF  = ( real_root => 1, unrelated_root => 1 );
    my %tf = map { $_ => 1 } @$trusted;
    my %seen = ( $leaf => 1 );
    my $b = defined $budget ? $budget : 400;
    my ( $ok ) = main::_trust_climb( $leaf, [], \%tf, {}, $self_signed, \%seen, 20, 0, \$b );
    return $ok;
}

# genuine intermediate reaches real_root (trusted); planted reaches unrelated_root
my %graph = (
    leaf          => [ 'planted_int', 'genuine_int' ],   # planted listed FIRST
    genuine_int   => ['real_root'],
    planted_int   => ['unrelated_root'],
);

is( climb('leaf', ['real_root'], \%graph), 1,
    'a genuine path to the anchor is found even when a look-alike issuer is tried first' );

# reverse the candidate order: still reaches (order independence)
my %graph2 = ( %graph, leaf => [ 'genuine_int', 'planted_int' ] );
is( climb('leaf', ['real_root'], \%graph2), 1,
    'order of candidates does not matter - backtracking still reaches the anchor' );

# only the planted look-alike present -> correctly UNTRUSTED
my %graph3 = ( leaf => ['planted_int'], planted_int => ['unrelated_root'] );
is( climb('leaf', ['real_root'], \%graph3), 0,
    'with no genuine path, the verdict is UNTRUSTED' );

# a loop in the graph does not hang (seen-guard) and ends UNTRUSTED
my %graph4 = ( leaf => ['a'], a => ['b'], b => ['a'] );
is( climb('leaf', ['real_root'], \%graph4), 0,
    'a cycle is handled without looping and is UNTRUSTED' );

# a dense mutually-signing graph must terminate within the budget, not blow up.
# 25 nodes each signing every other, none trusted: exploration is bounded.
my %dense;
my @nodes = ( 'leaf', map { "n$_" } 1 .. 24 );
for my $n (@nodes) { $dense{$n} = [ grep { $_ ne $n } @nodes ]; }
my $t0 = time;
is( climb('leaf', ['real_root'], \%dense, 400), 0,
    'a dense mutually-signing graph is UNTRUSTED and bounded by the budget' );
ok( time - $t0 < 5, 'and it returns quickly (budget caps the exploration)' );

# cross-sign (what the former _pick_issuer test covered): an intermediate whose
# issuer "Root YR" exists BOTH self-signed (not in any store: a dead end) AND
# cross-signed by a trusted root (ISRG Root X1). Backtracking must take the
# cross-sign that reaches the anchor instead of stopping at the self-signed root.
{
    local %SELF = ( selfYR => 1, X1 => 1 );          # selfYR + X1 are self-signed
    my %xsign = (
        leaf    => ['YR2'],
        YR2     => [ 'selfYR', 'crossYR' ],          # self-signed dead end, or cross-sign
        crossYR => ['X1'],                           # cross-signed Root YR climbs to X1
    );
    # X1 (ISRG Root X1) is the trusted anchor; selfYR is not in the store.
    is( climb('leaf', ['X1'], \%xsign), 1,
        'a cross-signed CA that reaches a trusted root is TRUSTED, not stopped at the self-signed dead end' );
}

done_testing();
