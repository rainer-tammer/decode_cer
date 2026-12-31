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

main::load_decls( 'sub _trust_climb', 'sub _trust_walk_steps' );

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

# The climb logic is the subject here, not the path validation: every path that
# reaches an anchor is accepted ($accept), said in so many words. Without that
# argument _trust_climb validates the path itself (see the end of this file).
our $LEFT;                                   # steps left after the last climb
sub climb {
    my ($leaf, $trusted, $order, $budget) = @_;
    local %GRAPH = %$order;
    local %SELF  = ( real_root => 1, unrelated_root => 1 );
    my %tf = map { $_ => 1 } @$trusted;
    my %seen = ( $leaf => 1 );
    my $b = defined $budget ? $budget : 400;
    my ( $ok ) = main::_trust_climb( $leaf, [], \%tf, {}, $self_signed, \%seen, 20, 0, \$b, [], sub { 1 } );
    $LEFT = $b;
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
cmp_ok( $LEFT, '<', 0, 'the caller can tell that the search was stopped: the budget is below zero' );
climb( 'leaf', ['real_root'], \%graph, 400 );
cmp_ok( $LEFT, '>=', 0, 'a search that found its path leaves the budget at zero or above' );
is( main::_trust_walk_steps(), 400, 'the built-in step limit' );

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

# The result must not rest on the caller passing every argument.
{
    local %GRAPH = %graph;
    local %SELF  = ( real_root => 1, unrelated_root => 1 );
    my %tf = ( real_root => 1 );
    my $all = sub { 1 };
    # $accept left out: the path has to pass rfc5280_validate. Here that function
    # is one that refuses, then one that dies, then one that accepts.
    no warnings 'redefine';
    local *main::rfc5280_validate = sub { return { ok => 0 } };
    is( ( main::_trust_climb( 'leaf', [], \%tf, {}, $self_signed, { leaf => 1 }, 20, 0, \( my $b1 = 400 ) ) )[0], 0,
        'no $accept: the path validation decides, and a path it refuses is not reached' );
    local *main::rfc5280_validate = sub { die "boom\n" };
    is( ( main::_trust_climb( 'leaf', [], \%tf, {}, $self_signed, { leaf => 1 }, 20, 0, \( my $b2 = 400 ) ) )[0], 0,
        'no $accept and a validation that dies: not reached (fail closed)' );
    local *main::rfc5280_validate = sub { return { ok => 1 } };
    is( ( main::_trust_climb( 'leaf', [], \%tf, {}, $self_signed, { leaf => 1 }, 20, 0, \( my $b3 = 400 ) ) )[0], 1,
        'no $accept and a path that validates: reached' );
    # missing or wrong arguments: nothing is reached by accident, nothing dies, no warning
    is_deeply( [ main::_trust_climb( undef, [], \%tf, {}, $self_signed, {}, 20, 0, \( my $b4 = 400 ), [], $all ) ], [ 0, [] ],
               'no certificate to start from: not reached' );
    is( ( main::_trust_climb( 'leaf', undef, undef, undef, undef, undef, undef, 0, undef, undef, $all ) )[0], 0,
        'no pool, no anchors, no loop guard, no depth, no budget: not reached, and no error' );
    is( ( main::_trust_climb( 'leaf', 'x', \%tf, 'y', 'z', 'q', 'deep', 0, 400, 'below', $all ) )[0], 1,
        'arguments of the wrong kind are replaced by safe ones: the genuine path is still found' );
    # without a budget of the caller the built-in limit holds
    local %GRAPH = %dense;
    my $t1 = time;
    is( ( main::_trust_climb( 'leaf', [], \%tf, {}, $self_signed, { leaf => 1 }, 20, 0, undef, [], $all ) )[0], 0,
        'no budget passed: the dense graph still ends, at the built-in limit' );
    ok( time - $t1 < 5, '... quickly' );
}

done_testing();
