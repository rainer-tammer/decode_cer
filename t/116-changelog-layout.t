#!/usr/bin/perl
#
# t/116-changelog-layout.t - layout of the newest CHANGELOG section.
#
# The section of the version in work is edited often, and an automatic re-wrap
# has more than once left it in a state that is awkward to read and to diff.
# For that section (from the first "## [...]" heading to the next one; the
# heading is a version, or a name such as "[Unnamed]" while the work has no
# version yet):
#   - no line is longer than 80 characters;
#   - no line ends with a blank;
#   - no inline code span is split over two lines (`# function name: <name>()`
#     has to stand on one line, not end one line and start the next).
# Older sections are left as they were released.
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();

my $file = "$FindBin::Bin/../CHANGELOG.md";
open my $fh, '<:encoding(UTF-8)', $file or die "$file: $!";
my @all = <$fh>;
close $fh;
chomp @all;

my ( $from, $to );
for my $i ( 0 .. $#all )
{
    next unless $all[$i] =~ /^## \[[^\]]+\]/;
    if ( !defined $from ) { $from = $i; next; }
    $to = $i - 1;
    last;
}
ok( defined $from, 'CHANGELOG.md has a section' ) or do { done_testing(); exit };
$to //= $#all;
my ($ver) = $all[$from] =~ /\[([^\]]+)\]/;
cmp_ok( $to - $from, '>', 3, "section $ver has content (lines " . ( $from + 1 ) . ' to ' . ( $to + 1 ) . ')' );

my ( @long, @trail, @split );
my $fence = 0;
for my $i ( $from .. $to )
{
    my $l = $all[$i];
    if ( $l =~ /^\s*```/ ) { $fence = !$fence; next; }
    push @long,  $i + 1 if length $l > 80;
    push @trail, $i + 1 if $l =~ /[ \t]\z/;
    next if $fence;
    my $ticks = () = $l =~ /`/g;
    push @split, $i + 1 if $ticks % 2;
}
is( "@long",  '', "section $ver: no line longer than 80 characters" );
is( "@trail", '', "section $ver: no line ends with a blank" );
is( "@split", '', "section $ver: no inline code span is split over two lines" );

done_testing();
