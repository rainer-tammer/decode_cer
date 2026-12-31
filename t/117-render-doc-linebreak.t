#!/usr/bin/perl
#
# t/117-render-doc-linebreak.t - render-doc.pl: a line break written as <br>.
#
# A long default in a table cell (the $VALIDITY_PERIODE schedule of the README)
# is easier to read with one entry per line. Markdown has no syntax for a line
# break inside a table cell, so the usual <br> is written, and render-doc.pl
# has to turn it into a line break in both renderings:
#   - HTML: a <br> element, also between two code spans;
#   - plain text: a new line under the value in the record form of a wide
#     table, a blank in a table that fits on one line and in running text.
# A <br> inside an inline code span is text and must stay as it is.
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();
use File::Temp ();

my $rd = "$FindBin::Bin/../render-doc.pl";
plan skip_all => "missing $rd" unless -f $rd;

my $d = File::Temp::tempdir( CLEANUP => 1 );
sub render
{
    my ( $name, $md ) = @_;
    open my $o, '>:encoding(UTF-8)', "$d/$name.md" or die; print $o $md; close $o;
    my $out = `"$^X" "$rd" --version=9.9.9 --brand=acme "$d/$name.md" 2>&1`;
    is( $? >> 8, 0, "$name: render-doc.pl ran" ) or diag($out);
    my $slurp = sub { open my $f, '<:encoding(UTF-8)', $_[0] or return ''; local $/; <$f> };
    return ( $slurp->("$d/$name.html"), $slurp->("$d/$name") );
}

my $long = 'A description that is long enough to push this table past the width of the '
         . 'plain-text page, so that the record form is used for it instead of columns.';
my ( $h, $t ) = render( 'doc', <<"MD" );
# Acme tool

Intro.

## Settings

A paragraph with a break<br>in the middle and the tag `<br>` named in code.

| Variable | Default | Meaning |
|----------|---------|---------|
| `\$SCHEDULE` | `2015-04-01/1185;`<br>`2018-03-01/825;` <br/> `2020-09-01/398` | $long |
| `\$PLAIN` | `1` | no break here |

| Key | Value |
|-----|-------|
| a | one<br>two |
MD

# --- HTML ---------------------------------------------------------------------
like( $h, qr{<td class="cell-lines"><code>2015-04-01/1185;</code><br><code>2018-03-01/825;</code><br><code>2020-09-01/398</code></td>},
      'HTML: <br> and <br/> between code spans are line breaks, the blanks around them are dropped' );
like( $h, qr{a break<br>in the middle}, 'HTML: a <br> in running text is a line break' );
like( $h, qr{the tag <code>&lt;br&gt;</code> named in code}, 'HTML: a <br> inside a code span stays text' );
like( $h, qr{<td class="cell-lines">one<br>two</td>}, 'HTML: a <br> in a plain cell' );
like( $h, qr{<td><code>1</code></td>}, 'HTML: a cell without a break has no class' );
like( $h, qr{td\.cell-lines code\{white-space:nowrap;overflow-wrap:normal;\}}, 'HTML: an entry of such a cell is not broken again inside' );
unlike( $h, qr{&lt;br\s*/?&gt;(?!</code>)}, 'HTML: no <br> is left as escaped text outside code' );

# --- plain text -----------------------------------------------------------------
like( $t, qr{^  Default: 2015-04-01/1185;\n\s+2018-03-01/825;\n\s+2020-09-01/398\n}m,
      'text: in the record form each part of the value has its own line' );
{
    my ($blk) = $t =~ /(  Default: 2015-04-01.*?2020-09-01\/398)/s;
    my @l = split /\n/, $blk // '';
    my @col = map { my $x = $_; $x =~ s/\t/        /g; $x =~ /^(\s*(?:Default: )?)/; length $1 } @l;
    is( scalar @l, 3, 'text: three lines' );
    is( "@col", "$col[0] $col[0] $col[0]", 'text: the continuation lines are aligned under the value' );
}
like( $t, qr{^  Default: 1$}m, 'text: a value without a break is one line' );
like( $t, qr{a break in the middle}, 'text: a <br> in running text is a blank' );
like( $t, qr{the tag <br> named in code}, 'text: a <br> inside a code span stays text' );
like( $t, qr{^a\s+one two$}m, 'text: in a table that fits on one line a <br> is a blank' );
unlike( $t, qr/\x01/, 'text: no marker is left in the output' );

# --- the README uses it for the schedule ------------------------------------------
{
    open my $f, '<:encoding(UTF-8)', "$FindBin::Bin/../README.md" or die;
    my ($row) = grep { /^\| `\$VALIDITY_PERIODE` \|/ } <$f>;
    close $f;
    ok( defined $row, 'README: the $VALIDITY_PERIODE row exists' );
    my ($cell) = ( $row // '' ) =~ /^\| `\$VALIDITY_PERIODE` \| (.*?) \| /;
    is( $cell, '`2015-04-01/1185;`<br>`2018-03-01/825;`<br>`2020-09-01/398;`<br>`2026-03-15/200;`<br>`2027-03-15/100;`<br>`2029-03-15/47`',
        'README: one schedule entry per line, a break after each ";"' );
    ( my $joined = $cell // '' ) =~ s/`<br>`//g;
    my $src = do { open my $s, '<', "$FindBin::Bin/../decode_cer.mpl" or die; local $/; <$s> };
    my ($def) = $src =~ /^\s*'(2015-04-01\/1185;[^']+)';/m;
    is( $joined, "`$def`", 'README: the entries together are the default in the code' );
}

done_testing();
