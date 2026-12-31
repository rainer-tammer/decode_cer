#!/usr/bin/perl
#
# t/115-render-doc-intro.t - render-doc.pl keeps the whole intro of a document.
#
# The page header (hero) takes the title and the first paragraph. Everything
# else that stands before the first "##" heading - more paragraphs, a note in a
# blockquote, a list, a code block - has to appear in the HTML as well, at the
# top of the content. It used to be dropped from the HTML (the plain-text
# rendering had it), so a warning placed in the intro was not on the page.
# Two things are left out on purpose: a one-line "Author: ..." paragraph (the
# page footer has it) and a horizontal rule that only closes the intro.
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

my ( $h, $t ) = render( 'doc', <<'MD' );
# Acme tool

First paragraph, the one
the page header shows.

Second paragraph of the intro with `code` in it.

Author: A. Person · License: GPL

> **Mind this.** A warning that stands in the intro.

- a list item in the intro

```
intro code block
```

---

## First section

Body of the first section.

## Second section

More.
MD

my ($hero)    = $h =~ m{<div class="hero">(.*?)</div>\s*<div class="content">}s;
my ($content) = $h =~ m{<div class="content">(.*)}s;
ok( defined $hero && defined $content, 'page has a hero and a content part' ) or BAIL_OUT('unexpected page structure');

like( $hero, qr{<p class="lede">First paragraph, the one the page header shows\.</p>}, 'the first paragraph is the lede of the hero' );
unlike( $content, qr{First paragraph, the one}, 'and is not repeated in the content' );

my ($intro) = $content =~ m{<section class="doc-intro">(.*?)</section>}s;
ok( defined $intro, 'the rest of the intro is a block at the top of the content' ) or $intro = '';
like( $intro, qr{<p>Second paragraph of the intro with <code>code</code> in it\.</p>}, 'second paragraph is on the page' );
like( $intro, qr{<strong>Mind this\.</strong> A warning that stands in the intro\.},     'the blockquote note is on the page' );
like( $intro, qr{<li>a list item in the intro</li>},                                     'the list is on the page' );
like( $intro, qr{intro code block},                                                      'the code block is on the page' );
unlike( $h, qr{Author: A\. Person},  'the one-line Author paragraph is not repeated (the footer has it)' );
unlike( $intro, qr{<hr},             'the rule that closes the intro is not drawn' );
ok( index( $content, 'class="doc-intro"' ) < index( $content, 'id="first-section"' ), 'the intro block stands before the first section' );
like( $content, qr{<section id="first-section">\s*<div class="section-kicker">01</div>}, 'sections keep their numbering' );
unlike( $h, qr{<a href="#[^"]*"[^>]*>\s*Second paragraph}, 'the intro adds no entry to the navigation' );

# the plain-text rendering has everything, as before
like( $t, qr/Second paragraph of the intro/, 'text: second paragraph' );
like( $t, qr/Mind this\./,                   'text: the note' );
like( $t, qr/intro code block/,              'text: the code block' );

# a document whose intro is the title and one paragraph gets no empty block
( $h, $t ) = render( 'short', "# Acme tool\n\nOnly one paragraph.\n\n## Section\n\nBody.\n" );
like(   $h, qr{<p class="lede">Only one paragraph\.</p>}, 'short intro: the lede' );
unlike( $h, qr{<section class="doc-intro">},              'short intro: no intro block' );

# only an Author line and a rule after the lede: nothing to show either
( $h, $t ) = render( 'meta', "# Acme tool\n\nOne paragraph.\n\nAuthor: A. Person\n\n---\n\n## Section\n\nBody.\n" );
unlike( $h, qr{<section class="doc-intro">}, 'Author line and rule only: no intro block' );

# a document without any "##" section: the intro is the whole document
( $h, $t ) = render( 'flat', "# Acme tool\n\nLede.\n\nSecond.\n\nThird.\n" );
like( $h, qr{<section class="doc-intro">.*<p>Second\.</p>.*<p>Third\.</p>}s, 'no sections at all: the paragraphs after the lede are shown' );

done_testing();
