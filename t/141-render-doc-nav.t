#!/usr/bin/perl
#
# t/141-render-doc-nav.t - render-doc.pl: the sidebar and the --served-in option.
#
# Sidebar. Every chapter (##) is a link, with a link to each of its sections
# (###) below it. Before, a chapter with sections was a label that could not be
# clicked, and a chapter without sections was a link of the same look as a
# section, so it read as a part of the chapter above it.
#
# Heading ids. Two headings of the same name ("Added", "Fixed" in every release
# of CHANGELOG.md) got the same id, and every link to them led to the first.
# From the second on they now get -1, -2 and so on, as on GitHub.
#
# --served-in=DIR. README.md links the A3 diagrams as help/NN-name.a3.pdf, which
# is right in the repository and in the unpacked package. README.html is
# installed into that help directory, next to the PDFs. With --served-in=help
# the renderer drops the prefix in the HTML page (not in the text version).
#
# Names. Each document of the package has a base name of its own, also in a
# sub-directory, so that no two of them get the same file name when they are
# collected in one place.
#
use strict; use warnings;
use Test::More;
require "$FindBin::Bin/testlib.pl";    # an "uninitialized value" warning fails this file
use FindBin ();
use File::Temp ();

my $root = "$FindBin::Bin/..";
my $rd   = "$root/render-doc.pl";
plan skip_all => "missing $rd" unless -f $rd;

my $d = File::Temp::tempdir( CLEANUP => 1 );
sub render
{
    my ( $name, $md, @opt ) = @_;
    open my $o, '>:encoding(UTF-8)', "$d/$name.md" or die; print $o $md; close $o;
    my $out = `"$^X" "$rd" --version=9.9.9 --brand=acme @opt "$d/$name.md" 2>&1`;
    is( $? >> 8, 0, "$name: render-doc.pl ran" ) or diag($out);
    my $slurp = sub { open my $f, '<:encoding(UTF-8)', $_[0] or return ''; local $/; <$f> };
    return ( $slurp->("$d/$name.html"), $slurp->("$d/$name") );
}

my $MD = <<'MD';
# Acme tool

Intro with a link to [the second Added](#added-1) and to [setup](#setup).

## [2.0] - today

### Added

- one

### Fixed

- two

## [1.0] - earlier

### Added

- three

```sh
### not a heading, a comment in a code block
make install
```

### Fixed

- four

#### A detail

Text.

## Setup

No sections here.

## Notes & `code`

### A section with `code` and <angle>

Text.
MD

#--- 1. the sidebar ------------------------------------------------------------------------------
my ( $h, $t ) = render( 'nav', $MD );
my ($nav) = $h =~ m{<nav[^>]*>(.*?)</nav>}s;
ok( defined $nav, 'the page has a navigation' ) or $nav = '';
my @groups = $nav =~ m{(<div class="nav-group">.*?</div>)}sg;
is( scalar @groups, 4, 'one group per chapter' );
is( scalar( () = $nav =~ /class="nav-chapter"/g ), 4, 'each chapter is a link of the chapter kind' );
unlike( $h, qr/nav-group-label/, 'the label that could not be clicked is gone (markup and style)' );
like( $groups[0], qr{\A<div class="nav-group"><a class="nav-chapter" href="#20---today">\[2\.0\] - today</a><a class="nav-sub" href="#added">Added</a><a class="nav-sub" href="#fixed">Fixed</a></div>\z},
      'first chapter: the chapter link, then its two sections' );
like( $groups[1], qr{<a class="nav-chapter" href="#10---earlier">.*?<a class="nav-sub" href="#added-1">Added</a><a class="nav-sub" href="#fixed-1">Fixed</a></div>\z}s,
      'second chapter: the sections of the same name lead to their own headings' );
like( $groups[2], qr{\A<div class="nav-group"><a class="nav-chapter" href="#setup">Setup</a></div>\z},
      'a chapter without sections is a chapter link all the same' );
unlike( $nav, qr/not a heading/, 'a line that starts with ### inside a code block is no entry' );
unlike( $nav, qr/A detail/, 'a #### heading is no entry' );
like( $groups[3], qr{<a class="nav-sub" href="#a-section-with-code-and-angle">A section with <code>code</code> and &lt;angle&gt;</a>},
      'inline code in a title is rendered, markup is escaped' );
like( $h, qr/a\.nav-chapter\{/, 'the style sheet has a rule for the chapter links' );
like( $h, qr/a\.nav-sub\{/,     '... and one for the section links' );

#--- 2. ids ------------------------------------------------------------------------------------------
{
    my @ids = $h =~ /\bid="([^"]+)"/g;
    my %n; $n{$_}++ for @ids;
    is( join( ' ', grep { $n{$_} > 1 } sort keys %n ), '', 'no id is used twice in the page' );
    like( $h, qr{<section id="20---today">},  'chapter 1 has the id of its heading' );
    like( $h, qr{<h3 id="added">Added</h3>},   'the first "Added" keeps the plain id' );
    like( $h, qr{<h3 id="added-1">Added</h3>}, 'the second one gets -1' );
    like( $h, qr{<h3 id="fixed-1">Fixed</h3>}, '... and so does the second "Fixed"' );
    like( $h, qr{<h4 id="a-detail">A detail</h4>}, 'a #### heading has an id as well' );
    my %have = map { $_ => 1 } @ids;
    my @targets = $nav =~ /href="#([^"]+)"/g;
    is( scalar( grep { !$have{$_} } @targets ), 0, 'every entry of the navigation has its target in the page' );
    like( $h, qr{<a href="#added-1">the second Added</a>}, 'a link in the text can name the second heading' );
    like( $h, qr{<a href="#setup">setup</a>}, '... and a chapter' );
}

#--- 3. the script that marks the place ------------------------------------------------------------
{
    my ($js) = $h =~ m{(<script>\s*// Scroll-spy.*?</script>)}s;
    ok( defined $js, 'the page carries the script that marks the place' ) or $js = '';
    like( $js, qr/document\.getElementById\(a\.getAttribute\('href'\)\.slice\(1\)\)/, 'targets are looked up by id (an id may start with a digit)' );
    unlike( $js, qr/querySelector\(\s*a\.getAttribute/, '... never as a CSS selector' );
    unlike( $js, qr/IntersectionObserver/, 'the place comes from the position of the headings, not from an observer' );
    like( $js, qr/classList\.toggle\('active', on\)/, 'one entry is marked' );
    like( $js, qr/var atEnd = /, 'the end of the page has its own rule (the last headings cannot reach the top)' );
    like( $js, qr/function reveal\(a\)\{[\s\S]{0,400}?side\.scrollTop/, 'the marked entry is kept in sight by moving the sidebar only' );
    unlike( $js, qr/scrollIntoView/, '... not by scrollIntoView, which would move the page as well' );
    like( $js, qr/if \(window\.requestAnimationFrame\) window\.requestAnimationFrame\(place\); else setTimeout\(place, 50\);/,
          'requestAnimationFrame is called on window' );
}

#--- 4. --served-in --------------------------------------------------------------------------------------
my $LMD = <<'MD';
# Links

## Diagrams

The [pipeline](help/01-input-pipeline.a3.pdf), the [helper](helper/x.pdf),
[upstream](https://www.acme.com/help/a.pdf), [above](#diagrams),
[sibling](DEVELOPER.md) and [deep](help/sub/b.pdf).
MD
{
    my ( $lh, $lt ) = render( 'in', $LMD, '--served-in=help' );
    like( $lh, qr{<a href="01-input-pipeline\.a3\.pdf"[^>]*>pipeline</a>}, '--served-in=help: a link into help/ loses the prefix in the HTML page' );
    like( $lh, qr{<a href="sub/b\.pdf"[^>]*>deep</a>},                     '... a deeper one keeps the rest of its path' );
    like( $lh, qr{href="helper/x\.pdf"},                              '... a directory that only starts with the same letters is left alone' );
    like( $lh, qr{href="https://www\.acme\.com/help/a\.pdf"},         '... and so is an absolute address' );
    like( $lh, qr{href="#diagrams"},                                  '... and a link inside the page' );
    like( $lt, qr{help/01-input-pipeline\.a3\.pdf},                   'the text version keeps the path of the repository' );

    my ($n) = render( 'none', $LMD );
    like( $n, qr{<a href="help/01-input-pipeline\.a3\.pdf"[^>]*>pipeline</a>}, 'without the option the link is written as it stands' );
    my ($s) = render( 'sep', $LMD, '--served-in', 'help/' );
    like( $s, qr{<a href="01-input-pipeline\.a3\.pdf"[^>]*>pipeline</a>}, 'the option as two arguments, with a trailing slash: the same result' );
    for my $bad ( '/help', '../help', 'a/../help' )
    {
        ( my $tag = $bad ) =~ s/\W+/_/g;
        my ($b) = render( "bad$tag", $LMD, "--served-in=$bad" );
        like( $b, qr{<a href="help/01-input-pipeline\.a3\.pdf"[^>]*>pipeline</a>}, "--served-in=$bad (not a plain relative directory) changes nothing" );
    }
    my $help = `"$^X" "$rd" --help 2>&1`;
    like( $help, qr/--served-in=DIR/, 'the help text names the option' );
}

#--- 5. the package uses it ---------------------------------------------------------------------------
{
    my $mk = do { open my $f, '<', "$root/Makefile.PL" or die $!; local $/; <$f> };
    my @rules = $mk =~ /^(.*render-doc\.pl .*)$/mg;
    cmp_ok( scalar @rules, '>=', 10, 'Makefile.PL renders the documents' );
    is( scalar( grep { !/--served-in=help/ } @rules ), 0, '... each of them with --served-in=help' );
    my $readme = do { open my $f, '<:encoding(UTF-8)', "$root/README.md" or die $!; local $/; <$f> };
    my @pdf = $readme =~ /\]\(([^)\s]*\.a3\.pdf)\)/g;
    cmp_ok( scalar @pdf, '>=', 14, 'README.md links the A3 diagrams' );
    is( scalar( grep { !m{\Ahelp/\d\d-[a-z0-9-]+\.a3\.pdf\z} } @pdf ), 0, '... each as help/NN-name.a3.pdf, the path in the repository' );
    is( join( ' ', grep { !-f "$root/$_" } @pdf ), '', '... and each of these files is in the package' );
  SKIP: {
        skip 'README.html is not built here (make doc)', 2 unless -f "$root/README.html";
        my $rh = do { open my $f, '<:encoding(UTF-8)', "$root/README.html" or die $!; local $/; <$f> };
      SKIP: {
            skip 'README.html is older than README.md', 2 if -M "$root/README.html" > -M "$root/README.md";
            is( scalar( () = $rh =~ /href="help\//g ), 0, 'README.html, which is installed into help/, has no link that starts with help/' );
            my %seen = map { $_ => 1 } $rh =~ /href="(\d\d-[a-z0-9-]+\.a3\.pdf)"/g;
            is( scalar( grep { !-f "$root/help/$_" } keys %seen ), 0, '... its links to the A3 diagrams name files that lie beside it' );
        }
    }
}

#--- 6. the documents of the package: one name each, three forms, rendered by "make doc" ---------------
{
    my @file = do { open my $f, '<', "$root/MANIFEST" or die "MANIFEST: $!"; map { ( split ' ' )[0] // () } <$f> };
    my %in   = map { $_ => 1 } @file;
    my @md   = grep { /\.md\z/ } @file;
    cmp_ok( scalar @md, '>=', 14, 'MANIFEST names the documents (' . scalar(@md) . ')' );
    my %name;
    push @{ $name{ lc( s{.*/}{}r ) } }, $_ for @md;
    is( join( ' | ', map { "@$_" } grep { @$_ > 1 } @name{ sort keys %name } ), '', '... no two of them have the same file name' );
    my $mk   = do { open my $f, '<', "$root/Makefile.PL" or die $!; local $/; <$f> };
    my %rule = map { $_ => 1 } $mk =~ /render-doc\.pl .* (\S+\.md)$/mg;
    my @doc  = grep { $_ ne 'INSTALL.md' } @md;    # the short pointer to the README: Markdown only
    is( join( ' ', grep { !$rule{$_} } @doc ), '', '... each has its line in the doc target' );
    is( join( ' ', grep { !$in{$_} } sort keys %rule ), '', '... and the doc target names no other file' );
    is( join( ' ', grep { my $b = s/\.md\z//r; !$in{$b} || !$in{"$b.html"} } @doc ), '', '... each ships as HTML and as text, too' );

    # print-docs/: the PDFs of a release. Their age is not checked, a development state may keep older ones.
    my $pdf = join ' ', sort map { 'print-docs/' . s{.*/}{}r =~ s/\.md\z/.pdf/r } @md;
    is( join( ' ', sort grep { m{\Aprint-docs/} } @file ), $pdf, '... and each has its PDF in print-docs/, where nothing else is' );
    is( join( ' ', grep { my $h = ''; if ( open my $f, '<:raw', "$root/$_" ) { read $f, $h, 5; close $f } $h ne '%PDF-' } split / /, $pdf ), '', '... a PDF file each' );
}

done_testing;
