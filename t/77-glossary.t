#!/usr/bin/perl
# t/77-glossary.t - the Glossary tile (?tool=glossary): it is a known tool, sits
# LAST in the catalogue, and renders every abbreviation grouped by first letter.
use strict;
use warnings;
use FindBin;
use Test::More;
require "$FindBin::Bin/testlib.pl";

my $src = main::tool_src();

#--- catalogue: glossary is a tool, and it is the LAST tile -------------------
my $defs = main::grab('sub _tool_defs');
my @ids  = $defs =~ /id\s*=>\s*'([a-z]+)'/g;
ok( scalar( grep { $_ eq 'glossary' } @ids ), 'glossary is in the tool catalogue' );
is( $ids[-1], 'glossary', 'glossary is the LAST tile in the catalogue' );

like( $src, qr/avail => 1, render => \\&_form_glossary/,
      'the glossary tile is always available' );
like( $src, qr/glossary\s*=>\s*'<path/, 'the glossary tile has its own icon glyph' );

#--- routing: ?tool=glossary is accepted, junk is not ------------------------
main::load_decls('sub _norm_tool');
is( main::_norm_tool('glossary'), 'glossary', '?tool=glossary is a known tool' );
is( main::_norm_tool('bogus'),    '',          'an unknown ?tool= is rejected' );

#--- the page and the "Glossary" chapter of README.md have the same terms, in the same order, sorted ----
{
    main::load_decls('sub _glossary_entries');
    my @page = map { $_->[0] =~ s/<[^>]+>//gr } main::_glossary_entries();
    open my $fh, '<:raw', "$FindBin::Bin/../README.md" or die "README.md: $!";
    my $md = do { local $/; <$fh> };
    my ($g) = $md =~ /^## Glossary\n(.*?)^## /ms;
    my @readme = map { tr/`//dr } $g =~ /^- \*\*(.+?)\*\*/mg;
    is_deeply( \@readme, \@page, 'README.md has the same terms in the same order' );
    my ( $cur, @bad ) = ('');
    for my $l ( split /\n/, $g ) { if ( $l =~ /^### (\w)/ ) { $cur = $1 } elsif ( $l =~ /^- \*\*(\w)/ ) { push @bad, $l if uc $1 ne $cur } }
    is_deeply( \@bad, [], '... each under its letter' );
    my @key = map { lc( ( /([A-Za-z])/ )[0] ) } @page;
    is_deeply( [ grep { $key[$_] lt $key[ $_ - 1 ] } 1 .. $#key ], [], '... and the letters in order' );
    my %seen;
    is_deeply( [ grep { $seen{$_}++ } @page ], [], '... no term twice' );
}

#--- the table of the symbols d, p, q, k at the end of the chapter -------------------------------------
# The documents are shown in IBM Plex Sans and, inside a code span, in IBM Plex
# Mono. The table has to get by with characters these fonts have: no formula
# markup (render-doc.pl prints it as typed, in the HTML and in the text form),
# no sign of congruence, no Greek letter and no double bar inside a code span.
{
    open my $fh, '<:encoding(UTF-8)', "$FindBin::Bin/../README.md" or die "README.md: $!";
    my $md = do { local $/; <$fh> };
    my ($g) = $md =~ /^## Glossary\n(.*?)^## /ms;
    my ($t) = ( $g // '' ) =~ /^### Symbols: d, p, q, k\n(.*?)^---$/ms;
    ok( defined $t, 'the chapter ends with the table of the symbols d, p, q, k' ) or $t = '';
    my @rows = grep { /^\|/ } split /\n/, $t;
    is( scalar @rows, 6, '... a head, its rule and four rows' );
    is_deeply( [ map { ( split /\s*\|\s*/ )[1] } @rows[ 2 .. $#rows ] ], [ '`d`', '`p`', '`q`', '`k`' ], '... one row for each symbol' );
    is_deeply( [ map { scalar( () = /\|/g ) } @rows ], [ (6) x @rows ], '... five columns in every row' );
    like( $rows[0] // '', qr/^\| Symbol \| RSA \| DSA, DH \| EC \(ECDSA, ECDH\) \| ML-KEM \(FIPS 203\) \|$/, '... for RSA, DSA and DH, elliptic curves and ML-KEM' );
    unlike( $t, qr/\$|\\\(|\\cdot|\\equiv/, '... no formula markup, which the HTML and the text form would show as typed' );
    unlike( $t, qr/\x{2261}/, '... no sign of congruence: the equation with "mod" needs none, and the font of the documents has none' );
    # Each formula stands in one piece: no-break spaces (U+00A0) inside it, so that no narrow column breaks it.
    my $nb = "\x{a0}";
    for my $f ( "(e \x{b7} d) mod \x{3bb}(n) = 1", "n = p \x{b7} q", "`Q` = d \x{b7} G", "p \x{2212} 1", "d \x{2016} z" )
    {
        ( my $kept = $f ) =~ s/ /$nb/g;
        ok( index( $t, $kept ) >= 0 && index( $t, $f ) < 0, '... with no-break spaces: ' . ( $f =~ s/([^\x20-\x7E])/sprintf '<U+%04X>', ord $1/ger ) );
    }
    my @code = $t =~ /`([^`]*)`/g;
    cmp_ok( scalar @code, '>=', 12, '... the symbols stand in code spans (' . scalar(@code) . ')' );
    is( scalar( grep { /[^\x20-\x7E]/ } @code ), 0, '... and nothing but ASCII inside one: the fixed-width font has no Greek letters' );
    my %has = map { $_ => 1 } ( "\x{b7}", "\x{3bb}", "\x{3c6}", "\x{2016}", "\x{2212}", $nb );   # middle dot, lambda, phi, double bar, minus, no-break space
    is( join( ' ', map { sprintf 'U+%04X', ord } grep { !$has{$_} } $t =~ /([^\x00-\x7F])/g ), '', '... outside ASCII only characters the font of the documents has' );
    like( $t, qr/In a JWK, also inside a JWK Set \(RFC 7517\), the letters are member names\n\(RFC 7518\): `d`, `p` and `q` of an RSA key and `d` of an EC or OKP key as above;\n`k` is the key itself of a symmetric key \(`kty` `oct`\)\./,
          '... and the line on the members of a JWK' );
}

#--- render: grouped by letter, every entry present --------------------------
main::load_decls( 'sub _glossary_entries', 'sub _form_glossary' );
my @entries = main::_glossary_entries();
ok( @entries >= 50, 'the glossary carries the full term set (>= 50 entries)' );

my $out = '';
{
  open my $cap, '>', \$out or die "capture: $!";
  local *STDOUT = $cap;
  main::_form_glossary(undef);
}

like( $out, qr{<h2 class="tool-section-title">Glossary</h2>}, 'section header rendered' );
is( scalar( () = $out =~ /<li><strong>/g ), scalar(@entries),
    'one list item per glossary entry' );

# a spread of terms - the tool's own lingo and the wider context terms the user
# asked for - all present
like( $out, qr{<strong>AIA</strong>},      'AIA present' );
like( $out, qr{<strong>X\.509</strong>},   'X.509 present' );
like( $out, qr{<strong>PKI</strong>},      'PKI present (wider context)' );
like( $out, qr{<strong>HSTS</strong>},     'HSTS present (wider context)' );
like( $out, qr{<strong>JWT</strong>},      'JWT present (wider context)' );
like( $out, qr{<strong>mTLS</strong>},     'mTLS present (wider context)' );
# SSH-tooling and 1.4.7-feature terminology (the wider set the tool now uses)
like( $out, qr{<strong>FIDO</strong>},     'FIDO present (sk-* security keys)' );
like( $out, qr{<strong>SSH</strong>},      'SSH present' );
like( $out, qr{<strong>OpenSSH</strong>},  'OpenSSH present' );
like( $out, qr{<strong>PPK / PuTTY</strong>}, 'PPK / PuTTY present' );
like( $out, qr{<strong>KEX</strong>},      'KEX present (SSH cipher test)' );
like( $out, qr{<strong>MAC</strong>},      'MAC present (SSH cipher test)' );
like( $out, qr{<strong>DSA</strong>},      'DSA present' );
like( $out, qr{<strong>IDNA</strong>},     'IDNA present (identity match)' );
like( $out, qr{<strong>OCSP stapling</strong>}, 'OCSP stapling present' );

# per-letter subheadings, and they are in order (A before X, no empty 'G')
like( $out, qr{<h3 class="glossary-letter">A</h3>}, 'letter heading A present' );
like( $out, qr{<h3 class="glossary-letter">X</h3>}, 'letter heading X present' );
ok( index( $out, '>A</h3>' ) < index( $out, '>X</h3>' ), 'letters are in order' );
# Q has no terms, so it gets no heading (G now does, via GCM)
unlike( $out, qr{<h3 class="glossary-letter">Q</h3>}, 'no heading for a letter with no terms' );

# lower-case-initial terms group by their letter: mTLS sits under M, after MITM
like( $out, qr{<h3 class="glossary-letter">M</h3>[\s\S]*?MITM[\s\S]*?mTLS},
      'mTLS is grouped under M (after MITM)' );

# the AIA definition keeps the CA-Issuers / OCSP detail
like( $out, qr{<strong>AIA</strong> &mdash; Authority Information Access.*CA Issuers},
      'AIA entry keeps its self-contained definition' );

done_testing();
