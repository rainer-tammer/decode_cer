#!/usr/bin/perl
#------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                       #
# e-mail : tammer@tammer.net                                                   #
# File   : render-doc.pl                                                       #
# Purpose: - render a Markdown document to a self-contained HTML page          #
#          - write a plain-text (ASCII) rendering next to it                   #
# See CHANGELOG.md for the release history.                                    #
#                                                                              #
# Copyright (C) 2026 by Rainer Tammer.                                         #
#                                                                              #
# This program is free software: you can redistribute it and/or modify it      #
# under the terms of the GNU General Public License as published by the Free   #
# Software Foundation, either version 3 of the License, or (at your option)    #
# any later version.                                                           #
#                                                                              #
# This program is distributed in the hope that it will be useful, but WITHOUT  #
# ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or        #
# FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License for    #
# more details.                                                                #
#                                                                              #
# You should have received a copy of the GNU General Public License along with #
# this program.  If not, see <https://www.gnu.org/licenses/>.                  #
#------------------------------------------------------------------------------#

# render-doc.pl -- render a Markdown document to HTML and plain text (ASCII).
#
# Perl port of render-doc.py. Core modules only (Text::Wrap); runs on modern
# and old Perl. From an <input>.md it writes a self-contained HTML page
# (embedded CSS, only Google Fonts external) and an ASCII plain-text rendering
# (named after the input with the .md suffix stripped). A LICENSE-style input
# is rendered verbatim inside a <pre>.
#
#   Usage:  perl render-doc.pl [--version=V.R.M[.L]] [--brand=NAME] [--served-in=DIR]
#                              [input.md] [output.html]
#     e.g.  perl render-doc.pl --version=1.0.1 README.md
#
# --version sets the sidebar/hero version (otherwise read from $VERSION in a
# sibling decode_cer.mpl). --brand sets the name shown
# in the sidebar, mobile bar and footer (default 'perlmods').

use strict;
use warnings;
use Text::Wrap ();
use MIME::Base64 ();

# Favicon shared with the app (decode_cer.mpl's _favicon_link): an inline data:
# URI so every rendered doc declares an icon and browsers stop probing
# /favicon.ico (which 404s in the server log, with the doc as referer). The glyph
# is tiny and self-contained - nothing to deploy and no extra request.
our $FAVICON_LINK = do {
    my $svg = q{<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 50 50">}
            . q{<defs><linearGradient id="ctbLogo" x1="0" y1="0" x2="1" y2="1">}
            . q{<stop offset="0" stop-color="#2a6fc4"/><stop offset="1" stop-color="#164a8f"/>}
            . q{</linearGradient></defs>}
            . q{<rect x="1" y="1" width="48" height="48" rx="11" fill="url(#ctbLogo)"/>}
            . q{<path d="M18.5 24 V19 a6.5 6.5 0 0 1 13 0 V24" fill="none" stroke="#fff" stroke-width="4" stroke-linecap="round"/>}
            . q{<rect x="14" y="23" width="22" height="16" rx="3.5" fill="#fff"/>}
            . q{<path d="M20.3 31.6 l3 3 l6.2 -7" fill="none" stroke="#1a7f37" stroke-width="2.9" stroke-linecap="round" stroke-linejoin="round"/>}
            . q{</svg>};
    qq{<link rel="icon" type="image/svg+xml" href="data:image/svg+xml;base64,}
        . MIME::Base64::encode_base64( $svg, '' ) . q{">};
};

# ---- HTML escaping (matches Python html.escape(quote=True)) ---------------

#------------------------------------------------------------------------------#
# function name: esc()                                                         #
#                                                                              #
# HTML-escape a string like Python's html.escape(quote=True), but leave an     #
# existing HTML entity intact, so that &ndash; written in the Markdown stays   #
# an en dash.                                                                  #
#------------------------------------------------------------------------------#
sub esc {
    my $s = shift;
    $s = '' unless defined $s;
    # Escape a bare & but leave an existing HTML entity (&ndash; &amp; &#39;
    # &#x27; ...) intact, so an en-dash written as &ndash; in the Markdown does
    # not become the literal text "&ndash;".
    $s =~ s/&(?![A-Za-z][A-Za-z0-9]*;|#\d+;|#[xX][0-9A-Fa-f]+;)/&amp;/g;
    $s =~ s/</&lt;/g;
    $s =~ s/>/&gt;/g;
    $s =~ s/"/&quot;/g;
    $s =~ s/'/&#x27;/g;
    return $s;
}

# ---- CLI: --version / --brand may appear anywhere; strip them, leaving
#      positional [input.md] [output.html] -------------------------------
my ($CLI_VERSION, $CLI_BRAND);
# --served-in=DIR: the directory, relative to the Markdown file, in which the
# HTML page is served (decode_cer: help/). The Markdown file links into it by
# path (help/x.pdf), which is right where the Markdown itself is read (the
# repository page); in the HTML page the same link loses that prefix (x.pdf).
my $SERVED_IN = '';
my (@rest, @av);
@av = @ARGV;
while (@av) {
    my $a = shift @av;
    if    ($a =~ /^--version=(.*)$/s) { $CLI_VERSION = $1; }
    elsif ($a eq '--version')         { $CLI_VERSION = @av ? shift @av : ''; }
    elsif ($a =~ /^--brand=(.*)$/s)   { $CLI_BRAND   = $1; }
    elsif ($a eq '--brand')           { $CLI_BRAND   = @av ? shift @av : ''; }
    elsif ($a =~ /^--served-in=(.*)$/s) { $SERVED_IN = $1; }
    elsif ($a eq '--served-in')       { $SERVED_IN   = @av ? shift @av : ''; }
    elsif ($a eq '-h' || $a eq '--help' || $a eq '-?') { help(); }
    else                              { push @rest, $a; }
}
@ARGV = @rest;
$SERVED_IN =~ s{^\./}{};
$SERVED_IN =~ s{/*$}{/} if length $SERVED_IN;      # one trailing slash
$SERVED_IN = '' if $SERVED_IN =~ m{^/|\.\.} ;        # a plain relative directory only

#------------------------------------------------------------------------------#
# function name: usage()                                                       #
#                                                                              #
# Print an error and the usage line to STDERR and exit 2.                      #
#------------------------------------------------------------------------------#
sub usage {
    my $msg = shift;
    print STDERR
      "render-doc.pl: $msg\n",
      "Usage:  perl render-doc.pl [--version=V.R.M[.L]] [--brand=NAME] [--served-in=DIR]\n",
      "                           [input.md] [output.html]\n",
      "  e.g.  perl render-doc.pl README.md   README.html\n";
    exit 2;
}

#------------------------------------------------------------------------------#
# function name: help()                                                        #
#                                                                              #
# Print the help text and exit 0.                                              #
#------------------------------------------------------------------------------#
sub help {
    print
      "render-doc.pl -- render a Markdown document to HTML and plain text (ASCII).\n\n",
      "Usage:  perl render-doc.pl [--version=V.R.M[.L]] [--brand=NAME] [--served-in=DIR]\n",
      "                           [input.md] [output.html]\n\n",
      "  --version=V.R.M[.L]  version shown in the sidebar pill / hero\n",
      "  --brand=NAME     brand in the sidebar, mobile bar and footer (default perlmods)\n",
      "  --served-in=DIR  directory, relative to the Markdown file, in which the HTML\n",
      "                   page is served; a link into it loses that prefix in the page\n",
      "                   (the Markdown links help/x.pdf, the page in help/ links x.pdf)\n",
      "  input.md         Markdown input (default README.md)\n",
      "  output.html      HTML output (default: input with .md -> .html)\n\n",
      "Writes <output>.html plus an ASCII rendering named after the input with the\n",
      ".md suffix stripped. A LICENSE-style input is rendered verbatim.\n",
      "Core Perl only (Text::Wrap); runs on Perl 5.10+.\n";
    exit 0;
}

my $README_IN = @ARGV ? $ARGV[0] : 'README.md';
my $HTML_OUT;
if (@ARGV > 1) {
    $HTML_OUT = $ARGV[1];
} else {
    ($HTML_OUT = $README_IN) =~ s/\.(md|markdown)$//i;
    $HTML_OUT .= '.html';
}
my $TXT_OUT = $README_IN;
$TXT_OUT =~ s/\.(md|markdown)$//i;
$TXT_OUT = $README_IN . '.txt' if $TXT_OUT eq $README_IN;

usage("input file not found: $README_IN") unless -e $README_IN;

# Brand shown in sidebar / mobile bar / footer (and the license page).
my $BRAND = (defined $CLI_BRAND && $CLI_BRAND ne '') ? $CLI_BRAND : 'perlmods';

# ---- UTF-8 file I/O -------------------------------------------------------

#------------------------------------------------------------------------------#
# function name: slurp()                                                       #
#                                                                              #
# Read a whole file as UTF-8; dies when it cannot be opened.                   #
#------------------------------------------------------------------------------#
sub slurp {
    my $p = shift;
    open my $fh, '<:encoding(UTF-8)', $p or die "render-doc.pl: cannot open $p: $!\n";
    local $/;
    my $d = <$fh>;
    close $fh;
    return defined $d ? $d : '';
}

#------------------------------------------------------------------------------#
# function name: spew()                                                        #
#                                                                              #
# Write a string to a file as UTF-8; dies when it cannot be written.           #
#------------------------------------------------------------------------------#
sub spew {
    my ($p, $data) = @_;
    open my $fh, '>:encoding(UTF-8)', $p or die "render-doc.pl: cannot write $p: $!\n";
    print $fh $data;
    close $fh;
}

my $readme = slurp($README_IN);

my $STYLE = <<'CSS';
<style>
  /* L5: self-host the IBM Plex web fonts shipped under ../fonts/ (same files the
     app's decode_cer.css uses), so the rendered help pages make NO third-party
     request. font-display:swap falls back to the system stack if the fonts are
     not deployed. */
  @font-face{font-family:'IBM Plex Sans';font-weight:400;font-style:normal;font-display:swap;
    src:url(../fonts/IBMPlexSans-Regular.woff2) format('woff2'),
        url(../fonts/IBMPlexSans-Regular.woff)  format('woff');}
  @font-face{font-family:'IBM Plex Sans';font-weight:600;font-style:normal;font-display:swap;
    src:url(../fonts/IBMPlexSans-SemiBold.woff2) format('woff2'),
        url(../fonts/IBMPlexSans-SemiBold.woff)  format('woff');}
  @font-face{font-family:'IBM Plex Mono';font-weight:400;font-style:normal;font-display:swap;
    src:url(../fonts/IBMPlexMono-Regular.woff2) format('woff2'),
        url(../fonts/IBMPlexMono-Regular.woff)  format('woff');}
  @font-face{font-family:'IBM Plex Mono';font-weight:600;font-style:normal;font-display:swap;
    src:url(../fonts/IBMPlexMono-SemiBold.woff2) format('woff2'),
        url(../fonts/IBMPlexMono-SemiBold.woff)  format('woff');}
  :root{
    --bg:#fbfbf9;
    --surface:#f1f4f4;
    --surface-2:#e9edee;
    --border:#dde3e3;
    --text:#141a1f;
    --text-muted:#5b6770;
    --text-faint:#8a949b;
    --accent:#0e7c8c;
    --accent-bright:#22aabb;
    --accent-soft:#e3f3f5;
    --danger:#c4432b;
    --danger-soft:#fbeae6;
    --success:#1c8a5b;
    --success-soft:#e8f5ee;
    --changed:#2451c4;
    --changed-soft:#e8edfb;
    --code-bg:#10171c;
    --code-text:#dce8ec;
    --code-accent:#7fe0cc;
    --code-muted:#7f929b;
    --radius:6px;
    --font-sans:'IBM Plex Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;
    --font-mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,Consolas,monospace;
    --sidebar-w:280px;
  }

  *{box-sizing:border-box;}
  html{scroll-behavior:smooth;}
  body{
    margin:0;
    font-family:var(--font-sans);
    color:var(--text);
    background:var(--bg);
    font-size:16px;
    line-height:1.6;
    -webkit-font-smoothing:antialiased;
  }

  a{color:var(--accent);text-decoration:none;}
  a:hover{text-decoration:underline;}
  a:focus-visible,button:focus-visible,input:focus-visible,summary:focus-visible{
    outline:2px solid var(--accent-bright);
    outline-offset:2px;
  }

  code, kbd{
    font-family:var(--font-mono);
    font-size:0.88em;
    background:var(--surface-2);
    border:1px solid var(--border);
    border-radius:4px;
    padding:0.1em 0.4em;
    color:var(--text);
    white-space:nowrap;
  }

  pre{
    font-family:var(--font-mono);
    background:var(--code-bg);
    color:var(--code-text);
    border-radius:var(--radius);
    padding:16px 18px;
    overflow-x:auto;
    font-size:0.86rem;
    line-height:1.65;
    margin:16px 0;
    border:1px solid #05090c;
  }
  pre code{
    background:none;
    border:none;
    padding:0;
    white-space:pre;
    color:inherit;
    font-size:1em;
  }
  pre .c{color:var(--code-muted);} /* comment */
  pre .s{color:var(--code-accent);} /* string / value */
  pre .k{color:#e8b95f;} /* keyword / flag */

  h1,h2,h3,h4{
    font-family:var(--font-sans);
    font-weight:600;
    line-height:1.25;
    color:var(--text);
    letter-spacing:-0.01em;
  }

  /* ---------- Layout ---------- */
  .layout{
    display:flex;
    align-items:flex-start;
    max-width:1600px;
    margin:0;            /* left-anchored: the sticky sidebar hugs the left
                            window edge instead of being centered (was 0 auto,
                            which inset it on windows wider than max-width) */
  }

  .sidebar{
    position:sticky;
    top:0;
    height:100vh;
    width:var(--sidebar-w);
    flex:0 0 var(--sidebar-w);
    overflow-y:auto;
    padding:28px 22px 40px;
    border-right:1px solid var(--border);
    background:var(--surface);
  }

  .brand{
    display:flex;
    align-items:center;
    gap:10px;
    margin-bottom:4px;
  }
  .brand-mark{
    width:30px;height:30px;border-radius:7px;
    background:linear-gradient(155deg,var(--accent-bright),var(--accent));
    display:flex;align-items:center;justify-content:center;
    flex:0 0 auto;
  }
  .brand-mark svg{width:17px;height:17px;}
  .brand-name{font-weight:700;font-size:1.05rem;letter-spacing:-0.01em;}

  .brand-meta{
    font-family:var(--font-mono);
    font-size:0.72rem;
    color:var(--text-muted);
    margin:6px 0 22px;
    display:flex;
    gap:8px;
    flex-wrap:wrap;
  }
  .pill{
    display:inline-block;
    padding:2px 8px;
    border-radius:99px;
    background:var(--surface-2);
    border:1px solid var(--border);
    color:var(--text-muted);
  }

  /* One group per chapter: the chapter as a link, its sub-sections below it,
     indented. Every chapter is a link and looks like one, with or without
     sub-sections, so the list reads as the two levels the document has. */
  .nav-group{margin-bottom:2px;}
  .sidebar nav a.nav-chapter{
    color:var(--text);
    font-weight:600;
    margin-top:6px;
  }
  .nav-group:first-of-type a.nav-chapter{margin-top:0;}
  .sidebar nav a.nav-sub{
    font-size:0.84rem;
    padding:4px 10px 4px 22px;
  }

  .sidebar nav a{
    display:block;
    color:var(--text-muted);
    font-size:0.885rem;
    padding:6px 10px;
    border-radius:5px;
    text-decoration:none;
    border-left:2px solid transparent;
    transition:background 0.12s ease, color 0.12s ease;
  }
  .sidebar nav a:hover{background:var(--surface-2);color:var(--text);}
  .sidebar nav a.active{
    color:var(--accent);
    background:var(--accent-soft);
    border-left-color:var(--accent-bright);
    font-weight:500;
  }

  .main-col{
    flex:1 1 auto;
    min-width:0;
    padding:0 0 120px;
  }

  .content{
    max-width:1200px;
    margin:0 auto;
    padding:0 48px;
  }
  /* Keep flowing prose at a comfortable reading measure, but let wide
     elements (tables, code blocks, diagrams) use the full content width so
     they don't need a horizontal scrollbar on a wide screen. */
  .content > p,
  .content > ul,
  .content > ol,
  .content > h2,
  .content > h3,
  .content > h4,
  .content > blockquote{
    max-width:820px;
  }
  .content > .table-wrap,
  .content > pre,
  .content > .callout{
    max-width:100%;
  }

  /* ---------- Hero ---------- */
  .hero{
    padding:64px 48px 48px;
    max-width:1200px;
    margin:0 auto;
    border-bottom:1px solid var(--border);
  }
  .hero-eyebrow{
    font-family:var(--font-mono);
    font-size:0.78rem;
    color:var(--accent);
    margin-bottom:14px;
  }
  .hero h1{
    font-size:2.6rem;
    margin:0 0 14px;
    letter-spacing:-0.02em;
    color:var(--accent);
  }
  /* Railroad (IBM-style syntax) diagrams: a committed, self-styled SVG inlined
     from tools/syntax-cache/ (built by tools/gen-syntax-diagrams.py). */
  figure.diagram{margin:1.5rem 0;text-align:center;}
  .diagram-svg{display:block;}
  .diagram-svg svg{max-width:100%;height:auto;}
  figure.railroad{margin:1.6rem 0;}
  figure.railroad .diagram-svg{background:#fbfbf7;border:1px solid #d9d9cf;border-radius:8px;padding:16px 14px;overflow-x:auto;text-align:left;}
  figure.railroad figcaption{font-size:0.85rem;color:var(--text-muted);margin-top:8px;text-align:left;}
  .mermaid{
    /* A mermaid block is a <pre>, so it would otherwise inherit the dark code
       background/border/padding. Render the diagram on the page background. */
    margin:1.5rem 0;
    text-align:center;
    background:transparent;
    color:inherit;
    border:0;
    padding:0;
    overflow-x:auto;
  }
  /* Until mermaid.js has rendered a block (it stamps data-processed on success),
     keep the raw diagram source hidden so it is never shown as a wall of text --
     while the local mermaid bundle loads, or if the runtime is unavailable. mermaid still
     measures and renders normally while it is hidden; the element reveals itself
     the moment it is processed. */
  .mermaid:not([data-processed]){
    visibility:hidden;
    height:0;
    overflow:hidden;
  }
  .hero p.lede{
    font-size:1.13rem;
    color:var(--text-muted);
    max-width:640px;
    margin:0 0 28px;
    line-height:1.6;
  }
  .hero-stats{
    display:flex;
    gap:36px;
    flex-wrap:wrap;
    margin-top:8px;
  }
  .hero-stat .num{
    font-family:var(--font-mono);
    font-size:1.6rem;
    font-weight:600;
    color:var(--text);
    display:block;
  }
  .hero-stat .label{
    font-size:0.8rem;
    color:var(--text-muted);
  }

  /* ---------- Sections ---------- */
  section{
    padding:56px 0 8px;
    border-bottom:1px solid var(--border);
  }
  section:last-of-type{border-bottom:none;}
  /* the part of the intro below the hero: no kicker, no heading, less air */
  section.doc-intro{padding:30px 0 6px;}

  .section-kicker{
    font-family:var(--font-mono);
    font-size:0.75rem;
    color:var(--text-faint);
    margin-bottom:8px;
  }
  h2{
    font-size:1.65rem;
    margin:0 0 18px;
    scroll-margin-top:24px;
  }
  h3{
    font-size:1.18rem;
    margin:34px 0 12px;
    scroll-margin-top:24px;
  }
  h4{
    font-size:0.98rem;
    margin:22px 0 8px;
    color:var(--text);
    scroll-margin-top:24px;
  }
  p{margin:0 0 14px;color:var(--text);}
  section p, section li{color:var(--text);}
  ul,ol{padding-left:1.3em;margin:0 0 16px;}
  li{margin-bottom:6px;}
  .prose-muted{color:var(--text-muted);}

  .file-label{
    font-family:var(--font-mono);
    font-size:0.72rem;
    color:var(--text-faint);
    margin:18px 0 -8px;
    display:block;
  }

  /* ---------- Callouts ---------- */
  .callout{
    border-radius:var(--radius);
    padding:16px 18px;
    margin:18px 0;
    border:1px solid var(--border);
    background:var(--surface);
    font-size:0.93rem;
  }
  .callout-title{
    font-weight:600;
    font-size:0.82rem;
    text-transform:uppercase;
    letter-spacing:0.05em;
    margin-bottom:6px;
    display:flex;
    align-items:center;
    gap:7px;
  }
  .callout.warn{background:var(--danger-soft);border-color:#f0c9bd;}
  .callout.warn .callout-title{color:var(--danger);}
  .callout.note{background:var(--accent-soft);border-color:#bfe4e9;}
  .callout.note .callout-title{color:var(--accent);}
  .callout p:last-child{margin-bottom:0;}

  /* ---------- Tables ---------- */
  .table-wrap{overflow-x:auto;margin:18px 0 26px;border:1px solid var(--border);border-radius:var(--radius);}
  hr{border:0;border-top:1px solid var(--border);margin:34px 0 30px;}
  table{
    border-collapse:collapse;
    width:100%;
    font-size:0.87rem;
  }
  caption{
    text-align:left;
    font-size:0.78rem;
    color:var(--text-muted);
    padding:8px 14px;
    background:var(--surface);
    border-bottom:1px solid var(--border);
    caption-side:top;
  }
  th,td{
    text-align:left;
    padding:9px 14px;
    border-bottom:1px solid var(--border);
    vertical-align:top;
  }
  thead th{
    background:var(--surface);
    font-weight:600;
    font-size:0.76rem;
    text-transform:uppercase;
    letter-spacing:0.04em;
    color:var(--text-muted);
    white-space:nowrap;
  }
  tbody tr:last-child td{border-bottom:none;}
  tbody tr:hover{background:var(--surface);}
  /* Let long inline-code values (e.g. the $VALIDITY_PERIODE schedule or a long
     default) wrap instead of forcing the whole table wider than the page. The
     first column holds the identifier/key and stays on one line so names like
     $TRUST_FORWARDED_PROTO are never broken mid-token. */
  td code, th code{white-space:normal;overflow-wrap:anywhere;}
  th:first-child code, td:first-child code{white-space:nowrap;}
  /* A cell whose value is written one entry per line (<br> in the source): the
     author chose the breaks, so an entry is not broken again inside. */
  td.cell-lines code{white-space:nowrap;overflow-wrap:normal;}
  .req-yes{color:var(--danger);font-weight:600;font-size:0.82rem;}
  .req-opt{color:var(--text-faint);font-size:0.82rem;}
  .req-dash{color:var(--border);}
  .matrix th, .matrix td{text-align:center;}
  .matrix td:first-child, .matrix th:first-child{text-align:left;}
  .matrix{font-size:0.8rem;}
  .matrix code{white-space:nowrap;}

  /* ---------- Flag reference ---------- */
  .flag-card{
    border:1px solid var(--border);
    border-radius:var(--radius);
    padding:16px 18px;
    margin:14px 0;
    background:var(--bg);
  }
  .flag-card + .flag-card{margin-top:10px;}
  .flag-head{
    display:flex;
    align-items:baseline;
    gap:10px;
    flex-wrap:wrap;
    margin-bottom:8px;
  }
  .flag-tag{
    font-family:var(--font-mono);
    font-weight:600;
    background:var(--code-bg);
    color:var(--code-accent);
    border-radius:4px;
    padding:3px 9px;
    font-size:0.86rem;
  }
  .flag-req{
    font-size:0.72rem;
    font-family:var(--font-mono);
    color:var(--text-faint);
  }
  .flag-card p{margin-bottom:8px;font-size:0.92rem;color:var(--text-muted);}
  .flag-card p:last-child{margin-bottom:0;}
  .exit-list{list-style:none;padding:0;margin:8px 0 0;font-family:var(--font-mono);font-size:0.82rem;}
  .exit-list li{display:flex;gap:10px;margin-bottom:3px;}
  .exit-list .code{color:var(--text);font-weight:600;min-width:1.6em;}

  /* ---------- Color swatches (email notif) ---------- */
  .swatches{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0 22px;}
  .swatch{
    display:flex;align-items:center;gap:9px;
    border:1px solid var(--border);border-radius:99px;
    padding:5px 12px 5px 6px;font-size:0.82rem;background:var(--surface);
  }
  .swatch .dot{width:16px;height:16px;border-radius:50%;flex:0 0 auto;border:1px solid rgba(0,0,0,0.12);}

  /* ---------- Toggle tabs (Installation) ---------- */
  .tabs{margin:18px 0;}
  input.tab-input{position:absolute;opacity:0;pointer-events:none;}
  .tab-labels{display:flex;gap:4px;border-bottom:1px solid var(--border);margin-bottom:20px;}
  .tab-labels label{
    font-size:0.88rem;font-weight:500;color:var(--text-muted);
    padding:9px 16px;cursor:pointer;border-bottom:2px solid transparent;
    margin-bottom:-1px;
  }
  .tab-panel{display:none;}
  #tab-unix:checked ~ .tab-labels label[for="tab-unix"],
  #tab-win:checked ~ .tab-labels label[for="tab-win"]{
    color:var(--accent);border-bottom-color:var(--accent-bright);
  }
  #tab-unix:checked ~ .tab-panels #panel-unix,
  #tab-win:checked ~ .tab-panels #panel-win{display:block;}

  /* ---------- Device support grid ---------- */
  .device-grid td:first-child code{font-weight:600;}

  /* ---------- Footer ---------- */
  .page-footer{
    max-width:1200px;margin:0 auto;padding:40px 48px 60px;
    color:var(--text-faint);font-size:0.82rem;
  }
  .page-footer a{color:var(--text-muted);}

  /* ---------- Mobile nav ---------- */
  .nav-toggle{display:none;}
  .mobile-bar{display:none;}

  @media (max-width: 900px){
    .sidebar{
      position:fixed;
      inset:0 auto 0 0;
      z-index:40;
      transform:translateX(-100%);
      transition:transform 0.2s ease;
      box-shadow:2px 0 24px rgba(0,0,0,0.15);
    }
    .nav-toggle:checked ~ .layout .sidebar{transform:translateX(0);}
    .mobile-bar{
      display:flex;align-items:center;justify-content:space-between;
      position:sticky;top:0;z-index:30;
      background:var(--bg);border-bottom:1px solid var(--border);
      padding:14px 20px;
    }
    .mobile-bar .brand{margin:0;}
    .mobile-bar label{
      font-family:var(--font-mono);font-size:0.8rem;
      border:1px solid var(--border);border-radius:6px;padding:6px 10px;cursor:pointer;
    }
    .content{padding:0 22px;}
    .hero{padding:36px 22px 32px;}
    .hero h1{font-size:2rem;}
    .page-footer{padding:32px 22px 48px;}
  }
  @media (min-width:901px){
    .mobile-bar{display:none !important;}
  }

  @media print{
    /* Smaller, print-native type: scale the root (all rem-based headings and
       spacing) and the body (prose + em-based inline code) down from the 16px
       screen size; code blocks a touch smaller again since config/diff output
       is dense. */
    html{font-size:10pt;}
    body{font-size:10pt;}
    pre{font-size:8.5pt;}
    .sidebar,.mobile-bar{display:none !important;}
    .layout{display:block;}
    a{color:inherit;text-decoration:none;}
    pre{white-space:pre-wrap;}
    /* Print each Mermaid diagram on its own page.
       - a section that contains diagrams starts on a new page (its heading and
         the FIRST diagram share that page);
       - the section right after it starts fresh too;
       - every later diagram in the section starts a new page with its intro
         paragraph (a <p> that has a diagram before it and one right after it);
       - a diagram never splits across pages. */
    section:has(pre.mermaid){break-before:page;page-break-before:always;}
    section:has(pre.mermaid) + section{break-before:page;page-break-before:always;}
    pre.mermaid ~ p:has(+ pre.mermaid){break-before:page;page-break-before:always;}
    pre.mermaid{break-inside:avoid;page-break-inside:avoid;background:transparent;}
    /* Cap the rendered diagram height so a tall diagram (e.g. the CRL flow)
       scales down to fit on one printed page together with its intro, instead
       of overflowing and splitting across pages. Shorter diagrams are
       unaffected. The SVG keeps its aspect ratio (width follows height). */
    pre.mermaid svg{max-height:200mm !important;height:auto !important;
                    width:auto !important;max-width:100% !important;}
  }
</style>
CSS

my $style = $STYLE;

# ---- basename + license detection ----------------------------------------

#------------------------------------------------------------------------------#
# function name: bname()                                                       #
#                                                                              #
# File-name part of a path.                                                    #
#------------------------------------------------------------------------------#
sub bname { my $p = shift; $p =~ s{.*/}{}; return $p; }

#------------------------------------------------------------------------------#
# function name: looks_like_license()                                          #
#                                                                              #
# True when the input is a licence text rather than a document: a file named   #
# LICENSE* without an extension, or any file that is not .md, .markdown, .html #
# or .htm.                                                                     #
#------------------------------------------------------------------------------#
sub looks_like_license {
    my $path = shift;
    my $base = bname($path);
    return 1 if uc($base) =~ /^LICENSE/ && $base !~ /\./;
    return $path !~ /\.(md|markdown|html|htm)$/i ? 1 : 0;
}

# ---- verbatim license mode -----------------------------------------------
if (looks_like_license($README_IN)) {
    my $title = 'GNU General Public License, Version 3';
    (my $md_out = $HTML_OUT) =~ s/\.html?$//i;
    $md_out .= '.md';
    $md_out = $HTML_OUT . '.md' if $md_out eq $HTML_OUT;
    (my $raw = $readme) =~ s/\n+$//;
    spew($md_out, "# $title\n\n```\n" . $raw . "\n```\n");
    my $pre     = esc($raw);
    my $brand_e = esc($BRAND);
    my $title_e = esc($title);
    my $lic = <<"LIC";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$brand_e &mdash; $title_e</title>
$FAVICON_LINK
$style
<style>
  .license-wrap{max-width:900px;margin:0 auto;padding:40px 22px 64px;}
  .license-wrap .hero-eyebrow{text-transform:uppercase;letter-spacing:.08em;font-size:.8rem;color:var(--accent);font-weight:600;}
  .license-wrap h1{font-size:2rem;margin:.2em 0 1rem;color:var(--accent);}
  pre.license-text{white-space:pre-wrap;word-wrap:break-word;overflow-wrap:anywhere;
    font-family:'IBM Plex Mono',ui-monospace,Menlo,Consolas,monospace;font-size:.82rem;
    line-height:1.5;background:var(--card,#fff);border:1px solid var(--border,#e2e5ea);
    border-radius:8px;padding:1.2em 1.4em;color:var(--ink,#1a2129);}
</style>
</head>
<body>
<div class="license-wrap">
  <h1 class="hero-title">$brand_e &mdash; $title_e</h1>
  <pre class="license-text">$pre</pre>
</div>
</body>
</html>
LIC
    spew($HTML_OUT, $lic);
    print STDERR "wrote $HTML_OUT and $md_out (verbatim GPLv3)\n";
    exit 0;
}

# ---- ASCII inline markup stripping ---------------------------------------
my @ASCII_ENT = (
  ['&mdash;','--'], ['&ndash;','-'], ['&hellip;','...'],
  ['&rarr;','->'], ['&larr;','<-'], ['&harr;','<->'],
  ['&times;','x'], ['&nbsp;',' '], ['&copy;','(c)'], ['&reg;','(R)'],
  ['&lt;','<'], ['&gt;','>'], ['&quot;','"'],
  ['&#39;',"'"], ['&apos;',"'"], ['&amp;','&'],
);

#------------------------------------------------------------------------------#
# function name: ascii_inline()                                                #
#                                                                              #
# Inline Markdown -> plain text for the text twin: code-span backticks, image  #
# and link markup are removed; a link to another page keeps its URL in         #
# parentheses.                                                                 #
#------------------------------------------------------------------------------#
sub ascii_inline {
    my ( $s, $keep_breaks ) = @_;
    $s = '' unless defined $s;
    $s = _mark_breaks($s);
    $s =~ s/`([^`]*)`/$1/g;
    $s =~ s/!\[([^\]]*)\]\([^)]*\)/$1/g;
    $s =~ s/\[([^\]]+)\]\(([^)]+)\)/ my($t,$u)=($1,$2); $u=~m{^\#} ? $t : "$t ($u)" /ge;
    $s =~ s/\*\*\*//g;
    $s =~ s/\*\*([^*]+)\*\*/$1/g;
    $s =~ s/(?<!\*)\*(?!\*)([^*]+)\*(?!\*)/$1/g;
    for my $e (@ASCII_ENT) { my ($a,$b) = @$e; $s =~ s/\Q$a\E/$b/g; }
    $s =~ s/\x01/ /g unless $keep_breaks;
    return $s;
}

#------------------------------------------------------------------------------#
# function name: _mark_breaks()                                                #
#                                                                              #
# Replace every line break written as <br> (or <br/>) with the marker \x01,    #
# together with the blanks around it. A <br> inside an inline `code span` is   #
# text and stays as it is. The plain-text renderer turns the marker into a     #
# new line in a table cell and into a blank everywhere else.                   #
#------------------------------------------------------------------------------#
sub _mark_breaks {
    my $s = shift;
    my $o = '';
    for my $seg ( split /(`[^`]*`)/, $s ) {
        $seg =~ s/[ \t]*<br\s*\/?>[ \t]*/\x01/gi unless $seg =~ /^`/;
        $o .= $seg;
    }
    return $o;
}

#------------------------------------------------------------------------------#
# function name: _is_block_start()                                             #
#                                                                              #
# True when a line starts a Markdown block (code fence, heading, list item,    #
# numbered item, quote or horizontal rule), which ends the current paragraph.  #
#------------------------------------------------------------------------------#
sub _is_block_start {
    my $s = shift;
    return 1 if $s =~ /^(```|\#{1,6}\s|\s*[-*]\s|\s*\d+\.\s|>\s)/;
    return 1 if $s =~ /^\s*([-*_])(\s*\1){2,}\s*$/;
    return 0;
}

# ---- Markdown -> plain text (ASCII), used for every document --------------

#------------------------------------------------------------------------------#
# function name: md_to_text()                                                  #
#                                                                              #
# Render Markdown as plain ASCII text wrapped at $width columns (default 80):  #
# the plain-text twin written next to each HTML file.                          #
#------------------------------------------------------------------------------#
sub md_to_text {
    my ($md, $width) = @_;
    $width = 80 unless defined $width;
    my @src = split /\n/, $md, -1;
    my @out;
    my $n = scalar @src;
    my $i = 0;

    my $wrap = sub {
        my ($text, $first, $rest) = @_;
        $first = '' unless defined $first;
        $rest  = $first unless defined $rest;
        $text = ascii_inline($text);
        $text =~ s/^\s+//; $text =~ s/\s+$//;
        return ('') if $text eq '';
        $text =~ s/\s+/ /g;
        local $Text::Wrap::columns = $width + 1;
        local $Text::Wrap::huge    = 'overflow';
        my $w = Text::Wrap::wrap($first, $rest, $text);
        my @l = split /\n/, $w, -1;
        if (!@l) { (my $f = $first) =~ s/\s+$//; @l = ($f); }
        s/\s+$// for @l;
        return @l;
    };

    while ($i < $n) {
        my $ln = $src[$i];

        # fenced code -> indented verbatim
        if ($ln =~ /^(\s*)```(.*)$/) {
            my $indent = $1;
            my $lang = lc($2); $lang =~ s/^\s+//; $lang =~ s/\s+$//;
            $i++;
            if ($lang eq 'railroad') {
                # SVG-only diagram: leave a one-line placeholder in the text twin
                my $name = ($i < $n) ? $src[$i] : ''; $name =~ s/^\s+//; $name =~ s/\s+$//;
                $i++;
                my @cap;
                while ($i < $n && $src[$i] !~ /^\s*```/) {
                    my $c = $src[$i]; $c =~ s/^\s+//; $c =~ s/\s+$//;
                    push @cap, $c if length $c; $i++;
                }
                $i++;
                push @out, '', '    [syntax diagram: ' . (join(' ', @cap) || $name) . ']', '';
                next;
            }
            if ($lang eq 'mermaid') {
                $i++ while $i < $n && $src[$i] !~ /^\s*```/;
                $i++;
                next;
            }
            push @out, '';
            while ($i < $n && $src[$i] !~ /^\s*```/) {
                my $cl = $src[$i];
                if (index($cl, $indent) == 0) { $cl = substr($cl, length($indent)); }
                else { $cl =~ s/^\s+//; }
                my $o = '    ' . $cl; $o =~ s/\s+$//;
                push @out, $o; $i++;
            }
            $i++;
            push @out, '';
            next;
        }

        # pipe table -> aligned columns / record form
        if (index($ln,'|') >= 0 && $i+1 < $n
            && $src[$i+1] =~ /^\s*\|?[\s:|-]+\|[\s:|-]+/
            && index($src[$i+1],'-') >= 0) {
            my @header = map { my $c=$_; $c=~s/^\s+//; $c=~s/\s+$//; ascii_inline($c) }
                         _split_row(_strip_pipes($ln));
            $i += 2;
            my @rows;
            while ($i < $n && index($src[$i],'|') >= 0 && $src[$i] =~ /\S/) {
                push @rows, [ map { my $c=$_; $c=~s/^\s+//; $c=~s/\s+$//; ascii_inline($c, 1) }
                              _split_row(_strip_pipes($src[$i])) ];
                $i++;
            }
            my $ncol = scalar @header;
            for my $r (@rows) {
                push @$r, '' while @$r < $ncol;
                @$r = @{$r}[0 .. $ncol-1];
            }
            my @w = map { length $_ } @header;
            for my $r (@rows) {
                for my $c (0 .. $ncol-1) {
                    $w[$c] = length($r->[$c]) if length($r->[$c]) > $w[$c];
                }
            }
            push @out, '';
            my $tot = 0; $tot += $_ for @w; $tot += 2 * ($ncol - 1);
            if ($tot <= $width) {
                my $row = sub {
                    my $cells = shift;
                    # one line per row here: a <br> of the source is a blank
                    my $line = join('  ', map { ( my $c = $cells->[$_] ) =~ s/\x01/ /g; _ljust($c, $w[$_]) } 0 .. $ncol-1);
                    $line =~ s/\s+$//;
                    return $line;
                };
                push @out, $row->(\@header);
                push @out, join('  ', map { '-' x $w[$_] } 0 .. $ncol-1);
                push @out, $row->($_) for @rows;
            } else {
                for my $r (@rows) {
                    for my $c (0 .. $ncol-1) {
                        next if $r->[$c] eq '';
                        my $lab = $header[$c] ne '' ? $header[$c].': ' : '';
                        local $Text::Wrap::columns = $width + 1;
                        local $Text::Wrap::huge    = 'overflow';
                        # a <br> of the source starts a new line under the value
                        my $first = 1;
                        for my $part ( split /\x01/, $r->[$c] ) {
                            next unless length $part;
                            my $ind = '  '.(' ' x length($lab));
                            my $t = Text::Wrap::wrap( $first ? '  '.$lab : $ind, $ind, $part );
                            push @out, split(/\n/, $t, -1);
                            $first = 0;
                        }
                    }
                    push @out, '';
                }
            }
            push @out, '';
            next;
        }

        # heading
        if ($ln =~ /^(\#{1,6})\s+(.*)$/) {
            my $lvl = length $1;
            my $t = ascii_inline($2); $t =~ s/^\s+//; $t =~ s/\s+$//;
            my $rule = $lvl == 1 ? '=' : $lvl == 2 ? '=' : $lvl == 3 ? '-' : '.';
            my $len = length($t); $len = 1 if $len < 1;
            push @out, '', $t, ($rule x $len), '';
            $i++;
            next;
        }

        # horizontal rule
        if ($ln =~ /^\s*([-*_])(\s*\1){2,}\s*$/) {
            push @out, '', ('-' x $width), '';
            $i++;
            next;
        }

        # blockquote / callout -> indented block
        if ($ln =~ /^>\s?/) {
            my @inner;
            while ($i < $n && $src[$i] =~ /^>\s?/) {
                (my $x = $src[$i]) =~ s/^>\s?//;
                push @inner, $x; $i++;
            }
            my $label;
            if (@inner && $inner[0] =~ /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$/) {
                $label = $1; shift @inner;
            }
            push @out, '';
            push @out, '    [' . $label . ']' if defined $label;
            my $sub_w = $width - 4; $sub_w = 20 if $sub_w < 20;
            my $inner_txt = md_to_text(join("\n", @inner), $sub_w);
            $inner_txt =~ s/\n+$//;
            for my $sl (split /\n/, $inner_txt, -1) {
                my $o = '    ' . $sl; $o =~ s/\s+$//;
                push @out, $o;
            }
            push @out, '';
            next;
        }

        # unordered list
        if ($ln =~ /^(\s*)[-*]\s+/) {
            while ($i < $n) {
                last unless $src[$i] =~ /^(\s*)[-*]\s+(.*)$/;
                my $depth = int(length($1) / 2);
                my $cur = $2; $i++;
                while ($i < $n && $src[$i] =~ /^\s+\S/
                       && $src[$i] !~ /^\s*[-*]\s/ && $src[$i] !~ /^\s*\d+\.\s/) {
                    (my $t = $src[$i]) =~ s/^\s+//; $t =~ s/\s+$//;
                    $cur .= ' ' . $t; $i++;
                }
                my $pad = '  ' x $depth;
                push @out, $wrap->($cur, $pad.'- ', $pad.'  ');
            }
            next;
        }

        # ordered list
        if ($ln =~ /^\s*\d+\.\s+/) {
            my $num = 1;
            while ($i < $n) {
                last unless $src[$i] =~ /^\s*\d+\.\s+(.*)$/;
                my $cur = $1; $i++;
                while ($i < $n && $src[$i] =~ /^\s+\S/
                       && $src[$i] !~ /^\s*[-*]\s/ && $src[$i] !~ /^\s*\d+\.\s/) {
                    (my $t = $src[$i]) =~ s/^\s+//; $t =~ s/\s+$//;
                    $cur .= ' ' . $t; $i++;
                }
                my $prefix = $num . '. '; $num++;
                push @out, $wrap->($cur, $prefix, ' ' x length($prefix));
            }
            next;
        }

        # blank
        if ($ln =~ /^\s*$/) { push @out, ''; $i++; next; }

        # paragraph
        my @para = ($ln); $i++;
        while ($i < $n && $src[$i] =~ /\S/ && !_is_block_start($src[$i])
               && !(index($src[$i],'|') >= 0 && $i+1 < $n && index($src[$i+1],'-') >= 0)) {
            push @para, $src[$i]; $i++;
        }
        push @out, $wrap->(join(' ', @para));
    }

    my $text = join("\n", @out);
    $text =~ s/\n{3,}/\n\n/g;
    $text =~ s/^\n+//; $text =~ s/\n+$//;
    return $text . "\n";
}

#------------------------------------------------------------------------------#
# function name: _strip_pipes()                                                #
#                                                                              #
# Trim a Markdown table row and remove its leading and trailing pipe.          #
#------------------------------------------------------------------------------#
sub _strip_pipes { my $s = shift; $s =~ s/^\s+//; $s =~ s/\s+$//; $s =~ s/^\|//; $s =~ s/\|$//; return $s; }

#------------------------------------------------------------------------------#
# function name: _split_row()                                                  #
#                                                                              #
# Split one markdown table row (already _strip_pipes'd) into cells. A '|' only #
# separates columns when it is NOT inside an inline `code span` and NOT        #
# backslash-escaped (\|), so a cell may legitimately contain a literal pipe -  #
# e.g. the footer example "decode_cer vX.Y.Z | openssl vX.Y.Z" - without       #
# spilling into a phantom extra column. A naive split /\|/ cannot do this.     #
#------------------------------------------------------------------------------#
sub _split_row {
    my $s = shift;
    my @cells;
    my $buf  = '';
    my $code = 0;
    for ( my $j = 0; $j < length $s; $j++ ) {
        my $c = substr $s, $j, 1;
        if ( $c eq '\\' && substr( $s, $j + 1, 1 ) eq '|' ) { $buf .= '|'; $j++; next; }
        if ( $c eq '`' ) { $code = !$code; $buf .= $c; next; }
        if ( $c eq '|' && !$code ) { push @cells, $buf; $buf = ''; next; }
        $buf .= $c;
    }
    push @cells, $buf;
    return @cells;
}

#------------------------------------------------------------------------------#
# function name: _ljust()                                                      #
#                                                                              #
# Left-justify a string to $w columns with spaces.                             #
#------------------------------------------------------------------------------#
sub _ljust { my ($s,$w) = @_; $s = '' unless defined $s; return $s . (' ' x ($w - length($s) > 0 ? $w - length($s) : 0)); }

# ---- split README into top-level (##) sections ---------------------------
my @lines = split /\n/, $readme, -1;
my @sections;      # [title, \@body]
my @intro;
my $cur_title;
my @cur_body;
for my $ln (@lines) {
    if ($ln =~ /^## (.+)$/) {
        if (!defined $cur_title) { @intro = @cur_body; }
        else { push @sections, [ $cur_title, [@cur_body] ]; }
        $cur_title = $1; $cur_title =~ s/\s+$//;
        @cur_body = ();
    } else {
        push @cur_body, $ln;
    }
}
if (defined $cur_title) { push @sections, [ $cur_title, [@cur_body] ]; }
else { @intro = @cur_body; }

# ---- GitHub-compatible heading slug --------------------------------------

#------------------------------------------------------------------------------#
# function name: slug()                                                        #
#                                                                              #
# GitHub-compatible anchor for a heading: lower case, punctuation removed,     #
# spaces turned into hyphens.                                                  #
#------------------------------------------------------------------------------#
sub slug {
    my $t = shift;
    $t = lc $t;
    $t =~ s/[^\w\- ]+//g;
    $t =~ s/ /-/g;
    return $t;
}

# ---- heading ids, unique in the page ------------------------------------
my %SLUG_SEEN;     # ids handed out so far
my @CUR_SUBS;      # the ### headings of the chapter being rendered: [ title, id ]
my @SEC_NAV;       # per chapter: [ title, id, [ [ sub-title, id ], ... ] ], for nav_html()

#------------------------------------------------------------------------------#
# function name: heading_id()                                                  #
#                                                                              #
# The id of the next heading in the page: its slug, and from the second        #
# heading of the same name on the slug with -1, -2 and so on (as on GitHub),   #
# so that every heading can be linked. CHANGELOG.md has "Added" and "Fixed" in #
# each release. Call it once per heading, in the order of the page.            #
#------------------------------------------------------------------------------#
sub heading_id {
    my $base = slug(shift);
    $base = 'section' unless length $base;
    my ( $id, $n ) = ( $base, 0 );
    $id = $base . '-' . ++$n while $SLUG_SEEN{$id};
    $SLUG_SEEN{$id} = 1;
    return $id;
}

# ---- railroad (syntax) diagram SVG loader --------------------------------

#------------------------------------------------------------------------------#
# function name: railroad_svg()                                                #
#                                                                              #
# A ```railroad fence names a pre-generated, self-styled SVG committed under   #
# tools/syntax-cache/<name>.svg (built by tools/gen-syntax-diagrams.py).       #
# Returns the SVG text, or '' if none is cached (render falls back to a text   #
# placeholder).                                                                #
#------------------------------------------------------------------------------#
sub railroad_svg {
    my ($name) = @_;
    (my $safe = defined $name ? $name : '') =~ s/[^A-Za-z0-9_.-]//g;
    return '' unless length $safe;
    ( my $dir = $0 ) =~ s{/[^/]*$}{};
    $dir = '.' if !length $dir || $dir eq $0;
    open my $fh, '<:encoding(UTF-8)', "$dir/tools/syntax-cache/$safe.svg" or return '';
    local $/; my $svg = <$fh>; close $fh;
    return defined $svg ? $svg : '';
}

# ---- inline markdown -> HTML ---------------------------------------------

#------------------------------------------------------------------------------#
# function name: inline()                                                      #
#                                                                              #
# Inline Markdown -> HTML: code spans, links, images, bold and italics; all    #
# other text is HTML-escaped.                                                  #
#------------------------------------------------------------------------------#
sub inline {
    my $text = shift;
    $text = '' unless defined $text;
    my @parts;
    my $idx = 0;
    while ($text =~ /`([^`]+)`/g) {
        push @parts, ['t', substr($text, $idx, $-[0] - $idx)];
        push @parts, ['c', $1];
        $idx = $+[0];
    }
    push @parts, ['t', substr($text, $idx)];
    my $out = '';
    for my $p (@parts) {
        my ($kind, $seg) = @$p;
        if ($kind eq 'c') {
            # Shield any * inside a code span from the emphasis pass below, so a
            # stray `*` (e.g. in `sk-*` or `id_*_sk`) cannot pair with another
            # across the rendered string. Restored after emphasis.
            ( my $code = esc($seg) ) =~ s/\*/\x00STAR\x00/g;
            $out .= '<code>' . $code . '</code>';
        } else {
            $seg = esc($seg);
            # a line break written as <br> or <br/> (not inside a code span)
            $seg =~ s{\s*&lt;br\s*/?&gt;\s*}{<br>}gi;
            $seg =~ s{\[([^\]]+)\]\(([^)]+)\)}{
                my ($t,$u) = ($1,$2);
                if ($u =~ /^\#/) { $u = '#' . slug(substr($u,1)); }
                # a link into the directory this page is served in: drop the prefix
                elsif (length $SERVED_IN && index($u, $SERVED_IN) == 0) { $u = substr($u, length $SERVED_IN); }
                # open PDF links (e.g. the printable A3 diagrams) in a new tab
                my $tgt = ($u =~ /\.pdf(?:[?#]|$)/i) ? ' target="_blank" rel="noopener"' : '';
                '<a href="' . esc($u) . '"' . $tgt . '>' . $t . '</a>';
            }ge;
            $out .= $seg;
        }
    }
    $out =~ s/\*\*\*/\x00AST3\x00/g;
    $out =~ s/\*\*([^*]+(?:\*(?!\*)[^*]+)*)\*\*/<strong>$1<\/strong>/g;
    $out =~ s/(?<!\*)\*(?!\*)([^*]+)\*(?!\*)/<em>$1<\/em>/g;
    $out =~ s/\x00AST3\x00/***/g;
    $out =~ s/\x00STAR\x00/*/g;             # restore shielded code-span asterisks
    return $out;
}

# ---- block renderer: body lines -> HTML ----------------------------------
my $uses_mermaid = 0;

#------------------------------------------------------------------------------#
# function name: render_body()                                                 #
#                                                                              #
# Render the Markdown lines of one section as HTML: headings, paragraphs,      #
# nested lists, tables, block quotes, rules and fenced code. A mermaid fence   #
# becomes a diagram block (and loads the mermaid script), a railroad fence the #
# cached SVG.                                                                  #
#------------------------------------------------------------------------------#
sub render_body {
    my $body = shift;
    my @out;
    my $i = 0;
    my $n = scalar @$body;
    while ($i < $n) {
        my $ln = $body->[$i];

        # fenced code
        if ($ln =~ /^(\s*)```(.*)$/) {
            my $indent = $1;
            my $lang = $2; $lang =~ s/^\s+//; $lang =~ s/\s+$//;
            my @code;
            $i++;
            while ($i < $n && $body->[$i] !~ /^\s*```/) {
                my $cl = $body->[$i];
                if (index($cl,$indent) == 0) { $cl = substr($cl, length($indent)); }
                else { $cl =~ s/^\s+//; }
                push @code, $cl; $i++;
            }
            $i++;
            if (lc($lang) eq 'railroad') {
                # first body line names the diagram; any further lines are the caption
                my $name = @code ? $code[0] : '';
                $name =~ s/^\s+//; $name =~ s/\s+$//;
                my $caption = join(' ', map { my $c=$_; $c=~s/^\s+//; $c=~s/\s+$//; $c }
                                        grep { /\S/ } @code[1 .. $#code]);
                my $svg = railroad_svg($name);
                if (length $svg) {
                    my $cap = length $caption ? '<figcaption>' . inline($caption) . '</figcaption>' : '';
                    push @out, '<figure class="diagram railroad"><div class="diagram-svg">'
                             . $svg . '</div>' . $cap . '</figure>';
                } else {
                    push @out, '<pre><code>[syntax diagram: ' . esc($name) . ']</code></pre>';
                }
                next;
            }
            if ($lang eq 'mermaid') {
                $uses_mermaid = 1;
                push @out, '<pre class="mermaid">' . esc(join("\n", @code)) . '</pre>';
                my $j = $i;
                $j++ while $j < $n && $body->[$j] =~ /^\s*$/;
                if ($j < $n && $body->[$j] =~ /^\s*```(.*)$/) {
                    my $tl = $1; $tl =~ s/^\s+//; $tl =~ s/\s+$//;
                    if (lc($tl) eq 'text') {
                        $j++;
                        $j++ while $j < $n && $body->[$j] !~ /^\s*```/;
                        $i = $j + 1;
                    }
                }
                next;
            }
            my %lab = ('' => 'code', 'sql'=>'sql', 'sh'=>'shell', 'bash'=>'shell',
                       'perl'=>'perl', 'text'=>'text', 'apache'=>'Apache config', 'conf'=>'Apache config');
            my $label = exists $lab{$lang} ? $lab{$lang} : ($lang ne '' ? $lang : 'code');
            push @out, '<span class="file-label">' . esc($label) . '</span>';
            my $esc = esc(join("\n", @code));
            my @hl;
            for my $cl (split /\n/, $esc, -1) {
                if ($cl =~ /^\s*(#|--|::)/) { push @hl, '<span class="c">' . $cl . '</span>'; }
                else { push @hl, $cl; }
            }
            push @out, '<pre><code>' . join("\n", @hl) . '</code></pre>';
            next;
        }

        # pipe table
        if (index($ln,'|') >= 0 && $i+1 < $n
            && $body->[$i+1] =~ /^\s*\|?[\s:|-]+\|[\s:|-]+/
            && index($body->[$i+1],'-') >= 0) {
            my @header = map { my $c=$_; $c=~s/^\s+//; $c=~s/\s+$//; $c } _split_row(_strip_pipes($ln));
            $i += 2;
            my @rows;
            while ($i < $n && index($body->[$i],'|') >= 0 && $body->[$i] =~ /\S/) {
                push @rows, [ map { my $c=$_; $c=~s/^\s+//; $c=~s/\s+$//; $c } _split_row(_strip_pipes($body->[$i])) ];
                $i++;
            }
            my $ncol = scalar @header;
            my $th = join('', map { '<th>' . inline($_) . '</th>' } @header);
            my $trs = '';
            for my $r (@rows) {
                # normalise every row to the header's column count so a stray or
                # missing pipe can never add or drop a column in the rendering
                push @$r, '' while @$r < $ncol;
                @$r = @{$r}[ 0 .. $ncol - 1 ] if @$r > $ncol;
                # a cell with <br> line breaks: one value per line, each kept whole
                my $tds = join('', map { my $c = inline($_);
                                         ( $c =~ /<br>/ ? '<td class="cell-lines">' : '<td>' ) . $c . '</td>' } @$r);
                $trs .= '<tr>' . $tds . '</tr>';
            }
            push @out, '<div class="table-wrap"><table><thead><tr>' . $th
                     . '</tr></thead><tbody>' . $trs . '</tbody></table></div>';
            next;
        }

        # thematic break
        if ($ln =~ /^\s*(-{3,}|\*{3,}|_{3,})\s*$/) { push @out, '<hr>'; $i++; next; }

        # ### / #### heading
        if ($ln =~ /^(\#{3,4}) (.+)$/) {
            my $lvl = length $1;
            my $ht = $2; $ht =~ s/\s+$//;
            my $hid = heading_id($ht);
            push @CUR_SUBS, [ $ht, $hid ] if $lvl == 3;
            push @out, sprintf('<h%d id="%s">%s</h%d>', $lvl, $hid, inline($ht), $lvl);
            $i++; next;
        }

        # blockquote -> callout
        if ($ln =~ /^> ?/) {
            my @inner;
            while ($i < $n && $body->[$i] =~ /^> ?/) {
                (my $x = $body->[$i]) =~ s/^> ?//;
                push @inner, $x; $i++;
            }
            my $cls = 'note';
            if (@inner && $inner[0] =~ /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$/) {
                my $m = $1;
                $cls = ($m eq 'WARNING' || $m eq 'CAUTION') ? 'warn' : 'note';
                shift @inner;
            }
            push @out, '<div class="callout ' . $cls . '">' . render_body(\@inner) . '</div>';
            next;
        }

        # unordered list (nested by 2-space indent: "  - " is one level deeper)
        if ($ln =~ /^(\s*)[-*] /) {
            my @items;   # [ depth, text ]
            while ($i < $n && $body->[$i] =~ /^(\s*)[-*] (.*)$/) {
                my $depth = int(length($1) / 2);
                (my $cur = $2) =~ s/\s+$//; $i++;
                while ($i < $n && $body->[$i] =~ /^\s+\S/
                       && $body->[$i] !~ /^\s*[-*] / && $body->[$i] !~ /^\s*\d+\. /) {
                    (my $t = $body->[$i]) =~ s/^\s+//; $t =~ s/\s+$//;
                    $cur .= ' ' . $t; $i++;
                }
                push @items, [ $depth, $cur ];
            }
            # normalise so the shallowest item sits at depth 0, then emit nested <ul>
            my $min = $items[0][0];
            for (@items) { $min = $_->[0] if $_->[0] < $min; }
            my $html = '';
            my $prev = -1;
            for my $it (@items) {
                my $d = $it->[0] - $min;
                if    ($d > $prev) { $html .= '<ul>' x ($d - $prev); }
                elsif ($d < $prev) { $html .= '</li>' . ('</ul></li>' x ($prev - $d)); }
                else               { $html .= '</li>'; }
                $html .= '<li>' . inline($it->[1]);
                $prev = $d;
            }
            $html .= '</li>' . ('</ul></li>' x $prev) . '</ul>';
            push @out, $html;
            next;
        }

        # ordered list
        if ($ln =~ /^\s*\d+\. /) {
            my @items;
            while ($i < $n && $body->[$i] =~ /^\s*\d+\. /) {
                (my $cur = $body->[$i]) =~ s/^\s*\d+\. //; $i++;
                while ($i < $n && $body->[$i] =~ /^\s+\S/
                       && $body->[$i] !~ /^\s*[-*] / && $body->[$i] !~ /^\s*\d+\. /) {
                    (my $t = $body->[$i]) =~ s/^\s+//; $t =~ s/\s+$//;
                    $cur .= ' ' . $t; $i++;
                }
                push @items, $cur;
            }
            push @out, '<ol>' . join('', map { '<li>' . inline($_) . '</li>' } @items) . '</ol>';
            next;
        }

        # blank
        if ($ln =~ /^\s*$/) { $i++; next; }

        # paragraph
        my @para = ($ln); $i++;
        while ($i < $n && $body->[$i] =~ /\S/
               && $body->[$i] !~ /^(```|\#{2,4} |\s*[-*] |\s*\d+\. |> )/
               && !(index($body->[$i],'|') >= 0 && $i+1 < $n && index($body->[$i+1],'-') >= 0)) {
            push @para, $body->[$i]; $i++;
        }
        push @out, '<p>' . inline(join(' ', @para)) . '</p>';
    }
    return join("\n", @out);
}

# ---- sidebar nav from document structure ---------------------------------

#------------------------------------------------------------------------------#
# function name: nav_html()                                                    #
#                                                                              #
# Sidebar navigation built from the document's sections and their sub-         #
# headings: one group per chapter, the chapter as a link to its section and,   #
# below it, a link to each of its sub-sections. A chapter without sub-sections #
# is the same kind of link, so it cannot be taken for a part of the chapter    #
# before it. The targets are the ids the headings got when the chapters were   #
# rendered (@SEC_NAV), so two headings of the same name lead to two places.    #
#------------------------------------------------------------------------------#
sub nav_html {
    my @parts;
    for my $s (@SEC_NAV) {
        my ($title, $id, $subs) = @$s;
        next if $title eq 'Contents';
        (my $group = $title) =~ s/^Part\s+\d+\s*--\s*//; $group =~ s/^\s+//; $group =~ s/\s+$//;
        my $links = join('', map { '<a class="nav-sub" href="#' . $_->[1] . '">' . inline($_->[0]) . '</a>' } @$subs);
        push @parts, '<div class="nav-group"><a class="nav-chapter" href="#' . $id . '">'
                   . inline($group) . '</a>' . $links . '</div>';
    }
    return join("\n", @parts);
}

# ---- section HTML with numbered kickers -----------------------------------
my @sec_html;
{
    my $idx = 0;
    for my $s (@sections) {
        $idx++;
        my ($title, $body) = @$s;
        my $id = heading_id($title);
        @CUR_SUBS = ();
        my $html = render_body($body);
        push @SEC_NAV, [ $title, $id, [@CUR_SUBS] ];
        push @sec_html, sprintf(
            "<section id=\"%s\">\n<div class=\"section-kicker\">%02d</div>\n<h2>%s</h2>\n%s\n</section>",
            $id, $idx, inline($title), $html);
    }
}

# ---- hero: title / eyebrow / lede from the intro --------------------------
my $h1 = '';
my @lede_lines;
my $lede_end = -1;                 # index in @intro of the last line the hero used
for my $i (0 .. $#intro) {
    my $ln = $intro[$i];
    if ($h1 eq '' && $ln =~ /^# (.*)$/) { $h1 = $1; $h1 =~ s/^\s+//; $h1 =~ s/\s+$//; $lede_end = $i; next; }
    if ($h1 ne '') {
        if ($ln =~ /^\s*$/) { last if @lede_lines; $lede_end = $i; next; }
        last if $ln =~ /^#/;
        (my $t = $ln) =~ s/^\s+//; $t =~ s/\s+$//;
        push @lede_lines, $t;
        $lede_end = $i;
    }
}

# ---- the rest of the intro --------------------------------------------------
# The hero takes the title and the first paragraph. Whatever else stands before
# the first "##" heading - further paragraphs, a note in a blockquote, a list, a
# code block - belongs to the document and is rendered at the top of the
# content, ahead of the numbered sections. (It used to be left out of the HTML;
# the plain-text rendering always had it.) Two things are not repeated there:
# a one-line "Author: ..." paragraph, which the page footer already carries,
# and a horizontal rule that only separates the intro from the first section.
my @intro_rest = @intro[ $lede_end + 1 .. $#intro ];
{
    my @keep; my @para;
    my $flush = sub {
        push @keep, @para unless @para == 1 && $para[0] =~ /^\s*Author:\s/;
        @para = ();
    };
    for my $ln (@intro_rest) {
        if ($ln =~ /^\s*$/) { $flush->(); push @keep, $ln; }
        else                { push @para, $ln; }
    }
    $flush->();
    @intro_rest = @keep;
    pop   @intro_rest while @intro_rest && $intro_rest[-1] =~ /^\s*(?:(?:-\s*){3,}|(?:\*\s*){3,}|(?:_\s*){3,})?\s*$/;
    shift @intro_rest while @intro_rest && $intro_rest[0]  =~ /^\s*$/;
}
my $intro_html = (grep { /\S/ } @intro_rest)
    ? "<section class=\"doc-intro\">\n" . render_body(\@intro_rest) . "\n</section>\n"
    : '';
my $is_app_doc = ($h1 =~ /^fetchconfig-web/i) ? 1 : 0;
my ($hero_title_plain, $eyebrow);
if ($is_app_doc) {
    $hero_title_plain = 'fetchconfig-web';
    if ($h1 =~ /^fetchconfig-web\s*(?:--|-|\x{2014})\s*(.+)$/) { $eyebrow = $1; }
    else { $eyebrow = 'Documentation'; }
} else {
    if ($h1 =~ /^(.*?)\s*(?:--|\x{2014})\s*(.+)$/) { $hero_title_plain = $1; $eyebrow = $2; }
    else { $hero_title_plain = ($h1 ne '' ? $h1 : 'Documentation'); $eyebrow = 'Documentation'; }
    $hero_title_plain =~ s/^\s+//; $hero_title_plain =~ s/\s+$//;
    $eyebrow =~ s/^\s+//; $eyebrow =~ s/\s+$//;
}
my $page_title = esc($hero_title_plain) . ' &mdash; ' . esc($eyebrow);
my $lede = @lede_lines ? inline(join(' ', @lede_lines))
         : "A Perl tool.";

# ---- version string (CLI --version, or $VERSION from sibling decode_cer.mpl) --

#------------------------------------------------------------------------------#
# function name: script_version()                                              #
#                                                                              #
# $VERSION read from the decode_cer.mpl next to this script, or '?' when it    #
# cannot be read. Used when no --version is given.                             #
#------------------------------------------------------------------------------#
sub script_version {
    require File::Basename; require File::Spec;
    my $dir = File::Basename::dirname(File::Spec->rel2abs(__FILE__));
    my $path = File::Spec->catfile($dir, 'decode_cer.mpl');
    my $txt = eval { slurp($path) };
    if (!defined $txt) {
        print STDERR "render-doc.pl: cannot read $path\n"; return '?';
    }
    if ($txt =~ /^\s*(?:our|my)?\s*\$VERSION\s*=\s*['"]([^'"]+)['"]/m) { return $1; }
    print STDERR "render-doc.pl: \$VERSION not found in $path\n";
    return '?';
}
my ($app_version, $min_fc_version);
if (defined $CLI_VERSION) {
    $app_version = esc($CLI_VERSION);
} else {
    $app_version = esc(script_version());
}
$min_fc_version = '?';

# ---- app-doc hero extras (only for fetchconfig-web README/INSTALL) --------
my ($hero_warnings, $hero_stats) = ('', '');
if ($is_app_doc) {
    $hero_stats =
        '<div class="hero-stats">' . "\n"
      . '        <div class="hero-stat"><span class="num">' . $app_version . '</span><span class="label">version</span></div>' . "\n"
      . '        <div class="hero-stat"><span class="num">Perl FCGI/CGI</span><span class="label">language</span></div>' . "\n"
      . '        <div class="hero-stat"><span class="num">PostgreSQL</span><span class="label">user database</span></div>' . "\n"
      . '        <div class="hero-stat"><span class="num">Devices / Status / Tools</span><span class="label">web pages</span></div>' . "\n"
      . '      </div>';
    my $base = lc bname($README_IN);
    if ($base eq 'readme.md' || $base eq 'install.md') {
        $hero_warnings =
            '<div class="callout warn" style="margin-top:1rem">' . "\n"
          . '        <p><strong>Requires fetchconfig ' . $min_fc_version . ' or newer.</strong> The installed'
          . ' version is read from <code>&lt;FETCHCONFIG_PATH&gt;/fetchconfig/Constants.pm</code>;'
          . ' a warning banner is shown on every page (after login) if it is older'
          . ' than ' . $min_fc_version . ' or cannot be determined.</p>' . "\n"
          . '      </div>';
    }
}

my $nav = nav_html();
my $sections_html = join("\n", @sec_html);

my $mermaid_script = '';
if ($uses_mermaid) {
    $mermaid_script =
        '<script src="../js/mermaid.min.js"></script>' . "\n"
      . '<script>' . "\n"
      . '  mermaid.initialize({ startOnLoad: true, theme: "neutral" });' . "\n"
      . '</script>';
}

my $brand_e = esc($BRAND);

my $page = <<"PAGE";
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>$page_title</title>
$FAVICON_LINK
$style
</head>
<body>

<input type="checkbox" id="nav-toggle" class="nav-toggle">

<div class="mobile-bar">
  <div class="brand">
    <span class="brand-mark"><svg viewBox="0 0 24 24" fill="none"><path d="M4 12h16M4 6h10M4 18h7" stroke="white" stroke-width="2" stroke-linecap="round"/></svg></span>
    <span class="brand-name">$brand_e</span>
  </div>
  <label for="nav-toggle">Menu</label>
</div>

<div class="layout">

  <aside class="sidebar">
    <div class="brand">
      <span class="brand-mark"><svg viewBox="0 0 24 24" fill="none"><path d="M4 12h16M4 6h10M4 18h7" stroke="white" stroke-width="2" stroke-linecap="round"/></svg></span>
      <span class="brand-name">$brand_e</span>
    </div>
    <div class="brand-meta">
      <span class="pill">v$app_version</span>
      <span class="pill">GPL&#8209;3.0+</span>
    </div>

    <nav>
$nav
    </nav>
  </aside>

  <div class="main-col">

    <div class="hero">
      <h1 class="hero-title">$page_title</h1>
      <p class="lede">$lede</p>
      $hero_warnings
      $hero_stats
    </div>

    <div class="content">

$intro_html
$sections_html

    </div>

    <div class="page-footer">
      Generated from the $brand_e README &middot; Rainer Tammer &middot; GPL&#8209;3.0-or-later
    </div>

  </div>
</div>

<script>
  // Scroll-spy: highlight the sidebar link of the place the reader is at.
  // The links point at chapters (a <section>) and at sub-sections (an <h3> inside
  // one). The place is the last of these targets, in document order, whose top
  // has reached the top of the window (a line just below where a link lands):
  // the chapter until its first sub-section is reached, then that sub-section.
  // The last headings of a page cannot reach the top. At the end of the page
  // the last heading in the window is the place, or the one whose link was
  // clicked, as long as it is in the window.
  (function(){
    var links = Array.prototype.slice.call(document.querySelectorAll('.sidebar nav a'));
    // Resolve by id, not by CSS selector: section ids can start with a digit
    // (version numbers in CHANGES, numbered sections in DEVELOPER), which is a
    // valid HTML id but an invalid CSS id selector, so passing the href to
    // querySelector would throw. getElementById has no such restriction.
    var targets = links.map(function(a){ return document.getElementById(a.getAttribute('href').slice(1)); }).filter(Boolean);
    var toggle = document.getElementById('nav-toggle');
    var current = null, waiting = false, pinned = null, pinSeen = false;
    links.forEach(function(a){ a.addEventListener('click', function(){
      if (toggle) toggle.checked = false;
      pinned = a.getAttribute('href').slice(1); pinSeen = false;
      later();
    }); });
    if (!targets.length) return;
    // The list is longer than the window: keep the marked entry in sight. Only
    // the sidebar is moved (it scrolls on its own), never the page.
    var side = document.querySelector('.sidebar');
    function reveal(a){
      if (!side || !a) return;
      var s = side.getBoundingClientRect(), r = a.getBoundingClientRect();
      if (!s.height || !r.height) return;
      if (r.top < s.top + 12) side.scrollTop -= (s.top + 12 - r.top);
      else if (r.bottom > s.bottom - 12) side.scrollTop += (r.bottom - s.bottom + 12);
    }
    function setActive(id){
      if (id === current) return;
      current = id;
      links.forEach(function(a){
        var on = a.getAttribute('href') === '#' + id;
        a.classList.toggle('active', on);
        if (on) reveal(a);
      });
    }
    function place(){
      waiting = false;
      var doc = document.documentElement;
      var h = window.innerHeight || doc.clientHeight;
      var line = 48, i;
      var id = targets[0].id;
      for (i = 0; i < targets.length; i++) {
        if (targets[i].getBoundingClientRect().top <= line) id = targets[i].id; else break;
      }
      var atEnd = (window.pageYOffset || doc.scrollTop || 0) + h >= doc.scrollHeight - 2;
      if (atEnd) {
        for (i = 0; i < targets.length; i++) {
          if (targets[i].getBoundingClientRect().top < h) id = targets[i].id; else break;
        }
      }
      if (pinned) {
        var p = document.getElementById(pinned);
        var t = p ? p.getBoundingClientRect().top : -1;
        var vis = p && t > -4 && t < h;
        if (vis) pinSeen = true;
        if (!p || (pinSeen && !vis)) pinned = null;        // scrolled away from it
        else if (vis && atEnd) id = pinned;
      }
      setActive(id);
    }
    function later(){
      if (waiting) return;
      waiting = true;
      if (window.requestAnimationFrame) window.requestAnimationFrame(place); else setTimeout(place, 50);
    }
    // capture: the page may scroll in the window or in an inner column
    document.addEventListener('scroll', later, true);
    window.addEventListener('resize', later);
    place();
  })();
</script>
$mermaid_script
</body>
</html>
PAGE

spew($HTML_OUT, $page);
# Stamp the version at the top of the plain-text rendering too (the HTML carries
# it in the hero/sidebar); keeps README / CHANGELOG self-identifying.
my $txt_stamp = "$BRAND version $app_version\n\n";
spew($TXT_OUT, $txt_stamp . md_to_text($readme));
printf("wrote %s (%d bytes, %d sections) and %s\n",
       $HTML_OUT, length($page), scalar(@sec_html), $TXT_OUT);
