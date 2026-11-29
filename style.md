# decode_cer — comment style

House rules for comments in `decode_cer.mpl` (and the helper `*.pl` scripts).
The goal is one consistent look: boxed banners for structure, plain `#` for
everything inline.

## 1. The two building blocks

Everything is built from two kinds of line.

**Rule line** — a `#`, then exactly **78** dashes, then a `#`. No spaces. This
makes an 80-column line, so the closing `#` lands in **column 80**:

```
#-------------------------------------------------------------------------------#
```

**Boxed text line** — a `#`, **one** space, the text, **at least one** space of
padding, then a `#` in **column 80**. Short lines are padded out so the right
`#` always lines up:

```
# load perl modules                                                             #
```

A blank line *inside* a box is a boxed text line with no text — just `#`, spaces
to column 80, `#`.

Everything below is a combination of these two.

## 2. File header block

One per file, at the very top. Rule line, the metadata, a boxed blank line, the
copyright, a boxed blank line, the GPLv3 notice, rule line.

```
#-------------------------------------------------------------------------------#
# Author : Rainer Tammer                                                        #
# e-mail : tammer@tammer.net                                                    #
# File   : decode_cer.mpl                                                       #
# Purpose: - display content of one or more PEM public key certificates         #
#          - decode a certificate request                                       #
# See CHANGELOG.md for the release history.                                     #
#                                                                               #
# Copyright (C) 2021-2026 by Rainer Tammer.                                     #
#                                                                               #
# This program is free software: ... (full GPLv3 paragraph, line-wrapped)       #
#-------------------------------------------------------------------------------#
```

Details that keep it aligned:

- The labels `Author`, `e-mail`, `File`, `Purpose` are padded to a **7-character
  field**, so the `:` always sits in the same column and the values start
  together. (`Purpose` is already 7 long, so its colon follows directly; the
  shorter ones get trailing spaces.)
- `Purpose:` may carry a `-` bulleted list; continuation lines indent so each
  `-` lines up under the first value column.
- The release history is **not** kept here — the header points at
  `CHANGELOG.md` instead.
- The copyright and the license paragraphs are full-width sentences (no label),
  line-wrapped to fit inside the box, each with the trailing `#`.

## 3. Code-section header

A three-line box that separates the major regions of the file (loading modules,
constant definitions, global-variable definitions, "main", and so on). Rule,
one boxed title line, rule:

```
#-------------------------------------------------------------------------------#
# load perl modules                                                             #
#-------------------------------------------------------------------------------#
```

The title is a short lowercase label for the region. Nothing else goes in the
box.

## 4. Function header

Immediately in front of a sub. Rule line; a first line naming the function; a
boxed blank line; then the description, line-wrapped inside the box; rule line.

```
#-------------------------------------------------------------------------------#
# function name: _parse_menu()                                                  #
#                                                                               #
# Load KEY = VALUE overrides from $file into the whitelisted package vars.      #
# Values may be bare or wrapped in matching single/double quotes. Lines that    #
# are blank or start with '#' are ignored, as are keys not in %CFG_TYPE.        #
#-------------------------------------------------------------------------------#
```

- First line is always `# function name: <name>()` with the trailing `#`.
- One boxed blank line separates the name from the prose.
- The prose explains what the function does; it is hard-wrapped so every line
  ends with the trailing `#` in column 80.

## 5. Plain comments above code (no box)

For explaining the statement(s) that follow. Just `#`, a space, and the text —
**no** box, **no** trailing `#`. Wrap onto as many `#` lines as needed:

```
# $CGI::POST_MAX was set from the default $MAX_POST; re-apply in case the
# config changed it (CGI reads it when the request body is parsed, below).
{ no warnings 'once'; $CGI::POST_MAX = $MAX_POST; }
```

## 6. End-of-line comments

A trailing comment on the same line as code: `#`, a space, the text — again no
trailing `#`.

- Default position: the `#` starts in **column 50**, so a run of them lines up
  as a neat column.
- If the code itself reaches or passes column 50, drop the alignment and put the
  comment **directly after the code** (one space or two), rather than pushing it
  off to the right.
- Within one block, keep all the `#` in the same column.

```
  if ( $use_disk )                                  # persist atomically

  my $is3 = ( $maj >= 3 ) ? 1 : 0;
  %OPENSSL_CAP = (
    version     => $ver,                          # display string
    major       => $maj,
    providers   => $is3,                          # provider config mechanism
    legacy_flag => $is3,                          # pkcs12 -legacy exists
    noenc       => $is3,                          # -noenc (vs deprecated -nodes)
  );
```

## Quick reference

| Context | Shape |
|---|---|
| Rule line | `#` + 78 `-` + `#` (80 cols) |
| Boxed text | `# text` … padding … `#` in col 80 |
| File header | rule · metadata · blank · copyright · blank · GPLv3 · rule |
| Section header | rule · `# title` · rule |
| Function header | rule · `# function name: f()` · blank · prose · rule |
| Comment above code | `# text`, no box, no trailing `#` |
| End-of-line comment | `# text`, `#` in col 50 (or right after wide code) |
