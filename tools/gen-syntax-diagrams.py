#!/usr/bin/env python3
#
# gen-syntax-diagrams.py - part of decode_cer
# Copyright (C) 2021-2027 by Rainer Tammer
#
# decode_cer is free software; you can redistribute it and/or modify it under
# the terms of the GNU General Public License, version 3 or (at your option) any
# later version (GPLv3+).
#
# Generate the IBM-style railroad (syntax) diagrams for the command-line tools.
# Each diagram is written as a self-contained, self-styled SVG (embedded
# <style>, svg-scoped) into tools/syntax-cache/<name>.svg. render-doc.pl embeds
# it wherever a doc has a
#
#     ```railroad
#     <name>
#     optional caption text
#     ```
#
# fence (and leaves a text placeholder in the plain-text companion).
# The SVGs are committed, so `make doc` needs no extra dependency; this script is
# only needed to REGENERATE them, and requires the "railroad-diagrams" package:
#
#     pip install railroad-diagrams
#     python3 tools/gen-syntax-diagrams.py
#
import io, os, sys

try:
    import railroad
    from railroad import (Diagram, Terminal, NonTerminal, Optional, Sequence,
                          Choice, OneOrMore, ZeroOrMore)
except ImportError:
    sys.exit("error: the 'railroad-diagrams' package is required "
             "(pip install railroad-diagrams)")

OUTDIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'syntax-cache')

# --- prime_trust.pl ---------------------------------------------------------
def prime_option():
    """Any single option on a prime_trust.pl run (repeatable, in any order)."""
    return Choice(5,
        Sequence(Terminal('--config'),        NonTerminal('FILE')),
        Sequence(Terminal('--dir'),           NonTerminal('DIR')),
        Sequence(Terminal('--trust-dir'),     NonTerminal('DIR')),
        Sequence(Terminal('--crl-cache'),     NonTerminal('DIR')),
        Sequence(Terminal('--proxy'),         NonTerminal('URL')),
        Sequence(Terminal('--proxy-exclude'), NonTerminal('LIST')),
        Sequence(Terminal('--only'),          NonTerminal('LIST')),
        Sequence(Terminal('--owner'),         NonTerminal('USER')),
        Sequence(Terminal('--openssl'),       NonTerminal('PATH')),
        Sequence(Terminal('--timeout'),       NonTerminal('SEC')),
        Sequence(Terminal('--url'),           NonTerminal('name=URL')),
        Sequence(Terminal('--file'),          NonTerminal('name=PATH')),
        Terminal('--no-cache'),
        Terminal('--no-distrust'),
        Terminal('--no-ct'),
        Terminal('--no-ciphers'),
        Terminal('--crl'),
        Terminal('--no-crl'),
        Terminal('--force-crl'),
        Terminal('--ct-refresh-key'),
        Sequence(Terminal('--email'), Optional(NonTerminal('email settings'), skip=True)))

DIAGRAMS = {
    # the invocation: exactly one of --run / --dry-run is required, then any
    # number of options; or --help or --version on its own.
    'prime-trust': Diagram(
        Terminal('prime_trust.pl'),
        Choice(0,
            Sequence(
                Choice(0, Terminal('--run'), Terminal('--dry-run')),
                ZeroOrMore(prime_option())),
            Terminal('--help'),
            Terminal('--version'))),

    # the --email value: a bare --email takes everything from the config;
    # otherwise a comma-separated list of key=value settings.
    'prime-trust-email': Diagram(
        Terminal('--email'),
        Optional(
            OneOrMore(
                Choice(0,
                    Sequence(Terminal('to='),           NonTerminal('addr[,addr]')),
                    Sequence(Terminal('from='),         NonTerminal('addr')),
                    Sequence(Terminal('smtp='),         NonTerminal('host[:port]')),
                    Sequence(Terminal('user='),         NonTerminal('name')),
                    Sequence(Terminal('passwordfile='), NonTerminal('PATH')),
                    Sequence(Terminal('tls='),
                             Choice(0, Terminal('auto'), Terminal('require'), Terminal('off')))),
                repeat=Terminal(',')),
            skip=True)),

    # --- imageconvert.pl ----------------------------------------------------
    # three positional arguments, or --help / --version on their own.
    'imageconvert': Diagram(
        Terminal('imageconvert.pl'),
        Choice(0,
            Sequence(NonTerminal('input-image'),
                     Choice(0, NonTerminal('output-file'), Terminal('-')),
                     NonTerminal('var-name')),
            Terminal('--help'),
            Terminal('--version'))),
}

def main():
    os.makedirs(OUTDIR, exist_ok=True)
    for name, d in sorted(DIAGRAMS.items()):
        buf = io.StringIO()
        d.writeStandalone(buf.write)      # self-contained SVG with embedded <style>
        with io.open(os.path.join(OUTDIR, name + '.svg'), 'w', encoding='utf-8') as f:
            f.write(buf.getvalue())
        print('wrote', os.path.join('tools', 'syntax-cache', name + '.svg'))
    print('%d diagram(s)' % len(DIAGRAMS))

if __name__ == '__main__':
    main()
