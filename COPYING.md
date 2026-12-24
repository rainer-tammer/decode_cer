# Third-party licenses

decode_cer itself is licensed under the GNU General Public License v3
(see the file `LICENSE`). The components below are bundled with it and are
distributed under their own, separate licenses.

## ssh-audit (algorithm ratings)

- **Project:** ssh-audit
- **Homepage:** https://github.com/jtesta/ssh-audit
- **Files:** `data/ssh_audit_db.txt` (and `tools/gen_ssh_audit_db.pl`, which
  derives it from ssh-audit's `ssh2_kexdb.py`)
- **License:** MIT

The "SSH cipher test" ratings table is derived from ssh-audit's algorithm
database (the tier verdicts and the human-readable reason texts). The SSHv1
entries are protocol constants added by decode_cer.

```
The MIT License (MIT)

Copyright (C) 2017-2024 Joe Testa (jtesta@positronsecurity.com)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Mermaid

- **Project:** Mermaid (mermaid-js)
- **Homepage:** https://github.com/mermaid-js/mermaid
- **File:** `js/mermaid.min.js`
- **Version:** 12.2.0
- **License:** MIT

```
The MIT License (MIT)

Copyright (c) 2014 - present Knut Sveidqvist and the Mermaid contributors

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the "Software"),
to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
DEALINGS IN THE SOFTWARE.
```

## Mermaid bundled dependencies

`js/mermaid.min.js` is a pre-built, minified bundle that also embeds a number
of third-party libraries (for example d3, dagre-d3-es, cytoscape, khroma,
dompurify, and others). Each is distributed under its own permissive
open-source license (MIT, ISC or BSD). The authoritative license texts and
copyright notices for these components are published with their respective
upstream projects and in the Mermaid source repository at:

> https://github.com/mermaid-js/mermaid

No modifications were made to the Mermaid build shipped here.

## IBM Plex

- **Project:** IBM Plex (Sans + Mono)
- **Homepage:** https://github.com/IBM/plex
- **Files:** `fonts/IBMPlexSans-Regular.woff2`, `fonts/IBMPlexSans-Regular.woff`,
  `fonts/IBMPlexSans-SemiBold.woff2`, `fonts/IBMPlexSans-SemiBold.woff`,
  `fonts/IBMPlexMono-Regular.woff2`, `fonts/IBMPlexMono-Regular.woff`,
  `fonts/IBMPlexMono-SemiBold.woff2`, `fonts/IBMPlexMono-SemiBold.woff`
- **Version:** IBM Plex Sans 2.0.0, IBM Plex Mono 2.5.0
- **License:** SIL Open Font License, Version 1.1 (OFL-1.1)

```
Copyright (c) 2017 IBM Corp. with Reserved Font Name "Plex".

This Font Software is licensed under the SIL Open Font License, Version 1.1.
The full license text is distributed with the fonts in fonts/OFL.txt and is
also available, with a FAQ, at: https://scripts.sil.org/OFL

The OFL permits the fonts to be used, studied, modified and redistributed
freely as long as they are not sold by themselves. The fonts, including any
derivatives, may be bundled, embedded, redistributed and/or sold with any
software provided that any reserved names are not used by derivative works.
The fonts and derivatives, however, cannot be released under any other type
of license. The requirement for fonts to remain under this license does not
apply to any document created using the fonts or their derivatives.
```

The fonts shipped here are the unmodified upstream IBM Plex web-font builds.
