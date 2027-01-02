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

## Reference documents of the government ratings

The rules of the government ratings (`$GOV_RULES` and `$GOV_SSH_RULES` in `decode_cer.mpl`)
were written from the documents below. The files are in `reference-material/` with their
complete content. They are not part of the program and not under its license. No agency has
reviewed or endorsed decode_cer.

### NIST SP 800-52 Rev. 2

- **Publisher:** National Institute of Standards and Technology (NIST), USA
- **File:** `reference-material/NIST.SP.800-52r2.pdf`
- **Citation:** McKay KA, Cooper DA (2019) Guidelines for the Selection, Configuration, and
  Use of Transport Layer Security (TLS) Implementations. NIST Special Publication (SP)
  800-52, Rev. 2. https://doi.org/10.6028/NIST.SP.800-52r2
- **Terms:** not subject to copyright in the United States. For other countries NIST grants a
  worldwide, royalty-free right to reprint
  ([statement](https://www.nist.gov/open/copyright-fair-use-and-licensing-statements-srd-data-and-software)).

Republished courtesy of the National Institute of Standards and Technology.

### NIST catalog of the transition timelines

- **Publisher:** National Institute of Standards and Technology (NIST), USA
- **Files:** `reference-material/crypto-status.json` (version 0.1.0) and its schema
  `reference-material/crypto-status.schema.json` (version 0.3.0)
- **Source:** https://csrc.nist.gov/projects/crypto-transitions/timelines
- **Terms:** the files name none. Data made by NIST employees is generally not subject to
  copyright in the United States; for other countries the statement linked above grants the
  right to publish and distribute it.

### NSA advisory PP-26-4956

- **Publisher:** National Security Agency (NSA), USA
- **File:** `reference-material/CSA_Immediate_Actions_Push_Toward_PQC.pdf`
- **Title:** Immediate Actions to Push Toward Post-Quantum, version 1.0, December 2026
- **Source:** https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- **Terms:** a work of the United States Government. The document says that it may be shared
  broadly. Name and seal of the NSA must not be used to suggest an endorsement.

### NSA CNSA 2.0 FAQ

- **Publisher:** National Security Agency (NSA), USA
- **File:** `reference-material/CSI_CNSA_2.0__FAQ_v2.2.pdf`
- **Title:** Commercial National Security Algorithm Suite 2.0 and Quantum Computing
  Frequently Asked Questions, PP-26-3194, version 2.2, October 2026
- **Source:** https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF
- **Terms:** as for the advisory above.

### RFC 9151

- **Author:** D. Cooley, National Security Agency (NSA), USA
- **Files:** `reference-material/rfc9151.pdf`, and the text of errata report 7724 in
  `reference-material/rfc9151.errata.txt`
- **Title:** Commercial National Security Algorithm (CNSA) Suite Profile for TLS and DTLS 1.2
  and 1.3, Independent Submission, April 2022
- **Source:** https://www.rfc-editor.org/info/rfc9151
- **Terms:** as for RFC 9212 below.

### RFC 9212

- **Authors:** N. Gajcowski, M. Jenkins, National Security Agency (NSA), USA
- **File:** `reference-material/rfc9212.pdf`
- **Title:** Commercial National Security Algorithm (CNSA) Suite Cryptography for Secure Shell
  (SSH), Independent Submission, March 2022
- **Source:** https://www.rfc-editor.org/info/rfc9212
- **Terms:** copyright (c) 2022 IETF Trust and the persons identified as the document authors.
  All rights reserved. The
  [Trust Legal Provisions](https://trustee.ietf.org/documents/trust-legal-provisions/tlp-5)
  allow to copy, publish and distribute it; here it is complete and unchanged.

### Internet-Drafts for CNSA 2.0

- **Authors:** A. Becker, M. Jenkins, for SSH also C. Wynn, National Security Agency (NSA), USA
- **Files:** `reference-material/draft-becker-cnsa2-tls-profile-06.txt` and
  `reference-material/draft-becker-cnsa2-ssh-profile-08.txt`
- **Titles:** Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for TLS 1.3,
  30 October 2026, and Commercial National Security Algorithm (CNSA) Suite 2.0 Profile for
  SSH, 3 December 2026. Both are work in progress.
- **Source:** https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/ and
  https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/08/
- **Terms:** copyright (c) 2026 IETF Trust and the persons identified as the document authors.
  All rights reserved. The Trust Legal Provisions named above allow to copy, publish and
  distribute the complete document.

### NCSC guidance

- **Publisher:** National Cyber Security Centre (NCSC), United Kingdom
- **Files:** `reference-material/Using-TLS-to-protect-data_0.pdf` (Using TLS to protect data,
  version 1.2, 15 October 2026) and `reference-material/NCSC-PQC-timeline.pdf` (PQC Migration
  Timeline, June 2025)
- **Source:** https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data and
  https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
- **Terms:** Crown copyright. Contains public sector information licensed under the
  [Open Government Licence v3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/).
  It covers the logo of the NCSC only as an integral part of the complete document.

### BSI TR-02102-2

- **Publisher:** Bundesamt für Sicherheit in der Informationstechnik (BSI), Germany
- **File:** none, the document is not part of this package
- **Title:** Technische Richtlinie TR-02102-2, Kryptographische Verfahren: Empfehlungen und
  Schlüssellängen, Teil 2: Verwendung von Transport Layer Security (TLS), version 2026-01
- **Source:** https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=14
- **Terms:** copyright Bundesamt für Sicherheit in der Informationstechnik 2026. Its
  [terms of use](https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html)
  allow non-commercial use of the unchanged file. Commercial use, republishing and mirroring
  need the consent of the BSI, and the federal eagle on the title page its written consent.
  The GPL allows commercial use of this package, so the file is linked and not included.

### BSI TR-02102-4

- **Publisher:** Bundesamt für Sicherheit in der Informationstechnik (BSI), Germany
- **File:** none, the document is not part of this package
- **Title:** Technische Richtlinie TR-02102-4, Kryptographische Verfahren: Empfehlungen und
  Schlüssellängen, Teil 4: Verwendung von Secure Shell (SSH), version 2026-01
- **Source:** https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-4.pdf?__blob=publicationFile&v=10
- **Terms:** as for part 2 above.

### BSI TR-02102-1

- **Publisher:** Bundesamt für Sicherheit in der Informationstechnik (BSI), Germany
- **File:** none, the document is not part of this package
- **Title:** Technische Richtlinie TR-02102-1, Kryptographische Verfahren: Empfehlungen und
  Schlüssellängen, version 2026-01, and the application notes on the page of the guideline
  (December 2026)
- **Source:** https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile&v=21
  and https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr-02102.html
- **Terms:** as for part 2 above.

### NCSC white paper

- **Publisher:** National Cyber Security Centre (NCSC), United Kingdom
- **File:** none, the document is a web page and not part of this package
- **Title:** Next steps in preparing for post-quantum cryptography, version 2.0, 14 August 2024
- **Source:** https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography
- **Terms:** Crown copyright, Open Government Licence v3.0 as for the NCSC guidance above.

### ITSP.40.062

- **Publisher:** Canadian Centre for Cyber Security, Communications Security Establishment
  Canada (CSE)
- **File:** none, the document is not part of this package
- **Title:** Guidance on securely configuring network protocols (ITSP.40.062), version 3,
  January 2025
- **Source:** https://www.cyber.gc.ca/en/guidance/guidance-securely-configuring-network-protocols-itsp40062
- **Terms:** copyright His Majesty the King in Right of Canada, as represented by the Minister
  of National Defence, 2025. The
  [terms](https://www.cse-cst.gc.ca/en/about-apropos/terms-and-conditions) ask for a written
  permission before it is redistributed commercially and before the symbols of the Government
  of Canada on it are used. The GPL allows commercial use of this package, so the document is
  linked and not included.
