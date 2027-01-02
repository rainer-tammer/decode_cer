# Reference material

The documents behind the rules of the government ratings of TLS and SSH servers (README.md,
*Government ratings* and *SSH cipher test*). They are for reading only: the program does not
open them.

## In this directory

| File | Document | SHA-256 |
|---|---|---|
| `NIST.SP.800-52r2.pdf` | [NIST SP 800-52 Rev. 2](https://doi.org/10.6028/NIST.SP.800-52r2), August 2019 | `f9a4dbb9cc6ac6778bb9f4e6be9272c2f14d113f3ad241a295684ac6bd71f257` |
| `CSA_Immediate_Actions_Push_Toward_PQC.pdf` | [NSA, Immediate Actions to Push Toward Post-Quantum](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), PP-26-4956, version 1.0, December 2026 | `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a` |
| `CSI_CNSA_2.0__FAQ_v2.2.pdf` | [NSA, Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0__FAQ_v2.2.PDF), PP-26-3194, version 2.2, October 2026 | `bc430341c4ae2ca9af723dc4425a05f2d6dfc8e401bf36c3827e17b01362c60d` |
| `crypto-status.json` | [NIST, catalog of the transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), version 0.1.0, 30 December 2026 | `fbe5b0f99e0afc65e5965b9a430cb20ff9899881eabc8b1f479bfec95f0b23a5` |
| `crypto-status.schema.json` | the JSON schema of the catalog, version 0.3.0 | `016a4ed5b336eb2bce2febb1f8939028e2f96d5540a4b04ecb435375543fd8dd` |
| `rfc9151.pdf` | [RFC 9151, CNSA Suite Profile for TLS and DTLS 1.2 and 1.3](https://www.rfc-editor.org/info/rfc9151), April 2022 (CNSA 1.0) | `b88774c477b83814482bd9dfcf056c22dc07b28f45345598c138a0b05aafad24` |
| `rfc9151.errata.txt` | [errata report 7724](https://www.rfc-editor.org/errata/eid7724) for RFC 9151, verified, reported 8 December 2023 | `e51a404a3a4b2c09ec65da8bdd96778874caa7f7a589d16223e58e84f74c5e03` |
| `rfc9212.pdf` | [RFC 9212, CNSA Suite Cryptography for Secure Shell (SSH)](https://www.rfc-editor.org/info/rfc9212), March 2022 (CNSA 1.0) | `0fff7f16a676fb3748d024d387e11ba357184d7159cc6120e2cd654a789b5a2f` |
| `draft-becker-cnsa2-tls-profile-06.txt` | [Internet-Draft, CNSA 2.0 Profile for TLS 1.3](https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/06/), 30 October 2026, work in progress, expires 3 May 2027 | `e2c9c30f7ebd9743daac8be77ccdc1cd27f034dc78c4afcc35716426fe527c30` |
| `draft-becker-cnsa2-ssh-profile-08.txt` | [Internet-Draft, CNSA 2.0 Profile for SSH](https://datatracker.ietf.org/doc/draft-becker-cnsa2-ssh-profile/08/), 3 December 2026, work in progress, expires 6 June 2027 | `9abaca04645c85444816b98fc147042014e05ed5ef430246a186bc6897e03848` |
| `Using-TLS-to-protect-data_0.pdf` | [NCSC, Using TLS to protect data](https://www.ncsc.gov.uk/guidance/using-tls-to-protect-data), version 1.2, 15 October 2026 | `76495b09f69728347a14d87924d35db586f294fc909f835aa2af82da53848df8` |
| `NCSC-PQC-timeline.pdf` | [NCSC, PQC migration timeline](https://www.ncsc.gov.uk/guidance/pqc-migration-timelines), June 2025 | `7422198635c90709bcf9bed0c210db876dfa483d482bb2d513d3c90c55e20534` |

The PDF and JSON files are unchanged. The text files hold the complete text in UTF-8, the
drafts without the blank lines at the page breaks, the errata report without the web page
around it. The terms are in `COPYING.md`.

An Internet-Draft is not a standard and can change at any time. Look for a newer version, or
for the RFC, before you rely on it.

## Not in this directory

| Document | Why | SHA-256 of the version compared |
|---|---|---|
| [BSI TR-02102-2](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-2.pdf?__blob=publicationFile&v=14), version 2026-01, 27 January 2026 | the [terms of use of the BSI](https://www.bsi.bund.de/DE/Service/Nutzungsbedingungen/Nutzungsbedingungen_node.html) ask for its consent before a publication is republished | `eed80d1a38ec0d7d8908765c3a09ea6f17a7ca729bef95b0d358d5d129af3f1f` |
| [BSI TR-02102-4](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102-4.pdf?__blob=publicationFile&v=10) (SSH), version 2026-01, 27 January 2026 | as above | `d1ae824d84b8028b3e780c046b29aaaa48a2421be352cf4d3c36c7682eac9750` |
| [BSI TR-02102-1](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Publikationen/TechnischeRichtlinien/TR02102/BSI-TR-02102.pdf?__blob=publicationFile&v=21) (the general part: ML-KEM and ML-DSA, sections 2.4 and 5.3.4), version 2026-01, 23 January 2026 | as above | `07d18200c1434887ee31c503e633861d4dddb3c13d5881f533eac75f3720dcec` |
| [BSI, application notes on TR-02102](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr-02102.html), December 2026 | a web page, as above | none |
| [NCSC, Next steps in preparing for post-quantum cryptography](https://www.ncsc.gov.uk/whitepaper/next-steps-preparing-for-post-quantum-cryptography), white paper, version 2.0, 14 August 2024 | a web page, there is no file | none |
| [Canadian Centre for Cyber Security, ITSP.40.062](https://www.cyber.gc.ca/en/guidance/guidance-securely-configuring-network-protocols-itsp40062), version 3, January 2025 | the [terms](https://www.cse-cst.gc.ca/en/about-apropos/terms-and-conditions) ask for a written permission for commercial redistribution and for the government symbols | `0d7f8a67dfcef1a933a5c1963844550672b915819ed829784716ba60676cd65f` |

Download the documents and compare them with their SHA-256 to have the versions named here.
The page of the Canadian guidance has a link to the PDF file:

```
sha256sum BSI-TR-02102.pdf BSI-TR-02102-2.pdf BSI-TR-02102-4.pdf itsp.40.062*.pdf
```
