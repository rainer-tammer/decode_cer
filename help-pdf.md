# Printable A3 diagrams (`./help/*.pdf`)

The *Validation & check flows* section of `README.md` contains the tool's flow
diagrams as [Mermaid](https://mermaid.js.org/) blocks. For printing, each diagram
is also shipped as a **single-page A3 PDF** under `./help/`:

| File                                 | Diagram                                               |
|--------------------------------------|-------------------------------------------------------|
| `01-input-pipeline.a3.pdf`           | Input pipeline                                        |
| `02-chain-building.a3.pdf`           | Chain building & cache completion (AIA)               |
| `03-revocation-crl.a3.pdf`           | Revocation — CRL                                      |
| `04-revocation-ocsp.a3.pdf`          | Revocation — OCSP                                     |
| `05-sct-verification.a3.pdf`         | SCT signature verification (CT, RFC 6962)             |
| `06-ct-log-list-prime.a3.pdf`        | CT log list acquisition (`prime_trust.pl`)            |
| `07-trust-verification.a3.pdf`       | Trust verification & RFC 5280 path validation         |
| `08-jwk-jwks-decode.a3.pdf`          | JWK / JWKS decode                                     |
| `09-cipher-rating.a3.pdf`            | Cipher-suite rating (Mozilla SST) — per-suite verdict |
| `10-crl-priming.a3.pdf`              | CRL priming (`prime_trust.pl --crl`)                  |
| `11-cisco-extraction.a3.pdf`         | Cisco configuration certificate extraction            |
| `12-openpgp-key-decode.a3.pdf`       | OpenPGP key decode                                    |
| `13-jwt-jws-decode.a3.pdf`           | JWT / JWS decode                                      |
| `14-openpgp-signature-verify.a3.pdf` | OpenPGP signature verification                        |

Each PDF is one A3 page — portrait or landscape is chosen automatically from the
diagram's aspect ratio — with a title header and a `decode_cer` version footer.
They are linked from the rendered `README.html` (the **Help** page), so they can
be opened and printed straight from the browser, and they live next to
`README.html` under the server's `/help/` path.

## Source of truth

`README.md` is the **single source of truth** for the diagrams. The PDFs are a
pre-generated convenience: the normal docs build (`make doc`, i.e.
`render-doc.pl`) neither produces nor needs them. `render-doc.pl` uses only core
Perl and embeds each diagram's Mermaid source so the browser draws it with the
bundled `js/mermaid.min.js`; it does not rasterize and has no PDF path. That is
deliberate — the docs build must run on AIX/SLES with nothing but Perl.

Because of that, the PDFs are **committed to the package** and shipped as-is. You
only regenerate them when the README diagrams change.

## Regenerating: `make help-pdf`

```sh
make help-pdf          # or: sh tools/gen-help-pdf.sh
```

The target runs `tools/gen-help-pdf.sh`, which for each ```mermaid block in
`README.md`:

1. extracts the block to a temporary `.mmd`;
2. renders it to SVG with **mermaid-cli** (`mmdc`, which drives a headless
   Chrome);
3. wraps the SVG in a small HTML page with `@page { size: A3 <orientation> }`,
   a title header and a version footer;
4. prints that page to a single-page A3 PDF with **headless Chrome**
   (`--print-to-pdf`), writing `./help/<NN-slug>.a3.pdf`.

The script is **guarded**: if `mmdc` or a Chrome binary is not found it prints a
notice and exits 0 (the committed PDFs are left untouched), so `make help-pdf`
never breaks a build on a host without the tooling.

### Prerequisites

These are needed **only on the host where you regenerate** the PDFs — a developer
or build machine. They are **not** required for the normal build, nor on
AIX/SLES, nor in the container runtime.

- **mermaid-cli** (`mmdc`):

  ```sh
  npm install -g @mermaid-js/mermaid-cli@12.2.0
  ```

  (needs Node.js and npm; pinned to a release that bundles mermaid 12.4.x, so
  the PDFs match the client-side `js/mermaid.min.js`)

- **A Chrome/Chromium binary** — one of `google-chrome`,
  `google-chrome-stable`, `chromium`, `chromium-browser`, `chrome`. On a server
  without a display this still works; the script passes `--no-sandbox` and runs
  Chrome headless.

- **Perl** (core modules only) — already required by the project.

### Overrides

If the tools are installed under non-standard names or paths:

```sh
make help-pdf MMDC=/opt/node/bin/mmdc CHROME=/usr/bin/chromium-browser
# or, calling the script directly:
MMDC=/opt/node/bin/mmdc CHROME=/usr/bin/chromium-browser sh tools/gen-help-pdf.sh
```

## Adding, removing or reordering a diagram

1. Edit the diagram in `README.md` (the Mermaid block).
2. Update the ordered `slug|title` list near the top of
   `tools/gen-help-pdf.sh` — one entry per Mermaid block, **in document order**.
   The slug is the PDF filename stem. The script warns if the number of entries
   no longer matches the number of Mermaid blocks in `README.md`. Keep existing
   filenames when inserting a diagram: give the new one the next free number and
   put its entry at its document position (so `12-openpgp-key-decode` sits
   before `11-cisco-extraction` and `10-crl-priming`).
3. Update the download links in the *Validation & check flows* section of
   `README.md`, this table, and `MANIFEST`.
4. Run `make help-pdf`, then `make doc` to re-render `README.html`.

## Container

`make container` stages `./help/*.pdf` into the image's web root alongside
`README.html` (`/opt/decode_cer/htdocs/help/`), so the Help page's download links
resolve. The container runtime needs none of the generation tooling.
