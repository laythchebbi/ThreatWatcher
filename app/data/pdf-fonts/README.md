# Fonts for the PDF renderers

TrueType copies of families in `src/public/fonts/`, embedded (as subsets) in the PDFs the app
returns. They are not served over HTTP. Why TTF: pdfkit's subsetter fails on composite glyphs
(é, à) read from WOFF2.

Two sets live here because two features were built in parallel. Merging them into one set is
a follow-up.

Staff briefing PDF (`/briefings/:id/pdf`), built by `scripts/build-briefing-fonts.py`:

| File                     | Family and weight  | Subsets merged                    |
| ------------------------ | ------------------ | --------------------------------- |
| `ibm-plex-sans-400.ttf`  | IBM Plex Sans 400  | latin, latin-ext                  |
| `ibm-plex-sans-600.ttf`  | IBM Plex Sans 600  | latin, latin-ext                  |
| `jetbrains-mono-700.ttf` | JetBrains Mono 700 | latin, latin-ext, cyrillic, greek |

Cyrillic and Greek are in the mono face so homoglyph lookalikes print their real letters.
Source: `@fontsource/ibm-plex-sans@5.3.0` and `@fontsource/jetbrains-mono@5.3.0`.

Recovery dossier PDF, built by `scripts/build-pdf-fonts.py` from the vendored WOFF2 files:
`ibm-plex-sans-latin-400-normal.ttf`, `ibm-plex-sans-latin-600-normal.ttf`,
`chakra-petch-latin-700-normal.ttf`, `jetbrains-mono-latin-400-normal.ttf`.

All families are under the SIL Open Font License 1.1; the licence files sit beside the fonts.
