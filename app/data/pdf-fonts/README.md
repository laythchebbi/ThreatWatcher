# Fonts for the staff briefing PDF

TrueType copies of two of the families in `src/public/fonts/`, embedded (as subsets) in the
PDF that `/briefings/:id/pdf` returns. They are not served over HTTP.

| File                     | Family and weight  | Subsets merged                    |
| ------------------------ | ------------------ | --------------------------------- |
| `ibm-plex-sans-400.ttf`  | IBM Plex Sans 400  | latin, latin-ext                  |
| `ibm-plex-sans-600.ttf`  | IBM Plex Sans 600  | latin, latin-ext                  |
| `jetbrains-mono-700.ttf` | JetBrains Mono 700 | latin, latin-ext, cyrillic, greek |

Why TTF: pdfkit's subsetter fails on composite glyphs (é, à) read from WOFF2. Cyrillic and
Greek are in the mono face so homoglyph lookalikes print their real letters.

Source: `@fontsource/ibm-plex-sans@5.3.0` and `@fontsource/jetbrains-mono@5.3.0`, the same
packages and files as the web fonts. Both are under the SIL Open Font License 1.1; the licence
files sit beside the fonts. To rebuild, follow the usage note at the top of
`scripts/build-pdf-fonts.py`.
