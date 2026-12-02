# Vendored fonts

Served by the app itself (`/static/fonts/`) so pages make no request to a font CDN
and the Content-Security-Policy can stay `font-src 'self'`.

| Family         | Weights       | Source package                     |
| -------------- | ------------- | ---------------------------------- |
| Chakra Petch   | 600, 700      | `@fontsource/chakra-petch@5.3.0`   |
| JetBrains Mono | 400, 500, 700 | `@fontsource/jetbrains-mono@5.3.0` |
| IBM Plex Sans  | 400, 500, 600 | `@fontsource/ibm-plex-sans@5.3.0`  |

Subset: Latin only (`files/<family>-latin-<weight>-normal.woff2` in each package), except
JetBrains Mono 700, which also ships its latin-ext, cyrillic and greek subsets for the staff
briefing card (`css/briefing.css`), so a homoglyph lookalike draws in one face.
All three are under the SIL Open Font License 1.1; the licence files sit beside the fonts.

To refresh: in a scratch directory run
`npm pack @fontsource/chakra-petch @fontsource/jetbrains-mono @fontsource/ibm-plex-sans`,
extract each tarball, and copy the same files and each package's `LICENSE`
(renamed `LICENSE-<family>.txt`) over these.
