"""Write TrueType copies of the vendored WOFF2 fonts for the PDF renderer.

pdfkit's font subsetter (fontkit) fails on WOFF2 composite glyphs such as accented
letters, so PDFs embed these .ttf copies instead. Run after refreshing
src/public/fonts: python3 app/scripts/build-pdf-fonts.py (needs fonttools and brotli).
"""

from pathlib import Path

from fontTools.ttLib import TTFont

HERE = Path(__file__).resolve().parent.parent
SRC = HERE / "src" / "public" / "fonts"
OUT = HERE / "data" / "pdf-fonts"
NAMES = [
    "ibm-plex-sans-latin-400-normal",
    "ibm-plex-sans-latin-600-normal",
    "chakra-petch-latin-700-normal",
    "jetbrains-mono-latin-400-normal",
]

OUT.mkdir(parents=True, exist_ok=True)
for name in NAMES:
    font = TTFont(str(SRC / f"{name}.woff2"))
    font.flavor = None
    font.save(str(OUT / f"{name}.ttf"))
    print(f"wrote {name}.ttf")
