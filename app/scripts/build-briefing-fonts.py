"""Rebuild the TTF fonts the staff briefing PDF embeds (app/data/pdf-fonts/).

pdfkit's font subsetter breaks on composite glyphs (é, à) read from WOFF2, so the PDF uses
TrueType copies of the same OFL families the app serves. Needs fontTools with brotli.

Usage, from a scratch directory:
  npm pack @fontsource/jetbrains-mono@5.3.0 @fontsource/ibm-plex-sans@5.3.0
  mkdir jbm plex && tar -xzf fontsource-jetbrains-mono-5.3.0.tgz -C jbm \
    && tar -xzf fontsource-ibm-plex-sans-5.3.0.tgz -C plex
  python3 <repo>/app/scripts/build-briefing-fonts.py \
    jbm/package plex/package <repo>/app/data/pdf-fonts
"""

import os
import sys
import tempfile

from fontTools.merge import Merger
from fontTools.ttLib import TTFont

# out file -> (package, [subset files]); subsets of one family merge into one face.
FACES = {
    "jetbrains-mono-700.ttf": (
        "jbm",
        [
            f"jetbrains-mono-{s}-700-normal.woff2"
            for s in ("latin", "latin-ext", "cyrillic", "greek")
        ],
    ),
    "ibm-plex-sans-400.ttf": (
        "plex",
        [f"ibm-plex-sans-{s}-400-normal.woff2" for s in ("latin", "latin-ext")],
    ),
    "ibm-plex-sans-600.ttf": (
        "plex",
        [f"ibm-plex-sans-{s}-600-normal.woff2" for s in ("latin", "latin-ext")],
    ),
}


def build(packages, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        for out, (pkg, subsets) in FACES.items():
            ttfs = []
            for i, name in enumerate(subsets):
                font = TTFont(os.path.join(packages[pkg], "files", name))
                font.flavor = None
                path = os.path.join(tmp, f"{out}.{i}.ttf")
                font.save(path)
                ttfs.append(path)
            Merger().merge(ttfs).save(os.path.join(out_dir, out))
            print("wrote", out)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    build({"jbm": sys.argv[1], "plex": sys.argv[2]}, sys.argv[3])
