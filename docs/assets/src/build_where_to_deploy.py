# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Rebuilds docs/assets/where-to-deploy.png from where-to-deploy.html.

Needs wkhtmltoimage (apt install wkhtmltopdf), Pillow, the Inter font and DejaVu Sans Mono.
Run from the repository root: python3 docs/assets/src/build_where_to_deploy.py
"""

import os
import subprocess
import tempfile

from PIL import Image

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "where-to-deploy.png")
ZOOM = 1.6


def main():
    with open(os.path.join(HERE, "where-to-deploy.html"), encoding="utf-8") as fh:
        html = fh.read().replace("<style>", "<style>html{zoom:%s}" % ZOOM, 1)
    with tempfile.TemporaryDirectory() as tmp:
        page, png = os.path.join(HERE, ".build.html"), os.path.join(tmp, "base.png")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(html)
        try:
            subprocess.run(["wkhtmltoimage", "-q", "--enable-local-file-access", "--width", "3200", "--height", "1600",
                            page, png], check=True)
        finally:
            os.unlink(page)
        img = Image.open(png).convert("RGB")
    img.save(OUT, optimize=True)
    print("wrote", os.path.normpath(OUT), img.size)


if __name__ == "__main__":
    main()
