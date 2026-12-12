# SPDX-License-Identifier: LicenseRef-CS365-Sarab (PolyForm-Noncommercial-1.0.0 with additional permission, see LICENSE)
# Copyright (C) 2026 InfoSec4TC FZE
"""Rebuilds docs/assets/how-it-works.png from how-it-works.html.

Needs wkhtmltoimage (apt install wkhtmltopdf), Pillow with libraqm, the Inter font and DejaVu Sans.
The Arabic sample alert is drawn with Pillow, because wkhtmltoimage places right-to-left text badly.
Run from the repository root: python3 docs/assets/src/build_diagram.py
"""

import os
import subprocess
import tempfile

from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "how-it-works.png")
ZOOM = 1.6
ARABIC = [
    [("حرج", True, True), ("، احتمال وكيل ذكاء اصطناعي: مرتفع", False, False)],
    [("أبلغ عن نموذجه وهدفه، وعُزل خلال ثوانٍ.", False, False)],
    [("افحص أولاً:", True, True), (" وحدات التحكم الصناعية", False, False)],
]


def main():
    with open(os.path.join(HERE, "how-it-works.html"), encoding="utf-8") as fh:
        html = fh.read().replace("<style>", "<style>html{zoom:%s}" % ZOOM, 1)
    with tempfile.TemporaryDirectory() as tmp:
        page, png = os.path.join(HERE, ".build.html"), os.path.join(tmp, "base.png")
        with open(page, "w", encoding="utf-8") as fh:
            fh.write(html)
        try:
            subprocess.run(["wkhtmltoimage", "-q", "--enable-local-file-access", "--width", "3200", "--height", "2000",
                            page, png], check=True)
        finally:
            os.unlink(page)
        img = Image.open(png).convert("RGB")
    draw = ImageDraw.Draw(img)
    fonts = {b: ImageFont.truetype(f"/usr/share/fonts/truetype/dejavu/DejaVuSans{'-Bold' if b else ''}.ttf", int(15 * ZOOM))
             for b in (False, True)}
    y = int(598 * ZOOM)
    for parts in ARABIC:
        x = int(1898 * ZOOM)
        for text, bold, red in parts:
            width = draw.textlength(text, font=fonts[bold], direction="rtl")
            draw.text((x - width, y), text, font=fonts[bold], fill=(208, 32, 46) if red else (27, 35, 48), direction="rtl")
            x -= width
        y += int(24 * ZOOM)
    img.save(OUT, optimize=True)
    print("wrote", os.path.normpath(OUT), img.size)


if __name__ == "__main__":
    main()
