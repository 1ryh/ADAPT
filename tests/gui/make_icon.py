"""Generate the ADAPT application icon (adapt/resources/icons/adapt.png + adapt.ico) with Pillow.

Run once (the generated files are committed/bundled)::

    .\\.venv\\Scripts\\python.exe tests\\gui\\make_icon.py
"""

from __future__ import annotations

import os
import sys

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ICON_DIR = os.path.join(ROOT, "adapt", "resources", "icons")
SIZE = 256
ICO_SIZES = [(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)]


def _font(size: int):
    windir = os.environ.get("WINDIR", r"C:\Windows")
    for name in ("segoeuib.ttf", "arialbd.ttf", "seguisb.ttf"):
        path = os.path.join(windir, "Fonts", name)
        if os.path.isfile(path):
            try:
                return ImageFont.truetype(path, size)
            except OSError:
                continue
    return ImageFont.load_default()


def _gradient(size: int) -> Image.Image:
    top, bottom = (30, 58, 138), (14, 165, 233)  # #1e3a8a -> #0ea5e9
    grad = Image.new("RGBA", (size, size))
    draw = ImageDraw.Draw(grad)
    for y in range(size):
        t = y / (size - 1)
        color = tuple(int(top[i] + (bottom[i] - top[i]) * t) for i in range(3)) + (255,)
        draw.line([(0, y), (size, y)], fill=color)
    return grad


def make_icon(size: int = SIZE) -> Image.Image:
    scale = 4  # supersampling for smooth edges
    big = size * scale
    mask = Image.new("L", (big, big), 0)
    ImageDraw.Draw(mask).rounded_rectangle([0, 0, big - 1, big - 1], radius=int(big * 0.22), fill=255)
    base = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    base.paste(_gradient(big), (0, 0), mask)

    draw = ImageDraw.Draw(base)
    # shield outline
    cx = big / 2
    top, bottom = big * 0.14, big * 0.88
    left, right = big * 0.2, big * 0.8
    shield = [(cx, top), (right, top + big * 0.1), (right, big * 0.5), (cx, bottom), (left, big * 0.5),
              (left, top + big * 0.1)]
    draw.line(shield + shield[:2], fill=(255, 255, 255, 235), width=int(big * 0.035), joint="curve")
    # bold "A"
    font = _font(int(big * 0.46))
    text = "A"
    box = draw.textbbox((0, 0), text, font=font)
    tw, th = box[2] - box[0], box[3] - box[1]
    draw.text((cx - tw / 2 - box[0], big * 0.5 - th / 2 - box[1]), text, font=font, fill=(255, 255, 255, 255))
    icon = base.resize((size, size), Image.Resampling.LANCZOS)
    return icon.filter(ImageFilter.SMOOTH_MORE) if size < 64 else icon


def main() -> int:
    os.makedirs(ICON_DIR, exist_ok=True)
    icon = make_icon(SIZE)
    png_path = os.path.join(ICON_DIR, "adapt.png")
    ico_path = os.path.join(ICON_DIR, "adapt.ico")
    icon.save(png_path, format="PNG")
    icon.save(ico_path, format="ICO", sizes=ICO_SIZES)
    for path in (png_path, ico_path):
        sys.stdout.write(f"{path} ({os.path.getsize(path)} bytes)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
