"""Build the shipped branding assets from the supplied KaizerScan logo.

Run with Pillow available (build-time only; the GUI itself never imports PIL):

    python tools/make_assets.py

The source banner is white-backed, so every output is a transparent PNG.  The
wordmark is recoloured to silver-with-red-edge exactly like KaizerCap's
``wordmark-dark.png`` so it reads on the near-black navigation bar; the emblem
keeps its original art and is only cut out.
"""

from __future__ import annotations

import os

from PIL import Image

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "assets", "kaizerscan-logo.jpg")
OUT = os.path.join(ROOT, "assets")

WORDMARK_BOX = (70, 150, 1085, 512)
EMBLEM_BOX = (1130, 0, 1700, 576)
FULL_BOX = (40, 100, 1700, 576)


def cut_white(image: Image.Image, floor: int = 246, span: int = 120) -> Image.Image:
    """Alpha from distance to white, leaving interior colour untouched."""
    rgba = image.convert("RGBA")
    px = rgba.load()
    w, h = rgba.size
    for y in range(h):
        for x in range(w):
            r, g, b, _ = px[x, y]
            lum = (r * 299 + g * 587 + b * 114) // 1000
            if lum >= floor:
                a = 0
            else:
                a = min(255, int((floor - lum) * 255 / span))
            px[x, y] = (r, g, b, a)
    return rgba


def cut_background(image: Image.Image) -> Image.Image:
    """Remove the white plate behind the mascot without punching holes in it.

    A flood fill from the corners leaves the pale beam and the white notches
    untouched, so background is instead judged per pixel: only neutral, very
    bright pixels fade out.  Light metal armour is saturated enough to stay
    opaque.
    """
    rgba = image.convert("RGBA")
    px = rgba.load()
    w, h = rgba.size
    for y in range(h):
        for x in range(w):
            r, g, b, _ = px[x, y]
            lum = (r * 299 + g * 587 + b * 114) // 1000
            sat = max(r, g, b) - min(r, g, b)
            if lum >= 246 and sat <= 26:
                a = 0
            elif lum >= 214 and sat <= 26:
                a = int((246 - lum) * 255 / 32)
            else:
                a = 255
            px[x, y] = (r, g, b, a)
    return rgba


def silver_wordmark(image: Image.Image) -> Image.Image:
    """Turn the dark-on-white wordmark into silver-on-transparent with red edges."""
    rgba = cut_white(image)
    px = rgba.load()
    w, h = rgba.size
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a == 0:
                continue
            lum = (r * 299 + g * 587 + b * 114) // 1000
            red = r - max(g, b)
            if red > 22:
                # keep the supplied red glow, lift it a touch for dark mode
                px[x, y] = (min(255, int(r * 1.08)), min(255, int(g * 1.02)),
                            min(255, int(b * 1.02)), a)
            else:
                v = max(168, min(248, 168 + int(lum * 0.32)))
                px[x, y] = (v, v, min(255, v + 6), a)
    return rgba


def trim(image: Image.Image) -> Image.Image:
    box = image.getbbox()
    return image.crop(box) if box else image


def save(image: Image.Image, name: str) -> str:
    path = os.path.join(OUT, name)
    image.save(path)
    print(f"{name:<24} {image.size[0]}x{image.size[1]}")
    return path


def fit(image: Image.Image, width: int) -> Image.Image:
    height = max(1, round(image.size[1] * width / image.size[0]))
    return image.resize((width, height), Image.LANCZOS)


def main() -> None:
    os.makedirs(OUT, exist_ok=True)
    banner = Image.open(SRC).convert("RGB")

    # --- wordmark ------------------------------------------------------- #
    word = silver_wordmark(banner.crop(WORDMARK_BOX))
    word = trim(word)
    save(word, "wordmark.png")
    save(fit(word, 592), "wordmark-592.png")   # nav: subsample 6 -> ~99x33
    save(fit(word, 900), "wordmark-large.png")

    # --- emblem --------------------------------------------------------- #
    emblem = trim(cut_background(banner.crop(EMBLEM_BOX)))
    save(emblem, "logo-256.png")
    save(fit(emblem, 128), "logo-128.png")

    # 64x80 portrait, matching KaizerCap's nav slot
    nav = Image.new("RGBA", (64, 80), (0, 0, 0, 0))
    scaled = emblem.copy()
    scaled.thumbnail((64, 80), Image.LANCZOS)
    nav.alpha_composite(scaled, ((64 - scaled.size[0]) // 2,
                                 (80 - scaled.size[1]) // 2))
    save(nav, "logo-64.png")
    save(nav.resize((32, 40), Image.LANCZOS), "logo-32.png")

    # --- full lockup (wordmark + mascot) -------------------------------- #
    # Compose from the two clean pieces so the mascot keeps its original
    # colour and nothing from the banner edge leaks in.
    mascot = emblem.copy()
    scale = (word.size[1] * 1.38) / mascot.size[1]
    mascot = mascot.resize((max(1, int(mascot.size[0] * scale)),
                            max(1, int(mascot.size[1] * scale))), Image.LANCZOS)
    gap = 46
    width = word.size[0] + gap + mascot.size[0]
    height = max(word.size[1], mascot.size[1]) + 8
    lock = Image.new("RGBA", (width, height), (0, 0, 0, 0))
    lock.alpha_composite(word, (0, (height - word.size[1]) // 2))
    lock.alpha_composite(mascot, (width - mascot.size[0],
                                  height - mascot.size[1]))
    lock = trim(lock)
    save(lock, "lockup.png")
    save(fit(lock, 760), "lockup-760.png")

    # --- window icon ---------------------------------------------------- #
    icon_src = emblem.copy()
    icon_src.thumbnail((256, 256), Image.LANCZOS)
    icon = Image.new("RGBA", (256, 256), (0, 0, 0, 0))
    icon.alpha_composite(icon_src, ((256 - icon_src.size[0]) // 2,
                                    (256 - icon_src.size[1]) // 2))
    icon.save(os.path.join(OUT, "logo.ico"),
              sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (256, 256)])
    print("logo.ico                 multi-size")


if __name__ == "__main__":
    main()
