# /// script
# requires-python = ">=3.11"
# dependencies = ["pillow", "numpy", "scipy", "opencv-python-headless"]
# ///
"""Bake the portrait's printing plate (static/scene/plate.webp) from the studio photo.

    uv run scripts/make_plate.py <photo.png>

The scene and the business card engrave the portrait in lines (assets/js/scene/press.js). They only need two grey
pictures of it, so that is all the plate holds, in one grey image of 1000 x 864:

- left, 800 x 864: the tone, with its shadows opened up so the hair and the hoodie hold lines too;
- top right, 200 x 216: the figure (white) against the background (black), softened. A quarter of the size is plenty
  for something this smooth.

The photo is not in the repository. Run this again only when the photo changes, then recapture the stills (README.md).
"""
import sys
from pathlib import Path

import cv2
import numpy as np
from PIL import Image, ImageDraw
from scipy import ndimage as nd

CROP = (66, 34, 1125, 1215)  # x, y, w, h in the 1254 x 1254 photo: head and shoulders
W, H = 800, 864
ARM = [(262, 528), (205, 545), (143, 588), (112, 640), (72, 733), (4, 864), (320, 864)]  # on the plate: traced by hand
OUT = Path(__file__).resolve().parent.parent / "static/scene/plate.webp"


def smooth(a, b, x):
    x = np.clip((x - a) / (b - a), 0, 1)
    return x * x * (3 - 2 * x)


def main():
    x, y, w, h = CROP
    photo = Image.open(sys.argv[1]).convert("RGB").crop((x, y, x + w, y + h)).resize((W, H), Image.LANCZOS)
    rgb = np.asarray(photo).astype(float) / 255
    lum = rgb @ [0.35, 0.50, 0.15]

    # The figure: what is clearly bright or warm (the hair) is him, what is clearly the studio's black is not, and
    # GrabCut settles the dark sleeves in between, on a picture with its shadows opened up.
    soft = nd.gaussian_filter(lum, 3)
    warm = nd.gaussian_filter(rgb[..., 0] - rgb[..., 2], 3)
    sure = nd.binary_opening((soft > 0.085) | (warm > 0.022), iterations=4)
    seeds = np.full((H, W), cv2.GC_PR_BGD, "uint8")
    seeds[nd.binary_dilation(sure, iterations=60)] = cv2.GC_PR_FGD
    seeds[nd.binary_erosion(sure, iterations=3)] = cv2.GC_FGD
    seeds[~nd.binary_dilation(sure, iterations=150)] = cv2.GC_BGD
    seeds[: int(0.55 * H)][~nd.binary_dilation(sure, iterations=14)[: int(0.55 * H)]] = cv2.GC_BGD
    opened = np.stack([nd.gaussian_filter(c, 1.5) for c in np.moveaxis(rgb, 2, 0)], 2) ** 0.45
    cv2.setRNGSeed(1)
    cv2.grabCut((opened * 255).astype("uint8"), seeds, None, np.zeros((1, 65)), np.zeros((1, 65)), 6, cv2.GC_INIT_WITH_MASK)
    fig = nd.binary_opening((seeds == cv2.GC_FGD) | (seeds == cv2.GC_PR_FGD), iterations=5)
    label, n = nd.label(fig)
    fig = label == 1 + np.argmax(nd.sum(fig, label, range(1, n + 1)))
    # His right arm is as black as the backdrop: its edge is only just visible in the photo, so it is drawn.
    arm = Image.new("L", (W, H))
    ImageDraw.Draw(arm).polygon(ARM, fill=1)
    fig = nd.binary_opening(fig & ~(np.indices((H, W))[1] < 180), iterations=3) | (np.asarray(arm) > 0)
    fig = np.pad(fig, ((0, 40), (0, 0)), mode="edge")  # past the bottom edge, so nothing there erodes or fades
    fig = nd.binary_fill_holes(nd.binary_closing(np.pad(fig, 40), iterations=18)[40:-40, 40:-40])
    mask = nd.gaussian_filter(fig.astype(float), 5)[:H]

    # Edges a little crisper (the lines soften them again), cloth and skin texture smoothed away (lines cannot show it).
    clean = cv2.bilateralFilter(lum.astype("float32"), 9, 0.05, 4)
    detail = clean + 0.45 * (clean - nd.gaussian_filter(clean, 5))
    tone = np.clip((detail - 0.035) * 1.28, 0, 1) ** 0.78

    sheet = np.zeros((H, W + W // 4))
    sheet[:, :W] = tone * smooth(0.05, 0.4, mask)  # nothing of the backdrop's noise
    small = np.asarray(Image.fromarray((mask * 255).astype("uint8")).resize((W // 4, H // 4), Image.LANCZOS)) / 255
    sheet[: H // 4, W:] = small
    Image.fromarray((sheet * 255).round().astype("uint8")).save(OUT, quality=72, method=6)
    print(OUT, OUT.stat().st_size, "bytes")


main()
