#!/usr/bin/env python3
"""Build docs/assets/netsentry-hero.gif: animated network nodes with packets.

Original artwork drawn with Pillow. No external images, logos or fonts beyond
the system fonts that ship with Windows (Segoe UI)."""
import math, os, random
from PIL import Image, ImageDraw, ImageFont

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "assets", "netsentry-hero.gif")
W, H = 1200, 420
BG = (7, 14, 28)
CYAN = (56, 189, 248)
BLUE = (59, 130, 246)
WHITE = (241, 245, 249)
MUTED = (148, 163, 184)

random.seed(42)
# Nodes on a gentle arc, denser at the sides so the centre stays readable.
nodes = []
for i in range(26):
    x = random.uniform(30, W - 30)
    y = random.uniform(24, H - 24)
    if 300 < x < 900 and 120 < y < 300:
        y = random.choice([random.uniform(24, 100), random.uniform(320, H - 24)])
    nodes.append((x, y, random.uniform(2.0, 4.2)))
edges = []
for i, a in enumerate(nodes):
    dists = sorted(((math.dist(a[:2], b[:2]), j) for j, b in enumerate(nodes) if j != i))
    for _, j in dists[:2]:
        if (j, i) not in edges and (i, j) not in edges:
            edges.append((i, j))
packets = []
for _ in range(14):
    e = random.choice(edges)
    packets.append({"edge": e, "t": random.uniform(0, 1), "speed": random.uniform(0.006, 0.014)})


def font(size, bold=False):
    name = "seguisb.ttf" if bold else "segoeui.ttf"
    for base in ("C:/Windows/Fonts/", "C:\\Windows\\Fonts\\"):
        p = base + name
        if os.path.exists(p):
            return ImageFont.truetype(p, size)
    return ImageFont.load_default()


def frame(idx, n=48):
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img, "RGBA")
    # soft vignette glow top-left and bottom-right
    for gx, gy, col in ((120, 40, (29, 78, 216)), (W - 140, H - 50, (8, 145, 178))):
        for r in range(220, 0, -20):
            a = int(26 * (1 - r / 220))
            d.ellipse([gx - r, gy - r, gx + r, gy + r], fill=col + (a,))
    # scan sweep
    sx = ((idx / n) * (W + 260)) - 130
    for k in range(9):
        a = max(0, 26 - k * 3)
        d.rectangle([sx - k * 10, 0, sx - k * 10 + 6, H], fill=CYAN + (a,))
    # edges
    for i, j in edges:
        d.line([nodes[i][:2], nodes[j][:2]], fill=BLUE + (70,), width=1)
    # packets
    for p in packets:
        a, b = nodes[p["edge"][0]], nodes[p["edge"][1]]
        t = (p["t"] + idx * p["speed"]) % 1.0
        x, y = a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t
        for tail in range(4):
            tt = max(0.0, t - tail * 0.012)
            tx, ty = a[0] + (b[0] - a[0]) * tt, a[1] + (b[1] - a[1]) * tt
            r = max(1.2, 4.0 - tail)
            d.ellipse([tx - r, ty - r, tx + r, ty + r], fill=CYAN + (220 - tail * 45,))
    # nodes with pulse
    for x, y, r in nodes:
        pr = r + 1.5 * math.sin(idx * 0.35 + x * 0.05)
        d.ellipse([x - pr - 3, y - pr - 3, x + pr + 3, y + pr + 3], outline=CYAN + (90,), width=1)
        d.ellipse([x - r, y - r, x + r, y + r], fill=(191, 219, 254, 255))
    # centre card
    cw, ch = 620, 150
    cx0, cy0 = (W - cw) // 2, (H - ch) // 2
    d.rounded_rectangle([cx0, cy0, cx0 + cw, cy0 + ch], radius=18, fill=(10, 20, 38, 215), outline=CYAN + (120,), width=1)
    title = "NetSentry X"
    f1 = font(64, True)
    tw = d.textlength(title, font=f1)
    d.text(((W - tw) / 2, cy0 + 26), title, font=f1, fill=WHITE)
    sub = "Network Visibility  -  Deep Packet Inspection  -  Threat Intelligence"
    f2 = font(21, False)
    sw = d.textlength(sub, font=f2)
    d.text(((W - sw) / 2, cy0 + 108), sub, font=f2, fill=CYAN)
    return img


def main():
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    frames = [frame(i) for i in range(48)]
    frames[0].save(OUT, save_all=True, append_images=frames[1:], duration=70, loop=0, optimize=True)
    size = os.path.getsize(OUT)
    print(f"wrote {OUT}  {size/1024:.0f} KiB  frames=48 {W}x{H}")


if __name__ == "__main__":
    main()
