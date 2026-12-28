#!/usr/bin/env python3
"""Generate AppIcon.icns for UniXNU Updater (blue-indigo rounded square, chip + upward OTA arrow)."""
import os, sys, subprocess
from PIL import Image, ImageDraw, ImageFilter

def lerp(a, b, t): return tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))

def render(S):
    k = S / 1024.0
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # macOS icon grid: content ~824/1024 with margin
    m = int(100 * k)
    box = (m, m, S - m, S - m)
    rad = int(185 * k)
    # gradient background
    grad = Image.new("RGBA", (S, S))
    gd = ImageDraw.Draw(grad)
    top, bot = (56, 132, 255), (79, 52, 214)
    for y in range(S):
        t = y / max(S - 1, 1)
        gd.line([(0, y), (S, y)], fill=lerp(top, bot, t) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius=rad, fill=255)
    # shadow
    sh = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(sh).rounded_rectangle((m, m + int(12 * k), S - m, S - m + int(12 * k)), radius=rad, fill=(0, 0, 0, 90))
    sh = sh.filter(ImageFilter.GaussianBlur(int(14 * k)))
    img.alpha_composite(sh)
    img.paste(grad, (0, 0), mask)
    # subtle top highlight
    hl = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(hl).rounded_rectangle(box, radius=rad, outline=(255, 255, 255, 70), width=max(1, int(6 * k)))
    img.alpha_composite(hl)
    d = ImageDraw.Draw(img)
    # chip body
    c0, c1 = int(262 * k), int(762 * k)
    d.rounded_rectangle((c0, c0, c1, c1), radius=int(70 * k), fill=(255, 255, 255, 38), outline=(255, 255, 255, 235), width=max(2, int(22 * k)))
    # chip pins
    pw, pl = int(22 * k), int(62 * k)
    for i in range(4):
        p = int((330 + i * 122) * k)
        d.rounded_rectangle((p - pw // 2, c0 - pl, p + pw // 2, c0 + int(4 * k)), radius=pw // 2, fill=(255, 255, 255, 235))
        d.rounded_rectangle((p - pw // 2, c1 - int(4 * k), p + pw // 2, c1 + pl), radius=pw // 2, fill=(255, 255, 255, 235))
        d.rounded_rectangle((c0 - pl, p - pw // 2, c0 + int(4 * k), p + pw // 2), radius=pw // 2, fill=(255, 255, 255, 235))
        d.rounded_rectangle((c1 - int(4 * k), p - pw // 2, c1 + pl, p + pw // 2), radius=pw // 2, fill=(255, 255, 255, 235))
    # upward arrow
    cx = S // 2
    sw = int(74 * k)
    d.rounded_rectangle((cx - sw // 2, int(470 * k), cx + sw // 2, int(690 * k)), radius=sw // 2, fill=(255, 255, 255, 255))
    hw = int(150 * k)
    d.polygon([(cx - hw, int(500 * k)), (cx + hw, int(500 * k)), (cx, int(330 * k))], fill=(255, 255, 255, 255))
    return img

def main(out):
    iconset = out + ".iconset"
    os.makedirs(iconset, exist_ok=True)
    base = render(1024)
    for sz in (16, 32, 128, 256, 512):
        base.resize((sz, sz), Image.LANCZOS).save(os.path.join(iconset, f"icon_{sz}x{sz}.png"))
        base.resize((sz * 2, sz * 2), Image.LANCZOS).save(os.path.join(iconset, f"icon_{sz}x{sz}@2x.png"))
    subprocess.check_call(["iconutil", "-c", "icns", iconset, "-o", out])
    base.save(os.path.join(os.path.dirname(out) or ".", "AppIcon-preview.png"))
    for f in os.listdir(iconset):
        os.remove(os.path.join(iconset, f))
    os.rmdir(iconset)

if __name__ == "__main__":
    main(sys.argv[1])
