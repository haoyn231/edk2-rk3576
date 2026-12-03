#!/usr/bin/env python3
"""Bake smooth 8-bit antialiased TrueType fonts into PocketJS DCFA v2 atlases."""

import os
import struct
import sys
from PIL import Image, ImageDraw, ImageFont

MAGIC = 0x41464344  # 'DCFA' LE
VERSION = 2
FLAG_BOLD = 1


def bake_atlas(ttf_path: str, px_size: int, slot: int, bold: bool, out_path: str):
    font = ImageFont.truetype(ttf_path, px_size)
    ascent, descent = font.getmetrics()
    cell_h = ascent + descent + 2
    baseline = ascent + 1
    line_height = cell_h + 2

    chars = [chr(cp) for cp in range(0x20, 0x7F)]  # 95 printable ASCII
    # Measure max glyph width (cell_w) and per-glyph advance / xoff
    metrics = []
    max_w = 4
    for ch in chars:
        bbox = font.getbbox(ch, anchor="ls")
        adv = max(1, int(round(font.getlength(ch))))
        if bbox is None:
            x0, y0, x1, y1 = 0, 0, 0, 0
        else:
            x0, y0, x1, y1 = bbox
        xoff = max(0, -x0)
        glyph_w = max(adv, x1 + xoff + 1)
        max_w = max(max_w, glyph_w)
        metrics.append((ord(ch), adv, xoff))

    cell_w = min(255, max_w)
    cell_h = min(255, cell_h)
    glyph_count = 1 + len(chars)  # gid 0 = tofu

    out = bytearray()
    # Header (16 bytes)
    out += struct.pack(
        "<IHHBBBBBBBB",
        MAGIC,
        VERSION,
        glyph_count,
        cell_w,
        cell_h,
        min(255, baseline),
        min(255, line_height),
        slot,
        FLAG_BOLD if bold else 0,
        0,
        0,
    )

    # Cmap entries (8 bytes each, sorted ascending by codepoint)
    # Entry 0: codepoint 0 -> gid 0 (tofu)
    out += struct.pack("<IHBB", 0, 0, min(255, px_size // 2 + 2), 0)
    for idx, (cp, adv, xoff) in enumerate(metrics):
        out += struct.pack("<IHBB", cp, idx + 1, min(255, adv), min(255, xoff))

    # Glyph 0: hollow tofu box
    tofu = Image.new("L", (cell_w, cell_h), 0)
    d = ImageDraw.Draw(tofu)
    d.rectangle([1, 2, max(2, px_size // 2), max(3, baseline - 1)], outline=220)
    out += tofu.tobytes()

    # Glyphs 1..=95: antialiased grayscale coverage
    for ch, (_, adv, xoff) in zip(chars, metrics):
        img = Image.new("L", (cell_w, cell_h), 0)
        draw = ImageDraw.Draw(img)
        draw.text((xoff, baseline), ch, fill=255, font=font, anchor="ls")
        out += img.tobytes()

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(out)
    print(f"Baked {out_path}: {glyph_count} glyphs, cell={cell_w}x{cell_h}, baseline={baseline}, size={len(out)} bytes")


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    regular = "/usr/share/fonts/noto/NotoSans-Regular.ttf"
    bold = "/usr/share/fonts/noto/NotoSans-Bold.ttf"
    if not os.path.exists(regular):
        regular = "/usr/share/fonts/liberation/LiberationSans-Regular.ttf"
        bold = "/usr/share/fonts/liberation/LiberationSans-Bold.ttf"

    bake_atlas(regular, 14, 0, False, os.path.join(base_dir, "assets", "body_font.dcfa"))
    bake_atlas(bold, 22, 1, True, os.path.join(base_dir, "assets", "title_font.dcfa"))


if __name__ == "__main__":
    main()
