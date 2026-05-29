#!/usr/bin/env python3
"""
tomodachi_cltp_studio_v1.py

All-in-one Tomodachi Life CLTP studio: UGC creator, Mii LTD editor, receiver/sender launcher, and transfer-bin builder.

This reimplements the relevant LivingTheDreamToolkit TextureProcessor code in
Python:
  - PNG resize/load
  - sRGB -> linear conversion
  - Nintendo block-linear swizzle
  - BC1 encode for ugctex
  - BC3 encode for thumbnails
  - zstd compression

No dotnet/toolkit executable required.

Supported custom UGC container types:
  Food       .ltdf
  Cloth      .ltdc
  Goods      .ltdg
  Interior   .ltdi
  Exterior   .ltde
  MapObject  .ltdo
  MapFloor   .ltdl

Goods subtypes:
  Invalid, Book, CD, DVD, Game, Pet, Other

Requirements:
  python3 -m pip install pillow zstandard

Run:
  python3 tomodachi_cltp_studio_v1.py

Open:
  .ltdc/.ltdg/etc or a captured/sendable CLTP .bin.

Create:
  File -> Create new UGC from PNG...
"""

from __future__ import annotations

import json
import math
import re
import struct
import sys
import tkinter as tk
import os
import queue
import shlex
import subprocess
import threading
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

try:
    from PIL import Image
except Exception:
    Image = None

try:
    import zstandard as zstd
except Exception:
    zstd = None


MARK_NAME = b"\xa2\xa2\xa2\xa2"
MARK_CANVAS = b"\xa3\xa3\xa3\xa3"
MARK_UGC = b"\xa4\xa4\xa4\xa4"
MARK_THUMB = b"\xa5\xa5\xa5\xa5"
YB_MAGIC = b"YB\x07\x00"

UGC_KINDS = ["Food", "Cloth", "Goods", "Interior", "Exterior", "MapObject", "MapFloor"]
EXTENSIONS = {
    "Food": ".ltdf",
    "Cloth": ".ltdc",
    "Goods": ".ltdg",
    "Interior": ".ltdi",
    "Exterior": ".ltde",
    "MapObject": ".ltdo",
    "MapFloor": ".ltdl",
}
FIELD_COUNTS = {
    "Food": 10,
    "Cloth": 10,
    "Goods": 17,
    "Interior": 8,
    "Exterior": 11,
    "MapObject": 13,
    "MapFloor": 8,
}
GOODS_TYPE = ["Invalid", "Book", "CD", "DVD", "Game", "Pet", "Other"]

DEFAULT_BLOCK_HEIGHT = 16
THUMB_BLOCK_HEIGHT = 8
ZSTD_LEVEL = 3


# ---------------- basic helpers ----------------

def safe_filename(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]+", "_", s).strip(" .")
    return s or "UGC"


def decode_utf16_fixed(raw: bytes) -> str:
    chars = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0:
            break
        chars.append(c)
    if not chars:
        return ""
    return bytes(bytearray(sum(([c & 0xff, c >> 8] for c in chars), []))).decode("utf-16le", "replace")


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    raw = text.encode("utf-16le", "replace")
    if len(raw) > byte_len:
        raw = raw[:byte_len]
        if len(raw) & 1:
            raw = raw[:-1]
    return raw + b"\x00" * (byte_len - len(raw))


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        return None, bytearray(data)
    nul = data.find(b"\x00")
    if nul < 0:
        raise ValueError("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_cltp_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode("ascii") + b"\x00"


def ascii_strings(data: bytes, min_len=3):
    out = []
    i = 0
    while i < len(data):
        if 32 <= data[i] <= 126:
            j = i
            while j < len(data) and 32 <= data[j] <= 126:
                j += 1
            if j - i >= min_len:
                out.append({
                    "offset": i,
                    "length": j - i,
                    "text": data[i:j].decode("ascii", "replace"),
                    "nul_after": j < len(data) and data[j] == 0,
                })
            i = j
        else:
            i += 1
    return out


def patch_ascii_fixed(buf: bytearray, offset: int, length: int, text: str):
    raw = text.encode("utf-8", "replace")
    trunc = False
    if len(raw) > length:
        raw = raw[:length]
        trunc = True
    buf[offset:offset + length] = raw + b"\x00" * (length - len(raw))
    return trunc


# ---------------- TextureProcessor port ----------------

def require_texture_deps():
    missing = []
    if Image is None:
        missing.append("pillow")
    if zstd is None:
        missing.append("zstandard")
    if missing:
        raise RuntimeError(
            "Missing Python packages: "
            + ", ".join(missing)
            + "\nInstall with:\n  python3 -m pip install pillow zstandard"
        )


def zstd_compress(data: bytes, level: int = ZSTD_LEVEL) -> bytes:
    require_texture_deps()
    return zstd.ZstdCompressor(level=level).compress(data)


def div_round_up(n: int, d: int) -> int:
    return (n + d - 1) // d


def gob_address(x: int, y: int, width_in_gobs: int, bpe: int, block_height: int) -> int:
    x_bytes = x * bpe
    gob = (
        (y // (8 * block_height)) * 512 * block_height * width_in_gobs
        + (x_bytes // 64) * 512 * block_height
        + ((y % (8 * block_height)) // 8) * 512
    )
    x_in_gob = x_bytes % 64
    y_in_gob = y % 8
    return (
        gob
        + ((x_in_gob % 64) // 32) * 256
        + ((y_in_gob % 8) // 2) * 64
        + ((x_in_gob % 32) // 16) * 32
        + (y_in_gob % 2) * 16
        + (x_in_gob % 16)
    )


def swizzle_block_linear(data: bytes, width: int, height: int, bpe: int, block_height: int, base_buffer: bytes | None = None) -> bytes:
    width_in_gobs = div_round_up(width * bpe, 64)
    padded_height = div_round_up(height, 8 * block_height) * (8 * block_height)
    padded_size = width_in_gobs * padded_height * 64
    if base_buffer is not None and len(base_buffer) == padded_size:
        out = bytearray(base_buffer)
    else:
        out = bytearray(padded_size)
    for y in range(height):
        for x in range(width):
            linear = (y * width + x) * bpe
            swz = gob_address(x, y, width_in_gobs, bpe, block_height)
            out[swz:swz + bpe] = data[linear:linear + bpe]
    return bytes(out)


_srgb_to_linear = None


def srgb_to_linear_lut():
    global _srgb_to_linear
    if _srgb_to_linear is not None:
        return _srgb_to_linear
    lut = []
    for i in range(256):
        s = i / 255.0
        lin = s / 12.92 if s <= 0.04045 else ((s + 0.055) / 1.055) ** 2.4
        lut.append(max(0, min(255, round(lin * 255.0))))
    _srgb_to_linear = lut
    return lut


def convert_srgb_to_linear(rgba: bytearray):
    lut = srgb_to_linear_lut()
    for i in range(0, len(rgba), 4):
        rgba[i] = lut[rgba[i]]
        rgba[i + 1] = lut[rgba[i + 1]]
        rgba[i + 2] = lut[rgba[i + 2]]


def rgb565_encode(r: int, g: int, b: int) -> int:
    r5 = (r * 31 + 127) // 255
    g6 = (g * 63 + 127) // 255
    b5 = (b * 31 + 127) // 255
    return (r5 << 11) | (g6 << 5) | b5


def rgb565_decode(c: int):
    r = ((c >> 11) & 0x1F) * 255 // 31
    g = ((c >> 5) & 0x3F) * 255 // 63
    b = (c & 0x1F) * 255 // 31
    return r, g, b


def color_dist_sq(r1, g1, b1, r2, g2, b2):
    dr, dg, db = r1 - r2, g1 - g2, b1 - b2
    return dr * dr + dg * dg + db * db


def bc1_encode(rgba: bytes, tex_w: int, tex_h: int) -> bytes:
    blocks_x = tex_w // 4
    blocks_y = tex_h // 4
    out = bytearray(blocks_x * blocks_y * 8)
    block = bytearray(64)
    for by in range(blocks_y):
        for bx in range(blocks_x):
            has_alpha = False
            for row in range(4):
                for col in range(4):
                    px = bx * 4 + col
                    py = by * 4 + row
                    src = (py * tex_w + px) * 4
                    dst = (row * 4 + col) * 4
                    block[dst:dst + 4] = rgba[src:src + 4]
                    if rgba[src + 3] < 128:
                        has_alpha = True
            bc1_encode_block(block, has_alpha, out, (by * blocks_x + bx) * 8)
    return bytes(out)


def bc1_encode_block(block: bytes, has_alpha: bool, out: bytearray, off: int):
    min_r = min_g = min_b = 255
    max_r = max_g = max_b = 0
    opaque = 0
    for i in range(16):
        p = i * 4
        if block[p + 3] < 128:
            continue
        opaque += 1
        r, g, b = block[p], block[p + 1], block[p + 2]
        min_r, min_g, min_b = min(min_r, r), min(min_g, g), min(min_b, b)
        max_r, max_g, max_b = max(max_r, r), max(max_g, g), max(max_b, b)

    if opaque == 0:
        out[off:off + 8] = b"\x00\x00\x00\x00\xff\xff\xff\xff"
        return

    c0 = rgb565_encode(max_r, max_g, max_b)
    c1 = rgb565_encode(min_r, min_g, min_b)

    if has_alpha:
        if c0 > c1:
            c0, c1 = c1, c0
    else:
        if c0 < c1:
            c0, c1 = c1, c0
        if c0 == c1:
            if c0 < 0xFFFF:
                c0 += 1
            else:
                c1 -= 1

    r0, g0, b0 = rgb565_decode(c0)
    r1, g1, b1 = rgb565_decode(c1)
    if c0 > c1:
        p2 = ((2 * r0 + r1) // 3, (2 * g0 + g1) // 3, (2 * b0 + b1) // 3)
        p3 = ((r0 + 2 * r1) // 3, (g0 + 2 * g1) // 3, (b0 + 2 * b1) // 3)
        idx3_trans = False
    else:
        p2 = ((r0 + r1) // 2, (g0 + g1) // 2, (b0 + b1) // 2)
        p3 = (0, 0, 0)
        idx3_trans = True

    indices = 0
    for i in range(16):
        p = i * 4
        r, g, b, a = block[p], block[p + 1], block[p + 2], block[p + 3]
        if a < 128 and idx3_trans:
            best = 3
        else:
            dists = [
                color_dist_sq(r, g, b, r0, g0, b0),
                color_dist_sq(r, g, b, r1, g1, b1),
                color_dist_sq(r, g, b, *p2),
            ]
            best = min(range(3), key=lambda k: dists[k])
            if not idx3_trans:
                d3 = color_dist_sq(r, g, b, *p3)
                if d3 < dists[best]:
                    best = 3
        indices |= best << (2 * i)

    struct.pack_into("<HHI", out, off, c0, c1, indices)


def bc3_encode(rgba: bytes, tex_w: int, tex_h: int) -> bytes:
    blocks_x = tex_w // 4
    blocks_y = tex_h // 4
    out = bytearray(blocks_x * blocks_y * 16)
    block = bytearray(64)
    for by in range(blocks_y):
        for bx in range(blocks_x):
            for row in range(4):
                for col in range(4):
                    px = bx * 4 + col
                    py = by * 4 + row
                    src = (py * tex_w + px) * 4
                    dst = (row * 4 + col) * 4
                    block[dst:dst + 4] = rgba[src:src + 4]
            bc3_encode_block(block, out, (by * blocks_x + bx) * 16)
    return bytes(out)


def bc3_encode_block(block: bytes, out: bytearray, off: int):
    alphas_src = [block[i * 4 + 3] for i in range(16)]
    min_a = min(alphas_src)
    max_a = max(alphas_src)
    a0, a1 = (max_a, min_a) if min_a != max_a else (max_a, max_a)
    out[off] = a0
    out[off + 1] = a1

    pal = [0] * 8
    pal[0], pal[1] = a0, a1
    if a0 > a1:
        pal[2] = (6 * a0 + 1 * a1) // 7
        pal[3] = (5 * a0 + 2 * a1) // 7
        pal[4] = (4 * a0 + 3 * a1) // 7
        pal[5] = (3 * a0 + 4 * a1) // 7
        pal[6] = (2 * a0 + 5 * a1) // 7
        pal[7] = (1 * a0 + 6 * a1) // 7
    else:
        pal[2] = pal[3] = pal[4] = pal[5] = a0
        pal[6], pal[7] = 0, 255

    alpha_bits = 0
    for i, a in enumerate(alphas_src):
        best = min(range(8), key=lambda k: abs(a - pal[k]))
        alpha_bits |= best << (3 * i)
    for i in range(6):
        out[off + 2 + i] = (alpha_bits >> (8 * i)) & 0xFF

    # Color half is BC1 opaque 4-color.
    min_r = min_g = min_b = 255
    max_r = max_g = max_b = 0
    for i in range(16):
        p = i * 4
        r, g, b = block[p], block[p + 1], block[p + 2]
        min_r, min_g, min_b = min(min_r, r), min(min_g, g), min(min_b, b)
        max_r, max_g, max_b = max(max_r, r), max(max_g, g), max(max_b, b)

    c0 = rgb565_encode(max_r, max_g, max_b)
    c1 = rgb565_encode(min_r, min_g, min_b)
    if c0 < c1:
        c0, c1 = c1, c0
    if c0 == c1:
        if c0 < 0xFFFF:
            c0 += 1
        else:
            c1 -= 1

    r0, g0, b0 = rgb565_decode(c0)
    r1, g1, b1 = rgb565_decode(c1)
    p2 = ((2 * r0 + r1) // 3, (2 * g0 + g1) // 3, (2 * b0 + b1) // 3)
    p3 = ((r0 + 2 * r1) // 3, (g0 + 2 * g1) // 3, (b0 + 2 * b1) // 3)

    color_indices = 0
    for i in range(16):
        p = i * 4
        r, g, b = block[p], block[p + 1], block[p + 2]
        dists = [
            color_dist_sq(r, g, b, r0, g0, b0),
            color_dist_sq(r, g, b, r1, g1, b1),
            color_dist_sq(r, g, b, *p2),
            color_dist_sq(r, g, b, *p3),
        ]
        best = min(range(4), key=lambda k: dists[k])
        color_indices |= best << (2 * i)

    struct.pack_into("<HHI", out, off + 8, c0, c1, color_indices)


def pil_rgba_bytes(path: Path, w: int, h: int) -> bytearray:
    require_texture_deps()
    img = Image.open(path).convert("RGBA")
    if img.size != (w, h):
        img = img.resize((w, h), Image.Resampling.LANCZOS)
    return bytearray(img.tobytes())


def ugctex_layout_for_kind(kind: str, original_len: int | None = None):
    # Mirrors toolkit detection. If replacing an existing texture, preserve layout.
    if original_len == 131072:
        return 512, 512, 8, 16, "bc1"
    if original_len == 98304:
        return 384, 384, 8, 16, "bc1"
    if original_len == 65536:
        return 256, 256, 16, 8, "bc3"

    # Food/goods often use the 384 BC1 layout in captured files; clothes/custom
    # art default to 512 BC1 like the toolkit.
    if kind == "Food":
        return 384, 384, 8, 16, "bc1"
    return 512, 512, 8, 16, "bc1"


def png_to_ugc_textures(path: Path, kind: str, *, original_ugctex: bytes | None = None, no_srgb: bool = False):
    """
    Return dict {canvas, ugctex, thumb} compressed as .zs bytes.
    """
    require_texture_deps()

    # Canvas: 256x256 RGBA8 swizzled.
    canvas = pil_rgba_bytes(path, 256, 256)
    if not no_srgb:
        convert_srgb_to_linear(canvas)
    canvas_swz = swizzle_block_linear(bytes(canvas), 256, 256, 4, DEFAULT_BLOCK_HEIGHT)
    canvas_zs = zstd_compress(canvas_swz)

    # UGC main texture.
    layout_w, layout_h, bpb, bh, fmt = ugctex_layout_for_kind(kind, len(original_ugctex) if original_ugctex else None)
    ugc = pil_rgba_bytes(path, layout_w, layout_h)
    if not no_srgb:
        convert_srgb_to_linear(ugc)
    blocks = bc3_encode(bytes(ugc), layout_w, layout_h) if fmt == "bc3" else bc1_encode(bytes(ugc), layout_w, layout_h)
    visible_blocks_w = layout_w // 4
    visible_blocks_h = layout_h // 4
    ugc_swz = swizzle_block_linear(
        blocks,
        visible_blocks_w,
        visible_blocks_h,
        bpb,
        bh,
        base_buffer=original_ugctex,
    )
    ugc_zs = zstd_compress(ugc_swz)

    # Thumb: 256x256 BC3 swizzled.
    thumb = pil_rgba_bytes(path, 256, 256)
    if not no_srgb:
        convert_srgb_to_linear(thumb)
    thumb_blocks = bc3_encode(bytes(thumb), 256, 256)
    thumb_swz = swizzle_block_linear(thumb_blocks, 64, 64, 16, THUMB_BLOCK_HEIGHT)
    thumb_zs = zstd_compress(thumb_swz)

    return {
        "canvas": canvas_zs,
        "ugctex": ugc_zs,
        "thumb": thumb_zs,
        "layout": {"width": layout_w, "height": layout_h, "format": fmt, "bytes_per_block": bpb, "block_height": bh},
    }


# ---------------- UGC container ----------------

class UgcContainer:
    def __init__(self, kind, fields, names, canvas, ugctex, thumb):
        self.kind = kind
        self.fields = bytearray(fields)
        self.names = bytearray(names)
        self.canvas = bytearray(canvas)
        self.ugctex = bytearray(ugctex)
        self.thumb = bytearray(thumb)

    @property
    def kind_index(self):
        return UGC_KINDS.index(self.kind)

    def encode(self):
        return b"".join([
            bytes([self.kind_index, 0, 0, 0]),
            bytes(self.fields),
            MARK_NAME,
            bytes(self.names),
            MARK_CANVAS,
            bytes(self.canvas),
            MARK_UGC,
            bytes(self.ugctex),
            MARK_THUMB,
            bytes(self.thumb),
        ])

    @staticmethod
    def decode(data: bytes):
        if len(data) < 4:
            raise ValueError("UGC data too small")
        idx = data[0]
        if idx >= len(UGC_KINDS):
            raise ValueError(f"bad UGC kind index {idx}")
        kind = UGC_KINDS[idx]
        a2 = data.find(MARK_NAME, 4)
        a3 = data.find(MARK_CANVAS, a2 + 4) if a2 >= 0 else -1
        a4 = data.find(MARK_UGC, a3 + 4) if a3 >= 0 else -1
        a5 = data.find(MARK_THUMB, a4 + 4) if a4 >= 0 else -1
        if min(a2, a3, a4, a5) < 0:
            raise ValueError("missing UGC markers")
        return UgcContainer(
            kind,
            data[4:a2],
            data[a2 + 4:a3],
            data[a3 + 4:a4],
            data[a4 + 4:a5],
            data[a5 + 4:],
        )

    @staticmethod
    def blank(kind: str, name: str, pronounce: str = ""):
        fields = b"\x00" * (FIELD_COUNTS[kind] * 4 + 12 + 8)
        c = UgcContainer(kind, fields, b"", b"", b"", b"")
        c.set_names(name, pronounce or name)
        if kind == "Goods":
            c.set_goods_type("Other")
        return c

    def names_info(self):
        out = {
            "name": decode_utf16_fixed(self.names[0:128]),
            "pronounce": decode_utf16_fixed(self.names[128:256]) if len(self.names) >= 256 else "",
        }
        if self.kind == "Goods":
            out["goods_text"] = decode_utf16_fixed(self.names[256:320]) if len(self.names) >= 320 else ""
            out["goods_pronounce"] = decode_utf16_fixed(self.names[320:448]) if len(self.names) >= 448 else ""
        return out

    def set_names(self, name, pronounce, goods_text="", goods_pronounce=""):
        if self.kind == "Goods":
            self.names = bytearray(
                encode_utf16_fixed(name, 128) +
                encode_utf16_fixed(pronounce or name, 128) +
                encode_utf16_fixed(goods_text, 64) +
                encode_utf16_fixed(goods_pronounce or goods_text, 128)
            )
        else:
            self.names = bytearray(
                encode_utf16_fixed(name, 128) +
                encode_utf16_fixed(pronounce or name, 128)
            )

    def goods_type(self):
        if self.kind != "Goods" or len(self.fields) < 4:
            return None
        v = struct.unpack_from("<I", self.fields, 0)[0]
        return GOODS_TYPE[v] if 0 <= v < len(GOODS_TYPE) else f"Unknown({v})"

    def set_goods_type(self, goods_type):
        if self.kind != "Goods":
            return
        if goods_type not in GOODS_TYPE:
            return
        if len(self.fields) < 4:
            self.fields += b"\x00" * (4 - len(self.fields))
        struct.pack_into("<I", self.fields, 0, GOODS_TYPE.index(goods_type))


def locate_ugc_container(payload: bytes):
    pos = 0
    best = None
    while True:
        a2 = payload.find(MARK_NAME, pos)
        if a2 < 0:
            break
        a3 = payload.find(MARK_CANVAS, a2 + 4)
        a4 = payload.find(MARK_UGC, a3 + 4) if a3 >= 0 else -1
        a5 = payload.find(MARK_THUMB, a4 + 4) if a4 >= 0 else -1
        if min(a3, a4, a5) < 0:
            pos = a2 + 4
            continue

        next_yb = payload.find(YB_MAGIC, a5 + 4)
        end = next_yb if next_yb > a5 else len(payload)

        for start in range(max(0, a2 - 512), a2):
            if start + 4 <= len(payload) and payload[start + 1:start + 4] == b"\x00\x00\x00" and payload[start] < len(UGC_KINDS):
                try:
                    container = UgcContainer.decode(payload[start:end])
                except Exception:
                    continue
                hit = {
                    "offset": start,
                    "end": end,
                    "length": end - start,
                    "container": container,
                    "score": end - start,
                }
                if best is None or hit["score"] > best["score"]:
                    best = hit
        pos = a2 + 4
    return best


def human_slots(payload: bytes):
    uuid_rx = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    slots = []
    for s in ascii_strings(payload):
        t = s["text"]
        if uuid_rx.match(t):
            continue
        if len(t) > 80:
            continue
        alpha = sum(ch.isalpha() for ch in t)
        if alpha == 0 and not any(ch.isdigit() for ch in t):
            continue
        if not s["nul_after"] and s["offset"] > 0x500:
            continue
        slots.append(s)
        if len(slots) >= 12:
            break
    return slots



# ---------------- CLTP UGC transfer injection ----------------

def decode_ugc_ltd_info(data: bytes):
    c = UgcContainer.decode(data)
    ni = c.names_info()
    return {
        "kind": c.kind,
        "kind_index": c.kind_index,
        "name": ni.get("name", ""),
        "pronounce": ni.get("pronounce", ""),
        "size": len(data),
        "extension": EXTENSIONS[c.kind],
    }


def inject_ugc_ltd_into_cltp_bytes(base_cltp: bytes, replacement_ltd: bytes, *, allow_size_change: bool = False):
    """
    Template-safe CLTP UGC injector.

    Takes a captured valid UGC CLTP and replaces the embedded LTD-style UGC
    container with replacement_ltd. Same-kind replacement is required.
    Same-size replacement is strongly preferred; size-change is experimental.
    """
    header, payload = split_cltp(base_cltp)
    if header is None:
        raise ValueError("Base template is not a CLTP .bin")

    repl = UgcContainer.decode(replacement_ltd)
    hit = locate_ugc_container(bytes(payload))
    if not hit:
        raise ValueError("Could not find an embedded UGC container in base CLTP")

    old_container = hit["container"]
    old_raw = bytes(payload[hit["offset"]:hit["end"]])

    if old_container.kind != repl.kind:
        raise ValueError(f"UGC kind mismatch: base CLTP contains {old_container.kind}, replacement is {repl.kind}")

    if len(replacement_ltd) != len(old_raw) and not allow_size_change:
        raise ValueError(
            f"Replacement LTD size differs from base container: {len(replacement_ltd)} != {len(old_raw)}.\n\n"
            "For safest transfers, use a base CLTP captured from the same UGC type/size.\n"
            "You can enable experimental size changes, but Tomodachi may reject it."
        )

    old_len = len(payload)
    payload[hit["offset"]:hit["end"]] = replacement_ltd
    out = make_cltp_header(len(payload)) + bytes(payload)
    meta = {
        "old_payload_len": old_len,
        "new_payload_len": len(payload),
        "size_changed": len(payload) != old_len,
        "container_offset": hit["offset"],
        "old_container_len": len(old_raw),
        "new_container_len": len(replacement_ltd),
        "kind": repl.kind,
        "old_name": old_container.names_info().get("name", ""),
        "new_name": repl.names_info().get("name", ""),
    }
    return out, meta


def create_experimental_new_cltp_from_ugc_ltd(replacement_ltd: bytes):
    """
    Create a bare CLTP SUPPLY containing only the UGC LTD container.

    This is mainly for analysis/testing. The game usually expects the full
    captured YB/envelope structure, so template injection is more likely to work.
    """
    payload = replacement_ltd
    return make_cltp_header(len(payload)) + payload, {
        "experimental": True,
        "note": "Bare CLTP containing only UGC LTD. Prefer template injection for real transfers.",
        "payload_len": len(payload),
    }


# ---------------- Mii/LTD helpers ----------------

MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
PERSONALITY_LEN = 18 * 4
MII_NAME_LEN = 64
MII_PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4

PERSONALITY_LABELS = [
    "Movement", "Speech", "Expressiveness", "Attitude",
    "Mood", "Overall", "Unknown6", "Unknown7", "Unknown8",
    "Unknown9", "Unknown10", "Unknown11", "Unknown12", "Unknown13",
    "Unknown14", "Unknown15", "Unknown16", "Unknown17",
]

PERSONALITY_TYPE_HINTS = {
    # Tomodachi-style names vary by region/version. These are only labels/hints.
    0: "Easygoing / unknown",
    1: "Outgoing / unknown",
    2: "Confident / unknown",
    3: "Independent / unknown",
}


def upgrade_ltd_to_v3(buf: bytes) -> bytes:
    mii = list(buf)
    original_version = mii[0]
    if original_version >= 3:
        return buf
    del mii[4]
    if original_version == 2:
        def find_arr(arr, marker):
            for i in range(0, len(arr) - len(marker) + 1):
                if arr[i:i + len(marker)] == marker:
                    return i
            return -1

        def rfind_arr(arr, marker):
            for i in range(len(arr) - len(marker), -1, -1):
                if arr[i:i + len(marker)] == marker:
                    return i
            return -1

        mii.insert(427, 0)
        canvas_marker = find_arr(mii, [0xA3, 0xA3, 0xA3])
        if canvas_marker < 0:
            raise ValueError("v2 LTD missing canvas marker")
        canvas_start = canvas_marker + 3
        ugc_marker = rfind_arr(mii, [0xA3, 0xA3, 0xA3])
        mii.insert(canvas_start, 0xA3)
        mii[ugc_marker + 1] = 0xA4
        mii[ugc_marker + 2] = 0xA4
        mii[ugc_marker + 3] = 0xA4
        mii.insert(ugc_marker + 3, 0xA4)
    mii[0] = 3
    return bytes(mii)


class LtdMii:
    def __init__(self, raw: bytes):
        if len(raw) < 4:
            raise ValueError("LTD too small")
        self.raw = bytearray(upgrade_ltd_to_v3(raw))
        self.version = self.raw[0]
        p = 4
        need = p + MII_BLOCK_LEN + PERSONALITY_LEN + MII_NAME_LEN + MII_PRONOUNCE_LEN + SEXUALITY_LEN
        if len(self.raw) < need:
            raise ValueError("LTD too small for known Mii layout")
        self.mii_offset = p
        self.personality_offset = p + MII_BLOCK_LEN
        self.name_offset = self.personality_offset + PERSONALITY_LEN
        self.pronounce_offset = self.name_offset + MII_NAME_LEN
        self.sexuality_offset = self.pronounce_offset + MII_PRONOUNCE_LEN

    @property
    def mii_block(self) -> bytes:
        return bytes(self.raw[self.mii_offset:self.mii_offset + MII_BLOCK_LEN])

    @mii_block.setter
    def mii_block(self, v: bytes):
        if len(v) != MII_BLOCK_LEN:
            raise ValueError("miiBlock must be 156 bytes")
        self.raw[self.mii_offset:self.mii_offset + MII_BLOCK_LEN] = v

    def name(self) -> str:
        return decode_utf16_fixed(self.raw[self.name_offset:self.name_offset + MII_NAME_LEN])

    def set_name(self, text: str):
        self.raw[self.name_offset:self.name_offset + MII_NAME_LEN] = encode_utf16_fixed(text, MII_NAME_LEN)

    def pronounce(self) -> str:
        return decode_utf16_fixed(self.raw[self.pronounce_offset:self.pronounce_offset + MII_PRONOUNCE_LEN])

    def set_pronounce(self, text: str):
        self.raw[self.pronounce_offset:self.pronounce_offset + MII_PRONOUNCE_LEN] = encode_utf16_fixed(text, MII_PRONOUNCE_LEN)

    def mii_block_name(self) -> str:
        # Common name area in our dumps.
        return decode_utf16_fixed(self.mii_block[0x14:0x14 + 20]) or decode_utf16_fixed(self.mii_block[0x18:0x18 + 20])

    def personality_values(self):
        return list(struct.unpack_from("<18i", self.raw, self.personality_offset))

    def set_personality_values(self, vals):
        vals = list(vals)[:18] + [0] * max(0, 18 - len(vals))
        struct.pack_into("<18i", self.raw, self.personality_offset, *vals[:18])

    def sexuality_hex(self):
        return bytes(self.raw[self.sexuality_offset:self.sexuality_offset + SEXUALITY_LEN]).hex()

    def set_sexuality_hex(self, hx: str):
        data = bytes.fromhex(hx.strip())
        if len(data) != SEXUALITY_LEN:
            raise ValueError("sexuality hex must be exactly 4 bytes / 8 hex chars")
        self.raw[self.sexuality_offset:self.sexuality_offset + SEXUALITY_LEN] = data

    def info(self):
        vals = self.personality_values()
        return {
            "version": self.version,
            "name": self.name(),
            "pronounce": self.pronounce(),
            "mii_block_name": self.mii_block_name(),
            "personality_values": vals,
            "personality_fields": {PERSONALITY_LABELS[i]: vals[i] for i in range(18)},
            "personality_type_hint": PERSONALITY_TYPE_HINTS.get(vals[5], "unknown"),
            "sexuality_hex": self.sexuality_hex(),
            "length": len(self.raw),
        }


def locate_mii_block_in_payload(payload: bytes):
    hits = []
    for off in range(0, max(0, len(payload) - MII_BLOCK_LEN + 1)):
        if payload[off:off + 4] != struct.pack("<I", MII_RAW_LEN):
            continue
        name14 = decode_utf16_fixed(payload[off + 0x14:off + 0x14 + 20])
        name18 = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        score = (12 if name14 else 0) + (4 if name18 else 0) + (6 if 0x70 <= off <= 0x180 else 0)
        hits.append({"offset": off, "score": score, "name14": name14, "name18": name18})
    if not hits:
        return None
    hits.sort(key=lambda x: x["score"], reverse=True)
    return hits[0]


def inject_ltd_mii_block_into_cltp(base_cltp: bytes, ltd_bytes: bytes):
    header, payload = split_cltp(base_cltp)
    if header is None:
        raise ValueError("base is not CLTP")
    ltd = LtdMii(ltd_bytes)
    hit = locate_mii_block_in_payload(bytes(payload))
    if not hit:
        raise ValueError("could not find embedded Mii block in base CLTP")
    payload[hit["offset"]:hit["offset"] + MII_BLOCK_LEN] = ltd.mii_block
    out = make_cltp_header(len(payload)) + bytes(payload)
    meta = {
        "mode": "mii-block-only-safe",
        "mii_block_offset": hit["offset"],
        "ltd_info": ltd.info(),
        "note": "Preserves CLTP envelope/UUID/validated outer strings; only swaps 156-byte Mii block.",
    }
    return out, meta


def classify_ugc_metadata_from_payload(payload: bytes):
    ugc_hit = locate_ugc_container(payload)
    if ugc_hit:
        c = ugc_hit["container"]
        info = c.names_info()
        return {
            "container_kind": c.kind,
            "name": info.get("name", ""),
            "pronounce": info.get("pronounce", ""),
            "goods_text": info.get("goods_text", ""),
            "goods_pronounce": info.get("goods_pronounce", ""),
            "goods_type": c.goods_type() if c.kind == "Goods" else None,
            "container_offset": ugc_hit["offset"],
            "container_len": ugc_hit["end"] - ugc_hit["offset"],
        }
    slots = human_slots(payload)
    return {
        "container_kind": None,
        "visible_slots": slots[:12],
        "likely_title": slots[0]["text"] if slots else "",
    }


# ---------------- process launcher helpers ----------------

class ProcessRunner:
    def __init__(self, text_widget: tk.Text):
        self.text = text_widget
        self.proc = None
        self.q = queue.Queue()
        self.thread = None

    def log(self, s: str):
        self.text.insert("end", s)
        self.text.see("end")

    def start(self, cmd: list[str], cwd: str | None = None):
        if self.proc and self.proc.poll() is None:
            raise RuntimeError("A process is already running")
        self.log("$ " + " ".join(shlex.quote(x) for x in cmd) + "\n")
        self.proc = subprocess.Popen(
            cmd,
            cwd=cwd or None,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        def reader():
            assert self.proc and self.proc.stdout
            for line in self.proc.stdout:
                self.q.put(line)
            self.q.put(f"\n[process exited {self.proc.wait()}]\n")

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()
        self.poll_queue()

    def poll_queue(self):
        while True:
            try:
                line = self.q.get_nowait()
            except queue.Empty:
                break
            self.log(line)
        if self.proc and self.proc.poll() is None:
            self.text.after(100, self.poll_queue)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.log("\n[terminate sent]\n")

# ---------------- GUI ----------------

class UgcEditor(tk.Tk):
    def __init__(self, initial=None):
        super().__init__()
        self.title("Tomodachi CLTP Studio")
        self.geometry("980x740")

        self.path = None
        self.header = None
        self.payload = None
        self.raw_ltd = None
        self.ugc_hit = None
        self.container = None
        self.mode = None
        self.slots = []
        self.mii_ltd = None
        self.last_ltd_path = None
        self.last_transfer_path = None

        self.var_file = tk.StringVar(value="No file loaded")
        self.var_mode = tk.StringVar(value="")
        self.var_kind = tk.StringVar(value="")
        self.var_name = tk.StringVar(value="")
        self.var_pronounce = tk.StringVar(value="")
        self.var_goods_text = tk.StringVar(value="")
        self.var_goods_pronounce = tk.StringVar(value="")
        self.var_goods_type = tk.StringVar(value="Other")
        self.var_slot0 = tk.StringVar(value="")
        self.var_slot1 = tk.StringVar(value="")
        self.var_slot2 = tk.StringVar(value="")
        self.var_slot3 = tk.StringVar(value="")
        self.var_no_srgb = tk.BooleanVar(value=False)

        self.var_mii_name = tk.StringVar(value="")
        self.var_mii_pronounce = tk.StringVar(value="")
        self.var_mii_sexuality = tk.StringVar(value="")
        self.personality_vars = [tk.StringVar(value="0") for _ in range(18)]

        self.var_keys = tk.StringVar(value="prod.keys")
        self.var_phy = tk.StringVar(value="phy0")
        self.var_host_ip = tk.StringVar(value="")
        self.var_local_ip = tk.StringVar(value="")
        self.var_ldn_name = tk.StringVar(value="keenen")
        self.var_mac = tk.StringVar(value="")
        self.var_passphrase = tk.StringVar(value="ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        self.var_sender_script = tk.StringVar(value="tomodachi_custom_protocol_sender_v13.py")
        self.var_receiver_script = tk.StringVar(value="tomodachi_custom_protocol_receiver_v6.py")
        self.var_workdir = tk.StringVar(value=os.getcwd())

        self.make_ui()
        if initial:
            self.open_path(Path(initial))

    def make_ui(self):
        menubar = tk.Menu(self)
        fm = tk.Menu(menubar, tearoff=False)
        fm.add_command(label="Open...", command=self.open_dialog)
        fm.add_command(label="Open Mii LTD...", command=self.open_mii_ltd_dialog)
        fm.add_command(label="Save As...", command=self.save_dialog)
        fm.add_command(label="Save as transfer .bin using base...", command=self.save_transfer_bin_dialog)
        fm.add_command(label="Save Mii transfer .bin using base...", command=self.save_mii_transfer_dialog)
        fm.add_command(label="Create experimental bare transfer .bin...", command=self.save_bare_transfer_dialog)
        fm.add_separator()
        fm.add_command(label="Create new UGC from PNG...", command=self.create_new_ugc_from_png)
        fm.add_command(label="Import PNG into current UGC...", command=self.import_png_into_current)
        fm.add_separator()
        fm.add_command(label="Export sidecars...", command=self.export_sidecars)
        fm.add_command(label="Import multiple .zs sidecars...", command=self.import_multiple_sidecars)
        fm.add_command(label="Import canvas.zs...", command=lambda: self.import_sidecar("canvas"))
        fm.add_command(label="Import ugctex.zs...", command=lambda: self.import_sidecar("ugctex"))
        fm.add_command(label="Import thumb.zs...", command=lambda: self.import_sidecar("thumb"))
        fm.add_separator()
        fm.add_command(label="Quit", command=self.destroy)
        menubar.add_cascade(label="File", menu=fm)
        self.config(menu=menubar)

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, textvariable=self.var_file).pack(anchor="w")
        ttk.Label(top, textvariable=self.var_mode).pack(anchor="w")
        ttk.Checkbutton(top, text="Skip sRGB conversion (--no-srgb)", variable=self.var_no_srgb).pack(anchor="w")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        main = ttk.Frame(nb, padding=10)
        nb.add(main, text="Editor")

        row = 0
        ttk.Label(main, text="Kind").grid(row=row, column=0, sticky="w")
        ttk.Entry(main, textvariable=self.var_kind, state="readonly", width=28).grid(row=row, column=1, sticky="we", padx=6)
        ttk.Label(main, text="Goods type").grid(row=row, column=2, sticky="w")
        ttk.Combobox(main, textvariable=self.var_goods_type, values=GOODS_TYPE, width=20).grid(row=row, column=3, sticky="we", padx=6)
        row += 1

        for label, var in [
            ("Name/title", self.var_name),
            ("Pronunciation", self.var_pronounce),
            ("Goods text", self.var_goods_text),
            ("Goods pronunciation", self.var_goods_pronounce),
        ]:
            ttk.Label(main, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(main, textvariable=var, width=60).grid(row=row, column=1, columnspan=3, sticky="we", padx=6, pady=3)
            row += 1

        ttk.Separator(main).grid(row=row, column=0, columnspan=4, sticky="we", pady=12)
        row += 1

        ttk.Label(main, text="CLTP visible slots (for non-LTD goods/media)").grid(row=row, column=0, columnspan=4, sticky="w")
        row += 1
        for label, var in [
            ("Slot 0 title", self.var_slot0),
            ("Slot 1 island/creator", self.var_slot1),
            ("Slot 2 creator/type", self.var_slot2),
            ("Slot 3 extra", self.var_slot3),
        ]:
            ttk.Label(main, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(main, textvariable=var, width=60).grid(row=row, column=1, columnspan=3, sticky="we", padx=6, pady=3)
            row += 1

        btns = ttk.Frame(main)
        btns.grid(row=row, column=0, columnspan=4, sticky="we", pady=10)
        ttk.Button(btns, text="Apply fields", command=self.apply_fields).pack(side="left", padx=4)
        ttk.Button(btns, text="Save As...", command=self.save_dialog).pack(side="left", padx=4)
        ttk.Button(btns, text="Save transfer .bin", command=self.save_transfer_bin_dialog).pack(side="left", padx=4)
        ttk.Button(btns, text="New UGC from PNG", command=self.create_new_ugc_from_png).pack(side="left", padx=4)
        ttk.Button(btns, text="PNG → current UGC", command=self.import_png_into_current).pack(side="left", padx=4)
        ttk.Button(btns, text="Export sidecars", command=self.export_sidecars).pack(side="left", padx=4)

        main.columnconfigure(1, weight=1)
        main.columnconfigure(3, weight=1)

        mii_tab = ttk.Frame(nb, padding=8)
        nb.add(mii_tab, text="Mii / LTD")
        self.make_mii_tab(mii_tab)

        ldn_tab = ttk.Frame(nb, padding=8)
        nb.add(ldn_tab, text="LDN Receive/Send")
        self.make_ldn_tab(ldn_tab)

        info_tab = ttk.Frame(nb, padding=8)
        nb.add(info_tab, text="Info")
        self.info = tk.Text(info_tab, wrap="word")
        self.info.pack(fill="both", expand=True)


    def make_mii_tab(self, parent):
        top = ttk.Frame(parent)
        top.pack(fill="x")
        ttk.Button(top, text="Open .ltd", command=self.open_mii_ltd_dialog).pack(side="left", padx=4)
        ttk.Button(top, text="Save .ltd As", command=self.save_mii_ltd_dialog).pack(side="left", padx=4)
        ttk.Button(top, text="Build Mii transfer .bin", command=self.save_mii_transfer_dialog).pack(side="left", padx=4)

        form = ttk.Frame(parent)
        form.pack(fill="x", pady=8)
        ttk.Label(form, text="Mii name").grid(row=0, column=0, sticky="w")
        ttk.Entry(form, textvariable=self.var_mii_name, width=40).grid(row=0, column=1, sticky="we", padx=5)
        ttk.Label(form, text="Pronunciation").grid(row=1, column=0, sticky="w")
        ttk.Entry(form, textvariable=self.var_mii_pronounce, width=40).grid(row=1, column=1, sticky="we", padx=5)
        ttk.Label(form, text="Sexuality/raw 4-byte hex").grid(row=2, column=0, sticky="w")
        ttk.Entry(form, textvariable=self.var_mii_sexuality, width=20).grid(row=2, column=1, sticky="w", padx=5)
        form.columnconfigure(1, weight=1)

        ttk.Label(parent, text="Personality / stats raw int32 fields").pack(anchor="w", pady=(8, 2))
        grid = ttk.Frame(parent)
        grid.pack(fill="both", expand=True)
        for i, label in enumerate(PERSONALITY_LABELS):
            r, c = divmod(i, 3)
            cell = ttk.Frame(grid, padding=2)
            cell.grid(row=r, column=c, sticky="we")
            ttk.Label(cell, text=f"{i:02d} {label}", width=18).pack(side="left")
            ttk.Entry(cell, textvariable=self.personality_vars[i], width=10).pack(side="left")
        for c in range(3):
            grid.columnconfigure(c, weight=1)

        ttk.Button(parent, text="Apply Mii/LTD fields in memory", command=self.apply_mii_fields).pack(anchor="w", pady=8)

    def make_ldn_tab(self, parent):
        cfg = ttk.LabelFrame(parent, text="LDN settings")
        cfg.pack(fill="x", padx=4, pady=4)

        rows = [
            ("Keys", self.var_keys),
            ("PHY", self.var_phy),
            ("Host IP", self.var_host_ip),
            ("Local IP", self.var_local_ip),
            ("LDN nickname", self.var_ldn_name),
            ("Spoof/client MAC if script supports it", self.var_mac),
            ("Passphrase", self.var_passphrase),
            ("Workdir", self.var_workdir),
            ("Receiver script", self.var_receiver_script),
            ("Sender script", self.var_sender_script),
        ]
        for r, (label, var) in enumerate(rows):
            ttk.Label(cfg, text=label).grid(row=r, column=0, sticky="w", padx=4, pady=2)
            ttk.Entry(cfg, textvariable=var, width=72).grid(row=r, column=1, sticky="we", padx=4, pady=2)
        cfg.columnconfigure(1, weight=1)

        btns = ttk.Frame(parent)
        btns.pack(fill="x", pady=6)
        ttk.Button(btns, text="Start batch receiver", command=self.launch_receiver).pack(side="left", padx=4)
        ttk.Button(btns, text="Send selected/current transfer", command=self.launch_sender).pack(side="left", padx=4)
        ttk.Button(btns, text="Stop process", command=lambda: self.runner.stop()).pack(side="left", padx=4)

        self.proc_text = tk.Text(parent, height=18, wrap="none")
        self.proc_text.pack(fill="both", expand=True)
        self.runner = ProcessRunner(self.proc_text)

    def log_info(self, obj):
        self.info.delete("1.0", "end")
        self.info.insert("end", json.dumps(obj, indent=2, default=str))

    def open_dialog(self):
        path = filedialog.askopenfilename(
            title="Open UGC LTD or CLTP bin",
            filetypes=[
                ("Tomodachi files", "*.bin *.ltdc *.ltdg *.ltdf *.ltdi *.ltde *.ltdo *.ltdl"),
                ("All files", "*.*"),
            ],
        )
        if path:
            self.open_path(Path(path))

    def open_path(self, path: Path):
        data = path.read_bytes()
        self.path = path
        self.header, self.payload = split_cltp(data)
        self.ugc_hit = None
        self.container = None
        self.raw_ltd = None
        self.slots = []
        self.mii_ltd = None
        self.last_ltd_path = None
        self.last_transfer_path = None

        if self.header is not None:
            self.mode = "CLTP"
            self.ugc_hit = locate_ugc_container(bytes(self.payload))
            if self.ugc_hit:
                self.container = self.ugc_hit["container"]
            self.slots = human_slots(bytes(self.payload))
        else:
            try:
                self.container = UgcContainer.decode(data)
                self.raw_ltd = bytearray(data)
                self.mode = "LTD"
            except Exception as e:
                try:
                    self.mii_ltd = LtdMii(data)
                    self.mode = "MII_LTD"
                    self.raw_ltd = bytearray(data)
                    self.populate_mii_fields()
                    self.var_file.set(str(path))
                    self.var_mode.set("Mode: MII_LTD")
                    self.log_info(self.mii_ltd.info())
                    return
                except Exception:
                    messagebox.showerror("Open failed", f"Not a supported UGC/Mii LTD/CLTP: {e}")
                    return
        self.populate_fields()

    def populate_fields(self):
        self.var_file.set(str(self.path) if self.path else "New in-memory UGC")
        self.var_mode.set(f"Mode: {self.mode}")
        self.var_slot0.set("")
        self.var_slot1.set("")
        self.var_slot2.set("")
        self.var_slot3.set("")

        info = {"path": str(self.path) if self.path else None, "mode": self.mode, "slots": self.slots}

        if self.header:
            info["cltp_header"] = self.header.decode("ascii", "replace").rstrip("\x00")
            info["payload_len"] = len(self.payload)

        if self.container:
            ni = self.container.names_info()
            self.var_kind.set(self.container.kind)
            self.var_name.set(ni.get("name", ""))
            self.var_pronounce.set(ni.get("pronounce", ""))
            self.var_goods_text.set(ni.get("goods_text", ""))
            self.var_goods_pronounce.set(ni.get("goods_pronounce", ""))
            if self.container.kind == "Goods":
                gt = self.container.goods_type()
                self.var_goods_type.set(gt if gt in GOODS_TYPE else "Other")
            else:
                self.var_goods_type.set("Other")
            info["container"] = {
                "kind": self.container.kind,
                "kind_index": self.container.kind_index,
                "names": ni,
                "fields_len": len(self.container.fields),
                "canvas_len": len(self.container.canvas),
                "ugctex_len": len(self.container.ugctex),
                "thumb_len": len(self.container.thumb),
                "offset": self.ugc_hit["offset"] if self.ugc_hit else 0,
                "end": self.ugc_hit["end"] if self.ugc_hit else len(self.raw_ltd or b""),
            }
        elif self.mode == "CLTP":
            self.var_kind.set("CLTP goods/media")
            self.var_name.set(self.slots[0]["text"] if len(self.slots) > 0 else "")
            self.var_pronounce.set("")
            self.var_goods_text.set("")
            self.var_goods_pronounce.set("")
            self.var_goods_type.set("Other")

        for i, var in enumerate([self.var_slot0, self.var_slot1, self.var_slot2, self.var_slot3]):
            if i < len(self.slots):
                var.set(self.slots[i]["text"])

        self.log_info(info)


    def open_mii_ltd_dialog(self):
        path = filedialog.askopenfilename(
            title="Open Mii .ltd",
            filetypes=[("LTD Mii", "*.ltd"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            data = Path(path).read_bytes()
            self.mii_ltd = LtdMii(data)
            self.last_ltd_path = Path(path)
            self.mode = "MII_LTD"
            self.path = Path(path)
            self.populate_mii_fields()
            self.var_file.set(str(path))
            self.var_mode.set("Mode: MII_LTD")
            self.log_info(self.mii_ltd.info())
        except Exception as e:
            messagebox.showerror("Open Mii LTD failed", str(e))

    def populate_mii_fields(self):
        if not self.mii_ltd:
            return
        info = self.mii_ltd.info()
        self.var_mii_name.set(info["name"])
        self.var_mii_pronounce.set(info["pronounce"])
        self.var_mii_sexuality.set(info["sexuality_hex"])
        for i, v in enumerate(info["personality_values"]):
            self.personality_vars[i].set(str(v))

    def apply_mii_fields(self):
        if not self.mii_ltd:
            messagebox.showerror("No Mii LTD", "Open a .ltd first.")
            return
        try:
            self.mii_ltd.set_name(self.var_mii_name.get())
            self.mii_ltd.set_pronounce(self.var_mii_pronounce.get())
            self.mii_ltd.set_sexuality_hex(self.var_mii_sexuality.get())
            vals = [int(v.get(), 0) for v in self.personality_vars]
            self.mii_ltd.set_personality_values(vals)
            self.log_info(self.mii_ltd.info())
            messagebox.showinfo("Applied", "Mii LTD fields applied in memory.")
        except Exception as e:
            messagebox.showerror("Apply Mii failed", str(e))

    def save_mii_ltd_dialog(self):
        if not self.mii_ltd:
            messagebox.showerror("No Mii LTD", "Open a .ltd first.")
            return
        self.apply_mii_fields()
        default = f"{safe_filename(self.var_mii_name.get() or 'mii')}.ltd"
        path = filedialog.asksaveasfilename(title="Save Mii LTD As", initialfile=default, defaultextension=".ltd")
        if path:
            Path(path).write_bytes(bytes(self.mii_ltd.raw))
            messagebox.showinfo("Saved", f"Saved:\n{path}")

    def save_mii_transfer_dialog(self):
        if not self.mii_ltd:
            # Allow picking one quickly.
            self.open_mii_ltd_dialog()
            if not self.mii_ltd:
                return
        self.apply_mii_fields()
        base_path = filedialog.askopenfilename(
            title="Choose captured Mii CLTP base .bin",
            filetypes=[("CLTP bin", "*.bin"), ("All files", "*.*")]
        )
        if not base_path:
            return
        default = f"{safe_filename(self.var_mii_name.get() or 'mii')}_mii_transfer.bin"
        out_path = filedialog.asksaveasfilename(title="Save Mii transfer .bin", initialfile=default, defaultextension=".bin")
        if not out_path:
            return
        try:
            out_data, meta = inject_ltd_mii_block_into_cltp(Path(base_path).read_bytes(), bytes(self.mii_ltd.raw))
            Path(out_path).write_bytes(out_data)
            Path(out_path).with_suffix(".bin.meta.json").write_text(json.dumps(meta, indent=2, default=str))
            self.last_transfer_path = Path(out_path)
            messagebox.showinfo("Saved", f"Saved Mii transfer:\n{out_path}")
        except Exception as e:
            messagebox.showerror("Mii transfer failed", str(e))

    def apply_fields(self):
        try:
            self.apply_fields_no_popup()
            self.populate_fields()
            messagebox.showinfo("Applied", "Fields applied in memory. Use Save As to write the file.")
        except Exception as e:
            messagebox.showerror("Apply failed", str(e))

    def apply_fields_no_popup(self):
        if self.container:
            self.container.set_names(
                self.var_name.get(),
                self.var_pronounce.get(),
                self.var_goods_text.get(),
                self.var_goods_pronounce.get(),
            )
            if self.container.kind == "Goods":
                self.container.set_goods_type(self.var_goods_type.get())

            if self.mode == "CLTP":
                new_container = self.container.encode()
                old_len = self.ugc_hit["end"] - self.ugc_hit["offset"]
                if len(new_container) != old_len:
                    raise RuntimeError(
                        f"Edited UGC container size changed {old_len} -> {len(new_container)}.\n"
                        "For CLTP files, use same-size texture replacement or save as standalone LTD."
                    )
                self.payload[self.ugc_hit["offset"]:self.ugc_hit["end"]] = new_container
            else:
                self.raw_ltd = bytearray(self.container.encode())
        elif self.mode == "CLTP":
            vals = [self.var_slot0.get(), self.var_slot1.get(), self.var_slot2.get(), self.var_slot3.get()]
            for i, text in enumerate(vals):
                if i < len(self.slots) and text:
                    s = self.slots[i]
                    patch_ascii_fixed(self.payload, s["offset"], s["length"], text)

    def save_dialog(self):
        if self.mode is None:
            return
        try:
            self.apply_fields_no_popup()
        except Exception as e:
            messagebox.showerror("Cannot save", str(e))
            return

        default = "edited.bin"
        if self.mode == "LTD" and self.container:
            default = f"{safe_filename(self.var_name.get())}{EXTENSIONS[self.container.kind]}"
        elif self.mode == "CLTP":
            default = f"{safe_filename(self.var_name.get() or 'transfer')}_transfer.bin"

        path = filedialog.asksaveasfilename(title="Save As", initialfile=default)
        if path:
            self.save_path(Path(path))

    def save_path(self, path: Path):
        if self.mode == "CLTP":
            data = make_cltp_header(len(self.payload)) + bytes(self.payload)
        elif self.mode == "LTD":
            data = bytes(self.raw_ltd if self.raw_ltd is not None else self.container.encode())
        else:
            return
        path.write_bytes(data)
        meta = {
            "source": str(self.path) if self.path else None,
            "out": str(path),
            "mode": self.mode,
            "kind": self.container.kind if self.container else self.var_kind.get(),
            "name": self.var_name.get(),
            "note": "Built-in Python TextureProcessor port.",
        }
        path.with_suffix(path.suffix + ".meta.json").write_text(json.dumps(meta, indent=2))
        messagebox.showinfo("Saved", f"Saved:\n{path}")

    def import_png_into_current(self):
        if not self.container:
            messagebox.showerror("No UGC container", "Open/create a .ltdc/.ltdg/etc. or embedded UGC CLTP first.")
            return
        png = filedialog.askopenfilename(
            title="Choose PNG to convert",
            filetypes=[("PNG image", "*.png"), ("Images", "*.png *.jpg *.jpeg *.bmp *.webp"), ("All files", "*.*")]
        )
        if not png:
            return
        try:
            textures = png_to_ugc_textures(
                Path(png),
                self.container.kind,
                original_ugctex=bytes(self.container.ugctex) if self.container.ugctex else None,
                no_srgb=self.var_no_srgb.get(),
            )
            self.container.canvas = bytearray(textures["canvas"])
            self.container.ugctex = bytearray(textures["ugctex"])
            self.container.thumb = bytearray(textures["thumb"])
            self.apply_fields_no_popup()
            self.populate_fields()
            messagebox.showinfo("PNG imported", f"Generated textures:\n{textures['layout']}")
        except Exception as e:
            messagebox.showerror("PNG import failed", str(e))

    def create_new_ugc_from_png(self):
        png = filedialog.askopenfilename(
            title="Choose PNG for new UGC",
            filetypes=[("PNG image", "*.png"), ("Images", "*.png *.jpg *.jpeg *.bmp *.webp"), ("All files", "*.*")]
        )
        if not png:
            return

        dialog = tk.Toplevel(self)
        dialog.title("Create new UGC from PNG")
        dialog.geometry("460x310")
        dialog.transient(self)
        dialog.grab_set()

        kind_var = tk.StringVar(value="Cloth")
        name_var = tk.StringVar(value=Path(png).stem)
        pron_var = tk.StringVar(value=Path(png).stem)
        goods_var = tk.StringVar(value="Other")

        frm = ttk.Frame(dialog, padding=12)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="Kind").grid(row=0, column=0, sticky="w", pady=4)
        ttk.Combobox(frm, textvariable=kind_var, values=UGC_KINDS, state="readonly").grid(row=0, column=1, sticky="we", pady=4)
        ttk.Label(frm, text="Name").grid(row=1, column=0, sticky="w", pady=4)
        ttk.Entry(frm, textvariable=name_var).grid(row=1, column=1, sticky="we", pady=4)
        ttk.Label(frm, text="Pronunciation").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(frm, textvariable=pron_var).grid(row=2, column=1, sticky="we", pady=4)
        ttk.Label(frm, text="Goods type").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Combobox(frm, textvariable=goods_var, values=GOODS_TYPE, state="readonly").grid(row=3, column=1, sticky="we", pady=4)
        ttk.Label(frm, text="All UGC kinds are supported. Food defaults to 384x384 BC1; others default to 512x512 BC1.").grid(row=4, column=0, columnspan=2, sticky="w", pady=8)
        frm.columnconfigure(1, weight=1)

        def do_create():
            try:
                kind = kind_var.get()
                name = name_var.get() or Path(png).stem
                pron = pron_var.get() or name
                textures = png_to_ugc_textures(Path(png), kind, no_srgb=self.var_no_srgb.get())
                c = UgcContainer.blank(kind, name, pron)
                c.canvas = bytearray(textures["canvas"])
                c.ugctex = bytearray(textures["ugctex"])
                c.thumb = bytearray(textures["thumb"])
                if kind == "Goods":
                    c.set_goods_type(goods_var.get())

                self.path = None
                self.header = None
                self.payload = None
                self.raw_ltd = bytearray(c.encode())
                self.ugc_hit = None
                self.container = c
                self.mode = "LTD"
                self.slots = []
        self.mii_ltd = None
        self.last_ltd_path = None
        self.last_transfer_path = None
                self.populate_fields()
                dialog.destroy()
                messagebox.showinfo("Created", f"Created {kind} UGC from PNG.\nLayout: {textures['layout']}\nUse Save As to write {EXTENSIONS[kind]}.")
            except Exception as e:
                messagebox.showerror("Create failed", str(e))

        btns = ttk.Frame(frm)
        btns.grid(row=5, column=0, columnspan=2, pady=14)
        ttk.Button(btns, text="Create", command=do_create).pack(side="left", padx=5)
        ttk.Button(btns, text="Cancel", command=dialog.destroy).pack(side="left", padx=5)


    def current_ltd_bytes(self) -> bytes:
        """
        Return current UGC as standalone .ltd* bytes.
        """
        if not self.container:
            raise RuntimeError("No UGC container is loaded/created.")
        self.apply_fields_no_popup()
        return self.container.encode()

    def save_transfer_bin_dialog(self):
        """
        Choose a captured UGC CLTP base and inject current UGC into it.
        """
        if not self.container:
            messagebox.showerror("No UGC loaded", "Open/create a .ltdc/.ltdg/etc. first.")
            return

        base_path = None
        # If current open file is CLTP with an embedded same-kind container, allow using it.
        if self.mode == "CLTP" and self.header is not None and self.ugc_hit:
            use_current = messagebox.askyesno(
                "Use current CLTP?",
                "Use the currently opened CLTP as the transfer base?\n\n"
                "Choose No to select another captured base .bin."
            )
            if use_current:
                base_path = self.path

        if base_path is None:
            chosen = filedialog.askopenfilename(
                title="Choose captured base UGC CLTP .bin",
                filetypes=[("CLTP bin", "*.bin"), ("All files", "*.*")]
            )
            if not chosen:
                return
            base_path = Path(chosen)

        allow_size = messagebox.askyesno(
            "Allow size changes?",
            "Allow replacement size to differ from base container?\n\n"
            "No = safest. Yes = experimental and may be rejected."
        )

        default_name = f"{safe_filename(self.var_name.get() or 'ugc')}_transfer.bin"
        out_path = filedialog.asksaveasfilename(
            title="Save sendable transfer .bin",
            initialfile=default_name,
            defaultextension=".bin",
            filetypes=[("CLTP bin", "*.bin"), ("All files", "*.*")]
        )
        if not out_path:
            return

        try:
            ltd = self.current_ltd_bytes()
            base_data = Path(base_path).read_bytes()
            out_data, meta = inject_ugc_ltd_into_cltp_bytes(base_data, ltd, allow_size_change=allow_size)
            out_path = Path(out_path)
            out_path.write_bytes(out_data)
            meta.update({
                "base": str(base_path),
                "out": str(out_path),
                "source_mode": self.mode,
                "source_path": str(self.path) if self.path else None,
            })
            out_path.with_suffix(out_path.suffix + ".meta.json").write_text(json.dumps(meta, indent=2, default=str))
            messagebox.showinfo("Transfer saved", f"Saved sendable transfer:\n{out_path}\n\nKind: {meta['kind']}\nSize changed: {meta['size_changed']}")
        except Exception as e:
            messagebox.showerror("Transfer save failed", str(e))

    def save_bare_transfer_dialog(self):
        """
        Create a bare CLTP SUPPLY from the current UGC container.
        This is mostly for experiments; template injection is preferred.
        """
        if not self.container:
            messagebox.showerror("No UGC loaded", "Open/create a .ltdc/.ltdg/etc. first.")
            return

        messagebox.showwarning(
            "Experimental",
            "This creates a bare CLTP with only the UGC LTD container.\n\n"
            "Tomodachi usually expects a full captured CLTP envelope, so this may be rejected.\n"
            "Use 'Save transfer .bin using base...' for real transfers."
        )

        default_name = f"{safe_filename(self.var_name.get() or 'ugc')}_bare_transfer.bin"
        out_path = filedialog.asksaveasfilename(
            title="Save experimental bare transfer .bin",
            initialfile=default_name,
            defaultextension=".bin",
            filetypes=[("CLTP bin", "*.bin"), ("All files", "*.*")]
        )
        if not out_path:
            return

        try:
            ltd = self.current_ltd_bytes()
            out_data, meta = create_experimental_new_cltp_from_ugc_ltd(ltd)
            out_path = Path(out_path)
            out_path.write_bytes(out_data)
            meta.update({
                "out": str(out_path),
                "kind": self.container.kind,
                "name": self.var_name.get(),
            })
            out_path.with_suffix(out_path.suffix + ".meta.json").write_text(json.dumps(meta, indent=2, default=str))
            messagebox.showinfo("Bare transfer saved", f"Saved experimental transfer:\n{out_path}")
        except Exception as e:
            messagebox.showerror("Bare transfer failed", str(e))


    def import_multiple_sidecars(self):
        if not self.container:
            messagebox.showerror("No UGC container", "Open/create UGC first.")
            return
        files = filedialog.askopenfilenames(
            title="Select one or more .zs sidecars",
            filetypes=[("ZS files", "*.zs"), ("All files", "*.*")]
        )
        if not files:
            return
        applied = []
        for f in files:
            p = Path(f)
            low = p.name.lower()
            data = p.read_bytes()
            if "canvas" in low:
                self.container.canvas = bytearray(data)
                applied.append(f"canvas <- {p.name}")
            elif "thumb" in low:
                self.container.thumb = bytearray(data)
                applied.append(f"thumb <- {p.name}")
            elif "ugctex" in low:
                self.container.ugctex = bytearray(data)
                applied.append(f"ugctex <- {p.name}")
        self.populate_fields()
        messagebox.showinfo("Imported", "\\n".join(applied) if applied else "No recognized sidecars selected.")

    def launch_receiver(self):
        cmd = [
            "sudo", "-E", "python3", self.var_receiver_script.get(),
            self.var_keys.get(),
            "--phy", self.var_phy.get(),
            "--nickname", self.var_ldn_name.get(),
            "--passphrase", self.var_passphrase.get(),
            "--batch-save",
            "--listen-seconds", "1200",
        ]
        if self.var_host_ip.get().strip():
            cmd += ["--host-ip", self.var_host_ip.get().strip()]
        if self.var_local_ip.get().strip():
            cmd += ["--local-ip", self.var_local_ip.get().strip()]
        # Some scripts may not support this, so only add when user fills it.
        if self.var_mac.get().strip():
            cmd += ["--mac", self.var_mac.get().strip()]
        try:
            self.runner.start(cmd, cwd=self.var_workdir.get() or None)
        except Exception as e:
            messagebox.showerror("Receiver launch failed", str(e))

    def launch_sender(self):
        transfer = self.last_transfer_path
        if not transfer or not transfer.exists():
            chosen = filedialog.askopenfilename(title="Choose transfer .bin", filetypes=[("CLTP bin", "*.bin"), ("All files", "*.*")])
            if not chosen:
                return
            transfer = Path(chosen)
        cmd = [
            "sudo", "-E", "python3", self.var_sender_script.get(),
            self.var_keys.get(),
            str(transfer),
            "--phy", self.var_phy.get(),
            "--nickname", self.var_ldn_name.get(),
            "--passphrase", self.var_passphrase.get(),
        ]
        if self.var_host_ip.get().strip():
            cmd += ["--host-ip", self.var_host_ip.get().strip()]
        if self.var_local_ip.get().strip():
            cmd += ["--local-ip", self.var_local_ip.get().strip()]
        if self.var_mac.get().strip():
            cmd += ["--mac", self.var_mac.get().strip()]
        try:
            self.runner.start(cmd, cwd=self.var_workdir.get() or None)
        except Exception as e:
            messagebox.showerror("Sender launch failed", str(e))

    def import_sidecar(self, which):
        if not self.container:
            messagebox.showerror("No UGC container", "This file has no embedded LTD-style UGC container.")
            return
        path = filedialog.askopenfilename(title=f"Import {which}.zs", filetypes=[("ZS files", "*.zs"), ("All files", "*.*")])
        if not path:
            return
        data = Path(path).read_bytes()
        if which == "canvas":
            self.container.canvas = bytearray(data)
        elif which == "ugctex":
            self.container.ugctex = bytearray(data)
        elif which == "thumb":
            self.container.thumb = bytearray(data)
        self.populate_fields()
        messagebox.showinfo("Imported", f"Imported {which}: {len(data)} bytes")

    def export_sidecars(self):
        if not self.container:
            messagebox.showerror("No UGC container", "No embedded UGC container to export.")
            return
        outdir = filedialog.askdirectory(title="Export sidecars to folder")
        if not outdir:
            return
        outdir = Path(outdir)
        base = f"Ugc{self.container.kind}000"
        (outdir / f"{base}.canvas.zs").write_bytes(bytes(self.container.canvas))
        (outdir / f"{base}.ugctex.zs").write_bytes(bytes(self.container.ugctex))
        (outdir / f"{base}_Thumb.ugctex.zs").write_bytes(bytes(self.container.thumb))
        messagebox.showinfo("Exported", f"Exported sidecars to:\n{outdir}")


def main():
    initial = sys.argv[1] if len(sys.argv) > 1 else None
    app = UgcEditor(initial)
    app.mainloop()


if __name__ == "__main__":
    main()
