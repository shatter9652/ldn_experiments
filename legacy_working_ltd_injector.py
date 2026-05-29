#!/usr/bin/env python3
"""
legacy_working_ltd_injector.py

This recreates the FIRST style of injection: keep the CLTP envelope/template
almost completely untouched, and only replace the embedded 156-byte Mii block.

Why:
  Your first Davey injection was accepted because it did NOT disturb the
  validated outer CLTP/YB metadata. It retained the original transfer card data,
  so Tomodachi accepted the object even if the visible card still looked like
  the template Mii.

This script intentionally DOES NOT change:
  - CLTP UUID
  - island
  - creator
  - YB record lengths
  - CLTP payload size
  - clothing/personality strings
  - any suspected validation fields

It only:
  - finds the embedded 156-byte Mii block in a known-good CLTP base
  - copies the 156-byte miiBlock from .ltd into that exact spot
  - writes <LtdStem>.bin by default

Usage:
  python3 legacy_working_ltd_injector.py replay_extract/cltp_supply_00.bin Davey.ltd

Batch:
  mkdir -p ltd-files
  python3 legacy_working_ltd_injector.py replay_extract/cltp_supply_00.bin --batch
"""

from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path


MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4
MARK_CANVAS = b"\xa3\xa3\xa3\xa3"


def p32le(v: int) -> bytes:
    return struct.pack("<I", v & 0xffffffff)


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        raise SystemExit("Base is not CLTP")
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode() + b"\x00"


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


def upgrade_ltd_to_v3(buf: bytes) -> bytes:
    mii = list(buf)
    original_version = mii[0]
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
        canvas_marker = find_arr(mii, [0xa3, 0xa3, 0xa3])
        if canvas_marker < 0:
            raise SystemExit("v2 LTD missing canvas marker")
        canvas_start = canvas_marker + 3
        ugc_marker = rfind_arr(mii, [0xa3, 0xa3, 0xa3])
        mii.insert(canvas_start, 0xa3)
        mii[ugc_marker + 1] = 0xa4
        mii[ugc_marker + 2] = 0xa4
        mii[ugc_marker + 3] = 0xa4
        mii.insert(ugc_marker + 3, 0xa4)
    mii[0] = 3
    return bytes(mii)


def read_ltd(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 4:
        raise SystemExit("Invalid LTD")
    if data[0] < 3:
        data = upgrade_ltd_to_v3(data)

    p = 4
    need = p + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN
    if len(data) < need:
        raise SystemExit("LTD too small for Mii layout")

    mii_block = data[p:p + MII_BLOCK_LEN]
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name_raw = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce_raw = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]

    return {
        "path": str(path),
        "name": decode_utf16_fixed(name_raw) or path.stem,
        "pronounce": decode_utf16_fixed(pronounce_raw),
        "mii_block": mii_block,
        "personality_hex": personality.hex(),
        "sexuality_hex": sexuality.hex(),
        "mii_block_name_0x14": decode_utf16_fixed(mii_block[0x14:0x14 + 20]),
        "mii_block_name_0x18": decode_utf16_fixed(mii_block[0x18:0x18 + 20]),
    }


def locate_mii_block(payload: bytes) -> dict:
    candidates = []
    for off in range(0, len(payload) - MII_BLOCK_LEN + 1):
        if payload[off:off + 4] != p32le(MII_RAW_LEN):
            continue
        name14 = decode_utf16_fixed(payload[off + 0x14:off + 0x14 + 20])
        name18 = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        score = 0
        if name14:
            score += 12
        if name18:
            score += 4
        if 0x70 <= off <= 0x180:
            score += 6
        candidates.append({"offset": off, "name14": name14, "name18": name18, "score": score})
    if not candidates:
        raise SystemExit("Could not find embedded 156-byte Mii block")
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]


def inject(base_path: Path, ltd_path: Path, outdir: Path):
    base = base_path.read_bytes()
    header, payload = split_cltp(base)
    before_payload_len = len(payload)

    ltd = read_ltd(ltd_path)
    loc = locate_mii_block(bytes(payload))

    payload[loc["offset"]:loc["offset"] + MII_BLOCK_LEN] = ltd["mii_block"]

    outdir.mkdir(parents=True, exist_ok=True)
    out_path = outdir / f"{ltd_path.stem}.bin"
    out_data = make_header(len(payload)) + bytes(payload)
    out_path.write_bytes(out_data)

    meta = {
        "mode": "legacy_working_mii_block_only",
        "base": str(base_path),
        "ltd": str(ltd_path),
        "out": str(out_path),
        "payload_len_before": before_payload_len,
        "payload_len_after": len(payload),
        "mii_block_offset": loc["offset"],
        "base_mii_name_guess_0x14": loc["name14"],
        "base_mii_name_guess_0x18": loc["name18"],
        "ltd_name": ltd["name"],
        "ltd_pronounce": ltd["pronounce"],
        "ltd_mii_block_name_0x14": ltd["mii_block_name_0x14"],
        "ltd_mii_block_name_0x18": ltd["mii_block_name_0x18"],
        "mii_block_byte_identical": bytes(payload[loc["offset"]:loc["offset"] + MII_BLOCK_LEN]) == ltd["mii_block"],
        "changed_only_mii_block": True,
        "warning": "UUID/island/creator/name envelope were intentionally not changed. This matches the first accepted injection style.",
    }
    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2))
    return out_path, meta_path, meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_cltp")
    ap.add_argument("ltd", nargs="?")
    ap.add_argument("--batch", action="store_true")
    ap.add_argument("--ltd-dir", default="ltd-files")
    ap.add_argument("--outdir", default="legacy-cltp-out")
    args = ap.parse_args()

    base = Path(args.base_cltp)
    outdir = Path(args.outdir)

    if args.batch:
        ltds = sorted(Path(args.ltd_dir).glob("*.ltd"))
        if not ltds:
            raise SystemExit(f"No .ltd files found in {args.ltd_dir}")
        results = []
        for ltd in ltds:
            try:
                out, meta, m = inject(base, ltd, outdir)
                print(f"[ok] {ltd} -> {out}")
                results.append({"ltd": str(ltd), "out": str(out), "ok": True})
            except Exception as e:
                print(f"[fail] {ltd}: {e}")
                results.append({"ltd": str(ltd), "ok": False, "error": repr(e)})
        (outdir / "batch_results.json").write_text(json.dumps(results, indent=2))
    else:
        if not args.ltd:
            raise SystemExit("Provide a .ltd or use --batch")
        out, meta, m = inject(base, Path(args.ltd), outdir)
        print(json.dumps(m, indent=2))
        print("[out]", out)
        print("[meta]", meta)


if __name__ == "__main__":
    main()
