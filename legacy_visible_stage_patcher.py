#!/usr/bin/env python3
"""
legacy_visible_stage_patcher.py

Make staged visible-card edits on top of the WORKING legacy injected CLTP.

Use after:
  legacy_working_ltd_injector.py replay_extract/cltp_supply_00.bin Miku.ltd

Since Mii-block-only works, this script DOES NOT touch:
  - UUID
  - mii block
  - payload length
  - YB headers
  - suspected validation/hash fields

It only patches fixed-width visible ASCII slots, staged one-by-one, so we can
find which display-card fields are safe.

Creates:
  stage_00_mii_only_working.bin
  stage_01_name_only.bin
  stage_02_name_repeated.bin
  stage_03_name_island.bin
  stage_04_name_island_creator_short.bin
  stage_05_name_island_creator_full.bin

Usage:
  python3 legacy_visible_stage_patcher.py legacy-cltp-out/Miku.bin Miku.ltd --outdir miku-visible-stages

Then send stages in order with v13. The first reject tells us which outer field
cannot be patched.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import shutil
from pathlib import Path

MII_BLOCK_LEN = 156
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        raise SystemExit("Not CLTP")
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_header(n: int):
    return f"CLTP SUPPLY 0x{n:x}".encode() + b"\x00"


def decode_utf16_fixed(raw: bytes) -> str:
    chars = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i+1] << 8)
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
                if arr[i:i+len(marker)] == marker:
                    return i
            return -1
        def rfind_arr(arr, marker):
            for i in range(len(arr) - len(marker), -1, -1):
                if arr[i:i+len(marker)] == marker:
                    return i
            return -1
        mii.insert(427, 0)
        cm = find_arr(mii, [0xa3, 0xa3, 0xa3])
        if cm < 0:
            raise SystemExit("v2 LTD missing canvas marker")
        cs = cm + 3
        um = rfind_arr(mii, [0xa3, 0xa3, 0xa3])
        mii.insert(cs, 0xa3)
        mii[um + 1] = 0xa4
        mii[um + 2] = 0xa4
        mii[um + 3] = 0xa4
        mii.insert(um + 3, 0xa4)
    mii[0] = 3
    return bytes(mii)


def read_ltd_name(path: Path):
    data = path.read_bytes()
    if data[0] < 3:
        data = upgrade_ltd_to_v3(data)
    p = 4 + MII_BLOCK_LEN + PERSONALITY_LEN
    return decode_utf16_fixed(data[p:p+NAME_LEN]) or path.stem


def c_strings(data: bytes, min_len=3):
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


def visible_slots(payload: bytes):
    slots = []
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            continue
        if s["offset"] < 0x180 and (s["nul_after"] or s["offset"] < 0x120):
            slots.append(s)
    return slots


def patch_slot(payload: bytearray, idx: int, text: str):
    slots = visible_slots(bytes(payload))
    if idx >= len(slots):
        return None
    s = slots[idx]
    raw = text.encode("utf-8", "replace")
    trunc = False
    if len(raw) > s["length"]:
        raw = raw[:s["length"]]
        trunc = True
    payload[s["offset"]:s["offset"] + s["length"]] = raw + b"\x00" * (s["length"] - len(raw))
    return {
        "slot": idx,
        "offset": s["offset"],
        "old": s["text"],
        "new": text,
        "field_len": s["length"],
        "truncated": trunc,
    }


def write_stage(outdir: Path, filename: str, header: bytes, payload: bytearray, meta: dict):
    out = outdir / filename
    out.write_bytes(make_header(len(payload)) + bytes(payload))
    (outdir / (filename + ".meta.json")).write_text(json.dumps(meta, indent=2))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("working_cltp", help="legacy Mii-block-only CLTP that was accepted")
    ap.add_argument("ltd")
    ap.add_argument("--outdir", default="visible-stages")
    ap.add_argument("--name")
    ap.add_argument("--island", default="LDN")
    ap.add_argument("--creator", default="GOD")
    args = ap.parse_args()

    name = args.name or read_ltd_name(Path(args.ltd))
    data = Path(args.working_cltp).read_bytes()
    header, payload0 = split_cltp(data)

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    slots = visible_slots(bytes(payload0))
    (outdir / "visible_slots.json").write_text(json.dumps(slots, indent=2))

    stages = []

    # 00 exact working copy
    p = bytearray(payload0)
    stages.append(write_stage(outdir, "stage_00_mii_only_working.bin", header, p, {
        "stage": 0,
        "desc": "exact copy of working Mii-block-only CLTP",
        "slots": slots,
    }))

    # 01 slot0 name only
    p = bytearray(payload0)
    meta = {"stage": 1, "desc": "slot0 name only", "change": patch_slot(p, 0, name)}
    stages.append(write_stage(outdir, "stage_01_name_only.bin", header, p, meta))

    # 02 slot0+slot1 name if repeated-name base
    p = bytearray(payload0)
    meta = {"stage": 2, "desc": "slot0 and slot1 as name", "changes": [patch_slot(p, 0, name), patch_slot(p, 1, name)]}
    stages.append(write_stage(outdir, "stage_02_name_repeated.bin", header, p, meta))

    # 03 name + island
    p = bytearray(payload0)
    meta = {"stage": 3, "desc": "name + island", "changes": [patch_slot(p, 0, name), patch_slot(p, 1, args.island)]}
    stages.append(write_stage(outdir, "stage_03_name_island.bin", header, p, meta))

    # 04 name + island + short creator
    p = bytearray(payload0)
    meta = {"stage": 4, "desc": "name + island + creator short", "changes": [patch_slot(p, 0, name), patch_slot(p, 1, args.island), patch_slot(p, 2, args.creator)]}
    stages.append(write_stage(outdir, "stage_04_name_island_creator_short.bin", header, p, meta))

    # 05 name + island + both creator fields
    p = bytearray(payload0)
    meta = {"stage": 5, "desc": "name + island + both creator fields", "changes": [patch_slot(p, 0, name), patch_slot(p, 1, args.island), patch_slot(p, 2, args.creator), patch_slot(p, 3, args.creator)]}
    stages.append(write_stage(outdir, "stage_05_name_island_creator_full.bin", header, p, meta))

    (outdir / "README_TEST_ORDER.txt").write_text(
        "Send these in order. stage_00 should be accepted because it is the working file copy.\n"
        "The first reject identifies the unsafe visible slot.\n\n" +
        "\n".join(str(p.name) for p in stages) + "\n"
    )

    print("[out]", outdir)
    print("[name]", name)
    print("[slots]", json.dumps(slots, indent=2))
    for p in stages:
        print(p)


if __name__ == "__main__":
    main()
