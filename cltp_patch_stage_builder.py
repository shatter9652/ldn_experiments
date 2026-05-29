#!/usr/bin/env python3
"""
cltp_patch_stage_builder.py

Generate staged Tomodachi CLTP test files to identify exactly what causes
CLTP REJECT.

Given:
  base CLTP: a known-valid received_latest.bin
  LTD file:  a source .ltd

It creates:
  stage_00_base_unmodified.bin
  stage_01_uuid_only.bin
  stage_02_uuid_name_only.bin
  stage_03_uuid_name_island_creator.bin
  stage_04_mii_block_only.bin
  stage_05_mii_block_uuid.bin
  stage_06_mii_block_uuid_name.bin
  stage_07_full_safe.bin

Test with sender_v13 in this order. The first stage that rejects tells us the
bad edit category.

Example:
  python3 cltp_patch_stage_builder.py tomodachi_cltp_received_out/received_latest.bin Davey.ltd --outdir cltp-stages

Then send:
  sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys cltp-stages/stage_00_base_unmodified.bin ...
  sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys cltp-stages/stage_01_uuid_only.bin ...
  ...
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import uuid
from pathlib import Path

MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4
MARK_CANVAS = b"\xa3\xa3\xa3\xa3"
MARK_UGC = b"\xa4\xa4\xa4\xa4"


def p32le(v: int) -> bytes:
    return struct.pack("<I", v & 0xffffffff)


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        raise SystemExit("Not CLTP")
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_header(payload_len: int):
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


def c_strings(data: bytes, min_len=3):
    out = []
    i = 0
    while i < len(data):
        if 32 <= data[i] <= 126:
            j = i
            while j < len(data) and 32 <= data[j] <= 126:
                j += 1
            if j - i >= min_len:
                out.append({"offset": i, "length": j - i, "text": data[i:j].decode("ascii", "replace"), "nul_after": j < len(data) and data[j] == 0})
            i = j
        else:
            i += 1
    return out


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


def read_ltd(path: Path):
    data = path.read_bytes()
    if data[0] < 3:
        data = upgrade_ltd_to_v3(data)
    p = 4
    mii_block = data[p:p+MII_BLOCK_LEN]; p += MII_BLOCK_LEN
    personality = data[p:p+PERSONALITY_LEN]; p += PERSONALITY_LEN
    name_raw = data[p:p+NAME_LEN]; p += NAME_LEN
    pronounce_raw = data[p:p+PRONOUNCE_LEN]; p += PRONOUNCE_LEN
    sexuality = data[p:p+SEXUALITY_LEN]
    return {
        "name": decode_utf16_fixed(name_raw) or path.stem,
        "pronounce": decode_utf16_fixed(pronounce_raw),
        "mii_block": mii_block,
        "sexuality": sexuality.hex(),
        "personality": personality.hex(),
    }


def locate_mii_block(payload: bytes):
    hits = []
    for off in range(0, len(payload)-MII_BLOCK_LEN+1):
        if payload[off:off+4] != p32le(MII_RAW_LEN):
            continue
        name14 = decode_utf16_fixed(payload[off+0x14:off+0x14+20])
        score = (12 if name14 else 0) + (6 if 0x70 <= off <= 0x150 else 0)
        hits.append((score, off, name14))
    if not hits:
        raise SystemExit("No mii block found")
    hits.sort(reverse=True)
    return {"offset": hits[0][1], "name": hits[0][2]}


def patch_uuid(payload: bytearray):
    new_uuid = str(uuid.uuid4())
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            payload[s["offset"]:s["offset"]+s["length"]] = new_uuid.encode()
            return {"old": s["text"], "new": new_uuid, "offset": s["offset"]}
    return {"warning": "no uuid"}


def patch_slot(payload: bytearray, slot_index: int, text: str):
    slots = []
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            continue
        if s["nul_after"] or s["offset"] < 0x400:
            slots.append(s)
    if slot_index >= len(slots):
        return None
    s = slots[slot_index]
    raw = text.encode("utf-8", "replace")
    trunc = False
    if len(raw) > s["length"]:
        raw = raw[:s["length"]]
        trunc = True
    payload[s["offset"]:s["offset"]+s["length"]] = raw + b"\x00" * (s["length"] - len(raw))
    return {"slot": slot_index, "offset": s["offset"], "old": s["text"], "new": text, "len": s["length"], "truncated": trunc}


def write_stage(outdir: Path, name: str, header: bytes, payload: bytearray, meta: dict):
    path = outdir / name
    path.write_bytes(make_header(len(payload)) + bytes(payload))
    (outdir / (name + ".meta.json")).write_text(json.dumps(meta, indent=2))
    return str(path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_cltp")
    ap.add_argument("ltd")
    ap.add_argument("--outdir", default="cltp-stages")
    ap.add_argument("--island", default="LDN")
    ap.add_argument("--creator", default="GOD")
    args = ap.parse_args()

    base = Path(args.base_cltp).read_bytes()
    header, base_payload = split_cltp(base)
    ltd = read_ltd(Path(args.ltd))
    loc = locate_mii_block(base_payload)

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    results = []

    # 00 base
    results.append(write_stage(outdir, "stage_00_base_unmodified.bin", header, bytearray(base_payload), {"stage": 0, "desc": "base unmodified"}))

    # 01 uuid
    p = bytearray(base_payload); meta = {"stage": 1, "desc": "uuid only", "uuid": patch_uuid(p)}
    results.append(write_stage(outdir, "stage_01_uuid_only.bin", header, p, meta))

    # 02 uuid + name
    p = bytearray(base_payload); meta = {"stage": 2, "desc": "uuid + visible name", "uuid": patch_uuid(p), "name": patch_slot(p, 0, ltd["name"])}
    results.append(write_stage(outdir, "stage_02_uuid_name_only.bin", header, p, meta))

    # 03 uuid + name + island + creator
    p = bytearray(base_payload); meta = {"stage": 3, "desc": "uuid + visible name + island + creator", "uuid": patch_uuid(p), "name": patch_slot(p, 0, ltd["name"]), "island": patch_slot(p, 1, args.island), "creator1": patch_slot(p, 2, args.creator), "creator2": patch_slot(p, 3, args.creator)}
    results.append(write_stage(outdir, "stage_03_uuid_name_island_creator.bin", header, p, meta))

    # 04 mii block only
    p = bytearray(base_payload); p[loc["offset"]:loc["offset"]+MII_BLOCK_LEN] = ltd["mii_block"]; meta = {"stage": 4, "desc": "mii block only", "mii_offset": loc["offset"], "ltd_name": ltd["name"]}
    results.append(write_stage(outdir, "stage_04_mii_block_only.bin", header, p, meta))

    # 05 mii + uuid
    p = bytearray(base_payload); p[loc["offset"]:loc["offset"]+MII_BLOCK_LEN] = ltd["mii_block"]; meta = {"stage": 5, "desc": "mii block + uuid", "mii_offset": loc["offset"], "uuid": patch_uuid(p)}
    results.append(write_stage(outdir, "stage_05_mii_block_uuid.bin", header, p, meta))

    # 06 mii + uuid + name
    p = bytearray(base_payload); p[loc["offset"]:loc["offset"]+MII_BLOCK_LEN] = ltd["mii_block"]; meta = {"stage": 6, "desc": "mii block + uuid + name", "mii_offset": loc["offset"], "uuid": patch_uuid(p), "name": patch_slot(p, 0, ltd["name"])}
    results.append(write_stage(outdir, "stage_06_mii_block_uuid_name.bin", header, p, meta))

    # 07 full current safe
    p = bytearray(base_payload); p[loc["offset"]:loc["offset"]+MII_BLOCK_LEN] = ltd["mii_block"]; meta = {"stage": 7, "desc": "mii block + uuid + visible fields", "mii_offset": loc["offset"], "uuid": patch_uuid(p), "name": patch_slot(p, 0, ltd["name"]), "island": patch_slot(p, 1, args.island), "creator1": patch_slot(p, 2, args.creator), "creator2": patch_slot(p, 3, args.creator)}
    results.append(write_stage(outdir, "stage_07_full_safe.bin", header, p, meta))

    (outdir / "README_TEST_ORDER.txt").write_text(
        "Send these in order with sender_v13. Stop at the first one that gives CLTP REJECT.\\n\\n" +
        "\\n".join(Path(p).name for p in results) + "\\n"
    )
    print("[out]", outdir)
    for p in results:
        print(p)


if __name__ == "__main__":
    main()
