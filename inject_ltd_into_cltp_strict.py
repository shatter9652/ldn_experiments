#!/usr/bin/env python3
"""
inject_ltd_into_cltp_strict.py

Strict/safe LTD -> CLTP injector for Tomodachi Life Mii transfer.

Fixes the CLTP REJECT issue from previous attempts:
  - DOES NOT patch inside the 156-byte Mii block after copying it.
    Your full analysis showed the Mii name in the copied block is at local 0x14,
    not 0x18, so patching 0x18 can corrupt the Mii block.
  - Treats LTD miiBlock as source-of-truth and copies it untouched.
  - Only patches safe outer CLTP envelope fields:
      * transfer UUID -> new UUID
      * visible transfer name -> LTD name
      * island -> LDN
      * creator -> GOD
  - Preserves file length, payload length, record layout, unknown fields.

Usage:
  python3 inject_ltd_into_cltp_strict.py replay_extract/cltp_supply_00.bin Davey.ltd

Output:
  Davey.bin
  Davey.bin.meta.json

Optional:
  --outdir out
  --island LDN
  --creator GOD
  --name Davey
"""

from __future__ import annotations

import argparse
import json
import re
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
        raise SystemExit("Base file is not CLTP.")
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL.")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_cltp_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode("ascii") + b"\x00"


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
            raise SystemExit("v2 LTD missing canvas marker.")
        canvas_start = canvas_marker + 3
        ugc_marker = rfind_arr(mii, [0xa3, 0xa3, 0xa3])
        mii.insert(canvas_start, 0xa3)
        mii[ugc_marker + 1] = 0xa4
        mii[ugc_marker + 2] = 0xa4
        mii[ugc_marker + 3] = 0xa4
        mii.insert(ugc_marker + 3, 0xa4)
    mii[0] = 3
    return bytes(mii)


def read_ltd(path: Path):
    data = path.read_bytes()
    if len(data) < 4:
        raise SystemExit("Bad LTD.")
    ver = data[0]
    if ver < 1 or ver > 3:
        raise SystemExit(f"Unsupported LTD version {ver}")
    if ver < 3:
        data = upgrade_ltd_to_v3(data)

    p = 4
    need = p + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN
    if len(data) < need:
        raise SystemExit("LTD too small for Mii layout.")

    mii_block = data[p:p + MII_BLOCK_LEN]
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name_raw = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce_raw = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]

    # IMPORTANT: do not modify mii_block. Copy it exactly.
    return {
        "name": decode_utf16_fixed(name_raw) or path.stem,
        "pronounce": decode_utf16_fixed(pronounce_raw),
        "mii_block": mii_block,
        "personality_hex": personality.hex(),
        "sexuality_hex": sexuality.hex(),
        "mii_block_name_at_0x14": decode_utf16_fixed(mii_block[0x14:0x14 + 20]),
        "mii_block_name_at_0x18": decode_utf16_fixed(mii_block[0x18:0x18 + 20]),
    }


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
                    "nul_after": j < len(data) and data[j] == 0,
                    "text": data[i:j].decode("ascii", "replace"),
                })
            i = j
        else:
            i += 1
    return out


def primary_visible_name(payload: bytes) -> str:
    for s in c_strings(payload):
        t = s["text"]
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", t):
            continue
        if 2 <= len(t) <= 32:
            return t
    return ""


def locate_mii_block(payload: bytes):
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
        if 0x70 <= off <= 0x140:
            score += 6
        candidates.append({"offset": off, "name14": name14, "name18": name18, "score": score})
    if not candidates:
        raise SystemExit("Could not locate CLTP miiBlock.")
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]


def patch_ascii_field(payload: bytearray, offset: int, old_len: int, new_text: str):
    raw = new_text.encode("utf-8")
    if len(raw) > old_len:
        raw = raw[:old_len]
    payload[offset:offset + old_len] = raw + b"\x00" * (old_len - len(raw))


def patch_first_uuid(payload: bytearray, new_uuid: str):
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            payload[s["offset"]:s["offset"] + s["length"]] = new_uuid.encode("ascii")
            return {"old": s["text"], "new": new_uuid, "offset": s["offset"]}
    return {"warning": "no UUID found", "new": new_uuid}


def patch_known_outer_fields(payload: bytearray, name: str, island: str, creator: str):
    """
    Patch fields by observed base layout:
      0x20 UUID string
      0x45 transfer/Mii display name
      0x85 repeated display name
      0x91 island
      0x97 surname/short creator-ish field
      0x9e creator

    This is safer than global replace because it avoids touching random binary
    strings inside the Mii block.
    """
    strings = c_strings(payload)
    changes = []

    # Build by current visible field order excluding UUID.
    non_uuid = [
        s for s in strings
        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"])
    ]

    # Expected: name, name, island, Pikman/surname, creator...
    replacements_by_index = [
        (0, name),
        (1, name),
        (2, island),
        (3, creator[:non_uuid[3]["length"]] if len(non_uuid) > 3 else creator),
        (4, creator),
    ]

    for idx, new in replacements_by_index:
        if idx < len(non_uuid):
            s = non_uuid[idx]
            old = s["text"]
            patch_ascii_field(payload, s["offset"], s["length"], new)
            changes.append({"index": idx, "offset": s["offset"], "old": old, "new": new, "field_len": s["length"]})

    return changes


def inject(base: Path, ltd_path: Path, outdir: Path, name_override: str | None, island: str, creator: str):
    header, payload = split_cltp(base.read_bytes())
    ltd = read_ltd(ltd_path)
    loc = locate_mii_block(payload)

    name = name_override or ltd["name"] or ltd_path.stem
    new_uuid = str(uuid.uuid4())

    # Copy LTD miiBlock EXACTLY. No internal edits.
    payload[loc["offset"]:loc["offset"] + MII_BLOCK_LEN] = ltd["mii_block"]

    uuid_change = patch_first_uuid(payload, new_uuid)
    outer_changes = patch_known_outer_fields(payload, name, island, creator)

    outdir.mkdir(parents=True, exist_ok=True)
    out_path = outdir / f"{ltd_path.stem}.bin"
    out_data = make_cltp_header(len(payload)) + bytes(payload)
    out_path.write_bytes(out_data)

    # Validate copied block remains byte-identical.
    copied = bytes(payload[loc["offset"]:loc["offset"] + MII_BLOCK_LEN])
    identical = copied == ltd["mii_block"]

    meta = {
        "base": str(base),
        "ltd": str(ltd_path),
        "out": str(out_path),
        "transfer_uuid": new_uuid,
        "name": name,
        "island": island,
        "creator": creator,
        "mii_block_payload_offset": loc["offset"],
        "mii_block_byte_identical_to_ltd": identical,
        "ltd_info": {
            "name": ltd["name"],
            "pronounce": ltd["pronounce"],
            "personality_hex": ltd["personality_hex"],
            "sexuality_hex": ltd["sexuality_hex"],
            "mii_block_name_at_0x14": ltd["mii_block_name_at_0x14"],
            "mii_block_name_at_0x18": ltd["mii_block_name_at_0x18"],
        },
        "uuid_change": uuid_change,
        "outer_changes": outer_changes,
        "warning": "This strict injector intentionally does not patch inside the 156-byte Mii block; previous 0x18 edits could corrupt it.",
    }

    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2))
    return out_path, meta_path, meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_cltp")
    ap.add_argument("ltd")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--name")
    ap.add_argument("--island", default="LDN")
    ap.add_argument("--creator", default="GOD")
    args = ap.parse_args()

    out, meta_path, meta = inject(
        Path(args.base_cltp),
        Path(args.ltd),
        Path(args.outdir),
        args.name,
        args.island,
        args.creator,
    )
    print(json.dumps(meta, indent=2))
    print("[out]", out)
    print("[meta]", meta_path)


if __name__ == "__main__":
    main()
