#!/usr/bin/env python3
"""
inject_ltd_into_cltp_safe.py

Minimal safe injector for Tomodachi Life CLTP Mii transfers.

It:
  - takes a known-good base CLTP transfer bin
  - takes a .ltd Mii file
  - copies the LTD's exact 156-byte miiBlock into the CLTP
  - sets a NEW transfer UUID
  - sets island name to LDN
  - sets creator to GOD
  - sets visible Mii name from the LTD where it fits in the base field
  - saves output using the LTD filename stem, e.g. Davey.ltd -> Davey.bin

It does NOT:
  - rewrite unknown CLTP records
  - expand/shrink fields
  - patch uncertain gender/personality/voice/dating/pronoun fields

Usage:
  python3 inject_ltd_into_cltp_safe.py replay_extract/cltp_supply_00.bin Davey.ltd

Output:
  ./Davey.bin

Optional:
  python3 inject_ltd_into_cltp_safe.py base.bin Davey.ltd --outdir out
  python3 inject_ltd_into_cltp_safe.py base.bin Davey.ltd --name Davey --island LDN --creator GOD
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
        raise SystemExit("Base file is not a CLTP transfer.")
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


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    raw = text.encode("utf-16le")
    if len(raw) > byte_len:
        raw = raw[:byte_len]
        if len(raw) % 2:
            raw = raw[:-1]
    return raw + b"\x00" * (byte_len - len(raw))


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


def read_ltd_mii(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 4:
        raise SystemExit("Invalid LTD file.")
    version = data[0]
    if version < 1 or version > 3:
        raise SystemExit(f"Unsupported LTD version: {version}")
    if version < 3:
        data = upgrade_ltd_to_v3(data)

    p = 4
    need = p + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN
    if len(data) < need:
        raise SystemExit("LTD is too small to be a Mii LTD.")

    mii_block = bytearray(data[p:p + MII_BLOCK_LEN])
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name_raw = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce_raw = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]

    name = decode_utf16_fixed(name_raw)
    pronounce = decode_utf16_fixed(pronounce_raw)

    # Make sure the copied Mii block's internal 10-char name agrees with LTD display name.
    if name:
        mii_block[0x18:0x18 + 20] = encode_utf16_fixed(name[:10], 20)

    return {
        "name": name or path.stem,
        "pronounce": pronounce,
        "mii_block": bytes(mii_block),
        "personality_hex": personality.hex(),
        "sexuality_hex": sexuality.hex(),
    }


def locate_mii_block(payload: bytes) -> dict:
    candidates = []
    for off in range(0, len(payload) - MII_BLOCK_LEN + 1):
        if payload[off:off + 4] != p32le(MII_RAW_LEN):
            continue
        name = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        score = 0
        if name:
            score += 10
        if 0x70 <= off <= 0x140:
            score += 6
        candidates.append({"offset": off, "name": name, "score": score})
    if not candidates:
        raise SystemExit("Could not locate embedded 156-byte Mii block in base CLTP.")
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]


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


def patch_ascii_exact(buf: bytearray, old: str, new: str, max_count: int | None = None) -> int:
    """Patch fixed-size ASCII fields without changing length."""
    old_b = old.encode("utf-8")
    new_b = new.encode("utf-8")
    count = 0
    pos = 0
    while True:
        off = bytes(buf).find(old_b, pos)
        if off < 0:
            break
        if max_count is not None and count >= max_count:
            break
        # Preserve exact old field width.
        if len(new_b) > len(old_b):
            rep = new_b[:len(old_b)]
        else:
            rep = new_b + b"\x00" * (len(old_b) - len(new_b))
        buf[off:off + len(old_b)] = rep
        count += 1
        pos = off + len(old_b)
    return count


def patch_first_uuid(buf: bytearray, new_uuid: str) -> dict:
    for s in c_strings(buf):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            raw = new_uuid.encode("ascii")
            if len(raw) != s["length"]:
                raise SystemExit("Generated UUID length mismatch.")
            buf[s["offset"]:s["offset"] + s["length"]] = raw
            return {"old_uuid": s["text"], "new_uuid": new_uuid, "offset": s["offset"]}
    return {"old_uuid": None, "new_uuid": new_uuid, "offset": None, "warning": "no UUID field found"}


def primary_visible_name(payload: bytes) -> str:
    for s in c_strings(payload):
        t = s["text"]
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", t):
            continue
        if 2 <= len(t) <= 32:
            return t
    return ""


def inject(base_cltp: Path, ltd_path: Path, outdir: Path, args):
    header, payload = split_cltp(base_cltp.read_bytes())
    ltd = read_ltd_mii(ltd_path)
    mii_loc = locate_mii_block(payload)

    new_uuid = str(uuid.uuid4())
    name = args.name or ltd["name"] or ltd_path.stem
    island = args.island
    creator = args.creator

    changes = {}

    # 1) Copy exact Mii block from LTD.
    off = mii_loc["offset"]
    payload[off:off + MII_BLOCK_LEN] = ltd["mii_block"]
    changes["mii_block"] = {
        "payload_offset": off,
        "old_name_guess": mii_loc.get("name"),
        "new_ltd_name": name,
        "bytes": MII_BLOCK_LEN,
    }

    # 2) Force internal Mii name in copied block.
    payload[off + 0x18:off + 0x18 + 20] = encode_utf16_fixed(name[:10], 20)
    changes["internal_mii_name"] = {"payload_offset": off + 0x18, "name_10_chars": name[:10]}

    # 3) New transfer UUID.
    changes["uuid"] = patch_first_uuid(payload, new_uuid)

    # 4) Minimal known visible field changes.
    old_name = primary_visible_name(payload) or "Blue Pikman"
    changes["visible_name_old_guess"] = old_name
    changes["visible_name_replacements"] = patch_ascii_exact(payload, old_name, name)
    changes["blue_pikman_replacements"] = patch_ascii_exact(payload, "Blue Pikman", name)

    # The template has Donut as island and Top Dog as creator.
    changes["island_replacements"] = patch_ascii_exact(payload, "Donut", island)
    changes["creator_replacements"] = patch_ascii_exact(payload, "Top Dog", creator)

    # Do NOT patch unrelated "Pikman" unless explicitly requested; it may be a nickname/surname field.
    if args.patch_pikman_creator:
        changes["pikman_replacements"] = patch_ascii_exact(payload, "Pikman", creator)

    # 5) Patch common internal placeholders only if present.
    old10s = set([old_name[:10], "Blue Pikman"[:10], "no name"])
    utf16_changes = {}
    for old10 in old10s:
        old_b = encode_utf16_fixed(old10, 20)
        new_b = encode_utf16_fixed(name[:10], 20)
        count = 0
        pos = 0
        while True:
            found = bytes(payload).find(old_b, pos)
            if found < 0:
                break
            payload[found:found + 20] = new_b
            count += 1
            pos = found + 20
        utf16_changes[old10] = count
    changes["utf16_name_replacements"] = utf16_changes

    outdir.mkdir(parents=True, exist_ok=True)
    out_path = outdir / f"{ltd_path.stem}.bin"
    out_data = make_cltp_header(len(payload)) + bytes(payload)
    out_path.write_bytes(out_data)

    meta = {
        "base_cltp": str(base_cltp),
        "ltd": str(ltd_path),
        "out": str(out_path),
        "new_uuid": new_uuid,
        "name": name,
        "island": island,
        "creator": creator,
        "ltd_pronounce": ltd["pronounce"],
        "ltd_personality_hex": ltd["personality_hex"],
        "ltd_sexuality_hex": ltd["sexuality_hex"],
        "payload_len": len(payload),
        "changes": changes,
        "note": "Minimal safe injector: copies LTD miiBlock, changes UUID/island/creator/name only, preserves unknown CLTP fields.",
    }
    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2))
    return out_path, meta_path, meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_cltp", help="known-good CLTP base, e.g. replay_extract/cltp_supply_00.bin")
    ap.add_argument("ltd", help="Mii .ltd to inject")
    ap.add_argument("--outdir", default=".")
    ap.add_argument("--name", default=None)
    ap.add_argument("--island", default="LDN")
    ap.add_argument("--creator", default="GOD")
    ap.add_argument("--patch-pikman-creator", action="store_true", help="also replace standalone 'Pikman' with creator")
    args = ap.parse_args()

    out, meta_path, meta = inject(Path(args.base_cltp), Path(args.ltd), Path(args.outdir), args)
    print(json.dumps(meta, indent=2))
    print("[out]", out)
    print("[meta]", meta_path)


if __name__ == "__main__":
    main()
