#!/usr/bin/env python3
"""
structure_safe_cltp_patcher.py

Structure-safe LTD -> Tomodachi Life CLTP patcher.

Purpose:
  Use a known-good received CLTP file as a base/template and inject .ltd Mii data
  without breaking the CLTP/YB record structure.

This does NOT rebuild CLTP from scratch.
It preserves:
  - CLTP payload length
  - YB record offsets
  - YB record sizes
  - all unknown binary fields
  - clothing/personality/behavior records unless explicitly patched by string field

It patches only fixed-width safe fields:
  - transfer UUID -> regenerated per output
  - visible Mii display name -> from LTD
  - embedded 156-byte Mii block -> from LTD
  - island visible field -> default LDN
  - creator visible field -> default GOD

Input modes:
  Single:
    python3 structure_safe_cltp_patcher.py base.bin Davey.ltd --out out/Davey.bin

  Batch from ltd-files/:
    mkdir -p ltd-files
    cp *.ltd ltd-files/
    python3 structure_safe_cltp_patcher.py base.bin --batch

Defaults:
  Batch input folder: ltd-files
  Batch output folder: cltp-out
  Island: LDN
  Creator: GOD

Recommended base:
  Use a freshly received, valid CLTP from receiver v4:
    tomodachi_cltp_received_out/received_latest.bin

Examples:
  python3 structure_safe_cltp_patcher.py tomodachi_cltp_received_out/received_latest.bin Davey.ltd \
    --out cltp-out/Davey.bin

  python3 structure_safe_cltp_patcher.py tomodachi_cltp_received_out/received_latest.bin --batch

  python3 structure_safe_cltp_patcher.py received_latest.bin --batch \
    --ltd-dir ltd-files \
    --outdir cltp-out \
    --island LDN \
    --creator GOD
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
YB_MAGIC = b"YB\x07\x00"


class PatchError(Exception):
    pass


def p32le(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def split_cltp(data: bytes) -> tuple[bytes, bytearray]:
    if not data.startswith(b"CLTP "):
        raise PatchError("base file is not a CLTP file")
    nul = data.find(b"\x00")
    if nul < 0:
        raise PatchError("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def parse_cltp_header(header: bytes) -> dict:
    text = header.rstrip(b"\x00").decode("ascii", "replace")
    m = re.match(r"CLTP\s+([A-Z]+)\s+0x([0-9a-fA-F]+)", text)
    return {
        "text": text,
        "command": m.group(1) if m else None,
        "declared_payload_len": int(m.group(2), 16) if m else None,
        "header_len": len(header),
    }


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
    return bytes(bytearray(sum(([c & 0xFF, c >> 8] for c in chars), []))).decode("utf-16le", "replace")


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    raw = text.encode("utf-16le")
    if len(raw) > byte_len:
        raw = raw[:byte_len]
        if len(raw) % 2:
            raw = raw[:-1]
    return raw + b"\x00" * (byte_len - len(raw))


def c_strings(data: bytes, min_len=3) -> list[dict]:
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
        canvas_marker = find_arr(mii, [0xA3, 0xA3, 0xA3])
        if canvas_marker < 0:
            raise PatchError("v2 LTD missing canvas marker")
        canvas_start = canvas_marker + 3
        ugc_marker = rfind_arr(mii, [0xA3, 0xA3, 0xA3])
        mii.insert(canvas_start, 0xA3)
        mii[ugc_marker + 1] = 0xA4
        mii[ugc_marker + 2] = 0xA4
        mii[ugc_marker + 3] = 0xA4
        mii.insert(ugc_marker + 3, 0xA4)
    mii[0] = 3
    return bytes(mii)


def read_ltd_mii(path: Path) -> dict:
    data = path.read_bytes()
    if len(data) < 4:
        raise PatchError("invalid LTD file")

    version = data[0]
    if version < 1 or version > 3:
        raise PatchError(f"unsupported LTD version {version}")
    if version < 3:
        data = upgrade_ltd_to_v3(data)

    p = 4
    need = p + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN
    if len(data) < need:
        raise PatchError("LTD is too small for Mii layout")

    mii_block = data[p:p + MII_BLOCK_LEN]
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name_raw = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce_raw = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]

    canvas_marker = data.find(MARK_CANVAS, p)
    ugc_marker = data.find(MARK_UGC, canvas_marker + 4) if canvas_marker >= 0 else -1

    name = decode_utf16_fixed(name_raw)
    pronounce = decode_utf16_fixed(pronounce_raw)

    return {
        "path": str(path),
        "stem": path.stem,
        "version": version,
        "name": name or path.stem,
        "pronounce": pronounce,
        "mii_block": mii_block,
        "personality_values": list(struct.unpack("<18i", personality)),
        "personality_hex": personality.hex(),
        "sexuality_hex": sexuality.hex(),
        "mii_block_name_0x14": decode_utf16_fixed(mii_block[0x14:0x14 + 20]),
        "mii_block_name_0x18": decode_utf16_fixed(mii_block[0x18:0x18 + 20]),
        "canvas_len": (ugc_marker - (canvas_marker + 4)) if canvas_marker >= 0 and ugc_marker >= 0 else 0,
        "ugc_len": (len(data) - (ugc_marker + 4)) if ugc_marker >= 0 else 0,
    }


def yb_records(payload: bytes) -> list[dict]:
    starts = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break
        starts.append(off)
        i = off + 4

    out = []
    for idx, off in enumerate(starts):
        nxt = starts[idx + 1] if idx + 1 < len(starts) else len(payload)
        rec = {"index": idx, "offset": off, "next": nxt, "span": nxt - off}
        if off + 32 <= len(payload):
            vals = struct.unpack_from("<IIIIIIII", payload, off)
            rec.update({
                "magic": vals[0],
                "u32_1": vals[1],
                "header_len": vals[2],
                "record_len": vals[3],
                "type_id": vals[4],
                "u32_5": vals[5],
                "field_len": vals[6],
                "u32_7": vals[7],
            })
            text_off = off + 32
            end = payload.find(b"\x00", text_off)
            if end > text_off and end - text_off <= 256:
                raw = payload[text_off:end]
                if all(32 <= b <= 126 for b in raw):
                    rec["text"] = raw.decode("ascii", "replace")
                    rec["text_offset"] = text_off
                    rec["text_len"] = end - text_off
        out.append(rec)
    return out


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
        # Known good received captures put the block near here.
        if 0x70 <= off <= 0x150:
            score += 6
        candidates.append({
            "offset": off,
            "score": score,
            "name14": name14,
            "name18": name18,
            "head_hex": payload[off:off + 32].hex(),
        })
    if not candidates:
        raise PatchError("could not find embedded 156-byte Mii block in CLTP")
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]


def find_uuid_field(payload: bytes) -> dict | None:
    for s in c_strings(payload):
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", s["text"]):
            return s
    return None


def visible_string_slots(payload: bytes) -> list[dict]:
    # Non-UUID printable C-strings in payload order.
    out = []
    for s in c_strings(payload):
        t = s["text"]
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", t):
            continue
        # Filter obvious binary accidental strings by requiring NUL after OR known early record range.
        if s["nul_after"] or s["offset"] < 0x400:
            out.append(s)
    return out


def patch_ascii_fixed(payload: bytearray, offset: int, length: int, text: str) -> dict:
    raw = text.encode("utf-8", "replace")
    truncated = False
    if len(raw) > length:
        raw = raw[:length]
        truncated = True
    payload[offset:offset + length] = raw + b"\x00" * (length - len(raw))
    return {"offset": offset, "length": length, "text": text, "truncated": truncated}


def patch_uuid(payload: bytearray, new_uuid: str) -> dict:
    field = find_uuid_field(bytes(payload))
    if not field:
        return {"patched": False, "reason": "uuid field not found", "new_uuid": new_uuid}
    payload[field["offset"]:field["offset"] + field["length"]] = new_uuid.encode("ascii")
    return {
        "patched": True,
        "offset": field["offset"],
        "old_uuid": field["text"],
        "new_uuid": new_uuid,
    }


def patch_utf16_occurrences(payload: bytearray, old: str, new: str, width_bytes: int) -> int:
    old_raw = encode_utf16_fixed(old, width_bytes)
    new_raw = encode_utf16_fixed(new, width_bytes)
    count = 0
    pos = 0
    while True:
        off = bytes(payload).find(old_raw, pos)
        if off < 0:
            break
        payload[off:off + width_bytes] = new_raw
        count += 1
        pos = off + width_bytes
    return count


def patch_outer_slots(payload: bytearray, *, name: str, island: str, creator: str, mode: str) -> list[dict]:
    """
    Patch visible slots without moving bytes.

    Mode:
      auto:
        Uses the early slot order observed in valid Mii CLTP:
          slot0 = Mii name
          slot1 = island OR repeated name depending base
          slot2 = creator/short field
          slot3 = creator/owner field
      conservative:
        Only slot0 = Mii name, slot1/2 island/creator if they are short early fields.
    """
    slots = visible_string_slots(bytes(payload))
    changes = []
    if not slots:
        return changes

    # Always patch first visible non-UUID string as name.
    s = slots[0]
    changes.append({"slot": 0, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], name)})

    # Known received Mii base examples:
    # received valid: uuid, Pedo, Shatter, Topi, pehdo, clothing...
    # old blue:       uuid, Blue Pikman, Blue Pikman, Donut, Pikman, Top Dog...
    #
    # To avoid rejection, preserve field count/width but set obvious early metadata.
    if mode == "auto":
        if len(slots) >= 2:
            s = slots[1]
            # If slot1 looked like old repeated name, use name; otherwise island.
            replacement = name if s["text"] == slots[0]["text"] else island
            changes.append({"slot": 1, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], replacement)})
        if len(slots) >= 3:
            s = slots[2]
            changes.append({"slot": 2, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], creator)})
        if len(slots) >= 4:
            s = slots[3]
            changes.append({"slot": 3, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], creator)})

        # Old Blue-style has 5 early metadata slots.
        if len(slots) >= 5 and slots[4]["offset"] < 0x120:
            s = slots[4]
            changes.append({"slot": 4, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], creator)})

    elif mode == "conservative":
        if len(slots) >= 2 and slots[1]["offset"] < 0x120:
            s = slots[1]
            replacement = island if s["text"] != slots[0]["text"] else name
            changes.append({"slot": 1, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], replacement)})
        if len(slots) >= 3 and slots[2]["offset"] < 0x120:
            s = slots[2]
            changes.append({"slot": 2, "old": s["text"], **patch_ascii_fixed(payload, s["offset"], s["length"], creator)})
    else:
        raise PatchError(f"unknown patch mode {mode}")

    return changes


def validate_structure(before_payload: bytes, after_payload: bytes, before_header: bytes, after_header: bytes) -> list[str]:
    warnings = []
    if len(before_payload) != len(after_payload):
        warnings.append(f"payload length changed: {len(before_payload)} -> {len(after_payload)}")
    if yb_records(before_payload) != yb_records(after_payload):
        # Text changes alter records if included. Compare structural parts only.
        b = [{k: r.get(k) for k in ["index", "offset", "next", "span", "record_len", "type_id", "field_len"]} for r in yb_records(before_payload)]
        a = [{k: r.get(k) for k in ["index", "offset", "next", "span", "record_len", "type_id", "field_len"]} for r in yb_records(after_payload)]
        if b != a:
            warnings.append("YB record structural offsets/lengths changed")
    if len(before_header) != len(after_header):
        warnings.append(f"header length changed: {len(before_header)} -> {len(after_header)}")
    return warnings


def convert_one(base_data: bytes, ltd_path: Path, out_path: Path, *, island: str, creator: str, name_override: str | None, mode: str) -> dict:
    before_header, before_payload = split_cltp(base_data)
    header_info = parse_cltp_header(before_header)
    if header_info["declared_payload_len"] != len(before_payload):
        raise PatchError(f"base CLTP declared length {header_info['declared_payload_len']} != actual {len(before_payload)}")

    payload = bytearray(before_payload)
    ltd = read_ltd_mii(ltd_path)

    name = name_override or ltd["name"] or ltd_path.stem
    new_uuid = str(uuid.uuid4())

    mii_loc = locate_mii_block(bytes(payload))
    payload[mii_loc["offset"]:mii_loc["offset"] + MII_BLOCK_LEN] = ltd["mii_block"]

    uuid_change = patch_uuid(payload, new_uuid)
    slot_changes = patch_outer_slots(payload, name=name, island=island, creator=creator, mode=mode)

    # Do NOT patch inside miiBlock. But patch any external leftover UTF-16 "no name"
    # slots outside miiBlock only.
    utf16_changes = []
    for old in ["no name"]:
        old_raw = encode_utf16_fixed(old, 20)
        pos = 0
        count = 0
        while True:
            off = bytes(payload).find(old_raw, pos)
            if off < 0:
                break
            # Avoid miiBlock range, because LTD block is source of truth.
            if not (mii_loc["offset"] <= off < mii_loc["offset"] + MII_BLOCK_LEN):
                payload[off:off + 20] = encode_utf16_fixed(name[:10], 20)
                count += 1
            pos = off + 20
        utf16_changes.append({"old": old, "count": count})

    out_header = make_cltp_header(len(payload))
    out_data = out_header + bytes(payload)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_data)

    copied = bytes(payload[mii_loc["offset"]:mii_loc["offset"] + MII_BLOCK_LEN]) == ltd["mii_block"]
    warnings = validate_structure(before_payload, bytes(payload), before_header, out_header)

    meta = {
        "base_header": header_info,
        "base_payload_len": len(before_payload),
        "output": str(out_path),
        "ltd": {
            "path": ltd["path"],
            "name": ltd["name"],
            "pronounce": ltd["pronounce"],
            "personality_values": ltd["personality_values"],
            "sexuality_hex": ltd["sexuality_hex"],
            "mii_block_name_0x14": ltd["mii_block_name_0x14"],
            "mii_block_name_0x18": ltd["mii_block_name_0x18"],
        },
        "applied": {
            "name": name,
            "island": island,
            "creator": creator,
            "uuid": uuid_change,
            "mii_block_offset": mii_loc["offset"],
            "mii_block_byte_identical": copied,
            "slot_changes": slot_changes,
            "utf16_external_changes": utf16_changes,
        },
        "warnings": warnings,
        "mode": mode,
    }
    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base_cltp", help="known-good received CLTP base")
    ap.add_argument("ltd", nargs="?", help="single .ltd file, omit with --batch")
    ap.add_argument("--batch", action="store_true", help="convert all *.ltd in --ltd-dir")
    ap.add_argument("--ltd-dir", default="ltd-files")
    ap.add_argument("--outdir", default="cltp-out")
    ap.add_argument("--out", help="single output path")
    ap.add_argument("--island", default="LDN")
    ap.add_argument("--creator", default="GOD")
    ap.add_argument("--name", help="override name for single conversion")
    ap.add_argument("--mode", choices=["auto", "conservative"], default="auto")
    args = ap.parse_args()

    base_data = Path(args.base_cltp).read_bytes()
    results = []

    if args.batch:
        ltd_dir = Path(args.ltd_dir)
        if not ltd_dir.exists():
            raise SystemExit(f"missing folder: {ltd_dir}")
        ltds = sorted(ltd_dir.glob("*.ltd"))
        if not ltds:
            raise SystemExit(f"no .ltd files found in {ltd_dir}")
        outdir = Path(args.outdir)
        for ltd in ltds:
            out_path = outdir / f"{ltd.stem}.bin"
            try:
                meta = convert_one(
                    base_data,
                    ltd,
                    out_path,
                    island=args.island,
                    creator=args.creator,
                    name_override=None,
                    mode=args.mode,
                )
                print(f"[ok] {ltd} -> {out_path}")
                results.append({"ltd": str(ltd), "out": str(out_path), "ok": True, "warnings": meta["warnings"]})
            except Exception as e:
                print(f"[fail] {ltd}: {e}")
                results.append({"ltd": str(ltd), "ok": False, "error": repr(e)})
        outdir.mkdir(parents=True, exist_ok=True)
        (outdir / "batch_results.json").write_text(json.dumps(results, indent=2))
        print(f"[batch] wrote {outdir / 'batch_results.json'}")
    else:
        if not args.ltd:
            raise SystemExit("provide a .ltd file or use --batch")
        ltd = Path(args.ltd)
        out_path = Path(args.out) if args.out else Path(args.outdir) / f"{ltd.stem}.bin"
        meta = convert_one(
            base_data,
            ltd,
            out_path,
            island=args.island,
            creator=args.creator,
            name_override=args.name,
            mode=args.mode,
        )
        print(json.dumps(meta, indent=2, default=str))
        print("[out]", out_path)
        print("[meta]", out_path.with_suffix(out_path.suffix + ".meta.json"))


if __name__ == "__main__":
    main()
