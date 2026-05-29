#!/usr/bin/env python3
"""
tomodachi_cltp_full_analyzer.py

Full field analyzer for Tomodachi Life CLTP transfer files.

Goal:
  Dump EVERY discoverable field/value in the CLTP file so we can reverse how
  Mii transfers work and map what each value controls.

It analyzes:
  - CLTP header and declared payload length
  - complete payload byte map
  - YB records:
      * record header u32 fields
      * record span
      * local/global offsets
      * guessed text at +0x20
      * every u8/u16/u32/s32/f32 value inside record
      * local ASCII/UTF-16 strings
      * unknown ranges
  - embedded 156-byte Mii block:
      * full raw export
      * full byte/u16/u32 map
      * guessed UTF-16 internal name
      * every byte with offsets relative to mii block and global payload
  - top-level ASCII/UTF-16 strings
  - UUID fields
  - cross references: which string/value lies inside which YB record
  - optional diff against another CLTP file

Outputs:
  out/
    summary.txt
    summary.json
    cltp_header.json
    payload.bin
    payload_byte_map.csv
    strings_ascii.json
    strings_utf16.json
    uuids.json
    yb_records.json
    yb_records/
      record_XX_*.bin
      record_XX_fields.csv
      record_XX_strings.json
      record_XX_hexdump.txt
    mii_block/
      mii_block_156.bin
      mii_raw_152.bin
      mii_block_fields.csv
      mii_block_summary.json
      mii_block_hexdump.txt
    diff/
      diff_payload.csv/json
      diff_mii_block.csv/json
      diff_records.json

Usage:
  python3 tomodachi_cltp_full_analyzer.py Davey.bin --out Davey_full_analysis

Diff against base:
  python3 tomodachi_cltp_full_analyzer.py Davey.bin \
    --compare replay_extract/cltp_supply_00.bin \
    --out Davey_vs_Blue_full_analysis

Then send:
  tar -czf Davey_full_analysis.tar.gz Davey_full_analysis
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import struct
from pathlib import Path
from collections import Counter


YB_MAGIC = b"YB\x07\x00"
MII_BLOCK_LEN = 156
MII_RAW_LEN = 152


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        return None, data
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL")
    return data[:nul + 1], data[nul + 1:]


def parse_cltp_header(header: bytes | None):
    if not header:
        return {"is_cltp": False}
    text = header.rstrip(b"\x00").decode("ascii", "replace")
    m = re.match(r"CLTP\s+([A-Z]+)(?:\s+0x([0-9a-fA-F]+))?", text)
    return {
        "is_cltp": True,
        "raw_hex": header.hex(),
        "text": text,
        "command": m.group(1) if m else None,
        "declared_payload_len": int(m.group(2), 16) if m and m.group(2) else None,
        "header_len_with_nul": len(header),
    }


def hexdump(data: bytes, width=16):
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:08x}  {hx}  |{asc}|")
    return "\n".join(lines)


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
                    "offset_hex": f"0x{i:04x}",
                    "length": j - i,
                    "nul_after": j < len(data) and data[j] == 0,
                    "text": data[i:j].decode("ascii", "replace"),
                })
            i = j
        else:
            i += 1
    return out


def utf16le_strings(data: bytes, min_chars=3, max_chars=64):
    out = []
    i = 0
    while i < len(data) - min_chars * 2:
        chars = []
        j = i
        while j + 1 < len(data) and len(chars) < max_chars:
            code = data[j] | (data[j + 1] << 8)
            if code == 0:
                break
            if 32 <= code <= 0x7e:
                chars.append(chr(code))
                j += 2
            else:
                break
        if len(chars) >= min_chars:
            out.append({
                "offset": i,
                "offset_hex": f"0x{i:04x}",
                "chars": len(chars),
                "byte_len": len(chars) * 2,
                "text": "".join(chars),
            })
            i = j + 2
        else:
            i += 1
    return out


def find_uuids(data: bytes):
    out = []
    rx = re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    for m in rx.finditer(data):
        out.append({
            "offset": m.start(),
            "offset_hex": f"0x{m.start():04x}",
            "length": m.end() - m.start(),
            "uuid": m.group(0).decode("ascii"),
        })
    return out


def read_num(data: bytes, off: int, fmt: str):
    size = struct.calcsize(fmt)
    if off + size > len(data):
        return None
    try:
        return struct.unpack_from(fmt, data, off)[0]
    except Exception:
        return None


def entropy(data: bytes):
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def byte_class(b: int):
    if b == 0:
        return "zero"
    if 32 <= b <= 126:
        return "ascii"
    if b in [0xff, 0xfe]:
        return "ff/fe"
    return "binary"


def field_map_rows(data: bytes, *, base_global=0, label="payload"):
    rows = []
    for off, b in enumerate(data):
        row = {
            "label": label,
            "local_offset": off,
            "local_offset_hex": f"0x{off:04x}",
            "global_offset": base_global + off,
            "global_offset_hex": f"0x{base_global + off:04x}",
            "byte_hex": f"{b:02x}",
            "u8": b,
            "s8": b if b < 128 else b - 256,
            "class": byte_class(b),
            "ascii": chr(b) if 32 <= b <= 126 else "",
            "u16le": read_num(data, off, "<H"),
            "s16le": read_num(data, off, "<h"),
            "u32le": read_num(data, off, "<I"),
            "s32le": read_num(data, off, "<i"),
            "f32le": read_num(data, off, "<f"),
        }
        rows.append(row)
    return rows


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        path.write_text("")
        return
    keys = list(rows[0].keys())
    with path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        w.writerows(rows)


def yb_record_starts(payload: bytes):
    starts = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break
        starts.append(off)
        i = off + 4
    return starts


def parse_yb_records(payload: bytes):
    starts = yb_record_starts(payload)
    recs = []
    for idx, off in enumerate(starts):
        nxt = starts[idx + 1] if idx + 1 < len(starts) else len(payload)
        raw = payload[off:nxt]
        rec = {
            "index": idx,
            "offset": off,
            "offset_hex": f"0x{off:04x}",
            "next_offset": nxt,
            "next_offset_hex": f"0x{nxt:04x}",
            "span_len": len(raw),
            "entropy": entropy(raw),
            "head_hex": raw[:96].hex(),
            "head_ascii": "".join(chr(b) if 32 <= b <= 126 else "." for b in raw[:96]),
        }
        if len(raw) >= 32:
            vals = struct.unpack_from("<IIIIIIII", raw, 0)
            rec["header_u32"] = [
                {"index": i, "local_offset": i * 4, "global_offset": off + i * 4, "hex": f"0x{v:08x}", "u32": v, "s32": struct.unpack("<i", struct.pack("<I", v))[0]}
                for i, v in enumerate(vals)
            ]
            rec.update({
                "magic": f"0x{vals[0]:08x}",
                "u32_1": vals[1],
                "header_len_guess": vals[2],
                "record_len_guess": vals[3],
                "type_id": vals[4],
                "type_hex": f"0x{vals[4]:08x}",
                "u32_5": vals[5],
                "field_len_guess": vals[6],
                "u32_7": vals[7],
            })
            text_off = 32
            end = raw.find(b"\x00", text_off)
            if end > text_off and end - text_off <= 512:
                txt = raw[text_off:end]
                if all(32 <= b <= 126 for b in txt):
                    rec["text_at_0x20"] = txt.decode("ascii", "replace")
                    rec["text_local_offset"] = text_off
                    rec["text_global_offset"] = off + text_off
                    rec["text_len"] = len(txt)
        rec["ascii_strings"] = ascii_strings(raw)
        rec["utf16le_strings"] = utf16le_strings(raw)
        recs.append(rec)
    return recs


def locate_mii_block(payload: bytes):
    candidates = []
    marker = struct.pack("<I", MII_RAW_LEN)
    for off in range(0, len(payload) - MII_BLOCK_LEN + 1):
        if payload[off:off + 4] != marker:
            continue
        name = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        score = 0
        if name:
            score += 10
        if 0x70 <= off <= 0x140:
            score += 6
        candidates.append({
            "offset": off,
            "offset_hex": f"0x{off:04x}",
            "name_guess": name,
            "score": score,
            "head_hex": payload[off:off + 64].hex(),
        })
    if not candidates:
        return None, []
    candidates.sort(key=lambda c: c["score"], reverse=True)
    return candidates[0], candidates


def decode_utf16_fixed(raw: bytes):
    chars = []
    for i in range(0, len(raw) - 1, 2):
        code = raw[i] | (raw[i + 1] << 8)
        if code == 0:
            break
        chars.append(code)
    if not chars:
        return ""
    return bytes(bytearray(sum(([c & 0xff, c >> 8] for c in chars), []))).decode("utf-16le", "replace")


def analyze_mii_block(block: bytes, global_off: int):
    raw = block[4:] if len(block) >= 4 else b""
    summary = {
        "global_offset": global_off,
        "global_offset_hex": f"0x{global_off:04x}",
        "block_len": len(block),
        "declared_raw_len_u32": read_num(block, 0, "<I"),
        "raw_len": len(raw),
        "internal_name_guess_offset": 0x18,
        "internal_name_guess_global_offset": global_off + 0x18,
        "internal_name_guess": decode_utf16_fixed(block[0x18:0x18 + 20]) if len(block) >= 0x18 + 20 else "",
        "ascii_strings": ascii_strings(block),
        "utf16le_strings": utf16le_strings(block),
        "entropy": entropy(block),
        "head_hex": block[:96].hex(),
    }
    # Raw field map with relative labels.
    named_guesses = []
    # These are intentionally guesses, not hard claims.
    for off, name, size in [
        (0x00, "mii_raw_length_u32", 4),
        (0x04, "mii_raw_start", 1),
        (0x18, "internal_mii_name_utf16_10_guess", 20),
    ]:
        if off < len(block):
            named_guesses.append({
                "local_offset": off,
                "local_offset_hex": f"0x{off:02x}",
                "global_offset": global_off + off,
                "global_offset_hex": f"0x{global_off + off:04x}",
                "name": name,
                "size": size,
                "hex": block[off:off + size].hex(),
                "text": decode_utf16_fixed(block[off:off+size]) if "utf16" in name else "",
            })
    summary["named_guesses"] = named_guesses
    return summary


def find_unknown_ranges(length: int, known_ranges: list[tuple[int, int, str]]):
    known = sorted((max(0, a), min(length, b), label) for a, b, label in known_ranges if b > a)
    merged = []
    for a, b, label in known:
        if not merged or a > merged[-1][1]:
            merged.append([a, b, [label]])
        else:
            merged[-1][1] = max(merged[-1][1], b)
            merged[-1][2].append(label)
    unknown = []
    pos = 0
    for a, b, labels in merged:
        if pos < a:
            unknown.append({"start": pos, "start_hex": f"0x{pos:04x}", "end": a, "end_hex": f"0x{a:04x}", "length": a - pos})
        pos = max(pos, b)
    if pos < length:
        unknown.append({"start": pos, "start_hex": f"0x{pos:04x}", "end": length, "end_hex": f"0x{length:04x}", "length": length - pos})
    return unknown


def diff_bytes(a: bytes, b: bytes):
    rows = []
    n = max(len(a), len(b))
    for i in range(n):
        av = a[i] if i < len(a) else None
        bv = b[i] if i < len(b) else None
        if av != bv:
            rows.append({
                "offset": i,
                "offset_hex": f"0x{i:04x}",
                "a_hex": None if av is None else f"{av:02x}",
                "b_hex": None if bv is None else f"{bv:02x}",
                "a_u8": av,
                "b_u8": bv,
                "a_ascii": "" if av is None or not (32 <= av <= 126) else chr(av),
                "b_ascii": "" if bv is None or not (32 <= bv <= 126) else chr(bv),
            })
    return rows


def write_json(path: Path, obj):
    path.write_text(json.dumps(obj, indent=2, default=str))


def analyze_file(path: Path):
    data = path.read_bytes()
    header, payload = split_cltp(data)
    header_info = parse_cltp_header(header)
    a_strings = ascii_strings(payload)
    u_strings = utf16le_strings(payload)
    uuids = find_uuids(payload)
    records = parse_yb_records(payload)
    mii, mii_candidates = locate_mii_block(payload)

    known_ranges = []
    for s in a_strings:
        known_ranges.append((s["offset"], s["offset"] + s["length"], "ascii:" + s["text"][:32]))
    for s in u_strings:
        known_ranges.append((s["offset"], s["offset"] + s["byte_len"], "utf16:" + s["text"][:32]))
    for r in records:
        known_ranges.append((r["offset"], r["next_offset"], f"yb_record_{r['index']}"))
    if mii:
        known_ranges.append((mii["offset"], mii["offset"] + MII_BLOCK_LEN, "mii_block_156"))

    unknown = find_unknown_ranges(len(payload), known_ranges)

    return {
        "path": str(path),
        "file_len": len(data),
        "header": header,
        "payload": payload,
        "header_info": header_info,
        "ascii_strings": a_strings,
        "utf16le_strings": u_strings,
        "uuids": uuids,
        "yb_records": records,
        "mii_block": mii,
        "mii_block_candidates": mii_candidates,
        "unknown_ranges": unknown,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cltp")
    ap.add_argument("--out", required=True)
    ap.add_argument("--compare")
    args = ap.parse_args()

    target = analyze_file(Path(args.cltp))
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    records_dir = out / "yb_records"
    records_dir.mkdir(exist_ok=True)
    mii_dir = out / "mii_block"
    mii_dir.mkdir(exist_ok=True)

    payload = target["payload"]
    header = target["header"]

    if header:
        (out / "cltp_header.bin").write_bytes(header)
    (out / "payload.bin").write_bytes(payload)

    write_json(out / "cltp_header.json", target["header_info"])
    write_json(out / "strings_ascii.json", target["ascii_strings"])
    write_json(out / "strings_utf16.json", target["utf16le_strings"])
    write_json(out / "uuids.json", target["uuids"])
    write_json(out / "yb_records.json", target["yb_records"])
    write_json(out / "unknown_ranges.json", target["unknown_ranges"])

    write_csv(out / "payload_byte_map.csv", field_map_rows(payload, base_global=0, label="payload"))
    (out / "payload_hexdump.txt").write_text(hexdump(payload))

    # Record files.
    for rec in target["yb_records"]:
        idx = rec["index"]
        raw = payload[rec["offset"]:rec["next_offset"]]
        prefix = records_dir / f"record_{idx:02d}_off_{rec['offset']:04x}"
        (prefix.with_suffix(".bin")).write_bytes(raw)
        (records_dir / f"record_{idx:02d}_hexdump.txt").write_text(hexdump(raw))
        write_csv(records_dir / f"record_{idx:02d}_fields.csv", field_map_rows(raw, base_global=rec["offset"], label=f"yb_record_{idx}"))
        write_json(records_dir / f"record_{idx:02d}_strings.json", {
            "ascii": ascii_strings(raw),
            "utf16le": utf16le_strings(raw),
            "record": rec,
        })

    # Mii block.
    if target["mii_block"]:
        moff = target["mii_block"]["offset"]
        block = payload[moff:moff + MII_BLOCK_LEN]
        (mii_dir / "mii_block_156.bin").write_bytes(block)
        (mii_dir / "mii_raw_152.bin").write_bytes(block[4:])
        (mii_dir / "mii_block_hexdump.txt").write_text(hexdump(block))
        write_csv(mii_dir / "mii_block_fields.csv", field_map_rows(block, base_global=moff, label="mii_block"))
        write_json(mii_dir / "mii_block_summary.json", analyze_mii_block(block, moff))

    summary = {
        "source": target["path"],
        "file_len": target["file_len"],
        "payload_len": len(payload),
        "header": target["header_info"],
        "declared_len_matches": (
            target["header_info"].get("declared_payload_len") == len(payload)
            if target["header_info"].get("declared_payload_len") is not None else None
        ),
        "ascii_string_count": len(target["ascii_strings"]),
        "utf16le_string_count": len(target["utf16le_strings"]),
        "uuid_count": len(target["uuids"]),
        "yb_record_count": len(target["yb_records"]),
        "mii_block": target["mii_block"],
        "mii_block_candidates": target["mii_block_candidates"],
        "unknown_range_count": len(target["unknown_ranges"]),
        "unknown_ranges_total_bytes": sum(x["length"] for x in target["unknown_ranges"]),
    }
    write_json(out / "summary.json", summary)

    # Optional diff.
    if args.compare:
        diff_dir = out / "diff"
        diff_dir.mkdir(exist_ok=True)
        other = analyze_file(Path(args.compare))
        diff_payload = diff_bytes(target["payload"], other["payload"])
        write_json(diff_dir / "diff_payload.json", diff_payload)
        write_csv(diff_dir / "diff_payload.csv", diff_payload)

        if target["mii_block"] and other["mii_block"]:
            aoff = target["mii_block"]["offset"]
            boff = other["mii_block"]["offset"]
            ablock = target["payload"][aoff:aoff + MII_BLOCK_LEN]
            bblock = other["payload"][boff:boff + MII_BLOCK_LEN]
            diff_mii = diff_bytes(ablock, bblock)
            write_json(diff_dir / "diff_mii_block.json", diff_mii)
            write_csv(diff_dir / "diff_mii_block.csv", diff_mii)

        # Diff record by index.
        record_diffs = []
        for a, b in zip(target["yb_records"], other["yb_records"]):
            araw = target["payload"][a["offset"]:a["next_offset"]]
            braw = other["payload"][b["offset"]:b["next_offset"]]
            d = diff_bytes(araw, braw)
            record_diffs.append({
                "record_index": a["index"],
                "a_offset": a["offset"],
                "b_offset": b["offset"],
                "a_text": a.get("text_at_0x20"),
                "b_text": b.get("text_at_0x20"),
                "diff_count": len(d),
                "diff_head": d[:200],
            })
        write_json(diff_dir / "diff_records.json", record_diffs)

    # Human summary.
    lines = []
    lines.append("Tomodachi CLTP full analysis")
    lines.append("")
    lines.append(f"Source: {target['path']}")
    lines.append(f"File length: {target['file_len']}")
    lines.append(f"Payload length: {len(payload)}")
    lines.append(f"Header: {target['header_info']}")
    lines.append(f"ASCII strings: {len(target['ascii_strings'])}")
    lines.append(f"UTF-16 strings: {len(target['utf16le_strings'])}")
    lines.append(f"UUIDs: {len(target['uuids'])}")
    lines.append(f"YB records: {len(target['yb_records'])}")
    lines.append(f"Mii block: {target['mii_block']}")
    lines.append("")
    lines.append("UUIDs:")
    for u in target["uuids"]:
        lines.append(f"  {u['offset_hex']} {u['uuid']}")
    lines.append("")
    lines.append("ASCII strings:")
    for s in target["ascii_strings"][:200]:
        lines.append(f"  {s['offset_hex']} len={s['length']} nul={s['nul_after']} {s['text']!r}")
    lines.append("")
    lines.append("UTF-16 strings:")
    for s in target["utf16le_strings"][:120]:
        lines.append(f"  {s['offset_hex']} chars={s['chars']} {s['text']!r}")
    lines.append("")
    lines.append("YB records:")
    for r in target["yb_records"]:
        lines.append(
            f"  #{r['index']:02d} {r['offset_hex']} span={r['span_len']} "
            f"type={r.get('type_hex')} rec_len={r.get('record_len_guess')} "
            f"field_len={r.get('field_len_guess')} text={r.get('text_at_0x20', '')!r}"
        )
    lines.append("")
    lines.append("Files to inspect next:")
    lines.append("  payload_byte_map.csv")
    lines.append("  yb_records/record_XX_fields.csv")
    lines.append("  mii_block/mii_block_fields.csv")
    if args.compare:
        lines.append("  diff/diff_payload.csv")
        lines.append("  diff/diff_mii_block.csv")
        lines.append("  diff/diff_records.json")

    (out / "summary.txt").write_text("\n".join(lines) + "\n")
    print((out / "summary.txt").read_text())
    print("[out]", out)


if __name__ == "__main__":
    main()
