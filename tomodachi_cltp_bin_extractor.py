#!/usr/bin/env python3
"""
tomodachi_cltp_bin_extractor.py

Extract a Tomodachi Mii CLTP transfer into binary sections so we can map every
value and eventually build a drag/drop copy transfer that does not overwrite Miis.

Outputs:
  out/
    full_cltp.bin
    cltp_header.bin
    payload.bin
    mii_block_156.bin
    mii_raw_152.bin
    yb_record_XX.bin
    string_table.json
    mapping.json
    offsets.tsv
    byte_map.csv
    compare_template.tsv  (if --compare is supplied)

Usage:
  python3 tomodachi_cltp_bin_extractor.py Davey_cltp_supply.bin --out Davey_extract

Compare two Mii CLTP files to identify which offsets change:
  python3 tomodachi_cltp_bin_extractor.py Davey_cltp_supply.bin \
    --compare replay_extract/cltp_supply_00.bin \
    --out Davey_vs_Blue_extract

Export a clean mii block:
  cp Davey_extract/mii_block_156.bin whatever.bin
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import struct
from pathlib import Path


MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
YB_MAGIC = b"YB\x07\x00"


def p32le(v):
    return struct.pack("<I", v & 0xffffffff)


def split_cltp(data):
    if not data.startswith(b"CLTP "):
        return None, data
    nul = data.find(b"\x00")
    if nul < 0:
        raise SystemExit("CLTP header missing NUL")
    return data[:nul + 1], data[nul + 1:]


def decode_utf16_fixed(raw):
    chars = []
    for i in range(0, len(raw) - 1, 2):
        c = raw[i] | (raw[i + 1] << 8)
        if c == 0:
            break
        chars.append(c)
    if not chars:
        return ""
    return bytes(bytearray(sum(([c & 0xff, c >> 8] for c in chars), []))).decode("utf-16le", "replace")


def c_strings(data, min_len=3):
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


def utf16_strings(data, min_chars=3):
    out = []
    i = 0
    while i < len(data) - min_chars * 2:
        chars = []
        j = i
        while j + 1 < len(data):
            c = data[j] | (data[j + 1] << 8)
            if c == 0:
                break
            if 32 <= c <= 0x7e:
                chars.append(chr(c))
                j += 2
            else:
                break
        if len(chars) >= min_chars:
            out.append({"offset": i, "chars": len(chars), "text": "".join(chars)})
            i = j + 2
        else:
            i += 1
    return out


def locate_mii_block(payload):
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
        return None
    candidates.sort(key=lambda x: x["score"], reverse=True)
    return candidates[0]


def yb_records(payload):
    starts = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break
        starts.append(off)
        i = off + 4
    records = []
    for idx, off in enumerate(starts):
        nxt = starts[idx + 1] if idx + 1 < len(starts) else len(payload)
        rec = {"index": idx, "offset": off, "next": nxt, "span": nxt - off}
        if off + 32 <= len(payload):
            vals = struct.unpack_from("<IIIIIIII", payload, off)
            rec.update({
                "u32_0": vals[0],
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
        records.append(rec)
    return records


def write_byte_map(path, data, base_label="payload"):
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["offset_hex", "offset_dec", "byte_hex", "u8", "ascii", "u16le_here", "u32le_here", "label"])
        for i, b in enumerate(data):
            asc = chr(b) if 32 <= b <= 126 else ""
            u16 = struct.unpack_from("<H", data, i)[0] if i + 2 <= len(data) else ""
            u32 = struct.unpack_from("<I", data, i)[0] if i + 4 <= len(data) else ""
            w.writerow([f"0x{i:04x}", i, f"{b:02x}", b, asc, u16, u32, base_label])


def compare_bytes(a, b):
    rows = []
    n = max(len(a), len(b))
    for i in range(n):
        av = a[i] if i < len(a) else None
        bv = b[i] if i < len(b) else None
        if av != bv:
            rows.append({
                "offset": i,
                "offset_hex": f"0x{i:04x}",
                "a": None if av is None else f"{av:02x}",
                "b": None if bv is None else f"{bv:02x}",
                "a_u8": av,
                "b_u8": bv,
            })
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cltp")
    ap.add_argument("--out", required=True)
    ap.add_argument("--compare", help="optional second CLTP/bin to diff against")
    args = ap.parse_args()

    inp = Path(args.cltp)
    data = inp.read_bytes()
    header, payload = split_cltp(data)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    (out / "full_cltp.bin").write_bytes(data)
    if header:
        (out / "cltp_header.bin").write_bytes(header)
    (out / "payload.bin").write_bytes(payload)

    records = yb_records(payload)
    for r in records:
        raw = payload[r["offset"]:r["next"]]
        (out / f"yb_record_{r['index']:02d}_off_{r['offset']:04x}.bin").write_bytes(raw)

    mii = locate_mii_block(payload)
    if mii:
        off = mii["offset"]
        block = payload[off:off + MII_BLOCK_LEN]
        (out / "mii_block_156.bin").write_bytes(block)
        (out / "mii_raw_152.bin").write_bytes(block[4:])

    strings = {
        "ascii": c_strings(payload),
        "utf16": utf16_strings(payload),
    }
    (out / "string_table.json").write_text(json.dumps(strings, indent=2))

    mapping = {
        "source": str(inp),
        "file_len": len(data),
        "header": header.decode("ascii", "replace") if header else None,
        "payload_len": len(payload),
        "mii_block": mii,
        "yb_records": records,
        "strings": strings,
    }
    (out / "mapping.json").write_text(json.dumps(mapping, indent=2))

    with (out / "offsets.tsv").open("w") as f:
        f.write("kind\toffset_hex\toffset_dec\tlength\ttext_or_note\n")
        if mii:
            f.write(f"mii_block\t0x{mii['offset']:04x}\t{mii['offset']}\t156\t{mii.get('name','')}\n")
            f.write(f"mii_raw\t0x{mii['offset']+4:04x}\t{mii['offset']+4}\t152\traw Mii data\n")
            f.write(f"mii_internal_name\t0x{mii['offset']+0x18:04x}\t{mii['offset']+0x18}\t20\t{mii.get('name','')}\n")
        for r in records:
            f.write(f"yb_record_{r['index']}\t0x{r['offset']:04x}\t{r['offset']}\t{r['span']}\t{r.get('text','')}\n")
        for s in strings["ascii"]:
            f.write(f"ascii\t0x{s['offset']:04x}\t{s['offset']}\t{s['length']}\t{s['text']}\n")
        for s in strings["utf16"]:
            f.write(f"utf16\t0x{s['offset']:04x}\t{s['offset']}\t{s['chars']*2}\t{s['text']}\n")

    write_byte_map(out / "byte_map.csv", payload)

    if args.compare:
        other_data = Path(args.compare).read_bytes()
        _oh, other_payload = split_cltp(other_data)
        diffs = compare_bytes(payload, other_payload)
        (out / "compare_payload_diffs.json").write_text(json.dumps(diffs, indent=2))
        with (out / "compare_template.tsv").open("w") as f:
            f.write("offset_hex\toffset_dec\tthis_hex\tother_hex\tthis_u8\tother_u8\n")
            for d in diffs:
                f.write(f"{d['offset_hex']}\t{d['offset']}\t{d['a']}\t{d['b']}\t{d['a_u8']}\t{d['b_u8']}\n")

    print("[out]", out)
    print("[mii_block]", mii)
    print("[records]", len(records))
    print("[strings ascii/utf16]", len(strings["ascii"]), len(strings["utf16"]))


if __name__ == "__main__":
    main()
