#!/usr/bin/env python3
"""
tomodachi_cltp_profile_tool.py

Tomodachi Life CLTP / LTD profile extractor + conservative rebuilder.

Purpose:
  Now that network sending works, this tool targets the data layer:
    - Mii names
    - item/clothing names
    - embedded Mii core/LTD-ish data
    - candidate stats/personality fields
    - raw field editing while preserving unknown bytes

Design rule:
  Preserve everything unknown exactly. Patch known strings/bytes only.

Supported:
  inspect        Read CLTP/LTD and produce JSON report.
  extract        Extract CLTP payload, YB records, embedded LTD-ish blobs.
  patch-mii      Patch visible ASCII names + embedded UTF-16 Mii name.
  patch-strings  Patch arbitrary ASCII strings OLD=NEW.
  patch-bytes    Patch exact payload/file offsets using byte/u16/u32 writes.
  ltd-name       Read/patch LTD UTF-16 Mii name field.

Examples:

  Inspect a captured Mii transfer:
    python3 tomodachi_cltp_profile_tool.py inspect replay_extract/cltp_supply_00.bin --out blue_report

  Patch Blue Pikman -> Sophia, preserving field lengths:
    python3 tomodachi_cltp_profile_tool.py patch-mii replay_extract/cltp_supply_00.bin Sophia \
      --old-name "Blue Pikman" \
      --out sophia_cltp_supply.bin

  Patch item/clothing strings:
    python3 tomodachi_cltp_profile_tool.py patch-strings replay_extract/cltp_supply_01.bin \
      "Donut=Island Cake" \
      --out island_cake_cltp_supply.bin

  Inspect LTD:
    python3 tomodachi_cltp_profile_tool.py inspect BluePikman_repo_valid.ltd --out ltd_report

  Patch LTD internal UTF-16 name:
    python3 tomodachi_cltp_profile_tool.py ltd-name BluePikman_repo_valid.ltd Sophia \
      --out Sophia.ltd

  Raw edit, payload/file absolute offset:
    python3 tomodachi_cltp_profile_tool.py patch-bytes in.bin \
      --set-u8 0x120=5 \
      --set-u16le 0x124=300 \
      --out out.bin

Notes:
  - Same-length or shorter string replacements are safe and padded with NUL.
  - Longer replacements are refused unless --allow-truncate is used.
  - For Mii core name, max is 10 UTF-16 chars by default.
  - Stats/personality are not fully named yet; inspect output lists candidate
    small integer fields near the embedded Mii core so we can map them safely.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
from pathlib import Path
from typing import Any


YB_MAGIC = b"YB\x07\x00"


def is_cltp(data: bytes) -> bool:
    return data.startswith(b"CLTP ")


def split_cltp(data: bytes):
    if not is_cltp(data):
        return None, data
    nul = data.find(b"\x00")
    if nul < 0:
        return data, b""
    return data[:nul + 1], data[nul + 1:]


def parse_cltp_size(header: bytes | None):
    if not header:
        return None
    m = re.search(rb"0x([0-9a-fA-F]+)", header)
    if not m:
        return None
    return int(m.group(1), 16)


def make_cltp_header(payload_len: int, old_header: bytes | None = None):
    if not old_header:
        return f"CLTP SUPPLY 0x{payload_len:x}".encode() + b"\x00"
    if old_header.startswith(b"CLTP SUPPLY"):
        return f"CLTP SUPPLY 0x{payload_len:x}".encode() + b"\x00"
    return old_header


def ascii_preview(data: bytes, limit=160):
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data[:limit])


def hexdump(data: bytes, width=16):
    out = []
    for off in range(0, len(data), width):
        chunk = data[off:off+width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width*3-1)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        out.append(f"{off:08x}  {hx}  |{asc}|")
    return "\n".join(out)


def cstrs(data: bytes, min_len=3):
    found = []
    i = 0
    while i < len(data):
        if 32 <= data[i] <= 126:
            j = i
            while j < len(data) and 32 <= data[j] <= 126:
                j += 1
            if j - i >= min_len:
                # Prefer true C-string-ish fields ending at NUL.
                nul_after = j < len(data) and data[j] == 0
                found.append({
                    "offset": i,
                    "length": j - i,
                    "nul_after": nul_after,
                    "text": data[i:j].decode("ascii", "replace"),
                })
            i = j
        else:
            i += 1
    return found


def utf16le_strings(data: bytes, min_chars=3, max_chars=32):
    out = []
    # aligned and unaligned scan because embedded blobs may start at odd offsets
    for start in range(0, len(data) - min_chars * 2):
        chars = []
        pos = start
        while pos + 1 < len(data) and len(chars) < max_chars:
            lo, hi = data[pos], data[pos+1]
            if hi == 0 and (lo == 0 or 32 <= lo <= 126):
                if lo == 0:
                    break
                chars.append(chr(lo))
                pos += 2
            else:
                break
        if len(chars) >= min_chars:
            # avoid reporting every suffix of the same string
            text = "".join(chars)
            if not out or start > out[-1]["offset"] + 1:
                out.append({"offset": start, "chars": len(text), "byte_len": len(text)*2, "text": text})
    return out


def yb_records(payload: bytes):
    recs = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break

        rec: dict[str, Any] = {
            "offset": off,
            "magic": "59420700",
        }

        if off + 32 <= len(payload):
            vals = struct.unpack_from("<IIIIIIII", payload, off)
            rec.update({
                "u32_0_magic": vals[0],
                "u32_1": vals[1],
                "header_len_guess": vals[2],
                "record_len_guess": vals[3],
                "type_id": vals[4],
                "u32_5": vals[5],
                "string_or_field_len": vals[6],
                "u32_7": vals[7],
                "type_hex": f"0x{vals[4]:08x}",
            })
            # Most observed records have text at +32.
            text_off = off + 32
            end = payload.find(b"\x00", text_off)
            if end > text_off and end - text_off < 256:
                raw = payload[text_off:end]
                if all(32 <= b <= 126 for b in raw):
                    rec["text_at_32"] = raw.decode("ascii", "replace")
                    rec["text_at_32_len"] = len(raw)

            rlen = vals[3]
            if 0 < rlen < 0x100000:
                # In observed files length appears to describe body-ish size.
                rec["end_guess_offset_plus_32_plus_len"] = off + 32 + rlen
                rec["end_guess_offset_plus_len"] = off + rlen

        recs.append(rec)
        i = off + 4

    return recs


def find_ltd_like_blobs(payload: bytes):
    """
    Find embedded Mii/LTD-ish blobs.
    Observed in CLTP Mii transfer around:
      00 00 00 98 00 00 00 <16-byte id> <UTF16 name...>
    LTD files start:
      03 00 00 00 98 00 00 00 <16-byte id> <UTF16 name...>
    """
    hits = []
    patterns = [
        b"\x03\x00\x00\x00\x98\x00\x00\x00",
        b"\x00\x00\x00\x98\x00\x00\x00",
    ]
    for pat in patterns:
        start = 0
        while True:
            off = payload.find(pat, start)
            if off < 0:
                break
            # Guess name offset.
            if pat.startswith(b"\x03"):
                name_off = off + 0x18
            else:
                # Pattern is one byte shifted relative to LTD start, based on captures.
                name_off = off + 0x17
            name = decode_utf16_name(payload, name_off, 10)
            hits.append({
                "offset": off,
                "pattern": pat.hex(),
                "name_offset_guess": name_off,
                "name_guess": name,
                "head_hex": payload[off:off+96].hex(),
            })
            start = off + 1
    return hits


def decode_utf16_name(data: bytes, off: int, max_chars=10):
    if off < 0 or off + max_chars * 2 > len(data):
        return ""
    raw = data[off:off + max_chars * 2]
    chars = []
    for i in range(0, len(raw), 2):
        code = raw[i] | (raw[i+1] << 8)
        if code == 0:
            break
        if 32 <= code <= 0x7e:
            chars.append(chr(code))
        else:
            chars.append("?")
    return "".join(chars)


def encode_utf16_fixed(text: str, max_chars=10):
    text = text[:max_chars]
    raw = text.encode("utf-16le")
    return raw + b"\x00" * (max_chars * 2 - len(raw))


def candidate_small_fields(data: bytes, base_off: int, size=0x120):
    """
    Dump byte/u16 candidates near Mii core. We don't assign names yet; this lets
    us compare two Miis and map personality/stats safely.
    """
    end = min(len(data), base_off + size)
    out = []
    for off in range(base_off, end):
        b = data[off]
        if b <= 100:
            out.append({"offset": off, "type": "u8", "value": b})
    return out[:300]


def build_report(path: Path, data: bytes):
    header, payload = split_cltp(data)
    report = {
        "file": str(path),
        "file_len": len(data),
        "is_cltp": header is not None,
        "cltp_header": header.decode("ascii", "replace") if header else None,
        "cltp_declared_payload_len": parse_cltp_size(header),
        "payload_len": len(payload),
        "payload_head_hex": payload[:256].hex(),
        "payload_ascii": ascii_preview(payload),
        "ascii_strings": cstrs(payload),
        "utf16le_strings": utf16le_strings(payload),
        "yb_records": yb_records(payload),
        "ltd_like_blobs": find_ltd_like_blobs(payload),
    }

    candidates = []
    for blob in report["ltd_like_blobs"]:
        candidates.append({
            "blob_offset": blob["offset"],
            "candidate_small_fields": candidate_small_fields(payload, blob["offset"]),
        })
    report["candidate_stats_personality_fields"] = candidates
    return report


def write_report(outdir: Path, report: dict[str, Any], payload: bytes):
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "report.json").write_text(json.dumps(report, indent=2, default=str))
    (outdir / "payload.bin").write_bytes(payload)
    (outdir / "payload_head_hexdump.txt").write_text(hexdump(payload[:4096]))
    lines = []
    lines.append("Tomodachi CLTP/LTD profile report")
    lines.append("")
    lines.append(f"File: {report['file']}")
    lines.append(f"File length: {report['file_len']}")
    lines.append(f"CLTP: {report['is_cltp']} {report.get('cltp_header')}")
    lines.append(f"Payload length: {report['payload_len']}")
    lines.append("")
    lines.append("ASCII strings:")
    for s in report["ascii_strings"][:120]:
        lines.append(f"  +0x{s['offset']:04x} len={s['length']} nul={s['nul_after']} {s['text']!r}")
    lines.append("")
    lines.append("UTF-16LE strings:")
    for s in report["utf16le_strings"][:80]:
        lines.append(f"  +0x{s['offset']:04x} chars={s['chars']} {s['text']!r}")
    lines.append("")
    lines.append("YB records:")
    for r in report["yb_records"][:120]:
        t = r.get("text_at_32", "")
        lines.append(
            f"  +0x{r['offset']:04x} type={r.get('type_hex')} len={r.get('record_len_guess')} "
            f"field_len={r.get('string_or_field_len')} text={t!r}"
        )
    lines.append("")
    lines.append("LTD/Mii-core-like blobs:")
    for b in report["ltd_like_blobs"]:
        lines.append(
            f"  +0x{b['offset']:04x} pattern={b['pattern']} "
            f"name_off=+0x{b['name_offset_guess']:04x} name={b['name_guess']!r}"
        )
    lines.append("")
    lines.append("Stats/personality:")
    lines.append("  These fields are preserved raw. Use report.json candidate_stats_personality_fields")
    lines.append("  to compare two Miis, then patch with patch-bytes once mapped.")
    (outdir / "summary.txt").write_text("\n".join(lines) + "\n")


def replace_c_string_fixed(buf: bytearray, old: bytes, new: bytes, allow_truncate=False):
    count = 0
    start = 0
    while True:
        off = bytes(buf).find(old, start)
        if off < 0:
            break
        if len(new) > len(old):
            if not allow_truncate:
                raise SystemExit(
                    f"Replacement {new!r} longer than existing {old!r}. "
                    "Use shorter text or --allow-truncate."
                )
            rep = new[:len(old)]
        else:
            rep = new + b"\x00" * (len(old) - len(new))
        buf[off:off+len(old)] = rep
        count += 1
        start = off + len(old)
    return count


def patch_utf16_names(buf: bytearray, new_name: str, old_name: str | None = None, max_chars=10):
    report = build_report(Path("<buffer>"), bytes(buf))
    payload_offset = 0
    header, payload = split_cltp(bytes(buf))
    if header is not None:
        payload_offset = len(header)

    count = 0
    new_raw = encode_utf16_fixed(new_name, max_chars=max_chars)

    # Patch detected LTD-like name offsets.
    for blob in report["ltd_like_blobs"]:
        name_off = payload_offset + blob["name_offset_guess"]
        current = decode_utf16_name(buf, name_off, max_chars)
        if old_name is None or current == old_name or current in ["no name", ""]:
            if name_off + max_chars * 2 <= len(buf):
                buf[name_off:name_off + max_chars * 2] = new_raw
                count += 1

    # Also patch literal old-name UTF16 occurrences if provided.
    if old_name:
        old_raw = encode_utf16_fixed(old_name, max_chars=max_chars)
        start = 0
        while True:
            off = bytes(buf).find(old_raw, start)
            if off < 0:
                break
            buf[off:off + max_chars * 2] = new_raw
            count += 1
            start = off + max_chars * 2

    return count


def cmd_inspect(args):
    path = Path(args.input)
    data = path.read_bytes()
    header, payload = split_cltp(data)
    report = build_report(path, data)
    outdir = Path(args.out)
    write_report(outdir, report, payload)
    print((outdir / "summary.txt").read_text())
    print("[out]", outdir)


def cmd_extract(args):
    path = Path(args.input)
    data = path.read_bytes()
    header, payload = split_cltp(data)
    outdir = Path(args.out)
    report = build_report(path, data)
    write_report(outdir, report, payload)
    if header:
        (outdir / "cltp_header.bin").write_bytes(header)
        (outdir / "cltp_payload.bin").write_bytes(payload)

    # Export LTD-like blob candidates.
    for idx, blob in enumerate(report["ltd_like_blobs"]):
        off = blob["offset"]
        # Export 436 bytes if available, matching known LTD size in your samples.
        raw = payload[off:off + 436]
        if raw:
            (outdir / f"ltd_like_{idx:02d}_payload_off_{off:04x}.bin").write_bytes(raw)
    print("[out]", outdir)


def cmd_patch_mii(args):
    data = bytearray(Path(args.input).read_bytes())
    old = args.old_name.encode("utf-8") if args.old_name else None
    new = args.name.encode("utf-8")

    changes = {}

    if old:
        changes["ascii_name_replacements"] = replace_c_string_fixed(
            data,
            old,
            new,
            allow_truncate=args.allow_truncate,
        )
    else:
        # Auto-patch likely first visible name: all occurrences of longest
        # repeated ASCII string containing a space or title-ish name.
        report = build_report(Path(args.input), bytes(data))
        candidates = [
            s["text"] for s in report["ascii_strings"]
            if 3 <= len(s["text"]) <= 32 and not re.fullmatch(r"[0-9a-fA-F-]{20,}", s["text"])
        ]
        target = candidates[1] if len(candidates) > 1 else candidates[0] if candidates else None
        if not target:
            raise SystemExit("Could not auto-detect old name. Pass --old-name.")
        changes["auto_old_name"] = target
        changes["ascii_name_replacements"] = replace_c_string_fixed(
            data,
            target.encode("utf-8"),
            new,
            allow_truncate=args.allow_truncate,
        )

    changes["utf16_mii_name_replacements"] = patch_utf16_names(
        data,
        args.name,
        old_name=args.old_ltd_name,
        max_chars=args.max_mii_chars,
    )

    # CLTP header length remains unchanged because we only do fixed-size patches.
    Path(args.out).write_bytes(data)
    print(json.dumps(changes, indent=2))
    print("[out]", args.out)


def cmd_patch_strings(args):
    data = bytearray(Path(args.input).read_bytes())
    changes = {}
    for pair in args.replacements:
        if "=" not in pair:
            raise SystemExit(f"Bad replacement {pair!r}; use OLD=NEW")
        old, new = pair.split("=", 1)
        c = replace_c_string_fixed(
            data,
            old.encode("utf-8"),
            new.encode("utf-8"),
            allow_truncate=args.allow_truncate,
        )
        changes[pair] = c
    Path(args.out).write_bytes(data)
    print(json.dumps(changes, indent=2))
    print("[out]", args.out)


def parse_offset_value(s: str):
    if "=" not in s:
        raise SystemExit(f"Bad patch {s!r}; expected OFFSET=VALUE")
    off_s, val_s = s.split("=", 1)
    return int(off_s, 0), int(val_s, 0)


def cmd_patch_bytes(args):
    data = bytearray(Path(args.input).read_bytes())
    changes = []
    for s in args.set_u8 or []:
        off, val = parse_offset_value(s)
        data[off] = val & 0xff
        changes.append({"offset": off, "type": "u8", "value": val & 0xff})
    for s in args.set_u16le or []:
        off, val = parse_offset_value(s)
        data[off:off+2] = struct.pack("<H", val & 0xffff)
        changes.append({"offset": off, "type": "u16le", "value": val & 0xffff})
    for s in args.set_u32le or []:
        off, val = parse_offset_value(s)
        data[off:off+4] = struct.pack("<I", val & 0xffffffff)
        changes.append({"offset": off, "type": "u32le", "value": val & 0xffffffff})
    for s in args.set_hex or []:
        off_s, hx = s.split("=", 1)
        off = int(off_s, 0)
        raw = bytes.fromhex(hx)
        data[off:off+len(raw)] = raw
        changes.append({"offset": off, "type": "hex", "len": len(raw)})
    Path(args.out).write_bytes(data)
    print(json.dumps(changes, indent=2))
    print("[out]", args.out)


def cmd_ltd_name(args):
    data = bytearray(Path(args.input).read_bytes())
    # Known sample LTD name offset: 0x18, 10 UTF-16LE chars.
    old = decode_utf16_name(data, args.name_offset, args.max_mii_chars)
    data[args.name_offset:args.name_offset + args.max_mii_chars * 2] = encode_utf16_fixed(
        args.name,
        args.max_mii_chars,
    )
    Path(args.out).write_bytes(data)
    print(json.dumps({
        "old_name": old,
        "new_name": args.name,
        "name_offset": args.name_offset,
        "out": args.out,
    }, indent=2))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect")
    p.add_argument("input")
    p.add_argument("--out", default="tomodachi_profile_report")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("extract")
    p.add_argument("input")
    p.add_argument("--out", default="tomodachi_profile_extract")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("patch-mii")
    p.add_argument("input")
    p.add_argument("name")
    p.add_argument("--old-name", default=None)
    p.add_argument("--old-ltd-name", default=None)
    p.add_argument("--max-mii-chars", type=int, default=10)
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_patch_mii)

    p = sub.add_parser("patch-strings")
    p.add_argument("input")
    p.add_argument("replacements", nargs="+", help="OLD=NEW")
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_patch_strings)

    p = sub.add_parser("patch-bytes")
    p.add_argument("input")
    p.add_argument("--set-u8", action="append")
    p.add_argument("--set-u16le", action="append")
    p.add_argument("--set-u32le", action="append")
    p.add_argument("--set-hex", action="append")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_patch_bytes)

    p = sub.add_parser("ltd-name")
    p.add_argument("input")
    p.add_argument("name")
    p.add_argument("--name-offset", type=lambda x: int(x, 0), default=0x18)
    p.add_argument("--max-mii-chars", type=int, default=10)
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_ltd_name)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
