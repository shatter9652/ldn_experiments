#!/usr/bin/env python3
"""
tomodachi_cltp_profile_tool_v2.py

Tomodachi Life CLTP / LTD profile extractor + conservative rebuilder.

New in v2:
  import-ltd
    Copies the Mii-core data from a .ltd file into a CLTP SUPPLY transfer.

This is meant for:
  - name
  - attributes
  - personality
  - island/origin-ish embedded fields
  - voice-ish embedded fields
  - gender-ish embedded fields
  - face/body/color/etc embedded Mii data

Rule:
  The .ltd Mii-core blob is treated as source of truth.
  The tool replaces the embedded LTD/Mii-core-like blob in CLTP while preserving
  the outer Tomodachi transfer envelope and unknown CLTP fields.

Examples:

  Inspect captured transfer:
    python3 tomodachi_cltp_profile_tool_v2.py inspect replay_extract/cltp_supply_00.bin --out blue_report

  Inspect LTD:
    python3 tomodachi_cltp_profile_tool_v2.py inspect my_mii.ltd --out ltd_report

  Build a CLTP transfer from LTD, using Blue Pikman capture as template:
    python3 tomodachi_cltp_profile_tool_v2.py import-ltd \
      replay_extract/cltp_supply_00.bin my_mii.ltd \
      --out my_mii_cltp_supply.bin

  Override visible name if needed:
    python3 tomodachi_cltp_profile_tool_v2.py import-ltd \
      replay_extract/cltp_supply_00.bin my_mii.ltd \
      --name Sophia \
      --out sophia_cltp_supply.bin

  Send:
    sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys my_mii_cltp_supply.bin \
      --phy phy0 --host-ip 169.254.28.1 --local-ip 169.254.28.2 \
      --nickname keenen --cleanup-first --bypass-monitor-watchdog \
      --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import uuid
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
    if old_header and not old_header.startswith(b"CLTP SUPPLY"):
        return old_header
    return f"CLTP SUPPLY 0x{payload_len:x}".encode() + b"\x00"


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
                found.append({
                    "offset": i,
                    "length": j - i,
                    "nul_after": j < len(data) and data[j] == 0,
                    "text": data[i:j].decode("ascii", "replace"),
                })
            i = j
        else:
            i += 1
    return found


def utf16le_strings(data: bytes, min_chars=3, max_chars=32):
    out = []
    last_end = -1
    for start in range(0, len(data) - min_chars * 2):
        if start < last_end:
            continue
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
            text = "".join(chars)
            out.append({"offset": start, "chars": len(text), "byte_len": len(text)*2, "text": text})
            last_end = pos
    return out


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


def yb_records(payload: bytes):
    recs = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break
        rec: dict[str, Any] = {"offset": off, "magic": "59420700"}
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
            text_off = off + 32
            end = payload.find(b"\x00", text_off)
            if end > text_off and end - text_off < 256:
                raw = payload[text_off:end]
                if all(32 <= b <= 126 for b in raw):
                    rec["text_at_32"] = raw.decode("ascii", "replace")
                    rec["text_at_32_len"] = len(raw)
        recs.append(rec)
        i = off + 4
    return recs


def find_ltd_like_blobs(payload: bytes):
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
            if pat.startswith(b"\x03"):
                name_off = off + 0x18
                core_off_guess = off
            else:
                # In captured CLTP: off 0x00a5 pattern 00 00 00 98...
                # Name starts at off+0x17, and the likely full core begins one byte earlier.
                name_off = off + 0x17
                core_off_guess = max(0, off - 1)
            name = decode_utf16_name(payload, name_off, 10)
            hits.append({
                "offset": off,
                "core_offset_guess": core_off_guess,
                "pattern": pat.hex(),
                "name_offset_guess": name_off,
                "name_guess": name,
                "head_hex": payload[off:off+96].hex(),
            })
            start = off + 1
    return hits


def detect_ltd_core(data: bytes):
    """
    Return source Mii/LTD core information.

    Known LTD shape from your imports:
      03 00 00 00 98 00 00 00 ...
      name at 0x18, fixed 10 UTF-16 chars.

    The known usable core size in your prior LTD work was 436 bytes.
    If file is exactly/at least 436, copy the first 436 bytes by default.
    """
    candidates = []

    # Direct LTD header.
    if len(data) >= 0x20 and data[:8] == b"\x03\x00\x00\x00\x98\x00\x00\x00":
        candidates.append({
            "core_offset": 0,
            "core_size": min(len(data), 436),
            "name_offset": 0x18,
            "name": decode_utf16_name(data, 0x18, 10),
            "kind": "ltd_header_at_0",
        })

    # Embedded LTD header elsewhere.
    start = 0
    while True:
        off = data.find(b"\x03\x00\x00\x00\x98\x00\x00\x00", start)
        if off < 0:
            break
        candidates.append({
            "core_offset": off,
            "core_size": min(len(data) - off, 436),
            "name_offset": off + 0x18,
            "name": decode_utf16_name(data, off + 0x18, 10),
            "kind": "ltd_header_embedded",
        })
        start = off + 1

    # Fallback: pattern without leading 03.
    start = 0
    while True:
        off = data.find(b"\x00\x00\x00\x98\x00\x00\x00", start)
        if off < 0:
            break
        core_off = max(0, off - 1)
        candidates.append({
            "core_offset": core_off,
            "core_size": min(len(data) - core_off, 436),
            "name_offset": off + 0x17,
            "name": decode_utf16_name(data, off + 0x17, 10),
            "kind": "pattern_98_fallback",
        })
        start = off + 1

    # Prefer a direct header with a readable name.
    candidates.sort(key=lambda c: (0 if c["kind"] == "ltd_header_at_0" else 1, -len(c.get("name") or "")))
    if not candidates:
        raise SystemExit("Could not locate LTD/Mii core in source file.")
    return candidates[0], candidates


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
    try:
        core, all_cores = detect_ltd_core(payload if header else data)
        report["detected_ltd_core"] = core
        report["all_ltd_core_candidates"] = all_cores
    except SystemExit:
        report["detected_ltd_core"] = None
        report["all_ltd_core_candidates"] = []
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
    for s in report["ascii_strings"][:140]:
        lines.append(f"  +0x{s['offset']:04x} len={s['length']} nul={s['nul_after']} {s['text']!r}")
    lines.append("")
    lines.append("UTF-16LE strings:")
    for s in report["utf16le_strings"][:100]:
        lines.append(f"  +0x{s['offset']:04x} chars={s['chars']} {s['text']!r}")
    lines.append("")
    lines.append("YB records:")
    for r in report["yb_records"][:140]:
        lines.append(
            f"  +0x{r['offset']:04x} type={r.get('type_hex')} len={r.get('record_len_guess')} "
            f"field_len={r.get('string_or_field_len')} text={r.get('text_at_32', '')!r}"
        )
    lines.append("")
    lines.append("LTD/Mii-core-like blobs:")
    for b in report["ltd_like_blobs"]:
        lines.append(
            f"  +0x{b['offset']:04x} core_guess=+0x{b['core_offset_guess']:04x} "
            f"name_off=+0x{b['name_offset_guess']:04x} name={b['name_guess']!r}"
        )
    if report.get("detected_ltd_core"):
        c = report["detected_ltd_core"]
        lines.append("")
        lines.append("Detected LTD core:")
        lines.append(f"  core_off=+0x{c['core_offset']:04x} size={c['core_size']} name_off=+0x{c['name_offset']:04x} name={c['name']!r}")
    (outdir / "summary.txt").write_text("\n".join(lines) + "\n")


def replace_c_string_fixed(buf: bytearray, old: bytes, new: bytes, allow_truncate=False):
    count = 0
    start = 0
    b = bytes(buf)
    while True:
        off = b.find(old, start)
        if off < 0:
            break
        if len(new) > len(old):
            if not allow_truncate:
                raise SystemExit(f"Replacement {new!r} longer than existing {old!r}. Use --allow-truncate.")
            rep = new[:len(old)]
        else:
            rep = new + b"\x00" * (len(old) - len(new))
        buf[off:off+len(old)] = rep
        count += 1
        start = off + len(old)
        b = bytes(buf)
    return count


def patch_utf16_names(buf: bytearray, new_name: str, old_name: str | None = None, max_chars=10):
    report = build_report(Path("<buffer>"), bytes(buf))
    payload_offset = 0
    header, payload = split_cltp(bytes(buf))
    if header is not None:
        payload_offset = len(header)
    count = 0
    new_raw = encode_utf16_fixed(new_name, max_chars=max_chars)

    for blob in report["ltd_like_blobs"]:
        name_off = payload_offset + blob["name_offset_guess"]
        current = decode_utf16_name(buf, name_off, max_chars)
        if old_name is None or current == old_name or current in ["no name", ""]:
            if name_off + max_chars * 2 <= len(buf):
                buf[name_off:name_off + max_chars * 2] = new_raw
                count += 1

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


def get_primary_visible_mii_name(payload: bytes):
    strs = cstrs(payload)
    # In your sample:
    # +0x20 uuid, +0x45 display name, +0x85 repeated name
    non_uuid = [
        s for s in strs
        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", s["text"])
    ]
    for s in non_uuid:
        if 3 <= s["length"] <= 32:
            return s["text"]
    return None


def replace_visible_name_fields(payload: bytearray, old_name: str, new_name: str, allow_truncate=False):
    """
    Patch visible CLTP strings, not the embedded core.
    """
    count = 0
    count += replace_c_string_fixed(payload, old_name.encode(), new_name.encode(), allow_truncate)
    return count


def transplant_ltd_core_into_cltp(template_cltp: bytes, ltd_data: bytes, *, name_override=None, allow_truncate=False, keep_template_uuid=False):
    header, payload = split_cltp(template_cltp)
    if header is None:
        raise SystemExit("Template must be a CLTP SUPPLY file.")

    payload_buf = bytearray(payload)
    template_report = build_report(Path("<template>"), template_cltp)
    if not template_report["ltd_like_blobs"]:
        raise SystemExit("Could not find embedded LTD/Mii-core-like blob in CLTP template.")

    src_core, src_candidates = detect_ltd_core(ltd_data)
    src_off = src_core["core_offset"]
    src_size = src_core["core_size"]
    src_blob = bytearray(ltd_data[src_off:src_off + src_size])
    src_name = src_core["name"] or name_override or "Mii"
    new_name = name_override or src_name

    # Ensure source core itself has the chosen UTF-16 name.
    src_name_rel = src_core["name_offset"] - src_off
    if 0 <= src_name_rel <= len(src_blob) - 20:
        src_blob[src_name_rel:src_name_rel + 20] = encode_utf16_fixed(new_name, 10)

    dst_blob = template_report["ltd_like_blobs"][0]
    dst_core_off = dst_blob["core_offset_guess"]

    # Copy as much source core as fits into the template core area.
    # In the sample, the embedded core is at payload + 0xa4 and is large enough.
    copy_len = min(len(src_blob), len(payload_buf) - dst_core_off)
    if copy_len <= 0:
        raise SystemExit("Invalid destination core offset.")
    payload_buf[dst_core_off:dst_core_off + copy_len] = src_blob[:copy_len]

    # If template starts one byte earlier/different marker, make sure the marker
    # aligns as expected. This intentionally copies raw source core, preserving
    # gender/personality/voice/stats/etc.

    old_visible = get_primary_visible_mii_name(payload) or dst_blob.get("name_guess") or "Blue Pikman"

    visible_count = 0
    if old_visible:
        visible_count = replace_visible_name_fields(payload_buf, old_visible, new_name, allow_truncate)

    # Also patch all known old name strings from template report that equal old_visible.
    # If the source name is longer than old, allow truncation only when requested.
    utf16_count = 0
    # Name in copied LTD core already patched. Patch any leftover "no name" slots too.
    temp_full = bytearray(make_cltp_header(len(payload_buf), header) + payload_buf)
    utf16_count = patch_utf16_names(temp_full, new_name, old_name="no name", max_chars=10)
    # pull payload back after temp full patch
    new_header, new_payload = split_cltp(bytes(temp_full))
    if new_payload:
        payload_buf = bytearray(new_payload)

    # Optional: keep old template UUID. Normally we preserve template envelope UUID.
    # The embedded LTD core may have its own internal ID copied from LTD.
    # Do not alter UUID unless user asks in future.

    out_header = make_cltp_header(len(payload_buf), header)
    result = out_header + bytes(payload_buf)

    meta = {
        "source_ltd_core": src_core,
        "source_ltd_candidates": src_candidates,
        "source_name": src_name,
        "new_name": new_name,
        "template_visible_name": old_visible,
        "destination_core_offset_in_payload": dst_core_off,
        "copied_core_bytes": copy_len,
        "visible_name_replacements": visible_count,
        "utf16_extra_replacements": utf16_count,
        "new_cltp_len": len(result),
        "new_payload_len": len(payload_buf),
        "new_header": out_header.decode("ascii", "replace"),
    }
    return result, meta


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
    for idx, blob in enumerate(report["ltd_like_blobs"]):
        off = blob["core_offset_guess"]
        raw = payload[off:off + 436]
        if raw:
            (outdir / f"ltd_like_{idx:02d}_payload_off_{off:04x}.bin").write_bytes(raw)
    print("[out]", outdir)


def cmd_import_ltd(args):
    template = Path(args.template_cltp).read_bytes()
    ltd = Path(args.ltd).read_bytes()
    result, meta = transplant_ltd_core_into_cltp(
        template,
        ltd,
        name_override=args.name,
        allow_truncate=args.allow_truncate,
        keep_template_uuid=args.keep_template_uuid,
    )
    Path(args.out).write_bytes(result)
    meta_path = Path(args.out).with_suffix(Path(args.out).suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    print(json.dumps(meta, indent=2, default=str))
    print("[out]", args.out)
    print("[meta]", meta_path)


def cmd_patch_mii(args):
    data = bytearray(Path(args.input).read_bytes())
    old = args.old_name.encode("utf-8") if args.old_name else None
    new = args.name.encode("utf-8")
    changes = {}
    if old:
        changes["ascii_name_replacements"] = replace_c_string_fixed(data, old, new, allow_truncate=args.allow_truncate)
    else:
        report = build_report(Path(args.input), bytes(data))
        candidates = [
            s["text"] for s in report["ascii_strings"]
            if 3 <= len(s["text"]) <= 32 and not re.fullmatch(r"[0-9a-fA-F-]{20,}", s["text"])
        ]
        target = candidates[1] if len(candidates) > 1 else candidates[0] if candidates else None
        if not target:
            raise SystemExit("Could not auto-detect old name. Pass --old-name.")
        changes["auto_old_name"] = target
        changes["ascii_name_replacements"] = replace_c_string_fixed(data, target.encode(), new, allow_truncate=args.allow_truncate)
    changes["utf16_mii_name_replacements"] = patch_utf16_names(data, args.name, old_name=args.old_ltd_name, max_chars=args.max_mii_chars)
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
        c = replace_c_string_fixed(data, old.encode(), new.encode(), allow_truncate=args.allow_truncate)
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
    old = decode_utf16_name(data, args.name_offset, args.max_mii_chars)
    data[args.name_offset:args.name_offset + args.max_mii_chars * 2] = encode_utf16_fixed(args.name, args.max_mii_chars)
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

    p = sub.add_parser("import-ltd")
    p.add_argument("template_cltp", help="known-good CLTP SUPPLY template, e.g. replay_extract/cltp_supply_00.bin")
    p.add_argument("ltd", help="source .ltd file to copy Mii core from")
    p.add_argument("--name", default=None, help="override Mii visible/internal name")
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--keep-template-uuid", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_import_ltd)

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
