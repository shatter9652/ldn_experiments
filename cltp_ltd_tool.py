#!/usr/bin/env python3
"""
cltp_ltd_tool.py

Exporter / injector for Tomodachi CLTP SUPPLY payloads and .ltd Mii files.

What we know from your Blue Pikmin capture + Davey.ltd:
  - CLTP stream:
      b"CLTP SUPPLY 0x<size>\\0" + payload
  - Inside the SUPPLY payload, the Mii/LTD record appears as:
      98 00 00 00 + 428 bytes
    total embedded record size = 432 bytes.
  - .ltd file format, as observed from Davey.ltd:
      03 00 00 00 + embedded_432_byte_record
    total .ltd size = 436 bytes.
  - The UTF-16LE display name inside the embedded record appears at:
      embedded_record + 0x14
    Example: Blue payload record at supply offset 0xA4:
      supply[0xA4:0xA4+432]
      ltd = b"\\x03\\0\\0\\0" + that record

Commands:

  # Export .ltd candidates from a SUPPLY payload:
  python3 cltp_ltd_tool.py extract supply_00_payload.bin --out extracted_ltd

  # Export from a full CLTP stream file:
  python3 cltp_ltd_tool.py extract stream.bin --out extracted_ltd

  # Show candidate offsets/names:
  python3 cltp_ltd_tool.py list supply_00_payload.bin

  # Inject/replace the first LTD candidate in a SUPPLY payload:
  python3 cltp_ltd_tool.py inject supply_00_payload.bin Davey.ltd --out modified_supply_payload.bin

  # Build a full CLTP stream from a payload:
  python3 cltp_ltd_tool.py pack modified_supply_payload.bin --out modified_cltp_stream.bin

  # Full one-shot: replace Mii, then pack CLTP SUPPLY:
  python3 cltp_ltd_tool.py repack supply_00_payload.bin Davey.ltd --out modified_cltp_stream.bin

This does not yet guarantee the receiving game accepts the modified Mii; it creates
the correct observed CLTP container shape for testing.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import struct
import json


LTD_PREFIX = b"\x03\x00\x00\x00"
EMBEDDED_RECORD_LEN = 432
LTD_LEN = 436
RECORD_LEN_FIELD = b"\x98\x00\x00\x00"


def read_file(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def write_file(path: str | Path, data: bytes) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def sanitize_name(name: str) -> str:
    name = name.strip() or "unnamed"
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:64]


def strip_cltp_header(data: bytes) -> tuple[bytes | None, bytes]:
    if data.startswith(b"CLTP SUPPLY "):
        nul = data.find(b"\x00")
        if nul != -1:
            return data[:nul].decode("ascii", "replace"), data[nul + 1:]
    return None, data


def pack_cltp_supply(payload: bytes) -> bytes:
    return f"CLTP SUPPLY 0x{len(payload):x}".encode("ascii") + b"\x00" + payload


def utf16le_at(data: bytes, off: int, max_bytes: int = 64) -> str:
    out = []
    end = min(len(data) - 1, off + max_bytes)
    i = off
    while i < end:
        c = data[i] | (data[i + 1] << 8)
        if c == 0:
            break
        if 0x20 <= c <= 0xD7FF:
            out.append(chr(c))
        else:
            break
        i += 2
    return "".join(out)


def ascii_at(data: bytes, off: int, max_bytes: int = 64) -> str:
    out = []
    for b in data[off:off + max_bytes]:
        if b == 0:
            break
        if 32 <= b <= 126:
            out.append(chr(b))
        else:
            break
    return "".join(out)


def candidate_score(payload: bytes, off: int) -> tuple[int, dict]:
    """
    Candidate starts at 98 00 00 00 and is 432 bytes long.
    We score it by checking expected name strings and non-empty structure.
    """
    if off < 0 or off + EMBEDDED_RECORD_LEN > len(payload):
        return 0, {}
    rec = payload[off:off + EMBEDDED_RECORD_LEN]
    if rec[:4] != RECORD_LEN_FIELD:
        return 0, {}

    name_utf16 = utf16le_at(rec, 0x14)
    name_ascii_before = ascii_at(payload, max(0, off - 0x40))

    score = 1
    reasons = ["len_field_0x98"]

    if name_utf16:
        score += 5
        reasons.append("utf16_name_at_record_0x14")

    # Many observed records have nonzero binary data after the name.
    if any(rec[0x40:0x120]):
        score += 2
        reasons.append("nonzero_body")

    # If there are nearby human strings, likely this is the primary Mii.
    if name_ascii_before:
        score += 1
        reasons.append("nearby_ascii_context")

    return score, {
        "offset": off,
        "offset_hex": f"0x{off:x}",
        "score": score,
        "name_utf16_at_0x14": name_utf16,
        "nearby_ascii_before": name_ascii_before,
        "reasons": reasons,
        "record_head_hex": rec[:64].hex(),
    }


def find_ltd_candidates(blob: bytes, min_score: int = 4) -> list[dict]:
    header, payload = strip_cltp_header(blob)
    candidates = []
    pos = 0
    while True:
        off = payload.find(RECORD_LEN_FIELD, pos)
        if off == -1:
            break
        score, info = candidate_score(payload, off)
        if score >= min_score:
            info["payload_offset"] = off
            info["payload_offset_hex"] = f"0x{off:x}"
            if header:
                info["input_had_cltp_header"] = header
            candidates.append(info)
        pos = off + 1
    return candidates


def extract_ltds(input_path: Path, out_dir: Path, min_score: int = 4) -> list[dict]:
    blob = input_path.read_bytes()
    header, payload = strip_cltp_header(blob)
    candidates = find_ltd_candidates(blob, min_score=min_score)
    out_dir.mkdir(parents=True, exist_ok=True)

    results = []
    for idx, cand in enumerate(candidates):
        off = cand["payload_offset"]
        rec = payload[off:off + EMBEDDED_RECORD_LEN]
        ltd = LTD_PREFIX + rec
        name = cand.get("name_utf16_at_0x14") or cand.get("nearby_ascii_before") or f"candidate_{idx}"
        out_name = f"{idx:02d}_{sanitize_name(name)}_off_{off:04x}.ltd"
        out_path = out_dir / out_name
        out_path.write_bytes(ltd)

        meta = {
            **cand,
            "index": idx,
            "ltd_file": str(out_path),
            "ltd_size": len(ltd),
            "source": str(input_path),
        }
        results.append(meta)

    (out_dir / "manifest.json").write_text(json.dumps(results, indent=2))
    return results


def load_ltd(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) != LTD_LEN:
        raise SystemExit(f"{path} is {len(data)} bytes, expected {LTD_LEN}")
    if data[:4] != LTD_PREFIX:
        raise SystemExit(f"{path} does not start with LTD prefix 03 00 00 00")
    if data[4:8] != RECORD_LEN_FIELD:
        raise SystemExit(f"{path} does not contain embedded length field 98 00 00 00 at offset 4")
    return data


def inject_ltd(base_path: Path, ltd_path: Path, out_path: Path, offset: int | None = None, min_score: int = 4) -> dict:
    blob = base_path.read_bytes()
    header, payload = strip_cltp_header(blob)
    ltd = load_ltd(ltd_path)
    embedded = ltd[4:]

    candidates = find_ltd_candidates(blob, min_score=min_score)
    if offset is None:
        if not candidates:
            raise SystemExit("No LTD candidate found; pass --offset manually")
        offset = candidates[0]["payload_offset"]

    if offset < 0 or offset + EMBEDDED_RECORD_LEN > len(payload):
        raise SystemExit("Offset outside payload")

    new_payload = payload[:offset] + embedded + payload[offset + EMBEDDED_RECORD_LEN:]
    # Preserve input type: if input was full CLTP stream, output full CLTP stream.
    new_blob = pack_cltp_supply(new_payload) if header else new_payload
    write_file(out_path, new_blob)

    result = {
        "base": str(base_path),
        "ltd": str(ltd_path),
        "out": str(out_path),
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "input_was_cltp_stream": bool(header),
        "payload_len": len(new_payload),
        "output_len": len(new_blob),
    }
    return result


def cmd_list(args):
    blob = read_file(args.input)
    cands = find_ltd_candidates(blob, min_score=args.min_score)
    print(json.dumps(cands, indent=2))


def cmd_extract(args):
    results = extract_ltds(Path(args.input), Path(args.out), min_score=args.min_score)
    print(json.dumps(results, indent=2))


def cmd_inject(args):
    result = inject_ltd(
        Path(args.base),
        Path(args.ltd),
        Path(args.out),
        offset=int(args.offset, 0) if args.offset else None,
        min_score=args.min_score,
    )
    print(json.dumps(result, indent=2))


def cmd_pack(args):
    blob = read_file(args.payload)
    header, payload = strip_cltp_header(blob)
    out = pack_cltp_supply(payload)
    write_file(args.out, out)
    print(json.dumps({
        "payload": args.payload,
        "out": args.out,
        "payload_len": len(payload),
        "stream_len": len(out),
        "header": f"CLTP SUPPLY 0x{len(payload):x}",
    }, indent=2))


def cmd_repack(args):
    # Always output full CLTP SUPPLY stream.
    tmp_out = Path(args.out)
    blob = Path(args.base).read_bytes()
    header, payload = strip_cltp_header(blob)

    ltd = load_ltd(Path(args.ltd))
    embedded = ltd[4:]

    candidates = find_ltd_candidates(blob, min_score=args.min_score)
    if args.offset:
        off = int(args.offset, 0)
    else:
        if not candidates:
            raise SystemExit("No LTD candidate found; pass --offset manually")
        off = candidates[0]["payload_offset"]

    new_payload = payload[:off] + embedded + payload[off + EMBEDDED_RECORD_LEN:]
    new_stream = pack_cltp_supply(new_payload)
    write_file(tmp_out, new_stream)

    print(json.dumps({
        "base": args.base,
        "ltd": args.ltd,
        "out": args.out,
        "offset": off,
        "offset_hex": f"0x{off:x}",
        "payload_len": len(new_payload),
        "stream_len": len(new_stream),
        "header": f"CLTP SUPPLY 0x{len(new_payload):x}",
    }, indent=2))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("list")
    p.add_argument("input")
    p.add_argument("--min-score", type=int, default=4)
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("extract")
    p.add_argument("input")
    p.add_argument("--out", default="extracted_ltd")
    p.add_argument("--min-score", type=int, default=4)
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("inject")
    p.add_argument("base")
    p.add_argument("ltd")
    p.add_argument("--out", required=True)
    p.add_argument("--offset", default=None)
    p.add_argument("--min-score", type=int, default=4)
    p.set_defaults(func=cmd_inject)

    p = sub.add_parser("pack")
    p.add_argument("payload")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_pack)

    p = sub.add_parser("repack")
    p.add_argument("base")
    p.add_argument("ltd")
    p.add_argument("--out", required=True)
    p.add_argument("--offset", default=None)
    p.add_argument("--min-score", type=int, default=4)
    p.set_defaults(func=cmd_repack)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
