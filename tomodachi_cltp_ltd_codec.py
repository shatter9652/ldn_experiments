#!/usr/bin/env python3
"""
tomodachi_cltp_ltd_codec.py

Round-trip converter for:
  Tomodachi CLTP SUPPLY payloads/streams  <->  save-editor .ltd Mii files

Built from the ltd-save-editor repo's real ShareMii Mii codec:

  .ltd Mii v3 layout:
    0x000  4    header: version, hasCanvas, hasUgcTex, 0
    0x004  156  miiBlock
    0x0A0  72   personality
    0x0E8  64   UTF-16LE name
    0x128  128  UTF-16LE pronunciation
    0x1A8  4    sexuality
    0x1AC  4    marker A3 A3 A3 A3
    ...         canvasTex
    ...    4    marker A4 A4 A4 A4
    ...         ugcTex

Observed CLTP SUPPLY payload layout:
  - full stream: b"CLTP SUPPLY 0x<size>\\0" + payload
  - payload contains a Mii block starting with 98 00 00 00
  - captured Mii block size that maps to .ltd miiBlock is 156 bytes
  - visible names are ASCII strings before the Mii block, e.g. "Blue Pikman"

This tool intentionally preserves unknown CLTP records. For LTD -> CLTP, it only
patches the 156-byte miiBlock and same-or-shorter ASCII name fields. If your new
name is longer than the original CLTP template name, use --truncate-name or use
a CLTP template captured from a Mii with a long enough name.

Commands:

  # Inspect CLTP payload/stream and find Mii block/name slots
  python3 tomodachi_cltp_ltd_codec.py inspect supply_00_payload.bin

  # Export captured Blue Pikman/Pikmin CLTP payload as valid .ltd
  python3 tomodachi_cltp_ltd_codec.py export-ltd supply_00_payload.bin \
    --out BluePikman.ltd

  # Export while using a template .ltd for personality/facepaint fallback
  python3 tomodachi_cltp_ltd_codec.py export-ltd supply_00_payload.bin \
    --template Davey.ltd \
    --out BluePikman.ltd

  # Convert .ltd into an edited CLTP SUPPLY stream using a captured CLTP template
  python3 tomodachi_cltp_ltd_codec.py ltd-to-cltp Davey.ltd supply_00_payload.bin \
    --out Davey_cltp_stream.bin

  # If the .ltd name is longer than the template name, truncate for testing
  python3 tomodachi_cltp_ltd_codec.py ltd-to-cltp SomeLongName.ltd supply_00_payload.bin \
    --truncate-name \
    --out test_cltp_stream.bin

  # Extract all candidates from a decoded CLTP folder
  python3 tomodachi_cltp_ltd_codec.py batch-export /path/to/qos_decoded \
    --out exported_ltd

Then send with the previous sender:
  sudo python3 tomodachi_cltp_ldn_sender.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 --host-ip 169.254.93.1 \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


MII_BLOCK_LEN = 156
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4

MARK_CANVAS = b"\xA3\xA3\xA3\xA3"
MARK_UGC = b"\xA4\xA4\xA4\xA4"

LTD_HEADER_LEN = 4
LTD_FIXED_MIN = LTD_HEADER_LEN + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN + 4 + 4

MII_BLOCK_MARKER = b"\x98\x00\x00\x00"


def read(path: str | Path) -> bytes:
    return Path(path).read_bytes()


def write(path: str | Path, data: bytes) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(data)


def sanitize_name(name: str) -> str:
    name = (name or "Mii").strip() or "Mii"
    return re.sub(r"[^A-Za-z0-9_. -]+", "_", name)[:80]


def strip_cltp_header(data: bytes) -> tuple[str | None, bytes]:
    if data.startswith(b"CLTP SUPPLY "):
        nul = data.find(b"\x00")
        if nul >= 0:
            return data[:nul].decode("ascii", "replace"), data[nul + 1:]
    return None, data


def pack_cltp_supply(payload: bytes) -> bytes:
    return f"CLTP SUPPLY 0x{len(payload):x}".encode("ascii") + b"\x00" + payload


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    encoded = text.encode("utf-16le")[: max(0, byte_len - 2)]
    encoded += b"\x00\x00"
    return encoded[:byte_len].ljust(byte_len, b"\x00")


def decode_utf16_fixed(buf: bytes) -> str:
    try:
        s = buf.decode("utf-16le", "ignore")
    except Exception:
        return ""
    return s.split("\x00", 1)[0]


def ascii_strings(buf: bytes, min_len: int = 3) -> list[dict[str, Any]]:
    out = []
    i = 0
    while i < len(buf):
        if 32 <= buf[i] <= 126:
            j = i
            while j < len(buf) and 32 <= buf[j] <= 126:
                j += 1
            if j - i >= min_len:
                out.append({"offset": i, "text": buf[i:j].decode("ascii", "replace")})
            i = j
        else:
            i += 1
    return out


def decode_ltd_mii(data: bytes) -> dict[str, Any]:
    if len(data) < LTD_FIXED_MIN:
        raise ValueError(f"invalid_ltd_file: too short ({len(data)} bytes)")

    version = data[0]
    if version < 1 or version > 3:
        raise ValueError(f"unsupported_ltd_version: {version}")

    # This tool expects v3 files for writing; it can still read many v1/v2-like
    # files if markers line up, but does not implement the repo's upgradeToV3.
    has_canvas = data[1] != 0
    has_ugc = data[2] != 0

    p = 4
    mii_block = data[p:p + MII_BLOCK_LEN]
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name_bytes = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce_bytes = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]
    p += SEXUALITY_LEN

    canvas_start = data.find(MARK_CANVAS, p)
    if canvas_start < 0:
        raise ValueError("ltd_missing_marker: canvas")
    ugc_start = data.find(MARK_UGC, canvas_start + 4)
    if ugc_start < 0:
        raise ValueError("ltd_missing_marker: ugc")

    return {
        "version": version,
        "has_canvas": has_canvas,
        "has_ugc": has_ugc,
        "mii_block": mii_block,
        "personality": personality,
        "name_bytes": name_bytes,
        "pronounce_bytes": pronounce_bytes,
        "sexuality": sexuality,
        "canvas_tex": data[canvas_start + 4:ugc_start],
        "ugc_tex": data[ugc_start + 4:],
        "name": decode_utf16_fixed(name_bytes),
        "pronounce": decode_utf16_fixed(pronounce_bytes),
        "canvas_start": canvas_start,
        "ugc_start": ugc_start,
        "size": len(data),
    }


def encode_ltd_mii(
    *,
    mii_block: bytes,
    personality: bytes | None = None,
    name: str = "",
    pronounce: str | None = None,
    sexuality: bytes | None = None,
    canvas_tex: bytes = b"",
    ugc_tex: bytes = b"",
    has_canvas: bool | None = None,
    has_ugc: bool | None = None,
) -> bytes:
    if len(mii_block) != MII_BLOCK_LEN:
        raise ValueError(f"miiBlock must be {MII_BLOCK_LEN} bytes")

    if personality is None:
        personality = b"\x00" * PERSONALITY_LEN
    if len(personality) != PERSONALITY_LEN:
        raise ValueError(f"personality must be {PERSONALITY_LEN} bytes")

    if sexuality is None:
        sexuality = b"\x00" * SEXUALITY_LEN
    if len(sexuality) != SEXUALITY_LEN:
        raise ValueError(f"sexuality must be {SEXUALITY_LEN} bytes")

    if pronounce is None:
        pronounce = name

    if has_canvas is None:
        has_canvas = len(canvas_tex) > 0
    if has_ugc is None:
        has_ugc = len(ugc_tex) > 0

    header = bytes([3, 1 if has_canvas else 0, 1 if has_ugc else 0, 0])
    return b"".join([
        header,
        mii_block,
        personality,
        encode_utf16_fixed(name, NAME_LEN),
        encode_utf16_fixed(pronounce, PRONOUNCE_LEN),
        sexuality,
        MARK_CANVAS,
        canvas_tex,
        MARK_UGC,
        ugc_tex,
    ])


def choose_name_from_prefix(prefix: bytes) -> str:
    strings = ascii_strings(prefix)
    texts = [s["text"] for s in strings]

    # Prefer strings that are not GUIDs/items.
    reject = {
        "Donut", "Top Dog", "Pikman", "Pikmin",
        "lettered tee", "rocker jeans", "ankle socks",
    }

    for text in texts:
        if len(text) == 36 and text.count("-") == 4:
            continue
        if text in reject:
            continue
        if 1 <= len(text) <= 32:
            return text

    return texts[-1] if texts else "Mii"


def find_cltp_mii_candidates(blob: bytes) -> list[dict[str, Any]]:
    header, payload = strip_cltp_header(blob)
    candidates = []
    pos = 0

    while True:
        off = payload.find(MII_BLOCK_MARKER, pos)
        if off < 0:
            break

        if off + MII_BLOCK_LEN <= len(payload):
            prefix = payload[max(0, off - 0xA8):off]
            name = choose_name_from_prefix(prefix)
            c = {
                "payload_offset": off,
                "payload_offset_hex": f"0x{off:x}",
                "name_guess": name,
                "prefix_ascii_strings": ascii_strings(prefix),
                "mii_block_head_hex": payload[off:off + 64].hex(),
                "input_was_cltp_stream": header is not None,
                "cltp_header": header,
            }
            candidates.append(c)

        pos = off + 1

    return candidates


def extract_mii_block_from_cltp(blob: bytes, offset: int | None = None) -> tuple[bytes, dict[str, Any], bytes, str | None]:
    header, payload = strip_cltp_header(blob)
    candidates = find_cltp_mii_candidates(blob)

    if offset is None:
        if not candidates:
            raise ValueError("No CLTP Mii candidate found")
        cand = candidates[0]
        offset = cand["payload_offset"]
    else:
        cand = {
            "payload_offset": offset,
            "payload_offset_hex": f"0x{offset:x}",
            "name_guess": choose_name_from_prefix(payload[max(0, offset - 0xA8):offset]),
            "prefix_ascii_strings": ascii_strings(payload[max(0, offset - 0xA8):offset]),
        }

    if offset < 0 or offset + MII_BLOCK_LEN > len(payload):
        raise ValueError("Mii block offset out of range")

    return payload[offset:offset + MII_BLOCK_LEN], cand, payload, header


def load_template_ltd(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    return decode_ltd_mii(read(path))


def export_ltd(input_path: Path, out_path: Path, *, template_path: str | None, name: str | None, offset: int | None) -> dict[str, Any]:
    blob = input_path.read_bytes()
    mii_block, cand, payload, header = extract_mii_block_from_cltp(blob, offset)

    template = load_template_ltd(template_path)
    final_name = name or cand.get("name_guess") or "Mii"

    personality = template["personality"] if template else None
    sexuality = template["sexuality"] if template else None
    canvas_tex = template["canvas_tex"] if template else b""
    ugc_tex = template["ugc_tex"] if template else b""

    ltd = encode_ltd_mii(
        mii_block=mii_block,
        personality=personality,
        name=final_name,
        pronounce=final_name,
        sexuality=sexuality,
        canvas_tex=canvas_tex,
        ugc_tex=ugc_tex,
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(ltd)

    # Validate our own file using the same parser.
    parsed = decode_ltd_mii(ltd)

    return {
        "input": str(input_path),
        "out": str(out_path),
        "name": final_name,
        "offset": cand["payload_offset"],
        "offset_hex": cand["payload_offset_hex"],
        "ltd_size": len(ltd),
        "canvas_size": len(canvas_tex),
        "ugc_size": len(ugc_tex),
        "template": template_path,
        "validated_name": parsed["name"],
        "candidate": cand,
    }


def patch_ascii_name_slots(payload: bytes, old_name: str, new_name: str, *, mii_offset: int, truncate: bool) -> tuple[bytes, list[dict[str, Any]]]:
    """
    Patch null-terminated ASCII name occurrences before the Mii block.
    We only patch in-place to avoid corrupting unknown CLTP length/offset tables.
    """
    if not old_name:
        return payload, []

    before = bytearray(payload[:mii_offset])
    after = payload[mii_offset:]

    old = old_name.encode("ascii", "replace")
    new = new_name.encode("ascii", "replace")

    patches = []
    pos = 0
    while True:
        idx = before.find(old + b"\x00", pos)
        if idx < 0:
            break

        if len(new) > len(old):
            if not truncate:
                raise ValueError(
                    f"New name '{new_name}' is longer than template name '{old_name}'. "
                    f"Use --truncate-name or capture a CLTP template with a longer name."
                )
            new2 = new[:len(old)]
        else:
            new2 = new

        replacement = new2 + b"\x00" + (b"\x00" * (len(old) - len(new2)))
        before[idx:idx + len(old) + 1] = replacement
        patches.append({
            "offset": idx,
            "offset_hex": f"0x{idx:x}",
            "old": old_name,
            "new": new2.decode("ascii", "replace"),
            "slot_size": len(old),
            "truncated": len(new) > len(old),
        })
        pos = idx + 1

    return bytes(before) + after, patches


def ltd_to_cltp(ltd_path: Path, template_path: Path, out_path: Path, *, offset: int | None, name: str | None, truncate_name: bool, payload_only: bool) -> dict[str, Any]:
    ltd = decode_ltd_mii(ltd_path.read_bytes())
    template_blob = template_path.read_bytes()
    header, payload = strip_cltp_header(template_blob)

    _old_block, cand, payload, _header = extract_mii_block_from_cltp(template_blob, offset)
    mii_offset = cand["payload_offset"]

    old_name = cand.get("name_guess") or ""
    new_name = name or ltd["name"] or "Mii"

    patched_payload = payload[:mii_offset] + ltd["mii_block"] + payload[mii_offset + MII_BLOCK_LEN:]
    patched_payload, name_patches = patch_ascii_name_slots(
        patched_payload,
        old_name,
        new_name,
        mii_offset=mii_offset,
        truncate=truncate_name,
    )

    output = patched_payload if payload_only else pack_cltp_supply(patched_payload)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(output)

    return {
        "ltd": str(ltd_path),
        "template": str(template_path),
        "out": str(out_path),
        "output_is_payload_only": payload_only,
        "mii_offset": mii_offset,
        "mii_offset_hex": f"0x{mii_offset:x}",
        "old_template_name": old_name,
        "new_name": new_name,
        "name_patches": name_patches,
        "payload_len": len(patched_payload),
        "output_len": len(output),
    }


def cmd_inspect(args):
    blob = read(args.input)
    header, payload = strip_cltp_header(blob)
    report = {
        "input": args.input,
        "is_cltp_stream": header is not None,
        "cltp_header": header,
        "payload_len": len(payload),
        "candidates": find_cltp_mii_candidates(blob),
    }
    print(json.dumps(report, indent=2))


def cmd_decode_ltd(args):
    ltd = decode_ltd_mii(read(args.input))
    report = {
        "input": args.input,
        "version": ltd["version"],
        "has_canvas": ltd["has_canvas"],
        "has_ugc": ltd["has_ugc"],
        "name": ltd["name"],
        "pronounce": ltd["pronounce"],
        "size": ltd["size"],
        "canvas_size": len(ltd["canvas_tex"]),
        "ugc_size": len(ltd["ugc_tex"]),
        "mii_block_head_hex": ltd["mii_block"][:64].hex(),
    }
    print(json.dumps(report, indent=2))


def cmd_export_ltd(args):
    result = export_ltd(
        Path(args.input),
        Path(args.out),
        template_path=args.template,
        name=args.name,
        offset=int(args.offset, 0) if args.offset else None,
    )
    print(json.dumps(result, indent=2))


def cmd_batch_export(args):
    root = Path(args.input)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results = []

    files = list(root.rglob("*payload*.bin")) + list(root.rglob("*SUPPLY*.bin"))
    # Also support stream bins from our CLTP extraction.
    files += [p for p in root.rglob("*.bin") if p.name.startswith("supply_") and p not in files]

    seen = set()
    idx = 0
    for f in files:
        if f in seen:
            continue
        seen.add(f)
        try:
            cands = find_cltp_mii_candidates(f.read_bytes())
            if not cands:
                continue
            for ci, c in enumerate(cands):
                name = args.name or c.get("name_guess") or f"candidate_{idx}"
                out_file = out / f"{idx:02d}_{sanitize_name(name)}_{f.stem}_cand{ci}.ltd"
                res = export_ltd(f, out_file, template_path=args.template, name=name, offset=c["payload_offset"])
                results.append(res)
                idx += 1
        except Exception as e:
            results.append({"input": str(f), "error": repr(e)})

    (out / "manifest.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))


def cmd_ltd_to_cltp(args):
    result = ltd_to_cltp(
        Path(args.ltd),
        Path(args.template),
        Path(args.out),
        offset=int(args.offset, 0) if args.offset else None,
        name=args.name,
        truncate_name=args.truncate_name,
        payload_only=args.payload_only,
    )
    print(json.dumps(result, indent=2))


def cmd_pack(args):
    blob = read(args.input)
    _h, payload = strip_cltp_header(blob)
    out = pack_cltp_supply(payload)
    write(args.out, out)
    print(json.dumps({
        "input": args.input,
        "out": args.out,
        "payload_len": len(payload),
        "header": f"CLTP SUPPLY 0x{len(payload):x}",
    }, indent=2))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect")
    p.add_argument("input")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("decode-ltd")
    p.add_argument("input")
    p.set_defaults(func=cmd_decode_ltd)

    p = sub.add_parser("export-ltd")
    p.add_argument("input", help="CLTP payload or full CLTP stream")
    p.add_argument("--out", required=True)
    p.add_argument("--template", default=None, help="optional .ltd template for personality/facepaint")
    p.add_argument("--name", default=None)
    p.add_argument("--offset", default=None)
    p.set_defaults(func=cmd_export_ltd)

    p = sub.add_parser("batch-export")
    p.add_argument("input", help="folder containing decoded CLTP/payload bins")
    p.add_argument("--out", default="exported_ltd")
    p.add_argument("--template", default=None)
    p.add_argument("--name", default=None)
    p.set_defaults(func=cmd_batch_export)

    p = sub.add_parser("ltd-to-cltp")
    p.add_argument("ltd")
    p.add_argument("template", help="captured CLTP payload/stream to use as container template")
    p.add_argument("--out", required=True)
    p.add_argument("--offset", default=None)
    p.add_argument("--name", default=None)
    p.add_argument("--truncate-name", action="store_true")
    p.add_argument("--payload-only", action="store_true")
    p.set_defaults(func=cmd_ltd_to_cltp)

    p = sub.add_parser("pack")
    p.add_argument("input", help="payload or already-stream file")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_pack)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
