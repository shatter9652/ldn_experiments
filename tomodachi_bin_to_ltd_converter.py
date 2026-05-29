#!/usr/bin/env python3
"""
tomodachi_bin_to_ltd_converter.py

Extract LTD-like files from Tomodachi CLTP transfer .bin files.

Supports:
  - Mii CLTP -> .ltd, by building a v3-ish LTD wrapper from the embedded 156-byte Mii block.
    This preserves the raw Mii block and fills the LTD-specific personality/name areas
    from whatever can be detected. Some extra fields may need later mapping.
  - UGC CLTP with full A2/A3/A4/A5 UGC container -> .ltdc/.ltdg/.ltdf/.ltdi/.ltde/.ltdo/.ltdl
  - simple goods/pet/media CLTP without full UGC markers -> experimental .ltdg stub

Commands:
  inspect file.bin
  extract file.bin --out outdir
  batch folder --out outdir

Examples:
  python3 tomodachi_bin_to_ltd_converter.py inspect received.bin
  python3 tomodachi_bin_to_ltd_converter.py extract received.bin --out extracted_ltd
  python3 tomodachi_bin_to_ltd_converter.py batch tomodachi_sorted_v7 --out extracted_ltd
"""

from __future__ import annotations

import argparse
import json
import re
import struct
from pathlib import Path

MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4

MARK_NAME = b"\xa2\xa2\xa2\xa2"
MARK_CANVAS = b"\xa3\xa3\xa3\xa3"
MARK_UGC = b"\xa4\xa4\xa4\xa4"
MARK_THUMB = b"\xa5\xa5\xa5\xa5"

UGC_KINDS = ["Food", "Cloth", "Goods", "Interior", "Exterior", "MapObject", "MapFloor"]
EXTENSIONS = {
    "Food": ".ltdf",
    "Cloth": ".ltdc",
    "Goods": ".ltdg",
    "Interior": ".ltdi",
    "Exterior": ".ltde",
    "MapObject": ".ltdo",
    "MapFloor": ".ltdl",
}
GOODS_TYPE = ["Invalid", "Book", "CD", "DVD", "Game", "Pet", "Other"]


def safe(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]+", "_", s).strip(" .")
    return s or "extracted"


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        return None, data
    nul = data.find(b"\0")
    if nul < 0:
        raise ValueError("CLTP header missing NUL")
    return data[:nul + 1], data[nul + 1:]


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
    raw = text.encode("utf-16le", "replace")
    if len(raw) > byte_len:
        raw = raw[:byte_len]
        if len(raw) & 1:
            raw = raw[:-1]
    return raw + b"\0" * (byte_len - len(raw))


def ascii_strings(data: bytes, min_len=3):
    out = []
    i = 0
    while i < len(data):
        if 32 <= data[i] <= 126:
            j = i
            while j < len(data) and 32 <= data[j] <= 126:
                j += 1
            if j - i >= min_len:
                out.append({"offset": i, "length": j - i, "text": data[i:j].decode("ascii", "replace")})
            i = j
        else:
            i += 1
    return out


def human_strings(payload: bytes):
    uuid_rx = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    out = []
    for s in ascii_strings(payload):
        t = s["text"]
        if uuid_rx.match(t):
            continue
        if len(t) > 80:
            continue
        if sum(ch.isalpha() for ch in t) == 0 and not any(ch.isdigit() for ch in t):
            continue
        out.append(s)
        if len(out) >= 16:
            break
    return out


def guess_goods_subtype(display_name: str, total_len: int):
    lower = (display_name or "").lower()
    if any(w in lower for w in ["pet", "dog", "cat", "hamster"]): return "Pet"
    if any(w in lower for w in ["game", "console", "ds", "wii", "switch"]): return "Game"
    if any(w in lower for w in ["show", "movie", "dvd", "tv"]): return "DVD"
    if any(w in lower for w in ["book", "magazine", "comic"]): return "Book"
    if any(w in lower for w in ["cd", "song", "album", "music"]): return "CD"
    return "Other"


def locate_mii_block(payload: bytes):
    hits = []
    marker = struct.pack("<I", MII_RAW_LEN)
    for off in range(0, max(0, len(payload) - MII_BLOCK_LEN + 1)):
        if payload[off:off + 4] != marker:
            continue
        name14 = decode_utf16_fixed(payload[off + 0x14:off + 0x14 + 20])
        name18 = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        score = (12 if name14 else 0) + (4 if name18 else 0) + (6 if 0x70 <= off <= 0x180 else 0)
        hits.append({"offset": off, "score": score, "name14": name14, "name18": name18})
    if not hits:
        return None
    hits.sort(key=lambda x: x["score"], reverse=True)
    return hits[0]


def locate_ugc_container(payload: bytes):
    pos = 0
    best = None
    while True:
        a2 = payload.find(MARK_NAME, pos)
        if a2 < 0:
            break
        a3 = payload.find(MARK_CANVAS, a2 + 4)
        a4 = payload.find(MARK_UGC, a3 + 4) if a3 >= 0 else -1
        a5 = payload.find(MARK_THUMB, a4 + 4) if a4 >= 0 else -1
        if min(a3, a4, a5) < 0:
            pos = a2 + 4
            continue

        # Prefer next marker/YB if present, otherwise EOF.
        end = len(payload)
        for marker in [b"YB\x07\x00", b"CLTP "]:
            n = payload.find(marker, a5 + 4)
            if n > a5:
                end = min(end, n)

        for start in range(max(0, a2 - 512), a2):
            if start + 4 <= len(payload) and payload[start+1:start+4] == b"\0\0\0" and payload[start] < len(UGC_KINDS):
                kind = UGC_KINDS[payload[start]]
                names = payload[a2 + 4:a3]
                name = decode_utf16_fixed(names[:128])
                hit = {
                    "offset": start,
                    "end": end,
                    "length": end - start,
                    "kind": kind,
                    "kind_index": payload[start],
                    "name": name,
                    "markers": {"a2": a2, "a3": a3, "a4": a4, "a5": a5},
                }
                if best is None or hit["length"] > best["length"]:
                    best = hit
        pos = a2 + 4
    return best


def classify(payload: bytes):
    ugc = locate_ugc_container(payload)
    if ugc:
        return {"kind": "ugc_container", "subtype": ugc["kind"].lower(), "display_name": ugc.get("name") or ugc["kind"], "details": ugc}

    hs = human_strings(payload)
    display = hs[0]["text"] if hs else "unknown"
    mii = locate_mii_block(payload)

    # Smaller Mii transfer range; larger false positives are goods/media.
    if mii and len(payload) <= 6000:
        name = mii.get("name14") or mii.get("name18") or display
        return {"kind": "mii", "subtype": "mii", "display_name": name, "details": {"mii": mii, "human_strings": hs}}

    if hs:
        gtype = guess_goods_subtype(display, len(payload))
        return {"kind": "simple_goods", "subtype": gtype.lower(), "display_name": display, "details": {"human_strings": hs, "goods_type": gtype}}

    return {"kind": "unknown", "subtype": "unknown", "display_name": "unknown", "details": {}}


def make_mii_ltd(payload: bytes):
    hit = locate_mii_block(payload)
    if not hit:
        raise ValueError("No Mii block found")
    block = payload[hit["offset"]:hit["offset"] + MII_BLOCK_LEN]
    name = hit.get("name14") or hit.get("name18")
    if not name:
        hs = human_strings(payload)
        name = hs[0]["text"] if hs else "no name"

    # v3 LTD known wrapper:
    # version/u32 area, 156-byte mii block, 18 int32 personality, 64 name,
    # 128 pronunciation, 4 sexuality, then markers. Canvas/ugc empty by default.
    personality = b"\0" * PERSONALITY_LEN
    sexuality = b"\0" * SEXUALITY_LEN
    ltd = bytearray()
    ltd += bytes([3, 0, 0, 0])
    ltd += block
    ltd += personality
    ltd += encode_utf16_fixed(name, NAME_LEN)
    ltd += encode_utf16_fixed(name, PRONOUNCE_LEN)
    ltd += sexuality
    ltd += MARK_CANVAS
    ltd += MARK_UGC
    return bytes(ltd), {"mii_block_offset": hit["offset"], "name": name, "note": "Experimental LTD wrapper; raw Mii block preserved."}


def make_simple_goods_ltd(payload: bytes):
    hs = human_strings(payload)
    title = hs[0]["text"] if hs else "No Name Goods"
    gtype = guess_goods_subtype(title, len(payload))
    kind_index = UGC_KINDS.index("Goods")
    fields = bytearray(b"\0" * (17 * 4 + 12 + 8))
    struct.pack_into("<I", fields, 0, GOODS_TYPE.index(gtype))
    names = (
        encode_utf16_fixed(title, 128) +
        encode_utf16_fixed(title, 128) +
        encode_utf16_fixed(title, 64) +
        encode_utf16_fixed(title, 128)
    )
    # No texture payload exists in these simple goods transfers, but keep a valid marker container.
    ltd = bytes([kind_index, 0, 0, 0]) + bytes(fields) + MARK_NAME + names + MARK_CANVAS + MARK_UGC + MARK_THUMB
    return ltd, {"name": title, "goods_type": gtype, "note": "Experimental simple-goods LTD stub; original CLTP payload preserved only in .payload.bin sidecar."}


def extract_one(path: Path, outdir: Path):
    data = path.read_bytes()
    header, payload = split_cltp(data)
    cls = classify(payload)
    outdir.mkdir(parents=True, exist_ok=True)

    if cls["kind"] == "ugc_container":
        hit = cls["details"]
        raw = payload[hit["offset"]:hit["end"]]
        ext = EXTENSIONS[hit["kind"]]
        name = safe(hit.get("name") or path.stem)
        out = outdir / f"{name}{ext}"
        out.write_bytes(raw)
        meta = {"source": str(path), "out": str(out), "classification": cls, "mode": "ugc_container_exact"}
    elif cls["kind"] == "mii":
        raw, extra = make_mii_ltd(payload)
        out = outdir / f"{safe(cls['display_name'])}.ltd"
        out.write_bytes(raw)
        meta = {"source": str(path), "out": str(out), "classification": cls, "mode": "mii_experimental_ltd", **extra}
    elif cls["kind"] == "simple_goods":
        raw, extra = make_simple_goods_ltd(payload)
        out = outdir / f"{safe(cls['display_name'])}.ltdg"
        out.write_bytes(raw)
        # also save original payload beside it for reverse-engineering.
        (outdir / f"{safe(cls['display_name'])}.payload.bin").write_bytes(payload)
        meta = {"source": str(path), "out": str(out), "classification": cls, "mode": "simple_goods_experimental_ltd", **extra}
    else:
        out = outdir / f"{safe(path.stem)}.payload.bin"
        out.write_bytes(payload)
        meta = {"source": str(path), "out": str(out), "classification": cls, "mode": "unknown_payload"}

    out.with_suffix(out.suffix + ".meta.json").write_text(json.dumps(meta, indent=2, default=str))
    return meta


def cmd_inspect(args):
    data = Path(args.file).read_bytes()
    header, payload = split_cltp(data)
    info = {
        "file": args.file,
        "header": header.decode("ascii", "replace") if header else None,
        "payload_len": len(payload),
        "classification": classify(payload),
        "strings": human_strings(payload),
        "ugc_container": locate_ugc_container(payload),
        "mii": locate_mii_block(payload),
    }
    print(json.dumps(info, indent=2, default=str))


def cmd_extract(args):
    meta = extract_one(Path(args.file), Path(args.out))
    print(json.dumps(meta, indent=2, default=str))


def cmd_batch(args):
    outdir = Path(args.out)
    results = []
    for p in sorted(Path(args.folder).rglob("*.bin")):
        if p.name.endswith(".payload.bin") or p.name.endswith(".extra.bin") or p.name.startswith("received_latest"):
            continue
        try:
            results.append(extract_one(p, outdir))
            print("[ok]", p)
        except Exception as e:
            results.append({"source": str(p), "ok": False, "error": repr(e)})
            print("[fail]", p, e)
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "batch_extract_results.json").write_text(json.dumps(results, indent=2, default=str))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect")
    p.add_argument("file")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("extract")
    p.add_argument("file")
    p.add_argument("--out", default="extracted_ltd")
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("batch")
    p.add_argument("folder")
    p.add_argument("--out", default="extracted_ltd")
    p.set_defaults(func=cmd_batch)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
