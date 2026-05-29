#!/usr/bin/env python3
"""
tomodachi_ugc_cltp_transfer_tool_v2.py

Build/sendable CLTP transfer bins for Tomodachi Life UGC:
  - .ltdc clothing
  - .ltdg goods / pets
  - other UGC LTD types if you have a matching captured CLTP base

IMPORTANT:
  Like Mii transfers, the safe method is template-based:
    1. Capture/receive a REAL UGC transfer CLTP from a Switch.
    2. Use that CLTP as --base-cltp.
    3. Inject another .ltdc/.ltdg of the SAME kind into that base.
    4. Send the resulting .bin with tomodachi_custom_protocol_sender_v13.py.

Why same kind?
  Clothing CLTP and goods/pet CLTP can have different YB record structure.
  Do not inject .ltdg into a .ltdc base unless you are testing.

Commands:

Inspect a UGC CLTP:
  python3 tomodachi_ugc_cltp_transfer_tool_v2.py inspect-cltp shirt_received.bin --out shirt_report

Extract UGC LTD from a CLTP:
  python3 tomodachi_ugc_cltp_transfer_tool_v2.py extract-cltp shirt_received.bin --out extracted_ugc

Inject LTDC into captured shirt CLTP:
  python3 tomodachi_ugc_cltp_transfer_tool_v2.py inject \
    shirt_received.bin Miku_Shirt.ltdc \
    --out Miku_Shirt_transfer.bin

Batch from ltd-files/:
  python3 tomodachi_ugc_cltp_transfer_tool_v2.py inject-batch \
    shirt_received.bin \
    --ltd-dir ltd-files \
    --outdir ugc-cltp-out

Send:
  sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys Miku_Shirt_transfer.bin \
    --phy phy0 --host-ip 169.254.X.1 --local-ip 169.254.X.2 \
    --nickname keenen --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Notes:
  - This does NOT randomly change UUID/name fields. That broke validation for Mii.
  - It preserves CLTP/YB lengths.
  - It only swaps a same-size/located embedded UGC LTD region if found.
  - If the replacement LTD is a different byte size, use --allow-size-change only
    for experiments. It updates CLTP header but may still reject.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import tarfile
from pathlib import Path
from typing import Optional


YB_MAGIC = b"YB\x07\x00"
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


class ToolError(Exception):
    pass


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        raise ToolError("not a CLTP file")
    nul = data.find(b"\x00")
    if nul < 0:
        raise ToolError("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_cltp_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode("ascii") + b"\x00"


def parse_cltp_header(header: bytes):
    text = header.rstrip(b"\x00").decode("ascii", "replace")
    m = re.match(r"CLTP\s+([A-Z]+)\s+0x([0-9a-fA-F]+)", text)
    return {
        "text": text,
        "command": m.group(1) if m else None,
        "declared_payload_len": int(m.group(2), 16) if m else None,
        "header_len": len(header),
    }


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


def safe_name(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]+", "_", s).strip(" .")
    return s or "UGC"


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


def yb_records(payload: bytes):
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
                "record_len": vals[3],
                "type_id": vals[4],
                "field_len": vals[6],
                "u32s": list(vals),
            })
            text_off = off + 32
            end = payload.find(b"\x00", text_off)
            if end > text_off and end - text_off <= 512:
                raw = payload[text_off:end]
                if all(32 <= b <= 126 for b in raw):
                    rec["text"] = raw.decode("ascii", "replace")
                    rec["text_offset"] = text_off
                    rec["text_len"] = end - text_off
        out.append(rec)
    return out


def decode_ugc_ltd(data: bytes):
    if len(data) < 4:
        raise ToolError("UGC LTD too small")
    idx = data[0]
    if idx >= len(UGC_KINDS):
        raise ToolError(f"bad UGC kind index {idx}")
    kind = UGC_KINDS[idx]
    name_marker = data.find(MARK_NAME, 4)
    canvas_marker = data.find(MARK_CANVAS, name_marker + 4) if name_marker >= 0 else -1
    ugc_marker = data.find(MARK_UGC, canvas_marker + 4) if canvas_marker >= 0 else -1
    thumb_marker = data.find(MARK_THUMB, ugc_marker + 4) if ugc_marker >= 0 else -1
    if min(name_marker, canvas_marker, ugc_marker, thumb_marker) < 0:
        raise ToolError("not a complete UGC LTD container")
    names = data[name_marker + 4:canvas_marker]
    name = decode_utf16_fixed(names[:128])
    pronounce = decode_utf16_fixed(names[128:256]) if len(names) >= 256 else ""
    goods_text = decode_utf16_fixed(names[256:320]) if kind == "Goods" and len(names) >= 320 else ""
    return {
        "kind": kind,
        "kind_index": idx,
        "extension": EXTENSIONS[kind],
        "name": name,
        "pronounce": pronounce,
        "goods_text": goods_text,
        "size": len(data),
        "markers": {
            "name": name_marker,
            "canvas": canvas_marker,
            "ugctex": ugc_marker,
            "thumb": thumb_marker,
        },
        "fields_and_vectors_len": name_marker - 4,
        "names_block_len": len(names),
        "canvas_len": ugc_marker - (canvas_marker + 4),
        "ugctex_len": thumb_marker - (ugc_marker + 4),
        "thumb_len": len(data) - (thumb_marker + 4),
    }


def locate_ugc_containers(blob: bytes):
    """
    Find embedded UGC LTD containers inside a CLTP payload.

    UGC LTD container starts 4 bytes before the A2 marker:
      [kind,0,0,0][fields/vectors] A2 A2 A2 A2 ...
    But fields/vectors length varies. We find A2/A3/A4/A5 marker chain, then scan
    backwards for a plausible kind header.
    """
    hits = []
    pos = 0
    while True:
        a2 = blob.find(MARK_NAME, pos)
        if a2 < 0:
            break
        a3 = blob.find(MARK_CANVAS, a2 + 4)
        a4 = blob.find(MARK_UGC, a3 + 4) if a3 >= 0 else -1
        a5 = blob.find(MARK_THUMB, a4 + 4) if a4 >= 0 else -1
        if min(a3, a4, a5) < 0:
            pos = a2 + 4
            continue

        # Find next marker/YB/EOF as end guess. UGC thumb is last arbitrary bytes;
        # in many CLTPs the container is inside one YB record, so next YB is useful.
        next_yb = blob.find(YB_MAGIC, a5 + 4)
        end_candidates = [x for x in [next_yb, len(blob)] if x > a5]
        end = min(end_candidates)

        plausible_starts = []
        for start in range(max(0, a2 - 512), a2):
            if start + 4 <= len(blob) and blob[start+1:start+4] == b"\x00\x00\x00" and blob[start] < len(UGC_KINDS):
                try:
                    info = decode_ugc_ltd(blob[start:end])
                    plausible_starts.append((start, info))
                except Exception:
                    pass

        if plausible_starts:
            # Prefer the nearest valid start before A2.
            start, info = plausible_starts[-1]
            hit = {
                "offset": start,
                "end": end,
                "length": end - start,
                **info,
            }
            hits.append(hit)
            pos = end
        else:
            pos = a2 + 4
    return hits


def find_ugc_by_ltd_bytes(payload: bytes, ltd: bytes):
    off = payload.find(ltd)
    if off >= 0:
        return {"offset": off, "end": off + len(ltd), "length": len(ltd), "method": "exact_bytes"}
    return None


def choose_container(payload: bytes, replacement_info: dict, base_kind: Optional[str]):
    hits = locate_ugc_containers(payload)
    if base_kind:
        hits = [h for h in hits if h["kind"].lower() == base_kind.lower()]
    else:
        hits_same = [h for h in hits if h["kind"] == replacement_info["kind"]]
        if hits_same:
            hits = hits_same

    if not hits:
        raise ToolError("could not locate embedded UGC LTD container in CLTP payload")
    # Prefer largest same-kind hit.
    hits.sort(key=lambda h: (h["kind"] == replacement_info["kind"], h["length"]), reverse=True)
    return hits[0], hits


def inspect_cltp(path: Path):
    data = path.read_bytes()
    header, payload = split_cltp(data)
    hits = locate_ugc_containers(bytes(payload))
    return {
        "file": str(path),
        "file_len": len(data),
        "header": parse_cltp_header(header),
        "payload_len": len(payload),
        "strings": c_strings(payload)[:200],
        "yb_records": yb_records(payload),
        "ugc_containers": hits,
    }


def write_extract(hit: dict, payload: bytes, outdir: Path):
    raw = payload[hit["offset"]:hit["end"]]
    info = decode_ugc_ltd(raw)
    name = safe_name(info["name"] or f"Ugc{info['kind']}")
    ltd_path = outdir / f"{name}{info['extension']}"
    ltd_path.write_bytes(raw)

    # Sidecars.
    a2 = raw.find(MARK_NAME)
    a3 = raw.find(MARK_CANVAS, a2 + 4)
    a4 = raw.find(MARK_UGC, a3 + 4)
    a5 = raw.find(MARK_THUMB, a4 + 4)
    base = f"Ugc{info['kind']}000"
    sidecars = {}
    sidecars["canvas"] = outdir / f"{base}.canvas.zs"
    sidecars["ugctex"] = outdir / f"{base}.ugctex.zs"
    sidecars["thumb"] = outdir / f"{base}_Thumb.ugctex.zs"
    sidecars["canvas"].write_bytes(raw[a3 + 4:a4])
    sidecars["ugctex"].write_bytes(raw[a4 + 4:a5])
    sidecars["thumb"].write_bytes(raw[a5 + 4:])

    return {
        "ltd": str(ltd_path),
        "info": info,
        "sidecars": {k: str(v) for k, v in sidecars.items()},
    }


def cmd_inspect_cltp(args):
    info = inspect_cltp(Path(args.cltp))
    print(json.dumps(info, indent=2, default=str))
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "ugc_cltp_inspect.json").write_text(json.dumps(info, indent=2, default=str))


def cmd_extract_cltp(args):
    data = Path(args.cltp).read_bytes()
    header, payload = split_cltp(data)
    hits = locate_ugc_containers(bytes(payload))
    if not hits:
        raise SystemExit("No UGC containers found")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    results = []
    for i, h in enumerate(hits):
        sub = out / f"container_{i:02d}_{h['kind']}"
        sub.mkdir(parents=True, exist_ok=True)
        results.append(write_extract(h, bytes(payload), sub))
    (out / "extract_results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    print("[out]", out)



def human_strings_for_simple_goods(payload: bytes):
    uuid_rx = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    out = []
    for s in c_strings(payload):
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


def decode_ltdg_name_and_type(ltd: bytes):
    """
    Decode enough from .ltdg to patch simple goods/pet CLTP title fields.

    Layout from shareMii UGC:
      [kind=2,0,0,0][fields...][A2 marker][names]
    GoodsType is field[0].
    names:
      0..128    name
      128..256  pronunciation
      256..320  goodsText
      320..448  goodsPronunciation
    """
    if len(ltd) < 8:
        raise ToolError("LTDG too small")
    kind_idx = ltd[0]
    if kind_idx != UGC_KINDS.index("Goods"):
        raise ToolError(f"simple-goods mode requires .ltdg/Goods; got kind index {kind_idx}")

    a2 = ltd.find(MARK_NAME, 4)
    if a2 < 0:
        raise ToolError("LTDG missing A2 name marker")

    fields = ltd[4:a2]
    goods_type = "Other"
    if len(fields) >= 4:
        import struct
        idx = struct.unpack_from("<I", fields, 0)[0]
        goods_types = ["Invalid", "Book", "CD", "DVD", "Game", "Pet", "Other"]
        if 0 <= idx < len(goods_types):
            goods_type = goods_types[idx]

    names = ltd[a2 + 4:]
    # Trim at next marker if present.
    a3 = names.find(MARK_CANVAS)
    if a3 >= 0:
        names = names[:a3]

    def d(raw):
        return decode_utf16_fixed(raw)

    name = d(names[0:128]) if len(names) >= 128 else ""
    pron = d(names[128:256]) if len(names) >= 256 else ""
    goods_text = d(names[256:320]) if len(names) >= 320 else ""
    goods_pron = d(names[320:448]) if len(names) >= 448 else ""

    return {
        "name": name or goods_text or "No Name Goods",
        "pronounce": pron,
        "goods_text": goods_text,
        "goods_pronounce": goods_pron,
        "goods_type": goods_type,
    }


def patch_ascii_slot(payload: bytearray, slot, text: str):
    raw = text.encode("utf-8", "replace")
    old = slot["text"]
    length = slot["length"]
    truncated = False
    if len(raw) > length:
        raw = raw[:length]
        truncated = True
    payload[slot["offset"]:slot["offset"] + length] = raw + b"\x00" * (length - len(raw))
    return {
        "offset": slot["offset"],
        "field_len": length,
        "old": old,
        "new": text,
        "truncated": truncated,
    }


def inject_simple_goods(base_cltp: Path, ltd_path: Path, out_path: Path):
    """
    For simple pet/game/show/book CLTPs that have no embedded A2/A3/A4/A5
    UGC container. This preserves the whole CLTP payload size and only patches
    visible fixed-width strings.

    It is experimental, but it matches the kind of transfer that produced:
      No Name Pet  payload_len=3944
    """
    base_data = base_cltp.read_bytes()
    header, payload = split_cltp(base_data)
    ltd = ltd_path.read_bytes()
    info = decode_ltdg_name_and_type(ltd)
    slots = human_strings_for_simple_goods(bytes(payload))
    if not slots:
        raise ToolError("no simple visible string slots found in base CLTP")

    changes = []
    # Slot mapping seen in pet dump:
    #   slot0 = item/title ("No Name Pet")
    #   slot1 = island/origin-ish ("No Frills")
    #   slot2 = creator/person-ish ("Shatter")
    #   slot3 = short type-ish ("Topi")
    title = info["name"]
    goods_text = info["goods_text"] or info["name"]
    changes.append({"slot0_title": patch_ascii_slot(payload, slots[0], title)})

    if len(slots) > 1 and goods_text and goods_text != title:
        changes.append({"slot1_goods_text": patch_ascii_slot(payload, slots[1], goods_text)})

    # If there is an obvious type slot and we can fit the type, patch it.
    if len(slots) > 3 and info["goods_type"]:
        changes.append({"slot3_goods_type": patch_ascii_slot(payload, slots[3], info["goods_type"])})

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_data = make_cltp_header(len(payload)) + bytes(payload)
    out_path.write_bytes(out_data)

    meta = {
        "mode": "simple_goods_fixed_string_patch",
        "base_cltp": str(base_cltp),
        "replacement_ltdg": str(ltd_path),
        "out": str(out_path),
        "ltdg_info": info,
        "slots_found": slots,
        "changes": changes,
        "payload_len": len(payload),
        "note": "No embedded UGC LTD container was present, so this patched fixed-width visible goods/pet fields only.",
    }
    out_path.with_suffix(out_path.suffix + ".meta.json").write_text(json.dumps(meta, indent=2, default=str))
    return meta


def inject_one(base_cltp: Path, ltd_path: Path, out_path: Path, *, allow_size_change: bool, base_kind: Optional[str]):
    base_data = base_cltp.read_bytes()
    header, payload = split_cltp(base_data)
    old_len = len(payload)

    ltd = ltd_path.read_bytes()
    repl_info = decode_ugc_ltd(ltd)

    try:
        hit, all_hits = choose_container(bytes(payload), repl_info, base_kind)
    except ToolError:
        if repl_info["kind"] == "Goods":
            # Fallback for simple goods/pet/media CLTPs with no embedded LTD container.
            return inject_simple_goods(base_cltp, ltd_path, out_path)
        raise

    old_container = bytes(payload[hit["offset"]:hit["end"]])
    old_info = decode_ugc_ltd(old_container)

    if repl_info["kind"] != old_info["kind"]:
        raise ToolError(f"kind mismatch: base has {old_info['kind']} but replacement is {repl_info['kind']}")

    if len(ltd) != len(old_container) and not allow_size_change:
        raise ToolError(
            f"replacement size differs from base container: {len(ltd)} != {len(old_container)}. "
            "Use --allow-size-change to experiment, but it may reject."
        )

    payload[hit["offset"]:hit["end"]] = ltd
    out_data = make_cltp_header(len(payload)) + bytes(payload)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out_data)

    meta = {
        "base_cltp": str(base_cltp),
        "replacement_ltd": str(ltd_path),
        "out": str(out_path),
        "old_payload_len": old_len,
        "new_payload_len": len(payload),
        "container_offset": hit["offset"],
        "old_container_len": len(old_container),
        "new_container_len": len(ltd),
        "old_info": old_info,
        "new_info": repl_info,
        "all_containers_found": all_hits,
        "size_changed": len(payload) != old_len,
        "note": "Preserves CLTP/YB outside embedded UGC container. If size changes, CLTP header is updated but YB record lengths may still need research.",
    }
    meta_path = out_path.with_suffix(out_path.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    return meta


def cmd_inject(args):
    ltd_path = Path(args.ltd)
    out = Path(args.out) if args.out else Path(f"{ltd_path.stem}_transfer.bin")
    meta = inject_one(
        Path(args.base_cltp),
        ltd_path,
        out,
        allow_size_change=args.allow_size_change,
        base_kind=args.base_kind,
    )
    print(json.dumps(meta, indent=2, default=str))
    print("[out]", out)
    print("[meta]", out.with_suffix(out.suffix + ".meta.json"))


def cmd_inject_batch(args):
    ltd_dir = Path(args.ltd_dir)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    files = []
    for ext in [".ltdc", ".ltdg", ".ltdf", ".ltdi", ".ltde", ".ltdo", ".ltdl"]:
        files.extend(sorted(ltd_dir.glob(f"*{ext}")))
    if not files:
        raise SystemExit(f"No UGC LTD files found in {ltd_dir}")

    results = []
    for f in files:
        out = outdir / f"{f.stem}.bin"
        try:
            meta = inject_one(
                Path(args.base_cltp),
                f,
                out,
                allow_size_change=args.allow_size_change,
                base_kind=args.base_kind,
            )
            print(f"[ok] {f} -> {out}")
            results.append({"file": str(f), "out": str(out), "ok": True, "size_changed": meta["size_changed"]})
        except Exception as e:
            print(f"[fail] {f}: {e}")
            results.append({"file": str(f), "ok": False, "error": repr(e)})
    (outdir / "batch_results.json").write_text(json.dumps(results, indent=2))
    print("[out]", outdir)


def cmd_unpack_tar(args):
    tar_path = Path(args.tar)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r:*") as t:
        t.extractall(out)
    print("[out]", out)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect-cltp")
    p.add_argument("cltp")
    p.add_argument("--out")
    p.set_defaults(func=cmd_inspect_cltp)

    p = sub.add_parser("extract-cltp")
    p.add_argument("cltp")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_extract_cltp)

    p = sub.add_parser("inject")
    p.add_argument("base_cltp")
    p.add_argument("ltd", help=".ltdc/.ltdg/etc.")
    p.add_argument("--out")
    p.add_argument("--allow-size-change", action="store_true")
    p.add_argument("--base-kind", help="force kind in base, e.g. Cloth or Goods")
    p.set_defaults(func=cmd_inject)

    p = sub.add_parser("inject-batch")
    p.add_argument("base_cltp")
    p.add_argument("--ltd-dir", default="ltd-files")
    p.add_argument("--outdir", default="ugc-cltp-out")
    p.add_argument("--allow-size-change", action="store_true")
    p.add_argument("--base-kind")
    p.set_defaults(func=cmd_inject_batch)

    p = sub.add_parser("inspect-simple")
    p.add_argument("cltp")
    def _inspect_simple(args):
        data = Path(args.cltp).read_bytes()
        header, payload = split_cltp(data)
        print(json.dumps({
            "header": parse_cltp_header(header),
            "payload_len": len(payload),
            "simple_slots": human_strings_for_simple_goods(payload),
            "ugc_containers": locate_ugc_containers(payload),
        }, indent=2, default=str))
    p.set_defaults(func=_inspect_simple)

    p = sub.add_parser("unpack-tar")
    p.add_argument("tar")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_unpack_tar)

    args = ap.parse_args()
    try:
        args.func(args)
    except ToolError as e:
        raise SystemExit(f"[error] {e}")


if __name__ == "__main__":
    main()
