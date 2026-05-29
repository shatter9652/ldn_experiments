#!/usr/bin/env python3
"""
tomodachi_ugc_tool.py

Tomodachi Life UGC LTD creator/editor/extractor.

This matches the ltd-save-editor ShareMii UGC container format:

  .ltdc / .ltdf / .ltdg / .ltdi / .ltde / .ltdo / .ltdl

UGC LTD layout:
  0x00  4 bytes   header: [kindIndex, 0, 0, 0]
  ...            fields + vector + vector2
  A2 A2 A2 A2    name marker
  ...            names block
  A3 A3 A3 A3    canvas marker
  ...            canvas.zs bytes
  A4 A4 A4 A4    ugctex marker
  ...            ugctex.zs bytes
  A5 A5 A5 A5    thumb marker
  ...            thumb ugctex.zs bytes

Kinds:
  Food       .ltdf   kind index 0
  Cloth      .ltdc   kind index 1
  Goods      .ltdg   kind index 2
  Interior   .ltdi   kind index 3
  Exterior   .ltde   kind index 4
  MapObject  .ltdo   kind index 5
  MapFloor   .ltdl   kind index 6

"pet" is supported as an alias for Goods with GoodsType = Pet, because the
save editor schema lists GoodsType = ['Invalid','Book','CD','DVD','Game','Pet','Other'].

What this can do:
  - Inspect any .ltdc/.ltdg/etc.
  - Extract embedded canvas/ugctex/thumb sidecar files.
  - Build a new .ltdc from:
      * a template .ltdc
      * optional replacement .canvas.zs/.ugctex.zs/_Thumb.ugctex.zs
      * new name/pronunciation
  - Batch-create files from folders.
  - Create a sidecar folder or zip with names like:
      UgcCloth000.canvas.zs
      UgcCloth000.ugctex.zs
      UgcCloth000_Thumb.ugctex.zs

Important:
  This script intentionally does NOT encode a PNG into game-ready .ugctex.zs,
  because that requires the repo's BC1/BC3 encoder + Nintendo swizzle. Use the
  save editor or your dumped .zs texture files for real in-game textures.

Examples:

  Inspect your uploaded shirt:
    python3 tomodachi_ugc_tool.py inspect miku_v6.ltdc --out ugc_report

  Extract embedded textures:
    python3 tomodachi_ugc_tool.py extract miku_v6.ltdc --out miku_ugc_extract

  Build a renamed shirt from template + uploaded sidecars:
    python3 tomodachi_ugc_tool.py build \
      --kind cloth \
      --template miku_v6.ltdc \
      --name "Miku Shirt" \
      --pronounce "Miku Shirt" \
      --canvas-zs UgcClothXXX.canvas.zs \
      --ugctex-zs UgcClothXXX.ugctex.zs \
      --thumb-zs UgcClothXXX_Thumb.ugctex.zs \
      --slot 0 \
      --out Miku_Shirt.ltdc \
      --sidecar-dir Ugc

  Build a pet/goods UGC from a .ltdg template:
    python3 tomodachi_ugc_tool.py build \
      --kind pet \
      --template SomePetTemplate.ltdg \
      --name "Miku Pet" \
      --out Miku_Pet.ltdg \
      --sidecar-dir Ugc

  Batch from ugc-files/:
    python3 tomodachi_ugc_tool.py batch \
      --kind cloth \
      --template miku_v6.ltdc \
      --input-dir ugc-files \
      --outdir ugc-out \
      --sidecar-root Ugc
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import struct
import subprocess
import zipfile
from pathlib import Path
from typing import Optional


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

# From ltd-save-editor src/lib/shareMii/codec/ugcKinds.ts.
FIELD_COUNTS = {
    "Food": 10,
    "Cloth": 10,
    "Goods": 17,
    "Interior": 8,
    "Exterior": 11,
    "MapObject": 13,
    "MapFloor": 8,
}

# extractUgc always encodes vector and vector2, defaulting to zero bytes when the kind lacks them.
VECTOR_LEN = 12
VECTOR2_LEN = 8

GOODS_TYPE = ["Invalid", "Book", "CD", "DVD", "Game", "Pet", "Other"]


def norm_kind(kind: str) -> str:
    k = kind.strip().lower()
    aliases = {
        "f": "Food",
        "food": "Food",
        "c": "Cloth",
        "cloth": "Cloth",
        "clothing": "Cloth",
        "shirt": "Cloth",
        "g": "Goods",
        "goods": "Goods",
        "treasure": "Goods",
        "pet": "Goods",
        "pets": "Goods",
        "i": "Interior",
        "interior": "Interior",
        "e": "Exterior",
        "exterior": "Exterior",
        "o": "MapObject",
        "object": "MapObject",
        "mapobject": "MapObject",
        "l": "MapFloor",
        "land": "MapFloor",
        "mapfloor": "MapFloor",
        "floor": "MapFloor",
    }
    if k not in aliases:
        raise SystemExit(f"Unknown UGC kind {kind!r}. Use one of: {', '.join(UGC_KINDS)}, or pet.")
    return aliases[k]


def kind_index(kind: str) -> int:
    return UGC_KINDS.index(kind)


def ugc_base_name(kind: str, slot: int) -> str:
    return f"Ugc{kind}{slot:03d}"


def sidecar_names(kind: str, slot: int) -> dict:
    base = ugc_base_name(kind, slot)
    return {
        "canvas": f"{base}.canvas.zs",
        "ugctex": f"{base}.ugctex.zs",
        "thumb": f"{base}_Thumb.ugctex.zs",
    }


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    raw = text.encode("utf-16le")
    if len(raw) > byte_len:
        raw = raw[:byte_len]
        if len(raw) & 1:
            raw = raw[:-1]
    return raw + b"\x00" * (byte_len - len(raw))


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


def find_marker(buf: bytes, marker: bytes, start: int = 0) -> int:
    return buf.find(marker, start)


def safe_name(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]+", "_", name).strip(" .")
    return s or "UGC"


class LtdUgc:
    def __init__(
        self,
        kind: str,
        fields_and_vectors: bytes,
        names_block: bytes,
        canvas_tex: bytes,
        ugc_tex: bytes,
        thumb_tex: bytes,
    ):
        self.kind = kind
        self.fields_and_vectors = fields_and_vectors
        self.names_block = names_block
        self.canvas_tex = canvas_tex
        self.ugc_tex = ugc_tex
        self.thumb_tex = thumb_tex

    @property
    def kind_index(self) -> int:
        return kind_index(self.kind)

    def encode(self) -> bytes:
        return b"".join([
            bytes([self.kind_index, 0, 0, 0]),
            self.fields_and_vectors,
            MARK_NAME,
            self.names_block,
            MARK_CANVAS,
            self.canvas_tex,
            MARK_UGC,
            self.ugc_tex,
            MARK_THUMB,
            self.thumb_tex,
        ])

    @staticmethod
    def decode(data: bytes) -> "LtdUgc":
        if len(data) < 4:
            raise SystemExit("Invalid LTD UGC file")
        idx = data[0]
        if idx < 0 or idx >= len(UGC_KINDS):
            raise SystemExit(f"Invalid UGC kind index {idx}")
        kind = UGC_KINDS[idx]

        name_start = find_marker(data, MARK_NAME, 4)
        canvas_start = find_marker(data, MARK_CANVAS, name_start + 4) if name_start >= 0 else -1
        ugc_start = find_marker(data, MARK_UGC, canvas_start + 4) if canvas_start >= 0 else -1
        thumb_start = find_marker(data, MARK_THUMB, ugc_start + 4) if ugc_start >= 0 else -1

        if name_start < 0:
            raise SystemExit("Missing A2 name marker")
        if canvas_start < 0:
            raise SystemExit("Missing A3 canvas marker")
        if ugc_start < 0:
            raise SystemExit("Missing A4 ugctex marker")
        if thumb_start < 0:
            raise SystemExit("Missing A5 thumb marker")

        return LtdUgc(
            kind=kind,
            fields_and_vectors=data[4:name_start],
            names_block=data[name_start + 4:canvas_start],
            canvas_tex=data[canvas_start + 4:ugc_start],
            ugc_tex=data[ugc_start + 4:thumb_start],
            thumb_tex=data[thumb_start + 4:],
        )


def default_fields_and_vectors(kind: str) -> bytes:
    return b"\x00" * (FIELD_COUNTS[kind] * 4 + VECTOR_LEN + VECTOR2_LEN)


def patch_goods_type_pet(fields_and_vectors: bytearray, goods_type: Optional[str]):
    if not goods_type:
        return None
    if goods_type not in GOODS_TYPE:
        raise SystemExit(f"Bad goods type {goods_type!r}; use one of {GOODS_TYPE}")
    value = GOODS_TYPE.index(goods_type)
    # Based on save-editor: incoming = decoded.fieldsAndVectors.subarray(0, 4)
    # is the subtype guard for Goods, so field[0] is GoodsType.
    fields_and_vectors[0:4] = struct.pack("<I", value)
    return {"field": "GoodsType", "value": goods_type, "index": value, "offset": 0}


def build_names_block(kind: str, name: str, pronounce: Optional[str], goods_text: Optional[str], goods_pronounce: Optional[str]) -> bytes:
    p = pronounce if pronounce is not None else name
    if kind == "Goods":
        gt = goods_text if goods_text is not None else ""
        gp = goods_pronounce if goods_pronounce is not None else gt
        # applyUgc reads:
        # name:          subarray(0, 128)
        # pronunciation: subarray(128, 256)
        # goodsText:     subarray(256, 320)
        # goodsPron:     subarray(320, 448)
        return b"".join([
            encode_utf16_fixed(name, 128),
            encode_utf16_fixed(p, 128),
            encode_utf16_fixed(gt, 64),
            encode_utf16_fixed(gp, 128),
        ])
    return encode_utf16_fixed(name, 128) + encode_utf16_fixed(p, 128)


def parse_names_block(kind: str, names: bytes) -> dict:
    out = {
        "name": decode_utf16_fixed(names[0:128]),
        "pronounce": decode_utf16_fixed(names[128:256]) if len(names) >= 256 else "",
    }
    if kind == "Goods":
        out["goods_text"] = decode_utf16_fixed(names[256:320]) if len(names) >= 320 else ""
        out["goods_pronounce"] = decode_utf16_fixed(names[320:448]) if len(names) >= 448 else ""
    return out


def zstd_decompress_size(path: Path) -> Optional[int]:
    if shutil.which("zstd") is None:
        return None
    try:
        p = subprocess.run(["zstd", "-q", "-dc", str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        return len(p.stdout)
    except Exception:
        return None


def texture_info(label: str, data: bytes, source_path: Optional[Path] = None) -> dict:
    info = {"bytes": len(data)}
    if source_path:
        size = zstd_decompress_size(source_path)
        info["decompressed_bytes"] = size
        if label == "canvas" and size is not None:
            px = size // 4
            info["canvas_guess"] = f"{int(px ** 0.5)}x{int(px ** 0.5)} RGBA" if int(px ** 0.5) ** 2 == px else f"{px} pixels"
        elif label == "ugctex" and size is not None:
            layouts = {
                131072: "512x512 BC1",
                98304: "384x384 BC1",
                65536: "256x256 BC3",
            }
            info["layout_guess"] = layouts.get(size, "unknown")
        elif label == "thumb" and size is not None:
            info["layout_guess"] = "256x256 BC3 thumb" if size == 65536 else "unknown"
    return info


def inspect_file(path: Path) -> dict:
    data = path.read_bytes()
    u = LtdUgc.decode(data)
    fv = u.fields_and_vectors
    fields = []
    for i in range(0, len(fv), 4):
        chunk = fv[i:i+4]
        if len(chunk) < 4:
            break
        fields.append({
            "index": i // 4,
            "offset": i,
            "hex": chunk.hex(),
            "u32": struct.unpack("<I", chunk)[0],
            "i32": struct.unpack("<i", chunk)[0],
            "f32": struct.unpack("<f", chunk)[0],
        })

    return {
        "file": str(path),
        "size": len(data),
        "kind": u.kind,
        "kind_index": u.kind_index,
        "extension": EXTENSIONS[u.kind],
        "fields_and_vectors_len": len(u.fields_and_vectors),
        "expected_fields_and_vectors_len": FIELD_COUNTS[u.kind] * 4 + VECTOR_LEN + VECTOR2_LEN,
        "field_words": fields,
        "names_block_len": len(u.names_block),
        "names": parse_names_block(u.kind, u.names_block),
        "canvas_bytes": len(u.canvas_tex),
        "ugctex_bytes": len(u.ugc_tex),
        "thumb_bytes": len(u.thumb_tex),
        "markers": {
            "name": data.find(MARK_NAME),
            "canvas": data.find(MARK_CANVAS),
            "ugctex": data.find(MARK_UGC),
            "thumb": data.find(MARK_THUMB),
        },
    }


def cmd_inspect(args):
    info = inspect_file(Path(args.file))
    print(json.dumps(info, indent=2))
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "ugc_inspect.json").write_text(json.dumps(info, indent=2))


def write_sidecars(u: LtdUgc, outdir: Path, slot: int) -> dict:
    outdir.mkdir(parents=True, exist_ok=True)
    names = sidecar_names(u.kind, slot)
    paths = {
        "canvas": outdir / names["canvas"],
        "ugctex": outdir / names["ugctex"],
        "thumb": outdir / names["thumb"],
    }
    paths["canvas"].write_bytes(u.canvas_tex)
    paths["ugctex"].write_bytes(u.ugc_tex)
    paths["thumb"].write_bytes(u.thumb_tex)
    return {k: str(v) for k, v in paths.items()}


def cmd_extract(args):
    u = LtdUgc.decode(Path(args.file).read_bytes())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    ext = EXTENSIONS[u.kind]
    base_name = safe_name(parse_names_block(u.kind, u.names_block).get("name") or f"Ugc{u.kind}")
    ltd_path = out / f"{base_name}{ext}"
    ltd_path.write_bytes(u.encode())
    sidecar_paths = write_sidecars(u, out, args.slot)
    meta = inspect_file(Path(args.file))
    meta["extracted_ltd"] = str(ltd_path)
    meta["sidecars"] = sidecar_paths
    (out / "extract_meta.json").write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))
    print("[out]", out)


def read_texture_or_template(label: str, explicit: Optional[str], template: Optional[LtdUgc]) -> bytes:
    if explicit:
        return Path(explicit).read_bytes()
    if template:
        return {
            "canvas": template.canvas_tex,
            "ugctex": template.ugc_tex,
            "thumb": template.thumb_tex,
        }[label]
    raise SystemExit(f"Missing --{label}-zs and no --template was supplied")


def build_ugc(args) -> tuple[LtdUgc, dict]:
    kind = norm_kind(args.kind)
    template = None
    if args.template:
        template = LtdUgc.decode(Path(args.template).read_bytes())
        if template.kind != kind:
            raise SystemExit(f"Template kind is {template.kind}, but requested {kind}")

    if template:
        fields = bytearray(template.fields_and_vectors)
    else:
        fields = bytearray(default_fields_and_vectors(kind))

    goods_patch = None
    if kind == "Goods":
        goods_type = args.goods_type
        if args.kind.lower() in ("pet", "pets"):
            goods_type = goods_type or "Pet"
        goods_patch = patch_goods_type_pet(fields, goods_type)

    names_block = build_names_block(kind, args.name, args.pronounce, args.goods_text, args.goods_pronounce)
    canvas = read_texture_or_template("canvas", args.canvas_zs, template)
    ugctex = read_texture_or_template("ugctex", args.ugctex_zs, template)
    thumb = read_texture_or_template("thumb", args.thumb_zs, template)

    u = LtdUgc(kind, bytes(fields), names_block, canvas, ugctex, thumb)
    meta = {
        "kind": kind,
        "kind_index": u.kind_index,
        "name": args.name,
        "pronounce": args.pronounce or args.name,
        "goods_patch": goods_patch,
        "template": args.template,
        "texture_sources": {
            "canvas": args.canvas_zs or "template",
            "ugctex": args.ugctex_zs or "template",
            "thumb": args.thumb_zs or "template",
        },
    }
    return u, meta


def cmd_build(args):
    u, meta = build_ugc(args)
    out = Path(args.out) if args.out else Path(f"{safe_name(args.name)}{EXTENSIONS[u.kind]}")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(u.encode())

    meta["out"] = str(out)
    meta["inspect"] = inspect_file(out)

    if args.sidecar_dir:
        meta["sidecars"] = write_sidecars(u, Path(args.sidecar_dir), args.slot)

    if args.zip:
        zip_path = Path(args.zip)
        zip_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
            z.write(out, out.name)
            if args.sidecar_dir:
                for p in Path(args.sidecar_dir).glob("*"):
                    z.write(p, f"Ugc/{p.name}")
        meta["zip"] = str(zip_path)

    meta_path = out.with_suffix(out.suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2))
    print(json.dumps(meta, indent=2))
    print("[out]", out)
    print("[meta]", meta_path)


def cmd_batch(args):
    in_dir = Path(args.input_dir)
    if not in_dir.exists():
        raise SystemExit(f"Missing input dir {in_dir}")

    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    results = []
    # Batch accepts folders with .ltdc templates or triples:
    # Name.canvas.zs / Name.ugctex.zs / Name_Thumb.ugctex.zs
    canvas_files = sorted(in_dir.glob("*.canvas.zs"))
    for canvas in canvas_files:
        stem = canvas.name[:-len(".canvas.zs")]
        ugctex = in_dir / f"{stem}.ugctex.zs"
        thumb = in_dir / f"{stem}_Thumb.ugctex.zs"
        if not ugctex.exists() or not thumb.exists():
            results.append({"stem": stem, "ok": False, "error": "missing ugctex or thumb"})
            continue
        name = stem
        ns = argparse.Namespace(**vars(args))
        ns.name = name
        ns.canvas_zs = str(canvas)
        ns.ugctex_zs = str(ugctex)
        ns.thumb_zs = str(thumb)
        ns.out = str(outdir / f"{safe_name(name)}{EXTENSIONS[norm_kind(args.kind)]}")
        ns.sidecar_dir = str(Path(args.sidecar_root) / safe_name(name)) if args.sidecar_root else None
        try:
            u, meta = build_ugc(ns)
            Path(ns.out).write_bytes(u.encode())
            if ns.sidecar_dir:
                meta["sidecars"] = write_sidecars(u, Path(ns.sidecar_dir), args.slot)
            Path(ns.out + ".meta.json").write_text(json.dumps(meta, indent=2))
            results.append({"stem": stem, "ok": True, "out": ns.out})
        except Exception as e:
            results.append({"stem": stem, "ok": False, "error": repr(e)})

    (outdir / "batch_results.json").write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))
    print("[out]", outdir)


def cmd_sidecar_zip(args):
    u = LtdUgc.decode(Path(args.file).read_bytes())
    tmp = Path(args.outdir)
    tmp.mkdir(parents=True, exist_ok=True)
    sidecars = write_sidecars(u, tmp, args.slot)
    zip_path = Path(args.zip)
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.write(args.file, Path(args.file).name)
        for _, p in sidecars.items():
            z.write(p, f"Ugc/{Path(p).name}")
    print(json.dumps({"zip": str(zip_path), "sidecars": sidecars}, indent=2))


def add_build_args(p):
    p.add_argument("--kind", required=True, help="cloth, food, goods, pet, interior, exterior, mapobject, mapfloor")
    p.add_argument("--template", help="existing .ltdc/.ltdg/etc. to copy fields/textures from")
    p.add_argument("--name", required=True)
    p.add_argument("--pronounce")
    p.add_argument("--goods-text")
    p.add_argument("--goods-pronounce")
    p.add_argument("--goods-type", choices=GOODS_TYPE)
    p.add_argument("--canvas-zs")
    p.add_argument("--ugctex-zs")
    p.add_argument("--thumb-zs")
    p.add_argument("--slot", type=int, default=0)
    p.add_argument("--sidecar-dir")
    p.add_argument("--zip")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect")
    p.add_argument("file")
    p.add_argument("--out")
    p.set_defaults(func=cmd_inspect)

    p = sub.add_parser("extract")
    p.add_argument("file")
    p.add_argument("--out", required=True)
    p.add_argument("--slot", type=int, default=0)
    p.set_defaults(func=cmd_extract)

    p = sub.add_parser("build")
    add_build_args(p)
    p.add_argument("--out")
    p.set_defaults(func=cmd_build)

    p = sub.add_parser("batch")
    add_build_args(p)
    p.add_argument("--input-dir", default="ugc-files")
    p.add_argument("--outdir", default="ugc-out")
    p.add_argument("--sidecar-root")
    p.set_defaults(func=cmd_batch)

    p = sub.add_parser("zip-sidecars")
    p.add_argument("file")
    p.add_argument("--slot", type=int, default=0)
    p.add_argument("--outdir", default="Ugc")
    p.add_argument("--zip", required=True)
    p.set_defaults(func=cmd_sidecar_zip)

    args = ap.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
