#!/usr/bin/env python3
"""
tomodachi_ltd_cltp_bridge.py

Exact-ish bridge for the ltd-save-editor `.ltd` format and Tomodachi CLTP transfer
files.

This is based on the repo's actual LTD codec:

Mii .ltd v3 layout:
  0x000  4    version, hasCanvas, hasUgcTex, reserved
  0x004  156  miiBlock
               - first 4 bytes are length 0x98
               - next 152 bytes are Mii raw data from the save
  0x0A0  72   personality = 18 little-endian int32 values
  0x0E8  64   name = UTF-16LE fixed
  0x128  128  pronunciation = UTF-16LE fixed
  0x1A8  4    sexuality / dating prefs bytes
  then:
    A3 A3 A3 A3 canvasTex
    A4 A4 A4 A4 ugcTex

Important:
  CLTP Mii transfers do NOT appear to carry every save-only LTD field in a
  simple one-to-one way. The visible CLTP transfer has:
    - transfer envelope / UUID / display strings
    - embedded 156-byte miiBlock
    - outfit/habit/personality *display strings*
    - additional unknown game transfer payload
  This tool copies everything the CLTP format visibly carries, and preserves all
  unknown CLTP bytes exactly.

Commands:
  inspect-ltd-mii
  inspect-cltp
  mii-ltd-to-cltp
  mii-cltp-to-ltd
  patch-cltp-visible
  inspect-ltd-ugc
  item-ltd-to-cltp

Recommended Mii build:
  python3 tomodachi_ltd_cltp_bridge.py mii-ltd-to-cltp \
    replay_extract/cltp_supply_00.bin MyMii.ltd \
    --out MyMii_cltp_supply.bin

Then send:
  sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys MyMii_cltp_supply.bin \
    --phy phy0 --host-ip 169.254.28.1 --local-ip 169.254.28.2 \
    --nickname keenen --cleanup-first --bypass-monitor-watchdog \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Round-trip back to LTD:
  python3 tomodachi_ltd_cltp_bridge.py mii-cltp-to-ltd MyMii_cltp_supply.bin \
    --base-ltd MyMii.ltd \
    --out roundtrip.ltd
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


MARK_CANVAS = b"\xa3\xa3\xa3\xa3"
MARK_UGC = b"\xa4\xa4\xa4\xa4"
MARK_NAME = b"\xa2\xa2\xa2\xa2"
MARK_THUMB = b"\xa5\xa5\xa5\xa5"

MII_BLOCK_LEN = 156
MII_RAW_LEN = 152
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4

CLTP_PREFIX = b"CLTP SUPPLY "
YB_MAGIC = b"YB\x07\x00"


class FormatError(Exception):
    pass


def u32le(b: bytes, off: int) -> int:
    return struct.unpack_from("<I", b, off)[0]


def p32le(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def hexdump(data: bytes, width=16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{x:02x}" for x in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(x) if 32 <= x <= 126 else "." for x in chunk)
        lines.append(f"{off:08x}  {hx}  |{asc}|")
    return "\n".join(lines)


def ascii_preview(data: bytes, limit=160) -> str:
    return "".join(chr(x) if 32 <= x <= 126 else "." for x in data[:limit])


def decode_utf16_fixed(raw: bytes) -> str:
    # Stop at first UTF-16 NUL.
    chars = []
    for i in range(0, len(raw) - 1, 2):
        code = raw[i] | (raw[i + 1] << 8)
        if code == 0:
            break
        chars.append(code)
    return bytes(bytearray(sum(([c & 0xff, c >> 8] for c in chars), []))).decode(
        "utf-16le", "replace"
    )


def encode_utf16_fixed(text: str, byte_len: int) -> bytes:
    raw = text.encode("utf-16le")
    if len(raw) > byte_len:
        raise FormatError(f"UTF-16 string {text!r} is too long for {byte_len} bytes")
    return raw + b"\x00" * (byte_len - len(raw))


def c_strings(data: bytes, min_len=3) -> list[dict[str, Any]]:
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


def split_cltp(data: bytes) -> tuple[bytes | None, bytes]:
    if not data.startswith(b"CLTP "):
        return None, data
    nul = data.find(b"\x00")
    if nul < 0:
        raise FormatError("CLTP header is missing NUL")
    return data[:nul + 1], data[nul + 1:]


def make_cltp_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode("ascii") + b"\x00"


def yb_records(payload: bytes) -> list[dict[str, Any]]:
    recs = []
    starts = []
    i = 0
    while True:
        off = payload.find(YB_MAGIC, i)
        if off < 0:
            break
        starts.append(off)
        i = off + 4

    for idx, off in enumerate(starts):
        next_off = starts[idx + 1] if idx + 1 < len(starts) else len(payload)
        rec = {
            "index": idx,
            "offset": off,
            "next_offset": next_off,
            "span_len": next_off - off,
        }
        if off + 32 <= len(payload):
            vals = struct.unpack_from("<IIIIIIII", payload, off)
            rec.update({
                "magic": f"0x{vals[0]:08x}",
                "u32_1": vals[1],
                "header_len": vals[2],
                "record_len": vals[3],
                "type_id": vals[4],
                "type_hex": f"0x{vals[4]:08x}",
                "u32_5": vals[5],
                "field_len": vals[6],
                "u32_7": vals[7],
            })
            text_off = off + 32
            end = payload.find(b"\x00", text_off)
            if end > text_off and end - text_off <= 256:
                raw = payload[text_off:end]
                if all(32 <= x <= 126 for x in raw):
                    rec["text_at_32"] = raw.decode("ascii", "replace")
        recs.append(rec)
    return recs


@dataclass
class LtdMii:
    version: int
    original_version: int
    has_canvas: bool
    has_ugc_tex: bool
    mii_block: bytes
    personality: bytes
    name: bytes
    pronounce: bytes
    sexuality: bytes
    canvas_tex: bytes
    ugc_tex: bytes

    @property
    def decoded_name(self) -> str:
        return decode_utf16_fixed(self.name)

    @property
    def decoded_pronounce(self) -> str:
        return decode_utf16_fixed(self.pronounce)

    @property
    def personality_values(self) -> list[int]:
        return list(struct.unpack("<18i", self.personality))

    def to_bytes(self) -> bytes:
        if len(self.mii_block) != MII_BLOCK_LEN:
            raise FormatError("miiBlock must be 156 bytes")
        if len(self.personality) != PERSONALITY_LEN:
            raise FormatError("personality must be 72 bytes")
        if len(self.name) != NAME_LEN:
            raise FormatError("name must be 64 bytes")
        if len(self.pronounce) != PRONOUNCE_LEN:
            raise FormatError("pronounce must be 128 bytes")
        if len(self.sexuality) != SEXUALITY_LEN:
            raise FormatError("sexuality must be 4 bytes")

        header = bytes([
            self.version & 0xff,
            1 if self.has_canvas else 0,
            1 if self.has_ugc_tex else 0,
            0,
        ])
        return b"".join([
            header,
            self.mii_block,
            self.personality,
            self.name,
            self.pronounce,
            self.sexuality,
            MARK_CANVAS,
            self.canvas_tex,
            MARK_UGC,
            self.ugc_tex,
        ])


def find_marker(buf: bytes, marker: bytes, start: int) -> int:
    return buf.find(marker, start)


def upgrade_ltd_to_v3(buf: bytes) -> bytes:
    # Direct port of repo's upgradeToV3 behavior.
    mii = list(buf)
    original_version = mii[0]
    del mii[4]
    if original_version == 2:
        mii.insert(427, 0)
        # find first A3 A3 A3
        def find_arr(arr, marker):
            for i in range(0, len(arr) - len(marker) + 1):
                if arr[i:i+len(marker)] == marker:
                    return i
            return -1
        def rfind_arr(arr, marker):
            for i in range(len(arr) - len(marker), -1, -1):
                if arr[i:i+len(marker)] == marker:
                    return i
            return -1
        canvas_marker = find_arr(mii, [0xa3, 0xa3, 0xa3])
        if canvas_marker < 0:
            raise FormatError("v2 LTD missing canvas marker")
        canvas_start = canvas_marker + 3
        ugc_marker = rfind_arr(mii, [0xa3, 0xa3, 0xa3])
        mii.insert(canvas_start, 0xa3)
        mii[ugc_marker + 1] = 0xa4
        mii[ugc_marker + 2] = 0xa4
        mii[ugc_marker + 3] = 0xa4
        mii.insert(ugc_marker + 3, 0xa4)
    mii[0] = 3
    return bytes(mii)


def decode_ltd_mii(data: bytes) -> LtdMii:
    if len(data) < 4:
        raise FormatError("invalid LTD file")
    original_version = data[0]
    version = original_version
    if version < 1 or version > 3:
        raise FormatError(f"unsupported LTD Mii version {version}")
    if version < 3:
        data = upgrade_ltd_to_v3(data)
        version = 3

    has_canvas = data[1] != 0
    has_ugc_tex = data[2] != 0
    p = 4
    if len(data) < p + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN:
        raise FormatError("LTD Mii is too small")

    mii_block = data[p:p + MII_BLOCK_LEN]
    p += MII_BLOCK_LEN
    personality = data[p:p + PERSONALITY_LEN]
    p += PERSONALITY_LEN
    name = data[p:p + NAME_LEN]
    p += NAME_LEN
    pronounce = data[p:p + PRONOUNCE_LEN]
    p += PRONOUNCE_LEN
    sexuality = data[p:p + SEXUALITY_LEN]
    p += SEXUALITY_LEN

    canvas_start = find_marker(data, MARK_CANVAS, p)
    if canvas_start < 0:
        raise FormatError("LTD Mii missing canvas marker")
    ugc_start = find_marker(data, MARK_UGC, canvas_start + 4)
    if ugc_start < 0:
        raise FormatError("LTD Mii missing ugc marker")

    return LtdMii(
        version=version,
        original_version=original_version,
        has_canvas=has_canvas,
        has_ugc_tex=has_ugc_tex,
        mii_block=mii_block,
        personality=personality,
        name=name,
        pronounce=pronounce,
        sexuality=sexuality,
        canvas_tex=data[canvas_start + 4:ugc_start],
        ugc_tex=data[ugc_start + 4:],
    )


def locate_cltp_mii_block(payload: bytes) -> dict[str, Any]:
    """
    Locate the embedded 156-byte miiBlock inside a CLTP Mii transfer.

    The repo's miiBlock begins:
      98 00 00 00 + 152 raw bytes

    In your capture, the UTF-16 internal Mii name was visible at miiBlock+0x18.
    """
    candidates = []
    for off in range(0, len(payload) - MII_BLOCK_LEN + 1):
        if payload[off:off+4] != p32le(MII_RAW_LEN):
            continue
        name = decode_utf16_fixed(payload[off + 0x18:off + 0x18 + 20])
        # Score candidates near YB mii record and with readable or zero name.
        score = 0
        if name:
            score += 10
        if any(32 <= x <= 126 or x == 0 for x in payload[off+0x18:off+0x18+20]):
            score += 2
        # Prefer offsets after first two YB headers and before first clothing string area.
        if 0x70 <= off <= 0x140:
            score += 6
        candidates.append({
            "offset": off,
            "name_guess": name,
            "score": score,
            "head_hex": payload[off:off+32].hex(),
        })
    if not candidates:
        raise FormatError("Could not find embedded miiBlock length marker 0x98 in CLTP payload")
    candidates.sort(key=lambda c: c["score"], reverse=True)
    return candidates[0]


def fixed_replace_all(buf: bytearray, old: bytes, new: bytes, *, allow_truncate=False) -> int:
    if not old:
        return 0
    count = 0
    start = 0
    while True:
        off = bytes(buf).find(old, start)
        if off < 0:
            break
        if len(new) > len(old):
            if not allow_truncate:
                raise FormatError(
                    f"Replacement {new!r} is longer than old field {old!r}. "
                    "Use --allow-truncate or choose shorter display text."
                )
            rep = new[:len(old)]
        else:
            rep = new + b"\x00" * (len(old) - len(new))
        buf[off:off+len(old)] = rep
        count += 1
        start = off + len(old)
    return count


def patch_visible_names(payload: bytearray, old_name: str, new_name: str, *, allow_truncate=False) -> dict[str, int]:
    changes = {}

    # ASCII visible fields. These are CLTP display strings, not the raw Mii block.
    # If the new display name is longer than the old template field, allow the
    # caller to choose truncation. Otherwise refuse to avoid shifting unknown data.
    changes["ascii"] = fixed_replace_all(
        payload,
        old_name.encode("utf-8"),
        new_name.encode("utf-8"),
        allow_truncate=allow_truncate,
    )

    # Fixed Mii Maker UTF-16 name slots are 10 chars = 20 bytes.
    # The template display name can be longer than 10 chars ("Blue Pikman" is 11),
    # so old-name search must use old_name[:10], not old_name.
    old10 = old_name[:10]
    new10 = new_name[:10]
    old32 = old_name[:32]
    new32 = new_name[:32]

    changes["utf16_10"] = fixed_replace_all(
        payload,
        encode_utf16_fixed(old10, 20),
        encode_utf16_fixed(new10, 20),
        allow_truncate=True,
    )
    changes["utf16_32"] = fixed_replace_all(
        payload,
        encode_utf16_fixed(old32, 64),
        encode_utf16_fixed(new32, 64),
        allow_truncate=True,
    )
    return changes


def primary_visible_name(payload: bytes) -> str:
    strs = c_strings(payload)
    # In your Mii template, first string is UUID, second is display name.
    non_uuid = []
    for s in strs:
        t = s["text"]
        if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", t):
            continue
        if 2 <= len(t) <= 32:
            non_uuid.append(t)
    return non_uuid[0] if non_uuid else ""


def rebuild_cltp_with_ltd(template_cltp: bytes, ltd: LtdMii, *, display_name: str | None, allow_truncate=False) -> tuple[bytes, dict[str, Any]]:
    header, payload = split_cltp(template_cltp)
    if header is None:
        raise FormatError("template is not a CLTP file")
    payload_buf = bytearray(payload)
    dst = locate_cltp_mii_block(payload)
    dst_off = dst["offset"]

    old_display = primary_visible_name(payload)
    new_display = display_name or ltd.decoded_name or "Mii"

    # 1: Copy exact 156-byte miiBlock. This includes core Mii appearance,
    # gender/sex, voice-ish Mii Maker fields, raw internal name, creator fields,
    # and other embedded raw Mii data.
    payload_buf[dst_off:dst_off + MII_BLOCK_LEN] = ltd.mii_block

    # 2: Patch visible CLTP transfer strings to match LTD name. This is the
    # transfer "header" users see in the receive UI.
    visible_changes = {}
    if old_display and new_display:
        visible_changes = patch_visible_names(payload_buf, old_display, new_display, allow_truncate=allow_truncate)

    # 3: Patch any "no name" internal placeholder to LTD name too.
    try:
        no_name_20 = encode_utf16_fixed("no name", 20)
        new_20 = encode_utf16_fixed(new_display[:10], 20)
        visible_changes["no_name_utf16_10"] = fixed_replace_all(payload_buf, no_name_20, new_20, allow_truncate=True)
    except Exception:
        pass

    # 4: CLTP payload length unchanged because all patches are fixed-size.
    out = make_cltp_header(len(payload_buf)) + bytes(payload_buf)

    meta = {
        "old_cltp_header": header.decode("ascii", "replace"),
        "new_cltp_header": make_cltp_header(len(payload_buf)).decode("ascii", "replace"),
        "old_visible_name": old_display,
        "new_visible_name": new_display,
        "mii_block_dst_payload_offset": dst_off,
        "old_dst_name_guess": dst.get("name_guess"),
        "copied_ltd_fields": {
            "mii_block_156": True,
            "personality_72": "LTD preserves this; CLTP template has no confirmed 72-byte personality slot, so not blindly injected",
            "name_64": "used to update visible CLTP strings and internal miiBlock name when present",
            "pronounce_128": "LTD preserves this; CLTP template has no confirmed pronunciation slot",
            "sexuality_4": "LTD preserves this; CLTP template has no confirmed dating-pref slot",
            "canvas_ugc_textures": "not part of the captured Mii CLTP template",
        },
        "ltd": ltd_summary(ltd),
        "visible_changes": visible_changes,
        "payload_len": len(payload_buf),
    }
    return out, meta


def ltd_summary(ltd: LtdMii) -> dict[str, Any]:
    return {
        "version": ltd.version,
        "original_version": ltd.original_version,
        "has_canvas": ltd.has_canvas,
        "has_ugc_tex": ltd.has_ugc_tex,
        "name": ltd.decoded_name,
        "pronounce": ltd.decoded_pronounce,
        "sexuality_hex": ltd.sexuality.hex(),
        "sexuality_bytes": list(ltd.sexuality),
        "personality_values": ltd.personality_values,
        "mii_block_len": len(ltd.mii_block),
        "canvas_len": len(ltd.canvas_tex),
        "ugc_len": len(ltd.ugc_tex),
        "mii_block_head": ltd.mii_block[:32].hex(),
    }


def cltp_summary(data: bytes) -> dict[str, Any]:
    header, payload = split_cltp(data)
    recs = yb_records(payload)
    mii_loc = None
    try:
        mii_loc = locate_cltp_mii_block(payload)
    except Exception as e:
        mii_loc = {"error": str(e)}
    return {
        "is_cltp": header is not None,
        "header": header.decode("ascii", "replace") if header else None,
        "payload_len": len(payload),
        "visible_name_guess": primary_visible_name(payload),
        "mii_block_location": mii_loc,
        "strings": c_strings(payload)[:200],
        "yb_records": recs,
    }


@dataclass
class LtdUgc:
    kind_index: int
    fields_and_vectors: bytes
    names_block: bytes
    canvas_tex: bytes
    ugc_tex: bytes
    thumb_tex: bytes


def decode_ltd_ugc(data: bytes) -> LtdUgc:
    if len(data) < 4:
        raise FormatError("invalid UGC LTD file")
    kind = data[0]
    name_start = data.find(MARK_NAME, 4)
    if name_start < 0:
        raise FormatError("UGC LTD missing name marker")
    canvas_start = data.find(MARK_CANVAS, name_start + 4)
    if canvas_start < 0:
        raise FormatError("UGC LTD missing canvas marker")
    ugc_start = data.find(MARK_UGC, canvas_start + 4)
    if ugc_start < 0:
        raise FormatError("UGC LTD missing ugc marker")
    thumb_start = data.find(MARK_THUMB, ugc_start + 4)
    if thumb_start < 0:
        raise FormatError("UGC LTD missing thumb marker")
    return LtdUgc(
        kind_index=kind,
        fields_and_vectors=data[4:name_start],
        names_block=data[name_start + 4:canvas_start],
        canvas_tex=data[canvas_start + 4:ugc_start],
        ugc_tex=data[ugc_start + 4:thumb_start],
        thumb_tex=data[thumb_start + 4:],
    )


def ugc_summary(u: LtdUgc) -> dict[str, Any]:
    return {
        "kind_index": u.kind_index,
        "fields_and_vectors_len": len(u.fields_and_vectors),
        "names_block_len": len(u.names_block),
        "canvas_len": len(u.canvas_tex),
        "ugc_len": len(u.ugc_tex),
        "thumb_len": len(u.thumb_tex),
        "names_strings_utf16_candidates": scan_utf16_candidates(u.names_block),
        "names_strings_ascii_candidates": c_strings(u.names_block),
    }


def scan_utf16_candidates(data: bytes) -> list[dict[str, Any]]:
    out = []
    i = 0
    while i < len(data) - 4:
        chars = []
        j = i
        while j + 1 < len(data):
            code = data[j] | (data[j+1] << 8)
            if code == 0:
                break
            if 32 <= code <= 0x7e:
                chars.append(chr(code))
                j += 2
            else:
                break
        if len(chars) >= 3:
            out.append({"offset": i, "text": "".join(chars), "chars": len(chars)})
            i = j + 2
        else:
            i += 1
    return out


def rebuild_item_cltp_with_ugc(template_cltp: bytes, ugc: LtdUgc, *, display_name: str | None, allow_truncate=False) -> tuple[bytes, dict[str, Any]]:
    """
    Conservative UGC/item transplant:
      - CLTP item transfer format is more varied than Mii.
      - We do not blindly inject texture blobs into unknown places.
      - We update visible item strings and write a manifest containing exact LTD UGC data.
      - If the CLTP template already contains MARK_NAME/MARK_CANVAS/MARK_UGC/MARK_THUMB,
        replace those sections 1:1.
    """
    header, payload = split_cltp(template_cltp)
    if header is None:
        raise FormatError("template is not CLTP")
    buf = bytearray(payload)
    old_name = primary_visible_name(payload)
    new_name = display_name

    if not new_name:
        utf16s = scan_utf16_candidates(ugc.names_block)
        new_name = utf16s[0]["text"] if utf16s else old_name or "Item"

    changes = {}
    if old_name and new_name:
        changes["visible"] = patch_visible_names(buf, old_name, new_name, allow_truncate=allow_truncate)

    # Replace embedded marker sections only if template has the same LTD UGC markers.
    marker_mode = False
    ns = bytes(buf).find(MARK_NAME)
    cs = bytes(buf).find(MARK_CANVAS, ns + 4) if ns >= 0 else -1
    us = bytes(buf).find(MARK_UGC, cs + 4) if cs >= 0 else -1
    ts = bytes(buf).find(MARK_THUMB, us + 4) if us >= 0 else -1
    if ns >= 0 and cs >= 0 and us >= 0 and ts >= 0:
        marker_mode = True
        prefix = bytes(buf[:ns])
        suffix = bytes(buf[ts + 4:])
        rebuilt = b"".join([
            prefix,
            MARK_NAME,
            ugc.names_block,
            MARK_CANVAS,
            ugc.canvas_tex,
            MARK_UGC,
            ugc.ugc_tex,
            MARK_THUMB,
            ugc.thumb_tex,
            suffix,
        ])
        buf = bytearray(rebuilt)

    out = make_cltp_header(len(buf)) + bytes(buf)
    meta = {
        "old_visible_name": old_name,
        "new_visible_name": new_name,
        "marker_mode_rebuilt": marker_mode,
        "ugc": ugc_summary(ugc),
        "changes": changes,
        "note": "If marker_mode_rebuilt is false, this updated visible strings only; use a matching UGC CLTP template for full texture/field injection.",
    }
    return out, meta


def cmd_inspect_ltd_mii(args):
    ltd = decode_ltd_mii(Path(args.ltd).read_bytes())
    print(json.dumps(ltd_summary(ltd), indent=2))


def cmd_inspect_cltp(args):
    data = Path(args.cltp).read_bytes()
    summary = cltp_summary(data)
    out = Path(args.out) if args.out else None
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "cltp_summary.json").write_text(json.dumps(summary, indent=2, default=str))
        header, payload = split_cltp(data)
        (out / "payload_head.txt").write_text(hexdump(payload[:4096]))
        print("[out]", out)
    print(json.dumps(summary, indent=2, default=str)[:12000])


def cmd_mii_ltd_to_cltp(args):
    template = Path(args.template_cltp).read_bytes()
    ltd = decode_ltd_mii(Path(args.ltd).read_bytes())
    out_data, meta = rebuild_cltp_with_ltd(
        template,
        ltd,
        display_name=args.name,
        allow_truncate=args.allow_truncate,
    )
    Path(args.out).write_bytes(out_data)
    meta_path = Path(args.out).with_suffix(Path(args.out).suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    print(json.dumps(meta, indent=2, default=str))
    print("[out]", args.out)
    print("[meta]", meta_path)


def cmd_mii_cltp_to_ltd(args):
    data = Path(args.cltp).read_bytes()
    header, payload = split_cltp(data)
    if header is None:
        raise FormatError("input is not CLTP")

    loc = locate_cltp_mii_block(payload)
    mii_block = payload[loc["offset"]:loc["offset"] + MII_BLOCK_LEN]
    name_guess = args.name or primary_visible_name(payload) or loc.get("name_guess") or "Mii"

    if args.base_ltd:
        base = decode_ltd_mii(Path(args.base_ltd).read_bytes())
        ltd = LtdMii(
            version=3,
            original_version=base.original_version,
            has_canvas=base.has_canvas,
            has_ugc_tex=base.has_ugc_tex,
            mii_block=mii_block,
            personality=base.personality,
            name=encode_utf16_fixed(name_guess, NAME_LEN),
            pronounce=base.pronounce,
            sexuality=base.sexuality,
            canvas_tex=base.canvas_tex,
            ugc_tex=base.ugc_tex,
        )
        source = "base-ltd supplied: copied CLTP miiBlock, kept base personality/pronounce/sexuality/textures"
    else:
        ltd = LtdMii(
            version=3,
            original_version=3,
            has_canvas=False,
            has_ugc_tex=False,
            mii_block=mii_block,
            personality=b"\x00" * PERSONALITY_LEN,
            name=encode_utf16_fixed(name_guess, NAME_LEN),
            pronounce=b"\x00" * PRONOUNCE_LEN,
            sexuality=b"\x00" * SEXUALITY_LEN,
            canvas_tex=b"",
            ugc_tex=b"",
        )
        source = "no base-ltd: CLTP does not expose confirmed full LTD metadata, so personality/pronounce/sexuality are zeroed"

    out = ltd.to_bytes()
    Path(args.out).write_bytes(out)
    meta = {
        "source": source,
        "cltp_mii_block_offset": loc["offset"],
        "name": name_guess,
        "ltd": ltd_summary(ltd),
    }
    meta_path = Path(args.out).with_suffix(Path(args.out).suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    print(json.dumps(meta, indent=2, default=str))
    print("[out]", args.out)
    print("[meta]", meta_path)


def cmd_patch_cltp_visible(args):
    data = Path(args.cltp).read_bytes()
    header, payload = split_cltp(data)
    if header is None:
        raise FormatError("input is not CLTP")
    buf = bytearray(payload)
    changes = patch_visible_names(buf, args.old, args.new, allow_truncate=args.allow_truncate)
    out = make_cltp_header(len(buf)) + bytes(buf)
    Path(args.out).write_bytes(out)
    print(json.dumps({"changes": changes, "out": args.out}, indent=2))


def cmd_inspect_ltd_ugc(args):
    u = decode_ltd_ugc(Path(args.ltd).read_bytes())
    print(json.dumps(ugc_summary(u), indent=2, default=str))


def cmd_item_ltd_to_cltp(args):
    template = Path(args.template_cltp).read_bytes()
    ugc = decode_ltd_ugc(Path(args.ltd_ugc).read_bytes())
    out_data, meta = rebuild_item_cltp_with_ugc(
        template,
        ugc,
        display_name=args.name,
        allow_truncate=args.allow_truncate,
    )
    Path(args.out).write_bytes(out_data)
    meta_path = Path(args.out).with_suffix(Path(args.out).suffix + ".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, default=str))
    print(json.dumps(meta, indent=2, default=str))
    print("[out]", args.out)
    print("[meta]", meta_path)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("inspect-ltd-mii")
    p.add_argument("ltd")
    p.set_defaults(func=cmd_inspect_ltd_mii)

    p = sub.add_parser("inspect-cltp")
    p.add_argument("cltp")
    p.add_argument("--out")
    p.set_defaults(func=cmd_inspect_cltp)

    p = sub.add_parser("mii-ltd-to-cltp")
    p.add_argument("template_cltp")
    p.add_argument("ltd")
    p.add_argument("--name")
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_mii_ltd_to_cltp)

    p = sub.add_parser("mii-cltp-to-ltd")
    p.add_argument("cltp")
    p.add_argument("--base-ltd", help="recommended: preserves personality/pronounce/sexuality/textures if CLTP lacks them")
    p.add_argument("--name")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_mii_cltp_to_ltd)

    p = sub.add_parser("patch-cltp-visible")
    p.add_argument("cltp")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_patch_cltp_visible)

    p = sub.add_parser("inspect-ltd-ugc")
    p.add_argument("ltd")
    p.set_defaults(func=cmd_inspect_ltd_ugc)

    p = sub.add_parser("item-ltd-to-cltp")
    p.add_argument("template_cltp")
    p.add_argument("ltd_ugc")
    p.add_argument("--name")
    p.add_argument("--allow-truncate", action="store_true")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_item_ltd_to_cltp)

    args = ap.parse_args()
    try:
        args.func(args)
    except FormatError as e:
        raise SystemExit(f"[format-error] {e}")


if __name__ == "__main__":
    main()
