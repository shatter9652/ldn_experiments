#!/usr/bin/env python3
"""
tomodachi_ugc_editor_gui.py

Simple GUI editor for Tomodachi Life UGC captures.

Supports opening:
  - UGC LTD containers: .ltdc, .ltdg, .ltdf, .ltdi, .ltde, .ltdo, .ltdl
  - CLTP transfer bins containing UGC/goods/media/custom item data

For LTD containers:
  - detects kind
  - edits name/pronunciation
  - for Goods: edits goods text/pronunciation and GoodsType field
  - replaces embedded canvas.zs / ugctex.zs / thumb.zs
  - saves as .ltd*

For CLTP transfer bins:
  - detects CLTP header/payload
  - classifies transfer
  - if it contains an embedded LTD-style UGC container, edits that container inside the CLTP
  - for non-container goods/media CLTPs, patches fixed-width visible strings only:
      title / island / creator-ish slots
  - preserves payload length unless you explicitly replace a same-size container
  - saves sendable .bin

This is intentionally structure-safe:
  - no UUID randomization
  - no record-length shifting unless replacing same-size blob
  - no unsupported PNG -> ugctex conversion

Run:
  python3 tomodachi_ugc_editor_gui.py
  python3 tomodachi_ugc_editor_gui.py tomodachi_sorted_v6/ugc/goods/game/file.bin
"""

from __future__ import annotations

import json
import re
import struct
import sys
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


MARK_NAME = b"\xa2\xa2\xa2\xa2"
MARK_CANVAS = b"\xa3\xa3\xa3\xa3"
MARK_UGC = b"\xa4\xa4\xa4\xa4"
MARK_THUMB = b"\xa5\xa5\xa5\xa5"
YB_MAGIC = b"YB\x07\x00"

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


def safe_filename(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9._ -]+", "_", s).strip(" .")
    return s or "UGC"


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
    return raw + b"\x00" * (byte_len - len(raw))


def split_cltp(data: bytes):
    if not data.startswith(b"CLTP "):
        return None, bytearray(data)
    nul = data.find(b"\x00")
    if nul < 0:
        raise ValueError("CLTP header missing NUL")
    return data[:nul + 1], bytearray(data[nul + 1:])


def make_cltp_header(payload_len: int) -> bytes:
    return f"CLTP SUPPLY 0x{payload_len:x}".encode("ascii") + b"\x00"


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
                    "length": j - i,
                    "text": data[i:j].decode("ascii", "replace"),
                    "nul_after": j < len(data) and data[j] == 0,
                })
            i = j
        else:
            i += 1
    return out


def patch_ascii_fixed(buf: bytearray, offset: int, length: int, text: str):
    raw = text.encode("utf-8", "replace")
    trunc = False
    if len(raw) > length:
        raw = raw[:length]
        trunc = True
    buf[offset:offset + length] = raw + b"\x00" * (length - len(raw))
    return trunc


class UgcContainer:
    def __init__(self, kind, fields, names, canvas, ugctex, thumb):
        self.kind = kind
        self.fields = bytearray(fields)
        self.names = bytearray(names)
        self.canvas = bytearray(canvas)
        self.ugctex = bytearray(ugctex)
        self.thumb = bytearray(thumb)

    @property
    def kind_index(self):
        return UGC_KINDS.index(self.kind)

    def encode(self):
        return b"".join([
            bytes([self.kind_index, 0, 0, 0]),
            bytes(self.fields),
            MARK_NAME,
            bytes(self.names),
            MARK_CANVAS,
            bytes(self.canvas),
            MARK_UGC,
            bytes(self.ugctex),
            MARK_THUMB,
            bytes(self.thumb),
        ])

    @staticmethod
    def decode(data: bytes):
        if len(data) < 4:
            raise ValueError("UGC data too small")
        idx = data[0]
        if idx >= len(UGC_KINDS):
            raise ValueError(f"bad UGC kind index {idx}")
        kind = UGC_KINDS[idx]
        a2 = data.find(MARK_NAME, 4)
        a3 = data.find(MARK_CANVAS, a2 + 4) if a2 >= 0 else -1
        a4 = data.find(MARK_UGC, a3 + 4) if a3 >= 0 else -1
        a5 = data.find(MARK_THUMB, a4 + 4) if a4 >= 0 else -1
        if min(a2, a3, a4, a5) < 0:
            raise ValueError("missing UGC markers")
        return UgcContainer(
            kind,
            data[4:a2],
            data[a2 + 4:a3],
            data[a3 + 4:a4],
            data[a4 + 4:a5],
            data[a5 + 4:],
        )

    def names_info(self):
        out = {
            "name": decode_utf16_fixed(self.names[0:128]),
            "pronounce": decode_utf16_fixed(self.names[128:256]) if len(self.names) >= 256 else "",
        }
        if self.kind == "Goods":
            out["goods_text"] = decode_utf16_fixed(self.names[256:320]) if len(self.names) >= 320 else ""
            out["goods_pronounce"] = decode_utf16_fixed(self.names[320:448]) if len(self.names) >= 448 else ""
        return out

    def set_names(self, name, pronounce, goods_text="", goods_pronounce=""):
        if self.kind == "Goods":
            self.names = bytearray(
                encode_utf16_fixed(name, 128) +
                encode_utf16_fixed(pronounce or name, 128) +
                encode_utf16_fixed(goods_text, 64) +
                encode_utf16_fixed(goods_pronounce or goods_text, 128)
            )
        else:
            self.names = bytearray(
                encode_utf16_fixed(name, 128) +
                encode_utf16_fixed(pronounce or name, 128)
            )

    def goods_type(self):
        if self.kind != "Goods" or len(self.fields) < 4:
            return None
        v = struct.unpack_from("<I", self.fields, 0)[0]
        return GOODS_TYPE[v] if 0 <= v < len(GOODS_TYPE) else f"Unknown({v})"

    def set_goods_type(self, goods_type):
        if self.kind != "Goods":
            return
        if goods_type not in GOODS_TYPE:
            return
        if len(self.fields) < 4:
            self.fields += b"\x00" * (4 - len(self.fields))
        struct.pack_into("<I", self.fields, 0, GOODS_TYPE.index(goods_type))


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

        next_yb = payload.find(YB_MAGIC, a5 + 4)
        end = next_yb if next_yb > a5 else len(payload)

        for start in range(max(0, a2 - 512), a2):
            if start + 4 <= len(payload) and payload[start + 1:start + 4] == b"\x00\x00\x00" and payload[start] < len(UGC_KINDS):
                try:
                    container = UgcContainer.decode(payload[start:end])
                except Exception:
                    continue
                hit = {
                    "offset": start,
                    "end": end,
                    "length": end - start,
                    "container": container,
                    "score": end - start,
                }
                if best is None or hit["score"] > best["score"]:
                    best = hit
        pos = a2 + 4
    return best


def human_slots(payload: bytes):
    uuid_rx = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    slots = []
    for s in ascii_strings(payload):
        t = s["text"]
        if uuid_rx.match(t):
            continue
        if len(t) > 80:
            continue
        alpha = sum(ch.isalpha() for ch in t)
        if alpha == 0 and not any(ch.isdigit() for ch in t):
            continue
        if not s["nul_after"] and s["offset"] > 0x500:
            continue
        slots.append(s)
        if len(slots) >= 12:
            break
    return slots


class UgcEditor(tk.Tk):
    def __init__(self, initial=None):
        super().__init__()
        self.title("Tomodachi UGC Editor")
        self.geometry("920x700")

        self.path = None
        self.header = None
        self.payload = None
        self.raw_ltd = None
        self.ugc_hit = None
        self.container = None
        self.mode = None
        self.slots = []

        self.var_file = tk.StringVar(value="No file loaded")
        self.var_mode = tk.StringVar(value="")
        self.var_kind = tk.StringVar(value="")
        self.var_name = tk.StringVar(value="")
        self.var_pronounce = tk.StringVar(value="")
        self.var_goods_text = tk.StringVar(value="")
        self.var_goods_pronounce = tk.StringVar(value="")
        self.var_goods_type = tk.StringVar(value="Other")
        self.var_slot0 = tk.StringVar(value="")
        self.var_slot1 = tk.StringVar(value="")
        self.var_slot2 = tk.StringVar(value="")
        self.var_slot3 = tk.StringVar(value="")

        self.make_ui()
        if initial:
            self.open_path(Path(initial))

    def make_ui(self):
        menubar = tk.Menu(self)
        fm = tk.Menu(menubar, tearoff=False)
        fm.add_command(label="Open...", command=self.open_dialog)
        fm.add_command(label="Save As...", command=self.save_dialog)
        fm.add_separator()
        fm.add_command(label="Export sidecars...", command=self.export_sidecars)
        fm.add_command(label="Import canvas.zs...", command=lambda: self.import_sidecar("canvas"))
        fm.add_command(label="Import ugctex.zs...", command=lambda: self.import_sidecar("ugctex"))
        fm.add_command(label="Import thumb.zs...", command=lambda: self.import_sidecar("thumb"))
        fm.add_separator()
        fm.add_command(label="Quit", command=self.destroy)
        menubar.add_cascade(label="File", menu=fm)
        self.config(menu=menubar)

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        ttk.Label(top, textvariable=self.var_file).pack(anchor="w")
        ttk.Label(top, textvariable=self.var_mode).pack(anchor="w")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        main = ttk.Frame(nb, padding=10)
        nb.add(main, text="Editor")

        row = 0
        ttk.Label(main, text="Kind").grid(row=row, column=0, sticky="w")
        ttk.Entry(main, textvariable=self.var_kind, state="readonly", width=28).grid(row=row, column=1, sticky="we", padx=6)
        ttk.Label(main, text="Goods type").grid(row=row, column=2, sticky="w")
        ttk.Combobox(main, textvariable=self.var_goods_type, values=GOODS_TYPE, width=20).grid(row=row, column=3, sticky="we", padx=6)
        row += 1

        for label, var in [
            ("Name/title", self.var_name),
            ("Pronunciation", self.var_pronounce),
            ("Goods text", self.var_goods_text),
            ("Goods pronunciation", self.var_goods_pronounce),
        ]:
            ttk.Label(main, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(main, textvariable=var, width=60).grid(row=row, column=1, columnspan=3, sticky="we", padx=6, pady=3)
            row += 1

        ttk.Separator(main).grid(row=row, column=0, columnspan=4, sticky="we", pady=12)
        row += 1

        ttk.Label(main, text="CLTP visible slots (for non-LTD goods/media)").grid(row=row, column=0, columnspan=4, sticky="w")
        row += 1
        for label, var in [
            ("Slot 0 title", self.var_slot0),
            ("Slot 1 island/creator", self.var_slot1),
            ("Slot 2 creator/type", self.var_slot2),
            ("Slot 3 extra", self.var_slot3),
        ]:
            ttk.Label(main, text=label).grid(row=row, column=0, sticky="w", pady=3)
            ttk.Entry(main, textvariable=var, width=60).grid(row=row, column=1, columnspan=3, sticky="we", padx=6, pady=3)
            row += 1

        btns = ttk.Frame(main)
        btns.grid(row=row, column=0, columnspan=4, sticky="we", pady=10)
        ttk.Button(btns, text="Apply fields", command=self.apply_fields).pack(side="left", padx=4)
        ttk.Button(btns, text="Save As...", command=self.save_dialog).pack(side="left", padx=4)
        ttk.Button(btns, text="Export sidecars", command=self.export_sidecars).pack(side="left", padx=4)

        main.columnconfigure(1, weight=1)
        main.columnconfigure(3, weight=1)

        info_tab = ttk.Frame(nb, padding=8)
        nb.add(info_tab, text="Info")
        self.info = tk.Text(info_tab, wrap="word")
        self.info.pack(fill="both", expand=True)

    def log_info(self, obj):
        self.info.delete("1.0", "end")
        self.info.insert("end", json.dumps(obj, indent=2, default=str))

    def open_dialog(self):
        path = filedialog.askopenfilename(
            title="Open UGC LTD or CLTP bin",
            filetypes=[
                ("Tomodachi files", "*.bin *.ltdc *.ltdg *.ltdf *.ltdi *.ltde *.ltdo *.ltdl"),
                ("All files", "*.*"),
            ],
        )
        if path:
            self.open_path(Path(path))

    def open_path(self, path: Path):
        data = path.read_bytes()
        self.path = path
        self.header, self.payload = split_cltp(data)

        self.ugc_hit = None
        self.container = None
        self.raw_ltd = None
        self.slots = []

        if self.header is not None:
            self.mode = "CLTP"
            self.ugc_hit = locate_ugc_container(bytes(self.payload))
            if self.ugc_hit:
                self.container = self.ugc_hit["container"]
            self.slots = human_slots(bytes(self.payload))
        else:
            try:
                self.container = UgcContainer.decode(data)
                self.raw_ltd = bytearray(data)
                self.mode = "LTD"
            except Exception as e:
                messagebox.showerror("Open failed", f"Not a supported UGC LTD/CLTP: {e}")
                return

        self.populate_fields()

    def populate_fields(self):
        self.var_file.set(str(self.path))
        self.var_mode.set(f"Mode: {self.mode}")
        self.var_slot0.set("")
        self.var_slot1.set("")
        self.var_slot2.set("")
        self.var_slot3.set("")

        info = {
            "path": str(self.path),
            "mode": self.mode,
            "has_embedded_ugc_container": bool(self.container),
            "slots": self.slots,
        }

        if self.header:
            info["cltp_header"] = self.header.decode("ascii", "replace").rstrip("\x00")
            info["payload_len"] = len(self.payload)

        if self.container:
            ni = self.container.names_info()
            self.var_kind.set(self.container.kind)
            self.var_name.set(ni.get("name", ""))
            self.var_pronounce.set(ni.get("pronounce", ""))
            self.var_goods_text.set(ni.get("goods_text", ""))
            self.var_goods_pronounce.set(ni.get("goods_pronounce", ""))
            if self.container.kind == "Goods":
                gt = self.container.goods_type()
                self.var_goods_type.set(gt if gt in GOODS_TYPE else "Other")
            else:
                self.var_goods_type.set("Other")
            info["container"] = {
                "kind": self.container.kind,
                "kind_index": self.container.kind_index,
                "names": ni,
                "fields_len": len(self.container.fields),
                "canvas_len": len(self.container.canvas),
                "ugctex_len": len(self.container.ugctex),
                "thumb_len": len(self.container.thumb),
                "offset": self.ugc_hit["offset"] if self.ugc_hit else 0,
                "end": self.ugc_hit["end"] if self.ugc_hit else len(self.raw_ltd or b""),
            }
        elif self.mode == "CLTP":
            self.var_kind.set("CLTP goods/media")
            self.var_name.set(self.slots[0]["text"] if len(self.slots) > 0 else "")
            self.var_pronounce.set("")
            self.var_goods_text.set("")
            self.var_goods_pronounce.set("")
            self.var_goods_type.set("Other")

        for i, var in enumerate([self.var_slot0, self.var_slot1, self.var_slot2, self.var_slot3]):
            if i < len(self.slots):
                var.set(self.slots[i]["text"])

        self.log_info(info)

    def apply_fields(self):
        if self.container:
            self.container.set_names(
                self.var_name.get(),
                self.var_pronounce.get(),
                self.var_goods_text.get(),
                self.var_goods_pronounce.get(),
            )
            if self.container.kind == "Goods":
                self.container.set_goods_type(self.var_goods_type.get())

            if self.mode == "CLTP":
                new_container = self.container.encode()
                old_len = self.ugc_hit["end"] - self.ugc_hit["offset"]
                if len(new_container) != old_len:
                    messagebox.showerror(
                        "Size changed",
                        f"Edited UGC container size changed {old_len} -> {len(new_container)}.\n"
                        "This GUI only saves same-size CLTP edits safely."
                    )
                    return
                self.payload[self.ugc_hit["offset"]:self.ugc_hit["end"]] = new_container
            else:
                self.raw_ltd = bytearray(self.container.encode())

        elif self.mode == "CLTP":
            vals = [self.var_slot0.get(), self.var_slot1.get(), self.var_slot2.get(), self.var_slot3.get()]
            for i, text in enumerate(vals):
                if i < len(self.slots) and text:
                    s = self.slots[i]
                    patch_ascii_fixed(self.payload, s["offset"], s["length"], text)

        self.populate_fields()
        messagebox.showinfo("Applied", "Fields applied in memory. Use Save As to write the file.")

    def save_dialog(self):
        if self.mode is None:
            return
        self.apply_fields_no_popup()

        default = "edited.bin"
        if self.mode == "LTD" and self.container:
            default = f"{safe_filename(self.var_name.get())}{EXTENSIONS[self.container.kind]}"
        elif self.mode == "CLTP":
            default = f"{safe_filename(self.var_name.get() or 'transfer')}_transfer.bin"

        path = filedialog.asksaveasfilename(title="Save As", initialfile=default)
        if not path:
            return
        self.save_path(Path(path))

    def apply_fields_no_popup(self):
        if self.container:
            self.container.set_names(
                self.var_name.get(),
                self.var_pronounce.get(),
                self.var_goods_text.get(),
                self.var_goods_pronounce.get(),
            )
            if self.container.kind == "Goods":
                self.container.set_goods_type(self.var_goods_type.get())
            if self.mode == "CLTP":
                new_container = self.container.encode()
                old_len = self.ugc_hit["end"] - self.ugc_hit["offset"]
                if len(new_container) == old_len:
                    self.payload[self.ugc_hit["offset"]:self.ugc_hit["end"]] = new_container
            else:
                self.raw_ltd = bytearray(self.container.encode())
        elif self.mode == "CLTP":
            vals = [self.var_slot0.get(), self.var_slot1.get(), self.var_slot2.get(), self.var_slot3.get()]
            for i, text in enumerate(vals):
                if i < len(self.slots) and text:
                    s = self.slots[i]
                    patch_ascii_fixed(self.payload, s["offset"], s["length"], text)

    def save_path(self, path: Path):
        if self.mode == "CLTP":
            data = make_cltp_header(len(self.payload)) + bytes(self.payload)
        elif self.mode == "LTD":
            data = bytes(self.raw_ltd if self.raw_ltd is not None else self.container.encode())
        else:
            return

        path.write_bytes(data)
        meta = {
            "source": str(self.path),
            "out": str(path),
            "mode": self.mode,
            "kind": self.container.kind if self.container else self.var_kind.get(),
            "name": self.var_name.get(),
            "note": "Structure-safe edit. CLTP sizes preserved unless file was standalone LTD.",
        }
        path.with_suffix(path.suffix + ".meta.json").write_text(json.dumps(meta, indent=2))
        messagebox.showinfo("Saved", f"Saved:\n{path}")

    def import_sidecar(self, which):
        if not self.container:
            messagebox.showerror("No UGC container", "This file has no embedded LTD-style UGC container.")
            return
        path = filedialog.askopenfilename(title=f"Import {which}.zs", filetypes=[("ZS files", "*.zs"), ("All files", "*.*")])
        if not path:
            return
        data = Path(path).read_bytes()
        if which == "canvas":
            self.container.canvas = bytearray(data)
        elif which == "ugctex":
            self.container.ugctex = bytearray(data)
        elif which == "thumb":
            self.container.thumb = bytearray(data)
        messagebox.showinfo("Imported", f"Imported {which}: {len(data)} bytes")

    def export_sidecars(self):
        if not self.container:
            messagebox.showerror("No UGC container", "No embedded UGC container to export.")
            return
        outdir = filedialog.askdirectory(title="Export sidecars to folder")
        if not outdir:
            return
        outdir = Path(outdir)
        base = f"Ugc{self.container.kind}000"
        (outdir / f"{base}.canvas.zs").write_bytes(bytes(self.container.canvas))
        (outdir / f"{base}.ugctex.zs").write_bytes(bytes(self.container.ugctex))
        (outdir / f"{base}_Thumb.ugctex.zs").write_bytes(bytes(self.container.thumb))
        messagebox.showinfo("Exported", f"Exported sidecars to:\n{outdir}")


def main():
    initial = sys.argv[1] if len(sys.argv) > 1 else None
    app = UgcEditor(initial)
    app.mainloop()


if __name__ == "__main__":
    main()
