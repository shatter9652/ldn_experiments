#!/usr/bin/env python3
"""
tomodachi_mii_editor_gui.py

Standalone Mii LTD editor + transfer builder.

Uses your existing compatible scripts:
  - legacy_working_ltd_injector.py for Mii LTD -> transfer .bin
  - tomodachi_custom_protocol_sender_v13.py for sending if desired

It intentionally uses the accepted "Mii block only" transfer-building path.
The visible transfer card can remain from the base CLTP because changing the
outer metadata causes rejects.
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import struct
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


MII_BLOCK_LEN = 156
PERSONALITY_LEN = 18 * 4
NAME_LEN = 64
PRONOUNCE_LEN = 128
SEXUALITY_LEN = 4

PERSONALITY_LABELS = [
    "Movement", "Speech", "Expressiveness", "Attitude", "Mood", "Overall",
    "Unknown6", "Unknown7", "Unknown8", "Unknown9", "Unknown10", "Unknown11",
    "Unknown12", "Unknown13", "Unknown14", "Unknown15", "Unknown16", "Unknown17",
]


def safe(s: str) -> str:
    import re
    return re.sub(r"[^A-Za-z0-9._ -]+", "_", s).strip(" .") or "mii"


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


def upgrade_ltd_to_v3(buf: bytes) -> bytes:
    if not buf or buf[0] >= 3:
        return buf
    mii = list(buf)
    original_version = mii[0]
    del mii[4]
    if original_version == 2:
        def find_arr(arr, marker):
            for i in range(0, len(arr) - len(marker) + 1):
                if arr[i:i + len(marker)] == marker:
                    return i
            return -1
        def rfind_arr(arr, marker):
            for i in range(len(arr) - len(marker), -1, -1):
                if arr[i:i + len(marker)] == marker:
                    return i
            return -1
        mii.insert(427, 0)
        cm = find_arr(mii, [0xa3, 0xa3, 0xa3])
        if cm < 0:
            raise ValueError("v2 LTD missing canvas marker")
        cs = cm + 3
        um = rfind_arr(mii, [0xa3, 0xa3, 0xa3])
        mii.insert(cs, 0xa3)
        mii[um + 1] = 0xa4
        mii[um + 2] = 0xa4
        mii[um + 3] = 0xa4
        mii.insert(um + 3, 0xa4)
    mii[0] = 3
    return bytes(mii)


class LtdMii:
    def __init__(self, raw: bytes):
        raw = upgrade_ltd_to_v3(raw)
        if len(raw) < 4 + MII_BLOCK_LEN + PERSONALITY_LEN + NAME_LEN + PRONOUNCE_LEN + SEXUALITY_LEN:
            raise ValueError("LTD is too small for known Mii layout")
        self.raw = bytearray(raw)
        self.version = self.raw[0]
        self.mii_off = 4
        self.personality_off = self.mii_off + MII_BLOCK_LEN
        self.name_off = self.personality_off + PERSONALITY_LEN
        self.pron_off = self.name_off + NAME_LEN
        self.sex_off = self.pron_off + PRONOUNCE_LEN

    def name(self):
        return decode_utf16_fixed(self.raw[self.name_off:self.name_off + NAME_LEN])

    def set_name(self, s):
        self.raw[self.name_off:self.name_off + NAME_LEN] = encode_utf16_fixed(s, NAME_LEN)

    def pronounce(self):
        return decode_utf16_fixed(self.raw[self.pron_off:self.pron_off + PRONOUNCE_LEN])

    def set_pronounce(self, s):
        self.raw[self.pron_off:self.pron_off + PRONOUNCE_LEN] = encode_utf16_fixed(s, PRONOUNCE_LEN)

    def mii_block_name(self):
        block = self.raw[self.mii_off:self.mii_off + MII_BLOCK_LEN]
        return decode_utf16_fixed(block[0x14:0x14 + 20]) or decode_utf16_fixed(block[0x18:0x18 + 20])

    def personality(self):
        return list(struct.unpack_from("<18i", self.raw, self.personality_off))

    def set_personality(self, vals):
        vals = list(vals)[:18] + [0] * max(0, 18 - len(vals))
        struct.pack_into("<18i", self.raw, self.personality_off, *vals[:18])

    def sexuality_hex(self):
        return bytes(self.raw[self.sex_off:self.sex_off + SEXUALITY_LEN]).hex()

    def set_sexuality_hex(self, hx):
        data = bytes.fromhex(hx.strip())
        if len(data) != 4:
            raise ValueError("sexuality hex must be exactly 8 hex chars")
        self.raw[self.sex_off:self.sex_off + 4] = data

    def info(self):
        vals = self.personality()
        return {
            "version": self.version,
            "name": self.name(),
            "pronounce": self.pronounce(),
            "mii_block_name": self.mii_block_name(),
            "sexuality_hex": self.sexuality_hex(),
            "personality_values": vals,
            "personality_fields": {PERSONALITY_LABELS[i]: vals[i] for i in range(18)},
            "length": len(self.raw),
        }


class Terminal:
    def __init__(self, text):
        self.text = text
        self.proc = None
        self.q = queue.Queue()

    def write(self, s):
        self.text.configure(state="normal")
        self.text.insert("end", s)
        self.text.see("end")
        self.text.configure(state="disabled")

    def run(self, cmd, cwd=None):
        if self.proc and self.proc.poll() is None:
            raise RuntimeError("process already running")
        self.write("$ " + " ".join(shlex.quote(x) for x in cmd) + "\n")
        self.proc = subprocess.Popen(cmd, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)
        def reader():
            assert self.proc.stdout
            for line in self.proc.stdout:
                self.q.put(line)
            self.q.put(f"\n[exit {self.proc.wait()}]\n")
        threading.Thread(target=reader, daemon=True).start()
        self.poll()

    def poll(self):
        while True:
            try:
                self.write(self.q.get_nowait())
            except queue.Empty:
                break
        if self.proc and self.proc.poll() is None:
            self.text.after(100, self.poll)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            self.write("\n[terminate sent]\n")


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Tomodachi Mii LTD Editor")
        self.geometry("900x720")
        self.ltd = None
        self.path = None

        self.name = tk.StringVar()
        self.pron = tk.StringVar()
        self.sex = tk.StringVar()
        self.personality_vars = [tk.StringVar(value="0") for _ in range(18)]

        self.base_bin = tk.StringVar(value="")
        self.outdir = tk.StringVar(value="legacy-cltp-out")
        self.injector = tk.StringVar(value="legacy_working_ltd_injector.py")
        self.sender = tk.StringVar(value="tomodachi_custom_protocol_sender_v13.py")
        self.keys = tk.StringVar(value="prod.keys")
        self.phy = tk.StringVar(value="phy0")
        self.host_ip = tk.StringVar(value="")
        self.local_ip = tk.StringVar(value="")
        self.nickname = tk.StringVar(value="keenen")
        self.passphrase = tk.StringVar(value="ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        self.mac = tk.StringVar(value="")
        self.workdir = tk.StringVar(value=os.getcwd())
        self.last_transfer = tk.StringVar(value="")

        self.make_ui()

    def make_ui(self):
        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        edit = ttk.Frame(nb, padding=8)
        nb.add(edit, text="Mii editor")
        ttk.Button(edit, text="Open .ltd", command=self.open_ltd).grid(row=0, column=0, sticky="w")
        ttk.Button(edit, text="Save .ltd As", command=self.save_ltd).grid(row=0, column=1, sticky="w")
        ttk.Label(edit, text="Name").grid(row=1, column=0, sticky="w")
        ttk.Entry(edit, textvariable=self.name, width=45).grid(row=1, column=1, sticky="we")
        ttk.Label(edit, text="Pronunciation").grid(row=2, column=0, sticky="w")
        ttk.Entry(edit, textvariable=self.pron, width=45).grid(row=2, column=1, sticky="we")
        ttk.Label(edit, text="Sexuality/raw hex").grid(row=3, column=0, sticky="w")
        ttk.Entry(edit, textvariable=self.sex, width=20).grid(row=3, column=1, sticky="w")

        grid = ttk.LabelFrame(edit, text="Personality/stat int32 fields")
        grid.grid(row=4, column=0, columnspan=3, sticky="nsew", pady=8)
        for i, lab in enumerate(PERSONALITY_LABELS):
            r, c = divmod(i, 3)
            ttk.Label(grid, text=f"{i:02d} {lab}", width=18).grid(row=r, column=c * 2, sticky="w")
            ttk.Entry(grid, textvariable=self.personality_vars[i], width=10).grid(row=r, column=c * 2 + 1, sticky="w")
        ttk.Button(edit, text="Apply fields", command=self.apply).grid(row=5, column=0, sticky="w")
        self.info = tk.Text(edit, height=10, state="disabled")
        self.info.grid(row=6, column=0, columnspan=3, sticky="nsew")
        edit.columnconfigure(1, weight=1)
        edit.rowconfigure(6, weight=1)

        transfer = ttk.Frame(nb, padding=8)
        nb.add(transfer, text="Build / Send")
        rows = [
            ("Mii base CLTP .bin", self.base_bin),
            ("Output folder", self.outdir),
            ("Injector script", self.injector),
            ("Sender script", self.sender),
            ("Keys", self.keys),
            ("PHY", self.phy),
            ("Host IP", self.host_ip),
            ("Local IP", self.local_ip),
            ("LDN name", self.nickname),
            ("MAC if supported", self.mac),
            ("Passphrase", self.passphrase),
            ("Workdir", self.workdir),
        ]
        for r, (lab, var) in enumerate(rows):
            ttk.Label(transfer, text=lab).grid(row=r, column=0, sticky="w")
            ttk.Entry(transfer, textvariable=var, width=70).grid(row=r, column=1, sticky="we")
            ttk.Button(transfer, text="Browse", command=lambda v=var: self.browse(v)).grid(row=r, column=2)
        btns = ttk.Frame(transfer)
        btns.grid(row=len(rows), column=0, columnspan=3, sticky="w", pady=6)
        ttk.Button(btns, text="Build transfer", command=self.build_transfer).pack(side="left", padx=3)
        ttk.Button(btns, text="Send last transfer", command=self.send_transfer).pack(side="left", padx=3)
        ttk.Button(btns, text="Stop", command=lambda: self.term.stop()).pack(side="left", padx=3)

        term_frame = ttk.LabelFrame(self, text="Terminal")
        term_frame.pack(fill="both", expand=True, padx=8, pady=8)
        self.term_text = tk.Text(term_frame, height=12, state="disabled")
        self.term_text.pack(fill="both", expand=True)
        self.term = Terminal(self.term_text)

    def log_info(self, obj):
        self.info.configure(state="normal")
        self.info.delete("1.0", "end")
        self.info.insert("end", json.dumps(obj, indent=2))
        self.info.configure(state="disabled")

    def browse(self, var):
        p = filedialog.askopenfilename(initialdir=self.workdir.get() or os.getcwd())
        if p:
            var.set(p)

    def open_ltd(self):
        p = filedialog.askopenfilename(filetypes=[("LTD", "*.ltd"), ("All", "*.*")])
        if not p:
            return
        try:
            self.path = Path(p)
            self.ltd = LtdMii(self.path.read_bytes())
            self.populate()
        except Exception as e:
            messagebox.showerror("Open failed", str(e))

    def populate(self):
        info = self.ltd.info()
        self.name.set(info["name"])
        self.pron.set(info["pronounce"])
        self.sex.set(info["sexuality_hex"])
        for i, v in enumerate(info["personality_values"]):
            self.personality_vars[i].set(str(v))
        self.log_info(info)

    def apply(self):
        if not self.ltd:
            messagebox.showerror("No LTD", "Open a .ltd first.")
            return
        try:
            self.ltd.set_name(self.name.get())
            self.ltd.set_pronounce(self.pron.get())
            self.ltd.set_sexuality_hex(self.sex.get())
            self.ltd.set_personality([int(v.get(), 0) for v in self.personality_vars])
            self.log_info(self.ltd.info())
        except Exception as e:
            messagebox.showerror("Apply failed", str(e))

    def save_ltd(self):
        if not self.ltd:
            return
        self.apply()
        p = filedialog.asksaveasfilename(initialfile=f"{safe(self.name.get())}.ltd", defaultextension=".ltd")
        if p:
            Path(p).write_bytes(bytes(self.ltd.raw))
            self.path = Path(p)
            messagebox.showinfo("Saved", p)

    def ensure_saved_temp(self):
        if not self.ltd:
            raise RuntimeError("Open LTD first")
        self.apply()
        temp = Path(self.workdir.get()) / f"__studio_{safe(self.name.get())}.ltd"
        temp.write_bytes(bytes(self.ltd.raw))
        return temp

    def build_transfer(self):
        try:
            ltd_path = self.path if self.path and self.path.exists() else self.ensure_saved_temp()
            cmd = ["python3", self.injector.get(), self.base_bin.get(), str(ltd_path), "--outdir", self.outdir.get()]
            self.term.run(cmd, cwd=self.workdir.get())
            out = Path(self.outdir.get()) / (Path(ltd_path).stem + ".bin")
            self.last_transfer.set(str(out))
        except Exception as e:
            messagebox.showerror("Build failed", str(e))

    def send_transfer(self):
        p = self.last_transfer.get()
        if not p:
            p = filedialog.askopenfilename(filetypes=[("BIN", "*.bin"), ("All", "*.*")])
        if not p:
            return
        cmd = ["sudo", "-E", "python3", self.sender.get(), self.keys.get(), p,
               "--phy", self.phy.get(), "--nickname", self.nickname.get(), "--passphrase", self.passphrase.get()]
        if self.host_ip.get().strip():
            cmd += ["--host-ip", self.host_ip.get().strip()]
        if self.local_ip.get().strip():
            cmd += ["--local-ip", self.local_ip.get().strip()]
        if self.mac.get().strip():
            cmd += ["--mac", self.mac.get().strip()]
        self.term.run(cmd, cwd=self.workdir.get())


if __name__ == "__main__":
    App().mainloop()
