#!/usr/bin/env python3
"""
tomodachi_cltp_studio_v5.py

Clean all-in-one launcher/editor wrapper for your existing Tomodachi tools.

This intentionally uses the pre-existing Python scripts you already tested for
compatibility instead of reimplementing every protocol path internally.

Main features:
  - Built-in terminal panel with live stdout/stderr
  - Launch batch receiver
  - Launch sender for any CLTP .bin
  - Build UGC LTD from PNG using tomodachi_ugc_editor_gui_v4/v3 when wanted
  - Build UGC transfer .bin using tomodachi_ugc_cltp_transfer_tool.py
  - Build Mii transfer .bin using legacy_working_ltd_injector.py
  - Reorganize received captures using tomodachi_reorganize_received.py
  - Open GUI UGC editor
  - Open folders/files from the app
  - LDN nickname/MAC/passphrase/IP fields

Expected companion scripts in same folder, or choose paths in Settings:
  tomodachi_custom_protocol_receiver_v6.py
  tomodachi_custom_protocol_sender_v13.py
  legacy_working_ltd_injector.py
  tomodachi_ugc_cltp_transfer_tool.py
  tomodachi_ugc_editor_gui_v4.py
  tomodachi_reorganize_received.py

Run:
  python3 tomodachi_cltp_studio_v5.py
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk


APP_NAME = "Tomodachi CLTP Studio v5"


def q(s: str) -> str:
    return shlex.quote(str(s))


def exists_or_warn(path: str, label: str) -> bool:
    if not path:
        messagebox.showerror("Missing path", f"{label} path is empty.")
        return False
    if not Path(path).exists():
        messagebox.showerror("Missing file", f"{label} does not exist:\n{path}")
        return False
    return True


class TerminalRunner:
    def __init__(self, text: tk.Text, status_var: tk.StringVar):
        self.text = text
        self.status_var = status_var
        self.proc: subprocess.Popen | None = None
        self.q: queue.Queue[str] = queue.Queue()
        self.thread: threading.Thread | None = None

    def write(self, msg: str):
        self.text.configure(state="normal")
        self.text.insert("end", msg)
        self.text.see("end")
        self.text.configure(state="disabled")

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    def is_running(self):
        return self.proc is not None and self.proc.poll() is None

    def run(self, cmd: list[str], cwd: str | None = None, env: dict | None = None):
        if self.is_running():
            raise RuntimeError("A command is already running. Stop it first.")

        cwd = cwd or os.getcwd()
        self.write("\n$ " + " ".join(q(x) for x in cmd) + f"\n[cwd] {cwd}\n")
        self.status_var.set("Running")

        merged_env = os.environ.copy()
        if env:
            merged_env.update(env)

        self.proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            env=merged_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )

        def reader():
            assert self.proc is not None
            assert self.proc.stdout is not None
            try:
                for line in self.proc.stdout:
                    self.q.put(line)
            finally:
                rc = self.proc.wait()
                self.q.put(f"\n[exit {rc}]\n")
                self.q.put("__PROC_DONE__")

        self.thread = threading.Thread(target=reader, daemon=True)
        self.thread.start()
        self.poll()

    def poll(self):
        while True:
            try:
                line = self.q.get_nowait()
            except queue.Empty:
                break
            if line == "__PROC_DONE__":
                self.status_var.set("Idle")
            else:
                self.write(line)
        if self.is_running():
            self.text.after(100, self.poll)

    def stop(self):
        if self.is_running():
            assert self.proc is not None
            self.write("\n[terminating process]\n")
            self.proc.terminate()
            self.status_var.set("Stopping")
        else:
            self.status_var.set("Idle")


class Studio(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_NAME)
        self.geometry("1100x780")

        self.workdir = tk.StringVar(value=os.getcwd())
        self.keys = tk.StringVar(value="prod.keys")
        self.phy = tk.StringVar(value="phy0")
        self.host_ip = tk.StringVar(value="")
        self.local_ip = tk.StringVar(value="")
        self.nickname = tk.StringVar(value="keenen")
        self.mac = tk.StringVar(value="")
        self.passphrase = tk.StringVar(value="ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        self.listen_seconds = tk.StringVar(value="1200")

        self.receiver_script = tk.StringVar(value="tomodachi_custom_protocol_receiver_v7.py")
        self.sender_script = tk.StringVar(value="tomodachi_custom_protocol_sender_v13.py")
        self.mii_injector_script = tk.StringVar(value="legacy_working_ltd_injector.py")
        self.ugc_transfer_script = tk.StringVar(value="tomodachi_ugc_cltp_transfer_tool_v2.py")
        self.ugc_editor_script = tk.StringVar(value="tomodachi_ugc_editor_gui_v4.py")
        self.mii_editor_script = tk.StringVar(value="tomodachi_mii_editor_gui.py")
        self.reorg_script = tk.StringVar(value="tomodachi_reorganize_received_v2.py")
        self.bin_to_ltd_script = tk.StringVar(value="tomodachi_bin_to_ltd_converter.py")

        self.selected_transfer = tk.StringVar(value="")
        self.runtime_ltd = tk.StringVar(value="")
        self.runtime_base_bin = tk.StringVar(value="")
        self.runtime_outdir = tk.StringVar(value="runtime-transfer-out")
        self.mii_base_bin = tk.StringVar(value="")
        self.mii_ltd = tk.StringVar(value="")
        self.mii_outdir = tk.StringVar(value="legacy-cltp-out")
        self.ugc_base_bin = tk.StringVar(value="")
        self.ugc_ltd = tk.StringVar(value="")
        self.ugc_out_bin = tk.StringVar(value="")
        self.received_dir = tk.StringVar(value="tomodachi_cltp_received_out")
        self.sorted_dir = tk.StringVar(value="tomodachi_sorted_v6")

        self.status = tk.StringVar(value="Idle")

        self.make_ui()

    def make_ui(self):
        self.make_menu()

        main = ttk.PanedWindow(self, orient="vertical")
        main.pack(fill="both", expand=True)

        top = ttk.Frame(main)
        main.add(top, weight=3)

        term_frame = ttk.LabelFrame(main, text="Built-in terminal / status")
        main.add(term_frame, weight=2)

        nb = ttk.Notebook(top)
        nb.pack(fill="both", expand=True, padx=8, pady=8)

        self.tab_receiver(nb)
        self.tab_sender(nb)
        self.tab_mii(nb)
        self.tab_ugc(nb)
        self.tab_tools(nb)
        self.tab_settings(nb)

        status_bar = ttk.Frame(term_frame)
        status_bar.pack(fill="x", padx=6, pady=4)
        ttk.Label(status_bar, text="Status:").pack(side="left")
        ttk.Label(status_bar, textvariable=self.status).pack(side="left", padx=4)
        ttk.Button(status_bar, text="Stop", command=self.stop_process).pack(side="right", padx=4)
        ttk.Button(status_bar, text="Clear terminal", command=lambda: self.runner.clear()).pack(side="right", padx=4)

        self.terminal = tk.Text(term_frame, height=16, wrap="none", state="disabled")
        self.terminal.pack(fill="both", expand=True, padx=6, pady=6)
        self.runner = TerminalRunner(self.terminal, self.status)

    def make_menu(self):
        m = tk.Menu(self)
        f = tk.Menu(m, tearoff=False)
        f.add_command(label="Choose workdir...", command=self.choose_workdir)
        f.add_command(label="Open UGC editor GUI", command=self.launch_ugc_editor)
        f.add_command(label="Open Mii editor GUI", command=self.launch_mii_editor)
        f.add_separator()
        f.add_command(label="Quit", command=self.destroy)
        m.add_cascade(label="File", menu=f)
        self.config(menu=m)

    def row(self, parent, r, label, var, browse=None):
        ttk.Label(parent, text=label).grid(row=r, column=0, sticky="w", padx=4, pady=3)
        ttk.Entry(parent, textvariable=var, width=80).grid(row=r, column=1, sticky="we", padx=4, pady=3)
        if browse:
            ttk.Button(parent, text="Browse", command=browse).grid(row=r, column=2, padx=4, pady=3)
        parent.columnconfigure(1, weight=1)

    def browse_file(self, var, title="Choose file", patterns=None):
        patterns = patterns or [("All files", "*.*")]
        p = filedialog.askopenfilename(title=title, filetypes=patterns, initialdir=self.workdir.get() or os.getcwd())
        if p:
            var.set(p)

    def browse_dir(self, var, title="Choose folder"):
        p = filedialog.askdirectory(title=title, initialdir=self.workdir.get() or os.getcwd())
        if p:
            var.set(p)

    def choose_workdir(self):
        self.browse_dir(self.workdir, "Choose working directory")

    def cwd(self):
        return self.workdir.get() or os.getcwd()

    def script_path(self, var: tk.StringVar) -> str:
        s = var.get()
        if Path(s).is_absolute():
            return s
        return str(Path(self.cwd()) / s)

    def common_ldn_args(self):
        args = [
            "--phy", self.phy.get(),
            "--nickname", self.nickname.get(),
            "--passphrase", self.passphrase.get(),
        ]
        if self.host_ip.get().strip():
            args += ["--host-ip", self.host_ip.get().strip()]
        if self.local_ip.get().strip():
            args += ["--local-ip", self.local_ip.get().strip()]
        if self.mac.get().strip():
            args += ["--mac", self.mac.get().strip()]
        return args

    def tab_receiver(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Receive")
        self.row(tab, 0, "Receiver script", self.receiver_script, lambda: self.browse_file(self.receiver_script, "Receiver script", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 1, "Keys", self.keys, lambda: self.browse_file(self.keys, "prod.keys", [("keys", "*.keys"), ("All", "*.*")]))
        self.row(tab, 2, "PHY", self.phy)
        self.row(tab, 3, "Host IP", self.host_ip)
        self.row(tab, 4, "Local IP", self.local_ip)
        self.row(tab, 5, "LDN nickname", self.nickname)
        self.row(tab, 6, "Spoof/client MAC if supported", self.mac)
        self.row(tab, 7, "Passphrase", self.passphrase)
        self.row(tab, 8, "Listen seconds", self.listen_seconds)
        self.row(tab, 9, "Received output folder", self.received_dir, lambda: self.browse_dir(self.received_dir, "Received output folder"))

        btns = ttk.Frame(tab)
        btns.grid(row=10, column=0, columnspan=3, sticky="w", pady=10)
        ttk.Button(btns, text="Start batch receiver", command=self.start_receiver).pack(side="left", padx=4)
        ttk.Button(btns, text="Open received folder", command=lambda: self.open_path(self.received_dir.get())).pack(side="left", padx=4)

    def tab_sender(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Send")
        self.row(tab, 0, "Sender script", self.sender_script, lambda: self.browse_file(self.sender_script, "Sender script", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 1, "Transfer .bin", self.selected_transfer, lambda: self.browse_file(self.selected_transfer, "Transfer .bin", [("CLTP bin", "*.bin"), ("All", "*.*")]))
        self.row(tab, 2, "Experimental runtime LTD input", self.runtime_ltd, lambda: self.browse_file(self.runtime_ltd, "LTD/LTD* input", [("LTD files", "*.ltd *.ltdc *.ltdg *.ltdf *.ltdi *.ltde *.ltdo *.ltdl"), ("All", "*.*")]))
        self.row(tab, 3, "Runtime base CLTP template .bin", self.runtime_base_bin, lambda: self.browse_file(self.runtime_base_bin, "Base CLTP", [("CLTP bin", "*.bin"), ("All", "*.*")]))
        self.row(tab, 4, "Runtime output folder", self.runtime_outdir, lambda: self.browse_dir(self.runtime_outdir, "Runtime output folder"))
        self.row(tab, 5, "Keys", self.keys, lambda: self.browse_file(self.keys, "prod.keys", [("keys", "*.keys"), ("All", "*.*")]))
        self.row(tab, 6, "PHY", self.phy)
        self.row(tab, 7, "Host IP", self.host_ip)
        self.row(tab, 8, "Local IP", self.local_ip)
        self.row(tab, 9, "LDN nickname", self.nickname)
        self.row(tab, 10, "Spoof/client MAC if supported", self.mac)
        self.row(tab, 11, "Passphrase", self.passphrase)

        btns = ttk.Frame(tab)
        btns.grid(row=12, column=0, columnspan=3, sticky="w", pady=10)
        ttk.Button(btns, text="Send transfer .bin", command=self.start_sender).pack(side="left", padx=4)
        ttk.Button(btns, text="Build runtime LTD → bin", command=self.build_runtime_ltd_transfer).pack(side="left", padx=4)
        ttk.Button(btns, text="Build runtime LTD → bin → send", command=self.send_runtime_ltd).pack(side="left", padx=4)
        ttk.Button(btns, text="Open transfer folder", command=lambda: self.open_path(Path(self.selected_transfer.get()).parent if self.selected_transfer.get() else self.cwd())).pack(side="left", padx=4)

    def tab_mii(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Mii LTD → Transfer")
        self.row(tab, 0, "Mii injector script", self.mii_injector_script, lambda: self.browse_file(self.mii_injector_script, "Mii injector", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 1, "Captured Mii base CLTP .bin", self.mii_base_bin, lambda: self.browse_file(self.mii_base_bin, "Mii base CLTP", [("CLTP bin", "*.bin"), ("All", "*.*")]))
        self.row(tab, 2, "Mii .ltd", self.mii_ltd, lambda: self.browse_file(self.mii_ltd, "Mii LTD", [("LTD", "*.ltd"), ("All", "*.*")]))
        self.row(tab, 3, "Output folder", self.mii_outdir, lambda: self.browse_dir(self.mii_outdir, "Mii transfer output folder"))

        info = ttk.Label(tab, text="Uses your known-working Mii block-only injector. The visible card may remain from the base CLTP, but transfer accepts.")
        info.grid(row=4, column=0, columnspan=3, sticky="w", pady=8)

        btns = ttk.Frame(tab)
        btns.grid(row=5, column=0, columnspan=3, sticky="w", pady=10)
        ttk.Button(btns, text="Open Mii editor", command=self.launch_mii_editor).pack(side="left", padx=4)
        ttk.Button(btns, text="Build Mii transfer .bin", command=self.build_mii_transfer).pack(side="left", padx=4)
        ttk.Button(btns, text="Build then send", command=self.build_mii_then_send).pack(side="left", padx=4)
        ttk.Button(btns, text="Open output folder", command=lambda: self.open_path(self.mii_outdir.get())).pack(side="left", padx=4)

    def tab_ugc(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="UGC LTD → Transfer")
        self.row(tab, 0, "UGC transfer tool", self.ugc_transfer_script, lambda: self.browse_file(self.ugc_transfer_script, "UGC transfer tool", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 1, "Captured UGC base CLTP .bin", self.ugc_base_bin, lambda: self.browse_file(self.ugc_base_bin, "UGC base CLTP", [("CLTP bin", "*.bin"), ("All", "*.*")]))
        self.row(tab, 2, "UGC .ltd* file", self.ugc_ltd, lambda: self.browse_file(self.ugc_ltd, "UGC LTD", [("UGC LTD", "*.ltdc *.ltdg *.ltdf *.ltdi *.ltde *.ltdo *.ltdl"), ("All", "*.*")]))
        self.row(tab, 3, "Output transfer .bin", self.ugc_out_bin, lambda: self.browse_file(self.ugc_out_bin, "Output transfer bin", [("CLTP bin", "*.bin"), ("All", "*.*")]))
        self.row(tab, 4, "UGC editor script", self.ugc_editor_script, lambda: self.browse_file(self.ugc_editor_script, "UGC editor", [("Python", "*.py"), ("All", "*.*")]))

        btns = ttk.Frame(tab)
        btns.grid(row=5, column=0, columnspan=3, sticky="w", pady=10)
        ttk.Button(btns, text="Open UGC editor", command=self.launch_ugc_editor).pack(side="left", padx=4)
        ttk.Button(btns, text="Build UGC transfer .bin", command=self.build_ugc_transfer).pack(side="left", padx=4)
        ttk.Button(btns, text="Build then send", command=self.build_ugc_then_send).pack(side="left", padx=4)

    def tab_tools(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Tools")
        self.row(tab, 0, "Reorganizer script", self.reorg_script, lambda: self.browse_file(self.reorg_script, "Reorganizer", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 1, "Bin → LTD converter script", self.bin_to_ltd_script, lambda: self.browse_file(self.bin_to_ltd_script, "Bin to LTD converter", [("Python", "*.py"), ("All", "*.*")]))
        self.row(tab, 2, "Received folder", self.received_dir, lambda: self.browse_dir(self.received_dir, "Received folder"))
        self.row(tab, 3, "Sorted output folder", self.sorted_dir, lambda: self.browse_dir(self.sorted_dir, "Sorted output folder"))

        btns = ttk.Frame(tab)
        btns.grid(row=4, column=0, columnspan=3, sticky="w", pady=10)
        ttk.Button(btns, text="Reorganize received captures", command=self.reorganize_received).pack(side="left", padx=4)
        ttk.Button(btns, text="Extract LTDs from sorted/received", command=self.extract_ltds_from_folder).pack(side="left", padx=4)
        ttk.Button(btns, text="Extract LTD from selected .bin", command=self.extract_ltd_from_bin).pack(side="left", padx=4)
        ttk.Button(btns, text="Open sorted folder", command=lambda: self.open_path(self.sorted_dir.get())).pack(side="left", padx=4)
        ttk.Button(btns, text="Open workdir", command=lambda: self.open_path(self.cwd())).pack(side="left", padx=4)

    def tab_settings(self, nb):
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Settings")
        self.row(tab, 0, "Workdir", self.workdir, self.choose_workdir)
        rows = [
            ("Receiver script", self.receiver_script),
            ("Sender script", self.sender_script),
            ("Mii injector script", self.mii_injector_script),
            ("UGC transfer script", self.ugc_transfer_script),
            ("UGC editor script", self.ugc_editor_script),
            ("Mii editor script", self.mii_editor_script),
            ("Reorganizer script", self.reorg_script),
            ("Bin → LTD converter script", self.bin_to_ltd_script),
        ]
        for i, (label, var) in enumerate(rows, start=1):
            self.row(tab, i, label, var)

        ttk.Label(tab, text="Tip: relative script paths are resolved inside Workdir.").grid(row=20, column=0, columnspan=3, sticky="w", pady=12)

    def run_cmd(self, cmd: list[str]):
        try:
            self.runner.run(cmd, cwd=self.cwd())
        except Exception as e:
            messagebox.showerror("Command failed to start", str(e))

    def start_receiver(self):
        script = self.receiver_script.get()
        cmd = ["sudo", "-E", "python3", script, self.keys.get(),
               "--phy", self.phy.get(),
               "--nickname", self.nickname.get(),
               "--passphrase", self.passphrase.get(),
               "--batch-save",
               "--listen-seconds", self.listen_seconds.get(),
               "--out", self.received_dir.get()]
        if self.host_ip.get().strip():
            cmd += ["--host-ip", self.host_ip.get().strip()]
        if self.local_ip.get().strip():
            cmd += ["--local-ip", self.local_ip.get().strip()]
        if self.mac.get().strip():
            cmd += ["--mac", self.mac.get().strip()]
        self.run_cmd(cmd)

    def start_sender(self):
        if not self.selected_transfer.get():
            messagebox.showerror("No transfer", "Choose a transfer .bin first.")
            return
        cmd = ["sudo", "-E", "python3", self.sender_script.get(), self.keys.get(), self.selected_transfer.get()]
        cmd += self.common_ldn_args()
        self.run_cmd(cmd)

    def build_mii_transfer(self, set_selected=True):
        if not self.mii_base_bin.get() or not self.mii_ltd.get():
            messagebox.showerror("Missing input", "Choose Mii base CLTP and .ltd.")
            return None
        cmd = ["python3", self.mii_injector_script.get(), self.mii_base_bin.get(), self.mii_ltd.get(),
               "--outdir", self.mii_outdir.get()]
        self.run_cmd(cmd)
        out = Path(self.mii_outdir.get()) / (Path(self.mii_ltd.get()).stem + ".bin")
        if set_selected:
            self.selected_transfer.set(str(out))
        return out

    def build_mii_then_send(self):
        out = self.build_mii_transfer(set_selected=True)
        if out:
            self.after(1000, self.start_sender)

    def build_ugc_transfer(self, set_selected=True):
        if not self.ugc_base_bin.get() or not self.ugc_ltd.get():
            messagebox.showerror("Missing input", "Choose UGC base CLTP and .ltd*.")
            return None
        out = self.ugc_out_bin.get().strip()
        if not out:
            out = str(Path("ugc-cltp-out") / (Path(self.ugc_ltd.get()).stem + ".bin"))
            self.ugc_out_bin.set(out)
        cmd = ["python3", self.ugc_transfer_script.get(), "inject", self.ugc_base_bin.get(), self.ugc_ltd.get(), "--out", out]
        self.run_cmd(cmd)
        if set_selected:
            self.selected_transfer.set(out)
        return Path(out)

    def build_ugc_then_send(self):
        out = self.build_ugc_transfer(set_selected=True)
        if out:
            self.after(1000, self.start_sender)

    def reorganize_received(self):
        cmd = ["python3", self.reorg_script.get(), self.received_dir.get(), "--out", self.sorted_dir.get()]
        self.run_cmd(cmd)

    def launch_ugc_editor(self):
        cmd = ["python3", self.ugc_editor_script.get()]
        self.run_cmd(cmd)

    def launch_mii_editor(self):
        cmd = ["python3", self.mii_editor_script.get()]
        self.run_cmd(cmd)


    def build_runtime_ltd_transfer(self):
        """
        Experimental runtime LTD sender builder.

        If input is .ltd, use the Mii block-only injector.
        If input is .ltdc/.ltdg/etc, use UGC template injector.
        Sets selected_transfer to the generated .bin.
        """
        ltd = self.runtime_ltd.get().strip()
        base = self.runtime_base_bin.get().strip()
        if not ltd or not base:
            messagebox.showerror("Missing input", "Choose runtime LTD input and base CLTP template.")
            return None

        outdir = Path(self.runtime_outdir.get() or "runtime-transfer-out")
        outdir.mkdir(parents=True, exist_ok=True)
        ext = Path(ltd).suffix.lower()

        if ext == ".ltd":
            cmd = ["python3", self.mii_injector_script.get(), base, ltd, "--outdir", str(outdir)]
            out = outdir / (Path(ltd).stem + ".bin")
        elif ext in [".ltdc", ".ltdg", ".ltdf", ".ltdi", ".ltde", ".ltdo", ".ltdl"]:
            out = outdir / (Path(ltd).stem + ".bin")
            cmd = ["python3", self.ugc_transfer_script.get(), "inject", base, ltd, "--out", str(out)]
        else:
            messagebox.showerror("Unsupported LTD", f"Unsupported extension: {ext}")
            return None

        self.selected_transfer.set(str(out))
        self.run_cmd(cmd)
        return out

    def send_runtime_ltd(self):
        out = self.build_runtime_ltd_transfer()
        if out:
            # Delay just enough for short build commands to likely finish.
            # If it doesn't exist yet, user can click Send transfer .bin after the build completes.
            def maybe_send():
                if Path(out).exists():
                    self.selected_transfer.set(str(out))
                    self.start_sender()
                else:
                    self.runner.write("\\n[info] Build still running or output not written yet. Click Send transfer .bin after it completes.\\n")
            self.after(1500, maybe_send)

    def extract_ltds_from_folder(self):
        source = self.sorted_dir.get().strip() or self.received_dir.get().strip()
        out = filedialog.askdirectory(title="Choose output folder for extracted LTDs")
        if not out:
            out = "extracted_ltd"
        cmd = ["python3", self.bin_to_ltd_script.get(), "batch", source, "--out", out]
        self.run_cmd(cmd)

    def extract_ltd_from_bin(self):
        p = filedialog.askopenfilename(title="Choose CLTP .bin", filetypes=[("CLTP bin", "*.bin"), ("All", "*.*")])
        if not p:
            return
        out = filedialog.askdirectory(title="Choose output folder for extracted LTD")
        if not out:
            out = "extracted_ltd"
        cmd = ["python3", self.bin_to_ltd_script.get(), "extract", p, "--out", out]
        self.run_cmd(cmd)

    def stop_process(self):
        self.runner.stop()

    def open_path(self, p):
        if not p:
            return
        p = str(p)
        try:
            if sys.platform.startswith("linux"):
                subprocess.Popen(["xdg-open", p])
            elif sys.platform == "darwin":
                subprocess.Popen(["open", p])
            elif os.name == "nt":
                os.startfile(p)  # type: ignore
        except Exception as e:
            messagebox.showerror("Open failed", str(e))


def main():
    app = Studio()
    app.mainloop()


if __name__ == "__main__":
    main()
