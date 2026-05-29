#!/usr/bin/env python3
"""
tomodachi_cltp_wifi_injector.py

Experimental "Switch-like transport" CLTP injector for Tomodachi LDN.

Why this version:
  High-level ldn.connect() fails on your Intel card at:
    Failed to obtain IP address after joining network (timeout)

But your captures prove the actual transfer path is:
  LDN Wi-Fi association
  link-local IPv4 169.254.x.x
  TCP 5002
  CLTP SUPPLY ...

So this script avoids the broken high-level STANetwork IP wait and does the
transport path directly:

  1. scan for LCID 0x010051F0207B2000
  2. derive the correct LDN WLAN key from server_random + passphrase
  3. associate to the hidden LDN network with ldn.wlan.create_factory()
  4. assign a manual 169.254.X.99/16 IP on the LDN interface
  5. ARP/ping the host IP
  6. connect to host TCP/5002
  7. send your exact CLTP SUPPLY stream
  8. save responses

This is closer to the actual observed packet path than the previous sender,
because it sends the same TCP/5002 CLTP stream your Switch used.

Usage:
  sudo python3 tomodachi_cltp_wifi_injector.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

If host IP changes, use scan.py first and pass the new host IP.

Output:
  cltp_wifi_injector_out/
    join_target.json
    send_result.json
    responses/*.bin
    events.log
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any

import trio
import ldn
from ldn import wlan


GAME_ID = 0x010051F0207B2000
PASSWORD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def parse_int(v: str) -> int:
    return int(v, 0)


def run(cmd: list[str], check: bool = False) -> tuple[int, str, str]:
    print("[cmd]", " ".join(cmd))
    p = subprocess.run(cmd, text=True, capture_output=True)
    if p.stdout.strip():
        print(p.stdout.rstrip())
    if p.stderr.strip():
        print(p.stderr.rstrip())
    if check and p.returncode != 0:
        raise RuntimeError(f"command failed: {' '.join(cmd)}")
    return p.returncode, p.stdout, p.stderr


def participant_dict(p: Any) -> dict[str, Any]:
    name = getattr(p, "name", b"")
    return {
        "name": name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name),
        "ip": str(getattr(p, "ip_address", "")),
        "mac": str(getattr(p, "mac_address", "")),
        "app_version": getattr(p, "app_version", None),
        "platform": getattr(p, "platform", None),
        "connected": bool(getattr(p, "connected", False)),
    }


def network_dict(n: Any) -> dict[str, Any]:
    return {
        "local_communication_id": f"0x{int(n.local_communication_id):016x}",
        "scene_id": getattr(n, "scene_id", None),
        "channel": getattr(n, "channel", None),
        "ssid_hex": getattr(n, "ssid", b"").hex(),
        "security_mode": getattr(n, "security_mode", None),
        "app_version": getattr(n, "app_version", None),
        "server_random": getattr(n, "server_random", b"").hex()
            if isinstance(getattr(n, "server_random", None), bytes) else None,
        "application_data": getattr(n, "application_data", b"").hex()
            if isinstance(getattr(n, "application_data", None), bytes) else None,
        "participants": [
            participant_dict(p)
            for p in getattr(n, "participants", [])
            if getattr(p, "connected", False)
        ],
    }


async def scan_target(keys: dict[str, bytes], target_lcid: int, rounds: int = 20, delay: float = 0.5):
    for i in range(rounds):
        try:
            nets = await ldn.scan(keys)
        except TypeError:
            # Some ldn versions use no await/return list.
            nets = ldn.scan(keys)

        print(f"[scan] round {i + 1}: {len(nets)} network(s)")
        for idx, n in enumerate(nets):
            try:
                lcid = int(n.local_communication_id)
            except Exception:
                continue
            if lcid != target_lcid:
                continue
            nd = network_dict(n)
            nd["index"] = idx
            print("[target]", json.dumps(nd, indent=2))
            return n, nd
        await trio.sleep(delay)
    return None, None


def choose_host_ip(network: Any, override: str | None) -> str | None:
    if override:
        return override
    for p in getattr(network, "participants", []):
        if getattr(p, "connected", False):
            ip = str(getattr(p, "ip_address", ""))
            if ip and ip != "0.0.0.0":
                return ip
    return None


def choose_local_ip(host_ip: str, override: str | None) -> str:
    if override:
        return override
    parts = host_ip.split(".")
    if len(parts) != 4:
        return "169.254.99.99"
    # Stay in the same 169.254.X.* group your Switch is using.
    return f"{parts[0]}.{parts[1]}.{parts[2]}.99"


def clear_and_assign_ip(ifname: str, local_ip: str):
    # Works with iproute2. This is not bash; this is the script doing setup.
    run(["ip", "addr", "flush", "dev", ifname])
    run(["ip", "addr", "add", f"{local_ip}/16", "dev", ifname], check=True)
    run(["ip", "link", "set", ifname, "up"], check=True)
    run(["ip", "route", "replace", "169.254.0.0/16", "dev", ifname, "src", local_ip])
    run(["ip", "addr", "show", "dev", ifname])


def arp_warmup(ifname: str, host_ip: str):
    # arping may not be installed. Ping fallback is fine; either causes ARP.
    code, _, _ = run(["arping", "-I", ifname, "-c", "3", host_ip])
    if code != 0:
        run(["ping", "-I", ifname, "-c", "2", "-W", "1", host_ip])


async def tcp_send(host_ip: str, port: int, local_ip: str, data: bytes, out: Path, timeout: float):
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)

    print(f"[tcp] connecting {local_ip} -> {host_ip}:{port}")

    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    await sock.bind((local_ip, 0))
    await sock.connect((host_ip, port))
    stream = trio.SocketStream(sock)

    rx_files = []
    try:
        print(f"[tcp] sending {len(data)} bytes")
        await stream.send_all(data)
        await stream.send_eof()

        with trio.move_on_after(timeout):
            while True:
                chunk = await stream.receive_some(65535)
                if not chunk:
                    break
                ts = int(time.time() * 1000)
                p = responses / f"response_{ts}.bin"
                p.write_bytes(chunk)
                rx_files.append(str(p))
                print(f"[tcp] rx {len(chunk)} bytes head={chunk[:128].hex()} -> {p}")
    finally:
        await stream.aclose()

    return {
        "host_ip": host_ip,
        "port": port,
        "local_ip": local_ip,
        "sent_len": len(data),
        "response_files": rx_files,
    }


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    events = out / "events.log"

    def log(msg: str):
        print(msg)
        with events.open("a") as f:
            f.write(msg + "\n")

    if os.geteuid() != 0:
        raise SystemExit("Run as root.")

    stream_data = Path(args.stream).read_bytes()
    if not stream_data.startswith(b"CLTP SUPPLY "):
        raise SystemExit("Input must be a full CLTP SUPPLY stream, not just payload. Use tomodachi_cltp_ltd_codec.py ltd-to-cltp.")

    keys = ldn.load_keys(args.keys)
    network, nd = await scan_target(keys, args.local_communication_id, args.scan_rounds)
    if network is None:
        raise SystemExit("No target LDN network found")

    host_ip = choose_host_ip(network, args.host_ip)
    if not host_ip:
        raise SystemExit("Could not determine host IP; pass --host-ip")

    local_ip = choose_local_ip(host_ip, args.local_ip)
    nd["chosen_host_ip"] = host_ip
    nd["chosen_local_ip"] = local_ip
    (out / "join_target.json").write_text(json.dumps(nd, indent=2))

    key_derivation = ldn.KeyDerivation(keys, getattr(network, "protocol", 1))
    wlan_key = None
    if getattr(network, "security_mode", None) == ldn.SECURITY_MODE_PROD:
        wlan_key = key_derivation.derive_data_key(network.server_random, args.passphrase.encode())

    log(f"[ldn-wifi] ssid={network.ssid.hex()} channel={network.channel}")
    log(f"[ldn-wifi] wlan_key={wlan_key.hex() if wlan_key else None}")

    # Low-level association only. This avoids ldn.STANetwork._initialize_network(),
    # which is where your logs timeout.
    async with wlan.create_factory() as factory:
        async with factory.connect_network(
            args.phy,
            args.ifname,
            network.ssid.hex(),
            network.channel,
            wlan_key,
        ) as interface:
            log("[ldn-wifi] associated")

            # Give kernel a moment to expose the interface.
            await trio.sleep(0.5)

            clear_and_assign_ip(args.ifname, local_ip)
            arp_warmup(args.ifname, host_ip)

            # Optional: give the Switch a moment after ARP.
            await trio.sleep(args.delay_before_send)

            result = await tcp_send(host_ip, args.port, local_ip, stream_data, out, args.timeout)
            (out / "send_result.json").write_text(json.dumps(result, indent=2))
            log("[done] send_result.json written")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("stream", help="Full CLTP SUPPLY stream")
    ap.add_argument("--phy", default="phy0")
    ap.add_argument("--ifname", default="ldn")
    ap.add_argument("--local-communication-id", type=parse_int, default=GAME_ID)
    ap.add_argument("--passphrase", default=PASSWORD)
    ap.add_argument("--host-ip", default=None)
    ap.add_argument("--local-ip", default=None)
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", default="cltp_wifi_injector_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
