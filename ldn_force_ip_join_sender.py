#!/usr/bin/env python3
"""
ldn_force_ip_join_sender.py

Normal-player LDN sender with forced client IP patch.

Why:
  Your logs show:
    host Switch: 169.254.4.1
    PC helper IP: 169.254.4.99
    ldn.connect() still times out inside STANetwork._initialize_network()

For a max-2-participant room, the expected client IP is usually:
    169.254.4.2

Also, assigning the Linux interface IP is not enough because the Python ldn
library waits on its own internal STANetwork IP assignment state. This script:

  1. Scans for the Tomodachi LDN room.
  2. Uses normal ldn.connect() so auth/join code still runs.
  3. Concurrently assigns 169.254.4.2/16 to the ldn interface.
  4. Monkey-patches STANetwork._initialize_network:
       - calls the original method first
       - if it fails only with "Failed to obtain IP address"
       - sets likely internal IP fields to the forced IP
       - continues instead of aborting
  5. Sends CLTP SUPPLY to TCP/5002.

Run:
  sudo python3 ldn_force_ip_join_sender.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Output:
  force_ip_sender_out/
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
import socket
import subprocess
import time
from pathlib import Path
from typing import Any

import trio
import ldn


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
        raise RuntimeError(f"{' '.join(cmd)} failed: {p.stderr.strip()}")
    return p.returncode, p.stdout, p.stderr


def iface_exists(ifname: str) -> bool:
    return run(["ip", "link", "show", "dev", ifname])[0] == 0


def assign_ip(ifname: str, local_ip: str) -> bool:
    if not iface_exists(ifname):
        return False
    run(["ip", "link", "set", ifname, "up"])
    run(["ip", "addr", "replace", f"{local_ip}/16", "dev", ifname])
    run(["ip", "route", "replace", "169.254.0.0/16", "dev", ifname, "src", local_ip])
    return True


async def ip_helper(ifname: str, local_ip: str, stop: trio.Event):
    printed = False
    while not stop.is_set():
        ok = await trio.to_thread.run_sync(assign_ip, ifname, local_ip)
        if ok and not printed:
            print(f"[ip-helper] forced {ifname} = {local_ip}/16")
            printed = True
        await trio.sleep(0.2)


def set_attr_if_possible(obj: Any, name: str, value: Any, log: list[str]):
    try:
        setattr(obj, name, value)
        log.append(f"set {name}={value!r}")
    except Exception as e:
        log.append(f"failed {name}: {e!r}")


def patch_ldn_force_ip(local_ip: str, out: Path):
    """
    Monkey-patch ldn.STANetwork._initialize_network. It keeps the original method
    for normal behavior, but if only the IP wait fails, it fills internal fields
    with the expected client IP and allows context entry to continue.
    """
    if not hasattr(ldn, "STANetwork"):
        print("[patch] no ldn.STANetwork found")
        return False

    cls = ldn.STANetwork
    if not hasattr(cls, "_initialize_network"):
        print("[patch] no STANetwork._initialize_network found")
        return False

    original = cls._initialize_network

    async def patched_initialize_network(self, *args, **kwargs):
        try:
            return await original(self, *args, **kwargs)
        except Exception as e:
            msg = str(e)
            if "Failed to obtain IP address" not in msg:
                raise

            print(f"[patch] original _initialize_network hit IP timeout; forcing {local_ip}")

            log = []
            ip_str = local_ip
            ip_obj = ipaddress.ip_address(local_ip)

            # Try common field names used by network wrappers.
            candidates = [
                "ip_address",
                "local_ip",
                "local_address",
                "address",
                "_ip_address",
                "_local_ip",
                "_local_address",
                "_address",
            ]
            for name in candidates:
                set_attr_if_possible(self, name, ip_str, log)

            # Also try object-style IP in underscored alternatives.
            for name in [
                "ip",
                "_ip",
                "local_ip_address",
                "_local_ip_address",
            ]:
                set_attr_if_possible(self, name, ip_obj, log)

            # Some code may store interface-ish state.
            iface = getattr(self, "interface", None) or getattr(self, "_interface", None)
            if iface is not None:
                for name in candidates:
                    set_attr_if_possible(iface, name, ip_str, log)
                for name in ["ip", "_ip", "local_ip_address", "_local_ip_address"]:
                    set_attr_if_possible(iface, name, ip_obj, log)

            # Dump useful introspection for the next patch if this gets further.
            dump = {
                "forced_ip": local_ip,
                "original_error": repr(e),
                "self_type": type(self).__name__,
                "self_attrs": sorted([a for a in dir(self) if not a.startswith("__")])[:300],
                "patch_log": log,
            }
            out.mkdir(parents=True, exist_ok=True)
            (out / "force_ip_patch_dump.json").write_text(json.dumps(dump, indent=2, default=str))
            print("[patch] forced internal IP fields; continuing")
            return None

    cls._initialize_network = patched_initialize_network
    print("[patch] installed STANetwork._initialize_network force-IP patch")
    return True


def pinfo(p: Any) -> dict[str, Any]:
    name = getattr(p, "name", b"")
    return {
        "name": name.decode("utf-8", "replace") if isinstance(name, bytes) else str(name),
        "ip": str(getattr(p, "ip_address", "")),
        "mac": str(getattr(p, "mac_address", "")),
        "app_version": getattr(p, "app_version", None),
        "platform": getattr(p, "platform", None),
        "connected": bool(getattr(p, "connected", False)),
    }


def ninfo(n: Any) -> dict[str, Any]:
    return {
        "local_communication_id": f"0x{int(n.local_communication_id):016x}",
        "scene_id": getattr(n, "scene_id", None),
        "channel": getattr(n, "channel", None),
        "ssid_hex": getattr(n, "ssid", b"").hex(),
        "security_mode": getattr(n, "security_mode", None),
        "app_version": getattr(n, "app_version", None),
        "application_data": getattr(n, "application_data", b"").hex()
            if isinstance(getattr(n, "application_data", None), bytes) else None,
        "participants": [
            pinfo(p)
            for p in getattr(n, "participants", [])
            if getattr(p, "connected", False)
        ],
    }


async def scan_target(keys, lcid: int, rounds: int):
    for i in range(rounds):
        nets = await ldn.scan(keys)
        print(f"[scan] round {i + 1}: {len(nets)} network(s)")
        for idx, n in enumerate(nets):
            try:
                if int(n.local_communication_id) != lcid:
                    continue
            except Exception:
                continue
            info = ninfo(n)
            info["index"] = idx
            print("[target]", json.dumps(info, indent=2))
            return n, info
        await trio.sleep(0.5)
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


def default_client_ip(host_ip: str) -> str:
    parts = host_ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.2"
    return "169.254.4.2"


async def tcp_send(host_ip: str, port: int, local_ip: str, data: bytes, out: Path, timeout: float):
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)

    print(f"[tcp] connecting {local_ip} -> {host_ip}:{port}")
    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    with contextlib.suppress(Exception):
        await sock.bind((local_ip, 0))

    await sock.connect((host_ip, port))
    stream = trio.SocketStream(sock)

    rx_files = []
    try:
        print(f"[tcp] sending {len(data)} bytes")
        await stream.send_all(data)

        with trio.move_on_after(timeout):
            while True:
                chunk = await stream.receive_some(65535)
                if not chunk:
                    break
                p = responses / f"response_{int(time.time() * 1000)}.bin"
                p.write_bytes(chunk)
                rx_files.append(str(p))
                print(f"[tcp] rx {len(chunk)} bytes head={chunk[:128].hex()} -> {p}")

    finally:
        await stream.aclose()

    result = {
        "host_ip": host_ip,
        "local_ip": local_ip,
        "port": port,
        "sent_len": len(data),
        "responses": rx_files,
    }
    (out / "send_result.json").write_text(json.dumps(result, indent=2))
    return result


async def event_logger(conn, out: Path):
    while True:
        ev = await conn.next_event()
        line = repr(ev)
        print("[ldn-event]", line)
        with (out / "ldn_events.log").open("a") as f:
            f.write(line + "\n")


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    keys = ldn.load_keys(args.keys)
    stream_data = Path(args.stream).read_bytes()
    if not stream_data.startswith(b"CLTP SUPPLY "):
        raise SystemExit("Input must be a full CLTP SUPPLY stream.")

    network, target_info = await scan_target(keys, args.local_communication_id, args.scan_rounds)
    if network is None:
        raise SystemExit("Target LDN network not found")

    host_ip = choose_host_ip(network, args.host_ip)
    if not host_ip:
        raise SystemExit("Could not determine host IP")

    local_ip = args.local_ip or default_client_ip(host_ip)
    target_info["chosen_host_ip"] = host_ip
    target_info["chosen_local_ip"] = local_ip
    (out / "target_network.json").write_text(json.dumps(target_info, indent=2))

    patch_ldn_force_ip(local_ip, out)

    param = ldn.ConnectNetworkParam()
    param.keys = keys
    param.phyname = args.phy
    param.ifname = args.ifname
    param.network = network
    param.password = args.passphrase.encode()
    param.name = args.nickname.encode()
    param.app_version = args.app_version

    if hasattr(param, "platform"):
        param.platform = ldn.PLATFORM_NX

    stop_ip = trio.Event()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(ip_helper, args.ifname, local_ip, stop_ip)

        try:
            print("[ldn] connecting with force-IP patch active")
            print(f"[ldn] expected client IP: {local_ip}")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered; IP timeout bypassed or passed")
                stop_ip.set()

                await trio.to_thread.run_sync(assign_ip, args.ifname, local_ip)

                joined = {
                    "host_ip": host_ip,
                    "local_ip": local_ip,
                    "conn_type": type(conn).__name__,
                }
                for attr in dir(conn):
                    if attr in ["ip_address", "local_ip", "address", "mac_address", "ifname"]:
                        with contextlib.suppress(Exception):
                            joined[attr] = str(getattr(conn, attr))
                (out / "joined_info.json").write_text(json.dumps(joined, indent=2))

                nursery.start_soon(event_logger, conn, out)

                await trio.sleep(args.delay_before_send)
                await tcp_send(host_ip, args.port, local_ip, stream_data, out, args.timeout)
                nursery.cancel_scope.cancel()

        finally:
            stop_ip.set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("stream")
    ap.add_argument("--phy", default="phy0")
    ap.add_argument("--ifname", default="ldn")
    ap.add_argument("--local-communication-id", type=parse_int, default=GAME_ID)
    ap.add_argument("--passphrase", default=PASSWORD)
    ap.add_argument("--nickname", default="PC")
    ap.add_argument("--app-version", type=int, default=2)
    ap.add_argument("--host-ip", default=None)
    ap.add_argument("--local-ip", default=None, help="default is host subnet .2, e.g. 169.254.4.2")
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", default="force_ip_sender_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
