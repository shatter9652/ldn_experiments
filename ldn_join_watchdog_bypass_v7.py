#!/usr/bin/env python3
"""
ldn_join_watchdog_bypass_v7.py

Purpose:
  Your v6 diagnosis showed:
    normal join -> IP timeout
    force IP -> context entered, but no events
  v5 sometimes showed:
    DisconnectEvent(reason=6) == DISCONNECT_CONNECTION_LOST

The LDN wiki says this exact IP-timeout happens when WLAN drivers discard
broadcast action frames after joining. That means the Python library may kill
the connection because it cannot hear host advertisements, even though the
Wi-Fi/TCP path works.

This script tests that theory:
  - patch _initialize_network only for the IP timeout
  - patch _monitor_network to a no-op/sleep loop so the library does NOT emit
    DISCONNECT_CONNECTION_LOST just because broadcast action frames are missing
  - do NOT call ldn.scan while connected
  - optionally send CLTP after a stable wait

This will not magically fix a host-side rejection. It separates:
  A) library watchdog/discarded-action-frame problem
  from
  B) host not accepting us as a participant

Run join-only:
  sudo -E python3 ldn_join_watchdog_bypass_v7.py prod.keys \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --join-only \
    --cleanup-first \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Run CLTP test:
  sudo -E python3 ldn_join_watchdog_bypass_v7.py prod.keys replay_extract/cltp_supply_00.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --cleanup-first \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ \
    --send-anyway
"""

from __future__ import annotations

import argparse
import contextlib
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import time
from typing import Any

import trio
import ldn


GAME_ID = 0x010051F0207B2000
PASSWORD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def parse_int(v: str) -> int:
    return int(v, 0)


def sh(cmd: list[str], check: bool = False, quiet: bool = False) -> tuple[int, str, str]:
    if not quiet:
        print("[cmd]", " ".join(cmd))
    p = subprocess.run(cmd, text=True, capture_output=True)
    if not quiet:
        if p.stdout.strip():
            print(p.stdout.rstrip())
        if p.stderr.strip():
            print(p.stderr.rstrip())
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {p.stderr.strip()}")
    return p.returncode, p.stdout, p.stderr


def cleanup_interfaces(ifnames: list[str]):
    for ifname in ifnames:
        sh(["ip", "link", "set", ifname, "down"], quiet=True)
        sh(["iw", "dev", ifname, "del"], quiet=True)


def iface_exists(ifname: str) -> bool:
    return sh(["ip", "link", "show", "dev", ifname], quiet=True)[0] == 0


def assign_ip(ifname: str, local_ip: str) -> bool:
    if not iface_exists(ifname):
        return False
    sh(["ip", "link", "set", ifname, "up"], quiet=True)
    sh(["ip", "addr", "replace", f"{local_ip}/16", "dev", ifname], quiet=True)
    sh(["ip", "route", "replace", "169.254.0.0/16", "dev", ifname, "src", local_ip], quiet=True)
    return True


async def ip_helper(ifname: str, local_ip: str, stop: trio.Event):
    printed = False
    while not stop.is_set():
        ok = await trio.to_thread.run_sync(lambda: assign_ip(ifname, local_ip))
        if ok and not printed:
            print(f"[ip-helper] forced {ifname} = {local_ip}/16")
            printed = True
        await trio.sleep(0.25)


def dump_constants(out: Path):
    const = {}
    for name in dir(ldn):
        if name.startswith(("DISCONNECT", "AUTH", "ACCEPT", "SECURITY", "PLATFORM")):
            v = getattr(ldn, name)
            if isinstance(v, (int, str, bool)):
                const[name] = v
    rev = {str(v): k for k, v in const.items() if k.startswith("DISCONNECT")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "ldn_constants.json").write_text(json.dumps({
        "constants": const,
        "disconnect_reason_names": rev,
    }, indent=2))
    print("[constants] disconnect reasons:", rev)
    return rev


def set_attr(obj: Any, name: str, value: Any, log: list[str]):
    try:
        setattr(obj, name, value)
        log.append(f"set {type(obj).__name__}.{name}={value!r}")
    except Exception as e:
        log.append(f"failed {type(obj).__name__}.{name}: {e!r}")


def patch_force_ip(local_ip: str, out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_initialize_network"):
        print("[patch] no STANetwork._initialize_network")
        return False

    original = ldn.STANetwork._initialize_network

    async def patched(self, *args, **kwargs):
        try:
            return await original(self, *args, **kwargs)
        except Exception as e:
            if "Failed to obtain IP address" not in str(e):
                raise
            print(f"[patch] IP timeout; forcing internal IP {local_ip}")
            log = []
            ip_obj = ipaddress.ip_address(local_ip)
            for target in [self, getattr(self, "interface", None), getattr(self, "_interface", None)]:
                if target is None:
                    continue
                for name in [
                    "ip_address", "local_ip", "local_address", "address",
                    "_ip_address", "_local_ip", "_local_address", "_address",
                ]:
                    set_attr(target, name, local_ip, log)
                for name in ["ip", "_ip", "local_ip_address", "_local_ip_address"]:
                    set_attr(target, name, ip_obj, log)

            out.mkdir(parents=True, exist_ok=True)
            (out / "force_ip_patch_dump.json").write_text(json.dumps({
                "forced_ip": local_ip,
                "original_error": repr(e),
                "self_type": type(self).__name__,
                "attrs": sorted([x for x in dir(self) if not x.startswith("__")])[:700],
                "dict": {k: repr(v)[:300] for k, v in getattr(self, "__dict__", {}).items()},
                "log": log,
            }, indent=2, default=str))
            return None

    ldn.STANetwork._initialize_network = patched
    print("[patch] installed force-IP patch")
    return True


def patch_monitor_watchdog(out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_monitor_network"):
        print("[patch] no STANetwork._monitor_network")
        return False

    original = ldn.STANetwork._monitor_network

    async def patched(self, *args, **kwargs):
        print("[patch] _monitor_network watchdog bypass active")
        out.mkdir(parents=True, exist_ok=True)
        (out / "monitor_watchdog_bypassed.txt").write_text(
            "STANetwork._monitor_network was bypassed to avoid DISCONNECT_CONNECTION_LOST "
            "when driver drops broadcast action frames after joining.\n"
        )
        while True:
            await trio.sleep(3600)

    ldn.STANetwork._monitor_network = patched
    print("[patch] installed _monitor_network watchdog bypass")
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
            with contextlib.suppress(Exception):
                if int(n.local_communication_id) != lcid:
                    continue
                info = ninfo(n)
                info["index"] = idx
                print("[target]", json.dumps(info, indent=2))
                return n, info
        await trio.sleep(0.5)
    return None, None


def choose_host_ip(network: Any, override: str | None):
    if override:
        return override
    for p in getattr(network, "participants", []):
        if getattr(p, "connected", False):
            ip = str(getattr(p, "ip_address", ""))
            if ip and ip != "0.0.0.0":
                return ip
    return None


def default_client_ip(host_ip: str):
    parts = host_ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.2"
    return "169.254.4.2"


async def collect_events(conn, out: Path, timeout: float):
    events = []
    print("[events] collecting conn.next_event()")
    with trio.move_on_after(timeout):
        while True:
            ev = await conn.next_event()
            rec = {"time": time.time(), "type": type(ev).__name__, "repr": repr(ev)}
            for attr in ["reason", "index", "participant"]:
                if hasattr(ev, attr):
                    rec[attr] = repr(getattr(ev, attr))
            events.append(rec)
            print("[ldn-event]", json.dumps(rec, default=str))
            with (out / "ldn_events.log").open("a") as f:
                f.write(json.dumps(rec, default=str) + "\n")
    (out / "events_summary.json").write_text(json.dumps(events, indent=2, default=str))
    return events


async def tcp_send(host_ip: str, port: int, local_ip: str, data: bytes, out: Path, timeout: float):
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)
    print(f"[tcp] connecting {local_ip} -> {host_ip}:{port}")
    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with contextlib.suppress(Exception):
        await sock.bind((local_ip, 0))
    await sock.connect((host_ip, port))
    stream = trio.SocketStream(sock)

    rx = []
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
                rx.append(str(p))
                print(f"[tcp] rx {len(chunk)} bytes head={chunk[:128].hex()} -> {p}")
    finally:
        await stream.aclose()

    (out / "send_result.json").write_text(json.dumps({
        "host_ip": host_ip,
        "local_ip": local_ip,
        "port": port,
        "sent_len": len(data),
        "responses": rx,
    }, indent=2))


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.cleanup_first:
        cleanup_interfaces([args.ifname, f"{args.ifname}-mon", "ldn-mon", "mon0", "ldnmon0"])

    dump_constants(out)

    keys = ldn.load_keys(args.keys)
    stream_data = b""
    if args.stream:
        stream_data = Path(args.stream).read_bytes()
        if not stream_data.startswith(b"CLTP SUPPLY "):
            raise SystemExit("Input stream must be a full CLTP SUPPLY stream.")

    network, target = await scan_target(keys, args.local_communication_id, args.scan_rounds)
    if network is None:
        raise SystemExit("Target LDN network not found")

    host_ip = choose_host_ip(network, args.host_ip)
    if not host_ip:
        raise SystemExit("Could not determine host IP")
    local_ip = args.local_ip or default_client_ip(host_ip)

    target["chosen_host_ip"] = host_ip
    target["chosen_local_ip"] = local_ip
    (out / "target_network.json").write_text(json.dumps(target, indent=2))

    patch_force_ip(local_ip, out)
    if args.bypass_monitor_watchdog:
        patch_monitor_watchdog(out)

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
            print("[ldn] connecting with force-IP + optional watchdog bypass")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered")
                stop_ip.set()
                await trio.to_thread.run_sync(lambda: assign_ip(args.ifname, local_ip))

                (out / "joined_info.json").write_text(json.dumps({
                    "host_ip": host_ip,
                    "local_ip": local_ip,
                    "conn_type": type(conn).__name__,
                    "join_only": args.join_only,
                    "bypass_monitor_watchdog": args.bypass_monitor_watchdog,
                }, indent=2))

                events = await collect_events(conn, out, args.event_timeout)

                if args.join_only:
                    print("[done] join-only finished")
                    nursery.cancel_scope.cancel()
                    return

                if not args.send_anyway and not events:
                    print("[abort] no events received; use --send-anyway for transport test")
                    nursery.cancel_scope.cancel()
                    return

                await trio.sleep(args.delay_before_send)
                await tcp_send(host_ip, args.port, local_ip, stream_data, out, args.timeout)
                nursery.cancel_scope.cancel()

        finally:
            stop_ip.set()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("keys")
    ap.add_argument("stream", nargs="?")
    ap.add_argument("--phy", default="phy0")
    ap.add_argument("--ifname", default="ldn")
    ap.add_argument("--local-communication-id", type=parse_int, default=GAME_ID)
    ap.add_argument("--passphrase", default=PASSWORD)
    ap.add_argument("--nickname", default="keenen")
    ap.add_argument("--app-version", type=int, default=2)
    ap.add_argument("--host-ip", default=None)
    ap.add_argument("--local-ip", default=None)
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--event-timeout", type=float, default=20.0)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--join-only", action="store_true")
    ap.add_argument("--send-anyway", action="store_true")
    ap.add_argument("--cleanup-first", action="store_true")
    ap.add_argument("--bypass-monitor-watchdog", action="store_true")
    ap.add_argument("--out", default="join_watchdog_bypass_v7_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
