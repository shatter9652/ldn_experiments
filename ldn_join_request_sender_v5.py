#!/usr/bin/env python3
"""
ldn_join_request_sender_v5.py

Fixes v4:
  - Does NOT call ldn.scan() while already inside ldn.connect().
    Your v4 crashed because join-check used ldn.scan(), which tried to create
    a second monitor interface while the STA interface was active:
      OSError: [Errno 23] Too many open files in system
  - Uses conn.next_event() to observe JoinEvent/LeaveEvent instead.
  - Keeps the force-IP patch for the known driver issue:
      Failed to obtain IP address after joining network (timeout)
  - Supports --join-only to test whether the host sees/accepts the PC before
    any CLTP is sent.
  - Uses expected second player IP 169.254.x.2.

Known limitation:
  The LDN common-issues page says some WLAN drivers discard broadcast action
  frames after joining. That is exactly the failure mode behind the IP timeout.
  This script can bypass the library timeout, but if the driver still discards
  required LDN mesh/action frames, the Switch may not show the join UI.

Recommended join test:
  sudo -E python3 ldn_join_request_sender_v5.py prod.keys \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --join-only \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Send if events look good:
  sudo -E python3 ldn_join_request_sender_v5.py prod.keys replay_extract/cltp_supply_00.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Transport-only test:
  add --send-anyway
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
        # iw dev <ifname> del only works for wireless virtual ifaces.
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


def set_attr(obj: Any, name: str, value: Any, log: list[str]):
    try:
        setattr(obj, name, value)
        log.append(f"set {type(obj).__name__}.{name}={value!r}")
    except Exception as e:
        log.append(f"failed {type(obj).__name__}.{name}: {e!r}")


def patch_stanetwork_force_ip(local_ip: str, out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_initialize_network"):
        print("[patch] STANetwork._initialize_network not found")
        return False

    cls = ldn.STANetwork
    original = cls._initialize_network

    async def patched(self, *args, **kwargs):
        try:
            return await original(self, *args, **kwargs)
        except Exception as e:
            if "Failed to obtain IP address" not in str(e):
                raise

            print(f"[patch] _initialize_network IP timeout; forcing internal IP {local_ip}")
            log = []
            ip_obj = ipaddress.ip_address(local_ip)

            targets = [self, getattr(self, "interface", None), getattr(self, "_interface", None)]
            for target in targets:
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
                "attrs": sorted([x for x in dir(self) if not x.startswith("__")])[:500],
                "log": log,
            }, indent=2, default=str))
            return None

    cls._initialize_network = patched
    print("[patch] installed STANetwork force-IP patch")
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


async def scan_target(keys, lcid: int, rounds: int = 20, delay: float = 0.5):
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


def default_client_ip(host_ip: str) -> str:
    parts = host_ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.2"
    return "169.254.4.2"


def is_positive_join_event(text: str, local_ip: str, nickname: str) -> bool:
    t = text.lower()
    return (
        "joinevent" in t
        or local_ip.lower() in t
        or nickname.lower() in t
        or "connected=true" in t
    )


async def collect_join_events(conn, local_ip: str, nickname: str, out: Path, timeout: float):
    print("[join-check] watching conn.next_event(); not scanning during connection")
    events = []
    accepted = False

    with trio.move_on_after(timeout):
        while True:
            ev = await conn.next_event()
            line = repr(ev)
            print("[ldn-event]", line)
            events.append({"time": time.time(), "event": line})
            with (out / "ldn_events.log").open("a") as f:
                f.write(line + "\n")
            if is_positive_join_event(line, local_ip, nickname):
                accepted = True
                break

    (out / "join_events.json").write_text(json.dumps({
        "accepted_guess": accepted,
        "events": events,
    }, indent=2))
    if accepted:
        print("[join-check] saw positive join-ish event")
    else:
        print("[join-check] no positive join event before timeout")
    return accepted, events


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

    result = {
        "host_ip": host_ip,
        "local_ip": local_ip,
        "port": port,
        "sent_len": len(data),
        "responses": rx,
    }
    (out / "send_result.json").write_text(json.dumps(result, indent=2))
    return result


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.cleanup_first:
        cleanup_interfaces([args.ifname, f"{args.ifname}-mon", "ldn-mon", "mon0", "ldnmon0"])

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

    patch_stanetwork_force_ip(local_ip, out)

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
            print("[ldn] connecting as normal participant")
            print(f"[ldn] nickname={args.nickname} local_ip={local_ip}")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered")
                stop_ip.set()
                await trio.to_thread.run_sync(lambda: assign_ip(args.ifname, local_ip))

                (out / "joined_info.json").write_text(json.dumps({
                    "host_ip": host_ip,
                    "local_ip": local_ip,
                    "conn_type": type(conn).__name__,
                    "join_only": args.join_only,
                }, indent=2))

                accepted, _events = await collect_join_events(
                    conn,
                    local_ip,
                    args.nickname,
                    out,
                    args.join_event_timeout,
                )

                if args.join_only:
                    print("[done] join-only mode finished")
                    nursery.cancel_scope.cancel()
                    return

                if not accepted and not args.send_anyway:
                    print("[abort] no positive join event; not sending. Use --send-anyway to test transport.")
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
    ap.add_argument("stream", nargs="?", help="full CLTP SUPPLY stream; optional with --join-only")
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
    ap.add_argument("--join-event-timeout", type=float, default=20.0)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--join-only", action="store_true")
    ap.add_argument("--send-anyway", action="store_true")
    ap.add_argument("--cleanup-first", action="store_true")
    ap.add_argument("--out", default="join_request_sender_v5_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
