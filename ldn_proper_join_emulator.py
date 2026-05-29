#!/usr/bin/env python3
"""
ldn_proper_join_emulator.py

Experimental normal-player LDN join + CLTP sender.

This uses the ldn library's normal Join/Auth flow instead of just associating
to Wi-Fi and forcing an IP. The goal is to appear as a real participant in the
LDN mesh first, then send the captured/repacked CLTP SUPPLY stream to TCP/5002.

Run:
  sudo python3 ldn_proper_join_emulator.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Optional:
  --host-ip 169.254.4.1
  --nickname NatePC
  --app-version 2
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import time
from typing import Any

import trio
import ldn


GAME_ID = 0x010051F0207B2000
PASSWORD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def parse_int(v: str) -> int:
    return int(v, 0)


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


async def send_cltp(host_ip: str, port: int, stream_data: bytes, out: Path, timeout: float):
    out.mkdir(parents=True, exist_ok=True)
    responses = out / "responses"
    responses.mkdir(exist_ok=True)

    print(f"[tcp] connecting {host_ip}:{port}")
    stream = await trio.open_tcp_stream(host_ip, port)

    rx_files = []
    try:
        print(f"[tcp] sending {len(stream_data)} bytes")
        await stream.send_all(stream_data)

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
        "port": port,
        "sent_len": len(stream_data),
        "responses": rx_files,
    }
    (out / "send_result.json").write_text(json.dumps(result, indent=2))
    return result


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    keys = ldn.load_keys(args.keys)
    stream_data = Path(args.stream).read_bytes()

    if not stream_data.startswith(b"CLTP SUPPLY "):
        raise SystemExit(
            "Input must be a full CLTP SUPPLY stream. "
            "Build one with tomodachi_cltp_ltd_codec.py ltd-to-cltp."
        )

    network, target_info = await scan_target(
        keys,
        args.local_communication_id,
        rounds=args.scan_rounds,
    )

    if network is None:
        raise SystemExit("Target LDN network not found")

    (out / "target_network.json").write_text(json.dumps(target_info, indent=2))

    host_ip = choose_host_ip(network, args.host_ip)
    if not host_ip:
        raise SystemExit("Could not determine host IP. Pass --host-ip.")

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

    # Some ldn versions have optional client_random/address fields.
    if args.spoof_mac and hasattr(param, "address"):
        param.address = ldn.MACAddress(args.spoof_mac)

    print("[ldn] connecting/joining as normal participant")
    print(f"[ldn] nickname={args.nickname} app_version={args.app_version}")

    joined_info = {
        "events": [],
        "host_ip": host_ip,
    }

    try:
        async with ldn.connect(param) as conn:
            print("[ldn] connected/joined enough for STANetwork context")
            joined_info["context_entered"] = True

            # Try to log local info if exposed.
            for attr in ["ip_address", "address", "mac_address", "ifname"]:
                if hasattr(conn, attr):
                    joined_info[attr] = str(getattr(conn, attr))

            (out / "joined_info.json").write_text(json.dumps(joined_info, indent=2))

            async with trio.open_nursery() as nursery:
                send_done = trio.Event()

                async def sender_task():
                    try:
                        await trio.sleep(args.delay_before_send)
                        await send_cltp(host_ip, args.port, stream_data, out, args.timeout)
                    finally:
                        send_done.set()
                        nursery.cancel_scope.cancel()

                async def event_task():
                    while True:
                        ev = await conn.next_event()
                        line = repr(ev)
                        print("[ldn-event]", line)
                        joined_info["events"].append(line)
                        with (out / "ldn_events.log").open("a") as f:
                            f.write(line + "\n")

                nursery.start_soon(event_task)
                nursery.start_soon(sender_task)

    except Exception as e:
        (out / "error.txt").write_text(repr(e))
        raise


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
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--spoof-mac", default=None)
    ap.add_argument("--out", default="proper_join_sender_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
