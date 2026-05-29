#!/usr/bin/env python3
"""
ldn_join_with_ip_helper_sender.py

Normal-player LDN join + CLTP sender with concurrent manual IP helper.

Why:
  Your ldn.connect() reaches STANetwork.start(), then fails at:
    Failed to obtain IP address after joining network (timeout)

This script keeps the normal ldn.connect() path, but while ldn.connect() is
waiting for an IP, it repeatedly assigns a link-local IP to the ldn interface.

This is different from the previous manual Wi-Fi injector:
  - previous script bypassed ldn.connect(), so the Switch ignored ARP/TCP
  - this script uses ldn.connect(), so auth/join logic still runs
  - the helper only fixes the missing IP step

Run:
  sudo python3 ldn_join_with_ip_helper_sender.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.99 \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Output:
  ip_helper_sender_out/
"""

from __future__ import annotations

import argparse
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


def run(cmd: list[str], check: bool = False) -> tuple[int, str, str]:
    p = subprocess.run(cmd, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {p.stderr.strip()}")
    return p.returncode, p.stdout, p.stderr


def ip_dev_exists(ifname: str) -> bool:
    return run(["ip", "link", "show", "dev", ifname])[0] == 0


def assign_ip_once(ifname: str, local_ip: str, quiet: bool = True) -> bool:
    if not ip_dev_exists(ifname):
        return False

    cmds = [
        ["ip", "link", "set", ifname, "up"],
        ["ip", "addr", "replace", f"{local_ip}/16", "dev", ifname],
        ["ip", "route", "replace", "169.254.0.0/16", "dev", ifname, "src", local_ip],
    ]

    ok = True
    for cmd in cmds:
        code, out, err = run(cmd)
        if code != 0:
            ok = False
            if not quiet:
                print("[ip-helper] failed:", " ".join(cmd), err.strip())
    return ok


async def ip_helper_task(ifname: str, local_ip: str, stop: trio.Event):
    """
    Runs while ldn.connect() is trying to initialize. As soon as the ldn
    interface appears, keep forcing the chosen IP so _initialize_network()
    can observe it and continue instead of timing out.
    """
    printed = False
    while not stop.is_set():
        ok = await trio.to_thread.run_sync(assign_ip_once, ifname, local_ip)
        if ok and not printed:
            print(f"[ip-helper] assigned {local_ip}/16 to {ifname}")
            printed = True
        await trio.sleep(0.2)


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


async def scan_target(keys, lcid: int, rounds: int = 20):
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


def choose_local_ip(host_ip: str, override: str | None) -> str:
    if override:
        return override
    parts = host_ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.{parts[2]}.99"
    return "169.254.4.99"


async def send_cltp(host_ip: str, port: int, local_ip: str, stream_data: bytes, out: Path, timeout: float):
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)

    print(f"[tcp] connecting from {local_ip} to {host_ip}:{port}")

    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_STREAM)

    # Bind is useful because we manually chose the IP.
    try:
        await sock.bind((local_ip, 0))
    except Exception as e:
        print("[tcp] bind warning:", repr(e))

    await sock.connect((host_ip, port))
    stream = trio.SocketStream(sock)

    rx = []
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
                rx.append(str(p))
                print(f"[tcp] rx {len(chunk)} bytes head={chunk[:128].hex()} -> {p}")

    finally:
        await stream.aclose()

    result = {
        "host_ip": host_ip,
        "local_ip": local_ip,
        "port": port,
        "sent_len": len(stream_data),
        "responses": rx,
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
        raise SystemExit("Could not determine host IP. Pass --host-ip.")

    local_ip = choose_local_ip(host_ip, args.local_ip)

    target_info["chosen_host_ip"] = host_ip
    target_info["chosen_local_ip"] = local_ip
    (out / "target_network.json").write_text(json.dumps(target_info, indent=2))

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

    stop_ip_helper = trio.Event()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(ip_helper_task, args.ifname, local_ip, stop_ip_helper)

        try:
            print("[ldn] connecting with normal ldn.connect(), IP helper active")
            async with ldn.connect(param) as conn:
                print("[ldn] connected; IP initialization passed")
                stop_ip_helper.set()

                # Ensure it remains assigned.
                await trio.to_thread.run_sync(assign_ip_once, args.ifname, local_ip, False)

                joined = {"local_ip": local_ip, "host_ip": host_ip}
                for attr in ["ip_address", "address", "mac_address", "ifname"]:
                    if hasattr(conn, attr):
                        joined[attr] = str(getattr(conn, attr))
                (out / "joined_info.json").write_text(json.dumps(joined, indent=2))

                nursery.start_soon(event_logger, conn, out)

                await trio.sleep(args.delay_before_send)
                await send_cltp(host_ip, args.port, local_ip, stream_data, out, args.timeout)
                nursery.cancel_scope.cancel()

        finally:
            stop_ip_helper.set()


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
    ap.add_argument("--local-ip", default=None)
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=5.0)
    ap.add_argument("--out", default="ip_helper_sender_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
