#!/usr/bin/env python3
"""
ldn_normal_player_sender_v2.py

Normal-player LDN join + CLTP sender, aligned with your captured flow.

Your latest result:
  - forced IP 169.254.4.2
  - TCP connected to 169.254.4.1:5002
  - sent 3142 bytes
  - but Switch did not show/accept the transfer

Meaning:
  transport works, but the host probably still does not see PC as an accepted
  LDN participant.

This v2 script fixes behavior:
  1. Uses local IP .2 by default.
  2. Can spoof the sender MAC from the working capture:
       70:F0:88:2C:F4:A6
     because the real sender "keenen" used that MAC/IP .2.
  3. Patches wlan.Factory.connect_network() to pass the spoofed MAC to the
     low-level interface creation if the library supports it.
  4. Patches STANetwork._initialize_network only for the IP-timeout case.
  5. After ldn.connect() context enters, it DOES NOT send immediately.
     It rescans LDN advertisements until the host lists a second participant.
  6. Only then sends CLTP SUPPLY to TCP/5002.
  7. If the host never lists PC as a participant, it aborts unless --send-anyway.

Recommended first test:
  sudo python3 ldn_normal_player_sender_v2.py prod.keys Davey_cltp_stream.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --spoof-mac 70:F0:88:2C:F4:A6 \
    --nickname keenen \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

If spoofing the real Switch MAC causes issues, try without --spoof-mac.

Output:
  normal_player_sender_v2_out/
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
from ldn import wlan


GAME_ID = 0x010051F0207B2000
PASSWORD = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
CAPTURED_SENDER_MAC = "70:F0:88:2C:F4:A6"


def parse_int(v: str) -> int:
    return int(v, 0)


def run(cmd: list[str], check: bool = False) -> tuple[int, str, str]:
    p = subprocess.run(cmd, text=True, capture_output=True)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)} failed: {p.stderr.strip()}")
    return p.returncode, p.stdout, p.stderr


def run_print(cmd: list[str], check: bool = False) -> tuple[int, str, str]:
    print("[cmd]", " ".join(cmd))
    code, out, err = run(cmd, check=check)
    if out.strip():
        print(out.rstrip())
    if err.strip():
        print(err.rstrip())
    return code, out, err


def iface_exists(ifname: str) -> bool:
    return run(["ip", "link", "show", "dev", ifname])[0] == 0


def assign_ip(ifname: str, local_ip: str, spoof_mac: str | None = None) -> bool:
    if not iface_exists(ifname):
        return False

    run_print(["ip", "link", "set", ifname, "down"])
    if spoof_mac:
        # Set while down. Ignore failures because some drivers reject it after creation.
        run_print(["ip", "link", "set", "dev", ifname, "address", spoof_mac])
    run_print(["ip", "link", "set", ifname, "up"])
    run_print(["ip", "addr", "replace", f"{local_ip}/16", "dev", ifname])
    run_print(["ip", "route", "replace", "169.254.0.0/16", "dev", ifname, "src", local_ip])
    return True


async def ip_helper(ifname: str, local_ip: str, spoof_mac: str | None, stop: trio.Event):
    printed = False
    while not stop.is_set():
        ok = await trio.to_thread.run_sync(assign_ip, ifname, local_ip, spoof_mac)
        if ok and not printed:
            print(f"[ip-helper] forced {ifname} = {local_ip}/16 mac={spoof_mac or 'unchanged'}")
            printed = True
        await trio.sleep(0.5)


def patch_factory_spoof_mac(spoof_mac: str | None):
    if not spoof_mac:
        return False

    if not hasattr(wlan, "Factory"):
        print("[patch] wlan.Factory not found")
        return False

    cls = wlan.Factory
    if not hasattr(cls, "connect_network"):
        print("[patch] Factory.connect_network not found")
        return False

    original = cls.connect_network

    def patched_connect_network(self, phyname, ifname, ssid, channel, key, *args, **kwargs):
        # Some versions accept address as a positional 6th arg. If caller did not
        # provide one, append spoof_mac.
        if not args and "address" not in kwargs:
            print(f"[patch] injecting connect_network spoof MAC {spoof_mac}")
            return original(self, phyname, ifname, ssid, channel, key, spoof_mac)
        return original(self, phyname, ifname, ssid, channel, key, *args, **kwargs)

    cls.connect_network = patched_connect_network
    print("[patch] installed Factory.connect_network spoof-MAC patch")
    return True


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

            print(f"[patch] IP timeout inside _initialize_network; forcing internal IP {local_ip}")
            log = []
            ip_obj = ipaddress.ip_address(local_ip)

            for target in [self, getattr(self, "interface", None), getattr(self, "_interface", None)]:
                if target is None:
                    continue
                for name in [
                    "ip_address", "local_ip", "local_address", "address",
                    "_ip_address", "_local_ip", "_local_address", "_address"
                ]:
                    set_attr(target, name, local_ip, log)
                for name in ["ip", "_ip", "local_ip_address", "_local_ip_address"]:
                    set_attr(target, name, ip_obj, log)

            out.mkdir(parents=True, exist_ok=True)
            (out / "force_ip_patch_dump.json").write_text(json.dumps({
                "forced_ip": local_ip,
                "error": repr(e),
                "self_type": type(self).__name__,
                "attrs": sorted([x for x in dir(self) if not x.startswith("__")])[:400],
                "log": log,
            }, indent=2, default=str))
            return None

    cls._initialize_network = patched
    print("[patch] installed STANetwork force-IP patch")
    return True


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
        "application_data": getattr(n, "application_data", b"").hex()
            if isinstance(getattr(n, "application_data", None), bytes) else None,
        "participants": [
            participant_dict(p)
            for p in getattr(n, "participants", [])
            if getattr(p, "connected", False)
        ],
    }


async def scan_target(keys, lcid: int, rounds: int, delay: float = 0.5):
    for i in range(rounds):
        nets = await ldn.scan(keys)
        print(f"[scan] round {i + 1}: {len(nets)} network(s)")
        for idx, n in enumerate(nets):
            try:
                if int(n.local_communication_id) != lcid:
                    continue
            except Exception:
                continue
            info = network_dict(n)
            info["index"] = idx
            print("[target]", json.dumps(info, indent=2))
            return n, info
        await trio.sleep(delay)
    return None, None


async def wait_until_participant_visible(keys, lcid: int, local_ip: str, spoof_mac: str | None, nickname: str, timeout: float, out: Path):
    """
    Repeatedly scan advertisements and wait until there are 2 participants or the
    PC's expected IP/MAC/name appears. This is the evidence that the Switch host
    accepted us as a participant.
    """
    print("[join-check] waiting for host advertisement to show us as participant")
    deadline = time.time() + timeout
    scans = []

    while time.time() < deadline:
        nets = await ldn.scan(keys)
        for n in nets:
            with contextlib.suppress(Exception):
                if int(n.local_communication_id) != lcid:
                    continue

            info = network_dict(n)
            scans.append({"time": time.time(), **info})
            parts = info.get("participants", [])

            for p in parts:
                ip_match = p.get("ip") == local_ip
                mac_match = spoof_mac and p.get("mac", "").lower() == spoof_mac.lower()
                name_match = p.get("name") == nickname
                if ip_match or mac_match or name_match:
                    print("[join-check] accepted participant found:", json.dumps(p, indent=2))
                    (out / "accepted_participant.json").write_text(json.dumps({
                        "participant": p,
                        "network": info,
                        "all_scans": scans,
                    }, indent=2))
                    return True, info

            if len(parts) >= 2:
                print("[join-check] network has >=2 participants:", json.dumps(parts, indent=2))
                (out / "accepted_participant.json").write_text(json.dumps({
                    "network": info,
                    "all_scans": scans,
                }, indent=2))
                return True, info

        await trio.sleep(0.5)

    (out / "join_check_failed.json").write_text(json.dumps(scans, indent=2))
    print("[join-check] timed out; host did not advertise us as participant")
    return False, scans[-1] if scans else None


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
        raise SystemExit("Input must be full CLTP SUPPLY stream.")

    network, target = await scan_target(keys, args.local_communication_id, args.scan_rounds)
    if network is None:
        raise SystemExit("Target LDN network not found")

    host_ip = choose_host_ip(network, args.host_ip)
    if not host_ip:
        raise SystemExit("Could not determine host IP")

    local_ip = args.local_ip or default_client_ip(host_ip)

    target["chosen_host_ip"] = host_ip
    target["chosen_local_ip"] = local_ip
    target["spoof_mac"] = args.spoof_mac
    (out / "target_network.json").write_text(json.dumps(target, indent=2))

    patch_factory_spoof_mac(args.spoof_mac)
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
    if args.spoof_mac and hasattr(param, "address"):
        with contextlib.suppress(Exception):
            param.address = ldn.MACAddress(args.spoof_mac)

    stop_ip = trio.Event()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(ip_helper, args.ifname, local_ip, args.spoof_mac, stop_ip)

        try:
            print("[ldn] connecting as normal participant")
            print(f"[ldn] nickname={args.nickname} local_ip={local_ip} spoof_mac={args.spoof_mac}")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered")
                stop_ip.set()
                await trio.to_thread.run_sync(assign_ip, args.ifname, local_ip, args.spoof_mac)

                joined_info = {"host_ip": host_ip, "local_ip": local_ip, "conn_type": type(conn).__name__}
                (out / "joined_info.json").write_text(json.dumps(joined_info, indent=2))

                nursery.start_soon(event_logger, conn, out)

                accepted, latest = await wait_until_participant_visible(
                    keys,
                    args.local_communication_id,
                    local_ip,
                    args.spoof_mac,
                    args.nickname,
                    args.join_visible_timeout,
                    out,
                )

                if not accepted and not args.send_anyway:
                    print("[abort] not visible as participant; not sending CLTP. Use --send-anyway to force.")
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
    ap.add_argument("stream")
    ap.add_argument("--phy", default="phy0")
    ap.add_argument("--ifname", default="ldn")
    ap.add_argument("--local-communication-id", type=parse_int, default=GAME_ID)
    ap.add_argument("--passphrase", default=PASSWORD)
    ap.add_argument("--nickname", default="keenen")
    ap.add_argument("--app-version", type=int, default=2)
    ap.add_argument("--host-ip", default=None)
    ap.add_argument("--local-ip", default=None)
    ap.add_argument("--spoof-mac", default=CAPTURED_SENDER_MAC)
    ap.add_argument("--port", type=int, default=5002)
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--join-visible-timeout", type=float, default=12.0)
    ap.add_argument("--delay-before-send", type=float, default=1.0)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--send-anyway", action="store_true")
    ap.add_argument("--out", default="normal_player_sender_v2_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
