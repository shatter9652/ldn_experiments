#!/usr/bin/env python3
"""
ldn_join_diagnose_v6.py

Diagnosis-first LDN join tester for your Tomodachi LDN setup.

Why v6:
  v5 showed:
    [ldn] context entered
    [ldn-event] DisconnectEvent(reason=6)
    no JoinEvent / no participant visibility

That means forcing the IP let the library continue, but the host still did not
accept the PC as a valid LDN participant. This script does NOT pretend that
context-enter == accepted. It diagnoses the disconnect and gives us enough
library/runtime state to patch the right layer next.

What it does:
  1. Dumps ldn constants, especially DISCONNECT_* values, so reason=6 is named.
  2. Scans the target room.
  3. Tries normal ldn.connect() without force-IP patch for a short time.
  4. If it hits the known IP timeout, optionally retries with force-IP patch.
  5. Logs every event and disconnect reason.
  6. Optionally sends CLTP only if a JoinEvent/positive event is seen, unless
     --send-anyway is used.

Run diagnosis:
  sudo -E python3 ldn_join_diagnose_v6.py prod.keys \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --join-only \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Retry with forced IP after normal failure:
  add --force-ip-after-timeout

Transport test:
  sudo -E python3 ldn_join_diagnose_v6.py prod.keys replay_extract/cltp_supply_00.bin \
    --phy phy0 --host-ip 169.254.4.1 --local-ip 169.254.4.2 \
    --nickname keenen --force-ip-after-timeout --send-anyway \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ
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


def dump_ldn_constants(out: Path):
    const = {}
    for name in dir(ldn):
        if (
            name.startswith("DISCONNECT")
            or name.startswith("AUTH")
            or name.startswith("ACCEPT")
            or name.startswith("SECURITY")
            or name.startswith("PLATFORM")
        ):
            value = getattr(ldn, name)
            if isinstance(value, (int, str, bool)):
                const[name] = value
    reverse_disconnect = {}
    for k, v in const.items():
        if k.startswith("DISCONNECT"):
            reverse_disconnect[str(v)] = k
    data = {"constants": const, "disconnect_reason_names": reverse_disconnect}
    out.mkdir(parents=True, exist_ok=True)
    (out / "ldn_constants.json").write_text(json.dumps(data, indent=2, default=str))
    print("[constants] disconnect reasons:", reverse_disconnect)
    return data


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

            (out / "force_ip_patch_dump.json").write_text(json.dumps({
                "forced_ip": local_ip,
                "original_error": repr(e),
                "self_type": type(self).__name__,
                "attrs": sorted([x for x in dir(self) if not x.startswith("__")])[:600],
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


def event_to_record(ev: Any, constants: dict[str, Any]) -> dict[str, Any]:
    rec = {"repr": repr(ev), "type": type(ev).__name__}
    for attr in ["reason", "index", "participant"]:
        if hasattr(ev, attr):
            val = getattr(ev, attr)
            rec[attr] = repr(val)
            if attr == "reason":
                names = constants.get("disconnect_reason_names", {})
                rec["reason_name"] = names.get(str(val), None)
    return rec


def is_positive_event(rec: dict[str, Any], local_ip: str, nickname: str) -> bool:
    text = rec.get("repr", "").lower()
    if rec.get("type") == "JoinEvent":
        return True
    return local_ip.lower() in text or nickname.lower() in text


async def collect_events(conn, out: Path, constants: dict[str, Any], local_ip: str, nickname: str, timeout: float):
    print("[events] collecting conn.next_event()")
    records = []
    accepted = False
    disconnects = []

    with trio.move_on_after(timeout):
        while True:
            ev = await conn.next_event()
            rec = event_to_record(ev, constants)
            rec["time"] = time.time()
            print("[ldn-event]", json.dumps(rec, default=str))
            records.append(rec)
            with (out / "ldn_events.log").open("a") as f:
                f.write(json.dumps(rec, default=str) + "\n")

            if rec["type"] == "DisconnectEvent":
                disconnects.append(rec)
            if is_positive_event(rec, local_ip, nickname):
                accepted = True
                # Don't immediately break; maybe a later disconnect follows.
                if timeout > 3:
                    await trio.sleep(1)
                break

    (out / "events_summary.json").write_text(json.dumps({
        "accepted_guess": accepted,
        "disconnects": disconnects,
        "events": records,
    }, indent=2, default=str))
    return accepted, records, disconnects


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


async def attempt_connect(args, keys, network, host_ip: str, local_ip: str, stream_data: bytes, out: Path, constants: dict[str, Any], force_ip_patch: bool):
    if force_ip_patch:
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
        if force_ip_patch:
            nursery.start_soon(ip_helper, args.ifname, local_ip, stop_ip)
        try:
            print(f"[ldn] connecting force_ip_patch={force_ip_patch}")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered")
                stop_ip.set()
                if force_ip_patch:
                    await trio.to_thread.run_sync(lambda: assign_ip(args.ifname, local_ip))

                accepted, events, disconnects = await collect_events(
                    conn,
                    out,
                    constants,
                    local_ip,
                    args.nickname,
                    args.join_event_timeout,
                )

                if args.join_only:
                    print("[done] join-only finished")
                    nursery.cancel_scope.cancel()
                    return {"accepted": accepted, "disconnects": disconnects}

                if not accepted and not args.send_anyway:
                    print("[abort] no positive join event; not sending. Use --send-anyway for transport test.")
                    nursery.cancel_scope.cancel()
                    return {"accepted": accepted, "disconnects": disconnects}

                await trio.sleep(args.delay_before_send)
                await tcp_send(host_ip, args.port, local_ip, stream_data, out, args.timeout)
                nursery.cancel_scope.cancel()
                return {"accepted": accepted, "disconnects": disconnects}

        finally:
            stop_ip.set()


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.cleanup_first:
        cleanup_interfaces([args.ifname, f"{args.ifname}-mon", "ldn-mon", "mon0", "ldnmon0"])

    constants = dump_ldn_constants(out)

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

    # First attempt: true normal path, no force IP, unless user skips it.
    if not args.skip_normal_attempt:
        try:
            await attempt_connect(args, keys, network, host_ip, local_ip, stream_data, out / "normal_attempt", constants, False)
            return
        except Exception as e:
            print("[normal-attempt-error]", repr(e))
            (out / "normal_attempt_error.txt").write_text(repr(e))

    if args.force_ip_after_timeout or args.skip_normal_attempt:
        await attempt_connect(args, keys, network, host_ip, local_ip, stream_data, out / "force_ip_attempt", constants, True)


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
    ap.add_argument("--skip-normal-attempt", action="store_true")
    ap.add_argument("--force-ip-after-timeout", action="store_true")
    ap.add_argument("--out", default="join_diagnose_v6_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
