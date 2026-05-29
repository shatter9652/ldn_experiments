#!/usr/bin/env python3
"""
ldn_explicit_join_request_v8.py

Adaptive explicit-join tester/sender for Tomodachi LDN.

Why v8:
  You proved:
    - Wi-Fi association works
    - forced 169.254.4.2 works enough for TCP
    - CLTP SUPPLY can be sent to 169.254.4.1:5002
    - but the Switch UI never sees a join/request
    - v7 still gets DisconnectEvent(reason=6) == connection lost

So this version focuses on the missing bit:
  "send a real LDN join/connect/auth request like a Switch would."

Because different installed `ldn` versions name the internal methods differently,
this script is adaptive:
  1. Scans target network.
  2. Patches the IP timeout.
  3. Dumps STANetwork source/method list to output.
  4. After context entry, explicitly tries internal zero-arg methods whose names
     look like auth/join/request/connect/start handshakes.
  5. Watches events.
  6. If requested, sends CLTP after the explicit join attempts.

This is not just copy/paste snippets; it is a standalone script.

Run join-only first:
  sudo -E python3 ldn_explicit_join_request_v8.py prod.keys \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --join-only \
    --cleanup-first \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

Then test with CLTP:
  sudo -E python3 ldn_explicit_join_request_v8.py prod.keys replay_extract/cltp_supply_00.bin \
    --phy phy0 \
    --host-ip 169.254.4.1 \
    --local-ip 169.254.4.2 \
    --nickname keenen \
    --cleanup-first \
    --send-anyway \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

If it still does not show the Switch join UI, send me:
  tar -czf explicit_join_v8_out.tar.gz explicit_join_v8_out
"""

from __future__ import annotations

import argparse
import contextlib
import inspect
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

# Method names likely to represent the actual Switch-like station auth/join path.
# We only auto-call bound async/sync methods that take no required args.
JOIN_METHOD_KEYWORDS = [
    "auth",
    "challenge",
    "join",
    "request",
    "connect",
    "station",
    "network",
    "mesh",
]

# Things that are too broad/dangerous to call blindly.
DENY_METHOD_NAME_PARTS = [
    "__",
    "decode",
    "encode",
    "monitor",
    "process",
    "loop",
    "event",
    "queue",
    "close",
    "destroy",
    "disconnect",
    "leave",
    "stop",
    "start",       # start is already running inside ldn.connect()
    "initialize",  # we patch this separately
]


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


def dump_ldn_runtime(out: Path):
    out.mkdir(parents=True, exist_ok=True)

    const = {}
    for name in dir(ldn):
        if name.startswith(("DISCONNECT", "AUTH", "ACCEPT", "SECURITY", "PLATFORM")):
            value = getattr(ldn, name)
            if isinstance(value, (int, str, bool)):
                const[name] = value
    reverse_disconnect = {str(v): k for k, v in const.items() if k.startswith("DISCONNECT")}

    runtime = {
        "ldn_file": getattr(ldn, "__file__", None),
        "constants": const,
        "disconnect_reason_names": reverse_disconnect,
        "ldn_attrs": sorted([x for x in dir(ldn) if not x.startswith("__")]),
    }

    if hasattr(ldn, "STANetwork"):
        cls = ldn.STANetwork
        runtime["STANetwork_methods"] = [
            x for x in dir(cls)
            if callable(getattr(cls, x, None)) and not x.startswith("__")
        ]
        with contextlib.suppress(Exception):
            (out / "STANetwork_source.py").write_text(inspect.getsource(cls))

    if hasattr(ldn, "ConnectNetworkParam"):
        with contextlib.suppress(Exception):
            runtime["ConnectNetworkParam_attrs"] = sorted([
                x for x in dir(ldn.ConnectNetworkParam()) if not x.startswith("__")
            ])

    (out / "ldn_runtime.json").write_text(json.dumps(runtime, indent=2, default=str))
    print("[runtime] ldn:", runtime["ldn_file"])
    print("[runtime] disconnect reasons:", reverse_disconnect)
    print("[runtime] STANetwork methods:", runtime.get("STANetwork_methods", []))
    return runtime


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

            for target_name, target in [
                ("self", self),
                ("interface", getattr(self, "interface", None)),
                ("_interface", getattr(self, "_interface", None)),
            ]:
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
                "attrs": sorted([x for x in dir(self) if not x.startswith("__")])[:900],
                "dict": {k: repr(v)[:500] for k, v in getattr(self, "__dict__", {}).items()},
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

    async def patched(self, *args, **kwargs):
        print("[patch] _monitor_network watchdog bypass active")
        out.mkdir(parents=True, exist_ok=True)
        (out / "monitor_watchdog_bypassed.txt").write_text(
            "Bypassed STANetwork._monitor_network to avoid disconnecting only because "
            "broadcast action frames are not visible after joining.\n"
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


def method_is_candidate(name: str) -> bool:
    ln = name.lower()
    if any(x in ln for x in DENY_METHOD_NAME_PARTS):
        return False
    return any(x in ln for x in JOIN_METHOD_KEYWORDS)


def callable_takes_no_required_args(method) -> bool:
    try:
        sig = inspect.signature(method)
    except Exception:
        return False
    for p in sig.parameters.values():
        if p.kind in (p.VAR_POSITIONAL, p.VAR_KEYWORD):
            continue
        if p.default is p.empty:
            # Bound method signature should not include self. If it has required
            # args, we do not know how to call it safely.
            return False
    return True


async def maybe_call_method(obj: Any, name: str, out: Path):
    method = getattr(obj, name)
    rec = {
        "method": name,
        "object_type": type(obj).__name__,
        "callable": callable(method),
        "called": False,
        "ok": False,
        "result": None,
        "error": None,
    }

    if not callable(method):
        return rec
    if not callable_takes_no_required_args(method):
        rec["error"] = "required_args_or_unknown_signature"
        return rec

    try:
        print(f"[explicit-join] calling {type(obj).__name__}.{name}()")
        result = method()
        rec["called"] = True
        if inspect.isawaitable(result):
            result = await result
        rec["ok"] = True
        rec["result"] = repr(result)[:500]
        return rec
    except Exception as e:
        rec["called"] = True
        rec["error"] = repr(e)
        return rec


async def explicit_join_attempts(conn: Any, out: Path):
    """
    Try to call likely internal zero-arg handshake methods.
    This is intentionally conservative: no methods with required args are called.
    """
    print("[explicit-join] scanning runtime methods")
    objects = [("conn", conn)]
    for attr in ["interface", "_interface", "network", "_network", "param", "_param"]:
        if hasattr(conn, attr):
            with contextlib.suppress(Exception):
                obj = getattr(conn, attr)
                if obj is not None:
                    objects.append((attr, obj))

    # Include nested objects from __dict__ if they look relevant.
    for k, v in getattr(conn, "__dict__", {}).items():
        lk = k.lower()
        if any(x in lk for x in ["auth", "join", "network", "station", "interface", "param"]):
            if v is not None:
                objects.append((k, v))

    seen_obj_ids = set()
    records = []

    for obj_name, obj in objects:
        if id(obj) in seen_obj_ids:
            continue
        seen_obj_ids.add(id(obj))

        methods = [m for m in dir(obj) if method_is_candidate(m)]
        print(f"[explicit-join] {obj_name}:{type(obj).__name__} candidate methods:", methods)

        for m in methods:
            rec = await maybe_call_method(obj, m, out)
            rec["container"] = obj_name
            records.append(rec)
            # small delay lets frames/events process
            await trio.sleep(0.25)

    out.mkdir(parents=True, exist_ok=True)
    (out / "explicit_join_attempts.json").write_text(json.dumps(records, indent=2, default=str))
    return records


async def collect_events(conn, out: Path, timeout: float):
    events = []
    print("[events] collecting conn.next_event()")
    with trio.move_on_after(timeout):
        while True:
            ev = await conn.next_event()
            rec = {"time": time.time(), "type": type(ev).__name__, "repr": repr(ev)}
            for attr in ["reason", "index", "participant"]:
                if hasattr(ev, attr):
                    with contextlib.suppress(Exception):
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

    dump_ldn_runtime(out)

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
            print("[ldn] connecting with adaptive explicit join")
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
                    "conn_dict": {k: repr(v)[:500] for k, v in getattr(conn, "__dict__", {}).items()},
                    "conn_methods": [m for m in dir(conn) if callable(getattr(conn, m, None)) and not m.startswith("__")],
                }, indent=2, default=str))

                # This is the new part.
                await explicit_join_attempts(conn, out)

                # Watch for effects.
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
    ap.add_argument("--out", default="explicit_join_v8_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
