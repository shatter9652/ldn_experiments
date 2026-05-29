#!/usr/bin/env python3
"""
tomodachi_custom_protocol_sender_v13.py

Tomodachi Life custom local-transfer sender, tighter timing.

What changed from v12:
  - Keeps the host->client TCP/5002 probe connection open until after CLTP send.
    Real trace keeps that probe connection alive until near the end.
  - Sends CLTP very soon after the host probe by default:
      --after-probe-delay 0.05
    Real trace: host probe at frame 794, client outbound CLTP connection at 812.
  - Splits CLTP send into:
      header "CLTP SUPPLY 0x...\0"
      short delay
      payload
    This matches the capture more closely than one big send().
  - Keeps UDP/5001 heartbeat alive until the end.
  - Saves detailed logs and any CLTP response.

Run:
  sudo -E python3 tomodachi_custom_protocol_sender_v13.py prod.keys replay_extract/cltp_supply_00.bin \
    --phy phy0 \
    --host-ip 169.254.28.1 \
    --local-ip 169.254.28.2 \
    --nickname keenen \
    --cleanup-first \
    --bypass-monitor-watchdog \
    --passphrase ABCDEFGHIJKLMNOPQRSTUVWXYZ

If your room IP changes, update --host-ip/--local-ip.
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
UDP_MAGIC = b"\x01\x00\x00\x00"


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


def dump_runtime(out: Path):
    const = {}
    for name in dir(ldn):
        if name.startswith(("DISCONNECT", "AUTH", "ACCEPT", "SECURITY", "PLATFORM")):
            val = getattr(ldn, name)
            if isinstance(val, (int, str, bool)):
                const[name] = val
    rev = {str(v): k for k, v in const.items() if k.startswith("DISCONNECT")}
    out.mkdir(parents=True, exist_ok=True)
    (out / "runtime.json").write_text(json.dumps({
        "ldn_file": getattr(ldn, "__file__", None),
        "constants": const,
        "disconnect_reason_names": rev,
    }, indent=2))
    print("[runtime] disconnect reasons:", rev)


def set_attr(obj: Any, name: str, value: Any, log: list[str]):
    try:
        setattr(obj, name, value)
        log.append(f"set {type(obj).__name__}.{name}={value!r}")
    except Exception as e:
        log.append(f"failed {type(obj).__name__}.{name}: {e!r}")


def patch_force_ip(local_ip: str, out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_initialize_network"):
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
                "self_dict": {k: repr(v)[:500] for k, v in getattr(self, "__dict__", {}).items()},
                "log": log,
            }, indent=2, default=str))
            return None

    ldn.STANetwork._initialize_network = patched
    print("[patch] installed force-IP patch")
    return True


def patch_monitor_watchdog(out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_monitor_network"):
        return False

    async def patched(self, *args, **kwargs):
        print("[patch] _monitor_network watchdog bypass active")
        out.mkdir(parents=True, exist_ok=True)
        (out / "monitor_watchdog_bypassed.txt").write_text("Bypassed _monitor_network.\n")
        while True:
            await trio.sleep(3600)

    ldn.STANetwork._monitor_network = patched
    print("[patch] installed _monitor_network watchdog bypass")
    return True


def patch_process_events_ignore_bad_disconnect(out: Path):
    if not hasattr(ldn, "STANetwork") or not hasattr(ldn.STANetwork, "_process_events"):
        return False

    original = ldn.STANetwork._process_events

    async def patched(self, *args, **kwargs):
        out.mkdir(parents=True, exist_ok=True)
        log_path = out / "process_events_patch.log"
        while True:
            try:
                return await original(self, *args, **kwargs)
            except Exception as e:
                msg = repr(e)
                with log_path.open("a") as f:
                    f.write(f"{time.time()}: {msg}\n")
                if "Data frame is not a disconnect frame" in msg:
                    print("[patch] ignored malformed disconnect decode; restarting _process_events")
                    await trio.sleep(0.05)
                    continue
                raise

    ldn.STANetwork._process_events = patched
    print("[patch] installed _process_events malformed-disconnect ignore")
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


async def udp_5001_task(local_ip: str, host_ip: str, out: Path, stop: trio.Event):
    log = out / "udp_5001.log"
    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    await sock.bind((local_ip, 5001))
    print(f"[udp5001] bound {local_ip}:5001")

    async def sender():
        while not stop.is_set():
            await sock.sendto(UDP_MAGIC, (host_ip, 5001))
            with log.open("a") as f:
                f.write(f"{time.time()} tx {host_ip}:5001 {UDP_MAGIC.hex()}\n")
            await trio.sleep(0.2)

    async def receiver():
        while not stop.is_set():
            with trio.move_on_after(0.5):
                data, addr = await sock.recvfrom(2048)
                with log.open("a") as f:
                    f.write(f"{time.time()} rx {addr} {data.hex()}\n")
                print(f"[udp5001] rx {addr} {data.hex()}")
                if data == UDP_MAGIC:
                    await sock.sendto(UDP_MAGIC, addr)
                    with log.open("a") as f:
                        f.write(f"{time.time()} echo {addr} {UDP_MAGIC.hex()}\n")

    async with trio.open_nursery() as nursery:
        nursery.start_soon(sender)
        nursery.start_soon(receiver)
        while not stop.is_set():
            await trio.sleep(0.1)
        nursery.cancel_scope.cancel()


async def host_probe_listener_task(local_ip: str, out: Path, probe_seen: trio.Event, stop: trio.Event):
    log = out / "tcp_5002_probe_listener.log"
    listeners = await trio.open_tcp_listeners(5002, host=local_ip)
    print(f"[tcp-probe] listening on {local_ip}:5002")

    active_streams = []

    async def keep_probe_stream(stream: trio.SocketStream):
        try:
            peer = stream.socket.getpeername()
        except Exception:
            peer = ("unknown", 0)
        print(f"[tcp-probe] accepted host probe from {peer}")
        probe_seen.set()
        active_streams.append(stream)

        with log.open("a") as f:
            f.write(f"{time.time()} accepted {peer}\n")

        # Keep open until stop. Capture unexpected payload but do not close.
        try:
            while not stop.is_set():
                with trio.move_on_after(0.25):
                    data = await stream.receive_some(65535)
                    if data == b"":
                        with log.open("a") as f:
                            f.write(f"{time.time()} peer_closed {peer}\n")
                        return
                    if data:
                        p = out / f"probe_rx_{int(time.time()*1000)}.bin"
                        p.write_bytes(data)
                        print(f"[tcp-probe] rx {len(data)} bytes from {peer}: {data[:64].hex()}")
                        with log.open("a") as f:
                            f.write(f"{time.time()} rx {peer} {len(data)} {data[:128].hex()}\n")
                await trio.sleep(0.02)
        finally:
            with contextlib.suppress(Exception):
                await stream.aclose()
            with log.open("a") as f:
                f.write(f"{time.time()} closed {peer}\n")

    async def accept_loop(listener):
        while not stop.is_set():
            with trio.move_on_after(0.5):
                stream = await listener.accept()
                # Start handler and immediately continue accepting.
                async with trio.open_nursery() as child:
                    child.start_soon(keep_probe_stream, stream)
                    # Do not block this accept loop forever.
                    # Child nursery would block, so cancel it only after handler starts
                    # by delegating actual long-lived work to top-level accept nursery.
                    # This function is replaced below by the top-level nursery version.
                    pass

    async with trio.open_nursery() as nursery:
        async def accept_loop_nonblocking(listener):
            while not stop.is_set():
                with trio.move_on_after(0.5):
                    stream = await listener.accept()
                    nursery.start_soon(keep_probe_stream, stream)

        for listener in listeners:
            nursery.start_soon(accept_loop_nonblocking, listener)
        while not stop.is_set():
            await trio.sleep(0.1)
        nursery.cancel_scope.cancel()


def split_cltp(data: bytes):
    nul = data.find(b"\x00")
    if nul <= 0:
        return data, b""
    return data[:nul+1], data[nul+1:]


async def tcp_send_cltp(host_ip: str, local_ip: str, data: bytes, out: Path, timeout: float, header_payload_delay: float, post_accept_delay: float):
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)
    print(f"[cltp] opening second connection {local_ip} -> {host_ip}:5002")

    sock = trio.socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    with contextlib.suppress(Exception):
        await sock.bind((local_ip, 0))
    await sock.connect((host_ip, 5002))
    stream = trio.SocketStream(sock)

    header, payload = split_cltp(data)
    rx = []
    accepted = False

    try:
        print(f"[cltp] sending header {len(header)} bytes: {header!r}")
        await stream.send_all(header)
        await trio.sleep(header_payload_delay)
        if payload:
            print(f"[cltp] sending payload {len(payload)} bytes")
            await stream.send_all(payload)

        with trio.move_on_after(timeout):
            while True:
                chunk = await stream.receive_some(65535)
                if not chunk:
                    break
                p = responses / f"cltp_response_{int(time.time()*1000)}.bin"
                p.write_bytes(chunk)
                rx.append(str(p))
                print(f"[cltp] rx {len(chunk)} bytes: {chunk[:128].hex()} {chunk[:128]!r}")
                if b"CLTP ACCEPT" in chunk:
                    accepted = True
                    print("[cltp] ✅ got CLTP ACCEPT")
                    await trio.sleep(post_accept_delay)
                    break
    finally:
        await stream.aclose()

    (out / "cltp_send_result.json").write_text(json.dumps({
        "sent_len": len(data),
        "header_len": len(header),
        "payload_len": len(payload),
        "responses": rx,
        "accepted": accepted,
    }, indent=2))
    return accepted


async def collect_events_task(conn, out: Path, stop: trio.Event):
    while not stop.is_set():
        with trio.move_on_after(0.5):
            ev = await conn.next_event()
            rec = {"time": time.time(), "type": type(ev).__name__, "repr": repr(ev)}
            for attr in ["reason", "index", "participant"]:
                if hasattr(ev, attr):
                    with contextlib.suppress(Exception):
                        rec[attr] = repr(getattr(ev, attr))
            print("[ldn-event]", json.dumps(rec, default=str))
            with (out / "ldn_events.log").open("a") as f:
                f.write(json.dumps(rec, default=str) + "\n")


async def main_async(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    if args.cleanup_first:
        cleanup_interfaces([args.ifname, f"{args.ifname}-mon", "ldn-mon", "mon0", "ldnmon0"])

    dump_runtime(out)

    keys = ldn.load_keys(args.keys)
    stream_data = Path(args.stream).read_bytes()
    if not stream_data.startswith(b"CLTP SUPPLY "):
        raise SystemExit("Input stream must be full CLTP SUPPLY stream.")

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
    patch_process_events_ignore_bad_disconnect(out)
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
    stop_proto = trio.Event()
    probe_seen = trio.Event()

    async with trio.open_nursery() as nursery:
        nursery.start_soon(ip_helper, args.ifname, local_ip, stop_ip)
        try:
            print("[ldn] connecting")
            async with ldn.connect(param) as conn:
                print("[ldn] context entered")
                stop_ip.set()
                await trio.to_thread.run_sync(lambda: assign_ip(args.ifname, local_ip))

                (out / "joined_info.json").write_text(json.dumps({
                    "host_ip": host_ip,
                    "local_ip": local_ip,
                    "conn_type": type(conn).__name__,
                    "conn_dict": {k: repr(v)[:500] for k, v in getattr(conn, "__dict__", {}).items()},
                }, indent=2, default=str))

                nursery.start_soon(collect_events_task, conn, out, stop_proto)
                nursery.start_soon(udp_5001_task, local_ip, host_ip, out, stop_proto)
                nursery.start_soon(host_probe_listener_task, local_ip, out, probe_seen, stop_proto)

                print(f"[preflight] waiting up to {args.probe_timeout}s for host TCP probe")
                with trio.move_on_after(args.probe_timeout) as scope:
                    await probe_seen.wait()

                if scope.cancelled_caught:
                    print("[probe] timed out waiting for host probe")
                    if not args.send_without_probe:
                        print("[abort] not sending CLTP because host probe was not seen. Add --send-without-probe to force.")
                        stop_proto.set()
                        nursery.cancel_scope.cancel()
                        return
                else:
                    print(f"[probe] ✅ host probe observed; waiting {args.after_probe_delay}s before CLTP")
                    await trio.sleep(args.after_probe_delay)

                await tcp_send_cltp(
                    host_ip,
                    local_ip,
                    stream_data,
                    out,
                    args.timeout,
                    args.header_payload_delay,
                    args.post_accept_delay,
                )

                print(f"[post] keeping UDP/listener alive for {args.post_seconds}s")
                await trio.sleep(args.post_seconds)

                stop_proto.set()
                nursery.cancel_scope.cancel()

        finally:
            stop_ip.set()
            stop_proto.set()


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
    ap.add_argument("--scan-rounds", type=int, default=20)
    ap.add_argument("--probe-timeout", type=float, default=20.0)
    ap.add_argument("--after-probe-delay", type=float, default=0.05)
    ap.add_argument("--header-payload-delay", type=float, default=0.03)
    ap.add_argument("--post-seconds", type=float, default=8.0)
    ap.add_argument("--post-accept-delay", type=float, default=0.5)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--send-without-probe", action="store_true")
    ap.add_argument("--cleanup-first", action="store_true")
    ap.add_argument("--bypass-monitor-watchdog", action="store_true")
    ap.add_argument("--out", default="tomodachi_custom_sender_v13_out")
    args = ap.parse_args()

    trio.run(main_async, args)


if __name__ == "__main__":
    main()
