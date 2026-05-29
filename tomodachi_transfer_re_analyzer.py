#!/usr/bin/env python3
"""
tomodachi_transfer_re_analyzer.py

Offline analyzer for decrypted Tomodachi Life LDN transfer dumps.

Goal:
  Read the decrypted QoS/LDN dump and reconstruct exactly how two Switches
  connect and transfer data, so we can implement the sender accurately.

Inputs supported:
  - qos_decoded folder
  - tomodachi_ldn_deep_out/qos_decoded folder
  - .tar.gz containing qos_decoded
  - folder containing plain_80211/*.bin

What it outputs:
  transfer_re_report/
    summary.txt
    summary.json
    timeline.jsonl
    tcp_streams.json
    udp_packets.json
    cltp_commands.json
    cltp_stream_*.bin
    tcp_payload_*.bin
    udp_payload_*.bin
    hexdumps/*.txt

Usage:
  python3 tomodachi_transfer_re_analyzer.py qos_decoded.tar.gz --out transfer_re_report

Then send me:
  tar -czf transfer_re_report.tar.gz transfer_re_report
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import socket
import struct
import tarfile
import tempfile
import re
from collections import defaultdict


LLC_SNAP_IPV4 = bytes.fromhex("aaaa030000000800")
LLC_SNAP_ARP = bytes.fromhex("aaaa030000000806")


def extract_input(path: Path) -> Path:
    if path.is_dir():
        return path

    if path.name.endswith(".tar.gz") or path.suffix == ".gz":
        tmp = Path(tempfile.mkdtemp(prefix="tomodachi_re_"))
        with tarfile.open(path, "r:gz") as tar:
            tar.extractall(tmp)

        for p in tmp.rglob("qos_decoded"):
            if p.is_dir():
                return p

        for p in tmp.rglob("plain_80211"):
            if p.is_dir():
                return p.parent

        return tmp

    raise SystemExit("Input must be a folder or .tar.gz")


def find_plain_dir(root: Path) -> Path:
    if (root / "plain_80211").exists():
        return root / "plain_80211"

    hits = list(root.rglob("plain_80211"))
    if hits:
        return hits[0]

    raise SystemExit(f"No plain_80211 folder found under {root}")


def safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", s)[:120]


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []
    for off in range(0, len(data), width):
        chunk = data[off:off + width]
        hx = " ".join(f"{b:02x}" for b in chunk).ljust(width * 3 - 1)
        asc = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:08x}  {hx}  |{asc}|")
    return "\n".join(lines)


def ascii_preview(data: bytes, limit: int = 160) -> str:
    data = data[:limit]
    return "".join(chr(b) if 32 <= b <= 126 else "." for b in data)


def strings(data: bytes, min_len: int = 4):
    out = []
    i = 0
    while i < len(data):
        if 32 <= data[i] <= 126:
            j = i
            while j < len(data) and 32 <= data[j] <= 126:
                j += 1
            if j - i >= min_len:
                out.append({"offset": i, "text": data[i:j].decode("ascii", "replace")})
            i = j
        else:
            i += 1
    return out


def parse_arp(body: bytes):
    if len(body) < 28:
        return None
    try:
        htype, ptype = struct.unpack("!HH", body[:4])
        hlen, plen = body[4], body[5]
        op = struct.unpack("!H", body[6:8])[0]
        if hlen != 6 or plen != 4:
            return None
        return {
            "op": op,
            "op_name": "request" if op == 1 else "reply" if op == 2 else str(op),
            "sender_mac": ":".join(f"{x:02X}" for x in body[8:14]),
            "sender_ip": socket.inet_ntoa(body[14:18]),
            "target_mac": ":".join(f"{x:02X}" for x in body[18:24]),
            "target_ip": socket.inet_ntoa(body[24:28]),
        }
    except Exception:
        return None


def parse_ipv4(plain: bytes):
    if not plain.startswith(LLC_SNAP_IPV4):
        return None

    ip = plain[8:]
    if len(ip) < 20 or ip[0] >> 4 != 4:
        return None

    ihl = (ip[0] & 0x0F) * 4
    total = int.from_bytes(ip[2:4], "big")
    proto = ip[9]
    src = socket.inet_ntoa(ip[12:16])
    dst = socket.inet_ntoa(ip[16:20])
    body = ip[ihl:total]

    return {
        "src": src,
        "dst": dst,
        "proto": proto,
        "body": body,
        "ip_total": total,
    }


def parse_tcp(body: bytes):
    if len(body) < 20:
        return None

    sport = int.from_bytes(body[0:2], "big")
    dport = int.from_bytes(body[2:4], "big")
    seq = int.from_bytes(body[4:8], "big")
    ack = int.from_bytes(body[8:12], "big")
    doff = (body[12] >> 4) * 4
    flags = body[13]
    win = int.from_bytes(body[14:16], "big")
    payload = body[doff:]

    flag_names = []
    if flags & 0x01: flag_names.append("FIN")
    if flags & 0x02: flag_names.append("SYN")
    if flags & 0x04: flag_names.append("RST")
    if flags & 0x08: flag_names.append("PSH")
    if flags & 0x10: flag_names.append("ACK")
    if flags & 0x20: flag_names.append("URG")
    if flags & 0x40: flag_names.append("ECE")
    if flags & 0x80: flag_names.append("CWR")

    return {
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "flag_names": flag_names,
        "window": win,
        "payload": payload,
    }


def parse_udp(body: bytes):
    if len(body) < 8:
        return None

    sport, dport, length, csum = struct.unpack("!HHHH", body[:8])
    payload = body[8:length]
    return {
        "sport": sport,
        "dport": dport,
        "length": length,
        "checksum": csum,
        "payload": payload,
    }


def parse_cltp_stream(data: bytes):
    cmds = []
    off = 0

    # CLTP commands are C-strings, often:
    #   CLTP SUPPLY 0xc34\0 + payload
    #   CLTP ACCEPT\0
    while off < len(data):
        pos = data.find(b"CLTP ", off)
        if pos < 0:
            break
        nul = data.find(b"\x00", pos)
        if nul < 0:
            break

        header = data[pos:nul].decode("ascii", "replace")
        payload_start = nul + 1

        entry = {
            "offset": pos,
            "header": header,
            "payload_start": payload_start,
            "payload_len_declared": None,
            "payload_end_guess": None,
            "payload_head_hex": "",
            "payload_strings": [],
        }

        m = re.search(r"0x([0-9a-fA-F]+)", header)
        if m:
            size = int(m.group(1), 16)
            entry["payload_len_declared"] = size
            entry["payload_end_guess"] = payload_start + size
            payload = data[payload_start:payload_start + size]
            entry["payload_head_hex"] = payload[:256].hex()
            entry["payload_ascii_preview"] = ascii_preview(payload, 160)
            entry["payload_strings"] = strings(payload)[:80]
            off = payload_start + size
        else:
            entry["payload_ascii_preview"] = ""
            off = payload_start

        cmds.append(entry)

    return cmds


def direction_key(src, sport, dst, dport):
    return (src, sport, dst, dport)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("input", help="qos_decoded folder or tar.gz")
    ap.add_argument("--out", default="transfer_re_report")
    args = ap.parse_args()

    root = extract_input(Path(args.input))
    plain_dir = find_plain_dir(root)

    out = Path(args.out)
    hexdumps = out / "hexdumps"
    payloads = out / "payloads"
    out.mkdir(parents=True, exist_ok=True)
    hexdumps.mkdir(exist_ok=True)
    payloads.mkdir(exist_ok=True)

    timeline = []
    tcp_packets = []
    udp_packets = []
    arp_packets = []

    for f in sorted(plain_dir.glob("*.bin")):
        try:
            frame_no = int(f.name.split("_")[0])
        except Exception:
            frame_no = len(timeline)

        plain = f.read_bytes()

        if plain.startswith(LLC_SNAP_ARP):
            arp = parse_arp(plain[8:])
            if arp:
                ev = {
                    "frame": frame_no,
                    "kind": "ARP",
                    **arp,
                }
                arp_packets.append(ev)
                timeline.append(ev)
            continue

        ip = parse_ipv4(plain)
        if not ip:
            continue

        if ip["proto"] == 6:
            tcp = parse_tcp(ip["body"])
            if not tcp:
                continue
            payload = tcp.pop("payload")
            ev = {
                "frame": frame_no,
                "kind": "TCP",
                "src": ip["src"],
                "dst": ip["dst"],
                **tcp,
                "payload_len": len(payload),
                "payload_head_hex": payload[:128].hex(),
                "payload_ascii": ascii_preview(payload),
            }
            tcp_packets.append({**ev, "payload": payload})
            timeline.append(ev)

            if payload:
                fn = payloads / f"tcp_payload_{frame_no}_{safe_name(ip['src'])}_{tcp['sport']}_to_{safe_name(ip['dst'])}_{tcp['dport']}.bin"
                fn.write_bytes(payload)

        elif ip["proto"] == 17:
            udp = parse_udp(ip["body"])
            if not udp:
                continue
            payload = udp.pop("payload")
            ev = {
                "frame": frame_no,
                "kind": "UDP",
                "src": ip["src"],
                "dst": ip["dst"],
                **udp,
                "payload_len": len(payload),
                "payload_head_hex": payload[:128].hex(),
                "payload_ascii": ascii_preview(payload),
                "strings": strings(payload)[:40],
            }
            udp_packets.append({**ev, "payload": payload})
            timeline.append(ev)

            if payload:
                fn = payloads / f"udp_payload_{frame_no}_{safe_name(ip['src'])}_{udp['sport']}_to_{safe_name(ip['dst'])}_{udp['dport']}.bin"
                fn.write_bytes(payload)

    # Reassemble TCP streams per direction by seq, deduplicating retransmits.
    streams = {}
    seq_maps = defaultdict(dict)

    for p in tcp_packets:
        key = direction_key(p["src"], p["sport"], p["dst"], p["dport"])
        payload = p["payload"]
        if not payload:
            continue
        seq_maps[key][p["seq"]] = {
            "frame": p["frame"],
            "payload": payload,
        }

    cltp_commands = []

    for key, seq_map in seq_maps.items():
        data = b"".join(seq_map[seq]["payload"] for seq in sorted(seq_map))
        src, sport, dst, dport = key
        name = f"{safe_name(src)}_{sport}_to_{safe_name(dst)}_{dport}"
        stream_file = out / f"tcp_stream_{name}.bin"
        stream_file.write_bytes(data)
        (hexdumps / f"tcp_stream_{name}.txt").write_text(hexdump(data[:4096]))

        cmds = parse_cltp_stream(data)
        for ci, cmd in enumerate(cmds):
            cmd["stream"] = name
            cmd["src"] = src
            cmd["sport"] = sport
            cmd["dst"] = dst
            cmd["dport"] = dport
            cmd["stream_file"] = str(stream_file)
            cltp_commands.append(cmd)

            if cmd["payload_len_declared"]:
                ps = cmd["payload_start"]
                pe = ps + cmd["payload_len_declared"]
                cf = out / f"cltp_{len(cltp_commands)-1:02d}_{safe_name(cmd['header'])}.bin"
                cf.write_bytes(data[cmd["offset"]:pe])
                pf = out / f"cltp_{len(cltp_commands)-1:02d}_{safe_name(cmd['header'])}_payload.bin"
                pf.write_bytes(data[ps:pe])
                (hexdumps / f"{cf.stem}.txt").write_text(hexdump(data[cmd["offset"]:min(pe, cmd["offset"] + 4096)]))
                cmd["command_file"] = str(cf)
                cmd["payload_file"] = str(pf)

        streams[name] = {
            "src": src,
            "sport": sport,
            "dst": dst,
            "dport": dport,
            "length": len(data),
            "file": str(stream_file),
            "head_ascii": ascii_preview(data),
            "head_hex": data[:128].hex(),
            "strings": strings(data)[:120],
            "cltp_command_count": len(cmds),
            "cltp_headers": [c["header"] for c in cmds],
            "frames": [seq_map[seq]["frame"] for seq in sorted(seq_map)],
        }

    # Clean JSON copies without raw payload bytes.
    tcp_packets_json = []
    for p in tcp_packets:
        q = dict(p)
        q.pop("payload", None)
        tcp_packets_json.append(q)

    udp_packets_json = []
    for p in udp_packets:
        q = dict(p)
        q.pop("payload", None)
        udp_packets_json.append(q)

    # Sort timeline by frame number.
    timeline.sort(key=lambda x: x.get("frame", 0))

    for name, data in [
        ("timeline.jsonl", timeline),
    ]:
        with (out / name).open("w") as fp:
            for item in data:
                fp.write(json.dumps(item, default=str) + "\n")

    (out / "tcp_packets.json").write_text(json.dumps(tcp_packets_json, indent=2, default=str))
    (out / "udp_packets.json").write_text(json.dumps(udp_packets_json, indent=2, default=str))
    (out / "arp_packets.json").write_text(json.dumps(arp_packets, indent=2, default=str))
    (out / "tcp_streams.json").write_text(json.dumps(streams, indent=2, default=str))
    (out / "cltp_commands.json").write_text(json.dumps(cltp_commands, indent=2, default=str))

    # Human report
    lines = []
    lines.append("Tomodachi transfer reverse-engineering report")
    lines.append("")
    lines.append(f"Input root: {root}")
    lines.append(f"Plain frames: {plain_dir}")
    lines.append("")
    lines.append(f"ARP packets: {len(arp_packets)}")
    lines.append(f"TCP packets: {len(tcp_packets)}")
    lines.append(f"UDP packets: {len(udp_packets)}")
    lines.append(f"TCP streams: {len(streams)}")
    lines.append(f"CLTP commands: {len(cltp_commands)}")
    lines.append("")
    lines.append("TCP streams:")
    for name, s in streams.items():
        lines.append(f"  {name}")
        lines.append(f"    {s['src']}:{s['sport']} -> {s['dst']}:{s['dport']}")
        lines.append(f"    length={s['length']} frames={s['frames']}")
        lines.append(f"    head={s['head_ascii']}")
        if s["cltp_headers"]:
            lines.append(f"    CLTP={s['cltp_headers']}")
    lines.append("")
    lines.append("UDP packets:")
    for u in udp_packets_json:
        lines.append(
            f"  frame {u['frame']}: {u['src']}:{u['sport']} -> {u['dst']}:{u['dport']} "
            f"len={u['payload_len']} ascii={u['payload_ascii']}"
        )
    lines.append("")
    lines.append("CLTP commands:")
    for c in cltp_commands:
        lines.append(f"  {c['stream']}: +0x{c['offset']:x} {c['header']}")
        lines.append(f"    payload_len={c['payload_len_declared']}")
        lines.append(f"    strings={[x['text'] for x in c.get('payload_strings', [])[:12]]}")
    lines.append("")
    lines.append("Next reverse-engineering targets:")
    lines.append("  1. Compare all UDP packets before TCP/5002. Those may be Tomodachi's custom connect/request protocol.")
    lines.append("  2. Compare CLTP SUPPLY vs CLTP ACCEPT timing and stream ports.")
    lines.append("  3. If the Switch UI requires a request prompt, look for a UDP command before TCP SYN/CLTP.")
    lines.append("  4. Recreate that UDP command first, then send CLTP SUPPLY after ACCEPT/ready state.")

    (out / "summary.txt").write_text("\n".join(lines) + "\n")

    summary = {
        "input_root": str(root),
        "plain_dir": str(plain_dir),
        "arp_count": len(arp_packets),
        "tcp_packet_count": len(tcp_packets),
        "udp_packet_count": len(udp_packets),
        "tcp_stream_count": len(streams),
        "cltp_command_count": len(cltp_commands),
        "streams": streams,
        "cltp_headers": [c["header"] for c in cltp_commands],
    }
    (out / "summary.json").write_text(json.dumps(summary, indent=2, default=str))

    print((out / "summary.txt").read_text())
    print("[out]", out)


if __name__ == "__main__":
    main()
