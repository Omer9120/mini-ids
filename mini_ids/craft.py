"""
Build raw packets by hand (the reverse of packets.py) and write .pcap files.
Used by the tests and by tools/make_demo_pcap.py to create attack traffic
safely, without attacking anything.
"""

from __future__ import annotations

import socket
import struct

from .packets import ACK, SYN


def _mac(text: str) -> bytes:
    return bytes(int(x, 16) for x in text.split(":"))


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ethernet(src_mac: str, dst_mac: str, ethertype: int, payload: bytes) -> bytes:
    return struct.pack("!6s6sH", _mac(dst_mac), _mac(src_mac), ethertype) + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0x4000,
                         ttl, proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + payload


def tcp(src_port: int, dst_port: int, flags: int, seq: int = 1000) -> bytes:
    return struct.pack("!HHIIBBHHH", src_port, dst_port, seq, 0, 5 << 4, flags, 64240, 0, 0)


def udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0) + payload


def dns_query(name: str, tid: int = 0x1337) -> bytes:
    q = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def arp(opcode: int, sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, opcode,
                       _mac(sender_mac), socket.inet_aton(sender_ip),
                       _mac(target_mac), socket.inet_aton(target_ip))


# ---- convenience: whole Ethernet frames

def tcp_frame(src_ip, dst_ip, sport, dport, flags=SYN,
              src_mac="aa:aa:aa:aa:aa:01", dst_mac="bb:bb:bb:bb:bb:01") -> bytes:
    return ethernet(src_mac, dst_mac, 0x0800, ipv4(src_ip, dst_ip, 6, tcp(sport, dport, flags)))


def dns_frame(src_ip, dst_ip, name, sport=53000,
              src_mac="aa:aa:aa:aa:aa:01", dst_mac="bb:bb:bb:bb:bb:01") -> bytes:
    return ethernet(src_mac, dst_mac, 0x0800, ipv4(src_ip, dst_ip, 17, udp(sport, 53, dns_query(name))))


def arp_frame(opcode, sender_mac, sender_ip, target_mac, target_ip) -> bytes:
    dst = "ff:ff:ff:ff:ff:ff" if opcode == 1 else target_mac
    return ethernet(sender_mac, dst, 0x0806, arp(opcode, sender_mac, sender_ip, target_mac, target_ip))


def write_pcap(path: str, frames: list[tuple[float, bytes]], linktype: int = 1) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, data in frames:
            sec = int(ts)
            usec = int(round((ts - sec) * 1e6))
            f.write(struct.pack("<IIII", sec, usec, len(data), len(data)))
            f.write(data)


__all__ = ["ACK", "SYN", "tcp_frame", "dns_frame", "arp_frame", "write_pcap"]
