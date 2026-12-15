"""
Packet parsing: turns raw bytes into simple Python objects.

Supported layers:
    Ethernet II  ->  ARP | IPv4  ->  TCP | UDP  ->  DNS (queries only)

Everything is parsed by hand with the `struct` module so that every byte
offset is visible. No third-party libraries are needed.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

# Link-layer types (the same numbers that pcap / Wireshark use)
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101          # raw IPv4/IPv6, no Ethernet header
LINKTYPE_IPV4 = 228         # raw IPv4 only

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806

PROTO_TCP = 6
PROTO_UDP = 17

# TCP flag bits (byte 13 of the TCP header)
FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20


def mac_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


@dataclass
class ARP:
    opcode: int            # 1 = request ("who has X?"), 2 = reply ("X is at MAC")
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass
class TCP:
    src_port: int
    dst_port: int
    flags: int

    @property
    def is_syn(self) -> bool:
        """A connection attempt: SYN set, ACK not set (first packet of the handshake)."""
        return bool(self.flags & SYN) and not (self.flags & ACK)

    def flag_names(self) -> str:
        names = [(FIN, "FIN"), (SYN, "SYN"), (RST, "RST"), (PSH, "PSH"), (ACK, "ACK"), (URG, "URG")]
        return ",".join(n for bit, n in names if self.flags & bit) or "-"


@dataclass
class UDP:
    src_port: int
    dst_port: int
    payload: bytes = b""


@dataclass
class DNSQuery:
    transaction_id: int
    names: list[str]       # the domain names being asked about


@dataclass
class Packet:
    """One captured frame, with whichever layers we managed to parse."""
    timestamp: float
    length: int
    src_mac: Optional[str] = None
    dst_mac: Optional[str] = None
    arp: Optional[ARP] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    ip_proto: Optional[int] = None
    tcp: Optional[TCP] = None
    udp: Optional[UDP] = None
    dns: Optional[DNSQuery] = None
    notes: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- parsers

def parse_frame(data: bytes, timestamp: float, linktype: int = LINKTYPE_ETHERNET) -> Packet:
    """Entry point: parse one frame according to its link type."""
    pkt = Packet(timestamp=timestamp, length=len(data))
    try:
        if linktype == LINKTYPE_ETHERNET:
            _parse_ethernet(data, pkt)
        elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4):
            if data and (data[0] >> 4) == 4:
                _parse_ipv4(data, pkt)
        else:
            pkt.notes.append(f"unsupported linktype {linktype}")
    except (struct.error, IndexError, ValueError) as exc:
        # Truncated or malformed packets must never crash the IDS.
        pkt.notes.append(f"parse error: {exc}")
    return pkt


def _parse_ethernet(data: bytes, pkt: Packet) -> None:
    # Ethernet II: dst MAC (6) | src MAC (6) | EtherType (2)
    dst, src, ethertype = struct.unpack("!6s6sH", data[:14])
    pkt.dst_mac, pkt.src_mac = mac_to_str(dst), mac_to_str(src)
    payload = data[14:]
    if ethertype == 0x8100:                      # 802.1Q VLAN tag: skip 4 bytes
        ethertype = struct.unpack("!H", payload[2:4])[0]
        payload = payload[4:]
    if ethertype == ETHERTYPE_ARP:
        _parse_arp(payload, pkt)
    elif ethertype == ETHERTYPE_IPV4:
        _parse_ipv4(payload, pkt)


def _parse_arp(data: bytes, pkt: Packet) -> None:
    # Only Ethernet/IPv4 ARP (hardware len 6, protocol len 4) — 28 bytes.
    htype, ptype, hlen, plen, opcode = struct.unpack("!HHBBH", data[:8])
    if hlen != 6 or plen != 4:
        return
    smac, sip, tmac, tip = struct.unpack("!6s4s6s4s", data[8:28])
    pkt.arp = ARP(opcode, mac_to_str(smac), socket.inet_ntoa(sip),
                  mac_to_str(tmac), socket.inet_ntoa(tip))


def _parse_ipv4(data: bytes, pkt: Packet) -> None:
    version_ihl = data[0]
    ihl = (version_ihl & 0x0F) * 4               # header length in bytes
    proto = data[9]
    src, dst = data[12:16], data[16:20]
    pkt.src_ip, pkt.dst_ip, pkt.ip_proto = socket.inet_ntoa(src), socket.inet_ntoa(dst), proto
    frag = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    if frag:                                      # not the first fragment: no L4 header here
        return
    payload = data[ihl:]
    if proto == PROTO_TCP:
        _parse_tcp(payload, pkt)
    elif proto == PROTO_UDP:
        _parse_udp(payload, pkt)


def _parse_tcp(data: bytes, pkt: Packet) -> None:
    src_port, dst_port = struct.unpack("!HH", data[:4])
    flags = data[13]
    pkt.tcp = TCP(src_port, dst_port, flags)


def _parse_udp(data: bytes, pkt: Packet) -> None:
    src_port, dst_port, _length, _checksum = struct.unpack("!HHHH", data[:8])
    pkt.udp = UDP(src_port, dst_port, data[8:])
    if dst_port == 53:
        pkt.dns = parse_dns_query(pkt.udp.payload)


def parse_dns_query(data: bytes) -> Optional[DNSQuery]:
    """Parse the question section of a DNS *query* (QR bit = 0)."""
    if len(data) < 12:
        return None
    tid, flags, qdcount = struct.unpack("!HHH", data[:6])
    if flags & 0x8000:                            # QR=1 -> this is a response
        return None
    names, offset = [], 12
    for _ in range(min(qdcount, 10)):
        labels = []
        while True:
            length = data[offset]
            if length == 0:
                offset += 1
                break
            if length & 0xC0:                     # compression pointer (rare in questions)
                offset += 2
                break
            offset += 1
            labels.append(data[offset:offset + length].decode("ascii", errors="replace"))
            offset += length
        offset += 4                               # QTYPE + QCLASS
        names.append(".".join(labels))
    return DNSQuery(tid, names)
