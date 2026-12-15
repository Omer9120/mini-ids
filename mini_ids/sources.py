"""
Where packets come from. Every source is a generator that yields
(timestamp, linktype, raw_bytes).

    read_capture_file()  - .pcap or .pcapng (e.g. saved from Wireshark)
    live_capture()       - Linux: AF_PACKET (full Ethernet frames, needs root)
                           Windows: raw socket + SIO_RCVALL (IP only, needs Administrator)
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import time
from typing import BinaryIO, Iterator

from .packets import LINKTYPE_ETHERNET, LINKTYPE_IPV4

Frame = tuple[float, int, bytes]

PCAP_MAGIC_US = 0xA1B2C3D4        # microsecond timestamps
PCAP_MAGIC_NS = 0xA1B23C4D        # nanosecond timestamps
PCAPNG_SHB = 0x0A0D0D0A           # pcapng "Section Header Block"


# ------------------------------------------------------------------- files

def read_capture_file(path: str) -> Iterator[Frame]:
    with open(path, "rb") as f:
        head = f.read(4)
        f.seek(0)
        if len(head) < 4:
            return
        if struct.unpack("<I", head)[0] == PCAPNG_SHB:
            yield from _read_pcapng(f)
        else:
            yield from _read_pcap(f)


def _read_pcap(f: BinaryIO) -> Iterator[Frame]:
    """Classic libpcap format: 24-byte global header, then 16-byte header per packet."""
    header = f.read(24)
    magic_le = struct.unpack("<I", header[:4])[0]
    if magic_le in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian = "<"
    elif struct.unpack(">I", header[:4])[0] in (PCAP_MAGIC_US, PCAP_MAGIC_NS):
        endian = ">"
    else:
        raise ValueError("not a pcap/pcapng file")
    magic = struct.unpack(endian + "I", header[:4])[0]
    divisor = 1e9 if magic == PCAP_MAGIC_NS else 1e6
    linktype = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF

    while True:
        rec = f.read(16)
        if len(rec) < 16:
            return
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", rec)
        data = f.read(incl_len)
        if len(data) < incl_len:
            return
        yield ts_sec + ts_frac / divisor, linktype, data


def _read_pcapng(f: BinaryIO) -> Iterator[Frame]:
    """
    pcapng (Wireshark's default format) is a list of blocks:
    [type:4][total_length:4][body...][total_length:4]
    We only need: Section Header (byte order), Interface Description
    (link type per interface) and Enhanced/Simple Packet blocks.
    """
    endian = "<"
    interfaces: list[tuple[int, float]] = []      # (linktype, ticks_per_second)
    while True:
        head = f.read(8)
        if len(head) < 8:
            return
        btype = struct.unpack(endian + "I", head[:4])[0]
        if btype == PCAPNG_SHB:
            bom = f.read(4)
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            total = struct.unpack(endian + "I", head[4:8])[0]
            f.seek(total - 12, os.SEEK_CUR)
            interfaces = []
            continue
        total = struct.unpack(endian + "I", head[4:8])[0]
        body = f.read(total - 8)
        if len(body) < total - 8:
            return
        body = body[:-4]                          # drop trailing length copy

        if btype == 1:                            # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            interfaces.append((linktype, _pcapng_tsresol(body[8:], endian)))
        elif btype == 6:                          # Enhanced Packet Block
            if_id, ts_high, ts_low, cap_len, _orig = struct.unpack(endian + "IIIII", body[:20])
            linktype, ticks = interfaces[if_id] if if_id < len(interfaces) else (LINKTYPE_ETHERNET, 1e6)
            ts = ((ts_high << 32) | ts_low) / ticks
            yield ts, linktype, body[20:20 + cap_len]
        elif btype == 3:                          # Simple Packet Block (no timestamp)
            linktype = interfaces[0][0] if interfaces else LINKTYPE_ETHERNET
            yield time.time(), linktype, body[4:]


def _pcapng_tsresol(options: bytes, endian: str) -> float:
    """Read the if_tsresol option (code 9); default is microseconds."""
    i = 0
    while i + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[i:i + 4])
        if code == 0:
            break
        if code == 9 and length >= 1:
            v = options[i + 4]
            return float(2 ** (v & 0x7F)) if v & 0x80 else float(10 ** v)
        i += 4 + ((length + 3) & ~3)              # options are padded to 4 bytes
    return 1e6


# -------------------------------------------------------------------- live

def live_capture(interface: str | None = None, host_ip: str | None = None) -> Iterator[Frame]:
    if sys.platform.startswith("linux"):
        yield from _live_linux(interface)
    elif sys.platform == "win32":
        yield from _live_windows(host_ip)
    else:
        raise OSError("live capture is supported on Linux and Windows; "
                      "on other systems capture with Wireshark/tcpdump and use --pcap")


def _live_linux(interface: str | None) -> Iterator[Frame]:
    ETH_P_ALL = 0x0003                            # every protocol
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    if interface:
        s.bind((interface, 0))
    try:
        while True:
            data = s.recv(65535)
            yield time.time(), LINKTYPE_ETHERNET, data
    finally:
        s.close()


def _live_windows(host_ip: str | None) -> Iterator[Frame]:
    """
    Windows raw sockets deliver IP packets only (no Ethernet header),
    so the ARP detector cannot work in this mode. Run as Administrator.
    """
    if not host_ip:
        host_ip = _guess_local_ip()
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    s.bind((host_ip, 0))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)  # promiscuous: receive all IP packets
    try:
        while True:
            data = s.recvfrom(65535)[0]
            yield time.time(), LINKTYPE_IPV4, data
    finally:
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()


def _guess_local_ip() -> str:
    """The IP of the interface that routes to the internet (no packet is actually sent)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
