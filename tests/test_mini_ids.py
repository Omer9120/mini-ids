"""Run with:  python -m pytest -v"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mini_ids.craft import ACK, SYN, arp_frame, dns_frame, tcp_frame, write_pcap
from mini_ids.detectors import (ArpSpoofDetector, DnsAnomalyDetector, PortScanDetector,
                                SynFloodDetector, shannon_entropy)
from mini_ids.packets import parse_frame
from mini_ids.sources import read_capture_file


def run(detector, frames):
    alerts = []
    for ts, data in frames:
        alerts += detector.process(parse_frame(data, ts))
    return alerts


# ---------------------------------------------------------------- parsing

def test_parse_tcp_syn():
    pkt = parse_frame(tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, SYN), 1.0)
    assert (pkt.src_ip, pkt.dst_ip) == ("10.0.0.1", "10.0.0.2")
    assert pkt.tcp.dst_port == 80 and pkt.tcp.is_syn
    assert pkt.tcp.flag_names() == "SYN"


def test_syn_ack_is_not_a_connection_attempt():
    pkt = parse_frame(tcp_frame("10.0.0.2", "10.0.0.1", 80, 1234, SYN | ACK), 1.0)
    assert not pkt.tcp.is_syn


def test_parse_dns_query():
    pkt = parse_frame(dns_frame("10.0.0.1", "8.8.8.8", "www.example.com"), 1.0)
    assert pkt.dns.names == ["www.example.com"]


def test_parse_arp_reply():
    pkt = parse_frame(arp_frame(2, "00:11:22:33:44:55", "10.0.0.1", "66:77:88:99:aa:bb", "10.0.0.5"), 1.0)
    assert pkt.arp.opcode == 2 and pkt.arp.sender_ip == "10.0.0.1"
    assert pkt.arp.sender_mac == "00:11:22:33:44:55"


def test_truncated_packet_does_not_crash():
    pkt = parse_frame(tcp_frame("10.0.0.1", "10.0.0.2", 1, 2)[:20], 1.0)
    assert pkt.notes and "parse error" in pkt.notes[0]


# ------------------------------------------------------------- detectors

def test_port_scan_detected():
    frames = [(100 + i * 0.1, tcp_frame("10.0.0.66", "10.0.0.5", 40000 + i, port))
              for i, port in enumerate(range(20, 60))]
    alerts = run(PortScanDetector(), frames)
    assert len(alerts) == 1                      # cooldown: one alert, not 26
    assert alerts[0].source == "10.0.0.66" and alerts[0].mitre_id == "T1046"


def test_slow_connections_are_not_a_scan():
    # 30 ports but one every 5 seconds -> never 15 inside a 10s window
    frames = [(100 + i * 5, tcp_frame("10.0.0.7", "10.0.0.5", 40000 + i, 1000 + i)) for i in range(30)]
    assert run(PortScanDetector(), frames) == []


def test_many_connections_to_one_port_is_not_a_scan():
    frames = [(100 + i * 0.05, tcp_frame("10.0.0.7", "1.1.1.1", 40000 + i, 443)) for i in range(100)]
    assert run(PortScanDetector(), frames) == []


def test_syn_flood_detected():
    frames = [(100 + i * 0.01, tcp_frame(f"20.0.{i // 250}.{i % 250 + 1}", "10.0.0.5", 1024 + i, 80))
              for i in range(300)]
    alerts = run(SynFloodDetector(), frames)
    assert len(alerts) == 1 and "spoofed" in alerts[0].message


def test_arp_spoof_detected():
    frames = [
        (100, arp_frame(2, "00:11:22:33:44:01", "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.20")),
        (105, arp_frame(2, "de:ad:be:ef:00:66", "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.20")),
    ]
    alerts = run(ArpSpoofDetector(), frames)
    assert len(alerts) == 1 and alerts[0].source == "de:ad:be:ef:00:66"


def test_arp_same_mac_is_fine():
    frames = [(100 + i, arp_frame(2, "00:11:22:33:44:01", "10.0.0.1", "aa:aa:aa:aa:aa:01", "10.0.0.20"))
              for i in range(5)]
    assert run(ArpSpoofDetector(), frames) == []


def test_dns_long_random_label():
    name = "a8f3k2l9q0z7x1c4v6b5n8m2p3o9i4u7y6t5r1e2w.evil.com"
    alerts = run(DnsAnomalyDetector(), [(100, dns_frame("10.0.0.20", "8.8.8.8", name))])
    assert alerts and alerts[0].mitre_id == "T1071.004"


def test_dns_normal_names_are_fine():
    names = ["www.google.com", "github.com", "moodle.ruppin.ac.il", "login.microsoftonline.com"]
    frames = [(100 + i, dns_frame("10.0.0.20", "8.8.8.8", n)) for i, n in enumerate(names * 5)]
    assert run(DnsAnomalyDetector(), frames) == []


def test_dns_tunneling_volume():
    frames = [(100 + i, dns_frame("10.0.0.20", "8.8.8.8", f"chunk{i:03d}.data.exfil.net")) for i in range(40)]
    alerts = run(DnsAnomalyDetector(), frames)
    assert any(a.mitre_id == "T1048.003" for a in alerts)


def test_entropy():
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2.0


# ----------------------------------------------------------------- files

def test_pcap_roundtrip(tmp_path):
    path = tmp_path / "t.pcap"
    frames = [(1000.25, tcp_frame("10.0.0.1", "10.0.0.2", 1, 22))]
    write_pcap(str(path), frames)
    out = list(read_capture_file(str(path)))
    assert len(out) == 1
    ts, linktype, data = out[0]
    assert abs(ts - 1000.25) < 1e-6 and linktype == 1 and data == frames[0][1]


def test_pcapng_reader(tmp_path):
    import struct
    data = tcp_frame("10.0.0.1", "10.0.0.2", 1, 22)

    def block(btype, body):
        body += b"\0" * (-len(body) % 4)
        total = len(body) + 12
        return struct.pack("<II", btype, total) + body + struct.pack("<I", total)

    shb = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = block(1, struct.pack("<HHI", 1, 0, 65535))
    ts = int(2000.5 * 1e6)
    epb = block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(data), len(data)) + data)
    path = tmp_path / "t.pcapng"
    path.write_bytes(shb + idb + epb)
    out = list(read_capture_file(str(path)))
    assert len(out) == 1 and abs(out[0][0] - 2000.5) < 1e-6 and out[0][2] == data
