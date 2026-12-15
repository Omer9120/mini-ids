"""
Command-line interface.

    python -m mini_ids --pcap capture.pcapng
    python -m mini_ids --live                    (root / Administrator)
    python -m mini_ids --pcap demo.pcap --json alerts.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import datetime

from .detectors import (ArpSpoofDetector, DnsAnomalyDetector, PortScanDetector,
                        SynFloodDetector)
from .packets import LINKTYPE_ETHERNET, parse_frame
from .sources import live_capture, read_capture_file

COLORS = {"HIGH": "\033[91m", "MEDIUM": "\033[93m", "LOW": "\033[96m"}
RESET = "\033[0m"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mini_ids",
                                description="Lightweight network intrusion detection system")
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--pcap", metavar="FILE", help="analyze a .pcap / .pcapng file")
    src.add_argument("--live", action="store_true", help="sniff live traffic (needs admin/root)")
    p.add_argument("-i", "--interface", help="Linux: interface to sniff (default: all)")
    p.add_argument("--host-ip", help="Windows: local IP to bind the raw socket to")
    p.add_argument("--json", metavar="FILE", help="also write alerts as JSON lines (SIEM-friendly)")
    p.add_argument("--no-color", action="store_true", help="disable colored output")
    g = p.add_argument_group("thresholds")
    g.add_argument("--scan-ports", type=int, default=15, help="ports in window = port scan (default 15)")
    g.add_argument("--scan-window", type=float, default=10.0, help="port-scan window in seconds (default 10)")
    g.add_argument("--flood-syns", type=int, default=200, help="SYNs to one target in window = flood (default 200)")
    g.add_argument("--dns-unique", type=int, default=30, help="unique subdomains in 60s = tunneling (default 30)")
    return p


def print_alert(alert, color: bool) -> None:
    t = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")
    sev = f"{COLORS[alert.severity]}{alert.severity:<6}{RESET}" if color else f"{alert.severity:<6}"
    print(f"[{t}] {sev} {alert.detector:<12} {alert.source:<18} {alert.message}  "
          f"[{alert.mitre_id} {alert.mitre_name}]")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")   # never crash on a console that can't print a character
    color = sys.stdout.isatty() and not args.no_color
    detectors = [
        PortScanDetector(port_threshold=args.scan_ports, window=args.scan_window),
        SynFloodDetector(syn_threshold=args.flood_syns),
        ArpSpoofDetector(),
        DnsAnomalyDetector(unique_sub_threshold=args.dns_unique),
    ]

    if args.pcap:
        frames = read_capture_file(args.pcap)
        print(f"[*] Analyzing {args.pcap}")
    else:
        frames = live_capture(args.interface, args.host_ip)
        print("[*] Live capture started — press Ctrl+C to stop")

    json_out = open(args.json, "a", encoding="utf-8") if args.json else None   # append: safe for a long-running service
    stats, by_detector, packets = Counter(), Counter(), 0
    ethernet_seen = False
    try:
        for ts, linktype, data in frames:
            packets += 1
            ethernet_seen |= linktype == LINKTYPE_ETHERNET
            pkt = parse_frame(data, ts, linktype)
            for det in detectors:
                for alert in det.process(pkt):
                    stats[alert.severity] += 1
                    by_detector[alert.detector] += 1
                    print_alert(alert, color)
                    if json_out:
                        json_out.write(json.dumps(alert.to_dict()) + "\n")
                        json_out.flush()           # a SIEM agent tailing the file sees it at once
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print("[!] Permission denied: live capture needs root (Linux) or Administrator (Windows)")
        return 1
    finally:
        if json_out:
            json_out.close()

    print(f"\n[*] {packets} packets analyzed, {sum(stats.values())} alerts "
          f"(HIGH {stats['HIGH']}, MEDIUM {stats['MEDIUM']}, LOW {stats['LOW']})")
    for name, n in by_detector.most_common():
        print(f"    {name:<12} {n}")
    if packets and not ethernet_seen:
        print("[i] No Ethernet frames seen, so ARP spoofing detection was inactive.")
    return 0
