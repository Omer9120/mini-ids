# Mini IDS — Lightweight Network Intrusion Detection System

A dependency-free network IDS written in pure Python. It parses packets byte-by-byte
(Ethernet, ARP, IPv4, TCP, UDP, DNS) and runs four detection engines on live traffic
or on capture files from Wireshark. Every alert is mapped to **MITRE ATT&CK**.

> Built as the defensive counterpart of my [port scanner](https://github.com/Omer9120/port-scanner)
> and [packet sniffer](https://github.com/Omer9120/packet-sniffer): first I built the tools an attacker
> uses, then I built a tool that detects them.

## Detections

| Detector | What it catches | How | MITRE ATT&CK |
|---|---|---|---|
| `port_scan` | Port scanning (nmap, custom scanners) | One source sends SYNs to ≥15 different ports within 10s | T1046 Network Service Discovery |
| `syn_flood` | SYN flood DoS | ≥200 SYNs to one `ip:port` within 5s; flags spoofed sources | T1498.001 Direct Network Flood |
| `arp_spoof` | ARP cache poisoning (MITM) | An IP suddenly maps to a different MAC; floods of ARP replies | T1557.002 ARP Cache Poisoning |
| `dns_anomaly` | DNS tunneling / exfiltration | Very long labels, high-entropy subdomains, ≥30 unique subdomains of one domain per minute | T1071.004, T1048.003 |

Detection uses **packet timestamps** and sliding time windows, so replaying a `.pcap`
produces exactly the same alerts as live traffic. A per-source cooldown prevents alert floods.

## Demo

```text
$ python tools/make_demo_pcap.py
$ python -m mini_ids --pcap demo.pcap
[*] Analyzing demo.pcap
[07:46:50] HIGH   port_scan    192.168.1.66       15 different ports probed in 10s on 192.168.1.50 ...  [T1046 Network Service Discovery]
[07:47:00] HIGH   arp_spoof    de:ad:be:ef:00:66  IP 192.168.1.1 moved from 00:11:22:33:44:01 to de:ad:be:ef:00:66 — possible ARP cache poisoning  [T1557.002 ...]
[07:47:15] HIGH   syn_flood    200 source(s)      200 SYN packets to 192.168.1.50:80 in 5s — many sources, likely spoofed  [T1498.001 ...]
[07:47:39] HIGH   dns_anomaly  192.168.1.20       30 unique subdomains of exfil-c2.net in 60s — possible DNS tunneling/exfiltration  [T1048.003 ...]

[*] 1038 packets analyzed, 6 alerts (HIGH 4, MEDIUM 2, LOW 0)
```

`demo.pcap` mixes normal browsing traffic with four simulated attacks — and the normal
traffic produces **no false positives**.

## Usage

Requires Python 3.10+. No packages to install.

```bash
# Analyze a capture file (.pcap or .pcapng — e.g. saved from Wireshark)
python -m mini_ids --pcap capture.pcapng

# Live capture — Linux (root), optionally on one interface
sudo python3 -m mini_ids --live -i eth0

# Live capture — Windows (run the terminal as Administrator)
python -m mini_ids --live --host-ip 192.168.1.20

# Export alerts as JSON Lines (one alert per line, appended and flushed immediately — ready for a SIEM agent)
python -m mini_ids --pcap capture.pcapng --json alerts.jsonl

# Tune thresholds
python -m mini_ids --pcap capture.pcapng --scan-ports 25 --scan-window 5
```

**Windows note:** Windows raw sockets only deliver IP packets (no Ethernet header), so ARP
spoofing detection works on Linux or on capture files. To analyze everything on Windows, capture
with Wireshark and run `--pcap` on the saved file.

## Try it against my port scanner

```bash
# Terminal 1 (Linux, as root)
sudo python3 -m mini_ids --live -i lo
# Terminal 2
python port_scanner.py 127.0.0.1 -p 1-200     # adjust to the scanner's real arguments
```
The IDS raises a `port_scan` alert within the first few probes.

## Project structure

```
mini_ids/
├── packets.py     # byte-level parsers: Ethernet, ARP, IPv4, TCP, UDP, DNS
├── detectors.py   # the four detection engines + Alert model + MITRE mapping
├── sources.py     # .pcap / .pcapng reader, live capture (Linux AF_PACKET, Windows SIO_RCVALL)
├── craft.py       # builds raw packets and writes .pcap files (for tests and the demo)
└── cli.py         # argparse interface, colored output, JSON export
tools/make_demo_pcap.py   # generates demo.pcap with simulated attacks (nothing is sent)
tests/                    # 17 pytest tests: parsing, detections, false-positive cases, file formats
```

## Tests

```bash
pip install pytest
python -m pytest -v
```

The tests check both sides: that attacks **are** detected, and that normal behaviour (slow
connections, many connections to one port, common DNS names) is **not** flagged.

## Limitations and next steps

- IPv4 only; IPv6 parsing is a natural next step.
- Thresholds are static; a baseline per host would reduce false positives on busy networks.
- `base_domain()` uses the last two labels, so `co.il`-style domains are approximated.
- Ideas: Slack/email alerting, a Sigma-style rule file, Suricata-compatible output.

## Legal

For learning and for monitoring networks you own or are authorized to monitor.
