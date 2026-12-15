"""
Detection rules.

Every detector receives packets one by one (`process(pkt)`) and returns a
list of Alert objects. Detectors keep their own state (sliding time windows).
Time always comes from the packet timestamp, never from the wall clock, so
replaying an old .pcap file gives exactly the same alerts as live traffic.

Each alert is mapped to a MITRE ATT&CK technique — the common language SOC
teams use to describe attacker behaviour (https://attack.mitre.org).
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from .packets import Packet


@dataclass
class Alert:
    timestamp: float
    severity: str          # LOW / MEDIUM / HIGH
    detector: str
    source: str            # who is suspicious (IP or MAC)
    message: str
    mitre_id: str
    mitre_name: str

    def to_dict(self) -> dict:
        d = asdict(self)
        d["time"] = datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat()
        return d


class Detector:
    name = "base"

    def process(self, pkt: Packet) -> list[Alert]:
        raise NotImplementedError


class _Cooldown:
    """Remembers when we last alerted on a key, to avoid flooding the analyst."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._last: dict = {}

    def ready(self, key, now: float) -> bool:
        last = self._last.get(key)
        if last is not None and now - last < self.seconds:
            return False
        self._last[key] = now
        return True


# ------------------------------------------------------------------ port scan

class PortScanDetector(Detector):
    """
    One source sends connection attempts (TCP SYN) to many different
    ports within a short window  ->  port scan (e.g. nmap -sS / -sT,
    or our own multithreaded scanner).
    """
    name = "port_scan"

    def __init__(self, port_threshold: int = 15, window: float = 10.0, cooldown: float = 60.0):
        self.port_threshold = port_threshold
        self.window = window
        self.cooldown = _Cooldown(cooldown)
        # src_ip -> deque of (timestamp, dst_ip, dst_port)
        self.attempts: dict[str, deque] = defaultdict(deque)

    def process(self, pkt: Packet) -> list[Alert]:
        if not (pkt.tcp and pkt.tcp.is_syn and pkt.src_ip):
            return []
        q = self.attempts[pkt.src_ip]
        q.append((pkt.timestamp, pkt.dst_ip, pkt.tcp.dst_port))
        while q and pkt.timestamp - q[0][0] > self.window:
            q.popleft()                                   # drop entries outside the window
        ports = {port for _, _, port in q}
        if len(ports) >= self.port_threshold and self.cooldown.ready(pkt.src_ip, pkt.timestamp):
            targets = sorted({ip for _, ip, _ in q})
            sample = ", ".join(str(p) for p in sorted(ports)[:10])
            return [Alert(pkt.timestamp, "HIGH", self.name, pkt.src_ip,
                          f"{len(ports)} different ports probed in {self.window:.0f}s on "
                          f"{', '.join(targets)} (ports: {sample}...)",
                          "T1046", "Network Service Discovery")]
        return []


# ------------------------------------------------------------------ SYN flood

class SynFloodDetector(Detector):
    """
    Huge number of SYNs to the SAME destination ip:port in a short time ->
    SYN flood (denial of service). Many different source IPs is a sign of
    spoofed addresses.
    """
    name = "syn_flood"

    def __init__(self, syn_threshold: int = 200, window: float = 5.0, cooldown: float = 60.0):
        self.syn_threshold = syn_threshold
        self.window = window
        self.cooldown = _Cooldown(cooldown)
        self.syns: dict[tuple, deque] = defaultdict(deque)   # (dst_ip, dst_port) -> (ts, src_ip)

    def process(self, pkt: Packet) -> list[Alert]:
        if not (pkt.tcp and pkt.tcp.is_syn and pkt.dst_ip):
            return []
        key = (pkt.dst_ip, pkt.tcp.dst_port)
        q = self.syns[key]
        q.append((pkt.timestamp, pkt.src_ip))
        while q and pkt.timestamp - q[0][0] > self.window:
            q.popleft()
        if len(q) >= self.syn_threshold and self.cooldown.ready(key, pkt.timestamp):
            sources = {src for _, src in q}
            spoof_hint = " — many sources, likely spoofed" if len(sources) > 20 else ""
            return [Alert(pkt.timestamp, "HIGH", self.name, f"{len(sources)} source(s)",
                          f"{len(q)} SYN packets to {key[0]}:{key[1]} in {self.window:.0f}s"
                          f"{spoof_hint}",
                          "T1498.001", "Network Denial of Service: Direct Network Flood")]
        return []


# ---------------------------------------------------------------- ARP spoofing

class ArpSpoofDetector(Detector):
    """
    ARP maps IP -> MAC and has no authentication. An attacker can claim
    "I am the router" to sit in the middle of traffic (MITM).
    We learn IP -> MAC pairs; if an IP suddenly appears with a different
    MAC, we alert. Also flags floods of unsolicited ARP replies.
    Needs Ethernet frames (Linux live capture or a .pcap file).
    """
    name = "arp_spoof"

    def __init__(self, reply_threshold: int = 30, window: float = 10.0, cooldown: float = 60.0,
                 trusted: dict[str, str] | None = None):
        self.table: dict[str, str] = dict(trusted or {})   # ip -> mac
        self.reply_threshold = reply_threshold
        self.window = window
        self.cooldown = _Cooldown(cooldown)
        self.replies: dict[str, deque] = defaultdict(deque)  # mac -> timestamps

    def process(self, pkt: Packet) -> list[Alert]:
        arp = pkt.arp
        if not arp or arp.sender_ip == "0.0.0.0":
            return []
        alerts = []
        known = self.table.get(arp.sender_ip)
        if known is None:
            self.table[arp.sender_ip] = arp.sender_mac
        elif known != arp.sender_mac:
            if self.cooldown.ready(("change", arp.sender_ip, arp.sender_mac), pkt.timestamp):
                alerts.append(Alert(pkt.timestamp, "HIGH", self.name, arp.sender_mac,
                                    f"IP {arp.sender_ip} moved from {known} to {arp.sender_mac} "
                                    f"— possible ARP cache poisoning (man-in-the-middle)",
                                    "T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"))
            # keep the first (trusted) mapping so every spoofed packet stays suspicious

        if arp.opcode == 2:
            q = self.replies[arp.sender_mac]
            q.append(pkt.timestamp)
            while q and pkt.timestamp - q[0] > self.window:
                q.popleft()
            if len(q) >= self.reply_threshold and self.cooldown.ready(("flood", arp.sender_mac), pkt.timestamp):
                alerts.append(Alert(pkt.timestamp, "MEDIUM", self.name, arp.sender_mac,
                                    f"{len(q)} ARP replies in {self.window:.0f}s from one MAC",
                                    "T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning"))
        return alerts


# --------------------------------------------------------------- DNS anomalies

def shannon_entropy(text: str) -> float:
    """Bits of randomness per character. English words ~2.5-3.5, random base32/64 > 4."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    """Simplified registered domain: last two labels (good enough for a lab)."""
    parts = name.rstrip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


class DnsAnomalyDetector(Detector):
    """
    DNS tunneling / exfiltration hides data inside subdomains, e.g.
        4a6f686e2053...secretdata.evil.com
    Signs: very long names, random-looking (high-entropy) labels, and many
    unique subdomains of one domain from one host.
    """
    name = "dns_anomaly"

    def __init__(self, max_label_len: int = 40, max_name_len: int = 100, entropy_threshold: float = 3.5,
                 unique_sub_threshold: int = 30, window: float = 60.0, cooldown: float = 120.0):
        self.max_label_len = max_label_len
        self.max_name_len = max_name_len
        self.entropy_threshold = entropy_threshold
        self.unique_sub_threshold = unique_sub_threshold
        self.window = window
        self.cooldown = _Cooldown(cooldown)
        self.subdomains: dict[tuple, deque] = defaultdict(deque)  # (src, base) -> (ts, sub)

    def process(self, pkt: Packet) -> list[Alert]:
        if not (pkt.dns and pkt.src_ip):
            return []
        alerts = []
        for name in pkt.dns.names:
            base = base_domain(name)
            sub = name[: -len(base)].rstrip(".") if name.endswith(base) else ""
            longest = max(name.split("."), key=len, default="")
            entropy = shannon_entropy(sub.replace(".", ""))

            suspicious = []
            if len(longest) > self.max_label_len:
                suspicious.append(f"label of {len(longest)} chars")
            if len(name) > self.max_name_len:
                suspicious.append(f"name of {len(name)} chars")
            if len(sub) >= 20 and entropy >= self.entropy_threshold:
                suspicious.append(f"random-looking subdomain (entropy {entropy:.2f})")
            if suspicious and self.cooldown.ready(("name", pkt.src_ip, base), pkt.timestamp):
                alerts.append(Alert(pkt.timestamp, "MEDIUM", self.name, pkt.src_ip,
                                    f"suspicious query {name[:80]}: {'; '.join(suspicious)}",
                                    "T1071.004", "Application Layer Protocol: DNS"))

            if sub:
                q = self.subdomains[(pkt.src_ip, base)]
                q.append((pkt.timestamp, sub))
                while q and pkt.timestamp - q[0][0] > self.window:
                    q.popleft()
                unique = {s for _, s in q}
                if len(unique) >= self.unique_sub_threshold and \
                        self.cooldown.ready(("volume", pkt.src_ip, base), pkt.timestamp):
                    alerts.append(Alert(pkt.timestamp, "HIGH", self.name, pkt.src_ip,
                                        f"{len(unique)} unique subdomains of {base} in "
                                        f"{self.window:.0f}s — possible DNS tunneling/exfiltration",
                                        "T1048.003", "Exfiltration Over Unencrypted Non-C2 Protocol"))
        return alerts


def default_detectors() -> list[Detector]:
    return [PortScanDetector(), SynFloodDetector(), ArpSpoofDetector(), DnsAnomalyDetector()]
