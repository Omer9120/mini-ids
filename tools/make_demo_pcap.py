"""
Create demo.pcap: normal traffic mixed with four simulated attacks.
Nothing is sent on the network — packets are only written to a file.

    python tools/make_demo_pcap.py
    python -m mini_ids --pcap demo.pcap
"""

import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mini_ids.craft import ACK, SYN, arp_frame, dns_frame, tcp_frame, write_pcap  # noqa: E402

random.seed(7)
T0 = 1_765_000_000.0                      # fixed start time -> reproducible output
LAPTOP, ROUTER, SERVER, ATTACKER = "192.168.1.20", "192.168.1.1", "192.168.1.50", "192.168.1.66"
ROUTER_MAC, ATTACKER_MAC = "00:11:22:33:44:01", "de:ad:be:ef:00:66"
frames = []

# 1) Normal background: web browsing, DNS lookups, router ARP
for i in range(120):
    t = T0 + i * 0.5
    frames.append((t, tcp_frame(LAPTOP, "142.250.75.14", 50000 + i, 443, SYN)))
    frames.append((t + 0.02, tcp_frame("142.250.75.14", LAPTOP, 443, 50000 + i, SYN | ACK)))
    if i % 10 == 0:
        frames.append((t + 0.1, dns_frame(LAPTOP, ROUTER, random.choice(
            ["www.google.com", "github.com", "moodle.ruppin.ac.il", "api.spotify.com"]))))
frames.append((T0 + 1, arp_frame(2, ROUTER_MAC, ROUTER, "aa:aa:aa:aa:aa:01", LAPTOP)))

# 2) Port scan: attacker probes ports 1-200 on the server in ~4 seconds
for n, port in enumerate(range(1, 201)):
    frames.append((T0 + 10 + n * 0.02, tcp_frame(ATTACKER, SERVER, 40000 + n, port, SYN,
                                                 src_mac=ATTACKER_MAC)))

# 3) ARP spoofing: attacker claims to be the router
for n in range(40):
    frames.append((T0 + 20 + n * 0.2, arp_frame(2, ATTACKER_MAC, ROUTER, "aa:aa:aa:aa:aa:01", LAPTOP)))

# 4) SYN flood: 500 SYNs from random spoofed IPs to the web server
for n in range(500):
    src = f"{random.randint(11, 220)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}"
    frames.append((T0 + 35 + n * 0.005, tcp_frame(src, SERVER, random.randint(1024, 65535), 80, SYN)))

# 5) DNS tunneling: data hidden in hex-encoded subdomains
secret = os.urandom(400).hex()
for n in range(45):
    chunk = secret[n * 16:(n + 1) * 16] + secret[(n * 16 + 200) % 784:(n * 16 + 200) % 784 + 30]
    frames.append((T0 + 45 + n * 0.5, dns_frame(LAPTOP, ROUTER, f"{chunk}.{n}.exfil-c2.net")))

frames.sort(key=lambda f: f[0])
out = os.path.join(os.path.dirname(__file__), "..", "demo.pcap")
write_pcap(out, frames)
print(f"[+] wrote {len(frames)} packets to {os.path.abspath(out)}")
