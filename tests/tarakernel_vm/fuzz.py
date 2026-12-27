#!/usr/bin/env python3
"""Send malformed and randomly fuzzed IPv4 packets to each target address.

    fuzz.py <dst> [<dst> ...]

Run it from a network namespace whose traffic passes through the host under
test, with one target on the host (PRE_ROUTING/INPUT) and one behind it
(FORWARD). The IP header itself is validated by the kernel before netfilter
hooks run, so the cases target what the hooks parse: TCP/UDP headers.
"""
import sys

from scapy.all import ICMP, IP, TCP, UDP, Raw, conf, fuzz, send

conf.verb = 0
targets = sys.argv[1:] or sys.exit(__doc__)
sent = 0
for dst in targets:
    crafted = [
        IP(dst=dst, proto=6) / Raw(b"\x00" * 4),                  # TCP protocol, 4-byte header
        IP(dst=dst, proto=6),                                      # TCP protocol, no header
        IP(dst=dst) / TCP(dport=80, dataofs=15),                   # doff claims 60 bytes, has 20
        IP(dst=dst) / TCP(dport=80, dataofs=1),                    # doff below the minimum of 5
        IP(dst=dst) / TCP(dport=22, dataofs=0, flags="S"),
        IP(dst=dst, proto=17) / Raw(b"ab"),                        # truncated UDP header
        IP(dst=dst) / UDP(dport=5552, len=3) / Raw(b"x" * 40),     # UDP len underflow, threat-info port
        IP(dst=dst) / UDP(dport=5552, len=60000) / Raw(b"y" * 10),  # UDP len beyond the packet
        IP(dst=dst) / ICMP() / Raw(b"z"),
    ]
    for packet in crafted:
        send(packet, count=50)
        sent += 50
    for proto in (TCP, UDP, ICMP):
        send([IP(dst=dst) / fuzz(proto()) for _ in range(1500)])
        sent += 1500
print(f"fuzz: sent {sent} packets to {', '.join(targets)}")
