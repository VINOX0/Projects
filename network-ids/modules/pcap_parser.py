#!/usr/bin/env python3
"""
PCAP parsing using scapy.
Extracts TCP/UDP/ICMP packet metadata into normalized records.
"""

import argparse
import os
import random
from datetime import datetime, timezone

from scapy.all import rdpcap, IP, TCP, UDP, DNS, DNSQR, Raw


def parse_pcap(filepath):
    """Parse a PCAP file and return a list of packet records."""
    packets = []
    try:
        pkts = rdpcap(filepath)
    except Exception as e:
        print(f"[!] Failed to read PCAP: {e}")
        return packets

    for pkt in pkts:
        if IP not in pkt:
            continue

        ip_layer = pkt[IP]
        record = {
            "timestamp": datetime.fromtimestamp(float(pkt.time), tz=timezone.utc).isoformat(),
            "src_ip": ip_layer.src,
            "dst_ip": ip_layer.dst,
            "proto": ip_layer.proto,
            "length": len(pkt),
        }

        if TCP in pkt:
            tcp = pkt[TCP]
            record["src_port"] = tcp.sport
            record["dst_port"] = tcp.dport
            record["flags"] = str(tcp.flags)
            record["payload"] = bytes(tcp.payload).decode(errors="ignore")[:200] if Raw in pkt else ""
        elif UDP in pkt:
            udp = pkt[UDP]
            record["src_port"] = udp.sport
            record["dst_port"] = udp.dport
            record["flags"] = ""
            record["payload"] = ""
        else:
            record["src_port"] = 0
            record["dst_port"] = 0
            record["flags"] = ""
            record["payload"] = ""

        # DNS extraction
        if UDP in pkt and DNS in pkt and pkt[UDP].dport == 53:
            dns = pkt[DNS]
            if dns.qr == 0:  # query
                for q in dns.qd:
                    record["dns_query"] = q.qname.decode(errors="ignore").rstrip(".")

        packets.append(record)

    return packets


def generate_sample_pcap(filepath):
    """Generate a synthetic PCAP with suspicious traffic for testing."""
    from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, wrpcap

    packets = []
    base = datetime(2026, 11, 23, 12, 0, 0).timestamp()

    # Port scan: 10.0.0.50 -> 10.0.0.10 on ports 22,23,25,80,443,445,3389,... (20 ports)
    for i, port in enumerate(range(22, 42)):
        pkt = Ether()/IP(src="10.0.0.50", dst="10.0.0.10")/TCP(sport=40000+i, dport=port, flags="S")
        pkt.time = base + i * 2
        packets.append(pkt)

    # Brute force SSH: many connections to port 22
    for i in range(15):
        pkt = Ether()/IP(src="10.0.0.99", dst="10.0.0.10")/TCP(sport=50000+i, dport=22, flags="S")
        pkt.time = base + 100 + i * 3
        packets.append(pkt)

    # Beaconing: regular connections to 185.220.101.45:4444 every 30s
    for i in range(6):
        pkt = Ether()/IP(src="10.0.0.77", dst="185.220.101.45")/TCP(sport=60000+i, dport=4444, flags="S")
        pkt.time = base + 200 + i * 30
        packets.append(pkt)

    # Suspicious DNS: long subdomain + suspicious TLD
    pkt = Ether()/IP(src="10.0.0.88", dst="8.8.8.8")/UDP(sport=7000, dport=53)/DNS(
        qr=0, qdcount=1,
        qd=DNSQR(qname="a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6.malicious.xyz")
    )
    pkt.time = base + 400
    packets.append(pkt)

    wrpcap(filepath, packets)