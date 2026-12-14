#!/usr/bin/env python3
"""
CodeAlpha Cybersecurity Internship - Task 4: Network Intrusion Detection System
SYNTHETIC ATTACK PCAP GENERATOR
Author: CodeAlpha Intern
Description: Generates a test PCAP file containing simulated malicious network traffic:
             1. HTTP SQL Injection GET payload
             2. HTTP XSS attack payload
             3. TCP Port Scan across multiple ports
             4. SYN Flood DoS traffic
             5. SSH brute-force attempts
"""

import os
import sys

try:
    from scapy.all import IP, TCP, Raw, wrpcap
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


def generate_sample_pcap(output_pcap="sample_attack.pcap"):
    if not SCAPY_AVAILABLE:
        print("[!] Scapy is required to generate PCAP files.")
        sys.exit(1)

    print(f"[*] Generating synthetic malicious attack packets...")
    packets = []

    attacker_ip = "192.168.1.100"
    target_ip = "10.0.0.5"

    # 1. HTTP SQL Injection Attack Packet
    sqli_payload = (
        "GET /login.php?user=admin'%20UNION%20SELECT%201,password%20FROM%20users-- HTTP/1.1\r\n"
        "Host: target-server.com\r\n"
        "User-Agent: Mozilla/5.0\r\n\r\n"
    )
    pkt_sqli = IP(src=attacker_ip, dst=target_ip) / TCP(sport=43210, dport=80, flags="PA") / Raw(load=sqli_payload)
    packets.append(pkt_sqli)

    # 2. HTTP XSS Attack Packet
    xss_payload = (
        "GET /profile.php?comment=<script>alert('XSS_Pwned')</script> HTTP/1.1\r\n"
        "Host: target-server.com\r\n\r\n"
    )
    pkt_xss = IP(src=attacker_ip, dst=target_ip) / TCP(sport=43211, dport=80, flags="PA") / Raw(load=xss_payload)
    packets.append(pkt_xss)

    # 3. TCP Port Scan (Scanning ports 20 to 35)
    for port in range(20, 35):
        pkt_scan = IP(src=attacker_ip, dst=target_ip) / TCP(sport=50000 + port, dport=port, flags="S")
        packets.append(pkt_scan)

    # 4. SYN Flood Attack (25 SYN packets in rapid succession)
    for i in range(25):
        pkt_syn = IP(src="172.16.0.50", dst=target_ip) / TCP(sport=10000 + i, dport=443, flags="S")
        packets.append(pkt_syn)

    # 5. SSH Brute Force Connection Burst (6 rapid SSH requests)
    for i in range(6):
        pkt_ssh = IP(src="198.51.100.22", dst=target_ip) / TCP(sport=61000 + i, dport=22, flags="S")
        packets.append(pkt_ssh)

    wrpcap(output_pcap, packets)
    print(f"[+] Successfully generated {len(packets)} test packets and saved to '{output_pcap}'!")


if __name__ == "__main__":
    generate_sample_pcap()