"""
CodeAlpha Cybersecurity Internship - Task 4: Network Intrusion Detection System (NIDS)
Author: CodeAlpha Intern
Description: A lightweight signature and threshold-based Network Intrusion Detection System (NIDS).
             Monitors live network interfaces or parses PCAP files, matching traffic against rule definitions
             to detect Port Scans, SYN Floods, Web Attacks (SQLi/XSS), and SSH Brute Force attempts.
"""

import sys
import os
import time
import json
import re
import argparse
import urllib.parse
from collections import defaultdict, deque
from datetime import datetime

try:
    from scapy.all import rdpcap, sniff, IP, IPv6, TCP, UDP, ICMP, Raw
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class NIDSEngine:
    def __init__(self, rules_filepath="rules.json", log_file="nids_alerts.json"):
        self.rules_filepath = rules_filepath
        self.log_file = log_file
        self.rules = []
        self.alerts = []

        # Threshold tracking state: ip -> deque of timestamps/ports
        self.ip_traffic_history = defaultdict(deque)
        self.ip_port_history = defaultdict(lambda: deque())
        self.syn_flood_history = defaultdict(deque)

        self.load_rules()

    def load_rules(self):
        if not os.path.exists(self.rules_filepath):
            print(f"[!] Rule file not found: {self.rules_filepath}")
            sys.exit(1)
        try:
            with open(self.rules_filepath, "r", encoding="utf-8") as f:
                self.rules = json.load(f)
            print(f"[+] Successfully loaded {len(self.rules)} NIDS detection rules from '{self.rules_filepath}'")
        except Exception as e:
            print(f"[!] Error loading rule file: {e}")
            sys.exit(1)

    def trigger_alert(self, rule, src_ip, dst_ip, src_port="-", dst_port="-", details=""):
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        alert = {
            "timestamp": timestamp,
            "rule_id": rule["id"],
            "rule_name": rule["name"],
            "category": rule["category"],
            "severity": rule["severity"],
            "source_ip": src_ip,
            "source_port": src_port,
            "dest_ip": dst_ip,
            "dest_port": dst_port,
            "description": rule["description"],
            "details": details
        }
        self.alerts.append(alert)

        # Terminal Alert Display
        sev_icon = "[CRITICAL]" if rule["severity"] == "CRITICAL" else f"[{rule['severity']}]"
        print(f"\n{sev_icon} ALERT TRIGGERED! [{timestamp}]")
        print(f"   Rule      : [{rule['id']}] {rule['name']} ({rule['category']})")
        print(f"   Flow      : {src_ip}:{src_port} --> {dst_ip}:{dst_port}")
        print(f"   Details   : {rule['description']} {details}")

        # Save to log file
        self._append_log(alert)

    def _append_log(self, alert):
        logs = []
        if os.path.exists(self.log_file):
            try:
                with open(self.log_file, "r", encoding="utf-8") as f:
                    logs = json.load(f)
            except Exception:
                logs = []
        logs.append(alert)
        with open(self.log_file, "w", encoding="utf-8") as f:
            json.dump(logs, f, indent=4)

    def inspect_packet(self, packet):
        if not IP in packet and not IPv6 in packet:
            return

        now = time.time()
        src_ip = packet[IP].src if IP in packet else packet[IPv6].src
        dst_ip = packet[IP].dst if IP in packet else packet[IPv6].dst

        src_port = "-"
        dst_port = "-"
        protocol = "OTHER"
        payload_text = ""

        if TCP in packet:
            protocol = "TCP"
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags = str(packet[TCP].flags)
        elif UDP in packet:
            protocol = "UDP"
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            flags = ""
        elif ICMP in packet:
            protocol = "ICMP"
            flags = ""

        if Raw in packet:
            try:
                raw_bytes = packet[Raw].load.decode("latin-1", errors="ignore")
                payload_text = urllib.parse.unquote(raw_bytes)
            except Exception:
                payload_text = ""

        # Check Signature & Threshold Rules
        for rule in self.rules:
            rule_proto = rule.get("protocol", "ALL")
            if rule_proto != "ALL" and rule_proto != protocol:
                continue

            rule_dst_port = rule.get("dest_port")
            if rule_dst_port and dst_port != rule_dst_port:
                continue

            # 1. Payload Pattern Signature Detection
            pattern = rule.get("pattern")
            if pattern and payload_text:
                if re.search(pattern, payload_text, re.IGNORECASE):
                    self.trigger_alert(rule, src_ip, dst_ip, src_port, dst_port, details=f"Matched Payload Signature: {pattern}")

            # 2. SYN Flood Threshold Detection
            if rule["id"] == "NIDS-1005" and protocol == "TCP" and "S" in flags and "A" not in flags:
                hist = self.syn_flood_history[src_ip]
                hist.append(now)
                time_window = rule["threshold"]["seconds"]
                while hist and now - hist[0] > time_window:
                    hist.popleft()
                if len(hist) >= rule["threshold"]["count"]:
                    self.trigger_alert(rule, src_ip, dst_ip, src_port, dst_port, details=f"({len(hist)} SYN packets in {time_window}s)")
                    hist.clear()

            # 3. Port Scan Threshold Detection
            if rule["id"] == "NIDS-1004" and protocol == "TCP":
                port_hist = self.ip_port_history[src_ip]
                port_hist.append((now, dst_port))
                time_window = rule["threshold"]["seconds"]
                while port_hist and now - port_hist[0][0] > time_window:
                    port_hist.popleft()
                unique_ports = len(set(p[1] for p in port_hist))
                if unique_ports >= rule["threshold"]["unique_ports"]:
                    self.trigger_alert(rule, src_ip, dst_ip, src_port, dst_port, details=f"({unique_ports} unique ports scanned in {time_window}s)")
                    port_hist.clear()

            # 4. SSH Brute Force Threshold Detection
            if rule["id"] == "NIDS-1003" and protocol == "TCP" and dst_port == 22:
                hist = self.ip_traffic_history[src_ip]
                hist.append(now)
                time_window = rule["threshold"]["seconds"]
                while hist and now - hist[0] > time_window:
                    hist.popleft()
                if len(hist) >= rule["threshold"]["count"]:
                    self.trigger_alert(rule, src_ip, dst_ip, src_port, dst_port, details=f"({len(hist)} SSH connections in {time_window}s)")
                    hist.clear()

    def analyze_pcap(self, pcap_path):
        if not os.path.exists(pcap_path):
            print(f"[!] PCAP file not found: {pcap_path}")
            return
        print(f"[*] Analyzing PCAP packet capture file: '{pcap_path}'...")
        try:
            packets = rdpcap(pcap_path)
            print(f"[+] Loaded {len(packets)} packets. Running rule engine...")
            for pkt in packets:
                self.inspect_packet(pkt)
            print(f"\n[+] Analysis finished. Total Alerts Triggered: {len(self.alerts)}")
        except Exception as e:
            print(f"[!] Error parsing PCAP file: {e}")

    def start_live_capture(self, interface=None):
        print(f"[*] Starting Live NIDS Capture on interface: {interface if interface else 'Default'}...")
        try:
            sniff(iface=interface, prn=self.inspect_packet, store=False)
        except KeyboardInterrupt:
            print("\n[!] NIDS monitoring stopped by user.")
        except Exception as e:
            print(f"[!] Error starting live capture: {e}")


def main():
    if not SCAPY_AVAILABLE:
        print("[!] Error: 'scapy' is required. Install using: pip install scapy")
        sys.exit(1)

    parser = argparse.ArgumentParser(description="CodeAlpha Network Intrusion Detection System (NIDS)")
    parser.add_argument("-r", "--rules", default="rules.json", help="Path to rules configuration JSON file")
    parser.add_argument("-f", "--pcap", help="Analyze static PCAP file")
    parser.add_argument("-i", "--interface", help="Live capture interface")
    parser.add_argument("-o", "--output", default="nids_alerts.json", help="Output JSON alert log file")
    args = parser.parse_args()

    engine = NIDSEngine(rules_filepath=args.rules, log_file=args.output)

    if args.pcap:
        engine.analyze_pcap(args.pcap)
    else:
        engine.start_live_capture(interface=args.interface)


if __name__ == "__main__":
    main()