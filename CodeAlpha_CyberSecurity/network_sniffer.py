"""
network_sniffer.py - a small educational packet capture and analysis tool.

Modes
  scapy (default)  Captures and dissects packets with Scapy. Can also read
                   and write .pcap files (open them in Wireshark).
  raw              Standard library only (Linux AF_PACKET socket). Decodes the
                   Ethernet / IP / TCP / UDP / ICMP / ARP headers by hand with
                   `struct`, so you can see exactly how each header is laid out.

Examples
  sudo python3 network_sniffer.py -c 20
  sudo python3 network_sniffer.py -i eth0 -f "tcp port 80" -v
  sudo python3 network_sniffer.py --mode raw -p DNS -c 10
  sudo python3 network_sniffer.py -c 100 -w out.pcap
  python3 network_sniffer.py -r out.pcap --payload

Only capture traffic on networks you own or are authorized to monitor.
"""
import argparse
import os
import socket
import struct
import sys
import time
from collections import Counter

TCP_FLAGS = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"), (0x20, "U")]
ICMP_TYPES = {0: "echo-reply", 3: "dest-unreachable", 8: "echo-request", 11: "time-exceeded"}
DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA"}
HTTP_STARTS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"HTTP/1.")
SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
            110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 3306: "MySQL"}

def new_info(size=0):
    """Every captured packet is reduced to this common dictionary."""
    return {"proto": "OTHER", "app": "", "src": "?", "dst": "?", "sport": None,
            "dport": None, "ttl": None, "extra": "", "payload": b"", "size": size,
            "mac": ""}


def hexdump(data, max_bytes=64):
    data = data[:max_bytes]
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i:i + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"      {i:04x}  {hex_part:<47}  {ascii_part}")
    return "\n".join(lines)


def dns_summary(data):
    """Decode just enough of a DNS message to show the question."""
    try:
        if len(data) < 13:
            return ""
        flags = struct.unpack("!H", data[2:4])[0]
        i, labels = 12, []
        while data[i] != 0:
            n = data[i]
            if n & 0xC0:          # compression pointer: stop
                break
            labels.append(data[i + 1:i + 1 + n].decode(errors="replace"))
            i += n + 1
        qtype = struct.unpack("!H", data[i + 1:i + 3])[0]
        kind = "response" if flags & 0x8000 else "query"
        return f"{kind} {'.'.join(labels)} ({DNS_TYPES.get(qtype, qtype)})"
    except (IndexError, struct.error):
        return ""


def refine(info):
    """Look at ports and payload to guess the application-layer protocol."""
    ports = {info["sport"], info["dport"]}
    payload = info["payload"]
    if info["proto"] in ("TCP", "UDP") and 53 in ports:
        info["app"] = "DNS"
        text = dns_summary(payload)
        if text:
            info["extra"] += " " + text
    elif info["proto"] == "TCP" and payload.startswith(HTTP_STARTS):
        info["app"] = "HTTP"
        first_line = payload.split(b"\r\n", 1)[0][:80].decode(errors="replace")
        info["extra"] += f' "{first_line}"'
    elif info["proto"] in ("TCP", "UDP"):
        for p in ports:                      # port number is only a hint, not proof
            if p in SERVICES:
                info["extra"] += f" svc={SERVICES[p]}"
                break
    return info


def endpoint(ip, port):
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def print_packet(num, info, ts, show_payload, max_bytes):
    label = info["app"] or info["proto"]
    stamp = time.strftime("%H:%M:%S", time.localtime(ts))
    src = endpoint(info["src"], info["sport"])
    dst = endpoint(info["dst"], info["dport"])
    ttl = f" ttl={info['ttl']}" if info["ttl"] is not None else ""
    print(f"#{num:<4} {stamp} {label:<7} {src:<24} -> {dst:<24} len={info['size']}{ttl} {info['extra']}")
    if show_payload and info["payload"]:
        print(f"      payload ({len(info['payload'])} bytes):")
        print(hexdump(info["payload"], max_bytes))


class Stats:
    def __init__(self):
        self.n = 0
        self.bytes = 0
        self.protos = Counter()
        self.flows = Counter()

    def add(self, info):
        self.n += 1
        self.bytes += info["size"]
        self.protos[info["app"] or info["proto"]] += 1
        self.flows[tuple(sorted((info["src"], info["dst"])))] += 1

    def report(self):
        print("\n" + "=" * 70)
        print(f"Captured {self.n} packets, {self.bytes} bytes")
        if not self.n:
            return
        print("Protocols:")
        for proto, count in self.protos.most_common():
            print(f"  {proto:<8}{count:>6}  {'#' * max(1, count * 40 // self.n)}")
        print("Top conversations:")
        for (a, b), count in self.flows.most_common(5):
            print(f"  {a} <-> {b}: {count} packets")

def scapy_to_info(pkt):
    from scapy.all import ARP, ICMP, IP, TCP, UDP, Ether, IPv6

    info = new_info(len(pkt))
    if pkt.haslayer(Ether):
        info["mac"] = f"{pkt[Ether].src} -> {pkt[Ether].dst}"
        info["src"], info["dst"] = pkt[Ether].src, pkt[Ether].dst

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        info.update(proto="ARP", src=a.psrc, dst=a.pdst,
                    extra="who-has " + a.pdst if a.op == 1 else f"is-at {a.hwsrc}")
        return info

    if pkt.haslayer(IP):
        info.update(proto="IP", src=pkt[IP].src, dst=pkt[IP].dst, ttl=pkt[IP].ttl)
    elif pkt.haslayer(IPv6):
        info.update(proto="IPv6", src=pkt[IPv6].src, dst=pkt[IPv6].dst, ttl=pkt[IPv6].hlim)

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        info.update(proto="TCP", sport=t.sport, dport=t.dport, payload=bytes(t.payload),
                    extra=f"[{str(t.flags)}] seq={t.seq} ack={t.ack}")
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        info.update(proto="UDP", sport=u.sport, dport=u.dport, payload=bytes(u.payload))
    elif pkt.haslayer(ICMP):
        i = pkt[ICMP]
        info.update(proto="ICMP", payload=bytes(i.payload),
                    extra=ICMP_TYPES.get(i.type, f"type {i.type}"))
    return refine(info)


def run_scapy(args, on_packet, should_stop):
    try:
        from scapy.all import sniff, wrpcap
    except ImportError:
        sys.exit("Scapy is not installed. Run: pip install scapy")

    saved = []                      # only packets that pass the --proto filter

    def handler(pkt):
        if on_packet(scapy_to_info(pkt), float(pkt.time)) and args.write:
            saved.append(pkt)

    kwargs = {"prn": handler, "store": False,
              "stop_filter": lambda _pkt: should_stop()}
    if args.read:
        kwargs["offline"] = args.read
    else:
        if args.iface:
            kwargs["iface"] = args.iface
        if args.filter:
            kwargs["filter"] = args.filter
        if args.timeout:
            kwargs["timeout"] = args.timeout
    sniff(**kwargs)
    if args.write:
        wrpcap(args.write, saved)
        print(f"[+] Saved {len(saved)} packets to {args.write}")

def mac_str(b):
    return ":".join(f"{x:02x}" for x in b)


def parse_transport(proto_num, seg, info):
    """Parse a TCP / UDP / ICMP segment. `seg` starts at the transport header."""
    if proto_num == 6 and len(seg) >= 20:
        sport, dport, seq, ack, off_flags = struct.unpack("!HHLLH", seg[:14])
        header_len = (off_flags >> 12) * 4            # data offset, in 32-bit words
        flags = "".join(ch for bit, ch in TCP_FLAGS if off_flags & bit)
        info.update(proto="TCP", sport=sport, dport=dport, payload=seg[header_len:],
                    extra=f"[{flags}] seq={seq} ack={ack}")
    elif proto_num == 17 and len(seg) >= 8:
        sport, dport, _length, _chk = struct.unpack("!HHHH", seg[:8])
        info.update(proto="UDP", sport=sport, dport=dport, payload=seg[8:])
    elif proto_num in (1, 58) and len(seg) >= 4:
        info.update(proto="ICMP" if proto_num == 1 else "ICMPv6", payload=seg[4:],
                    extra=ICMP_TYPES.get(seg[0], f"type {seg[0]}") if proto_num == 1 else "")


def parse_raw_frame(frame):
    info = new_info(len(frame))
    if len(frame) < 14:
        return info
    dst_mac, src_mac, eth_type = struct.unpack("!6s6sH", frame[:14])
    info["mac"] = f"{mac_str(src_mac)} -> {mac_str(dst_mac)}"
    info["src"], info["dst"] = mac_str(src_mac), mac_str(dst_mac)
    body = frame[14:]

    if eth_type == 0x0800 and len(body) >= 20:                     # IPv4
        ihl = (body[0] & 0x0F) * 4                                  # header length in bytes
        ttl, proto_num, src, dst = struct.unpack("!8xBB2x4s4s", body[:20])
        info.update(proto="IP", src=socket.inet_ntoa(src), dst=socket.inet_ntoa(dst), ttl=ttl)
        parse_transport(proto_num, body[ihl:], info)
    elif eth_type == 0x86DD and len(body) >= 40:                   # IPv6
        next_header, hop_limit = body[6], body[7]
        info.update(proto="IPv6", ttl=hop_limit,
                    src=socket.inet_ntop(socket.AF_INET6, body[8:24]),
                    dst=socket.inet_ntop(socket.AF_INET6, body[24:40]))
        parse_transport(next_header, body[40:], info)
    elif eth_type == 0x0806 and len(body) >= 28:                   # ARP
        op = struct.unpack("!H", body[6:8])[0]
        info.update(proto="ARP", src=socket.inet_ntoa(body[14:18]),
                    dst=socket.inet_ntoa(body[24:28]),
                    extra="who-has " + socket.inet_ntoa(body[24:28]) if op == 1 else "reply")
    return refine(info)


def run_raw(args, on_packet, should_stop):
    if not hasattr(socket, "AF_PACKET"):
        sys.exit("Raw mode needs Linux (AF_PACKET). Use --mode scapy on Windows/macOS.")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))  # ETH_P_ALL
    if args.iface:
        s.bind((args.iface, 0))
    s.settimeout(1.0)
    deadline = time.time() + args.timeout if args.timeout else None
    try:
        while not should_stop() and (deadline is None or time.time() < deadline):
            try:
                frame, _ = s.recvfrom(65535)
            except socket.timeout:
                continue
            on_packet(parse_raw_frame(frame), time.time())
    finally:
        s.close()

def main():
    ap = argparse.ArgumentParser(description="Educational packet sniffer",
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__)
    ap.add_argument("--mode", choices=["scapy", "raw"], default="scapy")
    ap.add_argument("-i", "--iface", help="interface to capture on (default: auto)")
    ap.add_argument("-c", "--count", type=int, default=0, help="stop after N displayed packets")
    ap.add_argument("-t", "--timeout", type=int, default=0, help="stop after N seconds")
    ap.add_argument("-f", "--filter", help='BPF filter, e.g. "tcp port 443" (scapy mode, live)')
    ap.add_argument("-p", "--proto", help="only show this protocol: TCP, UDP, ICMP, DNS, ARP, HTTP or ALL (default ALL)")
    ap.add_argument("-v", "--verbose", "--payload", dest="payload", action="store_true",
                    help="verbose: show a hex/ASCII dump of payloads")
    ap.add_argument("--max-bytes", type=int, default=64, help="payload bytes to dump (default 64)")
    ap.add_argument("-r", "--read", help="read packets from a .pcap file instead of the network")
    ap.add_argument("-o", "--output", "-w", "--write", dest="write", help="save captured packets to a .pcap file")
    args = ap.parse_args()

    if args.mode == "raw" and (args.read or args.write or args.filter):
        ap.error("--read, --write and --filter are only available in scapy mode")
    if not args.read and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("[!] Live capture usually needs root/administrator rights (try sudo).",
              file=sys.stderr)

    stats = Stats()
    wanted = args.proto.upper() if args.proto and args.proto.upper() != "ALL" else None

    def on_packet(info, ts):
        if wanted and wanted not in (info["proto"].upper(), info["app"].upper()):
            return False
        stats.add(info)
        print_packet(stats.n, info, ts, args.payload, args.max_bytes)
        return True

    def should_stop():
        return bool(args.count) and stats.n >= args.count

    print("[*] Capturing... press Ctrl+C to stop.\n")
    try:
        (run_raw if args.mode == "raw" else run_scapy)(args, on_packet, should_stop)
    except KeyboardInterrupt:
        pass
    except PermissionError:
        sys.exit("Permission denied: run with sudo (Linux/macOS) or as Administrator (Windows).")
    stats.report()


if __name__ == "__main__":
    main()
