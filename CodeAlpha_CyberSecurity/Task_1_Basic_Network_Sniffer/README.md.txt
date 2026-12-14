Task 1: Basic Network Sniffer
Author / Intern: [ANAS SHAIKH]  
Organization: [CodeAlpha]  
Domain: Cyber Security
---
📌 Description
A Python packet sniffer built using `scapy` to capture network traffic, analyze packet headers (IP address, protocol, port numbers), inspect packet payload previews, and log network sessions into `.pcap` files for Wireshark analysis.
It also includes a socket-only capture mode (`--mode raw`, Linux) that decodes Ethernet, IP, TCP, UDP, ICMP and ARP headers by hand using Python's `socket` and `struct` modules, to show how each protocol is laid out at byte level.
---
🚀 Features
Protocol Filtering: Filter live traffic by protocol (`TCP`, `UDP`, `ICMP`, `DNS`, `ALL`).
Packet Headers Inspection: Displays timestamp, source IP:port, destination IP:port, and packet flags/type.
Payload Inspection: View Hex/ASCII preview of unencrypted packet payload data.
PCAP Export: Save captured packet buffers to `.pcap` format for offline investigation.
Capture Statistics: Provides live packet summary counts upon termination.
Application Detection: Recognizes DNS queries and HTTP requests from the packet contents.
Offline Analysis: Read and analyze previously saved `.pcap` files without root privileges.
---
🛠️ Usage Instructions
Prerequisites
Make sure `scapy` is installed:
```bash
pip install scapy
```
> ⚠️ \\\*\\\*Note\\\*\\\*: Administrative/root privileges are required to open raw socket interfaces.
>
> - \\\*\\\*Windows\\\*\\\*: Run Command Prompt / PowerShell as \\\*\\\*Administrator\\\*\\\* (install \\\[Npcap](https://npcap.com) first).
> - \\\*\\\*Linux / macOS\\\*\\\*: Run with `sudo`.
Running the Sniffer
Standard Sniffing (All Protocols)
```bash
python network\\\_sniffer.py
```
Filter by Specific Protocol (e.g. TCP)
```bash
python network\\\_sniffer.py -p TCP
```
Limit Packet Count & Export to PCAP File
```bash
python network\\\_sniffer.py -c 50 -o capture.pcap
```
Enable Payload Preview (Verbose Mode)
```bash
python network\\\_sniffer.py -v
```
Capture on a Specific Interface for 30 Seconds
```bash
python network\\\_sniffer.py -i eth0 -t 30
```
Apply a BPF Filter (e.g. only port 80 traffic)
```bash
python network\\\_sniffer.py -f "tcp port 80"
```
Analyze a Saved Capture (no root needed)
```bash
python network\\\_sniffer.py -r capture.pcap -v
```
Use the Socket-Only Mode (Linux)
```bash
sudo python3 network\\\_sniffer.py --mode raw -p DNS -c 10
```
Command-Line Options
Option	Description
`-p, --proto`	Show only one protocol: `TCP`, `UDP`, `ICMP`, `DNS`, `ARP`, `HTTP` or `ALL` (default `ALL`)
`-c, --count`	Stop after N displayed packets
`-o, --output`	Save captured packets to a `.pcap` file
`-v, --verbose`	Show a Hex/ASCII payload preview
`-i, --iface`	Network interface to capture on (default: auto)
`-t, --timeout`	Stop after N seconds
`-f, --filter`	BPF filter, e.g. `"tcp port 443"` (scapy mode, live capture)
`-r, --read`	Read packets from a `.pcap` file instead of the network
`--max-bytes`	Payload bytes to preview (default 64)
`--mode {scapy,raw}`	Capture backend (default `scapy`)
Press `Ctrl+C` at any time to stop the capture and print the summary.
---
📺 Sample Output
```
#1    10:17:45 TCP     192.168.1.5:51512        -> 93.184.216.34:80         len=54 ttl=64 \\\[S] seq=100 ack=0 svc=HTTP
#2    10:17:45 HTTP    192.168.1.5:51512        -> 93.184.216.34:80         len=101 ttl=64 \\\[PA] seq=101 ack=1 "GET /index.html HTTP/1.1"
      payload (47 bytes):
      0000  47 45 54 20 2f 69 6e 64 65 78 2e 68 74 6d 6c 20  GET /index.html
      0010  48 54 54 50 2f 31 2e 31 0d 0a 48 6f 73 74 3a 20  HTTP/1.1..Host:
      0020  65 78 61 6d 70 6c 65 2e 63 6f 6d 0d 0a 0d 0a     example.com....
#3    10:17:45 DNS     192.168.1.5:40000        -> 8.8.8.8:53               len=71 ttl=64  query example.com (A)
#4    10:17:45 ICMP    192.168.1.5              -> 8.8.8.8                  len=46 ttl=64 echo-request
#5    10:17:45 ARP     192.168.1.5              -> 192.168.1.1              len=42 who-has 192.168.1.1

======================================================================
Captured 6 packets, 378 bytes
Protocols:
  HTTP         2  #############
  DNS          1  ######
  ICMP         1  ######
  ARP          1  ######
  UDP          1  ######
Top conversations:
  192.168.1.5 <-> 93.184.216.34: 2 packets
  192.168.1.5 <-> 8.8.8.8: 2 packets
```
(Sample taken from a test capture; addresses are illustrative.)
---
🧠 How It Works
Every packet is a set of nested layers, each wrapping the next:
```
Ethernet frame  →  IP header  →  TCP / UDP / ICMP header  →  Application data
(MAC addresses)    (IP addresses,   (ports, flags,             (HTTP, DNS, ...)
                    TTL, protocol)   sequence numbers)
```
Layer	Header size	Fields read
Ethernet	14 bytes	destination MAC, source MAC, EtherType
IPv4	20+ bytes	header length, TTL, protocol number, source/destination IP
TCP	20+ bytes	ports, sequence/ack numbers, data offset, flags
UDP	8 bytes	ports, length
ICMP	4+ bytes	type, code
ARP	28 bytes	operation, sender/target IP
The bytes remaining after the headers are the payload, shown with `-v`.
TCP Flags
Flag	Meaning
`S`	SYN: start a connection
`A`	ACK: acknowledge data
`P`	PSH: push data to the application
`F`	FIN: close the connection
`R`	RST: reset the connection
`U`	URG: urgent data
A normal TCP connection begins with the three-way handshake: `\\\[S]` → `\\\[SA]` → `\\\[A]`.
---
📁 Project Structure
```
Task\\\_1\\\_Basic\\\_Network\\\_Sniffer/
├── README.md
└── network\\\_sniffer.py
```
---
⚠️ Limitations
Raw mode works on Linux only (it uses `AF\\\_PACKET`).
There is no TCP stream reassembly, so HTTP messages that span several packets are shown piece by piece.
Encrypted traffic (HTTPS, SSH) cannot be read. Only headers are visible.
---
⚖️ Disclaimer
This tool is for educational purposes only. Capture traffic only on networks you own or have explicit permission to monitor. Unauthorized packet sniffing may be illegal.