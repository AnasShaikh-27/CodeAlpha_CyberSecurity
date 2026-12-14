# CodeAlpha Cybersecurity Internship Projects

This repository contains all practical tasks and projects completed during the **Cyber Security Internship** at **CodeAlpha** (<START DATE> – <END DATE>).

**Author / Intern: [ANAS SHAIKH]
**Domain: [Cyber Security]  
**Organization: [CodeAlpha]

---

## 📌 Task Overview & Status

| Task # | Task Name | Description | Status |
|:------:|-----------|-------------|:------:|
| [Task 1](./Task_1_Basic_Network_Sniffer) | **Basic Network Sniffer** | Python packet sniffer using Scapy to analyze IP headers, TCP/UDP/ICMP/DNS protocols, raw payloads, and export session logs to `.pcap`. | **Completed** ✅ |
| [Task 2](./Task_2_Phishing_Awareness_Training) | **Phishing Awareness Training** | Interactive web application with an email spoofing simulator, security red flag analysis, interactive quiz, and defense guide. | **Completed** ✅ |
| [Task 3](./Task_3_Secure_Coding_Review) | **Secure Coding Review** | Audit of an application identifying 6 OWASP vulnerabilities (SQLi, Command Injection, Secrets, XSS, Path Traversal), safe remediations, and automated SAST scanner. | **Completed** ✅ |
| [Task 4](./Task_4_Network_Intrusion_Detection_System) | **Network Intrusion Detection System (NIDS)** | Python rule-based NIDS engine detecting Port Scans, SYN Floods, Web Attacks (SQLi/XSS), and SSH Brute Force attempts in PCAP and live traffic. | **Completed** ✅ |

---

## 📂 Repository Layout

```text
CodeAlpha_CyberSecurity/
├── sniffer.py                      # Root wrapper for Task 1 Network Sniffer
├── Task_1_Basic_Network_Sniffer/
│   ├── network_sniffer.py          # CLI Network Sniffer Tool
│   └── README.md                   # Task 1 Documentation & Usage
├── Task_2_Phishing_Awareness_Training/
│   ├── index.html                  # Web App Dashboard & Simulator
│   ├── style.css                   # Glassmorphism Security Theme
│   ├── app.js                      # Simulator & Quiz Interactivity
│   └── README.md                   # Task 2 Documentation & Usage
├── Task_3_Secure_Coding_Review/
│   ├── vulnerable_app.py           # Codebase with 6 OWASP Vulnerabilities
│   ├── secure_app.py               # Fully Remediated Production Code
│   ├── static_analyzer.py          # Python AST Security Scanner (SAST)
│   ├── SECURITY_AUDIT_REPORT.md    # Detailed Security Audit Findings
│   └── README.md                   # Task 3 Documentation & Usage
└── Task_4_Network_Intrusion_Detection_System/
    ├── nids_engine.py              # Rule & Anomaly NIDS Engine
    ├── generate_pcap.py            # Sample Attack PCAP Generator
    └── README.md                   # Task 4 Documentation & Usage
```

---

## 🚀 Quick Execution Guide

### Task 1: Basic Network Sniffer

```bash
# Run root wrapper
python sniffer.py -p TCP -v

# Or run module directly
python Task_1_Basic_Network_Sniffer/network_sniffer.py -c 20 -o capture.pcap
```

---

### Task 2: Phishing Awareness Training App

Open `Task_2_Phishing_Awareness_Training/index.html` in any web browser or serve via Python:

```bash
cd Task_2_Phishing_Awareness_Training
python -m http.server 8000
```

Navigate to `http://localhost:8000`.

---

### Task 3: Secure Coding Review & SAST Scanner

Run automated SAST scanner on vulnerable vs remediated code:

```bash
# Scan vulnerable application
python Task_3_Secure_Coding_Review/static_analyzer.py Task_3_Secure_Coding_Review/vulnerable_app.py

# Scan secure remediated application
python Task_3_Secure_Coding_Review/static_analyzer.py Task_3_Secure_Coding_Review/secure_app.py
```

---

### Task 4: Network Intrusion Detection System (NIDS)

Generate attack PCAP and run NIDS detection engine:

```bash
cd Task_4_Network_Intrusion_Detection_System
python generate_pcap.py
python nids_engine.py -f sample_attack.pcap
```

---

## 🛠️ Technologies Used

- **Programming Language:** Python 3.x
- **Libraries:** Scapy, `ast` (standard library)
- **Web:** HTML5, CSS3, JavaScript
- **Tools:** Wireshark / PCAP analysis, Git & GitHub

---

## ⚠️ Disclaimer

All tools in this repository were built for **educational and defensive purposes only**. Run them only on networks and systems you own or have explicit permission to test.
