# PenSec Framework — WiFi + CCTV Penetration Testing Suite

> ⚠️ **FOR AUTHORIZED USE ONLY** — Only test systems you own or have explicit written permission to test. Unauthorized use is illegal.

A professional, modular security assessment framework for WiFi networks and CCTV/IP camera infrastructure.

---

## Features

### WiFi Recon
- 📡 AP Discovery — SSIDs, BSSIDs, channels, encryption, signal strength
- 🔓 WPS Audit — Pixie Dust vulnerability detection
- 👿 Evil Twin Detection — rogue AP identification
- 🤝 Handshake Capture guidance
- 🔑 PMKID attack guidance

### CCTV Scanner
- 📷 Camera Discovery — port scanning, device fingerprinting
- 🔑 Default Credentials Testing — 60+ known manufacturer defaults
- 📹 RTSP Enumeration — stream URL discovery
- 🛡 Firmware CVE Check — 15+ real CVEs for Hikvision, Dahua, Axis, Foscam, Amcrest
- 🔍 Manufacturer Fingerprinting — HTTP banner analysis

### Reporting
- 📋 Technical HTML reports with full finding details
- 📊 Executive Summary reports
- ⬇ JSON export for integration with other tools
- 🎯 CVSS scoring, risk matrix, remediation guidance

---

## Quick Start

### Option 1: Dashboard Only (Demo Mode)
Open `index.html` in any modern browser. No installation required.
The dashboard runs in demo mode with simulated scan data.

### Option 2: Full Backend (Linux, requires root)

**System Requirements:**
- Linux (Ubuntu/Kali recommended)
- Python 3.10+
- nmap (`apt install nmap`)
- aircrack-ng suite for WiFi (`apt install aircrack-ng`)
- Monitor-mode capable WiFi adapter

**Install:**
```bash
cd backend
pip install -r requirements.txt
```

**Start backend:**
```bash
sudo python api_server.py
```

**Open dashboard:**
```
Open index.html in your browser
Set Backend URL to: http://localhost:5000
```

---

## File Structure

```
wifi-cctv-pentest/
├── index.html              # Main web dashboard
├── style.css               # Dark cyberpunk UI
├── app.js                  # Core application logic
├── modules/
│   ├── wifi.js             # WiFi recon module
│   └── cctv.js             # CCTV scanner module
├── backend/
│   ├── api_server.py       # Flask REST API
│   ├── scanner.py          # Network scanner
│   ├── wifi_audit.py       # WiFi auditing
│   ├── cctv_audit.py       # Camera auditing + CVE DB
│   └── report.py           # Report generator
└── requirements.txt
```

---

## Tool Dependencies (Linux)

| Tool | Purpose | Install |
|------|---------|---------|
| nmap | Port scanning | `apt install nmap` |
| airmon-ng | Monitor mode | `apt install aircrack-ng` |
| airodump-ng | AP discovery | (included with aircrack-ng) |
| aireplay-ng | Deauth/handshake | (included with aircrack-ng) |
| hcxdumptool | PMKID capture | `apt install hcxdumptool` |
| scapy | Packet operations | `pip install scapy` |

---

## Legal Notice

This tool is provided for **authorized security testing only**. Users are solely responsible for ensuring they have proper authorization before testing any network, device, or system. The authors accept no liability for misuse.

Applicable laws include (but are not limited to):
- Computer Fraud and Abuse Act (CFAA) — USA
- Computer Misuse Act — UK
- Cybercrime Act equivalents — EU, India, Australia, etc.
