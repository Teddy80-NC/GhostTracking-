# GhostTracking- (Modified GhostTrack)

A customized fork of **HunxByts/GhostTrack** for OSINT, network reconnaissance, and defensive infrastructure auditing, extended with automated HTML/PDF reporting and expanded multi-platform enumeration.

## 🚀 Quick Install

```bash
git clone https://github.com/Teddy80-NC/GhostTracking-
cd GhostTracking-
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./venv/bin/python3 GhostTR.py
```

### Optional System Dependencies (Debian / Kali / Parrot OS)
```bash
sudo apt update && sudo apt install -y nmap dnsutils network-manager bluez wkhtmltopdf
```

## ✨ Key Enhancements
* **Unified HTML & PDF Reporting (`report_engine.py`):** Every scan saves a self-contained dark-mode `.html` telemetry report inside `reports/` (ignored by Git) with embedded structured metadata.
* **Live Report Trail Log Monitor (Option 11):** Inspect saved reports in the terminal, launch them in your browser, or export any report directly to `.pdf` on your machine.
* **Expanded Username & Web OSINT (Option 4):** Sweeps 24 platforms concurrently and runs targeted open-web & social search dorks with regex handle-variant extraction.

## 📌 Included Modules
1. **IP & Domain Tracker:** Geolocation, reverse DNS (PTR), Google Maps coordinates, and ASN/ISP telemetry.
2. **Show Your IP & Network Interfaces:** Local interface state, default gateway, and public WAN IP profile.
3. **Phone Number Tracker:** Country code validation, geographic region, carrier, line type, and timezone metadata.
4. **Username Tracker:** 24-platform direct profile sweep + web search & regex similar-handle discovery.
5. **Wi-Fi Network Scanner:** Nearby 802.11 access point enumeration via `nmcli`.
6. **Bluetooth Device Prober:** Nearby Bluetooth device discovery, pairing status, and RSSI via `bluetoothctl`.
7. **Local Network Device Scanner:** Active LAN host, MAC address, and vendor sweep via Nmap.
8. **Nmap Subnet & Service Mapper:** Fast top-100 discovery, service/version enumeration, and TCP port auditing.
9. **DNS Dig Reconnaissance Module:** Queries `A`, `AAAA`, `MX`, `NS`, `TXT`, `CNAME`, `SOA`, and `_dmarc` records.
10. **Web Infrastructure & Header Auditor:** Inspects HTTP status, server banners, and defensive security headers (`HSTS`, `CSP`, `X-Frame-Options`, etc.).
11. **Live Report Trail Log Monitor:** Browse, view, and export `.html` reports to `.pdf`.

## 🙏 Credits & Legal Notice
* **Original Framework:** Created by **HunxByts**
* **Modified & Extended By:** **Taidor Lam**
* **Disclaimer:** Intended strictly for educational use, authorized security auditing, and defensive reconnaissance.
