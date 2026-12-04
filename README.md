# GhostTracking- (Modified GhostTrack)

A customized fork of [HunxByts/GhostTrack](https://github.com) for OSINT, network reconnaissance, and infrastructure auditing, enhanced with automated local reporting and standalone builds.

## ✨ Custom Modifications
* **Local-Only Reporting (`reports/`):** Automatically exports timestamped `.txt` scan logs into a local `reports/` directory (ignored by Git to keep sensitive target data strictly on your machine).
* **Standalone Executable (`dist/`):** Pre-packaged binary build available for running without manual dependency setup.

## 📌 Core Features
* **IP Tracker & Local IP Check:** Gather geolocation, ISP details, and public IP telemetry for target addresses (compatible with [Seeker](https://github.com)).
* **Phone Number Tracker:** Retrieve carrier, region, and line-type metadata for target phone numbers.
* **Username Tracker:** Search for matching social media profiles across platforms.
* **Wi-Fi Network Scanner:** Discover and analyze nearby wireless networks and access points.
* **Bluetooth Device Prober:** Scan and enumerate discoverable Bluetooth devices in range.
* **Local Network Device Scanner:** Identify active hosts and devices connected to your local subnet.
* **Nmap Subnet Map Prober:** Perform automated Nmap host discovery, port scanning, and network mapping.
* **DNS Dig Reconnaissance Module:** Query DNS records (`A`, `MX`, `NS`, `TXT`, etc.) for domain intelligence.
* **Nikto Web Infrastructure Scanner:** Audit web servers for misconfigurations, outdated software, and missing security headers.
* **Live Report Trail Log Monitor:** View and inspect the latest automated session logs directly inside the toolkit interface.

## 🙏 Credits
* Original OSINT framework created by **HunxByts**.
* Modified and extended by **Taidor Lam**.
