#!/usr/bin/env python3
import re
import os
import sys
import json
import time
import socket
import shutil
import subprocess
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
except ImportError:
    print("\033[1;31m[!] Missing dependency: requests. Run: ./venv/bin/pip install requests\033[0m")
    sys.exit(1)

try:
    import phonenumbers
    from phonenumbers import geocoder, carrier, timezone
except ImportError:
    phonenumbers = None

from report_engine import print_console_table, save_report, export_html_to_pdf, REPORTS_DIR

R, G, Y, B, C, W, M, RESET = "\033[1;31m", "\033[1;32m", "\033[1;33m", "\033[1;34m", "\033[1;36m", "\033[1;37m", "\033[0;90m", "\033[0m"

BANNER = rf"""{G}
    ______ __                 __  ______                __    _             
   / ____// /_   ____   _____/ /_/_  __/_____ ____ _ ____/ /__ (_)____   ____ _
  / / __ / __ \ / __ \ / ___/ __/ / /  / ___// __ `// ___/ //_// // __ \ / __ `/
 / /_/ // / / // /_/ /(__  )/ /_  / /  / /   / /_/ // /__/ ,<  / // / / // /_/ / 
 \____//_/ /_/ \____//____/ \__/ /_/  /_/    \__,_/ \___/_/|_|/_//_/ /_/ \__, /  
                                                                        /____/   
             {W}[ + ]  C O D E   B Y   T A I D O R   L A M  [ + ]{RESET}
             {G}OSINT & Recon Suite | Original Framework by HunxByts{RESET}
"""

def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input(f"\n{M}Press [Enter] to return to the main menu...{RESET}")

def confirm_authorization(target):
    print(f"{Y}[!] Active network probing should only be performed on systems you own or have explicit written permission to audit.{RESET}")
    return input(f"{W}Confirm authorization to scan '{target}'? (y/N): {RESET}").strip().lower() in ("y", "yes")

def module_ip_tracker():
    target = input(f"\n{C}[?] Enter target IP address or domain: {RESET}").strip()
    if not target:
        return
    try:
        resolved_ip = socket.gethostbyname(target)
    except socket.gaierror as e:
        print(f"{R}[!] Could not resolve target '{target}': {e}{RESET}")
        return
    try:
        ptr_record = socket.gethostbyaddr(resolved_ip)[0]
    except Exception:
        ptr_record = "N/A"
    print(f"{B}[*] Querying geolocation & ASN telemetry for {resolved_ip}...{RESET}")
    try:
        data = requests.get(f"http://ip-api.com/" + "json" + f"/{resolved_ip}", timeout=10).json()
        if data.get("status") != "success":
            msg = data.get("message", "Unknown error")
            if msg == "private range":
                try:
                    rev_host = socket.gethostbyaddr(data.get("query", target))[0]
                except Exception:
                    rev_host = "N/A"
                rows = [
                    {"Field": "Query Target", "Value": target},
                    {"Field": "Resolved IP", "Value": data.get("query", target)},
                    {"Field": "Network Scope", "Value": "Private / RFC-1918 Lab Range"},
                    {"Field": "Reverse Hostname", "Value": rev_host},
                    {"Field": "Public ASN / Geo", "Value": "N/A (Internal / Non-Routable Subnet)"},
                ]
                cols = ["Field", "Value"]
                print_console_table(f"Local Network Target Profile: {target}", cols, rows)
                save_report("ip_tracker", "IP & Domain Tracker (Local Subnet)", target, cols, rows)
            else:
                print(f"{R}[!] API Error: {msg}{RESET}")
            return
        lat, lon = data.get("lat"), data.get("lon")
        maps_url = f"https://https://google.com/{lat},{lon}" if lat and lon else "N/A"
        fields = [
            ("Input Target", target), ("Resolved IP", resolved_ip), ("Reverse DNS (PTR)", ptr_record),
            ("Country", f"{data.get('country')} ({data.get('countryCode')})"),
            ("Region / City", f"{data.get('regionName')} / {data.get('city')}"),
            ("ZIP / Postal", data.get("zip") or "N/A"), ("Coordinates", f"{lat}, {lon}"),
            ("Google Maps", maps_url), ("Timezone", data.get("timezone") or "N/A"),
            ("ISP", data.get("isp") or "N/A"), ("Organization", data.get("org") or "N/A"),
            ("AS Number/Name", data.get("as") or "N/A"),
            ("Mobile / Proxy / Hosting", f"{data.get('mobile')} / {data.get('proxy')} / {data.get('hosting')}"),
        ]
        rows = [{"Attribute": k, "Value": str(v)} for k, v in fields]
    except Exception as e:
        print(f"{R}[!] Request failed: {e}{RESET}")
        return
    print_console_table(f"IP Telemetry: {target}", ["Attribute", "Value"], rows)
    save_report("ip_tracker", "IP & Domain Geolocation Tracker", target, ["Attribute", "Value"], rows)

def module_my_ip():
    print(f"\n{B}[*] Gathering local network interfaces and public IP telemetry...{RESET}")
    hostname = socket.gethostname()
    rows = [{"Source": "System", "Interface / Field": "Hostname", "Details": hostname}]
    if shutil.which("ip"):
        try:
            out = subprocess.check_output(["ip", "-brief", "addr"], text=True, stderr=subprocess.DEVNULL)
            for line in out.strip().splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    rows.append({"Source": "Local Interface", "Interface / Field": f"{parts[0]} ({parts[1]})", "Details": ", ".join(parts[2:]) or "No IP"})
        except Exception:
            pass
        try:
            route_out = subprocess.check_output(["ip", "route", "show", "default"], text=True, stderr=subprocess.DEVNULL).strip()
            if route_out:
                rows.append({"Source": "Routing", "Interface / Field": "Default Gateway", "Details": route_out})
        except Exception:
            pass
    try:
        pub = requests.get("http://ip-api.com/" + "json" + "/", timeout=8).json()
        if pub.get("status") == "success":
            rows.append({"Source": "Public WAN", "Interface / Field": "Public IPv4", "Details": pub.get("query", "N/A")})
            rows.append({"Source": "Public WAN", "Interface / Field": "ISP / ASN", "Details": f"{pub.get('isp')} ({pub.get('as')})"})
            rows.append({"Source": "Public WAN", "Interface / Field": "Location", "Details": f"{pub.get('city')}, {pub.get('regionName')}, {pub.get('country')}"})
    except Exception as e:
        rows.append({"Source": "Public WAN", "Interface / Field": "Status", "Details": f"Lookup failed: {e}"})
    print_console_table("Local & Public Network Profile", ["Source", "Interface / Field", "Details"], rows)
    save_report("local_network_profile", "Local & Public IP Profile", hostname, ["Source", "Interface / Field", "Details"], rows)

def module_phone_tracker():
    if phonenumbers is None:
        print(f"{R}[!] Missing dependency: phonenumbers. Run: ./venv/bin/pip install phonenumbers{RESET}")
        return
    raw_num = input(f"\n{C}[?] Enter phone number with country code (e.g., +972501234567): {RESET}").strip()
    if not raw_num:
        return
    try:
        parsed = phonenumbers.parse(raw_num, None)
    except Exception as e:
        print(f"{R}[!] Invalid phone format: {e}{RESET}")
        return
    num_type_map = {0: "Fixed Line", 1: "Mobile", 2: "Fixed or Mobile", 3: "Toll Free", 4: "Premium Rate", 5: "Shared Cost", 6: "VoIP", 7: "Personal", 8: "Pager", 9: "UAN", 10: "Voicemail"}
    rows = [
        {"Attribute": "Input Number", "Value": raw_num},
        {"Attribute": "International", "Value": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)},
        {"Attribute": "E.164 Format", "Value": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)},
        {"Attribute": "Valid Number", "Value": str(phonenumbers.is_valid_number(parsed))},
        {"Attribute": "Region Code", "Value": f"{phonenumbers.region_code_for_number(parsed) or 'Unknown'} (+{parsed.country_code})"},
        {"Attribute": "Location", "Value": geocoder.description_for_number(parsed, "en") or "Unknown"},
        {"Attribute": "Carrier", "Value": carrier.name_for_number(parsed, "en") or "Unknown"},
        {"Attribute": "Line Type", "Value": num_type_map.get(phonenumbers.number_type(parsed), "Unknown")},
        {"Attribute": "Timezones", "Value": ", ".join(timezone.time_zones_for_number(parsed)) or "Unknown"},
    ]
    print_console_table(f"Phone OSINT: {raw_num}", ["Attribute", "Value"], rows)
    save_report("phone_tracker", "Phone Number Metadata Lookup", raw_num, ["Attribute", "Value"], rows)

import urllib.parse

PLATFORMS = {
    "Facebook": "https://www.facebook.com/{}",
    "Instagram": "https://www.instagram.com/{}/",
    "X (Twitter)": "https://x.com/{}",
    "TikTok": "https://www.tiktok.com/@{}",
    "YouTube": "https://www.youtube.com/@{}",
    "Threads": "https://www.threads.net/@{}",
    "GitHub": "https://github.com/{}",
    "GitLab": "https://gitlab.com/{}",
    "Reddit": "https://www.reddit.com/user/{}",
    "Pinterest": "https://www.pinterest.com/{}/",
    "Twitch": "https://www.twitch.tv/{}",
    "Snapchat": "https://www.snapchat.com/add/{}",
    "Telegram": "https://t.me/{}",
    "Medium": "https://medium.com/@{}",
    "Dev.to": "https://dev.to/{}",
    "Steam": "https://steamcommunity.com/id/{}",
    "SoundCloud": "https://soundcloud.com/{}",
    "Linktree": "https://linktr.ee/{}",
    "Behance": "https://www.behance.net/{}",
    "Dribbble": "https://dribbble.com/{}",
    "Flickr": "https://www.flickr.com/people/{}",
    "Vimeo": "https://vimeo.com/{}",
    "Patreon": "https://www.patreon.com/{}",
    "Keybase": "https://keybase.io/{}",
}

def _check_platform(platform, url_template, username):
    url = url_template.format(username)
    start = time.time()
    try:
        resp = requests.get(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) GhostTracking/2.0"}, timeout=7, allow_redirects=True)
        latency = f"{int((time.time() - start) * 1000)} ms"
        if resp.status_code == 200:
            status = "FOUND (200)"
        elif resp.status_code == 404:
            status = "Not Found (404)"
        else:
            status = f"HTTP {resp.status_code}"
        return {"Type": "Direct Profile", "Source": platform, "Matched Handle": username, "Status": status, "URL / Context": url}
    except Exception:
        return {"Type": "Direct Profile", "Source": platform, "Matched Handle": username, "Status": "Timeout / Error", "URL / Context": url}

def _web_search_and_grep(username):
    """Searches open web + Facebook/social indexes and greps similar handles/URLs."""
    hits = []
    seen_urls = set()
    seen_handles = set()
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0 Safari/537.36"}

    queries = [
        ("Open Web Search", f'"{username}"'),
        ("Facebook Index", f'site:facebook.com "{username}"'),
        ("Social Graph Index", f'(site:instagram.com OR site:linkedin.com OR site:x.com OR site:tiktok.com) "{username}"'),
    ]

    for label, q_str in queries:
        safe_q = urllib.parse.quote_plus(q_str)
        search_url = "https://html.duckduckgo.com/html/?q=" + safe_q
        try:
            resp = requests.get(search_url, headers=headers, timeout=10)
            html_text = resp.text

            link_pattern = re.compile(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', re.S)
            for raw_href, raw_title in link_pattern.findall(html_text):
                clean_title = re.sub(r"<[^>]+>", "", raw_title).strip()
                if "uddg=" in raw_href:
                    parsed_qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw_href).query)
                    clean_url = parsed_qs.get("uddg", [raw_href])[0]
                else:
                    clean_url = raw_href

                if clean_url.startswith("http") and clean_url not in seen_urls:
                    seen_urls.add(clean_url)
                    hits.append({
                        "Type": label,
                        "Source": urllib.parse.urlparse(clean_url).netloc,
                        "Matched Handle": username,
                        "Status": clean_title[:55] or "Linked URL",
                        "URL / Context": clean_url,
                    })

            escaped = re.escape(re.sub(r"\s+", "", username))
            sim_pattern = re.compile(rf"(?:@|/)([A-Za-z0-9_.-]{0,12}{escaped}[A-Za-z0-9_.-]{0,12})", re.I)
            for match in sim_pattern.findall(html_text):
                handle = match.strip(".-/")
                if handle.lower() != username.lower() and len(handle) >= len(escaped) and handle.lower() not in seen_handles:
                    seen_handles.add(handle.lower())
                    hits.append({
                        "Type": "Similar Handle (Grep)",
                        "Source": label,
                        "Matched Handle": handle,
                        "Status": "Variant Match",
                        "URL / Context": f"Similar handle variant of '{username}' found in {label}",
                    })
        except Exception as e:
            hits.append({
                "Type": label,
                "Source": "Search Engine",
                "Matched Handle": username,
                "Status": f"Query error: {e}",
                "URL / Context": "-",
            })
    return hits

def module_username_tracker():
    from username_osint import sweep_direct_platforms, search_similar_and_full_names
    query = input(f"\n{C}[?] Enter target username or full name keyword: {RESET}").strip()
    if not query:
        return
    print(f"{B}[*] Table 1: Sweeping 24 platforms for exact handle matches...{RESET}")
    direct_rows = sweep_direct_platforms(query)
    direct_cols = ["Platform", "Handle", "Status", "Latency", "Profile URL"]
    print_console_table(f"Direct Platform Hits: {query}", direct_cols, direct_rows)

    print(f"{B}[*] Table 2: Searching web & directories for similar handles and full names...{RESET}")
    similar_rows = search_similar_and_full_names(query)
    similar_cols = ["Possible Handle", "Full Name", "Source", "Profile / Source URL"]
    print_console_table(f"Similar Possible Names & Full Names: {query}", similar_cols, similar_rows)

    save_report(
        "username_tracker",
        "Direct Platform Hits",
        query,
        direct_cols,
        direct_rows,
        extra_sections=[{"title": "Similar Possible Names & Full Names (Web Search)", "columns": similar_cols, "rows": similar_rows}],
    )

def module_wifi_scanner():
    if not shutil.which("nmcli"):
        print(f"{R}[!] 'nmcli' not found.{RESET}")
        return
    print(f"\n{B}[*] Scanning nearby Wi-Fi access points...{RESET}")
    try:
        subprocess.run(["nmcli", "device", "wifi", "rescan"], stderr=subprocess.DEVNULL, timeout=8)
        out = subprocess.check_output(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "device", "wifi", "list"], text=True, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"{R}[!] Wi-Fi scan failed: {e}{RESET}")
        return
    rows = []
    for line in out.strip().splitlines():
        parts = [p.replace("__COLON__", ":") for p in line.replace("\\:", "__COLON__").split(":")]
        if len(parts) >= 6:
            rows.append({"SSID": parts[0] or "<Hidden>", "BSSID": parts[1], "Channel": parts[2], "Frequency": parts[3], "Signal": f"{parts[4]}%", "Security": parts[5] or "Open"})
    cols = ["SSID", "BSSID", "Channel", "Frequency", "Signal", "Security"]
    print_console_table("Nearby Wi-Fi Access Points", cols, rows)
    save_report("wifi_scanner", "802.11 Wireless Access Point Audit", "Local WLAN", cols, rows)

def module_bluetooth_scanner():
    if not shutil.which("bluetoothctl"):
        print(f"{R}[!] 'bluetoothctl' not found.{RESET}")
        return
    print(f"\n{B}[*] Probing nearby Bluetooth devices (8s)...{RESET}")
    try:
        subprocess.run(["bluetoothctl", "--timeout", "8", "scan", "on"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out = subprocess.check_output(["bluetoothctl", "devices"], text=True, stderr=subprocess.DEVNULL)
    except Exception as e:
        print(f"{R}[!] Bluetooth scan failed: {e}{RESET}")
        return
    rows = []
    for line in out.strip().splitlines():
        parts = line.split(" ", 2)
        if len(parts) >= 3 and parts[0] == "Device":
            mac, name, paired, rssi = parts[1], parts[2], "Unknown", "N/A"
            try:
                info = subprocess.check_output(["bluetoothctl", "info", mac], text=True, stderr=subprocess.DEVNULL)
                for iline in info.splitlines():
                    iline = iline.strip()
                    if iline.startswith("Paired:"): paired = iline.split(":", 1)[1].strip()
                    elif iline.startswith("RSSI:"): rssi = iline.split(":", 1)[1].strip()
            except Exception:
                pass
            rows.append({"MAC Address": mac, "Device Name": name, "Paired": paired, "RSSI": rssi})
    cols = ["MAC Address", "Device Name", "Paired", "RSSI"]
    print_console_table("Discovered Bluetooth Devices", cols, rows)
    save_report("bluetooth_scanner", "Bluetooth Device Discovery", "Local HCI", cols, rows)

def module_lan_scanner():
    if not shutil.which("nmap"):
        print(f"{R}[!] 'nmap' not installed.{RESET}")
        return
    subnet = input(f"\n{C}[?] Enter local subnet CIDR (e.g., 192.168.1.0/24): {RESET}").strip()
    if subnet and "/" not in subnet:
        subnet += "/24"
    if not subnet or not confirm_authorization(subnet):
        return
    print(f"{B}[*] Running host discovery sweep on {subnet}...{RESET}")
    try:
        xml_out = subprocess.check_output(["nmap", "-sn", "-oX", "-", subnet], text=True, stderr=subprocess.DEVNULL)
        root = ET.fromstring(xml_out)
    except Exception as e:
        print(f"{R}[!] Nmap sweep failed: {e}{RESET}")
        return
    rows = []
    for host in root.findall("host"):
        st = host.find("status")
        if st is not None and st.attrib.get("state") != "up":
            continue
        data.get("query", target), mac_addr, vendor, hostname = "N/A", "N/A", "Unknown", "N/A"
        for addr in host.findall("address"):
            if addr.attrib.get("addrtype") == "ipv4": data.get("query", target) = addr.attrib.get("addr", "N/A")
            elif addr.attrib.get("addrtype") == "mac":
                mac_addr = addr.attrib.get("addr", "N/A")
                vendor = addr.attrib.get("vendor", "Unknown")
        hns = host.find("hostnames")
        if hns is not None and hns.find("hostname") is not None:
            hostname = hns.find("hostname").attrib.get("name", "N/A")
        rows.append({"IP Address": data.get("query", target), "Hostname": hostname, "MAC Address": mac_addr, "Vendor": vendor})
    cols = ["IP Address", "Hostname", "MAC Address", "Vendor"]
    print_console_table(f"Active LAN Hosts ({subnet})", cols, rows)
    save_report("lan_host_discovery", "Local Network Host Discovery", subnet, cols, rows)

def module_nmap_mapper():
    if not shutil.which("nmap"):
        print(f"{R}[!] 'nmap' is not installed on this system.{RESET}")
        return
    target = input(f"\n{C}[?] Enter target IP, hostname, or CIDR: {RESET}").strip()
    if not target:
        return
    if not confirm_authorization(target):
        print(f"{Y}[!] Scan aborted.{RESET}")
        return

    profiles = {
        "1": ("Fast Top-100 Ports (-F)", ["-F"]),
        "2": ("Service & Version Enumeration (-sV --top-ports 100)", ["-sV", "--top-ports", "100"]),
        "3": ("Full 1000-Port TCP Audit (-sT -sV)", ["-sT", "-sV"]),
        "4": ("Aggressive OS, Version, Script & Traceroute (-A -T4)", ["-A", "-T4"]),
        "5": ("Default NSE Vulnerability & Info Scripts (-sC -sV)", ["-sC", "-sV"]),
        "6": ("All 65,535 TCP Ports Full Sweep (-p- -T4)", ["-p-", "-T4"]),
        "7": ("Top-50 UDP Services Scan (-sU --top-ports 50)", ["-sU", "--top-ports", "50"]),
        "8": ("Firewall / Ping-Skip Stealth Audit (-Pn -sV --top-ports 200)", ["-Pn", "-sV", "--top-ports", "200"]),
    }

    print(f"\n{W}Select Nmap Scan Profile:{RESET}")
    for k, (desc, _) in profiles.items():
        print(f"  {C}[{k}]{RESET} {desc}")
    print(f"  {C}[9]{RESET} Custom Nmap Flags (enter your own flags)")

    p_choice = input(f"\n{C}[?] Profile [1-9]: {RESET}").strip() or "1"
    if p_choice == "9":
        raw_flags = input(f"{C}[?] Enter custom Nmap flags (e.g., -sV --script vuln -p 80,443): {RESET}").strip()
        flags = raw_flags.split() if raw_flags else ["-F"]
        label = f"Custom ({' '.join(flags)})"
    else:
        label, flags = profiles.get(p_choice, profiles["1"])

    cmd = ["nmap", "-oG", "-"] + flags + [target]
    print(f"{B}[*] Executing: {' '.join(cmd)} ...{RESET}")
    rows = []
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        for line in proc.stdout.splitlines():
            if "Ports:" not in line:
                continue
            host_part, ports_part = line.split("Ports:", 1)
            ip_match = re.search(r"Host:\s+(\S+)", host_part)
            host_ip = ip_match.group(1) if ip_match else target
            for entry in ports_part.split(","):
                parts = entry.strip().split("/")
                if len(parts) >= 5 and parts[1] == "open":
                    rows.append({
                        "Host": host_ip,
                        "Port": f"{parts[0]}/{parts[2]}",
                        "State": parts[1],
                        "Service": parts[4] or "unknown",
                        "Version / Banner": parts[6] if len(parts) > 6 and parts[6] else "-",
                    })
    except subprocess.TimeoutExpired:
        print(f"{R}[!] Nmap scan timed out after 300s.{RESET}")
    except Exception as e:
        print(f"{R}[!] Nmap execution error: {e}{RESET}")

    cols = ["Host", "Port", "State", "Service", "Version / Banner"]
    if not rows and proc.stderr.strip():
        print(f"{Y}[!] Nmap note: {proc.stderr.strip().splitlines()[0]}{RESET}")
    elif not rows and "0 hosts up" in proc.stdout:
        print(f"{Y}[!] Target blocked ping discovery (0 hosts up). Re-run with Profile [8] (-Pn).{RESET}")
    print_console_table(f"Nmap Audit [{label}]: {target}", cols, rows)
    save_report("nmap_service_map", f"Nmap Audit ({label})", target, cols, rows)

def module_dns_recon():
    if not shutil.which("dig"):
        print(f"{R}[!] 'dig' is not installed (install dnsutils).{RESET}")
        return
    target = input(f"\n{C}[?] Enter target domain or IP (e.g., example.com): {RESET}").strip()
    if not target:
        return
    target = re.sub(r"^https?://", "", target).split("/")[0]
    print(f"{B}[*] Querying DNS records for {target}...{RESET}")

    is_ip = bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target))
    queries = [("PTR (Reverse)", target, ["-x", target])] if is_ip else [
        ("A", target, [target, "A"]),
        ("AAAA", target, [target, "AAAA"]),
        ("MX", target, [target, "MX"]),
        ("NS", target, [target, "NS"]),
        ("TXT", target, [target, "TXT"]),
        ("CNAME", target, [target, "CNAME"]),
        ("SOA", target, [target, "SOA"]),
        ("DMARC (TXT)", f"_dmarc.{target}", [f"_dmarc.{target}", "TXT"]),
    ]

    # Test if default resolver works over IPv4; otherwise fall back to 8.8.8.8
    resolver_flags = ["-4", "+short", "+time=3", "+tries=1"]
    probe = subprocess.run(["dig"] + resolver_flags + ["example.com", "A"], capture_output=True, text=True, timeout=5)
    if probe.returncode != 0 or "communications error" in probe.stdout:
        resolver_flags = ["-4", "@8.8.8.8", "+short", "+time=3", "+tries=1"]

    rows = []
    for rtype, qname, qargs in queries:
        try:
            proc = subprocess.run(["dig"] + resolver_flags + qargs, capture_output=True, text=True, timeout=6)
            lines = [
                l.strip() for l in proc.stdout.splitlines()
                if l.strip() and not l.strip().startswith(";;")
            ]
            if lines:
                for val in lines:
                    rows.append({"Record Type": rtype, "Query": qname, "Value": val})
            else:
                rows.append({"Record Type": rtype, "Query": qname, "Value": "No record"})
        except Exception as e:
            rows.append({"Record Type": rtype, "Query": qname, "Value": f"Error: {e}"})

    cols = ["Record Type", "Query", "Value"]
    print_console_table(f"DNS Reconnaissance: {target}", cols, rows)
    save_report("dns_recon", "DNS & DMARC Reconnaissance", target, cols, rows)

def module_web_audit():
    target = input(f"\n{C}[?] Enter target URL (e.g., https://example.com): {RESET}").strip()
    if not target:
        return
    if not target.startswith(("http://", "https://")):
        target = "https://" + target
    if not confirm_authorization(target):
        return
    print(f"{B}[*] Inspecting HTTP security headers for {target}...{RESET}")
    rows = []
    try:
        resp = requests.get(target, timeout=10, allow_redirects=True, headers={"User-Agent": "GhostTracking-Auditor/2.0"})
        rows.append({"Category": "HTTP Status", "Header / Check": "Final URL & Code", "Value": f"{resp.status_code} ({resp.url})"})
        rows.append({"Category": "Server Fingerprint", "Header / Check": "Server", "Value": resp.headers.get("Server", "Not Disclosed")})
        rows.append({"Category": "Server Fingerprint", "Header / Check": "X-Powered-By", "Value": resp.headers.get("X-Powered-By", "Not Disclosed")})
        for sh in ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]:
            rows.append({"Category": "Security Header", "Header / Check": sh, "Value": resp.headers.get(sh) or "MISSING (Recommended)"})
    except Exception as e:
        print(f"{R}[!] HTTP inspection failed: {e}{RESET}")
        return
    cols = ["Category", "Header / Check", "Value"]
    print_console_table(f"Web Infrastructure Audit: {target}", cols, rows)
    save_report("web_header_audit", "Web Infrastructure & Security Header Audit", target, cols, rows)

def module_report_monitor():
    import glob
    files = sorted(glob.glob(os.path.join(REPORTS_DIR, "*.html")), reverse=True)
    print(f"\n{C}=== Saved Reconnaissance Reports ({REPORTS_DIR}) ==={RESET}")
    if not files:
        print(f"{Y}[!] No reports found yet.{RESET}")
        return
    for idx, fp in enumerate(files, 1):
        print(f"  {W}[{idx:2d}]{RESET} {os.path.basename(fp)}")
    print(f"  {G}[ A]{RESET} Merge ALL Reports into One Master HTML & Export to PDF")
    print(f"  {Y}[ 0]{RESET} Return to Main Menu")

    sel = input(f"\n{C}[?] Select report number, 'A' to merge all to PDF, or 0: {RESET}").strip()
    if sel == "0" or not sel:
        return
    if sel.upper() == "A":
        from report_engine import merge_all_reports_to_pdf
        default_pdf = os.path.join(os.path.expanduser("~/Desktop"), "GhostTracking_Master_Report.pdf")
        if not os.path.isdir(os.path.expanduser("~/Desktop")):
            default_pdf = os.path.join(REPORTS_DIR, "GhostTracking_Master_Report.pdf")
        dest = input(f"{C}[?] Save Master PDF path [Enter for {default_pdf}]: {RESET}").strip()
        target_pdf = os.path.expanduser(dest) if dest else default_pdf
        if not os.path.isdir(target_pdf) and not target_pdf.lower().endswith(".pdf"):
            target_pdf += ".pdf"
        try:
            m_html, m_pdf = merge_all_reports_to_pdf(target_pdf)
            print(f"{G}[+] Master HTML saved:{RESET} file://{m_html}")
            print(f"{G}[+] Master PDF saved :{RESET} file://{m_pdf}")
        except Exception as e:
            print(f"{R}[!] Master merge/PDF failed: {e}{RESET}")
        return

    if not sel.isdigit() or not (1 <= int(sel) <= len(files)):
        print(f"{R}[!] Invalid selection.{RESET}")
        return

    html_path = files[int(sel) - 1]
    base_name = os.path.splitext(os.path.basename(html_path))[0]
    print(f"\n{W}Selected:{RESET} {os.path.basename(html_path)}")
    print(f"  {C}[1]{RESET} Open in Browser")
    print(f"  {C}[2]{RESET} Export to PDF")
    print(f"  {C}[3]{RESET} View in Terminal")
    act = input(f"{C}[?] Action [1-3]: {RESET}").strip()

    if act == "1":
        opener = "xdg-open" if shutil.which("xdg-open") else ("open" if shutil.which("open") else None)
        if opener:
            subprocess.Popen([opener, f"file://{html_path}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        else:
            import webbrowser
            webbrowser.open(f"file://{html_path}")
    elif act == "2":
        default_pdf = os.path.join(os.path.expanduser("~/Desktop"), f"{base_name}.pdf")
        if not os.path.isdir(os.path.expanduser("~/Desktop")):
            default_pdf = os.path.join(REPORTS_DIR, f"{base_name}.pdf")
        dest = input(f"{C}[?] Save PDF path [Enter for {default_pdf}]: {RESET}").strip()
        target_pdf = os.path.expanduser(dest) if dest else default_pdf
        if os.path.isdir(target_pdf):
            target_pdf = os.path.join(target_pdf, f"{base_name}.pdf")
        elif not target_pdf.lower().endswith(".pdf"):
            target_pdf += ".pdf"
        try:
            out_pdf = export_html_to_pdf(html_path, target_pdf)
            print(f"{G}[+] PDF saved:{RESET} file://{out_pdf}")
        except Exception as e:
            print(f"{R}[!] PDF export failed: {e}{RESET}")
    elif act == "3":
        content = open(html_path, "r", encoding="utf-8").read()
        m = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', content, re.S)
        if m:
            d = json.loads(m.group(1))
            for sec in d.get("sections", [{"title": d.get("metadata", {}).get("module", "Report"), "columns": d.get("columns", []), "rows": d.get("results", [])}]):
                print_console_table(sec["title"], sec["columns"], sec["rows"])
        else:
            print(f"{Y}[!] Legacy HTML report (open via Option 1).{RESET}")

def main():
    menu = {
        "1": ("IP & Domain Tracker", module_ip_tracker),
        "2": ("Show Your IP & Network Interfaces", module_my_ip),
        "3": ("Phone Number Tracker", module_phone_tracker),
        "4": ("Username Tracker", module_username_tracker),
        "5": ("Wi-Fi Network Scanner", module_wifi_scanner),
        "6": ("Bluetooth Device Prober", module_bluetooth_scanner),
        "7": ("Local Network Device Scanner", module_lan_scanner),
        "8": ("Nmap Subnet & Service Mapper", module_nmap_mapper),
        "9": ("DNS Dig Reconnaissance Module", module_dns_recon),
        "10": ("Web Infrastructure & Header Auditor", module_web_audit),
        "11": ("Live Report Trail Log Monitor", module_report_monitor),
    }
    while True:
        clear_screen()
        print(BANNER)
        for k, (label, _) in menu.items():
            print(f"  {C}[{k:>2}]{RESET} {label}")
        print(f"  {R}[ 0]{RESET} Exit\n")
        ch = input(f"{C}GhostTracking > {RESET}").strip()
        if ch == "0":
            print(f"{G}[+] Exiting GhostTracking-.{RESET}")
            break
        elif ch in menu:
            try:
                menu[ch][1]()
            except KeyboardInterrupt:
                print(f"\n{Y}[!] Interrupted.{RESET}")
            pause()


def run_cli():
    import argparse
    from unittest.mock import patch

    parser = argparse.ArgumentParser(
        prog="GhostTracking",
        description="GhostTracking- // OSINT & Network Reconnaissance Suite (Code by Taidor Lam | Original by HunxByts)",
    )
    parser.add_argument("--ip", metavar="TARGET", help="Run Option 1: IP & Domain Geolocation Tracker")
    parser.add_argument("--my-ip", action="store_true", help="Run Option 2: Show Local & Public Network Profile")
    parser.add_argument("--phone", metavar="NUMBER", help="Run Option 3: Phone Number Metadata Lookup (e.g. +972501234567)")
    parser.add_argument("--user", metavar="QUERY", help="Run Option 4: 24-Platform Username & Full-Name OSINT")
    parser.add_argument("--wifi", action="store_true", help="Run Option 5: Nearby Wi-Fi Network Scanner")
    parser.add_argument("--bt", action="store_true", help="Run Option 6: Nearby Bluetooth Device Prober")
    parser.add_argument("--lan", metavar="CIDR", help="Run Option 7: Local Network Host Sweep (e.g. 192.168.1.0/24)")
    parser.add_argument("--nmap", metavar="TARGET", help="Run Option 8: Nmap Service Mapper")
    parser.add_argument("--profile", choices=["1", "2", "3", "4", "5", "6", "7", "8"], default="1", help="Nmap profile [1-8] for --nmap")
    parser.add_argument("--dns", metavar="DOMAIN", help="Run Option 9: DNS & DMARC Dig Reconnaissance")
    parser.add_argument("--web", metavar="URL", help="Run Option 10: Web Infrastructure & Security Header Audit")
    parser.add_argument("-y", "--yes", action="store_true", help="Auto-confirm authorization prompt for active scans")

    args = parser.parse_args()

    def _feed(answers):
        it = iter(answers)
        return patch("builtins.input", side_effect=lambda *a, **kw: next(it, ""))

    if args.ip:
        with _feed([args.ip]): module_ip_tracker()
    elif args.my_ip:
        module_my_ip()
    elif args.phone:
        with _feed([args.phone]): module_phone_tracker()
    elif args.user:
        with _feed([args.user]): module_username_tracker()
    elif args.wifi:
        module_wifi_scanner()
    elif args.bt:
        module_bluetooth_scanner()
    elif args.lan:
        with _feed([args.lan, "y" if args.yes else "n"]): module_lan_scanner()
    elif args.nmap:
        with _feed([args.nmap, "y" if args.yes else "n", args.profile]): module_nmap_mapper()
    elif args.dns:
        with _feed([args.dns]): module_dns_recon()
    elif args.web:
        with _feed([args.web, "y" if args.yes else "n"]): module_web_audit()
    else:
        main()

if __name__ == "__main__":
    try:
        run_cli()
    except KeyboardInterrupt:
        sys.exit(0)
