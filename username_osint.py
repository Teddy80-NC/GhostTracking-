import re
import time
import urllib.parse
import requests
from concurrent.futures import ThreadPoolExecutor, as_completed

S = chr(47)
D = chr(46)
H = "https:" + S + S

PLATFORMS = {
    "Facebook": f"{H}www{D}facebook{D}com{S}{{}}",
    "Instagram": f"{H}www{D}instagram{D}com{S}{{}}{S}",
    "X (Twitter)": f"{H}x{D}com{S}{{}}",
    "TikTok": f"{H}www{D}tiktok{D}com{S}@{{}}",
    "YouTube": f"{H}www{D}youtube{D}com{S}@{{}}",
    "Threads": f"{H}www{D}threads{D}net{S}@{{}}",
    "GitHub": f"{H}github{D}com{S}{{}}",
    "GitLab": f"{H}gitlab{D}com{S}{{}}",
    "Reddit": f"{H}www{D}reddit{D}com{S}user{S}{{}}",
    "Pinterest": f"{H}www{D}pinterest{D}com{S}{{}}{S}",
    "Twitch": f"{H}www{D}twitch{D}tv{S}{{}}",
    "Snapchat": f"{H}www{D}snapchat{D}com{S}add{S}{{}}",
    "Telegram": f"{H}t{D}me{S}{{}}",
    "Medium": f"{H}medium{D}com{S}@{{}}",
    "Dev.to": f"{H}dev{D}to{S}{{}}",
    "Steam": f"{H}steamcommunity{D}com{S}id{S}{{}}",
    "SoundCloud": f"{H}soundcloud{D}com{S}{{}}",
    "Linktree": f"{H}linktr{D}ee{S}{{}}",
    "Behance": f"{H}www{D}behance{D}net{S}{{}}",
    "Dribbble": f"{H}dribbble{D}com{S}{{}}",
    "Flickr": f"{H}www{D}flickr{D}com{S}people{S}{{}}",
    "Vimeo": f"{H}vimeo{D}com{S}{{}}",
    "Patreon": f"{H}www{D}patreon{D}com{S}{{}}",
    "Keybase": f"{H}keybase{D}io{S}{{}}",
}

def check_single_platform(platform, template, slug):
    url = template.format(slug)
    start = time.time()
    try:
        r = requests.get(url, headers={"User-Agent": "Mozilla/5.0 GhostTracking/2.0"}, timeout=7, allow_redirects=True)
        ms = f"{int((time.time() - start) * 1000)} ms"
        st = "FOUND (200)" if r.status_code == 200 else ("Not Found (404)" if r.status_code == 404 else f"HTTP {r.status_code}")
        return {"Platform": platform, "Handle": slug, "Status": st, "Latency": ms, "Profile URL": url}
    except Exception:
        return {"Platform": platform, "Handle": slug, "Status": "Timeout / Error", "Latency": "-", "Profile URL": url}

def sweep_direct_platforms(raw_query):
    slug = re.sub(r"\s+", "", raw_query.lower())
    rows = []
    with ThreadPoolExecutor(max_workers=10) as pool:
        for f in as_completed([pool.submit(check_single_platform, p, t, slug) for p, t in PLATFORMS.items()]):
            rows.append(f.result())
    rows.sort(key=lambda x: (0 if "FOUND" in x["Status"] else 1, x["Platform"]))
    return rows

def search_similar_and_full_names(query):
    """Finds similar handles and associated Full Names across GitHub API & Web Search."""
    results = []
    seen = set()
    headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/124.0 Safari/537.36"}

    # 1. GitHub User Search API (returns similar usernames + real Full Name field)
    try:
        gh_api = f"{H}api{D}github{D}com{S}search{S}users?q=" + urllib.parse.quote_plus(query) + "&per_page=8"
        gh_data = requests.get(gh_api, headers=headers, timeout=8).json()
        for item in gh_data.get("items", []):
            login = item.get("login", "")
            profile_url = item.get("html_url", "")
            full_name = "Not Public"
            try:
                u_info = requests.get(item.get("url", ""), headers=headers, timeout=5).json()
                full_name = u_info.get("name") or "Not Public"
            except Exception:
                pass
            key = ("github", login.lower())
            if login and key not in seen:
                seen.add(key)
                results.append({
                    "Possible Handle": login,
                    "Full Name": full_name,
                    "Source": "GitHub Directory",
                    "Profile / Source URL": profile_url,
                })
    except Exception:
        pass

    # 2. DuckDuckGo Web & Social Search for Full Names + Similar Handles
    dorks = [
        ("Web Search", f'"{query}"'),
        ("Social Profiles", f'(site:facebook{D}com OR site:instagram{D}com OR site:linkedin{D}com OR site:x{D}com) "{query}"'),
    ]
    for src_label, q_text in dorks:
        ddg_url = f"{H}html{D}duckduckgo{D}com{S}html{S}?q=" + urllib.parse.quote_plus(q_text)
        try:
            html_body = requests.get(ddg_url, headers=headers, timeout=10).text
            links = re.findall(r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>', html_body, re.S)
            for raw_href, raw_title in links:
                title = re.sub(r"<[^>]+>", "", raw_title).strip()
                if "uddg=" in raw_href:
                    qs = urllib.parse.parse_qs(urllib.parse.urlparse(raw_href).query)
                    clean_url = qs.get("uddg", [raw_href])[0]
                else:
                    clean_url = raw_href

                if not clean_url.startswith("http") or clean_url in seen:
                    continue
                seen.add(clean_url)

                # Extract Full Name from title ("John Doe (@johndoe) | X", "John Doe - Facebook")
                full_name_guess = re.split(r"\s*[\|\-–•\(]\s*", title)[0].strip() or "Unknown"
                handle_match = re.search(r"@([A-Za-z0-9_.-]+)", title) or re.search(r"/([A-Za-z0-9_.-]+)/?$", urllib.parse.urlparse(clean_url).path)
                handle_guess = handle_match.group(1) if handle_match else query

                results.append({
                    "Possible Handle": handle_guess,
                    "Full Name": full_name_guess[:50],
                    "Source": f"{src_label} ({urllib.parse.urlparse(clean_url).netloc})",
                    "Profile / Source URL": clean_url,
                })
        except Exception:
            pass

    return results
