import os
import json
import html
import shutil
import subprocess
from datetime import datetime

REPORTS_DIR = os.path.expanduser("~/GhostTrack/reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

def _sanitize_ps1(val):
    if val is None:
        return ""
    return str(val).replace('"', '`"').replace("$", "`$").replace("\n", " ").replace("\r", "")

def _sanitize_filename(text):
    return "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in text).strip("_")

def print_console_table(title, columns, rows):
    print(f"\n\033[1;36m=== {title} ===\033[0m")
    if not rows:
        print("\033[1;33m[!] No structured records captured.\033[0m\n")
        return
    col_widths = {col: len(str(col)) for col in columns}
    for row in rows:
        for col in columns:
            val = str(row.get(col, ""))[:65]
            col_widths[col] = max(col_widths[col], len(val))
    print("\033[1;37m" + " | ".join(f"{str(c):<{col_widths[c]}}" for c in columns) + "\033[0m")
    print("\033[0;90m" + "-+-".join("-" * col_widths[c] for c in columns) + "\033[0m")
    for row in rows:
        print(" | ".join(f"{str(row.get(c, ''))[:65]:<{col_widths[c]}}" for c in columns))
    print()

def save_report(module_slug, title, target, columns, rows, extra_sections=None):
    ts_file = datetime.now().strftime("%Y%m%d_%H%M%S")
    ts_human = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    base = os.path.join(REPORTS_DIR, f"{ts_file}_{_sanitize_filename(module_slug)}")
    html_path, json_path, ps1_path = f"{base}.html", f"{base}.json", f"{base}.ps1"

    sections = [{"title": title, "columns": columns, "rows": rows}]
    if extra_sections:
        sections.extend(extra_sections)

    meta = {
        "toolkit": "GhostTracking- (Modified GhostTrack)",
        "credits": "Code by Taidor Lam | Original Framework by HunxByts",
        "module": title,
        "target": target,
        "timestamp": ts_human,
    }

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump({"metadata": meta, "sections": sections}, jf, indent=4, ensure_ascii=False)

    ps_lines = [
        f"# GhostTracking- Report | Code by Taidor Lam | Original by HunxByts",
        f"# Module: {_sanitize_ps1(title)} | Target: {_sanitize_ps1(target)} | Time: {ts_human}",
    ]
    for idx, sec in enumerate(sections, 1):
        ps_lines.append(f"\n$Section{idx} = @(")
        for r in sec["rows"]:
            ps_lines.append("    [PSCustomObject]@{" + "; ".join(f'"{_sanitize_ps1(c)}"="{_sanitize_ps1(r.get(c,""))}"' for c in sec["columns"]) + "}")
        ps_lines.append(f")\n$Section{idx} | Format-Table -AutoSize")
    with open(ps1_path, "w", encoding="utf-8") as pf:
        pf.write("\n".join(ps_lines) + "\n")

    sec_html = []
    for sec in sections:
        ths = "".join(f"<th>{html.escape(str(c))}</th>" for c in sec["columns"])
        trs = []
        for r in sec["rows"]:
            tds = []
            for c in sec["columns"]:
                v = str(r.get(c, ""))
                esc = html.escape(v)
                if v.startswith("http"):
                    esc = f'<a href="{esc}" target="_blank">{esc}</a>'
                tds.append(f"<td>{esc}</td>")
            trs.append(f"<tr>{''.join(tds)}</tr>")
        body = "\n".join(trs) or f'<tr><td colspan="{len(sec["columns"])}">No records captured.</td></tr>'
        sec_html.append(f"<h2>{html.escape(sec['title'])}</h2><table><thead><tr>{ths}</tr></thead><tbody>{body}</tbody></table>")

    embedded = json.dumps({"metadata": meta, "sections": sections}, ensure_ascii=False)
    doc = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>{html.escape(title)}</title>
<style>body{{font-family:sans-serif;background:#0b0f19;color:#f3f4f6;padding:24px}}h1,h2{{color:#38bdf8}}table{{width:100%;border-collapse:collapse;margin-bottom:24px;background:#111827}}th,td{{padding:10px;border:1px solid #1f2937;text-align:left}}a{{color:#7dd3fc}}footer{{color:#9ca3af;font-size:0.85rem;margin-top:20px}}</style>
</head><body><h1>GhostTracking- // {html.escape(title)}</h1><p><b>Target:</b> {html.escape(target)} | <b>Time:</b> {ts_human} | <b>Code by Taidor Lam</b></p>
{''.join(sec_html)}<footer>Code by Taidor Lam &bull; Original OSINT framework by HunxByts</footer>
<script id="report-data" type="application/json">{embedded}</script></body></html>"""

    with open(html_path, "w", encoding="utf-8") as hf:
        hf.write(doc)
    print(f"\033[1;32m[+] Reports saved (Code by Taidor Lam):\033[0m\n    HTML: file://{html_path}\n    JSON: file://{json_path}\n    PS1 : file://{ps1_path}\n")
    return {"html": html_path, "json": json_path, "ps1": ps1_path}

def export_html_to_pdf(html_path, pdf_path=None):
    pdf_path = pdf_path or os.path.splitext(html_path)[0] + ".pdf"
    if shutil.which("wkhtmltopdf"):
        subprocess.run(["wkhtmltopdf", "--quiet", html_path, pdf_path], check=True)
        return pdf_path
    try:
        import weasyprint
        weasyprint.HTML(html_path).write_pdf(pdf_path)
        return pdf_path
    except Exception:
        raise RuntimeError("Install wkhtmltopdf (sudo apt install wkhtmltopdf) or weasyprint (./venv/bin/pip install weasyprint)")

def merge_all_reports_to_pdf(pdf_dest=None):
    import glob, re
    files = sorted(glob.glob(os.path.join(REPORTS_DIR, "20*.html")))
    if not files:
        raise RuntimeError("No individual reports found to merge.")

    ts_file = datetime.now().strftime("%Y%m%d_%H%M%S")
    ts_human = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    master_html = os.path.join(REPORTS_DIR, f"MASTER_REPORT_{ts_file}.html")
    master_pdf = pdf_dest or os.path.join(REPORTS_DIR, f"MASTER_REPORT_{ts_file}.pdf")

    blocks = []
    for fpath in files:
        content = open(fpath, "r", encoding="utf-8").read()
        m = re.search(r'<script id="report-data" type="application/json">(.*?)</script>', content, re.S)
        if not m:
            continue
        d = json.loads(m.group(1))
        meta = d.get("metadata", {})
        secs = d.get("sections", [{"title": meta.get("module", "Report"), "columns": d.get("columns", []), "rows": d.get("results", [])}])
        blocks.append(f'<div style="border-top:2px solid #38bdf8;margin-top:28px;padding-top:14px;">'
                      f'<h2>{html.escape(str(meta.get("module", os.path.basename(fpath))))}</h2>'
                      f'<p><b>Target:</b> {html.escape(str(meta.get("target", "N/A")))} | <b>Timestamp:</b> {html.escape(str(meta.get("timestamp", "")))}</p>')
        for sec in secs:
            ths = "".join(f"<th>{html.escape(str(c))}</th>" for c in sec["columns"])
            trs = "".join("<tr>" + "".join(f"<td>{html.escape(str(r.get(c, '')))}</td>" for c in sec["columns"]) + "</tr>" for r in sec["rows"])
            blocks.append(f"<h3>{html.escape(sec['title'])}</h3><table><thead><tr>{ths}</tr></thead><tbody>{trs}</tbody></table>")
        blocks.append("</div>")

    doc = f"""<!DOCTYPE html><html><head><meta charset="UTF-8"><title>GhostTracking- Master Report</title>
<style>body{{font-family:sans-serif;background:#0b0f19;color:#f3f4f6;padding:24px}}h1,h2,h3{{color:#38bdf8}}table{{width:100%;border-collapse:collapse;margin-bottom:18px;background:#111827;font-size:0.85rem}}th,td{{padding:8px;border:1px solid #1f2937;text-align:left}}footer{{color:#9ca3af;margin-top:24px}}</style>
</head><body><h1>GhostTracking- // Master Consolidated Report</h1><p><b>Generated:</b> {ts_human} | <b>Total Reports Merged:</b> {len(files)} | <b>Code by Taidor Lam</b></p>
{''.join(blocks)}<footer>Code by Taidor Lam &bull; Original OSINT framework by HunxByts</footer></body></html>"""

    with open(master_html, "w", encoding="utf-8") as mf:
        mf.write(doc)
    out_pdf = export_html_to_pdf(master_html, master_pdf)
    return master_html, out_pdf
