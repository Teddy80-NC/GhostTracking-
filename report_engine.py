import os
import json
import html
import shutil
import subprocess
from datetime import datetime

REPORTS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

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
            val = str(row.get(col, ""))
            if len(val) > 65:
                val = val[:62] + "..."
            col_widths[col] = max(col_widths[col], len(val))

    header = " | ".join(f"{str(col):<{col_widths[col]}}" for col in columns)
    separator = "-+-".join("-" * col_widths[col] for col in columns)
    print(f"\033[1;37m{header}\033[0m")
    print(f"\033[0;90m{separator}\033[0m")

    for row in rows:
        line_parts = []
        for col in columns:
            val = str(row.get(col, ""))
            if len(val) > 65:
                val = val[:62] + "..."
            line_parts.append(f"{val:<{col_widths[col]}}")
        print(" | ".join(line_parts))
    print()

def save_report(module_slug, title, target, columns, rows, summary_meta=None):
    """Saves a single self-contained .html report inside reports/."""
    timestamp_file = datetime.now().strftime("%Y%m%d_%H%M%S")
    timestamp_human = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    safe_slug = _sanitize_filename(module_slug)
    html_path = os.path.join(REPORTS_DIR, f"{timestamp_file}_{safe_slug}.html")

    meta = {
        "toolkit": "GhostTracking- (Modified GhostTrack)",
        "credits": "Original by HunxByts | Modified & Extended by Taidor Lam",
        "module": title,
        "target": target,
        "timestamp": timestamp_human,
        "record_count": len(rows),
    }
    if summary_meta:
        meta.update(summary_meta)

    embedded_json = json.dumps({"metadata": meta, "columns": columns, "results": rows}, ensure_ascii=False)

    meta_cards = "".join(
        f'<div class="meta-card"><span class="meta-label">{html.escape(str(k)).upper()}</span>'
        f'<span class="meta-val">{html.escape(str(v))}</span></div>'
        for k, v in meta.items()
    )
    th_html = "".join(f"<th>{html.escape(str(c))}</th>" for c in columns)
    tr_html_list = []
    for row in rows:
        tds = []
        for c in columns:
            raw_val = str(row.get(c, ""))
            escaped = html.escape(raw_val)
            if raw_val.startswith("http"):
                escaped = f'<a href="{escaped}" target="_blank" rel="noopener">{escaped}</a>'
            tds.append(f"<td>{escaped}</td>")
        tr_html_list.append(f"<tr>{''.join(tds)}</tr>")

    table_body = "\n".join(tr_html_list) if tr_html_list else f'<tr><td colspan="{len(columns)}" style="text-align:center;color:#94a3b8;">No records captured.</td></tr>'

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{html.escape(title)} - GhostTracking- Report</title>
<style>
  :root {{
    --bg: #0b0f19;
    --panel: #111827;
    --border: #1f2937;
    --accent: #38bdf8;
    --text: #f3f4f6;
    --muted: #9ca3af;
  }}
  @media print {{
    body {{ background: #ffffff; color: #111827; padding: 12px; }}
    .meta-card, .table-wrap {{ background: #f9fafb; border-color: #d1d5db; }}
    th {{ background: #e5e7eb; color: #111827; }}
    h1 {{ color: #0284c7; }}
  }}
  body {{
    font-family: 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    background-color: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 28px;
  }}
  .container {{ max-width: 1280px; margin: 0 auto; }}
  header {{
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}
  h1 {{ margin: 0; font-size: 1.6rem; color: var(--accent); }}
  .badge {{
    background: rgba(56, 189, 248, 0.15);
    color: var(--accent);
    border: 1px solid rgba(56, 189, 248, 0.4);
    padding: 4px 12px;
    border-radius: 999px;
    font-size: 0.8rem;
    font-weight: 600;
  }}
  .meta-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 12px;
    margin-bottom: 24px;
  }}
  .meta-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 16px;
  }}
  .meta-label {{ display: block; font-size: 0.72rem; color: var(--muted); margin-bottom: 4px; }}
  .meta-val {{ font-size: 0.95rem; font-weight: 600; word-break: break-word; }}
  .table-wrap {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow-x: auto;
  }}
  table {{ width: 100%; border-collapse: collapse; text-align: left; font-size: 0.9rem; }}
  th {{
    background: #162033;
    color: var(--accent);
    padding: 12px 14px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }}
  td {{
    padding: 10px 14px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  a {{ color: #7dd3fc; text-decoration: none; }}
  footer {{ margin-top: 24px; font-size: 0.8rem; color: var(--muted); text-align: center; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>GhostTracking- // {html.escape(title)}</h1>
      <div style="color: var(--muted); font-size: 0.85rem; margin-top: 4px;">Automated Security &amp; OSINT Telemetry Report</div>
    </div>
    <span class="badge">HTML REPORT</span>
  </header>
  <div class="meta-grid">{meta_cards}</div>
  <div class="table-wrap">
    <table>
      <thead><tr>{th_html}</tr></thead>
      <tbody>{table_body}</tbody>
    </table>
  </div>
  <footer>Original OSINT framework by HunxByts &bull; Modified and extended by Taidor Lam</footer>
</div>
<script id="report-data" type="application/json">{embedded_json}</script>
</body>
</html>
"""
    with open(html_path, "w", encoding="utf-8") as hf:
        hf.write(html_doc)

    print(f"\033[1;32m[+] Report saved locally:\033[0m {html_path}\n")
    return {"html": html_path}

def export_html_to_pdf(html_path, pdf_path=None):
    """Converts an HTML report to PDF using weasyprint, wkhtmltopdf, or headless browser."""
    if not pdf_path:
        pdf_path = os.path.splitext(html_path)[0] + ".pdf"

    # Method 1: Python weasyprint
    try:
        import weasyprint
        weasyprint.HTML(html_path).write_pdf(pdf_path)
        return pdf_path
    except Exception:
        pass

    # Method 2: wkhtmltopdf
    if shutil.which("wkhtmltopdf"):
        subprocess.run(["wkhtmltopdf", "--quiet", html_path, pdf_path], check=True)
        return pdf_path

    # Method 3: Headless Chromium / Google Chrome
    for browser in ("chromium", "chromium-browser", "google-chrome"):
        if shutil.which(browser):
            subprocess.run(
                [browser, "--headless", "--disable-gpu", f"--print-to-pdf={pdf_path}", f"file://{html_path}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True,
            )
            if os.path.exists(pdf_path):
                return pdf_path

    raise RuntimeError("No PDF engine found. Install one with: ./venv/bin/pip install weasyprint  OR  sudo apt install wkhtmltopdf")
