"""
report.py - Generate HTML and JSON reports from scan results

This module takes a list of FileScanResult objects and produces:
- A rich, self-contained HTML report
- A structured JSON report
"""

import json
from datetime import datetime
from pathlib import Path
from scanner import FileScanResult


# ---------------------------------------------------------------------------
# JSON Report
# ---------------------------------------------------------------------------

def generate_json_report(results: list[FileScanResult], output_path: str):
    """Export scan results as a structured JSON file."""

    data = {
        "scan_metadata": {
            "timestamp": datetime.now().isoformat(),
            "total_files": len(results),
            "total_matches": sum(1 for r in results if not r.is_clean),
            "errors": sum(1 for r in results if r.error),
        },
        "results": []
    }

    for r in results:
        data["results"].append({
            "filename": r.filename,
            "filepath": r.filepath,
            "filesize_bytes": r.filesize,
            "md5": r.md5,
            "sha256": r.sha256,
            "severity": r.severity,
            "scan_time_ms": r.scan_time_ms,
            "error": r.error,
            "matches": [
                {
                    "rule": m.rule_name,
                    "namespace": m.namespace,
                    "tags": m.tags,
                    "meta": m.meta,
                    "strings": [
                        {"id": s.identifier, "offset": s.offset, "data": s.data}
                        for s in m.matched_strings
                    ]
                }
                for m in r.matches
            ]
        })

    with open(output_path, "w") as f:
        json.dump(data, f, indent=2)

    print(f"[+] JSON report saved: {output_path}")


# ---------------------------------------------------------------------------
# HTML Report
# ---------------------------------------------------------------------------

SEVERITY_COLORS = {
    "high":    ("#ff4444", "#fff0f0"),
    "medium":  ("#ff8800", "#fff8f0"),
    "low":     ("#ffcc00", "#fffdf0"),
    "info":    ("#4488ff", "#f0f4ff"),
    "clean":   ("#00bb44", "#f0fff4"),
    "unknown": ("#888888", "#f8f8f8"),
}


def _severity_badge(severity: str) -> str:
    color, _ = SEVERITY_COLORS.get(severity, SEVERITY_COLORS["unknown"])
    return f'<span class="badge" style="background:{color}">{severity.upper()}</span>'


def _file_card(r: FileScanResult) -> str:
    color, bg = SEVERITY_COLORS.get(r.severity, SEVERITY_COLORS["unknown"])
    border_style = f"border-left: 4px solid {color};"

    matches_html = ""
    if r.error:
        matches_html = f'<div class="error-box">⚠ Error: {r.error}</div>'
    elif r.is_clean:
        matches_html = '<div class="clean-msg">✓ No matches — file appears clean</div>'
    else:
        for m in r.matches:
            strings_rows = "".join(
                f"<tr><td class='mono'>{s.identifier}</td>"
                f"<td class='mono'>0x{s.offset:08x}</td>"
                f"<td class='mono small'>{s.data}</td></tr>"
                for s in m.matched_strings
            )
            strings_table = f"""
            <table class="strings-table">
                <thead><tr><th>Identifier</th><th>Offset</th><th>Matched Data</th></tr></thead>
                <tbody>{strings_rows}</tbody>
            </table>
            """ if m.matched_strings else "<p class='dim'>No string details available</p>"

            meta_items = " · ".join(f"<b>{k}</b>: {v}" for k, v in m.meta.items())

            matches_html += f"""
            <div class="rule-match">
                <div class="rule-header">
                    <span class="rule-name">⚡ {m.rule_name}</span>
                    <span class="rule-ns">namespace: {m.namespace}</span>
                    {_severity_badge(m.meta.get('severity','unknown'))}
                </div>
                <div class="rule-meta">{meta_items}</div>
                {strings_table}
            </div>
            """

    size_str = f"{r.filesize:,} bytes" if r.filesize else "—"

    return f"""
    <div class="file-card" style="{border_style} background:{bg}">
        <div class="file-header">
            <div class="file-info">
                <span class="filename">📄 {r.filename}</span>
                <span class="filepath dim">{r.filepath}</span>
            </div>
            <div class="file-stats">
                {_severity_badge(r.severity)}
                <span class="stat">💾 {size_str}</span>
                <span class="stat">⏱ {r.scan_time_ms}ms</span>
            </div>
        </div>
        <div class="hashes">
            <span class="mono small">MD5: {r.md5 or '—'}</span>
            <span class="mono small">SHA256: {r.sha256 or '—'}</span>
        </div>
        <div class="matches-section">
            {matches_html}
        </div>
    </div>
    """


def generate_html_report(results: list[FileScanResult], output_path: str,
                          scan_target: str = ""):
    """Generate a self-contained HTML report from scan results."""

    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total = len(results)
    flagged = sum(1 for r in results if not r.is_clean and not r.error)
    clean = sum(1 for r in results if r.is_clean)
    errors = sum(1 for r in results if r.error)

    # Sort: flagged first, then clean, then errors
    sorted_results = (
        [r for r in results if not r.is_clean and not r.error] +
        [r for r in results if r.is_clean] +
        [r for r in results if r.error]
    )

    cards_html = "\n".join(_file_card(r) for r in sorted_results)

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>YARA Scan Report — {timestamp}</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Syne:wght@400;600;800&display=swap');

  *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

  :root {{
    --bg: #0d0f14;
    --surface: #161920;
    --surface2: #1e2230;
    --border: #2a2f3d;
    --text: #e2e8f0;
    --dim: #64748b;
    --accent: #6ee7b7;
    --accent2: #818cf8;
    --danger: #f87171;
    --warn: #fbbf24;
    --safe: #34d399;
  }}

  body {{
    font-family: 'Syne', sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    padding: 0 0 60px 0;
  }}

  /* ---- Header ---- */
  .header {{
    background: linear-gradient(135deg, #0d1117 0%, #161b2e 50%, #0d1117 100%);
    border-bottom: 1px solid var(--border);
    padding: 40px 60px 36px;
    position: relative;
    overflow: hidden;
  }}
  .header::before {{
    content: '';
    position: absolute;
    top: -60px; right: -60px;
    width: 300px; height: 300px;
    background: radial-gradient(circle, rgba(110,231,183,0.08) 0%, transparent 70%);
    pointer-events: none;
  }}
  .header-top {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 20px;
  }}
  .logo {{
    display: flex;
    align-items: center;
    gap: 12px;
  }}
  .logo-icon {{
    width: 44px; height: 44px;
    background: var(--accent);
    border-radius: 10px;
    display: flex; align-items: center; justify-content: center;
    font-size: 22px;
  }}
  .logo-text {{ font-size: 1.6rem; font-weight: 800; letter-spacing: -0.5px; }}
  .logo-sub {{ font-size: 0.8rem; color: var(--dim); font-family: 'JetBrains Mono', monospace; margin-top: 2px; }}
  .scan-meta {{ text-align: right; }}
  .scan-meta .label {{ font-size: 0.75rem; color: var(--dim); text-transform: uppercase; letter-spacing: 1px; }}
  .scan-meta .value {{ font-size: 0.9rem; font-family: 'JetBrains Mono', monospace; color: var(--accent); }}

  /* ---- Stats Bar ---- */
  .stats-bar {{
    display: flex;
    gap: 1px;
    margin: 32px 60px 0;
    background: var(--border);
    border-radius: 14px;
    overflow: hidden;
  }}
  .stat-box {{
    flex: 1;
    padding: 20px 24px;
    background: var(--surface);
    transition: background 0.2s;
  }}
  .stat-box:hover {{ background: var(--surface2); }}
  .stat-number {{ font-size: 2.2rem; font-weight: 800; line-height: 1; }}
  .stat-label {{ font-size: 0.75rem; color: var(--dim); text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }}
  .stat-flagged {{ color: var(--danger); }}
  .stat-clean {{ color: var(--safe); }}
  .stat-total {{ color: var(--accent2); }}
  .stat-errors {{ color: var(--warn); }}

  /* ---- Content ---- */
  .content {{ padding: 40px 60px 0; }}
  .section-title {{
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 2px;
    color: var(--dim);
    margin-bottom: 16px;
    padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }}

  /* ---- File Cards ---- */
  .file-card {{
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 16px;
    overflow: hidden;
    transition: box-shadow 0.2s;
  }}
  .file-card:hover {{ box-shadow: 0 4px 20px rgba(0,0,0,0.4); }}

  .file-header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    padding: 16px 20px 12px;
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
    gap: 10px;
  }}
  .filename {{
    font-size: 1rem;
    font-weight: 600;
    display: block;
  }}
  .filepath {{
    font-size: 0.75rem;
    font-family: 'JetBrains Mono', monospace;
    display: block;
    margin-top: 3px;
  }}
  .file-stats {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
  }}
  .stat {{ font-size: 0.8rem; color: var(--dim); }}

  .hashes {{
    padding: 8px 20px;
    background: var(--bg);
    display: flex;
    gap: 24px;
    flex-wrap: wrap;
    border-bottom: 1px solid var(--border);
  }}

  .matches-section {{ padding: 16px 20px; }}

  /* ---- Rule Matches ---- */
  .rule-match {{
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px 16px;
    margin-bottom: 12px;
  }}
  .rule-header {{
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    margin-bottom: 8px;
  }}
  .rule-name {{
    font-size: 0.95rem;
    font-weight: 600;
    color: var(--accent);
    font-family: 'JetBrains Mono', monospace;
  }}
  .rule-ns {{ font-size: 0.75rem; color: var(--dim); }}
  .rule-meta {{ font-size: 0.8rem; color: var(--dim); margin-bottom: 10px; }}

  /* ---- Strings Table ---- */
  .strings-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.8rem;
  }}
  .strings-table th {{
    background: var(--bg);
    padding: 6px 10px;
    text-align: left;
    font-size: 0.7rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: var(--dim);
    border-bottom: 1px solid var(--border);
  }}
  .strings-table td {{
    padding: 6px 10px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
  }}
  .strings-table tr:last-child td {{ border-bottom: none; }}
  .strings-table tr:hover td {{ background: rgba(255,255,255,0.03); }}

  /* ---- Badge ---- */
  .badge {{
    font-size: 0.65rem;
    font-weight: 700;
    letter-spacing: 1px;
    padding: 3px 8px;
    border-radius: 4px;
    color: #fff;
    text-shadow: 0 1px 2px rgba(0,0,0,0.5);
  }}

  /* ---- Misc ---- */
  .clean-msg {{
    font-size: 0.85rem;
    color: var(--safe);
    padding: 8px 0;
  }}
  .error-box {{
    font-size: 0.85rem;
    color: var(--warn);
    background: rgba(251,191,36,0.08);
    border: 1px solid rgba(251,191,36,0.2);
    border-radius: 6px;
    padding: 8px 12px;
  }}
  .mono {{ font-family: 'JetBrains Mono', monospace; }}
  .small {{ font-size: 0.75rem; }}
  .dim {{ color: var(--dim); }}
  p.dim {{ font-size: 0.8rem; padding: 4px 0; }}

  /* ---- Footer ---- */
  .footer {{
    text-align: center;
    padding: 40px;
    font-size: 0.75rem;
    color: var(--dim);
    border-top: 1px solid var(--border);
    margin-top: 40px;
  }}

  @media (max-width: 700px) {{
    .header, .content {{ padding-left: 20px; padding-right: 20px; }}
    .stats-bar {{ margin-left: 20px; margin-right: 20px; flex-wrap: wrap; }}
    .stat-box {{ min-width: 45%; }}
    .stat-number {{ font-size: 1.6rem; }}
  }}
</style>
</head>
<body>

<div class="header">
  <div class="header-top">
    <div class="logo">
      <div class="logo-icon">🔍</div>
      <div>
        <div class="logo-text">YARA Scanner</div>
        <div class="logo-sub">Static File Analysis Report</div>
      </div>
    </div>
    <div class="scan-meta">
      <div class="label">Scan Target</div>
      <div class="value">{scan_target or 'Unknown'}</div>
      <div class="label" style="margin-top:8px">Timestamp</div>
      <div class="value">{timestamp}</div>
    </div>
  </div>

  <div class="stats-bar">
    <div class="stat-box">
      <div class="stat-number stat-total">{total}</div>
      <div class="stat-label">Files Scanned</div>
    </div>
    <div class="stat-box">
      <div class="stat-number stat-flagged">{flagged}</div>
      <div class="stat-label">Flagged</div>
    </div>
    <div class="stat-box">
      <div class="stat-number stat-clean">{clean}</div>
      <div class="stat-label">Clean</div>
    </div>
    <div class="stat-box">
      <div class="stat-number stat-errors">{errors}</div>
      <div class="stat-label">Errors</div>
    </div>
  </div>
</div>

<div class="content">
  <div class="section-title">Scan Results — {flagged} file(s) flagged</div>
  {cards_html}
</div>

<div class="footer">
  Generated by YARA Scanner · {timestamp} · {total} files processed
</div>

</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    print(f"[+] HTML report saved: {output_path}")
