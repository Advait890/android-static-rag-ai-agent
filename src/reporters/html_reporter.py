"""HTML report generator with interactive dashboard."""

import html
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class HTMLReporter:
    """Generates interactive HTML reports from scan results."""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(
        self,
        findings: list[dict],
        app_info: dict,
        ai_results: Optional[list[dict]] = None,
        summary: str = "",
    ) -> str:
        """Generate an HTML report and return the file path."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        pkg = app_info.get("package_name", "unknown").replace(".", "_")
        filename = f"mastg_report_{pkg}_{timestamp}.html"
        filepath = self.output_dir / filename

        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        categories = {}
        for f in findings:
            cat = f.get("category", "Unknown")
            categories.setdefault(cat, []).append(f)

        findings_html = self._build_findings_html(findings, ai_results)
        category_cards = self._build_category_cards(categories)

        report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>MASTG Security Report - {html.escape(app_info.get('package_name', 'Unknown'))}</title>
<style>
:root {{
    --bg: #0f172a; --surface: #1e293b; --border: #334155;
    --text: #e2e8f0; --text-muted: #94a3b8;
    --critical: #ef4444; --high: #f97316; --medium: #eab308; --low: #22c55e; --info: #3b82f6;
    --accent: #6366f1;
}}
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.6; }}
.container {{ max-width: 1400px; margin: 0 auto; padding: 2rem; }}
header {{ text-align: center; margin-bottom: 3rem; padding: 2rem; background: var(--surface); border-radius: 12px; border: 1px solid var(--border); }}
header h1 {{ font-size: 1.8rem; margin-bottom: 0.5rem; }}
header .subtitle {{ color: var(--text-muted); }}
.meta-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
.meta-card {{ background: var(--bg); padding: 1rem; border-radius: 8px; text-align: center; }}
.meta-card .label {{ color: var(--text-muted); font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; }}
.meta-card .value {{ font-size: 1.3rem; font-weight: 600; margin-top: 0.3rem; }}
.severity-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 1rem; margin: 2rem 0; }}
.severity-card {{ padding: 1.5rem; border-radius: 10px; text-align: center; border: 1px solid var(--border); }}
.severity-card .count {{ font-size: 2.5rem; font-weight: 700; }}
.severity-card .label {{ font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 0.3rem; }}
.sev-critical {{ border-color: var(--critical); }} .sev-critical .count {{ color: var(--critical); }}
.sev-high {{ border-color: var(--high); }} .sev-high .count {{ color: var(--high); }}
.sev-medium {{ border-color: var(--medium); }} .sev-medium .count {{ color: var(--medium); }}
.sev-low {{ border-color: var(--low); }} .sev-low .count {{ color: var(--low); }}
.sev-info {{ border-color: var(--info); }} .sev-info .count {{ color: var(--info); }}
.category-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 1rem; margin: 2rem 0; }}
.category-card {{ background: var(--surface); padding: 1.5rem; border-radius: 10px; border: 1px solid var(--border); }}
.category-card h3 {{ font-size: 1rem; margin-bottom: 0.5rem; }}
.category-card .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }}
.badge-critical {{ background: rgba(239,68,68,0.2); color: var(--critical); }}
.badge-high {{ background: rgba(249,115,22,0.2); color: var(--high); }}
.badge-medium {{ background: rgba(234,179,8,0.2); color: var(--medium); }}
.badge-low {{ background: rgba(34,197,94,0.2); color: var(--low); }}
.badge-pass {{ background: rgba(34,197,94,0.2); color: var(--low); }}
h2 {{ font-size: 1.4rem; margin: 2rem 0 1rem; padding-bottom: 0.5rem; border-bottom: 1px solid var(--border); }}
.filters {{ display: flex; gap: 0.5rem; flex-wrap: wrap; margin-bottom: 1.5rem; }}
.filter-btn {{ background: var(--surface); border: 1px solid var(--border); color: var(--text); padding: 0.5rem 1rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }}
.filter-btn:hover, .filter-btn.active {{ background: var(--accent); border-color: var(--accent); }}
.finding {{ background: var(--surface); border: 1px solid var(--border); border-radius: 10px; margin-bottom: 1rem; overflow: hidden; }}
.finding-header {{ display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; cursor: pointer; }}
.finding-header:hover {{ background: rgba(99,102,241,0.1); }}
.finding-title {{ font-weight: 600; }}
.finding-body {{ padding: 0 1.5rem 1.5rem; display: none; }}
.finding-body.open {{ display: block; }}
.finding-meta {{ display: flex; gap: 1rem; flex-wrap: wrap; margin: 0.5rem 0; color: var(--text-muted); font-size: 0.85rem; }}
pre {{ background: var(--bg); padding: 1rem; border-radius: 6px; overflow-x: auto; font-size: 0.85rem; margin: 0.5rem 0; }}
.remediation {{ background: rgba(34,197,94,0.1); border-left: 3px solid var(--low); padding: 1rem; border-radius: 0 6px 6px 0; margin-top: 1rem; }}
.ai-analysis {{ background: rgba(99,102,241,0.1); border-left: 3px solid var(--accent); padding: 1rem; border-radius: 0 6px 6px 0; margin-top: 0.5rem; }}
.summary-section {{ background: var(--surface); padding: 2rem; border-radius: 10px; border: 1px solid var(--border); margin: 2rem 0; white-space: pre-wrap; }}
footer {{ text-align: center; padding: 2rem; color: var(--text-muted); font-size: 0.85rem; }}
.border-critical {{ border-left: 4px solid var(--critical); }}
.border-high {{ border-left: 4px solid var(--high); }}
.border-medium {{ border-left: 4px solid var(--medium); }}
.border-low {{ border-left: 4px solid var(--low); }}
.border-info {{ border-left: 4px solid var(--info); }}
</style>
</head>
<body>
<div class="container">
<header>
    <h1>OWASP MASTG Security Report</h1>
    <p class="subtitle">AI-Powered Android Static Analysis</p>
    <div class="meta-grid">
        <div class="meta-card">
            <div class="label">Package</div>
            <div class="value">{html.escape(app_info.get('package_name', 'Unknown'))}</div>
        </div>
        <div class="meta-card">
            <div class="label">APK File</div>
            <div class="value">{html.escape(app_info.get('file_name', 'Unknown'))}</div>
        </div>
        <div class="meta-card">
            <div class="label">Min SDK</div>
            <div class="value">{html.escape(str(app_info.get('min_sdk', 'N/A')))}</div>
        </div>
        <div class="meta-card">
            <div class="label">Target SDK</div>
            <div class="value">{html.escape(str(app_info.get('target_sdk', 'N/A')))}</div>
        </div>
        <div class="meta-card">
            <div class="label">Scan Date</div>
            <div class="value">{datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
        </div>
    </div>
</header>

<div class="severity-grid">
    <div class="severity-card sev-critical"><div class="count">{severity_counts['critical']}</div><div class="label">Critical</div></div>
    <div class="severity-card sev-high"><div class="count">{severity_counts['high']}</div><div class="label">High</div></div>
    <div class="severity-card sev-medium"><div class="count">{severity_counts['medium']}</div><div class="label">Medium</div></div>
    <div class="severity-card sev-low"><div class="count">{severity_counts['low']}</div><div class="label">Low</div></div>
    <div class="severity-card sev-info"><div class="count">{severity_counts.get('info', 0)}</div><div class="label">Info</div></div>
</div>

<h2>MASVS Category Compliance</h2>
<div class="category-grid">{category_cards}</div>

{f'<h2>AI Executive Summary</h2><div class="summary-section">{html.escape(summary)}</div>' if summary else ''}

<h2>Detailed Findings ({len(findings)})</h2>
<div class="filters">
    <button class="filter-btn active" onclick="filterFindings('all')">All</button>
    <button class="filter-btn" onclick="filterFindings('critical')">Critical</button>
    <button class="filter-btn" onclick="filterFindings('high')">High</button>
    <button class="filter-btn" onclick="filterFindings('medium')">Medium</button>
    <button class="filter-btn" onclick="filterFindings('low')">Low</button>
</div>
<div id="findings-list">{findings_html}</div>

<footer>
    <p>Generated by VMM Mobile Recon v1.0.0 | Framework: OWASP MASTG v2</p>
    <p>Reference: <a href="https://mas.owasp.org/MASTG/" style="color:var(--accent)">https://mas.owasp.org/MASTG/</a></p>
</footer>
</div>

<script>
document.querySelectorAll('.finding-header').forEach(h => {{
    h.addEventListener('click', () => {{
        h.nextElementSibling.classList.toggle('open');
    }});
}});

function filterFindings(severity) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('.finding').forEach(f => {{
        f.style.display = severity === 'all' || f.dataset.severity === severity ? '' : 'none';
    }});
}}
</script>
</body>
</html>"""

        filepath.write_text(report_html)
        logger.info("HTML report generated: %s", filepath)
        return str(filepath)

    def _build_findings_html(self, findings: list[dict], ai_results: Optional[list[dict]]) -> str:
        """Build HTML for all findings."""
        findings_html = ""
        sorted_findings = sorted(
            findings,
            key=lambda f: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(f.get("severity", "info"), 5),
        )

        for i, f in enumerate(sorted_findings):
            sev = f.get("severity", "info")
            ai_html = ""
            if ai_results and i < len(ai_results):
                ai = ai_results[i]
                if isinstance(ai, dict) and ai.get("explanation"):
                    ai_html = f"""<div class="ai-analysis">
                        <strong>AI Analysis ({html.escape(str(ai.get('engine_name', '')))}):</strong><br>
                        {html.escape(ai.get('explanation', ''))}
                        {f"<br><strong>CWEs:</strong> {html.escape(', '.join(ai.get('cwe_ids', [])))}" if ai.get('cwe_ids') else ""}
                    </div>"""

            findings_html += f"""
<div class="finding border-{sev}" data-severity="{sev}" data-category="{html.escape(f.get('category', ''))}">
    <div class="finding-header">
        <span class="finding-title"><span class="badge badge-{sev}">{sev.upper()}</span> {html.escape(f.get('name', 'N/A'))}</span>
        <span style="color:var(--text-muted);font-size:0.85rem">{html.escape(f.get('rule_id', ''))}</span>
    </div>
    <div class="finding-body">
        <p>{html.escape(f.get('description', ''))}</p>
        <div class="finding-meta">
            <span>File: <code>{html.escape(f.get('file_path', 'N/A'))}</code></span>
            <span>Line: {f.get('line_number', 0)}</span>
            <span>Category: {html.escape(f.get('category', 'N/A'))}</span>
        </div>
        <p><strong>Context:</strong> {html.escape(f.get('context', ''))}</p>
        {f'<pre>{html.escape(f.get("evidence", ""))}</pre>' if f.get('evidence') else ''}
        <div class="remediation"><strong>Remediation:</strong> {html.escape(f.get('remediation', 'N/A'))}</div>
        {ai_html}
    </div>
</div>"""

        return findings_html

    def _build_category_cards(self, categories: dict) -> str:
        """Build MASVS category compliance cards."""
        all_cats = [
            ("MASVS-STORAGE", "Data Storage"),
            ("MASVS-CRYPTO", "Cryptography"),
            ("MASVS-AUTH", "Authentication"),
            ("MASVS-NETWORK", "Network"),
            ("MASVS-PLATFORM", "Platform"),
            ("MASVS-CODE", "Code Quality"),
            ("MASVS-RESILIENCE", "Resilience"),
        ]

        cards = ""
        for cat_id, cat_name in all_cats:
            cat_findings = categories.get(cat_id, [])
            if not cat_findings:
                cards += f"""<div class="category-card">
                    <h3>{html.escape(cat_name)}</h3>
                    <span class="badge badge-pass">PASS</span>
                    <p style="color:var(--text-muted);font-size:0.85rem;margin-top:0.5rem">No issues found</p>
                </div>"""
            else:
                max_sev = "low"
                for f in cat_findings:
                    sev = f.get("severity", "info")
                    if {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(sev, 0) > {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(max_sev, 0):
                        max_sev = sev
                cards += f"""<div class="category-card">
                    <h3>{html.escape(cat_name)}</h3>
                    <span class="badge badge-{max_sev}">FAIL - {max_sev.upper()}</span>
                    <p style="color:var(--text-muted);font-size:0.85rem;margin-top:0.5rem">{len(cat_findings)} finding(s)</p>
                </div>"""

        return cards
