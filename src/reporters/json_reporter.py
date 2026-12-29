"""JSON report generator."""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class JSONReporter:
    """Generates JSON reports from scan results."""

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
        """Generate a JSON report and return the file path."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        pkg = app_info.get("package_name", "unknown").replace(".", "_")
        filename = f"mastg_report_{pkg}_{timestamp}.json"
        filepath = self.output_dir / filename

        # Build severity counts
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # Build category breakdown
        categories = {}
        for f in findings:
            cat = f.get("category", "Unknown")
            categories.setdefault(cat, []).append(f)

        category_summary = {}
        for cat, cat_findings in categories.items():
            category_summary[cat] = {
                "total": len(cat_findings),
                "critical": sum(1 for f in cat_findings if f.get("severity") == "critical"),
                "high": sum(1 for f in cat_findings if f.get("severity") == "high"),
                "medium": sum(1 for f in cat_findings if f.get("severity") == "medium"),
                "low": sum(1 for f in cat_findings if f.get("severity") == "low"),
            }

        # Merge AI results if available
        enriched_findings = []
        for i, f in enumerate(findings):
            enriched = dict(f)
            if ai_results and i < len(ai_results):
                enriched["ai_analysis"] = ai_results[i]
            enriched_findings.append(enriched)

        report = {
            "report_metadata": {
                "tool": "VMM Mobile Recon",
                "version": "1.0.0",
                "framework": "OWASP MASTG v2 / MASVS v2",
                "generated_at": datetime.now().isoformat(),
                "reference": "https://mas.owasp.org/MASTG/",
            },
            "application": app_info,
            "summary": {
                "total_findings": len(findings),
                "severity_distribution": severity_counts,
                "category_breakdown": category_summary,
                "ai_summary": summary,
            },
            "findings": enriched_findings,
        }

        filepath.write_text(json.dumps(report, indent=2, default=str))
        logger.info("JSON report generated: %s", filepath)
        return str(filepath)
