"""Local analysis engine - no API key required. Pattern-based heuristic analysis."""

import logging
from .base_engine import BaseAIEngine, AIAnalysisResult

logger = logging.getLogger(__name__)

# CWE mapping for common MASTG findings
CWE_MAP = {
    "MASTG-TEST-0001": ["CWE-312", "CWE-922"],
    "MASTG-TEST-0002": ["CWE-532"],
    "MASTG-TEST-0003": ["CWE-530"],
    "MASTG-TEST-0004": ["CWE-359"],
    "MASTG-TEST-0005": ["CWE-524"],
    "MASTG-TEST-0006": ["CWE-927"],
    "MASTG-TEST-0007": ["CWE-200"],
    "MASTG-TEST-0010": ["CWE-327", "CWE-328"],
    "MASTG-TEST-0011": ["CWE-330", "CWE-338"],
    "MASTG-TEST-0012": ["CWE-321", "CWE-798"],
    "MASTG-TEST-0013": ["CWE-328"],
    "MASTG-TEST-0020": ["CWE-287"],
    "MASTG-TEST-0021": ["CWE-613"],
    "MASTG-TEST-0030": ["CWE-295"],
    "MASTG-TEST-0031": ["CWE-295"],
    "MASTG-TEST-0032": ["CWE-319"],
    "MASTG-TEST-0040": ["CWE-250"],
    "MASTG-TEST-0041": ["CWE-89", "CWE-78"],
    "MASTG-TEST-0042": ["CWE-939"],
    "MASTG-TEST-0043": ["CWE-749"],
    "MASTG-TEST-0050": ["CWE-215"],
    "MASTG-TEST-0051": ["CWE-215"],
    "MASTG-TEST-0052": ["CWE-755"],
    "MASTG-TEST-0060": ["CWE-919"],
    "MASTG-TEST-0061": ["CWE-388"],
    "MASTG-TEST-0062": ["CWE-354"],
    "MASTG-TEST-0063": ["CWE-656"],
}

# False positive indicators by rule
FALSE_POSITIVE_HINTS = {
    "MASTG-TEST-0002": [
        "BuildConfig.DEBUG",
        "if (DEBUG)",
        "isDebugBuild",
    ],
    "MASTG-TEST-0010": [
        "AES/GCM/NoPadding",
        "AES/CBC/PKCS5Padding",
    ],
    "MASTG-TEST-0032": [
        "localhost",
        "127.0.0.1",
        "10.0.2.2",
        "example.com",
    ],
}

SEVERITY_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class LocalEngine(BaseAIEngine):
    """Heuristic analysis engine that runs locally without any API key."""

    def __init__(self):
        super().__init__("Local Heuristic Engine")
        self.is_available = True
        logger.info("Local analysis engine initialized (no API key required)")

    def analyze_finding(self, finding: dict, context: str = "") -> AIAnalysisResult:
        """Analyze a finding using local heuristics."""
        rule_id = finding.get("rule_id", "")
        evidence = finding.get("evidence", "")
        matched = finding.get("matched_text", "")

        # Check for false positive indicators
        is_fp = False
        fp_hints = FALSE_POSITIVE_HINTS.get(rule_id, [])
        for hint in fp_hints:
            if hint.lower() in evidence.lower() or hint.lower() in context.lower():
                is_fp = True
                break

        # Confidence based on pattern specificity
        confidence = self._calculate_confidence(finding)

        # Severity adjustment
        severity = finding.get("severity", "medium")
        if is_fp:
            severity = "false_positive"

        # CWE mapping
        cwe_ids = CWE_MAP.get(rule_id, [])

        explanation = self._generate_explanation(finding, is_fp)
        remediation = self._generate_remediation(finding)

        return AIAnalysisResult(
            finding_id=rule_id,
            severity_assessment=severity,
            is_false_positive=is_fp,
            confidence=confidence,
            explanation=explanation,
            remediation_detail=remediation,
            cwe_ids=cwe_ids,
            owasp_refs=[rule_id] if rule_id.startswith("MASTG") else [],
            engine_name=self.name,
        )

    def analyze_batch(self, findings: list[dict], app_context: str = "") -> list[AIAnalysisResult]:
        """Analyze a batch of findings using local heuristics."""
        return [self.analyze_finding(f, app_context) for f in findings]

    def generate_summary(self, all_findings: list[dict], app_info: dict) -> str:
        """Generate a summary using local analysis."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        categories = {}

        for f in all_findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            cat = f.get("category", "Unknown")
            categories.setdefault(cat, []).append(f)

        # Calculate risk score
        risk_score = sum(
            count * SEVERITY_WEIGHT.get(sev, 0)
            for sev, count in severity_counts.items()
        )

        if risk_score >= 20 or severity_counts["critical"] > 0:
            risk_level = "CRITICAL"
        elif risk_score >= 10 or severity_counts["high"] >= 3:
            risk_level = "HIGH"
        elif risk_score >= 5:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"

        summary = f"""# Security Assessment Summary

## Overall Risk: {risk_level} (Score: {risk_score})

**Application:** {app_info.get('package_name', 'Unknown')}
**File:** {app_info.get('file_name', 'Unknown')}
**Analysis Engine:** Local Heuristic (No API Key)

## Finding Distribution
| Severity | Count |
|----------|-------|
| Critical | {severity_counts['critical']} |
| High     | {severity_counts['high']} |
| Medium   | {severity_counts['medium']} |
| Low      | {severity_counts['low']} |
| **Total**| **{len(all_findings)}** |

## Category Breakdown
"""
        all_categories = [
            "MASVS-STORAGE", "MASVS-CRYPTO", "MASVS-AUTH",
            "MASVS-NETWORK", "MASVS-PLATFORM", "MASVS-CODE", "MASVS-RESILIENCE",
        ]

        for cat in all_categories:
            cat_findings = categories.get(cat, [])
            status = "PASS" if not cat_findings else "FAIL"
            if cat_findings:
                max_sev = max(cat_findings, key=lambda f: SEVERITY_WEIGHT.get(f.get("severity", "info"), 0))
                status = f"FAIL ({max_sev.get('severity', '').upper()})"
            summary += f"- **{cat}**: {status} ({len(cat_findings)} findings)\n"

        summary += "\n## Priority Remediations\n"
        critical_high = [
            f for f in all_findings if f.get("severity") in ("critical", "high")
        ]
        for f in critical_high[:10]:
            summary += f"1. [{f.get('severity', '').upper()}] {f.get('name', 'N/A')} - {f.get('remediation', 'N/A')}\n"

        summary += "\n---\n*Note: This analysis was performed using local heuristic patterns. "
        summary += "For deeper AI-powered analysis, use --engine claude or --engine openai with an API key, "
        summary += "or use --engine claude-app to generate prompts for the Claude consumer app.*\n"

        return summary

    def _calculate_confidence(self, finding: dict) -> float:
        """Calculate confidence score based on finding characteristics."""
        base = 0.6
        evidence = finding.get("evidence", "")
        matched = finding.get("matched_text", "")

        # Longer match = more specific = higher confidence
        if len(matched) > 30:
            base += 0.1
        if len(evidence) > 100:
            base += 0.05

        # Certain rule types are very reliable
        reliable_rules = {
            "MASTG-TEST-0010", "MASTG-TEST-0012", "MASTG-TEST-0030",
            "MASTG-TEST-0041", "MASTG-TEST-0043", "MASTG-TEST-0050",
        }
        if finding.get("rule_id") in reliable_rules:
            base += 0.15

        return min(base, 0.95)

    def _generate_explanation(self, finding: dict, is_fp: bool) -> str:
        """Generate a human-readable explanation."""
        if is_fp:
            return (
                f"This finding ({finding.get('name', '')}) appears to be a false positive. "
                f"The code context suggests this is handled securely or is in a debug-only code path."
            )

        return (
            f"{finding.get('description', '')} "
            f"The pattern '{finding.get('matched_text', '')[:50]}' was detected in "
            f"{finding.get('file_path', 'unknown file')} at line {finding.get('line_number', 0)}. "
            f"Context: {finding.get('context', '')}"
        )

    def _generate_remediation(self, finding: dict) -> str:
        """Generate remediation details."""
        base = finding.get("remediation", "")
        rule_id = finding.get("rule_id", "")
        cwe_ids = CWE_MAP.get(rule_id, [])

        if cwe_ids:
            base += f"\n\nRelated CWEs: {', '.join(cwe_ids)}"
        base += f"\nOWASP MASTG Reference: https://mas.owasp.org/MASTG/"

        return base
