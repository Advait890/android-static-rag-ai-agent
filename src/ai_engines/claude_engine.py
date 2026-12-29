"""Claude API engine for AI-powered analysis."""

import json
import logging
import os
from typing import Optional

from .base_engine import BaseAIEngine, AIAnalysisResult

logger = logging.getLogger(__name__)


class ClaudeEngine(BaseAIEngine):
    """AI analysis engine using Claude API (requires API key)."""

    def __init__(self, api_key: Optional[str] = None, model: str = "claude-sonnet-4-20250514"):
        super().__init__("Claude API")
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.model = model
        self.max_tokens = 4096
        self.client = None

        if self.api_key:
            try:
                import anthropic
                self.client = anthropic.Anthropic(api_key=self.api_key)
                self.is_available = True
                logger.info("Claude API engine initialized (model: %s)", self.model)
            except ImportError:
                logger.warning("anthropic package not installed. Run: pip install anthropic")
            except Exception as e:
                logger.error("Failed to initialize Claude client: %s", e)
        else:
            logger.info("Claude API key not provided. Claude engine unavailable.")

    def analyze_finding(self, finding: dict, context: str = "") -> AIAnalysisResult:
        """Analyze a single finding using Claude."""
        if not self.is_available:
            return self._empty_result(finding)

        prompt = self._build_finding_prompt(finding, context)

        try:
            message = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=0.1,
                messages=[{"role": "user", "content": prompt}],
            )

            response_text = message.content[0].text
            return self._parse_response(finding, response_text)

        except Exception as e:
            logger.error("Claude API error analyzing %s: %s", finding.get("rule_id"), e)
            return self._empty_result(finding)

    def analyze_batch(self, findings: list[dict], app_context: str = "") -> list[AIAnalysisResult]:
        """Analyze a batch of findings using Claude."""
        if not self.is_available:
            return [self._empty_result(f) for f in findings]

        results = []
        # Group findings to reduce API calls
        batch_size = 5
        for i in range(0, len(findings), batch_size):
            batch = findings[i:i + batch_size]
            batch_prompt = self._build_batch_prompt(batch, app_context)

            try:
                message = self.client.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens * 2,
                    temperature=0.1,
                    messages=[{"role": "user", "content": batch_prompt}],
                )

                response_text = message.content[0].text
                batch_results = self._parse_batch_response(batch, response_text)
                results.extend(batch_results)

            except Exception as e:
                logger.error("Claude API batch error: %s", e)
                results.extend([self._empty_result(f) for f in batch])

        return results

    def generate_summary(self, all_findings: list[dict], app_info: dict) -> str:
        """Generate an executive summary using Claude."""
        if not self.is_available:
            return ""

        findings_summary = self._summarize_findings(all_findings)
        prompt = self._build_summary_prompt(findings_summary, app_info)

        try:
            message = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=0.2,
                messages=[{"role": "user", "content": prompt}],
            )
            return message.content[0].text
        except Exception as e:
            logger.error("Claude API summary error: %s", e)
            return ""

    def _build_batch_prompt(self, findings: list[dict], context: str) -> str:
        """Build a prompt for batch analysis."""
        findings_text = ""
        for i, f in enumerate(findings, 1):
            findings_text += f"""
### Finding {i}
- Rule: {f.get('rule_id', 'N/A')}
- Name: {f.get('name', 'N/A')}
- Severity: {f.get('severity', 'N/A')}
- File: {f.get('file_path', 'N/A')}:{f.get('line_number', 0)}
- Match: {f.get('matched_text', 'N/A')}
- Evidence: {f.get('evidence', 'N/A')[:200]}
"""

        return f"""You are a mobile security expert performing OWASP MASTG static analysis.

Analyze these {len(findings)} findings from an Android app and determine true/false positives.

{findings_text}

{f"App context: {context}" if context else ""}

Return a JSON array with one object per finding:
[
  {{
    "finding_index": 1,
    "severity_assessment": "critical|high|medium|low|info|false_positive",
    "is_false_positive": false,
    "confidence": 0.85,
    "explanation": "...",
    "remediation_detail": "...",
    "cwe_ids": ["CWE-XXX"],
    "owasp_refs": ["MASTG-TEST-XXXX"]
  }}
]"""

    def _parse_response(self, finding: dict, response: str) -> AIAnalysisResult:
        """Parse Claude's response into an AIAnalysisResult."""
        try:
            json_start = response.find("{")
            json_end = response.rfind("}") + 1
            if json_start >= 0 and json_end > json_start:
                data = json.loads(response[json_start:json_end])
                return AIAnalysisResult(
                    finding_id=finding.get("rule_id", ""),
                    severity_assessment=data.get("severity_assessment", finding.get("severity", "")),
                    is_false_positive=data.get("is_false_positive", False),
                    confidence=data.get("confidence", 0.5),
                    explanation=data.get("explanation", ""),
                    remediation_detail=data.get("remediation_detail", ""),
                    cwe_ids=data.get("cwe_ids", []),
                    owasp_refs=data.get("owasp_refs", []),
                    engine_name=self.name,
                )
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning("Failed to parse Claude response: %s", e)

        return self._empty_result(finding)

    def _parse_batch_response(self, findings: list[dict], response: str) -> list[AIAnalysisResult]:
        """Parse batch response."""
        try:
            json_start = response.find("[")
            json_end = response.rfind("]") + 1
            if json_start >= 0 and json_end > json_start:
                data_list = json.loads(response[json_start:json_end])
                results = []
                for i, finding in enumerate(findings):
                    if i < len(data_list):
                        data = data_list[i]
                        results.append(AIAnalysisResult(
                            finding_id=finding.get("rule_id", ""),
                            severity_assessment=data.get("severity_assessment", finding.get("severity", "")),
                            is_false_positive=data.get("is_false_positive", False),
                            confidence=data.get("confidence", 0.5),
                            explanation=data.get("explanation", ""),
                            remediation_detail=data.get("remediation_detail", ""),
                            cwe_ids=data.get("cwe_ids", []),
                            owasp_refs=data.get("owasp_refs", []),
                            engine_name=self.name,
                        ))
                    else:
                        results.append(self._empty_result(finding))
                return results
        except (json.JSONDecodeError, KeyError) as e:
            logger.warning("Failed to parse Claude batch response: %s", e)

        return [self._empty_result(f) for f in findings]

    def _summarize_findings(self, findings: list[dict]) -> str:
        """Create a text summary of findings for the prompt."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        category_findings = {}

        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1
            cat = f.get("category", "Unknown")
            category_findings.setdefault(cat, []).append(f)

        summary = f"Total: {len(findings)} findings\n"
        summary += f"Critical: {severity_counts['critical']}, High: {severity_counts['high']}, "
        summary += f"Medium: {severity_counts['medium']}, Low: {severity_counts['low']}\n\n"

        for cat, cat_findings in category_findings.items():
            summary += f"### {cat} ({len(cat_findings)} findings)\n"
            for f in cat_findings[:5]:
                summary += f"- [{f.get('severity', '?').upper()}] {f.get('name', '?')} in {f.get('file_path', '?')}\n"
            if len(cat_findings) > 5:
                summary += f"  ... and {len(cat_findings) - 5} more\n"
            summary += "\n"

        return summary

    def _empty_result(self, finding: dict) -> AIAnalysisResult:
        """Return an empty result when analysis is unavailable."""
        return AIAnalysisResult(
            finding_id=finding.get("rule_id", ""),
            severity_assessment=finding.get("severity", ""),
            is_false_positive=False,
            confidence=0.0,
            explanation="AI analysis unavailable",
            remediation_detail=finding.get("remediation", ""),
            cwe_ids=[],
            owasp_refs=[],
            engine_name=self.name,
        )
