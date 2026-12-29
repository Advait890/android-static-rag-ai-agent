"""Base AI engine interface."""

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass
class AIAnalysisResult:
    """Result from AI analysis of a finding."""
    finding_id: str
    severity_assessment: str
    is_false_positive: bool
    confidence: float
    explanation: str
    remediation_detail: str
    cwe_ids: list[str]
    owasp_refs: list[str]
    engine_name: str


class BaseAIEngine(ABC):
    """Abstract base class for AI analysis engines."""

    def __init__(self, name: str):
        self.name = name
        self.is_available = False

    @abstractmethod
    def analyze_finding(self, finding: dict, context: str = "") -> AIAnalysisResult:
        """Analyze a single finding with AI."""
        pass

    @abstractmethod
    def analyze_batch(self, findings: list[dict], app_context: str = "") -> list[AIAnalysisResult]:
        """Analyze a batch of findings."""
        pass

    @abstractmethod
    def generate_summary(self, all_findings: list[dict], app_info: dict) -> str:
        """Generate an executive summary of all findings."""
        pass

    def _build_finding_prompt(self, finding: dict, context: str = "") -> str:
        """Build the analysis prompt for a finding."""
        return f"""You are a mobile application security expert performing static analysis based on OWASP MASTG.

Analyze the following security finding from an Android application:

**Rule ID:** {finding.get('rule_id', 'N/A')}
**Category:** {finding.get('category', 'N/A')}
**Finding:** {finding.get('name', 'N/A')}
**Severity (initial):** {finding.get('severity', 'N/A')}
**Description:** {finding.get('description', 'N/A')}
**File:** {finding.get('file_path', 'N/A')}
**Line:** {finding.get('line_number', 'N/A')}
**Matched Pattern:** {finding.get('matched_text', 'N/A')}
**Context:** {finding.get('context', 'N/A')}

**Code Evidence:**
```
{finding.get('evidence', 'N/A')}
```

{f"**Additional Context:** {context}" if context else ""}

Provide your analysis in the following JSON format:
{{
    "severity_assessment": "critical|high|medium|low|info|false_positive",
    "is_false_positive": true/false,
    "confidence": 0.0-1.0,
    "explanation": "Detailed explanation of the finding and its security impact",
    "remediation_detail": "Specific remediation steps with code examples if applicable",
    "cwe_ids": ["CWE-XXX"],
    "owasp_refs": ["MASTG-TEST-XXXX"]
}}"""

    def _build_summary_prompt(self, findings_summary: str, app_info: dict) -> str:
        """Build the executive summary prompt."""
        return f"""You are a mobile application security expert. Generate an executive summary of a static security analysis.

**Application Information:**
- Package: {app_info.get('package_name', 'Unknown')}
- File: {app_info.get('file_name', 'Unknown')}
- Min SDK: {app_info.get('min_sdk', 'Unknown')}
- Target SDK: {app_info.get('target_sdk', 'Unknown')}

**Findings Summary:**
{findings_summary}

Generate a professional security assessment report summary including:
1. Overall risk rating (Critical/High/Medium/Low)
2. Key findings and their business impact
3. Priority remediation recommendations
4. OWASP MASTG compliance status per category
5. Positive security controls observed

Format as markdown."""
