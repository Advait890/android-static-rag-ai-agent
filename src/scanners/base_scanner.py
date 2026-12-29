"""Base scanner class for MASTG checks."""

import re
import logging
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    """Represents a single security finding."""
    rule_id: str
    category: str
    name: str
    severity: str
    description: str
    file_path: str
    line_number: int
    matched_text: str
    context: str
    remediation: str
    evidence: str = ""
    ai_analysis: str = ""
    confidence: str = "high"


@dataclass
class ScanResult:
    """Aggregated scan results."""
    scanner_name: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "critical")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "high")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "medium")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "low")


class BaseScanner:
    """Base class for all security scanners."""

    def __init__(self, rules: list[dict], category: str):
        self.rules = [r for r in rules if r.get("category") == category]
        self.category = category
        self.result = ScanResult(scanner_name=category)

    def scan_content(self, content: str, file_path: str, pattern_type: str = "code") -> list[Finding]:
        """Scan content against loaded rules."""
        findings = []
        lines = content.splitlines()

        for rule in self.rules:
            for pattern in rule.get("patterns", []):
                if pattern.get("type") != pattern_type:
                    continue

                regex = pattern.get("regex", "")
                if not regex:
                    continue

                try:
                    compiled = re.compile(regex)
                except re.error as e:
                    logger.warning("Invalid regex in rule %s: %s", rule["id"], e)
                    continue

                for i, line in enumerate(lines, 1):
                    match = compiled.search(line)
                    if match:
                        start = max(0, i - 3)
                        end = min(len(lines), i + 2)
                        evidence_lines = lines[start:end]
                        evidence = "\n".join(
                            f"{'>>>' if j + start + 1 == i else '   '} {j + start + 1}: {l}"
                            for j, l in enumerate(evidence_lines)
                        )

                        finding = Finding(
                            rule_id=rule["id"],
                            category=rule["category"],
                            name=rule["name"],
                            severity=rule["severity"],
                            description=rule["description"],
                            file_path=file_path,
                            line_number=i,
                            matched_text=match.group(),
                            context=pattern.get("context", ""),
                            remediation=rule.get("remediation", ""),
                            evidence=evidence,
                        )
                        findings.append(finding)

        return findings

    def scan_files(self, files: list[dict], pattern_type: str = "code") -> ScanResult:
        """Scan a list of files."""
        for file_info in files:
            try:
                content = file_info.get("content", "")
                path = file_info.get("path", "")
                findings = self.scan_content(content, path, pattern_type)
                self.result.findings.extend(findings)
                self.result.files_scanned += 1
            except Exception as e:
                self.result.errors.append(f"Error scanning {file_info.get('path', '?')}: {e}")
                logger.error("Scan error: %s", e)

        return self.result

    def deduplicate_findings(self) -> None:
        """Remove duplicate findings (same rule, same file, same line)."""
        seen = set()
        unique = []
        for f in self.result.findings:
            key = (f.rule_id, f.file_path, f.line_number)
            if key not in seen:
                seen.add(key)
                unique.append(f)
        self.result.findings = unique
