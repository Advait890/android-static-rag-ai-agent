"""Source code security scanner for MASTG checks."""

import logging
from .base_scanner import BaseScanner, ScanResult

logger = logging.getLogger(__name__)


class CodeScanner(BaseScanner):
    """Scans decompiled source code for security issues."""

    def __init__(self, rules: list[dict]):
        super().__init__(rules, "MASVS-CODE")
        self.all_rules = rules
        self.result = ScanResult(scanner_name="Code Quality Scanner")

    def scan(self, files: list[dict]) -> ScanResult:
        """Scan source code files for security issues."""
        code_files = [f for f in files if f["name"].endswith((".java", ".kt", ".smali"))]

        for rule in self.all_rules:
            for pattern in rule.get("patterns", []):
                if pattern.get("type") != "code":
                    continue
                for file_info in code_files:
                    findings = self.scan_content(
                        file_info["content"],
                        file_info["path"],
                        "code",
                    )
                    self.result.findings.extend(findings)
                    self.result.files_scanned += 1

        self.deduplicate_findings()
        logger.info("Code scan complete: %d findings in %d files",
                     len(self.result.findings), self.result.files_scanned)
        return self.result
