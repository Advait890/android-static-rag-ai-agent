"""Data storage security scanner based on MASTG MASVS-STORAGE."""

import re
import logging
from .base_scanner import BaseScanner, Finding, ScanResult

logger = logging.getLogger(__name__)


class StorageScanner(BaseScanner):
    """Scans for data storage security issues per MASTG."""

    def __init__(self, rules: list[dict]):
        super().__init__(rules, "MASVS-STORAGE")
        self.result = ScanResult(scanner_name="Data Storage Scanner")

    def scan(self, files: list[dict]) -> ScanResult:
        """Scan files for data storage issues."""
        code_files = [f for f in files if f["name"].endswith((".java", ".kt", ".smali"))]
        xml_files = [f for f in files if f["name"].endswith(".xml")]

        for file_info in code_files:
            self.result.files_scanned += 1
            content = file_info["content"]
            path = file_info["path"]

            findings = self.scan_content(content, path, "code")
            self.result.findings.extend(findings)

            self._check_logging(content, path)
            self._check_clipboard(content, path)
            self._check_external_storage(content, path)
            self._check_unencrypted_db(content, path)

        for file_info in xml_files:
            self.result.files_scanned += 1
            findings = self.scan_content(file_info["content"], file_info["path"], "xml")
            self.result.findings.extend(findings)

        self.deduplicate_findings()
        logger.info("Storage scan complete: %d findings", len(self.result.findings))
        return self.result

    def _check_logging(self, content: str, path: str) -> None:
        """Check for sensitive data in log statements."""
        lines = content.splitlines()
        log_pattern = re.compile(r'Log\.(v|d|i|w|e)\s*\(')
        sensitive_patterns = [
            re.compile(r'(?i)(password|passwd|token|secret|api.?key|credit.?card|ssn|pin\b)'),
        ]

        for i, line in enumerate(lines, 1):
            if log_pattern.search(line):
                for sens_pattern in sensitive_patterns:
                    if sens_pattern.search(line):
                        self.result.findings.append(Finding(
                            rule_id="MASTG-TEST-0002",
                            category="MASVS-STORAGE",
                            name="Sensitive Data in Logs",
                            severity="high",
                            description="Log statement may contain sensitive data.",
                            file_path=path,
                            line_number=i,
                            matched_text=line.strip()[:100],
                            context="Log output is accessible via logcat",
                            remediation="Remove sensitive data from log statements. Use ProGuard to strip logs.",
                            evidence=line.strip()[:200],
                        ))
                        break

    def _check_clipboard(self, content: str, path: str) -> None:
        """Check for clipboard usage with sensitive data."""
        lines = content.splitlines()
        clip_pattern = re.compile(r'ClipboardManager|setPrimaryClip|ClipData')

        for i, line in enumerate(lines, 1):
            if clip_pattern.search(line):
                self.result.findings.append(Finding(
                    rule_id="MASTG-STORAGE-001",
                    category="MASVS-STORAGE",
                    name="Clipboard Data Exposure",
                    severity="medium",
                    description="Clipboard usage detected - data may be accessible to other apps.",
                    file_path=path,
                    line_number=i,
                    matched_text=line.strip()[:100],
                    context="Clipboard content is accessible to other apps on older Android",
                    remediation="Avoid copying sensitive data. Use ClipDescription.EXTRA flags on API 33+.",
                    evidence=line.strip()[:200],
                ))

    def _check_external_storage(self, content: str, path: str) -> None:
        """Check for external storage usage."""
        lines = content.splitlines()
        ext_pattern = re.compile(
            r'getExternalStorage|getExternalFilesDir|EXTERNAL_STORAGE|'
            r'Environment\.getExternalStorageDirectory'
        )

        for i, line in enumerate(lines, 1):
            if ext_pattern.search(line):
                self.result.findings.append(Finding(
                    rule_id="MASTG-TEST-0001",
                    category="MASVS-STORAGE",
                    name="External Storage Usage",
                    severity="high",
                    description="Data written to external storage is accessible to other apps.",
                    file_path=path,
                    line_number=i,
                    matched_text=line.strip()[:100],
                    context="External storage is world-readable on older Android",
                    remediation="Use internal storage or EncryptedFile for sensitive data.",
                    evidence=line.strip()[:200],
                ))

    def _check_unencrypted_db(self, content: str, path: str) -> None:
        """Check for unencrypted database usage."""
        lines = content.splitlines()
        db_pattern = re.compile(r'SQLiteDatabase|openOrCreateDatabase|Room\.databaseBuilder')

        has_sqlcipher = "SQLCipher" in content or "net.sqlcipher" in content
        has_encrypted = "EncryptedSharedPreferences" in content

        for i, line in enumerate(lines, 1):
            if db_pattern.search(line) and not has_sqlcipher:
                self.result.findings.append(Finding(
                    rule_id="MASTG-STORAGE-002",
                    category="MASVS-STORAGE",
                    name="Potentially Unencrypted Database",
                    severity="medium",
                    description="Database usage detected without evidence of encryption (SQLCipher not found).",
                    file_path=path,
                    line_number=i,
                    matched_text=line.strip()[:100],
                    context="Unencrypted databases can be read if device is compromised",
                    remediation="Use SQLCipher or Room with encryption for sensitive data.",
                    evidence=line.strip()[:200],
                ))
