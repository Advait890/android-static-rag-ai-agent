"""Cryptography security scanner based on MASTG MASVS-CRYPTO."""

import re
import logging
from .base_scanner import BaseScanner, Finding, ScanResult

logger = logging.getLogger(__name__)


class CryptoScanner(BaseScanner):
    """Scans for cryptographic weaknesses per MASTG."""

    def __init__(self, rules: list[dict]):
        super().__init__(rules, "MASVS-CRYPTO")
        self.result = ScanResult(scanner_name="Cryptography Scanner")

    def scan(self, files: list[dict]) -> ScanResult:
        """Scan files for cryptographic issues."""
        code_files = [f for f in files if f["name"].endswith((".java", ".kt", ".smali"))]

        for file_info in code_files:
            self.result.files_scanned += 1
            content = file_info["content"]
            path = file_info["path"]

            # Rule-based scanning
            findings = self.scan_content(content, path, "code")
            self.result.findings.extend(findings)

            # Additional crypto-specific checks
            self._check_hardcoded_keys(content, path)
            self._check_weak_iv(content, path)
            self._check_insecure_key_size(content, path)

        self.deduplicate_findings()
        logger.info("Crypto scan complete: %d findings", len(self.result.findings))
        return self.result

    def _check_hardcoded_keys(self, content: str, path: str) -> None:
        """Detect hardcoded cryptographic keys and secrets."""
        patterns = [
            (r'(?:password|passwd|pwd|secret|key|token|api_?key)\s*=\s*"[^"]{8,}"',
             "Potential hardcoded secret"),
            (r'(?:-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----)',
             "Embedded private key"),
            (r'(?:AIza[0-9A-Za-z\\-_]{35})',
             "Potential Google API key"),
            (r'(?:AKIA[0-9A-Z]{16})',
             "Potential AWS access key"),
        ]

        lines = content.splitlines()
        for i, line in enumerate(lines, 1):
            for pattern, desc in patterns:
                if re.search(pattern, line, re.IGNORECASE):
                    self.result.findings.append(Finding(
                        rule_id="MASTG-TEST-0012",
                        category="MASVS-CRYPTO",
                        name="Hardcoded Secret Detected",
                        severity="critical",
                        description=desc,
                        file_path=path,
                        line_number=i,
                        matched_text=line.strip()[:100],
                        context="Hardcoded secrets can be extracted from the APK",
                        remediation="Use Android Keystore or encrypted config. Never hardcode secrets.",
                        evidence=line.strip()[:200],
                    ))

    def _check_weak_iv(self, content: str, path: str) -> None:
        """Check for static or weak initialization vectors."""
        lines = content.splitlines()
        iv_pattern = re.compile(r'IvParameterSpec\s*\(\s*(?:"[^"]*"|new\s+byte\s*\[\s*\]\s*\{.*?\})', re.DOTALL)

        for i, line in enumerate(lines, 1):
            if iv_pattern.search(line):
                if '"' in line or "{0" in line or "0x00" in line.lower():
                    self.result.findings.append(Finding(
                        rule_id="MASTG-CRYPTO-001",
                        category="MASVS-CRYPTO",
                        name="Static/Weak Initialization Vector",
                        severity="high",
                        description="A static or weak IV makes encryption predictable.",
                        file_path=path,
                        line_number=i,
                        matched_text=line.strip()[:100],
                        context="IV must be random and unique per encryption operation",
                        remediation="Generate a random IV with SecureRandom for each encryption.",
                        evidence=line.strip()[:200],
                    ))

    def _check_insecure_key_size(self, content: str, path: str) -> None:
        """Check for insecure key sizes."""
        lines = content.splitlines()
        keygen_pattern = re.compile(r'KeyGenerator\.getInstance|KeyPairGenerator\.getInstance')
        keysize_pattern = re.compile(r'init\s*\(\s*(\d+)')

        for i, line in enumerate(lines, 1):
            if keygen_pattern.search(line):
                for j in range(i - 1, min(i + 5, len(lines))):
                    match = keysize_pattern.search(lines[j])
                    if match:
                        size = int(match.group(1))
                        if size < 128:
                            self.result.findings.append(Finding(
                                rule_id="MASTG-CRYPTO-002",
                                category="MASVS-CRYPTO",
                                name=f"Weak Key Size ({size} bits)",
                                severity="high",
                                description=f"Key size of {size} bits is too small for modern security.",
                                file_path=path,
                                line_number=j + 1,
                                matched_text=lines[j].strip()[:100],
                                context="Use at least 128 bits for symmetric and 2048 for asymmetric",
                                remediation="Use AES-256 or RSA-2048 minimum.",
                                evidence=lines[j].strip()[:200],
                            ))
