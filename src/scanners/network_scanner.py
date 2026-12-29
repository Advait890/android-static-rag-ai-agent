"""Network communication security scanner based on MASTG MASVS-NETWORK."""

import re
import logging
from .base_scanner import BaseScanner, Finding, ScanResult

logger = logging.getLogger(__name__)


class NetworkScanner(BaseScanner):
    """Scans for network security issues per MASTG."""

    def __init__(self, rules: list[dict]):
        super().__init__(rules, "MASVS-NETWORK")
        self.result = ScanResult(scanner_name="Network Security Scanner")

    def scan(self, files: list[dict], manifest_content: str = "") -> ScanResult:
        """Scan files for network security issues."""
        code_files = [f for f in files if f["name"].endswith((".java", ".kt", ".smali"))]
        xml_files = [f for f in files if f["name"].endswith(".xml")]

        # Scan code files
        for file_info in code_files:
            self.result.files_scanned += 1
            content = file_info["content"]
            path = file_info["path"]

            findings = self.scan_content(content, path, "code")
            self.result.findings.extend(findings)

            self._check_http_urls(content, path)
            self._check_trust_manager(content, path)
            self._check_webview_ssl(content, path)

        # Scan XML files for network security config
        for file_info in xml_files:
            if "network_security_config" in file_info["name"]:
                self.result.files_scanned += 1
                self._check_network_security_config(file_info["content"], file_info["path"])

        # Check manifest
        if manifest_content:
            manifest_findings = self.scan_content(manifest_content, "AndroidManifest.xml", "manifest")
            self.result.findings.extend(manifest_findings)

        self.deduplicate_findings()
        logger.info("Network scan complete: %d findings", len(self.result.findings))
        return self.result

    def _check_http_urls(self, content: str, path: str) -> None:
        """Check for hardcoded HTTP (non-HTTPS) URLs."""
        lines = content.splitlines()
        http_pattern = re.compile(r'"http://(?!localhost|127\.0\.0\.1|10\.|192\.168\.|0\.0\.0\.0)[^"]*"')

        for i, line in enumerate(lines, 1):
            match = http_pattern.search(line)
            if match:
                self.result.findings.append(Finding(
                    rule_id="MASTG-TEST-0032",
                    category="MASVS-NETWORK",
                    name="Hardcoded HTTP URL",
                    severity="high",
                    description="Non-HTTPS URL detected in code.",
                    file_path=path,
                    line_number=i,
                    matched_text=match.group()[:100],
                    context="HTTP traffic can be intercepted and modified",
                    remediation="Use HTTPS for all network communications.",
                    evidence=line.strip()[:200],
                ))

    def _check_trust_manager(self, content: str, path: str) -> None:
        """Check for insecure TrustManager implementations."""
        lines = content.splitlines()
        full_text = "\n".join(lines)

        # Check for empty checkServerTrusted
        trust_pattern = re.compile(
            r'checkServerTrusted\s*\([^)]*\)\s*(?:throws[^{]*)?\{[^}]*\}',
            re.DOTALL,
        )
        for match in trust_pattern.finditer(full_text):
            body = match.group()
            if body.count("\n") <= 2 and "throw" not in body.lower():
                line_num = full_text[:match.start()].count("\n") + 1
                self.result.findings.append(Finding(
                    rule_id="MASTG-TEST-0030",
                    category="MASVS-NETWORK",
                    name="Insecure TrustManager Implementation",
                    severity="critical",
                    description="Empty or permissive checkServerTrusted bypasses certificate validation.",
                    file_path=path,
                    line_number=line_num,
                    matched_text="checkServerTrusted (empty body)",
                    context="Accepts any server certificate, enabling MITM attacks",
                    remediation="Use the default TrustManager. Implement certificate pinning.",
                    evidence=body.strip()[:200],
                ))

    def _check_webview_ssl(self, content: str, path: str) -> None:
        """Check for WebView SSL error handling."""
        lines = content.splitlines()
        for i, line in enumerate(lines, 1):
            if "onReceivedSslError" in line:
                # Look ahead for handler.proceed()
                for j in range(i, min(i + 10, len(lines))):
                    if "handler.proceed" in lines[j - 1]:
                        self.result.findings.append(Finding(
                            rule_id="MASTG-NETWORK-001",
                            category="MASVS-NETWORK",
                            name="WebView SSL Error Bypassed",
                            severity="critical",
                            description="WebView proceeds despite SSL errors, enabling MITM attacks.",
                            file_path=path,
                            line_number=j,
                            matched_text="handler.proceed()",
                            context="SSL errors should cancel the connection, not proceed",
                            remediation="Call handler.cancel() in onReceivedSslError.",
                            evidence=lines[j - 1].strip(),
                        ))
                        break

    def _check_network_security_config(self, content: str, path: str) -> None:
        """Analyze network_security_config.xml."""
        lines = content.splitlines()

        # Check for cleartext permitted
        if 'cleartextTrafficPermitted="true"' in content:
            for i, line in enumerate(lines, 1):
                if 'cleartextTrafficPermitted="true"' in line:
                    self.result.findings.append(Finding(
                        rule_id="MASTG-TEST-0032",
                        category="MASVS-NETWORK",
                        name="Cleartext Traffic Permitted in Network Config",
                        severity="high",
                        description="Network security config allows cleartext traffic.",
                        file_path=path,
                        line_number=i,
                        matched_text='cleartextTrafficPermitted="true"',
                        context="All HTTP traffic is allowed",
                        remediation="Set cleartextTrafficPermitted='false'.",
                        evidence=line.strip(),
                    ))

        # Check for trust-anchors with user certificates
        if "<certificates src=\"user\"" in content:
            for i, line in enumerate(lines, 1):
                if "<certificates src=\"user\"" in line:
                    self.result.findings.append(Finding(
                        rule_id="MASTG-NETWORK-002",
                        category="MASVS-NETWORK",
                        name="User Certificates Trusted",
                        severity="medium",
                        description="App trusts user-installed certificates in production.",
                        file_path=path,
                        line_number=i,
                        matched_text='<certificates src="user"',
                        context="User certificates enable proxy interception",
                        remediation="Only trust user certs in debug builds.",
                        evidence=line.strip(),
                    ))

        # Check for absent certificate pinning
        if "<pin-set" not in content and "<pin " not in content:
            self.result.findings.append(Finding(
                rule_id="MASTG-TEST-0031",
                category="MASVS-NETWORK",
                name="No Certificate Pinning in Network Config",
                severity="medium",
                description="Network security config does not define certificate pins.",
                file_path=path,
                line_number=1,
                matched_text="(absent)",
                context="Without pinning, compromised CAs can issue rogue certificates",
                remediation="Add <pin-set> with SHA-256 pins for your server certificates.",
                evidence="",
            ))
