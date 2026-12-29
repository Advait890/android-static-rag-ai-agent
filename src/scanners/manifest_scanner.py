"""AndroidManifest.xml security scanner."""

import re
import logging
from typing import Optional
from .base_scanner import BaseScanner, Finding, ScanResult

logger = logging.getLogger(__name__)


class ManifestScanner(BaseScanner):
    """Scans AndroidManifest.xml for security issues per MASTG."""

    def __init__(self, rules: list[dict]):
        super().__init__(rules, "")
        self.rules = rules
        self.result = ScanResult(scanner_name="Manifest Scanner")

    def scan_manifest(self, manifest_content: str) -> ScanResult:
        """Perform comprehensive manifest analysis."""
        if not manifest_content:
            self.result.errors.append("No manifest content provided")
            return self.result

        self.result.files_scanned = 1

        # Rule-based scanning
        for rule in self.rules:
            for pattern in rule.get("patterns", []):
                if pattern.get("type") != "manifest":
                    continue
                findings = self.scan_content(manifest_content, "AndroidManifest.xml", "manifest")
                self.result.findings.extend(findings)

        # Additional manifest-specific checks
        self._check_exported_components(manifest_content)
        self._check_permissions(manifest_content)
        self._check_backup_settings(manifest_content)
        self._check_debug_settings(manifest_content)
        self._check_cleartext_traffic(manifest_content)
        self._check_min_sdk(manifest_content)

        self.deduplicate_findings()
        return self.result

    def _check_exported_components(self, content: str) -> None:
        """Check for improperly exported components."""
        component_types = ["activity", "service", "receiver", "provider"]
        lines = content.splitlines()

        for comp_type in component_types:
            pattern = re.compile(
                rf"<{comp_type}\b[^>]*android:exported\s*=\s*\"true\"[^>]*>",
                re.IGNORECASE,
            )
            perm_pattern = re.compile(r"android:permission\s*=", re.IGNORECASE)

            for i, line in enumerate(lines, 1):
                if pattern.search(line):
                    if not perm_pattern.search(line):
                        self.result.findings.append(Finding(
                            rule_id="MASTG-MANIFEST-001",
                            category="MASVS-PLATFORM",
                            name=f"Exported {comp_type} without permission",
                            severity="high",
                            description=f"An exported {comp_type} without android:permission is accessible to any app.",
                            file_path="AndroidManifest.xml",
                            line_number=i,
                            matched_text=line.strip(),
                            context=f"Exported {comp_type} may expose sensitive functionality",
                            remediation=f"Add android:permission to the {comp_type} or set exported='false'.",
                            evidence=line.strip(),
                        ))

    def _check_permissions(self, content: str) -> None:
        """Check for dangerous permissions."""
        dangerous_perms = {
            "READ_SMS": "high",
            "SEND_SMS": "high",
            "READ_CALL_LOG": "high",
            "READ_CONTACTS": "medium",
            "CAMERA": "medium",
            "RECORD_AUDIO": "medium",
            "ACCESS_FINE_LOCATION": "medium",
            "READ_EXTERNAL_STORAGE": "medium",
            "WRITE_EXTERNAL_STORAGE": "medium",
            "INSTALL_PACKAGES": "critical",
            "REQUEST_INSTALL_PACKAGES": "high",
            "SYSTEM_ALERT_WINDOW": "high",
            "WRITE_SETTINGS": "high",
            "READ_PHONE_STATE": "medium",
            "PROCESS_OUTGOING_CALLS": "high",
        }

        lines = content.splitlines()
        for i, line in enumerate(lines, 1):
            for perm, severity in dangerous_perms.items():
                if f"android.permission.{perm}" in line:
                    self.result.findings.append(Finding(
                        rule_id="MASTG-TEST-0040",
                        category="MASVS-PLATFORM",
                        name=f"Dangerous Permission: {perm}",
                        severity=severity,
                        description=f"App requests dangerous permission {perm}.",
                        file_path="AndroidManifest.xml",
                        line_number=i,
                        matched_text=f"android.permission.{perm}",
                        context="Verify this permission is necessary for app functionality",
                        remediation="Remove if not needed. Request at runtime with explanation.",
                        evidence=line.strip(),
                    ))

    def _check_backup_settings(self, content: str) -> None:
        """Check backup configuration."""
        if 'android:allowBackup="true"' in content or "android:allowBackup" not in content:
            line_num = 1
            for i, line in enumerate(content.splitlines(), 1):
                if "android:allowBackup" in line or "<application" in line:
                    line_num = i
                    break
            self.result.findings.append(Finding(
                rule_id="MASTG-TEST-0003",
                category="MASVS-STORAGE",
                name="App Backup Enabled",
                severity="high",
                description="App allows backups which may expose sensitive data.",
                file_path="AndroidManifest.xml",
                line_number=line_num,
                matched_text="allowBackup=true (or default)",
                context="Backups can be extracted via adb and may contain sensitive data",
                remediation="Set android:allowBackup='false' or define strict backup rules.",
                evidence="",
            ))

    def _check_debug_settings(self, content: str) -> None:
        """Check if app is debuggable."""
        if 'android:debuggable="true"' in content:
            for i, line in enumerate(content.splitlines(), 1):
                if 'android:debuggable="true"' in line:
                    self.result.findings.append(Finding(
                        rule_id="MASTG-TEST-0050",
                        category="MASVS-CODE",
                        name="Application is Debuggable",
                        severity="critical",
                        description="The app has debuggable flag set to true.",
                        file_path="AndroidManifest.xml",
                        line_number=i,
                        matched_text='android:debuggable="true"',
                        context="A debuggable app allows attackers to attach a debugger",
                        remediation="Set android:debuggable='false' in release builds.",
                        evidence=line.strip(),
                    ))
                    break

    def _check_cleartext_traffic(self, content: str) -> None:
        """Check cleartext traffic settings."""
        if 'android:usesCleartextTraffic="true"' in content:
            for i, line in enumerate(content.splitlines(), 1):
                if 'android:usesCleartextTraffic="true"' in line:
                    self.result.findings.append(Finding(
                        rule_id="MASTG-TEST-0032",
                        category="MASVS-NETWORK",
                        name="Cleartext Traffic Allowed",
                        severity="high",
                        description="App allows cleartext (HTTP) traffic.",
                        file_path="AndroidManifest.xml",
                        line_number=i,
                        matched_text='android:usesCleartextTraffic="true"',
                        context="Cleartext traffic can be intercepted by network attackers",
                        remediation="Set usesCleartextTraffic='false'. Use HTTPS for all connections.",
                        evidence=line.strip(),
                    ))
                    break

    def _check_min_sdk(self, content: str) -> None:
        """Check minimum SDK version."""
        match = re.search(r'android:minSdkVersion\s*=\s*"(\d+)"', content)
        if match:
            min_sdk = int(match.group(1))
            if min_sdk < 23:
                self.result.findings.append(Finding(
                    rule_id="MASTG-MANIFEST-002",
                    category="MASVS-PLATFORM",
                    name=f"Low Minimum SDK Version ({min_sdk})",
                    severity="medium",
                    description=f"App targets SDK {min_sdk}, which lacks modern security features.",
                    file_path="AndroidManifest.xml",
                    line_number=1,
                    matched_text=f"minSdkVersion={min_sdk}",
                    context="SDK < 23 lacks runtime permissions, file-based encryption",
                    remediation="Raise minSdkVersion to at least 23 (Android 6.0).",
                    evidence="",
                ))
