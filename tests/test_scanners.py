"""Tests for MASTG scanners."""

import unittest
from src.scanners.base_scanner import BaseScanner, Finding
from src.scanners.crypto_scanner import CryptoScanner
from src.scanners.network_scanner import NetworkScanner
from src.scanners.storage_scanner import StorageScanner
from src.scanners.manifest_scanner import ManifestScanner
from src.utils.file_utils import load_yaml


def get_test_rules():
    """Load rules for testing."""
    try:
        data = load_yaml("config/mastg_rules.yaml")
        return data.get("rules", [])
    except Exception:
        return []


class TestCryptoScanner(unittest.TestCase):
    """Test cryptography scanner."""

    def setUp(self):
        self.rules = get_test_rules()
        self.scanner = CryptoScanner(self.rules)

    def test_detect_weak_cipher(self):
        code = 'Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");'
        files = [{"name": "Test.java", "path": "Test.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        weak_findings = [f for f in result.findings if "weak" in f.name.lower() or "DES" in f.matched_text]
        self.assertTrue(len(result.findings) > 0)

    def test_detect_ecb_mode(self):
        code = 'Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");'
        files = [{"name": "Test.java", "path": "Test.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(any("ECB" in f.matched_text for f in result.findings))

    def test_detect_hardcoded_key(self):
        code = 'private static final String SECRET_KEY = "MyHardcodedSecretKey12345";'
        files = [{"name": "Config.java", "path": "Config.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(len(result.findings) > 0)

    def test_no_false_positive_on_safe_crypto(self):
        code = 'Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");'
        files = [{"name": "Safe.java", "path": "Safe.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        # GCM mode should not trigger weak cipher warnings
        ecb_findings = [f for f in result.findings if "ECB" in f.context]
        self.assertEqual(len(ecb_findings), 0)


class TestNetworkScanner(unittest.TestCase):
    """Test network security scanner."""

    def setUp(self):
        self.rules = get_test_rules()
        self.scanner = NetworkScanner(self.rules)

    def test_detect_http_url(self):
        code = 'String url = "http://api.example.com/data";'
        files = [{"name": "Api.java", "path": "Api.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(any("HTTP" in f.name or "http://" in f.matched_text for f in result.findings))

    def test_ignore_localhost(self):
        code = 'String url = "http://localhost:8080/api";'
        files = [{"name": "Dev.java", "path": "Dev.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        http_findings = [f for f in result.findings if "Hardcoded HTTP URL" in f.name]
        self.assertEqual(len(http_findings), 0)

    def test_detect_trust_all(self):
        code = 'SSLContext.getInstance("TLS").init(null, new TrustAllCerts(), null);'
        files = [{"name": "Net.java", "path": "Net.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(len(result.findings) > 0)


class TestManifestScanner(unittest.TestCase):
    """Test manifest scanner."""

    def setUp(self):
        self.rules = get_test_rules()
        self.scanner = ManifestScanner(self.rules)

    def test_detect_debuggable(self):
        manifest = '<application android:debuggable="true" android:label="Test">'
        result = self.scanner.scan_manifest(manifest)
        self.assertTrue(any("debuggable" in f.name.lower() or "Debuggable" in f.name for f in result.findings))

    def test_detect_cleartext_traffic(self):
        manifest = '<application android:usesCleartextTraffic="true">'
        result = self.scanner.scan_manifest(manifest)
        self.assertTrue(any("cleartext" in f.name.lower() for f in result.findings))

    def test_detect_dangerous_permission(self):
        manifest = '<uses-permission android:name="android.permission.READ_SMS" />'
        result = self.scanner.scan_manifest(manifest)
        self.assertTrue(any("SMS" in f.name or "Permission" in f.name for f in result.findings))


class TestStorageScanner(unittest.TestCase):
    """Test storage scanner."""

    def setUp(self):
        self.rules = get_test_rules()
        self.scanner = StorageScanner(self.rules)

    def test_detect_external_storage(self):
        code = 'File dir = Environment.getExternalStorageDirectory();'
        files = [{"name": "Store.java", "path": "Store.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(any("External" in f.name or "external" in f.matched_text.lower() for f in result.findings))

    def test_detect_sensitive_log(self):
        code = 'Log.d("Auth", "password=" + userPassword);'
        files = [{"name": "Auth.java", "path": "Auth.java", "content": code, "size": len(code)}]
        result = self.scanner.scan(files)
        self.assertTrue(any("Log" in f.name or "log" in f.name.lower() for f in result.findings))


if __name__ == "__main__":
    unittest.main()
