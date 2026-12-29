"""APK extraction and decompilation utilities."""

import os
import shutil
import subprocess
import zipfile
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


class APKExtractor:
    """Handles APK extraction and decompilation."""

    def __init__(self, apk_path: str, output_dir: str):
        self.apk_path = Path(apk_path)
        self.output_dir = Path(output_dir)
        self.extracted_dir = self.output_dir / "extracted"
        self.decompiled_dir = self.output_dir / "decompiled"

        if not self.apk_path.exists():
            raise FileNotFoundError(f"APK not found: {self.apk_path}")

    def extract_zip(self) -> Path:
        """Extract APK as a ZIP archive."""
        self.extracted_dir.mkdir(parents=True, exist_ok=True)
        logger.info("Extracting APK as ZIP: %s", self.apk_path)

        with zipfile.ZipFile(self.apk_path, "r") as zf:
            zf.extractall(self.extracted_dir)

        logger.info("Extracted to: %s", self.extracted_dir)
        return self.extracted_dir

    def decompile_apktool(self) -> Optional[Path]:
        """Decompile APK using apktool."""
        apktool_dir = self.decompiled_dir / "apktool"
        apktool_dir.mkdir(parents=True, exist_ok=True)

        if not shutil.which("apktool"):
            logger.warning("apktool not found in PATH. Skipping apktool decompilation.")
            return None

        try:
            cmd = ["apktool", "d", "-f", "-o", str(apktool_dir), str(self.apk_path)]
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=300
            )
            if result.returncode != 0:
                logger.error("apktool failed: %s", result.stderr)
                return None
            logger.info("apktool decompilation complete: %s", apktool_dir)
            return apktool_dir
        except subprocess.TimeoutExpired:
            logger.error("apktool timed out")
            return None
        except Exception as e:
            logger.error("apktool error: %s", e)
            return None

    def decompile_jadx(self) -> Optional[Path]:
        """Decompile APK using jadx."""
        jadx_dir = self.decompiled_dir / "jadx"
        jadx_dir.mkdir(parents=True, exist_ok=True)

        if not shutil.which("jadx"):
            logger.warning("jadx not found in PATH. Skipping jadx decompilation.")
            return None

        try:
            cmd = [
                "jadx", "-d", str(jadx_dir),
                "--no-res",
                str(self.apk_path),
            ]
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=600
            )
            if result.returncode != 0:
                logger.warning("jadx returned non-zero (may still have partial output): %s", result.stderr)
            logger.info("jadx decompilation complete: %s", jadx_dir)
            return jadx_dir
        except subprocess.TimeoutExpired:
            logger.error("jadx timed out")
            return None
        except Exception as e:
            logger.error("jadx error: %s", e)
            return None

    def get_manifest(self) -> Optional[str]:
        """Get AndroidManifest.xml content."""
        manifest_paths = [
            self.decompiled_dir / "apktool" / "AndroidManifest.xml",
            self.extracted_dir / "AndroidManifest.xml",
        ]
        for path in manifest_paths:
            if path.exists():
                return path.read_text(errors="replace")

        # Try to decode binary manifest with apktool
        binary_manifest = self.extracted_dir / "AndroidManifest.xml"
        if binary_manifest.exists() and shutil.which("apktool"):
            try:
                cmd = ["apktool", "d", "-f", "-s", "-o",
                       str(self.decompiled_dir / "manifest_only"), str(self.apk_path)]
                subprocess.run(cmd, capture_output=True, timeout=60)
                decoded = self.decompiled_dir / "manifest_only" / "AndroidManifest.xml"
                if decoded.exists():
                    return decoded.read_text(errors="replace")
            except Exception:
                pass

        logger.warning("Could not read AndroidManifest.xml")
        return None

    def get_apk_info(self) -> dict:
        """Get basic APK information."""
        info = {
            "file_name": self.apk_path.name,
            "file_size": self.apk_path.stat().st_size,
            "file_path": str(self.apk_path),
        }

        if shutil.which("aapt2"):
            try:
                result = subprocess.run(
                    ["aapt2", "dump", "badging", str(self.apk_path)],
                    capture_output=True, text=True, timeout=30,
                )
                if result.returncode == 0:
                    info["aapt_output"] = result.stdout
                    for line in result.stdout.splitlines():
                        if line.startswith("package:"):
                            parts = line.split("'")
                            if len(parts) >= 2:
                                info["package_name"] = parts[1]
                            if "versionCode=" in line:
                                for p in parts:
                                    if "versionCode" in p:
                                        pass
                        elif line.startswith("sdkVersion:"):
                            info["min_sdk"] = line.split("'")[1] if "'" in line else ""
                        elif line.startswith("targetSdkVersion:"):
                            info["target_sdk"] = line.split("'")[1] if "'" in line else ""
            except Exception:
                pass

        return info

    def collect_files(self, extensions: list[str], max_size: int = 10485760) -> list[dict]:
        """Collect files for analysis from decompiled output."""
        files = []
        search_dirs = [self.decompiled_dir, self.extracted_dir]

        for search_dir in search_dirs:
            if not search_dir.exists():
                continue
            for root, _, filenames in os.walk(search_dir):
                for filename in filenames:
                    filepath = Path(root) / filename
                    if filepath.suffix.lower() in extensions:
                        try:
                            if filepath.stat().st_size <= max_size:
                                content = filepath.read_text(errors="replace")
                                files.append({
                                    "path": str(filepath.relative_to(self.output_dir)),
                                    "name": filename,
                                    "content": content,
                                    "size": filepath.stat().st_size,
                                })
                        except Exception as e:
                            logger.debug("Could not read %s: %s", filepath, e)

        logger.info("Collected %d files for analysis", len(files))
        return files
