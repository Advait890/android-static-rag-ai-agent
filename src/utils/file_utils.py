"""File handling utilities."""

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Optional

import yaml


def load_yaml(path: str) -> dict:
    """Load a YAML file."""
    with open(path, "r") as f:
        return yaml.safe_load(f)


def load_json(path: str) -> dict:
    """Load a JSON file."""
    with open(path, "r") as f:
        return json.load(f)


def save_json(data: dict, path: str, indent: int = 2) -> None:
    """Save data as JSON."""
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=indent, default=str)


def sha256_file(path: str) -> str:
    """Calculate SHA-256 hash of a file."""
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def find_files(directory: str, extensions: list[str]) -> list[str]:
    """Find files with given extensions in a directory tree."""
    results = []
    for root, _, files in os.walk(directory):
        for f in files:
            if any(f.lower().endswith(ext) for ext in extensions):
                results.append(os.path.join(root, f))
    return results


def extract_strings_from_file(filepath: str) -> list[str]:
    """Extract printable strings from a file (like the `strings` command)."""
    try:
        with open(filepath, "rb") as f:
            data = f.read()
    except Exception:
        return []

    pattern = re.compile(rb"[\x20-\x7e]{4,}")
    return [s.decode("ascii") for s in pattern.findall(data)]


def safe_read(filepath: str, max_size: int = 10485760) -> Optional[str]:
    """Safely read a text file with size limit."""
    try:
        path = Path(filepath)
        if path.stat().st_size > max_size:
            return None
        return path.read_text(errors="replace")
    except Exception:
        return None


def get_project_root() -> Path:
    """Get the project root directory."""
    return Path(__file__).parent.parent.parent


def get_config_path() -> Path:
    """Get the config directory path."""
    return get_project_root() / "config"
