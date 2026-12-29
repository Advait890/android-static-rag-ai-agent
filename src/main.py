"""VMM Mobile Recon - Main entry point.

AI-powered Android Static Security Testing based on OWASP MASTG.
"""

import argparse
import logging
import os
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path

from .utils.apk_utils import APKExtractor
from .utils.file_utils import load_yaml, get_config_path
from .scanners.manifest_scanner import ManifestScanner
from .scanners.code_scanner import CodeScanner
from .scanners.crypto_scanner import CryptoScanner
from .scanners.network_scanner import NetworkScanner
from .scanners.storage_scanner import StorageScanner
from .ai_engines.claude_engine import ClaudeEngine
from .ai_engines.openai_engine import OpenAIEngine
from .ai_engines.local_engine import LocalEngine
from .ai_engines.claude_app_engine import ClaudeAppEngine
from .reporters.json_reporter import JSONReporter
from .reporters.html_reporter import HTMLReporter

logger = logging.getLogger("vmm_mobile_recon")


def setup_logging(verbose: bool = False) -> None:
    """Configure logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )


def parse_args() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="vmm-mobile-recon",
        description="AI-powered Android Static Security Testing based on OWASP MASTG",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Local analysis (no API key needed)
  python -m src.main scan app.apk

  # Claude API analysis
  python -m src.main scan app.apk --engine claude --claude-key sk-ant-...

  # OpenAI API analysis
  python -m src.main scan app.apk --engine openai --openai-key sk-...

  # Claude App mode (generates prompts for claude.ai, no API key)
  python -m src.main scan app.apk --engine claude-app

  # All engines combined
  python -m src.main scan app.apk --engine all --claude-key sk-ant-... --openai-key sk-...

  # Scan with specific categories only
  python -m src.main scan app.apk --categories MASVS-CRYPTO,MASVS-NETWORK

Reference: https://mas.owasp.org/MASTG/
        """,
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Scan command
    scan_parser = subparsers.add_parser("scan", help="Scan an APK file")
    scan_parser.add_argument("apk", help="Path to APK file")
    scan_parser.add_argument(
        "--engine",
        choices=["local", "claude", "openai", "claude-app", "all"],
        default="local",
        help="AI analysis engine (default: local, no API key needed)",
    )
    scan_parser.add_argument("--claude-key", help="Anthropic API key (or set ANTHROPIC_API_KEY)")
    scan_parser.add_argument("--openai-key", help="OpenAI API key (or set OPENAI_API_KEY)")
    scan_parser.add_argument("--claude-model", default="claude-sonnet-4-20250514", help="Claude model to use")
    scan_parser.add_argument("--openai-model", default="gpt-4o", help="OpenAI model to use")
    scan_parser.add_argument(
        "--output", "-o",
        default="./reports",
        help="Output directory for reports (default: ./reports)",
    )
    scan_parser.add_argument(
        "--format",
        choices=["html", "json", "all"],
        default="all",
        help="Report format (default: all)",
    )
    scan_parser.add_argument(
        "--categories",
        help="Comma-separated MASVS categories to scan (default: all)",
    )
    scan_parser.add_argument(
        "--severity",
        choices=["critical", "high", "medium", "low", "info"],
        default="info",
        help="Minimum severity to report (default: info)",
    )
    scan_parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    scan_parser.add_argument("--no-decompile", action="store_true", help="Skip decompilation (use ZIP extraction only)")

    # Info command
    info_parser = subparsers.add_parser("info", help="Show APK information")
    info_parser.add_argument("apk", help="Path to APK file")

    # Rules command
    subparsers.add_parser("rules", help="List all MASTG rules")

    return parser.parse_args()


def load_rules(categories: list[str] | None = None) -> list[dict]:
    """Load MASTG rules from config."""
    config_path = get_config_path()
    rules_path = config_path / "mastg_rules.yaml"

    if not rules_path.exists():
        # Try relative to CWD
        rules_path = Path("config/mastg_rules.yaml")

    if not rules_path.exists():
        logger.error("Rules file not found. Expected at: %s", rules_path)
        sys.exit(1)

    rules_data = load_yaml(str(rules_path))
    rules = rules_data.get("rules", [])

    if categories:
        rules = [r for r in rules if r.get("category") in categories]

    logger.info("Loaded %d MASTG rules", len(rules))
    return rules


def get_ai_engine(engine_name: str, args: argparse.Namespace):
    """Initialize the requested AI engine."""
    if engine_name == "claude":
        return ClaudeEngine(
            api_key=args.claude_key,
            model=args.claude_model,
        )
    elif engine_name == "openai":
        return OpenAIEngine(
            api_key=args.openai_key,
            model=args.openai_model,
        )
    elif engine_name == "claude-app":
        return ClaudeAppEngine(output_dir=args.output)
    else:
        return LocalEngine()


def run_scan(args: argparse.Namespace) -> None:
    """Execute the full scan pipeline."""
    apk_path = args.apk
    if not os.path.isfile(apk_path):
        logger.error("APK file not found: %s", apk_path)
        sys.exit(1)

    # Parse categories filter
    categories = None
    if args.categories:
        categories = [c.strip() for c in args.categories.split(",")]

    # Load rules
    rules = load_rules(categories)

    # Setup output
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Create working directory
    work_dir = tempfile.mkdtemp(prefix="vmm_recon_")
    logger.info("Working directory: %s", work_dir)

    # Phase 1: Extract and decompile APK
    print("\n[1/5] Extracting and decompiling APK...")
    extractor = APKExtractor(apk_path, work_dir)
    extractor.extract_zip()

    if not args.no_decompile:
        apktool_dir = extractor.decompile_apktool()
        jadx_dir = extractor.decompile_jadx()
        if not apktool_dir and not jadx_dir:
            logger.warning("No decompiler available. Scanning ZIP contents only.")
    else:
        logger.info("Skipping decompilation (--no-decompile)")

    # Get app info
    app_info = extractor.get_apk_info()
    manifest_content = extractor.get_manifest()
    print(f"    Package: {app_info.get('package_name', 'Unknown')}")
    print(f"    Min SDK: {app_info.get('min_sdk', 'N/A')} | Target SDK: {app_info.get('target_sdk', 'N/A')}")

    # Collect files
    config_path = get_config_path()
    if config_path.exists():
        config = load_yaml(str(config_path / "config.yaml"))
        code_extensions = config.get("analysis", {}).get("code_extensions", [".java", ".kt", ".xml", ".smali"])
    else:
        code_extensions = [".java", ".kt", ".xml", ".json", ".properties", ".smali"]

    files = extractor.collect_files(code_extensions)
    print(f"    Files collected: {len(files)}")

    # Phase 2: Run scanners
    print("\n[2/5] Running OWASP MASTG scanners...")
    all_findings = []

    # Manifest scanner
    if manifest_content:
        print("    - Scanning AndroidManifest.xml...")
        manifest_scanner = ManifestScanner(rules)
        manifest_result = manifest_scanner.scan_manifest(manifest_content)
        all_findings.extend([asdict(f) for f in manifest_result.findings])
        print(f"      Found {len(manifest_result.findings)} issues")

    # Code scanner
    print("    - Scanning source code (MASVS-CODE)...")
    code_scanner = CodeScanner(rules)
    code_result = code_scanner.scan(files)
    all_findings.extend([asdict(f) for f in code_result.findings])
    print(f"      Found {len(code_result.findings)} issues")

    # Crypto scanner
    print("    - Scanning cryptography (MASVS-CRYPTO)...")
    crypto_scanner = CryptoScanner(rules)
    crypto_result = crypto_scanner.scan(files)
    all_findings.extend([asdict(f) for f in crypto_result.findings])
    print(f"      Found {len(crypto_result.findings)} issues")

    # Network scanner
    print("    - Scanning network security (MASVS-NETWORK)...")
    network_scanner = NetworkScanner(rules)
    network_result = network_scanner.scan(files, manifest_content or "")
    all_findings.extend([asdict(f) for f in network_result.findings])
    print(f"      Found {len(network_result.findings)} issues")

    # Storage scanner
    print("    - Scanning data storage (MASVS-STORAGE)...")
    storage_scanner = StorageScanner(rules)
    storage_result = storage_scanner.scan(files)
    all_findings.extend([asdict(f) for f in storage_result.findings])
    print(f"      Found {len(storage_result.findings)} issues")

    # Deduplicate
    seen = set()
    unique_findings = []
    for f in all_findings:
        key = (f["rule_id"], f["file_path"], f["line_number"])
        if key not in seen:
            seen.add(key)
            unique_findings.append(f)
    all_findings = unique_findings

    # Apply severity filter
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    min_sev = severity_order.get(args.severity, 4)
    all_findings = [f for f in all_findings if severity_order.get(f.get("severity", "info"), 4) <= min_sev]

    print(f"\n    Total unique findings: {len(all_findings)}")

    # Phase 3: AI Analysis
    print(f"\n[3/5] Running AI analysis (engine: {args.engine})...")
    ai_results = []
    ai_summary = ""

    engines_to_run = []
    if args.engine == "all":
        engines_to_run = ["local", "claude", "openai", "claude-app"]
    else:
        engines_to_run = [args.engine]

    for engine_name in engines_to_run:
        engine = get_ai_engine(engine_name, args)
        if engine.is_available:
            print(f"    - Running {engine.name}...")
            results = engine.analyze_batch(all_findings, str(app_info))
            ai_results = [asdict(r) if hasattr(r, "__dataclass_fields__") else r for r in results]
            ai_summary = engine.generate_summary(all_findings, app_info)
            print(f"      {engine.name}: Analysis complete")
        else:
            print(f"    - {engine.name}: Not available (missing API key or package)")

    # Phase 4: Generate reports
    print(f"\n[4/5] Generating reports...")
    report_paths = []

    if args.format in ("json", "all"):
        json_reporter = JSONReporter(args.output)
        json_path = json_reporter.generate(all_findings, app_info, ai_results, ai_summary)
        report_paths.append(json_path)
        print(f"    JSON report: {json_path}")

    if args.format in ("html", "all"):
        html_reporter = HTMLReporter(args.output)
        html_path = html_reporter.generate(all_findings, app_info, ai_results, ai_summary)
        report_paths.append(html_path)
        print(f"    HTML report: {html_path}")

    # Phase 5: Summary
    print(f"\n[5/5] Scan complete!")
    print("=" * 60)

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in all_findings:
        sev = f.get("severity", "info")
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

    print(f"  Package:  {app_info.get('package_name', 'Unknown')}")
    print(f"  Findings: {len(all_findings)} total")
    print(f"  Critical: {sev_counts['critical']} | High: {sev_counts['high']} | Medium: {sev_counts['medium']} | Low: {sev_counts['low']}")
    print(f"  Engine:   {args.engine}")
    print(f"  Reports:  {', '.join(report_paths)}")

    if args.engine == "claude-app" or args.engine == "all":
        prompts_dir = Path(args.output) / "claude_app_prompts"
        if prompts_dir.exists():
            prompt_files = list(prompts_dir.glob("*.md"))
            print(f"\n  Claude App Prompts ({len(prompt_files)} files):")
            print(f"  Directory: {prompts_dir}")
            print("  Usage: Open claude.ai -> Paste prompts in order -> Get AI analysis")
            for pf in sorted(prompt_files):
                print(f"    - {pf.name}")

    print("=" * 60)


def show_info(args: argparse.Namespace) -> None:
    """Show APK information."""
    work_dir = tempfile.mkdtemp(prefix="vmm_info_")
    extractor = APKExtractor(args.apk, work_dir)
    info = extractor.get_apk_info()

    print("\nAPK Information:")
    print(f"  File:       {info.get('file_name', 'Unknown')}")
    print(f"  Size:       {info.get('file_size', 0):,} bytes")
    print(f"  Package:    {info.get('package_name', 'Unknown')}")
    print(f"  Min SDK:    {info.get('min_sdk', 'N/A')}")
    print(f"  Target SDK: {info.get('target_sdk', 'N/A')}")


def list_rules() -> None:
    """List all loaded MASTG rules."""
    rules = load_rules()
    print(f"\nOWASP MASTG Rules ({len(rules)} loaded):\n")

    current_category = ""
    for rule in sorted(rules, key=lambda r: r.get("category", "")):
        cat = rule.get("category", "")
        if cat != current_category:
            current_category = cat
            print(f"\n  [{cat}]")
        sev = rule.get("severity", "?").upper()
        print(f"    {rule['id']:20s} [{sev:8s}] {rule.get('name', 'N/A')}")


def main():
    """Main entry point."""
    args = parse_args()

    if not args.command:
        print("VMM Mobile Recon - AI-powered Android Static Security Testing")
        print("Usage: python -m src.main <command> [options]")
        print("Commands: scan, info, rules")
        print("Run with --help for detailed usage.")
        sys.exit(0)

    setup_logging(getattr(args, "verbose", False))

    if args.command == "scan":
        run_scan(args)
    elif args.command == "info":
        show_info(args)
    elif args.command == "rules":
        list_rules()


if __name__ == "__main__":
    main()
