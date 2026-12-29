# AI Harness Mobile Recon 

**AI-powered Android Static Security Testing based on [OWASP MASTG](https://mas.owasp.org/MASTG/)**

A comprehensive static analysis harness for Android APK files that combines rule-based pattern matching with AI-powered analysis using Claude, OpenAI, or the free Claude consumer app (no API key required).

Developed by **Advait Khatu**


## Features

- **OWASP MASTG Compliance**: 30+ test rules covering all 7 MASVS categories
- **Multiple AI Engines**:
  - **Local Engine** - Pattern-based heuristic analysis (no API key needed)
  - **Claude API** - Deep analysis via Anthropic API
  - **OpenAI API** - Deep analysis via OpenAI API
  - **Claude App Mode** - Generates structured prompts for [claude.ai](https://claude.ai) (no API key needed, works with free plan)
- **Comprehensive Scanners**:
  - Manifest analysis (permissions, exported components, backup settings)
  - Cryptography checks (weak ciphers, hardcoded keys, insecure PRNG)
  - Network security (certificate validation, cleartext traffic, pinning)
  - Data storage (logging, external storage, unencrypted databases)
  - Code quality (debugging, exception handling, obfuscation)
- **Rich Reports**: Interactive HTML dashboard and structured JSON output
- **CWE Mapping**: Findings mapped to CWE identifiers
- **False Positive Detection**: AI-powered and heuristic-based FP reduction

## MASVS Categories Covered

| Category | Description | Tests |
|----------|-------------|-------|
| MASVS-STORAGE | Data Storage & Privacy | 7 |
| MASVS-CRYPTO | Cryptography | 4 |
| MASVS-AUTH | Authentication & Authorization | 2 |
| MASVS-NETWORK | Network Communication | 3 |
| MASVS-PLATFORM | Platform Interaction | 4 |
| MASVS-CODE | Code Quality | 3 |
| MASVS-RESILIENCE | Anti-Tampering & Resilience | 4 |

## Quick Start

### Prerequisites

- Python 3.10+
- **Optional**: `apktool` and/or `jadx` for decompilation (falls back to ZIP extraction)
- **Optional**: `aapt2` for detailed APK info

### Installation

```bash
# Clone the repository
git clone https://github.com/your-repo/vmm-mobile-recon.git
cd vmm-mobile-recon

# Install dependencies
pip install -r requirements.txt

# For Claude API support
pip install anthropic

# For OpenAI API support
pip install openai
```

### Usage

#### 1. Local Analysis (No API Key)

```bash
python -m src.main scan target.apk
```

#### 2. Claude API Analysis

```bash
# Via command line flag
python -m src.main scan target.apk --engine claude --claude-key sk-ant-api03-...

# Via environment variable
export ANTHROPIC_API_KEY=sk-ant-api03-...
python -m src.main scan target.apk --engine claude
```

#### 3. OpenAI API Analysis

```bash
python -m src.main scan target.apk --engine openai --openai-key sk-...
```

#### 4. Claude App Mode (Free - No API Key)

This mode generates structured prompts that you paste into [claude.ai](https://claude.ai) for AI-powered analysis without needing an API key.

```bash
python -m src.main scan target.apk --engine claude-app
```

This creates a `reports/claude_app_prompts/` directory with:
- `00_master_prompt.md` - Paste first to set context
- `01_deep_dive_*.md` - Per-category analysis prompts
- `02_remediation_plan.md` - Gets prioritized fix plan
- `03_executive_summary.md` - Gets management-ready summary
- `conversation_flow.md` - Step-by-step guide

**How it works:**
1. Run the scan with `--engine claude-app`
2. Open [claude.ai](https://claude.ai) (free plan works)
3. Start a new conversation
4. Paste the prompts in order (master first, then category deep dives)
5. Claude analyzes each finding and provides expert assessment

#### 5. All Engines Combined

```bash
python -m src.main scan target.apk --engine all \
  --claude-key sk-ant-... \
  --openai-key sk-...
```

### Other Commands

```bash
# Show APK information
python -m src.main info target.apk

# List all MASTG rules
python -m src.main rules

# Scan specific categories only
python -m src.main scan target.apk --categories MASVS-CRYPTO,MASVS-NETWORK

# Filter by minimum severity
python -m src.main scan target.apk --severity high

# Custom output directory
python -m src.main scan target.apk -o ./my-reports

# Skip decompilation (faster, less thorough)
python -m src.main scan target.apk --no-decompile
```

## Architecture

```
vmm-mobile-recon/
├── config/
│   ├── config.yaml              # Tool configuration
│   └── mastg_rules.yaml         # OWASP MASTG rules (30+ rules)
├── src/
│   ├── main.py                  # CLI entry point
│   ├── ai_engines/
│   │   ├── base_engine.py       # Abstract AI engine interface
│   │   ├── claude_engine.py     # Claude API integration
│   │   ├── openai_engine.py     # OpenAI API integration
│   │   ├── local_engine.py      # Local heuristic engine (no API key)
│   │   └── claude_app_engine.py # Claude App prompt generator (no API key)
│   ├── scanners/
│   │   ├── base_scanner.py      # Base scanner with pattern matching
│   │   ├── manifest_scanner.py  # AndroidManifest.xml analysis
│   │   ├── code_scanner.py      # Source code analysis
│   │   ├── crypto_scanner.py    # Cryptography checks
│   │   ├── network_scanner.py   # Network security checks
│   │   └── storage_scanner.py   # Data storage checks
│   ├── reporters/
│   │   ├── html_reporter.py     # Interactive HTML report
│   │   └── json_reporter.py     # Structured JSON report
│   └── utils/
│       ├── apk_utils.py         # APK extraction & decompilation
│       └── file_utils.py        # File handling utilities
├── tests/
│   └── test_scanners.py         # Scanner unit tests
├── requirements.txt
├── setup.py
└── README.md
```

## Scan Pipeline

```
APK File
  │
  ├── [1] Extract & Decompile (apktool / jadx / ZIP)
  │
  ├── [2] MASTG Scanners
  │     ├── Manifest Scanner
  │     ├── Code Scanner
  │     ├── Crypto Scanner
  │     ├── Network Scanner
  │     └── Storage Scanner
  │
  ├── [3] AI Analysis Engine
  │     ├── Local (heuristic, always available)
  │     ├── Claude API (with API key)
  │     ├── OpenAI API (with API key)
  │     └── Claude App (generates prompts for claude.ai)
  │
  ├── [4] Report Generation
  │     ├── HTML Dashboard
  │     ├── JSON Report
  │     └── Claude App Prompts
  │
  └── [5] Summary
```

## Claude App Integration Details

The Claude App mode is designed for users who have a Claude account (even free tier) but no API key. It works by:

1. **Running local analysis first** to identify all potential security findings
2. **Generating structured prompts** optimized for Claude's analysis capabilities
3. **Creating a conversation flow** that builds context progressively
4. **Producing category-specific deep dives** for thorough analysis
5. **Requesting remediation plans and executive summaries** in a format Claude can generate

This gives you AI-powered security analysis at zero API cost.

## Running Tests

```bash
python -m pytest tests/ -v
```

## Adding Custom Rules

Edit `config/mastg_rules.yaml` to add custom rules:

```yaml
- id: "CUSTOM-001"
  category: "MASVS-STORAGE"
  name: "My Custom Check"
  severity: "high"
  description: "Description of what this checks"
  patterns:
    - type: "code"
      regex: "myPattern\\("
      context: "What this pattern means"
  remediation: "How to fix this issue"
```

## References

- [OWASP MASTG](https://mas.owasp.org/MASTG/) - Mobile Application Security Testing Guide
- [OWASP MASVS](https://mas.owasp.org/MASVS/) - Mobile Application Security Verification Standard
- [OWASP MAS Checklist](https://mas.owasp.org/checklists/) - Testing Checklist
- [CWE](https://cwe.mitre.org/) - Common Weakness Enumeration

## License

MIT License
