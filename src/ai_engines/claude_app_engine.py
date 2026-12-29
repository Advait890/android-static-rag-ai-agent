"""Claude App engine - generates structured prompts for use with Claude consumer app (claude.ai).

No API key required. This engine:
1. Runs local heuristic analysis first
2. Generates structured analysis prompts you can paste into claude.ai
3. Provides a conversation flow for interactive analysis in Claude app
4. Exports findings in Claude-optimized markdown format
"""

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from .base_engine import BaseAIEngine, AIAnalysisResult
from .local_engine import LocalEngine, CWE_MAP, SEVERITY_WEIGHT

logger = logging.getLogger(__name__)


class ClaudeAppEngine(BaseAIEngine):
    """Engine that generates prompts for the Claude consumer app (claude.ai).

    This allows users on the free/normal Claude plan to get AI-powered
    analysis without needing an API key. The engine:
    - Performs local analysis first
    - Generates optimized prompts to paste into claude.ai
    - Creates a multi-turn conversation flow for deep analysis
    - Exports findings in a format Claude can analyze efficiently
    """

    def __init__(self, output_dir: str = "./reports", chunk_size: int = 3000):
        super().__init__("Claude App (No API Key)")
        self.is_available = True
        self.output_dir = Path(output_dir)
        self.chunk_size = chunk_size
        self.local_engine = LocalEngine()
        self.prompts_dir = self.output_dir / "claude_app_prompts"
        logger.info("Claude App engine initialized (no API key required)")

    def analyze_finding(self, finding: dict, context: str = "") -> AIAnalysisResult:
        """Use local engine for individual findings, generate prompt for deep analysis."""
        return self.local_engine.analyze_finding(finding, context)

    def analyze_batch(self, findings: list[dict], app_context: str = "") -> list[AIAnalysisResult]:
        """Analyze batch locally and generate Claude App prompts."""
        results = self.local_engine.analyze_batch(findings, app_context)
        self._generate_analysis_prompts(findings, app_context)
        return results

    def generate_summary(self, all_findings: list[dict], app_info: dict) -> str:
        """Generate summary locally and create Claude App conversation flow."""
        summary = self.local_engine.generate_summary(all_findings, app_info)
        self._generate_conversation_flow(all_findings, app_info)
        self._generate_deep_analysis_prompts(all_findings, app_info)
        return summary

    def _generate_analysis_prompts(self, findings: list[dict], app_context: str) -> None:
        """Generate structured prompts for Claude App analysis."""
        self.prompts_dir.mkdir(parents=True, exist_ok=True)

        # Chunk findings into manageable sizes for pasting
        chunks = self._chunk_findings(findings)

        for i, chunk in enumerate(chunks, 1):
            prompt = self._build_chunk_prompt(chunk, i, len(chunks), app_context)
            prompt_file = self.prompts_dir / f"analysis_prompt_{i:02d}.md"
            prompt_file.write_text(prompt)
            logger.info("Generated analysis prompt: %s", prompt_file)

    def _generate_conversation_flow(self, findings: list[dict], app_info: dict) -> None:
        """Generate a multi-turn conversation flow for Claude App."""
        self.prompts_dir.mkdir(parents=True, exist_ok=True)

        flow = self._build_conversation_flow(findings, app_info)
        flow_file = self.prompts_dir / "conversation_flow.md"
        flow_file.write_text(flow)
        logger.info("Generated conversation flow: %s", flow_file)

    def _generate_deep_analysis_prompts(self, findings: list[dict], app_info: dict) -> None:
        """Generate deep analysis prompts for specific categories."""
        self.prompts_dir.mkdir(parents=True, exist_ok=True)

        categories = {}
        for f in findings:
            cat = f.get("category", "Unknown")
            categories.setdefault(cat, []).append(f)

        # Master prompt (paste this first into Claude)
        master = self._build_master_prompt(findings, app_info)
        (self.prompts_dir / "00_master_prompt.md").write_text(master)

        # Category-specific deep dive prompts
        for cat, cat_findings in categories.items():
            prompt = self._build_category_prompt(cat, cat_findings, app_info)
            safe_name = cat.lower().replace("-", "_")
            (self.prompts_dir / f"01_deep_dive_{safe_name}.md").write_text(prompt)

        # Remediation plan prompt
        remediation = self._build_remediation_prompt(findings, app_info)
        (self.prompts_dir / "02_remediation_plan.md").write_text(remediation)

        # Executive summary prompt
        exec_summary = self._build_executive_summary_prompt(findings, app_info)
        (self.prompts_dir / "03_executive_summary.md").write_text(exec_summary)

        logger.info("Generated %d deep analysis prompts in %s",
                     3 + len(categories), self.prompts_dir)

    def _build_master_prompt(self, findings: list[dict], app_info: dict) -> str:
        """Build the master prompt to establish context in Claude App."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            sev = f.get("severity", "info")
            if sev in severity_counts:
                severity_counts[sev] += 1

        findings_json = []
        for f in findings:
            findings_json.append({
                "id": f.get("rule_id", ""),
                "category": f.get("category", ""),
                "name": f.get("name", ""),
                "severity": f.get("severity", ""),
                "file": f.get("file_path", ""),
                "line": f.get("line_number", 0),
                "match": f.get("matched_text", "")[:80],
                "context": f.get("context", ""),
            })

        return f"""# VMM Mobile Recon - OWASP MASTG Analysis

## Instructions for Claude

I am performing a security assessment of an Android application based on OWASP MASTG (Mobile Application Security Testing Guide). I will share findings from my static analysis tool and need your expert analysis.

**Please act as a mobile application security expert** and help me:
1. Validate each finding (true positive vs false positive)
2. Assess actual severity in context
3. Provide specific remediation code examples
4. Identify any findings I may have missed
5. Map findings to CWE and OWASP categories

## Application Under Test

- **Package:** {app_info.get('package_name', 'Unknown')}
- **File:** {app_info.get('file_name', 'Unknown')}
- **Min SDK:** {app_info.get('min_sdk', 'Unknown')}
- **Target SDK:** {app_info.get('target_sdk', 'Unknown')}

## Findings Overview

| Severity | Count |
|----------|-------|
| Critical | {severity_counts['critical']} |
| High     | {severity_counts['high']} |
| Medium   | {severity_counts['medium']} |
| Low      | {severity_counts['low']} |
| **Total**| **{len(findings)}** |

## All Findings (Compact)

```json
{json.dumps(findings_json, indent=2)}
```

---

**After reviewing this overview, I will share detailed findings by category for deep analysis. Please confirm you're ready to proceed.**
"""

    def _build_category_prompt(self, category: str, findings: list[dict], app_info: dict) -> str:
        """Build a deep-dive prompt for a specific MASTG category."""
        findings_detail = ""
        for i, f in enumerate(findings, 1):
            findings_detail += f"""
### Finding {i}: {f.get('name', 'N/A')}
- **Rule:** {f.get('rule_id', 'N/A')}
- **Severity:** {f.get('severity', 'N/A')}
- **File:** `{f.get('file_path', 'N/A')}` (line {f.get('line_number', 0)})
- **Pattern Match:** `{f.get('matched_text', 'N/A')}`
- **Context:** {f.get('context', 'N/A')}
- **Evidence:**
```
{f.get('evidence', 'N/A')}
```
- **Initial Remediation:** {f.get('remediation', 'N/A')}
"""

        return f"""# Deep Dive: {category}

Continuing our MASTG analysis of **{app_info.get('package_name', 'the app')}**.

This category has **{len(findings)} findings**. For each one, please:

1. **Validate**: Is this a true positive? Rate confidence (0-100%).
2. **Severity**: Confirm or adjust the severity rating with justification.
3. **Impact**: What's the real-world attack scenario?
4. **Remediation**: Provide specific Android/Kotlin/Java code fix.
5. **CWE Mapping**: Map to relevant CWE identifiers.

## Findings

{findings_detail}

---

Please analyze each finding and provide your assessment in a structured format.
"""

    def _build_remediation_prompt(self, findings: list[dict], app_info: dict) -> str:
        """Build a prompt for generating a prioritized remediation plan."""
        critical_high = [f for f in findings if f.get("severity") in ("critical", "high")]
        medium = [f for f in findings if f.get("severity") == "medium"]

        ch_text = ""
        for f in critical_high:
            ch_text += f"- [{f.get('severity', '').upper()}] {f.get('name', '')} ({f.get('rule_id', '')})\n"

        m_text = ""
        for f in medium[:10]:
            m_text += f"- [MEDIUM] {f.get('name', '')} ({f.get('rule_id', '')})\n"

        return f"""# Remediation Plan Request

Based on our MASTG analysis of **{app_info.get('package_name', 'the app')}**, please create a prioritized remediation plan.

## Critical & High Findings ({len(critical_high)})
{ch_text}

## Medium Findings ({len(medium)})
{m_text}

Please provide:
1. **Sprint-sized remediation plan** (2-week sprints)
2. **Quick wins** (< 1 day effort, high impact)
3. **Code templates** for the top 5 fixes
4. **Testing checklist** to verify each fix
5. **Dependency updates** needed (if any)
6. **Architecture changes** required (if any)

Format as a project plan with effort estimates.
"""

    def _build_executive_summary_prompt(self, findings: list[dict], app_info: dict) -> str:
        """Build a prompt for generating an executive summary."""
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        categories = set()
        for f in findings:
            sev = f.get("severity", "info")
            if sev in severity_counts:
                severity_counts[sev] += 1
            categories.add(f.get("category", ""))

        return f"""# Executive Summary Request

Please generate a professional executive summary of our OWASP MASTG security assessment.

## Facts
- **Application:** {app_info.get('package_name', 'Unknown')}
- **Total Findings:** {len(findings)}
- **Critical:** {severity_counts['critical']}, **High:** {severity_counts['high']}, **Medium:** {severity_counts['medium']}, **Low:** {severity_counts['low']}
- **Categories Affected:** {', '.join(sorted(categories))}
- **Assessment Date:** {datetime.now().strftime('%Y-%m-%d')}
- **Framework:** OWASP MASTG v2 / MASVS v2

Please include:
1. **Risk Rating** with justification
2. **Top 3 Critical Findings** with business impact
3. **Compliance Gap Analysis** (per MASVS category)
4. **Positive Security Controls** observed
5. **Recommended Next Steps**
6. **Timeline for Remediation**

Format for a non-technical audience (CISO / management level).
"""

    def _build_conversation_flow(self, findings: list[dict], app_info: dict) -> str:
        """Build a guided conversation flow document."""
        categories = {}
        for f in findings:
            cat = f.get("category", "Unknown")
            categories.setdefault(cat, []).append(f)

        steps = f"""# Claude App Analysis - Conversation Flow

## How to Use This Guide

This guide provides a step-by-step conversation flow for analyzing your
Android app's security findings using **Claude (claude.ai)** without an API key.

**You will need:** A Claude account (free plan works)

## Step-by-Step Process

### Step 1: Set Context (Paste `00_master_prompt.md`)
- Open claude.ai and start a new conversation
- Copy and paste the content of `00_master_prompt.md`
- Wait for Claude to acknowledge and confirm readiness

### Step 2: Deep Dive by Category
Paste each category file one at a time:
"""
        for i, (cat, cat_findings) in enumerate(categories.items(), 1):
            safe_name = cat.lower().replace("-", "_")
            steps += f"""
#### Step 2.{i}: {cat} ({len(cat_findings)} findings)
- Paste `01_deep_dive_{safe_name}.md`
- Review Claude's analysis of each finding
- Ask follow-up questions about specific findings
- Save Claude's response for your report
"""

        steps += f"""
### Step 3: Generate Remediation Plan
- Paste `02_remediation_plan.md`
- Review and adjust the plan based on your team's capacity
- Ask Claude to elaborate on specific fixes

### Step 4: Generate Executive Summary
- Paste `03_executive_summary.md`
- Review and customize for your organization
- Ask Claude to adjust tone/detail level as needed

## Tips for Best Results

1. **Keep the conversation in one thread** - Claude maintains context across messages
2. **Ask follow-ups** - "Can you show me the fix for finding #3 in Kotlin?"
3. **Share code snippets** - Paste relevant code for more accurate analysis
4. **Request alternatives** - "What if we can't update the min SDK?"
5. **Export the conversation** - Save Claude's analysis for your report

## Estimated Time
- Initial setup: 5 minutes
- Per-category analysis: 5-10 minutes each
- Remediation plan: 10 minutes
- Executive summary: 5 minutes
- **Total: ~{10 + len(categories) * 7 + 15} minutes**

## What You Get
- Validated findings with false positive identification
- Severity adjustments based on context
- Specific code-level remediation for each finding
- Prioritized remediation plan
- Executive summary for management
- CWE and OWASP MASTG mapping
"""
        return steps

    def _chunk_findings(self, findings: list[dict]) -> list[list[dict]]:
        """Split findings into chunks that fit in Claude App input."""
        chunks = []
        current_chunk = []
        current_size = 0

        for f in findings:
            finding_size = len(json.dumps(f))
            if current_size + finding_size > self.chunk_size and current_chunk:
                chunks.append(current_chunk)
                current_chunk = []
                current_size = 0
            current_chunk.append(f)
            current_size += finding_size

        if current_chunk:
            chunks.append(current_chunk)

        return chunks

    def _build_chunk_prompt(self, chunk: list[dict], chunk_num: int, total: int, context: str) -> str:
        """Build a prompt for a chunk of findings."""
        findings_text = ""
        for i, f in enumerate(chunk, 1):
            findings_text += f"""
### Finding {i}
- **Rule:** {f.get('rule_id', 'N/A')} | **Severity:** {f.get('severity', 'N/A')}
- **Name:** {f.get('name', 'N/A')}
- **File:** `{f.get('file_path', 'N/A')}:{f.get('line_number', 0)}`
- **Match:** `{f.get('matched_text', 'N/A')[:80]}`
- **Evidence:**
```
{f.get('evidence', 'N/A')[:300]}
```
"""

        return f"""# Analysis Batch {chunk_num}/{total}

Please analyze these {len(chunk)} security findings:

{findings_text}

{f"Context: {context}" if context else ""}

For each finding:
1. True positive or false positive?
2. Confirm/adjust severity
3. Specific remediation with code example
"""
