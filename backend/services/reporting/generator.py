"""
Kali AI - Security Report Generator
Produces clean, structured markdown and JSON security assessment reports.
"""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import Any
from backend.models.schemas import Assessment, Finding, Severity
from backend.services.analysis.correlator import FindingCorrelator


class ReportGenerator:
    """Generates structured executive and technical reports for completed assessments."""

    @classmethod
    def generate_markdown(
        cls,
        assessment: Assessment,
        tested: bool = True,
        provider: str = "",
    ) -> str:
        """Render a full technical and executive report in GitHub-flavored Markdown.

        `tested` is False when no security tool actually exercised the target: the
        report then says so instead of reading as a clean bill of health.
        """
        risk_data = FindingCorrelator.calculate_risk_score(assessment.findings)

        mode_label = (
            "DEMONSTRATION (MOCK)"
            if assessment.demo_mode
            else (f"ACTIVE AGENT ({provider})" if provider else "ACTIVE AGENT")
        )

        md_lines: list[str] = []
        md_lines.append("# KALI AI - CYBERSECURITY ASSESSMENT REPORT")
        md_lines.append(f"**Assessment ID:** `{assessment.id}`  ")
        md_lines.append(f"**Date Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}  ")
        md_lines.append(f"**Mode:** {mode_label}  ")
        if tested:
            md_lines.append(f"**Overall Risk Rating:** `{risk_data['rating']}` (Risk Score: {risk_data['score']}/100)  ")
        else:
            md_lines.append("**Overall Risk Rating:** `NOT ASSESSED` — no security test was executed  ")
        md_lines.append("")

        # 1. Executive Summary
        md_lines.append("## 1. Executive Summary")
        md_lines.append(f"This assessment was conducted with the objective: *\"{assessment.objective}\"*.")
        md_lines.append(f"The automated agent executed **{len(assessment.steps)} operational steps**, resulting in **{len(assessment.findings)} identified findings**.")
        if not tested:
            md_lines.append("")
            md_lines.append(
                "> **Warning — nothing was tested.** No security test ran against the target, so the "
                "finding count above reflects an untested target, not a secure one."
            )
        md_lines.append("")
        md_lines.append("| Severity | Count |")
        md_lines.append("| :--- | :--- |")
        for sev, count in risk_data["breakdown"].items():
            md_lines.append(f"| {sev.capitalize()} | {count} |")
        md_lines.append("")

        # 2. Scope & Assessment Plan
        md_lines.append("## 2. Scope & AI Assessment Plan")
        if assessment.plan:
            md_lines.append(f"- **Scope Target:** `{assessment.plan.scope}`")
            md_lines.append(f"- **Objective:** {assessment.plan.objective}")
            if assessment.plan.steps:
                md_lines.append("- **AI Plan Steps:**")
                for s in assessment.plan.steps:
                    md_lines.append(f"  - {s}")
        else:
            md_lines.append("Assessment ran under direct objective classification without pre-staged plan steps.")
        md_lines.append("")

        # 3. Tool Execution & Audit History
        md_lines.append("## 3. Tool Execution & Audit History")
        md_lines.append("| Step | Action | Tool | Status | Execution Time |")
        md_lines.append("| :--- | :--- | :--- | :--- | :--- |")
        for s in assessment.steps:
            tool_name = s.tool_call.tool_id if s.tool_call else "N/A"
            status = "Success" if s.tool_result and s.tool_result.success else ("Failed" if s.tool_result else s.action)
            ex_time = f"{s.tool_result.execution_time}s" if s.tool_result else "0.0s"
            md_lines.append(f"| {s.step_number} | {s.action} | `{tool_name}` | {status} | {ex_time} |")
        md_lines.append("")

        # 4. Detailed Findings
        md_lines.append("## 4. Normalized Security Findings")
        if not assessment.findings:
            if tested:
                md_lines.append("No active vulnerabilities or security warnings were detected during this assessment.")
            else:
                md_lines.append(
                    "No test tool was executed against the target, so no findings could be produced. "
                    "This run does **not** establish that the target is secure."
                )
        else:
            for idx, f in enumerate(assessment.findings, 1):
                md_lines.append(f"### 4.{idx} [{f.severity.value.upper()}] {f.title}")
                md_lines.append(f"- **Finding ID:** `{f.id}`")
                md_lines.append(f"- **Severity:** `{f.severity.value}` | **Confidence:** `{f.confidence.value}` | **Category:** `{f.category}`")
                md_lines.append(f"- **Affected Asset:** `{f.affected_asset}`")
                md_lines.append(f"- **Source Tool:** `{f.source_tool}`")
                md_lines.append(f"- **Description:** {f.description}")
                if f.evidence:
                    md_lines.append("- **Evidence:**")
                    for ev in f.evidence:
                        md_lines.append(f"  - `{ev}`")
                if f.impact:
                    md_lines.append(f"- **Potential Impact:** {f.impact}")
                if f.remediation:
                    md_lines.append(f"- **Recommended Remediation:** {f.remediation}")
                md_lines.append("")

        # 5. Strategic Recommendations (derived from actual findings)
        md_lines.append("## 5. Strategic Remediation Roadmap")
        breakdown = risk_data["breakdown"]
        categories = {f.category.lower() for f in assessment.findings}
        recs: list[str] = []
        if breakdown.get("critical", 0) or breakdown.get("high", 0):
            recs.append(
                "**Remediate Critical and High-risk findings immediately**: "
                "Address the confirmed vulnerabilities listed in Section 4 and re-verify after patching."
            )
        if breakdown.get("medium", 0):
            recs.append(
                "**Schedule Medium-risk hardening**: Fix misconfigurations, missing protections, or exposed services noted above."
            )
        if "information disclosure" in categories or breakdown.get("low", 0):
            recs.append(
                "**Reduce information exposure**: Trim verbose server/framework headers and add standard security headers (CSP, X-Frame-Options, HSTS) where missing."
            )
        if not tested:
            recs.append(
                "**Complete active testing**: No security tool executed against the target, so run an authorized scan before drawing security conclusions."
            )
        elif not recs:
            recs.append(
                "**No urgent remediation items from this run**: Only informational observations (or no findings) were produced. Expand scope if deeper security coverage is required."
            )
        for idx, rec in enumerate(recs, 1):
            md_lines.append(f"{idx}. {rec}")
        md_lines.append("")
        md_lines.append("---")
        md_lines.append("*Report generated autonomously by Kali AI Security Operator.*")

        return "\n".join(md_lines)

    @classmethod
    def generate_json(
        cls,
        assessment: Assessment,
        tested: bool = True,
        provider: str = "",
    ) -> str:
        """Render the assessment as structured JSON."""
        risk_data = FindingCorrelator.calculate_risk_score(assessment.findings)
        payload = {
            "assessment_id": assessment.id,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "objective": assessment.objective,
            "status": assessment.status.value,
            "demo_mode": assessment.demo_mode,
            "provider": provider or ("demo" if assessment.demo_mode else "active"),
            "tested": tested,
            "risk": risk_data if tested else {"rating": "NOT ASSESSED", "score": None, "breakdown": risk_data["breakdown"]},
            "plan": assessment.plan.model_dump(mode="json") if assessment.plan else None,
            "steps": [s.model_dump(mode="json") for s in assessment.steps],
            "findings": [f.model_dump(mode="json") for f in assessment.findings],
        }
        return json.dumps(payload, indent=2)

    @classmethod
    def generate_sarif(cls, assessment: Assessment) -> str:
        """Render findings in SARIF 2.1.0 format for CI/GitHub/DefectDojo ingestion."""
        level_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFORMATIONAL: "note",
        }
        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for idx, f in enumerate(assessment.findings, 1):
            rule_id = f"KALI-AI-{(f.category or 'FINDING').upper().replace(' ', '-')}-{idx}"
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description or f.title},
                    "help": {"text": f.remediation or "Review and remediate finding."},
                    "properties": {"severity": f.severity.value},
                }
            results.append({
                "ruleId": rule_id,
                "level": level_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.description}"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.affected_asset or "target"},
                    }
                }],
                "properties": {
                    "findingId": f.id,
                    "severity": f.severity.value,
                    "confidence": f.confidence.value,
                    "sourceTool": f.source_tool,
                    "evidence": f.evidence,
                },
            })
        sarif = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "Kali AI",
                        "informationUri": "https://github.com/abiwhiark/Kali-x-Whiark-AI",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }],
        }
        return json.dumps(sarif, indent=2)

    @classmethod
    def generate_html(
        cls,
        assessment: Assessment,
        tested: bool = True,
        provider: str = "",
    ) -> str:
        """Render a self-contained, HTML-escaped security assessment report."""
        esc = html.escape
        risk_data = FindingCorrelator.calculate_risk_score(assessment.findings)
        badge_colors = {
            "critical": "#b91c1c",
            "high": "#dc2626",
            "medium": "#d97706",
            "low": "#2563eb",
            "informational": "#6b7280",
        }
        rating = risk_data["rating"] if tested else "NOT ASSESSED"
        score_text = f"{risk_data['score']}/100" if tested else "N/A"
        mode_text = (
            "DEMO (MOCK)" if assessment.demo_mode
            else (f"ACTIVE ({provider})" if provider else "ACTIVE")
        )
        rows = "".join(
            f"<tr><td>{esc(sev.capitalize())}</td><td>{count}</td></tr>"
            for sev, count in risk_data["breakdown"].items()
        )
        finding_cards: list[str] = []
        for f in assessment.findings:
            color = badge_colors.get(f.severity.value, "#374151")
            ev_html = "".join(f"<li><code>{esc(ev)}</code></li>" for ev in f.evidence)
            finding_cards.append(
                f"<section class='card'>"
                f"<h3><span class='badge' style='background:{color}'>{esc(f.severity.value.upper())}</span> "
                f"{esc(f.title)}</h3>"
                f"<p><strong>Asset:</strong> <code>{esc(f.affected_asset)}</code> | "
                f"<strong>Confidence:</strong> {esc(f.confidence.value)} | "
                f"<strong>Source:</strong> {esc(f.source_tool or 'unknown')}</p>"
                f"<p>{esc(f.description)}</p>"
                + (f"<ul>{ev_html}</ul>" if ev_html else "")
                + (f"<p><strong>Remediation:</strong> {esc(f.remediation)}</p>" if f.remediation else "")
                + "</section>"
            )
        findings_html = "\n".join(finding_cards) or "<p>No findings recorded.</p>"
        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            f"<title>Kali AI Report — {esc(assessment.id[:8])}</title>"
            "<style>"
            "body{font-family:system-ui,-apple-system,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111827;background:#f9fafb;}"
            "h1,h2{color:#111827;}table{border-collapse:collapse;width:280px;margin:1rem 0;background:#fff;}"
            "th,td{border:1px solid #e5e7eb;padding:.45rem .7rem;text-align:left;}"
            ".card{background:#fff;border:1px solid #e5e7eb;border-radius:8px;padding:1rem;margin:1rem 0;}"
            ".badge{color:#fff;padding:.15rem .5rem;border-radius:4px;font-size:.8rem;margin-right:.4rem;}"
            "code{background:#f3f4f6;padding:.1rem .3rem;border-radius:3px;}"
            "</style></head><body>"
            "<h1>Kali AI — Cybersecurity Assessment Report</h1>"
            f"<p><strong>Assessment ID:</strong> <code>{esc(assessment.id)}</code><br>"
            f"<strong>Objective:</strong> {esc(assessment.objective)}<br>"
            f"<strong>Mode:</strong> {esc(mode_text)}<br>"
            f"<strong>Overall Risk:</strong> <code>{esc(rating)}</code> (Score: {esc(score_text)})</p>"
            f"<h2>Summary</h2><table><tr><th>Severity</th><th>Count</th></tr>{rows}</table>"
            f"<h2>Findings ({len(assessment.findings)})</h2>{findings_html}"
            "</body></html>"
        )

    @classmethod
    def diff_assessments(cls, older: Assessment, newer: Assessment) -> dict[str, list[Finding]]:
        """Compare findings between two assessments (new, resolved, unchanged)."""
        def _key(f: Finding) -> tuple[str, str]:
            return (f.title.strip().lower(), f.affected_asset.strip().lower())

        old_map = {_key(f): f for f in older.findings}
        new_map = {_key(f): f for f in newer.findings}
        return {
            "new": [f for k, f in new_map.items() if k not in old_map],
            "resolved": [f for k, f in old_map.items() if k not in new_map],
            "unchanged": [f for k, f in new_map.items() if k in old_map],
        }
