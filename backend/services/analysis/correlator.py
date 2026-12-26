"""
Kali AI - Finding Correlator & Risk Prioritizer
Groups related findings, detects duplicates, correlates cross-tool evidence,
and calculates overall assessment risk prioritization.
"""

from __future__ import annotations

import logging
from typing import Any
from backend.models.schemas import Finding, Severity, Confidence

logger = logging.getLogger(__name__)

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 10.0,
    Severity.HIGH: 7.5,
    Severity.MEDIUM: 4.5,
    Severity.LOW: 2.0,
    Severity.INFORMATIONAL: 0.5,
}

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFORMATIONAL: 4,
}

# The overall rating follows the worst finding, never an average: one confirmed
# HIGH issue on a site is high risk even when it is the only thing found.
SEVERITY_RATING = {
    Severity.CRITICAL: "CRITICAL RISK",
    Severity.HIGH: "HIGH RISK",
    Severity.MEDIUM: "MODERATE RISK",
    Severity.LOW: "LOW RISK",
    Severity.INFORMATIONAL: "INFORMATIONAL",
}

# Score floor per severity, so the numeric score cannot contradict the rating band.
SEVERITY_SCORE_FLOOR = {
    Severity.CRITICAL: 90.0,
    Severity.HIGH: 70.0,
    Severity.MEDIUM: 45.0,
    Severity.LOW: 20.0,
    Severity.INFORMATIONAL: 5.0,
}


class FindingCorrelator:
    """Correlates multiple findings across tool results, merges duplicates, and scores risk."""

    @classmethod
    def deduplicate(cls, findings: list[Finding]) -> list[Finding]:
        """
        Merge duplicates that refer to the same title/category and affected asset,
        aggregating evidence and preserving the highest severity.
        """
        unique_map: dict[tuple[str, str], Finding] = {}

        for f in findings:
            key = (f.title.strip().lower(), f.affected_asset.strip().lower())
            if key not in unique_map:
                unique_map[key] = f.model_copy(deep=True)
            else:
                existing = unique_map[key]
                # Merge evidence
                for ev in f.evidence:
                    if ev not in existing.evidence:
                        existing.evidence.append(ev)
                # Keep highest severity
                if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[existing.severity]:
                    existing.severity = f.severity
                # Upgrade confidence if any is confirmed
                if f.confidence == Confidence.CONFIRMED:
                    existing.confidence = Confidence.CONFIRMED
                # Preserve source-tool attribution across multiple corroborating scanners
                if f.source_tool:
                    sources = [s.strip() for s in existing.source_tool.split(",") if s.strip()]
                    if f.source_tool not in sources:
                        sources.append(f.source_tool)
                        existing.source_tool = ", ".join(sources)

        return list(unique_map.values())

    @classmethod
    def correlate_cross_tool_evidence(cls, findings: list[Finding]) -> list[Finding]:
        """
        Synthesize insights when findings across tools reinforce each other:
          - WordPress CMS + XML-RPC exposed
          - Exposed source/secrets (.git, .env, backup) + web/API findings
          - Exposed database/cache ports + injection or config exposure
          - Weak TLS / missing HSTS + login/session/cookie findings
          - Missing CSP header + reflected/stored XSS
          - Detected technology/CMS + matching CVE/vulnerability findings
        """
        def _append_note(finding: Finding, note: str, confirm: bool = False) -> None:
            if note not in finding.evidence:
                finding.evidence.append(note)
            if confirm:
                finding.confidence = Confidence.CONFIRMED

        text_blobs = [f"{f.title} {f.description} {f.category}".lower() for f in findings]

        # 1. WordPress + XML-RPC
        has_wordpress = any("wordpress" in t for t in text_blobs)
        xmlrpc_finding = next((f for f in findings if "xml-rpc" in f.title.lower()), None)
        if has_wordpress and xmlrpc_finding:
            _append_note(
                xmlrpc_finding,
                "Cross-correlated: WhatWeb confirmed active WordPress CMS deployment.",
                confirm=True,
            )

        # 2. Exposed secrets / source files (.git, .env, backup, id_rsa) + web/API surface
        secret_findings = [
            f for f, t in zip(findings, text_blobs)
            if any(k in t for k in (".git", ".env", "id_rsa", "credentials", "backup.sql", "db.sql", "dump.sql"))
        ]
        if secret_findings and any(
            any(k in t for k in ("web", "http", "api", "admin", "login"))
            for t in text_blobs
        ):
            for sf in secret_findings:
                _append_note(
                    sf,
                    "Cross-correlated: Exposed secret/source artifact sits alongside active web/admin endpoints — rotate credentials immediately.",
                    confirm=True,
                )

        # 3. Exposed database/cache ports + SQLi / exposed config
        db_ports = [
            f for f, t in zip(findings, text_blobs)
            if any(k in t for k in ("mysql", "postgresql", "postgres", "mongodb", "redis", "mssql", "sql server", "elasticsearch"))
            and any(k in t for k in ("port", "exposed", "open"))
        ]
        has_sqli_or_config = any(
            any(k in t for k in ("sql injection", "sqli", ".env", "config.php", "wp-config"))
            for t in text_blobs
        )
        if db_ports and has_sqli_or_config:
            for dbf in db_ports:
                _append_note(
                    dbf,
                    "Cross-correlated: Network-reachable data store combined with injection or configuration exposure increases direct data-theft risk.",
                )

        # 4. Weak TLS / missing HSTS + cookie/login/session exposure
        has_tls_weakness = any(
            any(k in t for k in ("weak tls", "expired", "self-signed", "hsts", "strict-transport-security", "sslv3", "tls 1.0", "tls 1.1"))
            for t in text_blobs
        )
        for f, t in zip(findings, text_blobs):
            if has_tls_weakness and any(k in t for k in ("cookie", "session", "login", "admin")):
                _append_note(
                    f,
                    "Cross-correlated: Transport-layer weakness amplifies session/credential interception risk.",
                )

        # 5. Missing Content-Security-Policy + XSS finding
        has_missing_csp = any(
            "content-security-policy" in t or "missing csp" in t for t in text_blobs
        )
        if has_missing_csp:
            for f, t in zip(findings, text_blobs):
                if "xss" in t or "cross-site scripting" in t:
                    _append_note(
                        f,
                        "Cross-correlated: Missing Content-Security-Policy removes defense-in-depth against script execution.",
                    )

        # 6. Detected CMS/framework + CVE findings
        detected_techs = [
            tech for tech in ("wordpress", "drupal", "joomla", "apache", "nginx", "php", "tomcat", "jenkins", "spring")
            if any(tech in t and ("detect" in t or "banner" in t or "cms" in t or "server" in t) for t in text_blobs)
        ]
        if detected_techs:
            for f, t in zip(findings, text_blobs):
                if "cve-" in t or "known vulnerability" in t:
                    matched = [tech for tech in detected_techs if tech in t]
                    if matched:
                        _append_note(
                            f,
                            f"Cross-correlated: Fingerprint confirms affected stack ({', '.join(matched)}).",
                        )

        return findings

    @classmethod
    def prioritize(cls, findings: list[Finding]) -> list[Finding]:
        """Sort findings by risk: Critical first down to Informational."""
        return sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 5))

    @classmethod
    def calculate_risk_score(cls, findings: list[Finding]) -> dict[str, Any]:
        """
        Calculate an overall risk posture score (0 - 100) and severity breakdown.

        The rating is driven by the worst confirmed severity, so a single HIGH finding
        is reported as high risk instead of being averaged down to low risk.
        """
        breakdown = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "informational": 0,
        }

        total_weighted_points = 0.0
        worst: Severity | None = None
        for f in findings:
            sev_str = f.severity.value
            breakdown[sev_str] = breakdown.get(sev_str, 0) + 1
            total_weighted_points += SEVERITY_WEIGHTS.get(f.severity, 1.0)
            if worst is None or SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[worst]:
                worst = f.severity

        # Scale the weighted points onto 0-100, then hold the score at or above the
        # floor for the worst finding so score and rating tell the same story.
        raw_score = min(100.0, total_weighted_points * 10.0)
        if worst is not None:
            raw_score = max(raw_score, SEVERITY_SCORE_FLOOR[worst])

        rating = SEVERITY_RATING[worst] if worst is not None else "INFORMATIONAL / SECURE"

        return {
            "score": round(raw_score, 1),
            "rating": rating,
            "breakdown": breakdown,
            "total_findings": len(findings),
        }
