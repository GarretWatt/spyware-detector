"""JSON report and plain-text console summary."""
from __future__ import annotations

import json
import html
import re
from pathlib import Path
from typing import Any

from .models import Finding


def write_json(path: Path, metadata: dict[str, Any], findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"metadata": metadata, "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")


_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*)(?:bearer\s+)?[^\s,;]+"),
    re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"""(?i)(--(?:password|passwd|pwd|token|api[-_]key)\s*(?:=|\s)\s*["']?)[^ \t\r\n,"']+["']?"""),
    re.compile(r"(?i)((?:api[_-]?key|token|secret|password|passwd|pwd)\s*[=:]\s*)[^\s,'\"]+"),
    re.compile(r"(?i)(--(?:password|passwd|pwd|token|api[-_]key)\s*[= ]\s*)[^\s,'\"]+"),
)


def redact_text(text: str | None) -> str | None:
    if text is None:
        return None
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub(lambda m: (m.group(1) + "[REDACTED]")
                               if m.lastindex and m.lastindex >= 1 else "[REDACTED]", redacted)
    return redacted


def redact_command(text: str | None) -> str | None:
    return redact_text(text)


def finding_fingerprint(finding: Finding) -> str:
    payload = {
        "category": finding.category,
        "title": finding.title,
        "path": finding.path,
        "command": finding.command,
        "details": finding.details,
    }
    return json.dumps(payload, sort_keys=True, default=str)


def diff_findings(baseline: dict[str, Any], findings: list[Finding]) -> list[Finding]:
    previous = {}
    for item in baseline.get("findings", []) if isinstance(baseline, dict) else []:
        if not isinstance(item, dict):
            continue
        key = json.dumps({
            "category": item.get("category"), "title": item.get("title"),
            "path": item.get("path"), "command": item.get("command"),
        }, sort_keys=True)
        previous[key] = item
    changed = []
    for finding in findings:
        identity = json.dumps({
            "category": finding.category, "title": finding.title,
            "path": finding.path, "command": finding.command,
        }, sort_keys=True)
        old = previous.get(identity)
        current = finding.to_dict()
        if old is None or old != current:
            changed.append(finding)
    return changed


def write_report(path: Path, report_format: str, metadata: dict[str, Any],
                 findings: list[Finding]) -> None:
    if report_format == "json":
        write_json(path, metadata, findings)
    elif report_format == "md":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(markdown_report(metadata, findings), encoding="utf-8")
    elif report_format == "html":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(html_report(metadata, findings), encoding="utf-8")
    else:
        raise ValueError("format must be json, md, or html")


def _finding_rows(findings: list[Finding]) -> list[str]:
    rows = []
    for finding in findings:
        reasons = "; ".join(r.reason for r in finding.indicators) or "Score context"
        signer = finding.file.get("signer") or "unknown/not applicable"
        rule_ids = ", ".join(r.rule_id for r in finding.indicators) or "none"
        rows.append(
            f"- **{finding.title}** ({finding.category}) - score {finding.score}/100\n"
            f"  - Why flagged: {reasons}\n"
            f"  - Signer: {signer}\n"
            f"  - Rule IDs: {rule_ids}\n"
            f"  - Manual verification: inspect the path, signature, command, persistence source, "
            f"and recent system changes; submit the SHA-256 only if authorized.")
    return rows


def markdown_report(metadata: dict[str, Any], findings: list[Finding]) -> str:
    lines = ["# Windows Spyware Detector Triage Report",
             f"- Host: {metadata.get('hostname', 'unknown')}",
             f"- Scan: {metadata.get('timestamp', 'unknown')}",
             f"- Risky findings: {len(findings)}", ""]
    for severity in ("high", "medium", "low"):
        group = [f for f in findings if f.severity == severity]
        lines.append(f"## {severity.title()} severity")
        lines += _finding_rows(group) if group else ["No findings."]
        lines.append("")
    return "\n".join(lines)


def html_report(metadata: dict[str, Any], findings: list[Finding]) -> str:
    sections = []
    for severity in ("high", "medium", "low"):
        group = [f for f in findings if f.severity == severity]
        items = []
        for finding in group:
            reasons = "; ".join(r.reason for r in finding.indicators) or "Score context"
            signer = finding.file.get("signer") or "unknown/not applicable"
            rule_ids = ", ".join(r.rule_id for r in finding.indicators) or "none"
            items.append("<li><strong>{}</strong> ({}, score {}/100)"
                         "<br>Why: {}<br>Signer: {}<br>Rule IDs: {}"
                         "<br>Manual verification: inspect path, signature, command, persistence source, "
                         "and recent system changes.</li>".format(
                             html.escape(finding.title), html.escape(finding.category), finding.score,
                             html.escape(reasons), html.escape(str(signer)), html.escape(rule_ids)))
        if not items:
            items = ["<li>No findings.</li>"]
        sections.append(f"<section><h2>{severity.title()} severity</h2><ul>{''.join(items)}</ul></section>")
    return ("<!doctype html><html><head><meta charset=\"utf-8\"><title>Spyware Detector Report</title>"
            "<style>body{font-family:sans-serif;max-width:900px;margin:2rem auto}"
            "section{border-left:4px solid #999;padding-left:1rem;margin:1rem 0}"
            "li{margin:.5rem 0}</style></head><body>"
            "<h1>Windows Spyware Detector Triage Report</h1>"
            f"<p>Host: {html.escape(str(metadata.get('hostname', 'unknown')))} | "
            f"Scan: {html.escape(str(metadata.get('timestamp', 'unknown')))}</p>"
            + "".join(sections) + "</body></html>")


def _cell(text: str, width: int) -> str:
    # Strip control characters: names come from untrusted sources.
    clean = "".join(c if c.isprintable() else "?" for c in text)
    return (clean if len(clean) <= width else clean[: width - 3] + "...").ljust(width)


def console_table(findings: list[Finding], limit: int = 25) -> str:
    if not findings:
        return "No findings at or above the reporting threshold."
    lines = [f"{'SCORE':<6}{'SEVERITY':<9}{'CATEGORY':<20}{'ITEM':<40}TOP REASON",
             "-" * 110]
    for f in findings[:limit]:
        top = max(f.indicators, key=lambda i: i.weight, default=None)
        lines.append(f"{f.score:<6}{f.severity:<9}{_cell(f.category, 19)} "
                     f"{_cell(f.title if len(f.title) <= 39 else '...' + f.title[-36:], 39)} "
                     f"{_cell(top.reason if top else 'VirusTotal detection', 48).rstrip()}")
    if len(findings) > limit:
        lines.append(f"... {len(findings) - limit} more in the JSON report")
    return "\n".join(lines)
