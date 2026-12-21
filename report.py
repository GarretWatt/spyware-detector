"""JSON report and plain-text console summary."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import Finding


def write_json(path: Path, metadata: dict[str, Any], findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    document = {"metadata": metadata, "findings": [f.to_dict() for f in findings]}
    path.write_text(json.dumps(document, indent=2), encoding="utf-8")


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
