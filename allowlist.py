"""JSON allowlist. File-identity entries never hide suspicious *behaviour*."""
from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from .models import LOCATION, Finding
from .rules import expand_env

KEYS = ("sha256", "paths", "signers", "extension_ids", "rules",
        "defender_exclusions", "bits_domains")


class Allowlist:
    def __init__(self, data: dict[str, Any] | None = None) -> None:
        data = data or {}
        unknown = [k for k in data if k not in KEYS and not k.startswith("_")]
        if unknown:
            raise ValueError(f"unknown allowlist key(s): {', '.join(unknown)}")
        for key in KEYS:
            if not isinstance(data.get(key, []), list):
                raise ValueError(f"allowlist '{key}' must be a list")
        self.data = {k: data.get(k, []) for k in KEYS}

    @classmethod
    def load(cls, path: Path) -> "Allowlist":
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError("allowlist must be a JSON object")
        return cls(data)

    def validation_warnings(self) -> list[str]:
        warnings: list[str] = []
        broad = re.compile(r"^[A-Za-z]:[\\/]\*$")
        for key in ("paths", "sha256", "signers", "rules"):
            for value in self.data[key]:
                text = str(value if key != "rules" else value.get("contains", ""))
                if key == "paths" and broad.match(text):
                    warnings.append(f"Allowlist '{key}' has overly broad wildcard: {text}")
                if key == "rules" and isinstance(value, dict):
                    if not value.get("rule_id") or not value.get("contains"):
                        warnings.append("Allowlist rule entries require both 'rule_id' and 'contains'")
        return warnings

    def bits_domain_allowed(self, host: str) -> bool:
        host = host.lower()
        return any(host == d.lower() or host.endswith("." + d.lower())
                   for d in self.data["bits_domains"])

    def suppresses(self, finding: Finding) -> bool:
        # Explicit rule exceptions: {"rule_id": "...", "contains": "..."}.
        # Every indicator on the finding must be excepted.
        haystack = f"{finding.title} {finding.path} {finding.command}".lower()
        excepted = {
            r["rule_id"] for r in self.data["rules"]
            if r.get("rule_id") and r.get("contains")
            and expand_env(r["contains"]).lower() in haystack
        }
        if finding.indicators and all(i.rule_id in excepted for i in finding.indicators):
            return True

        if (finding.category == "defender_exclusion"
                and any(i.kind == LOCATION for i in finding.indicators)):
            value = str(finding.details.get("value", "")).lower()
            return any(value == expand_env(v).lower() for v in self.data["defender_exclusions"])

        # Path, hash and signer entries only cover location-type evidence.
        if any(i.kind != LOCATION for i in finding.indicators):
            return False
        if finding.file.get("signature_status") == "HashMismatch":
            return False
        if finding.file.get("sha256") in [h.lower() for h in self.data["sha256"]]:
            return True
        path = (finding.path or "").lower()
        if path and any(fnmatch.fnmatchcase(path, expand_env(p).lower()) for p in self.data["paths"]):
            return True
        return (finding.file.get("signature_status") == "Valid"
                and finding.file.get("signer") in self.data["signers"])
