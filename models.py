"""Findings, indicators and risk scoring."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

REPORT_THRESHOLD = 20  # weaker findings are noise on their own

# Indicator kinds: a valid signature softens "location" evidence, never "behavior".
BEHAVIOR = "behavior"
LOCATION = "location"


@dataclass(frozen=True)
class Indicator:
    rule_id: str
    weight: int
    reason: str
    kind: str = BEHAVIOR


@dataclass
class Finding:
    category: str
    title: str
    indicators: list[Indicator] = field(default_factory=list)
    path: str | None = None          # file that gets hashed and signature-checked
    command: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    file: dict[str, Any] = field(default_factory=dict)
    score: int = 0

    def add(self, rule_id: str, weight: int, reason: str, kind: str = BEHAVIOR) -> None:
        if all(i.rule_id != rule_id for i in self.indicators):
            self.indicators.append(Indicator(rule_id, weight, reason, kind))

    @property
    def severity(self) -> str:
        return "high" if self.score >= 60 else "medium" if self.score >= 35 else "low"

    def compute_score(self) -> int:
        """Combine indicator weights with signature and VirusTotal context (0-100)."""
        signature = self.file.get("signature_status")
        total = 0.0
        breakdown: list[dict[str, Any]] = []
        for ind in self.indicators:
            softened = signature == "Valid" and ind.kind == LOCATION
            contributed = round(ind.weight * (0.4 if softened else 1.0))
            total += contributed
            breakdown.append({
                "rule_id": ind.rule_id,
                "indicator": ind.reason,
                "weight": ind.weight,
                "contributed": contributed,
                "kind": ind.kind,
                "signature_discount_applied": softened,
            })
        if self.indicators:
            if signature == "NotSigned":
                total += 20
                breakdown.append({"rule_id": "signature.not_signed", "indicator": "File is not signed",
                                  "weight": 20, "contributed": 20, "kind": "location",
                                  "signature_discount_applied": False})
            elif signature == "HashMismatch":
                total += 45
                breakdown.append({"rule_id": "signature.hash_mismatch", "indicator": "Authenticode hash mismatch",
                                  "weight": 45, "contributed": 45, "kind": "behavior",
                                  "signature_discount_applied": False})
            elif signature == "NotTrusted":
                total += 25
                breakdown.append({"rule_id": "signature.not_trusted", "indicator": "Signature is not trusted",
                                  "weight": 25, "contributed": 25, "kind": "location",
                                  "signature_discount_applied": False})
        hits = self.file.get("vt_malicious") or 0
        if hits >= 5:
            total += 60
            breakdown.append({"rule_id": "vt.malicious", "indicator": "VirusTotal malicious verdict",
                              "weight": 60, "contributed": 60, "kind": "behavior",
                              "signature_discount_applied": False})
        elif hits:
            total += 15
            breakdown.append({"rule_id": "vt.suspicious", "indicator": "VirusTotal detection",
                              "weight": 15, "contributed": 15, "kind": "behavior",
                              "signature_discount_applied": False})
        self.details["_score_breakdown"] = breakdown
        self.score = min(100, round(total))
        return self.score

    def to_dict(self) -> dict[str, Any]:
        return {
            "risk_score": self.score,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "path": self.path,
            "command": self.command,
            "reasons": [
                {
                    "rule_id": i.rule_id,
                    "weight": i.weight,
                    "reason": i.reason,
                    "kind": i.kind,
                    "signature_discount_applied": (
                        self.file.get("signature_status") == "Valid" and i.kind == LOCATION
                    ),
                    "contributed_weight": round(
                        i.weight * (0.4 if self.file.get("signature_status") == "Valid" and i.kind == LOCATION else 1)
                    ),
                }
                for i in self.indicators
            ],
            "file": self.file,
            "details": self.details,
        }
