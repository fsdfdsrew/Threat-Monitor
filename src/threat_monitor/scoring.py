from __future__ import annotations

from dataclasses import dataclass

from .models import Evidence, Finding


@dataclass(frozen=True)
class Weights:
    virustotal: float = 0.40
    urlhaus: float = 0.35
    local_feed: float = 0.25

    def __post_init__(self) -> None:
        values = (self.virustotal, self.urlhaus, self.local_feed)
        if any(value < 0 for value in values):
            raise ValueError("Risk weights cannot be negative")
        if abs(sum(values) - 1.0) > 1e-9:
            raise ValueError("Risk weights must sum to 1.0")


DEFAULT_WEIGHTS = Weights()


def calculate_risk(evidence: list[Evidence], weights: Weights = DEFAULT_WEIGHTS) -> tuple[float | None, list[str]]:
    weight_by_provider = {
        "virustotal": weights.virustotal,
        "urlhaus": weights.urlhaus,
        "local_feed": weights.local_feed,
    }
    usable: list[tuple[float, float]] = []
    reasons: list[str] = []
    for item in evidence:
        if not item.usable:
            if item.error:
                reasons.append(f"{item.provider}: {item.error}")
            continue
        weight = weight_by_provider.get(item.provider, 0.0)
        if weight <= 0:
            continue
        score = min(100.0, max(0.0, float(item.score)))
        usable.append((score, weight))
        if item.malicious is True:
            reasons.append(f"{item.provider}: malicious indicator reported")
        elif item.malicious is False:
            reasons.append(f"{item.provider}: explicit clean/no-match result")

    total_weight = sum(weight for _, weight in usable)
    if total_weight <= 0:
        return None, reasons or ["No usable threat-intelligence evidence"]
    risk = sum(score * weight for score, weight in usable) / total_weight
    return round(risk, 2), reasons


def apply_score(finding: Finding, threshold: float, weights: Weights = DEFAULT_WEIGHTS) -> Finding:
    risk, reasons = calculate_risk(finding.evidence, weights)
    if risk is None:
        verdict = "unknown"
    elif risk >= threshold:
        verdict = "malicious"
    elif risk >= threshold * 0.5:
        verdict = "suspicious"
    else:
        verdict = "low_risk"
    finding.risk_score = risk
    finding.verdict = verdict
    finding.reasons = reasons
    return finding
