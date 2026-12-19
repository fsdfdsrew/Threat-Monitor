from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

IndicatorType = Literal["ip", "domain", "url"]
IndicatorScope = Literal["public", "internal", "unknown"]


@dataclass(frozen=True)
class Indicator:
    value: str
    type: IndicatorType
    scope: IndicatorScope = "unknown"

    @property
    def key(self) -> tuple[str, str]:
        return self.type, self.value.lower()


@dataclass
class Evidence:
    provider: str
    status: str
    score: float | None = None
    malicious: bool | None = None
    details: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    @property
    def usable(self) -> bool:
        return self.status in {"ok", "no_results", "matched"} and self.score is not None


@dataclass
class Finding:
    indicator: Indicator
    risk_score: float | None
    verdict: str
    evidence: list[Evidence] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    recommended_action: str = "manual_review"


@dataclass
class AnalysisReport:
    generated_at: str
    source_file: str
    findings: list[Finding]
    events_read: int
    malformed_lines: int
    threshold: float

    @classmethod
    def create(
        cls,
        source_file: str,
        findings: list[Finding],
        events_read: int,
        malformed_lines: int,
        threshold: float,
    ) -> "AnalysisReport":
        return cls(
            generated_at=datetime.now(timezone.utc).isoformat(),
            source_file=source_file,
            findings=findings,
            events_read=events_read,
            malformed_lines=malformed_lines,
            threshold=threshold,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
