from __future__ import annotations

from collections.abc import Iterable

from .local_feed import LocalThreatFeed
from .models import Finding, Indicator
from .responder import Responder
from .scoring import apply_score


def analyze_indicators(
    indicators: Iterable[Indicator],
    local_feed: LocalThreatFeed,
    virustotal_client=None,
    urlhaus_client=None,
    threshold: float = 70.0,
) -> list[Finding]:
    findings: list[Finding] = []
    responder = Responder(threshold)

    for indicator in indicators:
        evidence = [local_feed.lookup(indicator)]
        external_lookup_allowed = not (indicator.type == "ip" and indicator.scope != "public")
        if external_lookup_allowed and virustotal_client is not None:
            evidence.append(virustotal_client.lookup(indicator))
        if external_lookup_allowed and urlhaus_client is not None and indicator.type in {"domain", "url"}:
            evidence.append(urlhaus_client.lookup(indicator))

        finding = apply_score(Finding(indicator, None, "unknown", evidence), threshold)
        responder.evaluate(finding)
        findings.append(finding)

    return findings
