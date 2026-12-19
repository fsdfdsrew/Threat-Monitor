import pytest

from threat_monitor.models import Evidence, Finding, Indicator
from threat_monitor.scoring import DEFAULT_WEIGHTS, Weights, apply_score, calculate_risk
from threat_monitor.virustotal import virustotal_risk_score


def test_default_weights_sum_to_one():
    assert DEFAULT_WEIGHTS.virustotal + DEFAULT_WEIGHTS.urlhaus + DEFAULT_WEIGHTS.local_feed == pytest.approx(1.0)


def test_invalid_weights_are_rejected():
    with pytest.raises(ValueError):
        Weights(0.4, 0.4, 0.4)


def test_virustotal_zero_total_is_not_clean_result():
    score, error = virustotal_risk_score({"malicious": 0, "suspicious": 0})
    assert score is None
    assert "zero" in error


def test_virustotal_stats_are_validated():
    score, error = virustotal_risk_score({"malicious": -1})
    assert score is None
    assert "Invalid" in error


def test_risk_renormalizes_only_usable_sources():
    evidence = [
        Evidence("virustotal", "invalid_stats", score=None),
        Evidence("urlhaus", "no_results", score=0, malicious=False),
        Evidence("local_feed", "matched", score=100, malicious=True),
    ]
    risk, _ = calculate_risk(evidence)
    expected = (0 * 0.35 + 100 * 0.25) / (0.35 + 0.25)
    assert risk == pytest.approx(expected, abs=0.01)


def test_no_usable_sources_produces_unknown_verdict():
    finding = Finding(Indicator("203.0.113.5", "ip", "unknown"), None, "unknown", [
        Evidence("virustotal", "invalid_stats", score=None)
    ])
    apply_score(finding, 70)
    assert finding.risk_score is None
    assert finding.verdict == "unknown"
