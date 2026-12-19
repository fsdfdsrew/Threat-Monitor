import json

from threat_monitor.local_feed import LocalThreatFeed
from threat_monitor.models import Indicator


def test_explicit_malicious_false_is_a_clean_match(tmp_path):
    feed_path = tmp_path / "feed.json"
    feed_path.write_text(json.dumps({"indicators": [
        {"value": "safe.example", "type": "domain", "malicious": False}
    ]}), encoding="utf-8")
    feed = LocalThreatFeed(feed_path)

    evidence = feed.lookup(Indicator("safe.example", "domain"))

    assert evidence.status == "matched"
    assert evidence.malicious is False
    assert evidence.score == 0


def test_missing_indicator_is_not_fabricated_as_clean(tmp_path):
    feed_path = tmp_path / "feed.json"
    feed_path.write_text('{"indicators": []}', encoding="utf-8")
    evidence = LocalThreatFeed(feed_path).lookup(Indicator("missing.example", "domain"))
    assert evidence.status == "no_match"
    assert evidence.score is None
