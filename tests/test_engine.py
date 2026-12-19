from threat_monitor.engine import analyze_indicators
from threat_monitor.models import Evidence, Indicator


class FakeFeed:
    def lookup(self, indicator):
        return Evidence("local_feed", "no_match", score=None)


class FakeVirusTotal:
    def __init__(self):
        self.lookups = []

    def lookup(self, indicator):
        self.lookups.append(indicator.value)
        return Evidence("virustotal", "ok", score=100, malicious=True)


class FakeURLhaus:
    def __init__(self):
        self.lookups = []

    def lookup(self, indicator):
        self.lookups.append(indicator.value)
        return Evidence("urlhaus", "no_results", score=0, malicious=False)


def test_private_ip_never_sent_to_external_services():
    vt = FakeVirusTotal()
    uh = FakeURLhaus()
    indicators = [
        Indicator("192.168.1.7", "ip", "internal"),
        Indicator("8.8.8.8", "ip", "public"),
    ]
    analyze_indicators(indicators, FakeFeed(), vt, uh)
    assert vt.lookups == ["8.8.8.8"]
    assert uh.lookups == []
