from threat_monitor.suricata import classify_ip, extract_indicators


def test_private_ip_is_classified_internal():
    assert classify_ip("192.168.1.10") == "internal"
    assert classify_ip("127.0.0.1") == "internal"


def test_global_ip_is_classified_public():
    assert classify_ip("8.8.8.8") == "public"


def test_extracts_ip_domain_and_url():
    events = [{
        "src_ip": "192.168.1.20",
        "dest_ip": "8.8.8.8",
        "dns": {"rrname": "Example.COM."},
        "http": {"hostname": "www.example.com", "url": "http://www.example.com/path"},
        "tls": {"sni": "secure.example.com"},
    }]
    found = extract_indicators(events)
    by_key = {(item.type, item.value): item for item in found}
    assert by_key[("ip", "192.168.1.20")].scope == "internal"
    assert by_key[("ip", "8.8.8.8")].scope == "public"
    assert ("domain", "example.com") in by_key
    assert ("domain", "www.example.com") in by_key
    assert ("domain", "secure.example.com") in by_key
    assert ("url", "http://www.example.com/path") in by_key


def test_read_eve_skips_and_counts_malformed_lines(tmp_path):
    from threat_monitor.suricata import read_eve

    eve = tmp_path / "eve.json"
    eve.write_text('{"event_type":"dns"}\nnot-json\n[]\n', encoding="utf-8")
    events, read_count, malformed = read_eve(eve)
    assert len(events) == 1
    assert read_count == 1
    assert malformed == 2
