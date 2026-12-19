from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

from threat_monitor.urlhaus import parse_retry_after


def test_retry_after_numeric():
    assert parse_retry_after("5") == 5


def test_retry_after_caps_large_delay():
    assert parse_retry_after("999", maximum=10) == 10


def test_retry_after_invalid_falls_back_without_raising():
    assert parse_retry_after("not-a-date") == 2


def test_retry_after_negative_falls_back():
    assert parse_retry_after("-4", default=3) == 3


def test_retry_after_http_date():
    future = datetime.now(timezone.utc) + timedelta(seconds=12)
    result = parse_retry_after(format_datetime(future))
    assert 0 <= result <= 12
