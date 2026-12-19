from __future__ import annotations

import ipaddress
import json
import logging
from collections.abc import Iterable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

from .models import Indicator

logger = logging.getLogger(__name__)


def read_eve(path: Path) -> tuple[list[dict], int, int]:
    events: list[dict] = []
    malformed = 0
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                logger.warning("Skipping malformed EVE JSON at line %d", line_number)
                continue
            if isinstance(event, dict):
                events.append(event)
            else:
                malformed += 1
                logger.warning("Skipping non-object EVE entry at line %d", line_number)
    return events, len(events), malformed


def classify_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except ValueError:
        return "unknown"
    return "public" if address.is_global else "internal"


def _add_ip(value: object, found: dict[tuple[str, str], Indicator]) -> None:
    if not isinstance(value, str):
        return
    candidate = value.strip()
    if not candidate:
        return
    try:
        address = ipaddress.ip_address(candidate)
    except ValueError:
        return
    normalized = str(address)
    indicator = Indicator(normalized, "ip", classify_ip(normalized))
    found[indicator.key] = indicator


def _normalise_domain(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower().rstrip(".")
    if not candidate:
        return None
    if "://" in candidate:
        candidate = urlsplit(candidate).hostname or ""
    candidate = candidate.strip("[]")
    if not candidate or "." not in candidate or " " in candidate:
        return None
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    if len(candidate) > 253 or any(not part or len(part) > 63 for part in candidate.split(".")):
        return None
    return candidate


def _add_domain(value: object, found: dict[tuple[str, str], Indicator]) -> None:
    domain = _normalise_domain(value)
    if domain:
        indicator = Indicator(domain, "domain", "unknown")
        found[indicator.key] = indicator


def _add_url(value: object, found: dict[tuple[str, str], Indicator]) -> None:
    if not isinstance(value, str):
        return
    candidate = value.strip()
    if not candidate:
        return
    if not candidate.startswith(("http://", "https://")):
        return
    parsed = urlsplit(candidate)
    if not parsed.hostname:
        return
    indicator = Indicator(candidate, "url", "unknown")
    found[indicator.key] = indicator
    _add_domain(parsed.hostname, found)


def extract_indicators(events: Iterable[dict]) -> list[Indicator]:
    found: dict[tuple[str, str], Indicator] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        _add_ip(event.get("src_ip"), found)
        _add_ip(event.get("dest_ip"), found)

        dns = event.get("dns")
        if isinstance(dns, dict):
            _add_domain(dns.get("rrname"), found)
            for answer in dns.get("answers", []) if isinstance(dns.get("answers"), list) else []:
                if isinstance(answer, dict):
                    _add_domain(answer.get("rdata"), found)

        tls = event.get("tls")
        if isinstance(tls, dict):
            _add_domain(tls.get("sni"), found)

        http = event.get("http")
        if isinstance(http, dict):
            _add_domain(http.get("hostname"), found)
            _add_url(http.get("url"), found)
        _add_url(event.get("url"), found)

    return sorted(found.values(), key=lambda item: (item.type, item.value))
