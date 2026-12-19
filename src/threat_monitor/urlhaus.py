from __future__ import annotations

import email.utils
import logging
import time
from datetime import datetime, timezone
from typing import Callable

import requests

from .models import Evidence, Indicator

logger = logging.getLogger(__name__)


def parse_retry_after(value: str | None, default: float = 2.0, maximum: float = 30.0) -> float:
    if not value:
        return default
    try:
        seconds = float(value.strip())
        if seconds < 0:
            return default
        return min(seconds, maximum)
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        seconds = (parsed - datetime.now(timezone.utc)).total_seconds()
        return min(max(seconds, 0.0), maximum)
    except (TypeError, ValueError, OverflowError, IndexError):
        return default


class URLhausClient:
    BASE_URL = "https://urlhaus-api.abuse.ch/v1"

    def __init__(
        self,
        auth_key: str,
        timeout: float = 15.0,
        retries: int = 2,
        session: requests.Session | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.auth_key = auth_key
        self.timeout = timeout
        self.retries = retries
        self.session = session or requests.Session()
        self.sleep = sleep

    def lookup(self, indicator: Indicator) -> Evidence:
        if indicator.type == "url":
            endpoint, payload = "url/", {"url": indicator.value}
        elif indicator.type == "domain":
            endpoint, payload = "host/", {"host": indicator.value}
        else:
            return Evidence("urlhaus", "unsupported", error="URLhaus host lookup expects a domain or URL")

        headers = {"Auth-Key": self.auth_key, "Content-Type": "application/x-www-form-urlencoded"}
        for attempt in range(self.retries + 1):
            try:
                response = self.session.post(
                    f"{self.BASE_URL}/{endpoint}",
                    data=payload,
                    headers=headers,
                    timeout=self.timeout,
                )
            except requests.RequestException as exc:
                if attempt < self.retries:
                    self.sleep(min(2 ** attempt, 8))
                    continue
                return Evidence("urlhaus", "error", error=str(exc))

            if response.status_code == 429 and attempt < self.retries:
                delay = parse_retry_after(response.headers.get("Retry-After"), default=min(2 ** attempt, 8))
                self.sleep(delay)
                continue
            if response.status_code >= 500 and attempt < self.retries:
                self.sleep(min(2 ** attempt, 8))
                continue
            try:
                response.raise_for_status()
                result = response.json()
            except (requests.RequestException, ValueError) as exc:
                return Evidence("urlhaus", "error", error=str(exc))
            if not isinstance(result, dict):
                return Evidence("urlhaus", "invalid_response", error="Expected JSON object")
            query_status = result.get("query_status")
            if query_status == "no_results":
                return Evidence("urlhaus", "no_results", score=0.0, malicious=False)
            if query_status == "ok":
                return Evidence("urlhaus", "ok", score=100.0, malicious=True, details=_safe_details(result))
            return Evidence(
                "urlhaus",
                "invalid_response",
                details={"query_status": query_status},
                error="Unexpected URLhaus query_status",
            )

        return Evidence("urlhaus", "error", error="Retry limit exceeded")


def _safe_details(result: dict) -> dict:
    allowed = ("url", "host", "url_status", "threat", "tags", "date_added", "blacklists")
    return {key: result[key] for key in allowed if key in result}
