from __future__ import annotations

import base64
import logging
from typing import Any

import requests

from .models import Evidence, Indicator

logger = logging.getLogger(__name__)


class VirusTotalClient:
    BASE_URL = "https://www.virustotal.com/api/v3"
    PATHS = {"ip": "ip_addresses", "domain": "domains"}

    def __init__(self, api_key: str, timeout: float = 15.0, session: requests.Session | None = None):
        self.api_key = api_key
        self.timeout = timeout
        self.session = session or requests.Session()

    @staticmethod
    def url_id(url: str) -> str:
        return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

    def lookup(self, indicator: Indicator) -> Evidence:
        if indicator.type == "url":
            resource = f"urls/{self.url_id(indicator.value)}"
        else:
            resource_type = self.PATHS.get(indicator.type)
            if resource_type is None:
                return Evidence("virustotal", "unsupported", error="Unsupported indicator type")
            resource = f"{resource_type}/{indicator.value}"

        try:
            response = self.session.get(
                f"{self.BASE_URL}/{resource}",
                headers={"x-apikey": self.api_key},
                timeout=self.timeout,
            )
            if response.status_code == 404:
                return Evidence("virustotal", "no_data", details={"http_status": 404})
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as exc:
            logger.warning("VirusTotal lookup failed for %s: %s", indicator.value, exc)
            return Evidence("virustotal", "error", error=str(exc))
        except (ValueError, TypeError) as exc:
            return Evidence("virustotal", "invalid_response", error=str(exc))

        attributes = payload.get("data", {}).get("attributes", {}) if isinstance(payload, dict) else {}
        stats = attributes.get("last_analysis_stats")
        score, error = virustotal_risk_score(stats)
        if score is None:
            return Evidence(
                "virustotal",
                "invalid_stats",
                details={"last_analysis_stats": stats},
                error=error,
            )
        malicious = int(stats.get("malicious", 0)) > 0
        return Evidence(
            provider="virustotal",
            status="ok",
            score=score,
            malicious=malicious,
            details={"last_analysis_stats": stats},
        )


def virustotal_risk_score(stats: Any) -> tuple[float | None, str | None]:
    if not isinstance(stats, dict):
        return None, "Missing or malformed last_analysis_stats"
    keys = ("malicious", "suspicious", "undetected", "harmless", "timeout", "confirmed-timeout", "failure", "type-unsupported")
    values: dict[str, int] = {}
    for key in keys:
        raw = stats.get(key, 0)
        if isinstance(raw, bool) or not isinstance(raw, int) or raw < 0:
            return None, f"Invalid VirusTotal statistic: {key}"
        values[key] = raw
    total = sum(values.values())
    if total == 0:
        return None, "VirusTotal returned zero completed/available engine results"
    weighted_detections = values["malicious"] + 0.5 * values["suspicious"]
    return round(min(100.0, weighted_detections / total * 100.0), 2), None
