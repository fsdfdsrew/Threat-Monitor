from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from .models import Evidence, Indicator

logger = logging.getLogger(__name__)


class LocalThreatFeed:
    def __init__(self, path: Path):
        self.path = path
        self._records: dict[tuple[str, str], dict[str, Any]] = {}
        self.load()

    def load(self) -> None:
        self._records.clear()
        if not self.path.exists():
            logger.info("Local threat feed not found; continuing without it: %s", self.path)
            return
        with self.path.open("r", encoding="utf-8") as handle:
            raw = json.load(handle)
        entries = raw.get("indicators", []) if isinstance(raw, dict) else raw
        if not isinstance(entries, list):
            raise ValueError("Local feed must be a JSON list or an object with an 'indicators' list")

        for index, record in enumerate(entries):
            if not isinstance(record, dict):
                logger.warning("Ignoring local feed entry %d: expected object", index)
                continue
            value = record.get("value")
            indicator_type = record.get("type")
            malicious = record.get("malicious")
            if not isinstance(value, str) or indicator_type not in {"ip", "domain", "url"}:
                logger.warning("Ignoring invalid local feed entry %d", index)
                continue
            if not isinstance(malicious, bool):
                logger.warning("Ignoring local feed entry %d: malicious must be boolean", index)
                continue
            self._records[(indicator_type, value.strip().lower())] = record

    def lookup(self, indicator: Indicator) -> Evidence:
        record = self._records.get(indicator.key)
        if record is None:
            return Evidence(provider="local_feed", status="no_match", score=None)
        malicious = record["malicious"]
        return Evidence(
            provider="local_feed",
            status="matched",
            score=100.0 if malicious else 0.0,
            malicious=malicious,
            details={
                key: record.get(key)
                for key in ("source", "confidence", "description")
                if key in record
            },
        )
