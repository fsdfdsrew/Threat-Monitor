from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    eve_path: Path = Path("eve.json")
    feed_path: Path = Path("data/local_feed.json")
    output_dir: Path = Path("output")
    virustotal_api_key: str | None = None
    urlhaus_auth_key: str | None = None
    threshold: float = 70.0
    timeout: float = 15.0
    retries: int = 2

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            eve_path=Path(os.getenv("THREAT_MONITOR_EVE", "./eve.json")),
            feed_path=Path(os.getenv("THREAT_MONITOR_FEED", "./data/local_feed.json")),
            output_dir=Path(os.getenv("THREAT_MONITOR_OUTPUT", "./output")),
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY") or None,
            urlhaus_auth_key=os.getenv("URLHAUS_AUTH_KEY") or None,
            threshold=_float_env("THREAT_MONITOR_THRESHOLD", 70.0, minimum=0, maximum=100),
            timeout=_float_env("THREAT_MONITOR_TIMEOUT", 15.0, minimum=0.1),
            retries=_int_env("THREAT_MONITOR_RETRIES", 2, minimum=0, maximum=8),
        )


def _float_env(name: str, default: float, minimum: float, maximum: float | None = None) -> float:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be a number") from exc
    if value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


def _int_env(name: str, default: int, minimum: int, maximum: int | None = None) -> int:
    raw = os.getenv(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum or (maximum is not None and value > maximum):
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value
