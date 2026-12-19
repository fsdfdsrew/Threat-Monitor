from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from .config import Settings
from .engine import analyze_indicators
from .local_feed import LocalThreatFeed
from .reporter import print_summary, write_csv_report, write_json_report, write_verdict_chart
from .suricata import extract_indicators, read_eve
from .urlhaus import URLhausClient
from .virustotal import VirusTotalClient
from .models import AnalysisReport


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Analyze Suricata EVE logs with threat-intelligence sources")
    parser.add_argument("--eve", type=Path, help="Path to Suricata eve.json (JSON Lines)")
    parser.add_argument("--feed", type=Path, help="Path to local JSON threat-intelligence feed")
    parser.add_argument("--output", type=Path, help="Directory for JSON reports")
    parser.add_argument("--threshold", type=float, help="Risk threshold from 0 to 100")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging")
    return parser


def run(settings: Settings) -> Path:
    if not 0 <= settings.threshold <= 100:
        raise ValueError("threshold must be between 0 and 100")
    events, events_read, malformed = read_eve(settings.eve_path)
    indicators = extract_indicators(events)
    feed = LocalThreatFeed(settings.feed_path)

    vt_client = (
        VirusTotalClient(settings.virustotal_api_key, timeout=settings.timeout)
        if settings.virustotal_api_key
        else None
    )
    urlhaus_client = (
        URLhausClient(
            settings.urlhaus_auth_key,
            timeout=settings.timeout,
            retries=settings.retries,
        )
        if settings.urlhaus_auth_key
        else None
    )

    findings = analyze_indicators(
        indicators,
        local_feed=feed,
        virustotal_client=vt_client,
        urlhaus_client=urlhaus_client,
        threshold=settings.threshold,
    )
    report = AnalysisReport.create(
        source_file=str(settings.eve_path),
        findings=findings,
        events_read=events_read,
        malformed_lines=malformed,
        threshold=settings.threshold,
    )
    destination = write_json_report(report, settings.output_dir)
    csv_path = write_csv_report(report, settings.output_dir)
    chart = write_verdict_chart(report, settings.output_dir)
    print_summary(report)
    print(f"JSON report: {destination}")
    print(f"CSV report: {csv_path}")
    print(f"Verdict chart: {chart}")
    return destination


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    settings = Settings.from_env()
    if args.eve is not None:
        settings = _replace(settings, eve_path=args.eve)
    if args.feed is not None:
        settings = _replace(settings, feed_path=args.feed)
    if args.output is not None:
        settings = _replace(settings, output_dir=args.output)
    if args.threshold is not None:
        if not 0 <= args.threshold <= 100:
            parser.error("--threshold must be between 0 and 100")
        settings = _replace(settings, threshold=args.threshold)

    try:
        run(settings)
    except (OSError, ValueError) as exc:
        logging.error("Threat monitor failed: %s", exc)
        return 1
    return 0


def _replace(settings: Settings, **changes) -> Settings:
    values = settings.__dict__.copy()
    values.update(changes)
    return Settings(**values)


if __name__ == "__main__":
    sys.exit(main())
