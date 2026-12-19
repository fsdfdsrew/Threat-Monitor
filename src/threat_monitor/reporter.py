from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

from .models import AnalysisReport


def write_json_report(report: AnalysisReport, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    compact_timestamp = report.generated_at.replace(":", "-").replace("+", "_")
    destination = output_dir / f"threat-report-{compact_timestamp}.json"
    temporary = destination.with_suffix(destination.suffix + ".tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(report.to_dict(), handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    temporary.replace(destination)
    return destination


def findings_dataframe(report: AnalysisReport) -> pd.DataFrame:
    """Собирает findings в pandas DataFrame для агрегации, CSV и графика."""
    rows = []
    for finding in report.findings:
        rows.append({
            "indicator": finding.indicator.value,
            "type": finding.indicator.type,
            "scope": finding.indicator.scope,
            "risk_score": finding.risk_score,
            "verdict": finding.verdict,
            "recommended_action": finding.recommended_action,
            "reasons": "; ".join(finding.reasons),
        })
    columns = [
        "indicator", "type", "scope", "risk_score",
        "verdict", "recommended_action", "reasons",
    ]
    return pd.DataFrame(rows, columns=columns)


def write_csv_report(report: AnalysisReport, output_dir: Path) -> Path:
    """CSV-отчёт через pandas.to_csv."""
    output_dir.mkdir(parents=True, exist_ok=True)
    compact_timestamp = report.generated_at.replace(":", "-").replace("+", "_")
    destination = output_dir / f"threat-report-{compact_timestamp}.csv"
    findings_dataframe(report).to_csv(destination, index=False)
    return destination


def write_verdict_chart(report: AnalysisReport, output_dir: Path) -> Path:
    """PNG-график распределения вердиктов на основе pandas + matplotlib."""
    output_dir.mkdir(parents=True, exist_ok=True)
    df = findings_dataframe(report)
    order = ["malicious", "suspicious", "low_risk", "unknown"]
    if df.empty:
        counts = pd.Series([0, 0, 0, 0], index=order)
    else:
        counts = (
            df["verdict"]
            .value_counts()
            .reindex(order)
            .fillna(0)
            .astype(int)
        )

    colors = ["#c62828", "#ef6c00", "#2e7d32", "#616161"]
    ax = counts.plot(kind="bar", color=colors, figsize=(7, 4))
    ax.set_title("Распределение вердиктов")
    ax.set_ylabel("Количество индикаторов")
    for container in ax.containers:
        ax.bar_label(container)
    plt.tight_layout()
    destination = output_dir / "verdicts.png"
    plt.savefig(destination)
    plt.close()
    return destination


def print_summary(report: AnalysisReport) -> None:
    print("\nThreat monitoring summary")
    print("-" * 28)
    print(f"Events read:       {report.events_read}")
    print(f"Malformed lines:   {report.malformed_lines}")
    print(f"Indicators:        {len(report.findings)}")
    df = findings_dataframe(report)
    if df.empty:
        for verdict in ("malicious", "suspicious", "low_risk", "unknown"):
            print(f"{verdict.title():<18}0")
    else:
        counts = df["verdict"].value_counts()
        for verdict in ("malicious", "suspicious", "low_risk", "unknown"):
            print(f"{verdict.title():<18}{int(counts.get(verdict, 0))}")
    print(f"Threshold:         {report.threshold:.1f}")