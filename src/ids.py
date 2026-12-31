"""Hybrid AI-Powered Intrusion Detection System (CLI & runner)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import pandas as pd

from anomaly_detector import AnomalyDetector
from signature_detector import SignatureDetector

DEFAULT_RULES = Path(__file__).resolve().parent.parent / "rules" / "signatures.json"


def load_events(path: str | Path) -> pd.DataFrame:
    """Load event logs from a CSV or JSON file."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    suffix = file_path.suffix.lower()
    if suffix == ".csv":
        return pd.read_csv(file_path)
    if suffix == ".json":
        data = json.loads(file_path.read_text(encoding="utf-8"))
        return pd.DataFrame(data)
    raise ValueError(f"Unsupported file format '{suffix}'. Use .csv or .json.")


def run_hybrid_scan(
    events_df: pd.DataFrame,
    rules_path: str | Path = DEFAULT_RULES,
    baseline_df: pd.DataFrame | None = None,
    contamination: float = 0.05,
) -> dict[str, Any]:
    """Run both signature-based and anomaly-based detectors on events_df."""
    sig_detector = SignatureDetector.from_file(rules_path)
    sig_alerts = sig_detector.scan(events_df.to_dict(orient="records"))

    training_df = baseline_df if baseline_df is not None else events_df
    anom_detector = AnomalyDetector(contamination=contamination).fit(training_df)
    anom_alerts = anom_detector.scan(events_df)

    combined = [a.to_dict() for a in sig_alerts] + [a.to_dict() for a in anom_alerts]
    combined.sort(key=lambda item: (item["event_index"], item["detector"]))

    flagged_indices = {item["event_index"] for item in combined}
    return {
        "total_events": int(len(events_df)),
        "flagged_events": len(flagged_indices),
        "signature_alerts": len(sig_alerts),
        "anomaly_alerts": len(anom_alerts),
        "alerts": combined,
    }


def format_report(result: dict[str, Any]) -> str:
    """Render a concise terminal report."""
    lines = [
        "=" * 72,
        "  AI-POWERED IDS // HYBRID DETECTION REPORT",
        "=" * 72,
        f"  Total Events      : {result['total_events']}",
        f"  Flagged Events    : {result['flagged_events']}",
        f"  Signature Alerts  : {result['signature_alerts']}",
        f"  Anomaly Alerts    : {result['anomaly_alerts']}",
        "-" * 72,
    ]
    if not result["alerts"]:
        lines.append("  No alerts triggered.")
    else:
        for alert in result["alerts"]:
            detail = (
                f"{alert['rule_id']} ({alert['evidence']})"
                if alert["detector"] == "signature"
                else f"score={alert['anomaly_score']}"
            )
            lines.append(
                f"  [evt #{alert['event_index']:02d}] "
                f"[{alert['severity']:<8}] "
                f"[{alert['detector']:<9}] "
                f"{alert['src_ip']}:{alert['dst_port']} — {alert['name']} | {detail}"
            )
    lines.append("=" * 72)
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hybrid signature-based and anomaly-based Intrusion Detection System."
    )
    parser.add_argument("--input", required=True, help="Path to events file (.csv or .json).")
    parser.add_argument(
        "--baseline",
        default=None,
        help="Optional baseline normal-traffic file (.csv or .json) to fit IsolationForest.",
    )
    parser.add_argument(
        "--rules",
        default=str(DEFAULT_RULES),
        help="Path to JSON signature rules file.",
    )
    parser.add_argument(
        "--contamination",
        type=float,
        default=0.05,
        help="Expected anomaly fraction for IsolationForest (default: 0.05).",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write full JSON alert report.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        events_df = load_events(args.input)
        baseline_df = load_events(args.baseline) if args.baseline else None
        result = run_hybrid_scan(
            events_df=events_df,
            rules_path=args.rules,
            baseline_df=baseline_df,
            contamination=args.contamination,
        )
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(format_report(result))

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"Saved JSON report to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
