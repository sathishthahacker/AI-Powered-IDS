"""Unit tests for the hybrid AI-Powered IDS."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent.parent / "src"
ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SRC_DIR))

from anomaly_detector import AnomalyDetector  # noqa: E402
from ids import load_events, main, run_hybrid_scan  # noqa: E402
from signature_detector import SignatureDetector  # noqa: E402


class TestSignatureDetector(unittest.TestCase):
    def setUp(self) -> None:
        self.detector = SignatureDetector.from_file(ROOT_DIR / "rules" / "signatures.json")

    def test_clean_event_produces_no_alerts(self) -> None:
        event = {
            "src_ip": "10.0.0.1",
            "dst_port": 443,
            "failed_logins": 0,
            "unique_dst_ports": 1,
            "payload": "GET /index.html",
        }
        self.assertEqual(self.detector.scan([event]), [])

    def test_detects_sqli_xss_traversal_and_thresholds(self) -> None:
        events = [
            {"src_ip": "1.1.1.1", "dst_port": 80, "payload": "admin' OR 1=1--"},
            {"src_ip": "1.1.1.2", "dst_port": 443, "payload": "<script>alert(1)</script>"},
            {"src_ip": "1.1.1.3", "dst_port": 80, "payload": "../../etc/passwd"},
            {"src_ip": "1.1.1.4", "dst_port": 22, "failed_logins": 9},
            {"src_ip": "1.1.1.5", "dst_port": 22, "unique_dst_ports": 25},
        ]
        alerts = self.detector.scan(events)
        rule_ids = {alert.rule_id for alert in alerts}
        self.assertEqual(rule_ids, {"SIG-001", "SIG-002", "SIG-003", "SIG-005", "SIG-006"})


class TestAnomalyDetector(unittest.TestCase):
    def test_flags_extreme_outlier_flow(self) -> None:
        baseline = load_events(ROOT_DIR / "data" / "sample_baseline.csv")
        events = load_events(ROOT_DIR / "data" / "sample_events.csv")
        detector = AnomalyDetector(contamination=0.05, random_state=42).fit(baseline)
        alerts = detector.scan(events)
        flagged_ips = {alert.src_ip for alert in alerts}
        self.assertIn("203.0.113.77", flagged_ips)

    def test_requires_fit_before_scan(self) -> None:
        events = load_events(ROOT_DIR / "data" / "sample_events.csv")
        detector = AnomalyDetector()
        with self.assertRaises(RuntimeError):
            detector.scan(events)


class TestHybridIDS(unittest.TestCase):
    def test_hybrid_scan_combines_signature_and_anomaly_alerts(self) -> None:
        baseline = load_events(ROOT_DIR / "data" / "sample_baseline.csv")
        events = load_events(ROOT_DIR / "data" / "sample_events.csv")
        result = run_hybrid_scan(
            events_df=events,
            rules_path=ROOT_DIR / "rules" / "signatures.json",
            baseline_df=baseline,
            contamination=0.05,
        )
        self.assertEqual(result["total_events"], len(events))
        self.assertGreaterEqual(result["signature_alerts"], 5)
        self.assertGreaterEqual(result["anomaly_alerts"], 1)

    def test_cli_writes_json_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "report.json"
            exit_code = main(
                [
                    "--input",
                    str(ROOT_DIR / "data" / "sample_events.csv"),
                    "--baseline",
                    str(ROOT_DIR / "data" / "sample_baseline.csv"),
                    "--output",
                    str(out_file),
                ]
            )
            self.assertEqual(exit_code, 0)
            payload = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertIn("alerts", payload)
            self.assertGreater(len(payload["alerts"]), 0)


if __name__ == "__main__":
    unittest.main()
