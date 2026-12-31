<div align="center">

# `AI-Powered Intrusion Detection System`

**Hybrid signature-based and anomaly-based intrusion detection (Python prototype)**

![Status](https://img.shields.io/badge/Status-Prototype_In_Development-000000?style=flat-square&labelColor=000000&color=00FF41)
![Python](https://img.shields.io/badge/Python-3.10%2B-000000?style=flat-square&logo=python&logoColor=00FF41)
![ML](https://img.shields.io/badge/scikit--learn-IsolationForest-000000?style=flat-square&labelColor=000000&color=003B14)

</div>

---

> **Honest Scope Notice:** This is an educational **working prototype in active development**, validated on small synthetic sample logs (`data/sample_baseline.csv` and `data/sample_events.csv`). It is not production-hardened and makes no real-world accuracy benchmark claims.

## How It Works

The scanner runs two complementary detectors on structured CSV or JSON flow/log events:

1. **Signature-Based Detection (`src/signature_detector.py`)**
   - Loads regex and numeric threshold rules from [`rules/signatures.json`](rules/signatures.json).
   - Starter rules cover SQL injection (`SIG-001`), XSS (`SIG-002`), path traversal (`SIG-003`), command injection (`SIG-004`), excessive failed logins (`SIG-005`), and multi-port reconnaissance (`SIG-006`).
2. **Anomaly-Based Detection (`src/anomaly_detector.py`)**
   - Uses `StandardScaler` + `IsolationForest` (`scikit-learn`) trained on baseline numeric flow features (`duration`, `bytes_sent`, `bytes_received`, `packets`, `failed_logins`, `dst_port`, `unique_dst_ports`).
   - Flags statistical outliers even when no payload signature matches.
3. **Hybrid CLI (`src/ids.py`)**
   - Combines alerts from both detectors, prints a summary table, and optionally exports JSON (`--output`).

## Repository Structure

```text
AI-Powered-IDS/
├── data/
│   ├── sample_baseline.csv     # Synthetic normal traffic baseline (40 rows)
│   └── sample_events.csv       # Synthetic test events (normal + attacks + outlier)
├── docs/
├── rules/
│   └── signatures.json         # Configurable regex & threshold rules
├── src/
│   ├── __init__.py
│   ├── anomaly_detector.py     # IsolationForest anomaly detector
│   ├── ids.py                  # Hybrid runner & CLI
│   └── signature_detector.py   # Rule-based signature detector
├── tests/
│   └── test_ids.py             # unittest suite (6 tests)
├── .gitignore
├── requirements.txt
└── README.md
```

## Quick Start

```bash
pip install -r requirements.txt

# Run unit tests
python -m unittest discover -s tests -v

# Run the hybrid IDS against synthetic sample logs
python src/ids.py --input data/sample_events.csv --baseline data/sample_baseline.csv

# Export JSON alert report
python src/ids.py --input data/sample_events.csv --baseline data/sample_baseline.csv --output report.json
```

### Verified Sample Output

```text
========================================================================
  AI-POWERED IDS // HYBRID DETECTION REPORT
========================================================================
  Total Events      : 9
  Flagged Events    : 6
  Signature Alerts  : 5
  Anomaly Alerts    : 3
------------------------------------------------------------------------
  [evt #02] [HIGH    ] [signature] 192.168.1.50:80 — Possible SQL Injection | SIG-001 (OR 1=1)
  [evt #03] [HIGH    ] [signature] 192.168.1.51:443 — Possible Cross-Site Scripting (XSS) | SIG-002 (<script)
  [evt #04] [MEDIUM  ] [signature] 192.168.1.52:80 — Path Traversal Attempt | SIG-003 (../)
  [evt #05] [MEDIUM  ] [anomaly  ] 192.168.1.53:22 — Anomalous Traffic Flow | score=-0.0213
  [evt #05] [HIGH    ] [signature] 192.168.1.53:22 — Excessive Failed Logins (Brute Force) | SIG-005 (failed_logins=12 (threshold>=5))
  [evt #06] [MEDIUM  ] [anomaly  ] 203.0.113.77:4444 — Anomalous Traffic Flow | score=-0.0212
  [evt #07] [MEDIUM  ] [anomaly  ] 203.0.113.88:22 — Anomalous Traffic Flow | score=-0.0717
  [evt #07] [MEDIUM  ] [signature] 203.0.113.88:22 — Multi-Port Reconnaissance | SIG-006 (unique_dst_ports=32 (threshold>=15))
========================================================================
```

*Note: IsolationForest results depend heavily on having a representative normal baseline dataset and an appropriate `--contamination` value.*

## Milestones

- [x] Signature-based rule loader and detector (`rules/signatures.json`)
- [x] Anomaly-based detector using `IsolationForest`
- [x] Hybrid CLI with optional JSON report export
- [x] Synthetic sample logs and passing unit test suite (6/6)
- [ ] Add live log/CSV streaming ingestion
- [ ] Evaluate on a larger public labeled IDS dataset (e.g., CIC-IDS / UNSW-NB15)
- [ ] Add model persistence (`joblib`) so baseline training runs separately from scanning

## Author

- **Sathishkumar** — [@sathishthahacker](https://github.com/sathishthahacker)
- **LinkedIn:** [sathish-kumar-s-322006sv](https://www.linkedin.com/in/sathish-kumar-s-322006sv/)
- **Email:** [svsathishkumar585@gmail.com](mailto:svsathishkumar585@gmail.com)
