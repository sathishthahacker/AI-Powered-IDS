"""Anomaly-based intrusion detection module using Isolation Forest."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

DEFAULT_FEATURES: tuple[str, ...] = (
    "duration",
    "bytes_sent",
    "bytes_received",
    "packets",
    "failed_logins",
    "dst_port",
    "unique_dst_ports",
)


@dataclass(frozen=True)
class AnomalyAlert:
    """Alert emitted when a flow is flagged as a statistical outlier."""

    event_index: int
    src_ip: str
    dst_port: int
    detector: str
    severity: str
    name: str
    anomaly_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AnomalyDetector:
    """Scales numeric flow features and scores outliers with IsolationForest."""

    def __init__(
        self,
        features: tuple[str, ...] = DEFAULT_FEATURES,
        contamination: float = 0.05,
        random_state: int = 42,
    ) -> None:
        self.features = features
        self.contamination = contamination
        self.random_state = random_state
        self._pipeline = Pipeline(
            steps=[
                ("scaler", StandardScaler()),
                (
                    "model",
                    IsolationForest(
                        n_estimators=150,
                        contamination=contamination,
                        random_state=random_state,
                    ),
                ),
            ]
        )
        self._fitted = False

    def _extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        missing = [col for col in self.features if col not in df.columns]
        if missing:
            raise ValueError(f"Missing required numeric feature columns: {missing}")
        return df.loc[:, list(self.features)].apply(pd.to_numeric, errors="coerce").fillna(0.0)

    def fit(self, baseline_df: pd.DataFrame) -> "AnomalyDetector":
        if baseline_df.empty:
            raise ValueError("Baseline dataset cannot be empty.")
        matrix = self._extract_features(baseline_df)
        self._pipeline.fit(matrix)
        self._fitted = True
        return self

    def scan(self, events_df: pd.DataFrame) -> list[AnomalyAlert]:
        if not self._fitted:
            raise RuntimeError("AnomalyDetector must be fitted before calling scan().")
        if events_df.empty:
            return []

        matrix = self._extract_features(events_df)
        predictions = self._pipeline.predict(matrix)  # -1 = anomaly, 1 = normal
        raw_scores = self._pipeline.decision_function(matrix)  # lower = more anomalous

        alerts: list[AnomalyAlert] = []
        for idx, (pred, score) in enumerate(zip(predictions, raw_scores)):
            if pred == -1:
                row = events_df.iloc[idx]
                severity = "HIGH" if score < -0.15 else "MEDIUM"
                alerts.append(
                    AnomalyAlert(
                        event_index=idx,
                        src_ip=str(row.get("src_ip", "unknown")),
                        dst_port=int(row.get("dst_port", 0) or 0),
                        detector="anomaly",
                        severity=severity,
                        name="Anomalous Traffic Flow",
                        anomaly_score=round(float(score), 4),
                    )
                )
        return alerts
