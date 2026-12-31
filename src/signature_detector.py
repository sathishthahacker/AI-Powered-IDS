"""Signature-based intrusion detection module."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping


@dataclass(frozen=True)
class SignatureRule:
    """Single regex or numeric-threshold detection rule."""

    id: str
    name: str
    severity: str
    field: str
    description: str = ""
    pattern: str | None = None
    min_value: float | None = None

    def compile(self) -> re.Pattern[str] | None:
        return re.compile(self.pattern) if self.pattern else None


@dataclass(frozen=True)
class SignatureAlert:
    """Alert emitted when an event matches a signature rule."""

    event_index: int
    src_ip: str
    dst_port: int
    detector: str
    rule_id: str
    name: str
    severity: str
    matched_field: str
    evidence: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def load_rules(rules_path: str | Path) -> list[SignatureRule]:
    """Load signature rules from a JSON file."""
    path = Path(rules_path)
    raw_rules = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw_rules, list):
        raise ValueError(f"Rules file {path} must contain a JSON list.")

    rules: list[SignatureRule] = []
    for item in raw_rules:
        if "pattern" not in item and "min_value" not in item:
            raise ValueError(f"Rule {item.get('id', '?')} must define 'pattern' or 'min_value'.")
        rules.append(
            SignatureRule(
                id=str(item["id"]),
                name=str(item["name"]),
                severity=str(item.get("severity", "MEDIUM")).upper(),
                field=str(item["field"]),
                description=str(item.get("description", "")),
                pattern=item.get("pattern"),
                min_value=float(item["min_value"]) if item.get("min_value") is not None else None,
            )
        )
    return rules


class SignatureDetector:
    """Matches structured log/flow events against regex and threshold rules."""

    def __init__(self, rules: Iterable[SignatureRule]) -> None:
        self._rules = [(rule, rule.compile()) for rule in rules]

    @classmethod
    def from_file(cls, rules_path: str | Path) -> "SignatureDetector":
        return cls(load_rules(rules_path))

    def detect_event(self, event_index: int, event: Mapping[str, Any]) -> list[SignatureAlert]:
        alerts: list[SignatureAlert] = []
        src_ip = str(event.get("src_ip", "unknown"))
        dst_port = int(event.get("dst_port", 0) or 0)

        for rule, compiled in self._rules:
            value = event.get(rule.field)
            if value is None:
                continue

            if compiled is not None:
                text = str(value)
                match = compiled.search(text)
                if match:
                    alerts.append(
                        SignatureAlert(
                            event_index=event_index,
                            src_ip=src_ip,
                            dst_port=dst_port,
                            detector="signature",
                            rule_id=rule.id,
                            name=rule.name,
                            severity=rule.severity,
                            matched_field=rule.field,
                            evidence=match.group(0),
                        )
                    )
            elif rule.min_value is not None:
                try:
                    numeric = float(value)
                except (TypeError, ValueError):
                    continue
                if numeric >= rule.min_value:
                    alerts.append(
                        SignatureAlert(
                            event_index=event_index,
                            src_ip=src_ip,
                            dst_port=dst_port,
                            detector="signature",
                            rule_id=rule.id,
                            name=rule.name,
                            severity=rule.severity,
                            matched_field=rule.field,
                            evidence=f"{rule.field}={numeric:g} (threshold>={rule.min_value:g})",
                        )
                    )

        return alerts

    def scan(self, events: Iterable[Mapping[str, Any]]) -> list[SignatureAlert]:
        alerts: list[SignatureAlert] = []
        for idx, event in enumerate(events):
            alerts.extend(self.detect_event(idx, event))
        return alerts
