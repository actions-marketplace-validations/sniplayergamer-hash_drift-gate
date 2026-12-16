"""Core data models for drift-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Finding:
    """Single schema drift, contract violation, or PII leak finding."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    field_path: str = ""
    line: int | None = None
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
        }
        if self.field_path:
            out["field_path"] = self.field_path
        if self.line is not None:
            out["line"] = self.line
        if self.evidence:
            out["evidence"] = self.evidence
        return out


@dataclass
class FieldProfile:
    """Statistical and type profile of a single dotpath field."""

    path: str
    types: list[str] = field(default_factory=list)
    present_count: int = 0
    null_count: int = 0
    present_ratio: float = 0.0
    null_ratio: float = 0.0
    min_value: float | None = None
    max_value: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    enum_values: list[str] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "types": sorted(self.types),
            "present_ratio": round(self.present_ratio, 6),
            "null_ratio": round(self.null_ratio, 6),
        }
        if self.min_value is not None:
            out["min_value"] = self.min_value
        if self.max_value is not None:
            out["max_value"] = self.max_value
        if self.min_length is not None:
            out["min_length"] = self.min_length
        if self.max_length is not None:
            out["max_length"] = self.max_length
        if self.enum_values is not None:
            out["enum_values"] = self.enum_values
        return out

    @classmethod
    def from_dict(cls, path: str, data: dict[str, Any]) -> FieldProfile:
        return cls(
            path=path,
            types=list(data.get("types", [])),
            present_ratio=float(data.get("present_ratio", 0.0)),
            null_ratio=float(data.get("null_ratio", 0.0)),
            min_value=data.get("min_value"),
            max_value=data.get("max_value"),
            min_length=data.get("min_length"),
            max_length=data.get("max_length"),
            enum_values=(
                list(data["enum_values"]) if data.get("enum_values") is not None else None
            ),
        )


@dataclass
class SchemaContract:
    """Serializable data contract inferred from a baseline dataset."""

    contract_version: str
    source: str
    input_format: str
    record_count: int
    malformed_count: int = 0
    fields: dict[str, FieldProfile] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "contract_version": self.contract_version,
            "source": self.source,
            "input_format": self.input_format,
            "record_count": self.record_count,
            "malformed_count": self.malformed_count,
            "fields": {k: v.to_dict() for k, v in sorted(self.fields.items())},
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SchemaContract:
        if not isinstance(data, dict) or "fields" not in data or not isinstance(data["fields"], dict):
            raise ValueError("Invalid contract JSON: missing 'fields' object.")
        fields = {
            path: FieldProfile.from_dict(path, fdata)
            for path, fdata in data["fields"].items()
            if isinstance(fdata, dict)
        }
        return cls(
            contract_version=str(data.get("contract_version", "1.0")),
            source=str(data.get("source", "")),
            input_format=str(data.get("input_format", "jsonl")),
            record_count=int(data.get("record_count", 0)),
            malformed_count=int(data.get("malformed_count", 0)),
            fields=fields,
        )


@dataclass
class CheckReport:
    """Result of `check` or `diff` execution."""

    mode: str  # "check" | "diff"
    target: str
    baseline: str
    record_count: int
    malformed_count: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity | None:
        if not self.findings:
            return None
        return max(f.severity for f in self.findings)

    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def exceeds(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity >= threshold for f in self.findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "target": self.target,
            "baseline": self.baseline,
            "record_count": self.record_count,
            "malformed_count": self.malformed_count,
            "summary": self.counts_by_severity(),
            "findings": [f.to_dict() for f in self.findings],
        }
