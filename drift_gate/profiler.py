"""Constant-memory streaming schema & statistical profiler for JSONL/NDJSON/CSV."""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from typing import Any

from .models import FieldProfile, SchemaContract
from .reader import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_RECORDS,
    DEFAULT_MAX_TOTAL_BYTES,
    detect_input_format,
    iter_records,
)

MAX_ENUM_CARDINALITY = 20
MAX_ENUM_STR_LEN = 64
MAX_ENUM_UNIQUENESS_RATIO = 0.5
DEFAULT_MAX_FIELDS = 10_000


def value_type_name(value: Any) -> str:
    """Return canonical JSON/CSV type name (distinguishing bool from int)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


@dataclass
class _FieldAccumulator:
    """O(1)-bounded streaming accumulator for a single dotpath field."""

    types: set[str] = field(default_factory=set)
    present_count: int = 0
    null_count: int = 0
    min_value: float | None = None
    max_value: float | None = None
    min_length: int | None = None
    max_length: int | None = None
    enum_set: set[str] = field(default_factory=set)
    enum_overflow: bool = False

    def observe(self, value: Any) -> None:
        self.present_count += 1
        tname = value_type_name(value)
        self.types.add(tname)
        if value is None:
            self.null_count += 1
            return
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            fval = float(value)
            if math.isfinite(fval):
                if self.min_value is None or fval < self.min_value:
                    self.min_value = fval
                if self.max_value is None or fval > self.max_value:
                    self.max_value = fval
        elif isinstance(value, str):
            slen = len(value)
            if self.min_length is None or slen < self.min_length:
                self.min_length = slen
            if self.max_length is None or slen > self.max_length:
                self.max_length = slen
            if not self.enum_overflow:
                if slen > MAX_ENUM_STR_LEN:
                    self.enum_overflow = True
                    self.enum_set.clear()
                else:
                    self.enum_set.add(value)
                    if len(self.enum_set) > MAX_ENUM_CARDINALITY:
                        self.enum_overflow = True
                        self.enum_set.clear()

    def to_profile(self, path: str, total_records: int) -> FieldProfile:
        denom = max(total_records, 1)
        present_ratio = min(self.present_count / denom, 1.0)
        null_ratio = self.null_count / max(self.present_count, 1)
        non_null_count = self.present_count - self.null_count
        enum_vals: list[str] | None = None
        if (
            not self.enum_overflow
            and self.enum_set
            and self.types <= {"str", "null"}
            and non_null_count >= 5
            and len(self.enum_set) <= MAX_ENUM_CARDINALITY
            and (len(self.enum_set) / non_null_count) <= MAX_ENUM_UNIQUENESS_RATIO
        ):
            enum_vals = sorted(self.enum_set)
        return FieldProfile(
            path=path,
            types=sorted(self.types),
            present_count=self.present_count,
            null_count=self.null_count,
            present_ratio=present_ratio,
            null_ratio=null_ratio,
            min_value=self.min_value,
            max_value=self.max_value,
            min_length=self.min_length,
            max_length=self.max_length,
            enum_values=enum_vals,
        )


def flatten_record(record: dict[str, Any], prefix: str = "") -> list[tuple[str, Any]]:
    """Flatten nested JSON dict/list into (dotpath, value) pairs."""
    items: list[tuple[str, Any]] = []
    for key, val in record.items():
        path = f"{prefix}.{key}" if prefix else str(key)
        if isinstance(val, dict):
            if not val:
                items.append((path, val))
            else:
                items.extend(flatten_record(val, path))
        elif isinstance(val, list):
            items.append((path, val))
            for elem in val:
                elem_path = f"{path}[]"
                if isinstance(elem, dict):
                    items.extend(flatten_record(elem, elem_path))
                else:
                    items.append((elem_path, elem))
        else:
            items.append((path, val))
    return items


def infer_contract(
    path: str | os.PathLike[str],
    *,
    input_format: str | None = None,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_fields: int = DEFAULT_MAX_FIELDS,
) -> SchemaContract:
    """Stream a dataset and infer a SchemaContract with constant memory."""
    path_str = str(path)
    fmt = detect_input_format(path_str, input_format)
    acc: dict[str, _FieldAccumulator] = {}
    record_count = 0
    malformed_count = 0

    for event in iter_records(
        path_str,
        input_format=fmt,
        max_line_bytes=max_line_bytes,
        max_records=max_records,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
    ):
        if event.error is not None or event.record is None:
            malformed_count += 1
            continue
        record_count += 1
        seen_in_record: set[str] = set()
        for fpath, val in flatten_record(event.record):
            slot = acc.get(fpath)
            if slot is None:
                if len(acc) >= max_fields:
                    continue
                slot = _FieldAccumulator()
                acc[fpath] = slot
            if fpath.endswith("[]") or "[]." in fpath:
                slot.observe(val)
            else:
                if fpath not in seen_in_record:
                    seen_in_record.add(fpath)
                    slot.observe(val)

    fields = {
        fpath: slot.to_profile(fpath, record_count)
        for fpath, slot in sorted(acc.items())
    }
    return SchemaContract(
        contract_version="1.0",
        source=path_str,
        input_format=fmt,
        record_count=record_count,
        malformed_count=malformed_count,
        fields=fields,
    )
