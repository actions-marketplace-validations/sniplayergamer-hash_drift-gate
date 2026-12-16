"""Contract enforcement (`check_dataset`) and dataset comparison (`diff_datasets`)."""

from __future__ import annotations

import os

from .models import CheckReport, Finding, SchemaContract, Severity
from .pii import scan_string_for_pii
from .profiler import DEFAULT_MAX_FIELDS, flatten_record, infer_contract, value_type_name
from .reader import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_LINE_BYTES,
    DEFAULT_MAX_RECORDS,
    DEFAULT_MAX_TOTAL_BYTES,
    detect_input_format,
    iter_records,
)

DEFAULT_MAX_NULL_DELTA = 0.05  # 5 percentage points increase triggers DR003
DEFAULT_REQUIRED_RATIO = 0.99  # fields present >=99% in baseline are treated as required


def _is_type_compatible(expected_types: set[str], actual_type: str) -> bool:
    if actual_type in expected_types:
        return True
    # Allow int where float is expected (JSON numeric widening)
    if actual_type == "int" and "float" in expected_types:
        return True
    return False


def check_dataset(
    path: str | os.PathLike[str],
    contract: SchemaContract,
    *,
    input_format: str | None = None,
    max_null_delta: float = DEFAULT_MAX_NULL_DELTA,
    required_ratio: float = DEFAULT_REQUIRED_RATIO,
    strict_extra_fields: bool = False,
    check_pii: bool = True,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_fields: int = DEFAULT_MAX_FIELDS,
    mode: str = "check",
    baseline_label: str | None = None,
) -> CheckReport:
    """Stream a dataset and validate it against a SchemaContract (rules DR001-DR007)."""
    path_str = str(path)
    fmt = detect_input_format(path_str, input_format)

    findings: list[Finding] = []
    record_count = 0
    malformed_count = 0
    first_malformed_line: int | None = None
    first_malformed_err = ""

    present_counts: dict[str, int] = {}
    null_counts: dict[str, int] = {}
    extra_fields: dict[str, int] = {}
    extra_fields_overflow = 0
    type_mismatches: dict[tuple[str, str], tuple[int, int]] = {}  # (path, actual_type) -> (count, first_line)
    enum_violations: dict[str, tuple[int, int, str]] = {}  # path -> (count, first_line, sample)
    pii_leaks: dict[tuple[str, str], tuple[int, int, str, Severity]] = {}  # (path, kind) -> (count, first_line, masked, sev)

    expected_fields = contract.fields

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
            if first_malformed_line is None:
                first_malformed_line = event.line_no
                first_malformed_err = event.error or "Malformed record"
            continue

        record_count += 1
        seen_in_record: set[str] = set()

        for fpath, val in flatten_record(event.record):
            in_expected = fpath in expected_fields
            if in_expected:
                if fpath not in seen_in_record:
                    seen_in_record.add(fpath)
                    present_counts[fpath] = present_counts.get(fpath, 0) + 1
                if val is None:
                    null_counts[fpath] = null_counts.get(fpath, 0) + 1

            tname = value_type_name(val)

            # DR006: PII / Secret leak scan on string values (runs before DR005 so DR005 can redact)
            pii_hits = scan_string_for_pii(val) if (check_pii and isinstance(val, str)) else []
            for hit in pii_hits:
                pkey = (fpath, hit.kind)
                prev_p = pii_leaks.get(pkey)
                if prev_p is None:
                    if len(pii_leaks) < max_fields:
                        pii_leaks[pkey] = (1, event.line_no, hit.masked, hit.severity)
                else:
                    pii_leaks[pkey] = (prev_p[0] + 1, prev_p[1], prev_p[2], prev_p[3])

            if not in_expected:
                if fpath in extra_fields:
                    extra_fields[fpath] += 1
                elif len(extra_fields) < max_fields:
                    extra_fields[fpath] = 1
                else:
                    extra_fields_overflow += 1
            else:
                prof = expected_fields[fpath]
                expected_type_set = set(prof.types)
                if expected_type_set and not _is_type_compatible(expected_type_set, tname):
                    if not (tname == "null" and prof.null_ratio > 0):
                        key = (fpath, tname)
                        prev = type_mismatches.get(key)
                        if prev is None:
                            type_mismatches[key] = (1, event.line_no)
                        else:
                            type_mismatches[key] = (prev[0] + 1, prev[1])

                if (
                    prof.enum_values is not None
                    and isinstance(val, str)
                    and val not in prof.enum_values
                ):
                    # Redact sample if value contains PII/secrets so DR005 never leaks raw secrets
                    is_sensitive = bool(pii_hits) or bool(scan_string_for_pii(val))
                    safe_sample = "[REDACTED_SENSITIVE_VALUE]" if is_sensitive else val[:40]
                    prev_e = enum_violations.get(fpath)
                    if prev_e is None:
                        enum_violations[fpath] = (1, event.line_no, safe_sample)
                    else:
                        enum_violations[fpath] = (prev_e[0] + 1, prev_e[1], prev_e[2])

    # DR007: Malformed lines / empty dataset
    if malformed_count > 0:
        findings.append(
            Finding(
                rule_id="DR007",
                severity=Severity.HIGH,
                title="Malformed records detected",
                message=(
                    f"Encountered {malformed_count} malformed line(s) "
                    f"(first at line {first_malformed_line}: {first_malformed_err})."
                ),
                line=first_malformed_line,
                evidence=first_malformed_err[:120],
            )
        )

    if record_count == 0 and expected_fields:
        findings.append(
            Finding(
                rule_id="DR007",
                severity=Severity.CRITICAL,
                title="Dataset contains zero valid records",
                message="Candidate dataset has 0 valid records while contract defines fields.",
            )
        )

    # DR001: Missing required / dropped fields
    if record_count > 0:
        for fpath, prof in sorted(expected_fields.items()):
            if "[]." in fpath or fpath.endswith("[]"):
                continue
            obs_present = present_counts.get(fpath, 0)
            obs_ratio = obs_present / record_count
            if prof.present_ratio >= required_ratio and obs_present == 0:
                findings.append(
                    Finding(
                        rule_id="DR001",
                        severity=Severity.CRITICAL,
                        title="Required field completely missing",
                        message=(
                            f"Field '{fpath}' was present in {prof.present_ratio:.1%} of baseline "
                            "records but is completely absent in candidate dataset."
                        ),
                        field_path=fpath,
                    )
                )
            elif prof.present_ratio >= required_ratio and obs_ratio < required_ratio:
                findings.append(
                    Finding(
                        rule_id="DR001",
                        severity=Severity.HIGH,
                        title="Required field presence dropped",
                        message=(
                            f"Field '{fpath}' presence dropped from {prof.present_ratio:.1%} "
                            f"to {obs_ratio:.1%}."
                        ),
                        field_path=fpath,
                    )
                )

            # DR003: Null-rate spike
            if obs_present > 0:
                obs_null_ratio = null_counts.get(fpath, 0) / obs_present
                delta = obs_null_ratio - prof.null_ratio
                if delta > max_null_delta:
                    findings.append(
                        Finding(
                            rule_id="DR003",
                            severity=Severity.HIGH,
                            title="Null-rate spike detected",
                            message=(
                                f"Field '{fpath}' null ratio increased from {prof.null_ratio:.1%} "
                                f"to {obs_null_ratio:.1%} (+{delta:.1%}, limit +{max_null_delta:.1%})."
                            ),
                            field_path=fpath,
                        )
                    )

    # DR002: Breaking type drift
    for (fpath, actual_type), (count, first_line) in sorted(type_mismatches.items()):
        expected_str = ", ".join(sorted(expected_fields[fpath].types))
        findings.append(
            Finding(
                rule_id="DR002",
                severity=Severity.CRITICAL,
                title="Breaking field type drift",
                message=(
                    f"Field '{fpath}' observed unexpected type '{actual_type}' in {count} "
                    f"record(s) (expected: {expected_str})."
                ),
                field_path=fpath,
                line=first_line,
                evidence=f"{expected_str} -> {actual_type}",
            )
        )

    # DR004: Unexpected extra fields
    for fpath, count in sorted(extra_fields.items()):
        sev = Severity.HIGH if strict_extra_fields else Severity.LOW
        findings.append(
            Finding(
                rule_id="DR004",
                severity=sev,
                title="Unexpected new field detected",
                message=(
                    f"Field '{fpath}' is not defined in the contract (seen in {count} record(s))."
                ),
                field_path=fpath,
            )
        )
    if extra_fields_overflow > 0:
        findings.append(
            Finding(
                rule_id="DR004",
                severity=Severity.HIGH if strict_extra_fields else Severity.MEDIUM,
                title="Unexpected field cardinality limit reached",
                message=(
                    f"Additional {extra_fields_overflow} extra-field occurrence(s) exceeded "
                    f"max_fields={max_fields} tracking cap."
                ),
            )
        )

    # DR005: Enum / low-cardinality domain drift
    for fpath, (count, first_line, sample) in sorted(enum_violations.items()):
        findings.append(
            Finding(
                rule_id="DR005",
                severity=Severity.MEDIUM,
                title="Unexpected enum value outside baseline domain",
                message=(
                    f"Field '{fpath}' saw {count} record(s) outside baseline enum values "
                    f"(first: '{sample}' at line {first_line})."
                ),
                field_path=fpath,
                line=first_line,
                evidence=sample,
            )
        )

    # DR006: PII / Secret leaks (masked evidence only!)
    for (fpath, kind), (count, first_line, masked, sev) in sorted(pii_leaks.items()):
        findings.append(
            Finding(
                rule_id="DR006",
                severity=sev,
                title=f"Sensitive {kind} leak detected in dataset",
                message=(
                    f"Field '{fpath}' contains {kind} in {count} record(s) "
                    f"(first at line {first_line})."
                ),
                field_path=fpath,
                line=first_line,
                evidence=masked,
            )
        )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.field_path, f.line or 0))
    return CheckReport(
        mode=mode,
        target=path_str,
        baseline=baseline_label or contract.source,
        record_count=record_count,
        malformed_count=malformed_count,
        findings=findings,
    )


def diff_datasets(
    baseline_path: str | os.PathLike[str],
    candidate_path: str | os.PathLike[str],
    *,
    input_format: str | None = None,
    max_null_delta: float = DEFAULT_MAX_NULL_DELTA,
    required_ratio: float = DEFAULT_REQUIRED_RATIO,
    strict_extra_fields: bool = False,
    check_pii: bool = True,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_fields: int = DEFAULT_MAX_FIELDS,
) -> CheckReport:
    """Infer a contract from baseline_path and diff candidate_path against it."""
    contract = infer_contract(
        baseline_path,
        input_format=input_format,
        max_line_bytes=max_line_bytes,
        max_records=max_records,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
        max_fields=max_fields,
    )
    return check_dataset(
        candidate_path,
        contract,
        input_format=input_format,
        max_null_delta=max_null_delta,
        required_ratio=required_ratio,
        strict_extra_fields=strict_extra_fields,
        check_pii=check_pii,
        max_line_bytes=max_line_bytes,
        max_records=max_records,
        max_depth=max_depth,
        max_total_bytes=max_total_bytes,
        max_fields=max_fields,
        mode="diff",
        baseline_label=str(baseline_path),
    )
