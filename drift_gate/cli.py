"""Command-line interface for drift-gate."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .checker import (
    DEFAULT_MAX_NULL_DELTA,
    DEFAULT_REQUIRED_RATIO,
    check_dataset,
    diff_datasets,
)
from .formatters import format_report
from .models import SchemaContract, Severity
from .profiler import infer_contract
from .reader import DEFAULT_MAX_DEPTH, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_RECORDS

_FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high", "critical")
_FORMAT_CHOICES = ("text", "json", "markdown", "github")
_INPUT_FORMAT_CHOICES = ("auto", "jsonl", "csv")


def _parse_fail_on(value: str) -> Severity | None:
    if value == "none":
        return None
    return Severity(value)


def _validate_gate_args(args: argparse.Namespace) -> None:
    if not (0.0 <= args.max_null_delta <= 1.0):
        raise ValueError("--max-null-delta must be between 0.0 and 1.0.")
    if not (0.0 <= args.required_ratio <= 1.0):
        raise ValueError("--required-ratio must be between 0.0 and 1.0.")


def _add_reader_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--input-format",
        choices=_INPUT_FORMAT_CHOICES,
        default="auto",
        help="Input dataset format (default: auto-detect from extension).",
    )
    parser.add_argument(
        "--max-line-bytes",
        type=int,
        default=DEFAULT_MAX_LINE_BYTES,
        help=f"Maximum allowed line size in bytes (default: {DEFAULT_MAX_LINE_BYTES}).",
    )
    parser.add_argument(
        "--max-records",
        type=int,
        default=DEFAULT_MAX_RECORDS,
        help=f"Maximum records to stream before stopping (default: {DEFAULT_MAX_RECORDS}).",
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"Maximum JSON nesting depth (default: {DEFAULT_MAX_DEPTH}).",
    )


def _add_gate_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--max-null-delta",
        type=float,
        default=DEFAULT_MAX_NULL_DELTA,
        help=f"Max allowed null-ratio increase before DR003 triggers (default: {DEFAULT_MAX_NULL_DELTA}).",
    )
    parser.add_argument(
        "--required-ratio",
        type=float,
        default=DEFAULT_REQUIRED_RATIO,
        help=f"Baseline presence ratio threshold for required fields (default: {DEFAULT_REQUIRED_RATIO}).",
    )
    parser.add_argument(
        "--strict-extra-fields",
        action="store_true",
        help="Promote unexpected extra fields (DR004) from LOW to HIGH severity.",
    )
    parser.add_argument(
        "--no-pii",
        action="store_true",
        help="Disable DR006 PII/secret leak scanning.",
    )
    parser.add_argument(
        "--format",
        choices=_FORMAT_CHOICES,
        default="text",
        help="Output report format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=_FAIL_ON_CHOICES,
        default="high",
        help="Minimum severity to exit with code 1 (default: high).",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="drift-gate",
        description=(
            "Zero-dependency streaming schema-drift, null-spike, and PII/secret leak gate "
            "for JSONL, NDJSON, and CSV datasets."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"drift-gate {__version__}",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p_infer = sub.add_parser("infer", help="Infer a JSON schema contract from a baseline dataset.")
    p_infer.add_argument("dataset", help="Path to baseline dataset (.jsonl, .ndjson, .csv, .gz, or '-' for stdin).")
    p_infer.add_argument("-o", "--output", help="Write contract JSON to this file instead of stdout.")
    _add_reader_args(p_infer)

    p_check = sub.add_parser("check", help="Validate a dataset against a saved JSON schema contract.")
    p_check.add_argument("dataset", help="Path to candidate dataset (.jsonl, .ndjson, .csv, .gz, or '-' for stdin).")
    p_check.add_argument("-c", "--contract", required=True, help="Path to baseline contract JSON file.")
    _add_reader_args(p_check)
    _add_gate_args(p_check)

    p_diff = sub.add_parser("diff", help="Compare two datasets directly (infer baseline + check candidate).")
    p_diff.add_argument("baseline", help="Path to baseline dataset.")
    p_diff.add_argument("candidate", help="Path to candidate dataset.")
    _add_reader_args(p_diff)
    _add_gate_args(p_diff)

    return parser


def _cmd_infer(args: argparse.Namespace) -> int:
    fmt = None if args.input_format == "auto" else args.input_format
    contract = infer_contract(
        args.dataset,
        input_format=fmt,
        max_line_bytes=args.max_line_bytes,
        max_records=args.max_records,
        max_depth=args.max_depth,
    )
    payload = json.dumps(contract.to_dict(), indent=2, ensure_ascii=False)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)
    return 0


def _cmd_check(args: argparse.Namespace) -> int:
    _validate_gate_args(args)
    contract_path = Path(args.contract)
    raw = json.loads(contract_path.read_text(encoding="utf-8"))
    contract = SchemaContract.from_dict(raw)
    fmt = None if args.input_format == "auto" else args.input_format
    report = check_dataset(
        args.dataset,
        contract,
        input_format=fmt,
        max_null_delta=args.max_null_delta,
        required_ratio=args.required_ratio,
        strict_extra_fields=args.strict_extra_fields,
        check_pii=not args.no_pii,
        max_line_bytes=args.max_line_bytes,
        max_records=args.max_records,
        max_depth=args.max_depth,
        baseline_label=str(contract_path),
    )
    rendered = format_report(report, args.format)
    if rendered:
        print(rendered)
    threshold = _parse_fail_on(args.fail_on)
    return 1 if report.exceeds(threshold) else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    _validate_gate_args(args)
    fmt = None if args.input_format == "auto" else args.input_format
    report = diff_datasets(
        args.baseline,
        args.candidate,
        input_format=fmt,
        max_null_delta=args.max_null_delta,
        required_ratio=args.required_ratio,
        strict_extra_fields=args.strict_extra_fields,
        check_pii=not args.no_pii,
        max_line_bytes=args.max_line_bytes,
        max_records=args.max_records,
        max_depth=args.max_depth,
    )
    rendered = format_report(report, args.format)
    if rendered:
        print(rendered)
    threshold = _parse_fail_on(args.fail_on)
    return 1 if report.exceeds(threshold) else 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "infer":
            return _cmd_infer(args)
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "diff":
            return _cmd_diff(args)
        parser.error(f"Unknown command: {args.command}")
        return 2
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"drift-gate error: {exc}", file=sys.stderr)
        return 2
