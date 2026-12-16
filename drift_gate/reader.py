"""Streaming JSONL/NDJSON and CSV reader with gzip, stdin, and DoS safety limits."""

from __future__ import annotations

import csv
import gzip
import io
import json
import math
import os
import sys
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator, TextIO

DEFAULT_MAX_LINE_BYTES = 1024 * 1024  # 1 MiB per line
DEFAULT_MAX_RECORDS = 1_000_000
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_TOTAL_BYTES = 256 * 1024 * 1024  # 256 MiB decompressed stream cap


class ReaderError(ValueError):
    """Raised when an input file cannot be opened, is corrupt, or exceeds safety limits."""


@dataclass(frozen=True)
class RecordEvent:
    """Single streamed record or malformed-line diagnostic."""

    line_no: int
    record: dict[str, Any] | None
    error: str | None = None


def detect_input_format(path: str, explicit_format: str | None = None) -> str:
    """Determine input format ('jsonl' or 'csv') from flag or filename."""
    if explicit_format and explicit_format != "auto":
        if explicit_format not in {"jsonl", "csv"}:
            raise ReaderError(f"Unsupported input format '{explicit_format}'.")
        return explicit_format
    if path == "-":
        return "jsonl"
    lower = path.lower()
    if lower.endswith(".gz"):
        lower = lower[:-3]
    if lower.endswith(".csv"):
        return "csv"
    if lower.endswith((".jsonl", ".ndjson", ".json")):
        return "jsonl"
    return "jsonl"


def _open_text_stream(path: str) -> tuple[TextIO, bool]:
    """Open file (plain or .gz) or stdin; return (stream, should_close)."""
    if path == "-":
        return sys.stdin, False
    p = Path(path)
    if not p.exists():
        raise ReaderError(f"Input file not found: {path}")
    if not p.is_file():
        raise ReaderError(f"Input path is not a regular file: {path}")
    if p.name.lower().endswith(".gz"):
        try:
            return gzip.open(p, "rt", encoding="utf-8", errors="replace", newline=""), True
        except OSError as exc:
            raise ReaderError(f"Cannot open gzip file '{path}': {exc}") from exc
    try:
        return open(p, "r", encoding="utf-8", errors="replace", newline=""), True
    except OSError as exc:
        raise ReaderError(f"Cannot open file '{path}': {exc}") from exc


def _coerce_csv_value(raw: str) -> Any:
    """Infer scalar Python type from a CSV cell string."""
    stripped = raw.strip()
    if stripped == "":
        return None
    low = stripped.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    # Integer check (reject leading-zero IDs like "00123")
    if (stripped.isdigit() and (len(stripped) == 1 or not stripped.startswith("0"))) or (
        stripped.startswith("-")
        and len(stripped) > 1
        and stripped[1:].isdigit()
        and (len(stripped) == 2 or not stripped[1:].startswith("0"))
    ):
        try:
            return int(stripped)
        except ValueError:
            pass
    try:
        num = float(stripped)
        if math.isfinite(num):
            return num
    except ValueError:
        pass
    return raw


def _check_depth(obj: Any, max_depth: int, current: int = 0) -> bool:
    """Return True if nested structure exceeds max_depth."""
    if current > max_depth:
        return True
    if isinstance(obj, dict):
        return any(_check_depth(v, max_depth, current + 1) for v in obj.values())
    if isinstance(obj, list):
        return any(_check_depth(v, max_depth, current + 1) for v in obj)
    return False


def iter_records(
    path: str | os.PathLike[str],
    *,
    input_format: str | None = None,
    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    max_records: int = DEFAULT_MAX_RECORDS,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> Iterator[RecordEvent]:
    """Stream records from JSONL/NDJSON or CSV (plain, .gz, or stdin '-')."""
    if max_line_bytes <= 0 or max_records <= 0 or max_depth <= 0 or max_total_bytes <= 0:
        raise ReaderError("Safety limits (max_line_bytes, max_records, max_depth, max_total_bytes) must be > 0.")
    path_str = str(path)
    fmt = detect_input_format(path_str, input_format)
    stream, should_close = _open_text_stream(path_str)
    try:
        if fmt == "csv":
            yield from _iter_csv(
                stream,
                max_line_bytes=max_line_bytes,
                max_records=max_records,
                max_total_bytes=max_total_bytes,
            )
        else:
            yield from _iter_jsonl(
                stream,
                max_line_bytes=max_line_bytes,
                max_records=max_records,
                max_depth=max_depth,
                max_total_bytes=max_total_bytes,
            )
    except (gzip.BadGzipFile, EOFError, zlib.error) as exc:
        raise ReaderError(f"Corrupt or truncated gzip stream in '{path_str}': {exc}") from exc
    finally:
        if should_close:
            stream.close()


def _drain_line_bounded(
    stream: TextIO,
    max_line_bytes: int,
    total_chars: int,
    max_total_bytes: int,
) -> int:
    """Drain remainder of an oversized line while enforcing total stream cap."""
    while True:
        rest = stream.readline(max_line_bytes)
        if not rest:
            break
        total_chars += len(rest)
        if total_chars > max_total_bytes:
            raise ReaderError(
                f"Input stream exceeds maximum total size limit ({max_total_bytes} chars)."
            )
        if rest.endswith("\n"):
            break
    return total_chars


def _iter_jsonl(
    stream: TextIO,
    *,
    max_line_bytes: int,
    max_records: int,
    max_depth: int,
    max_total_bytes: int,
) -> Iterator[RecordEvent]:
    line_no = 0
    yielded = 0
    total_chars = 0
    while True:
        chunk = stream.readline(max_line_bytes + 1)
        if not chunk:
            break
        total_chars += len(chunk)
        if total_chars > max_total_bytes:
            raise ReaderError(
                f"Input stream exceeds maximum total size limit ({max_total_bytes} chars)."
            )
        line_no += 1
        if len(chunk) > max_line_bytes and not chunk.endswith("\n"):
            total_chars = _drain_line_bounded(stream, max_line_bytes, total_chars, max_total_bytes)
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"Line exceeds safety limit ({max_line_bytes} chars).",
            )
            continue

        stripped = chunk.strip()
        if line_no == 1 and stripped.startswith("\ufeff"):
            stripped = stripped.lstrip("\ufeff")
        if not stripped:
            continue

        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"Malformed JSON: {exc.msg}",
            )
            continue
        except RecursionError:
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"JSON nesting depth exceeds parser recursion limit ({max_depth}).",
            )
            continue

        if not isinstance(obj, dict):
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"Expected JSON object per line, got {type(obj).__name__}.",
            )
            continue

        if _check_depth(obj, max_depth):
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"JSON nesting depth exceeds safety limit ({max_depth}).",
            )
            continue

        yielded += 1
        if yielded > max_records:
            break
        yield RecordEvent(line_no=line_no, record=obj)


def _iter_csv(
    stream: TextIO,
    *,
    max_line_bytes: int,
    max_records: int,
    max_total_bytes: int,
) -> Iterator[RecordEvent]:
    header_line = stream.readline(max_line_bytes + 1)
    if not header_line:
        return
    total_chars = len(header_line)
    if total_chars > max_total_bytes:
        raise ReaderError(
            f"Input stream exceeds maximum total size limit ({max_total_bytes} chars)."
        )
    if header_line.startswith("\ufeff"):
        header_line = header_line.lstrip("\ufeff")
    if len(header_line) > max_line_bytes and not header_line.endswith("\n"):
        yield RecordEvent(line_no=1, record=None, error="CSV header exceeds safety line limit.")
        return

    header_rows = list(csv.reader(io.StringIO(header_line)))
    if not header_rows or not header_rows[0]:
        return
    headers = [h.strip() or f"col_{idx}" for idx, h in enumerate(header_rows[0])]
    expected_cols = len(headers)

    line_no = 1
    yielded = 0
    while True:
        raw_line = stream.readline(max_line_bytes + 1)
        if not raw_line:
            break
        total_chars += len(raw_line)
        if total_chars > max_total_bytes:
            raise ReaderError(
                f"Input stream exceeds maximum total size limit ({max_total_bytes} chars)."
            )
        line_no += 1
        if len(raw_line) > max_line_bytes and not raw_line.endswith("\n"):
            total_chars = _drain_line_bounded(stream, max_line_bytes, total_chars, max_total_bytes)
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"CSV line exceeds safety limit ({max_line_bytes} chars).",
            )
            continue

        if not raw_line.strip():
            continue
        try:
            parsed = next(csv.reader(io.StringIO(raw_line)))
        except (csv.Error, StopIteration) as exc:
            yield RecordEvent(line_no=line_no, record=None, error=f"Malformed CSV row: {exc}")
            continue

        if len(parsed) != expected_cols:
            yield RecordEvent(
                line_no=line_no,
                record=None,
                error=f"CSV column count mismatch (expected {expected_cols}, got {len(parsed)}).",
            )
            continue

        record = {headers[i]: _coerce_csv_value(parsed[i]) for i in range(expected_cols)}
        yielded += 1
        if yielded > max_records:
            break
        yield RecordEvent(line_no=line_no, record=record)
