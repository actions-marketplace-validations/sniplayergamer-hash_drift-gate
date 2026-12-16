"""Injection-safe output formatters for drift-gate reports."""

from __future__ import annotations

import json
import re

from .models import CheckReport, Severity

# Strip C0/C1 control chars (including ESC/CSI) and Unicode bidi overrides (Trojan Source)
_UNSAFE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def _sanitize_text(text: str) -> str:
    return _UNSAFE_CTRL_RE.sub("", text)


def _sanitize_single_line(text: str) -> str:
    return _sanitize_text(text).replace("\r\n", " ").replace("\n", " ").replace("\r", " ")


def _escape_md_cell(text: str) -> str:
    return _sanitize_single_line(text).replace("|", "\\|").replace("`", "\\`")


def _escape_gh_data(text: str) -> str:
    cleaned = _sanitize_text(text)
    return (
        cleaned.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_gh_prop(text: str) -> str:
    return (
        _escape_gh_data(text)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def format_text(report: CheckReport) -> str:
    counts = report.counts_by_severity()
    lines = [
        f"drift-gate {_sanitize_single_line(report.mode)}: {_sanitize_single_line(report.target)}",
        f"Baseline: {_sanitize_single_line(report.baseline)}",
        f"Records: {report.record_count} valid, {report.malformed_count} malformed",
        (
            "Summary: "
            f"critical={counts['critical']} high={counts['high']} "
            f"medium={counts['medium']} low={counts['low']} info={counts['info']}"
        ),
    ]
    if not report.findings:
        lines.append("PASS: No schema drift or PII leaks detected.")
        return "\n".join(lines)

    lines.append("")
    for f in report.findings:
        loc_parts = []
        if f.field_path:
            loc_parts.append(f"field={_sanitize_single_line(f.field_path)}")
        if f.line is not None:
            loc_parts.append(f"line={f.line}")
        loc = f" ({', '.join(loc_parts)})" if loc_parts else ""
        lines.append(f"[{f.severity.value.upper()}] {f.rule_id}: {_sanitize_single_line(f.title)}{loc}")
        lines.append(f"  {_sanitize_single_line(f.message)}")
        if f.evidence:
            lines.append(f"  Evidence: {_sanitize_single_line(f.evidence)}")
    return "\n".join(lines)


def format_json(report: CheckReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)


def format_markdown(report: CheckReport) -> str:
    counts = report.counts_by_severity()
    lines = [
        f"## drift-gate `{_escape_md_cell(report.mode)}` Report",
        "",
        f"- **Target:** `{_escape_md_cell(report.target)}`",
        f"- **Baseline:** `{_escape_md_cell(report.baseline)}`",
        f"- **Records:** {report.record_count} valid, {report.malformed_count} malformed",
        (
            f"- **Findings:** {len(report.findings)} "
            f"(critical: {counts['critical']}, high: {counts['high']}, "
            f"medium: {counts['medium']}, low: {counts['low']}, info: {counts['info']})"
        ),
        "",
    ]
    if not report.findings:
        lines.append("No schema drift or PII leaks detected.")
        return "\n".join(lines)

    lines.append("| Severity | Rule | Field | Line | Details |")
    lines.append("| :--- | :--- | :--- | ---: | :--- |")
    for f in report.findings:
        field_cell = f"`{_escape_md_cell(f.field_path)}`" if f.field_path else "-"
        line_cell = str(f.line) if f.line is not None else "-"
        detail = _escape_md_cell(f.message)
        if f.evidence:
            detail += f" (`{_escape_md_cell(f.evidence)}`)"
        lines.append(
            f"| **{f.severity.value.upper()}** | `{_escape_md_cell(f.rule_id)}` "
            f"| {field_cell} | {line_cell} | {detail} |"
        )
    return "\n".join(lines)


def format_github(report: CheckReport) -> str:
    if not report.findings:
        return ""
    lines: list[str] = []
    file_prop = _escape_gh_prop(report.target)
    for f in report.findings:
        if f.severity >= Severity.HIGH:
            level = "error"
        elif f.severity == Severity.MEDIUM:
            level = "warning"
        else:
            level = "notice"
        props = [f"file={file_prop}"]
        if f.line is not None and f.line > 0:
            props.append(f"line={f.line}")
        title = _escape_gh_prop(f"{f.rule_id}: {f.title}")
        props.append(f"title={title}")
        msg = _escape_gh_data(f.message)
        if f.evidence:
            msg += _escape_gh_data(f" [evidence: {f.evidence}]")
        lines.append(f"::{level} {','.join(props)}::{msg}")
    return "\n".join(lines)


def format_report(report: CheckReport, fmt: str) -> str:
    key = fmt.strip().lower()
    if key == "text":
        return format_text(report)
    if key == "json":
        return format_json(report)
    if key == "markdown":
        return format_markdown(report)
    if key == "github":
        return format_github(report)
    raise ValueError(f"Unsupported output format: {fmt!r}")
