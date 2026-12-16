"""Core unit tests for drift-gate (infer, check, diff, PII, formatters)."""

from __future__ import annotations

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from drift_gate.checker import check_dataset, diff_datasets
from drift_gate.cli import main as cli_main
from drift_gate.formatters import format_report
from drift_gate.models import SchemaContract, Severity
from drift_gate.pii import scan_string_for_pii
from drift_gate.profiler import infer_contract
from drift_gate.reader import ReaderError


def _write_jsonl(path: Path, records: list[dict | str]) -> Path:
    lines = [
        r if isinstance(r, str) else json.dumps(r, ensure_ascii=False)
        for r in records
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestDriftGateCore(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_infer_and_check_clean_jsonl(self) -> None:
        base = _write_jsonl(
            self.tmp / "base.jsonl",
            [
                {"id": i, "status": "ok" if i % 2 == 0 else "retry", "score": 0.95, "active": True}
                for i in range(1, 11)
            ],
        )
        contract = infer_contract(base)
        self.assertEqual(contract.record_count, 10)
        self.assertEqual(contract.fields["id"].types, ["int"])
        self.assertEqual(contract.fields["active"].types, ["bool"])
        self.assertEqual(contract.fields["status"].enum_values, ["ok", "retry"])

        # Round-trip serialization
        restored = SchemaContract.from_dict(contract.to_dict())
        report = check_dataset(base, restored)
        self.assertEqual(report.findings, [])
        self.assertFalse(report.exceeds(Severity.LOW))

    def test_dr001_missing_required_field(self) -> None:
        base = _write_jsonl(
            self.tmp / "base.jsonl",
            [{"id": i, "user": {"tier": "pro"}} for i in range(5)],
        )
        cand = _write_jsonl(
            self.tmp / "cand.jsonl",
            [{"id": i} for i in range(5)],
        )
        report = diff_datasets(base, cand)
        dr001 = [f for f in report.findings if f.rule_id == "DR001"]
        self.assertEqual(len(dr001), 1)
        self.assertEqual(dr001[0].severity, Severity.CRITICAL)
        self.assertEqual(dr001[0].field_path, "user.tier")

    def test_dr002_breaking_type_drift_bool_vs_int(self) -> None:
        base = _write_jsonl(
            self.tmp / "base.jsonl",
            [{"id": i, "count": i * 2} for i in range(5)],
        )
        cand = _write_jsonl(
            self.tmp / "cand.jsonl",
            [{"id": 1, "count": True}, {"id": 2, "count": "4"}],
        )
        report = diff_datasets(base, cand)
        dr002 = [f for f in report.findings if f.rule_id == "DR002"]
        self.assertEqual(len(dr002), 2)
        self.assertTrue(all(f.severity == Severity.CRITICAL for f in dr002))

    def test_dr003_null_rate_spike(self) -> None:
        base = _write_jsonl(
            self.tmp / "base.jsonl",
            [{"id": i, "note": None if i == 0 else "ok"} for i in range(20)],  # 5% null
        )
        cand = _write_jsonl(
            self.tmp / "cand.jsonl",
            [{"id": i, "note": None if i < 6 else "ok"} for i in range(20)],  # 30% null (+25pp)
        )
        report = diff_datasets(base, cand, max_null_delta=0.05)
        dr003 = [f for f in report.findings if f.rule_id == "DR003"]
        self.assertEqual(len(dr003), 1)
        self.assertEqual(dr003[0].severity, Severity.HIGH)
        self.assertEqual(dr003[0].field_path, "note")

    def test_dr004_extra_field_strict_toggle(self) -> None:
        base = _write_jsonl(self.tmp / "base.jsonl", [{"id": 1}])
        cand = _write_jsonl(self.tmp / "cand.jsonl", [{"id": 1, "debug_flag": "x"}])

        report_lenient = diff_datasets(base, cand, strict_extra_fields=False)
        dr004_low = [f for f in report_lenient.findings if f.rule_id == "DR004"]
        self.assertEqual(dr004_low[0].severity, Severity.LOW)

        report_strict = diff_datasets(base, cand, strict_extra_fields=True)
        dr004_high = [f for f in report_strict.findings if f.rule_id == "DR004"]
        self.assertEqual(dr004_high[0].severity, Severity.HIGH)

    def test_dr005_enum_domain_drift(self) -> None:
        base = _write_jsonl(
            self.tmp / "base.jsonl",
            [{"id": i, "env": "prod" if i % 2 == 0 else "staging"} for i in range(6)],
        )
        cand = _write_jsonl(
            self.tmp / "cand.jsonl",
            [{"id": 1, "env": "prod"}, {"id": 2, "env": "dev-unknown"}],
        )
        report = diff_datasets(base, cand)
        dr005 = [f for f in report.findings if f.rule_id == "DR005"]
        self.assertEqual(len(dr005), 1)
        self.assertEqual(dr005[0].severity, Severity.MEDIUM)
        self.assertEqual(dr005[0].evidence, "dev-unknown")

    def test_dr006_pii_and_secret_leaks_are_masked(self) -> None:
        raw_email = "alice.secret@example.org"
        raw_aws = "AKIAIOSFODNN7EXAMPLE"
        raw_gh = "ghp_" + "A" * 36
        base = _write_jsonl(self.tmp / "base.jsonl", [{"id": 1, "msg": "hello"}])
        cand = _write_jsonl(
            self.tmp / "cand.jsonl",
            [
                {"id": 1, "msg": f"contact {raw_email}"},
                {"id": 2, "msg": f"key={raw_aws} token={raw_gh}"},
            ],
        )
        report = diff_datasets(base, cand)
        dr006 = [f for f in report.findings if f.rule_id == "DR006"]
        self.assertGreaterEqual(len(dr006), 3)

        # Ensure raw secrets NEVER appear in text, json, markdown, or github outputs
        for fmt in ("text", "json", "markdown", "github"):
            rendered = format_report(report, fmt)
            self.assertNotIn(raw_email, rendered)
            self.assertNotIn(raw_aws, rendered)
            self.assertNotIn(raw_gh, rendered)

    def test_dr006_credit_card_prefix_and_luhn(self) -> None:
        # Valid Visa test card (4111-1111-1111-1111)
        hits = scan_string_for_pii("card=4111-1111-1111-1111")
        self.assertTrue(any(h.kind == "credit_card" and h.masked == "****-****-****-1111" for h in hits))
        # Non-card 16-digit Luhn-valid numeric ID (starts with 9) should NOT false-positive
        non_card_hits = scan_string_for_pii("trace_id=9000000000000002")
        self.assertFalse(any(h.kind == "credit_card" for h in non_card_hits))
        # Secret beyond 4096 chars (e.g. at 8000 chars) is still caught
        padded = ("x" * 8000) + " AKIAIOSFODNN7EXAMPLE"
        self.assertTrue(any(h.kind == "aws_access_key" for h in scan_string_for_pii(padded)))

    def test_dr007_malformed_jsonl_and_gzip_csv(self) -> None:
        # Gzipped JSONL with one malformed line
        gz_path = self.tmp / "cand.jsonl.gz"
        with gzip.open(gz_path, "wt", encoding="utf-8") as fh:
            fh.write('{"id": 1}\n')
            fh.write("{not valid json\n")
            fh.write('{"id": 2}\n')
        base = _write_jsonl(self.tmp / "base.jsonl", [{"id": 1}])
        report = diff_datasets(base, gz_path)
        dr007 = [f for f in report.findings if f.rule_id == "DR007"]
        self.assertEqual(len(dr007), 1)
        self.assertEqual(dr007[0].line, 2)
        self.assertEqual(report.record_count, 2)
        self.assertEqual(report.malformed_count, 1)

        # CSV type inference & drift
        csv_base = self.tmp / "base.csv"
        csv_base.write_text("id,amount,ok\n1,10.5,true\n2,20.0,false\n", encoding="utf-8")
        csv_cand = self.tmp / "cand.csv"
        csv_cand.write_text("id,amount,ok\n1,not_a_number,true\n", encoding="utf-8")
        csv_report = diff_datasets(csv_base, csv_cand)
        self.assertTrue(any(f.rule_id == "DR002" and f.field_path == "amount" for f in csv_report.findings))

    def test_corrupt_gzip_and_missing_file_return_clean_error(self) -> None:
        bad_gz = self.tmp / "broken.jsonl.gz"
        bad_gz.write_bytes(b"not a real gzip stream")
        with self.assertRaises(ReaderError):
            infer_contract(bad_gz)
        # CLI returns exit code 2 (not uncaught traceback)
        self.assertEqual(cli_main(["infer", str(bad_gz)]), 2)
        self.assertEqual(cli_main(["infer", str(self.tmp / "does_not_exist.jsonl")]), 2)


if __name__ == "__main__":
    unittest.main()
