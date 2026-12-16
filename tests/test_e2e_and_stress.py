"""Comprehensive E2E CLI, malformed/empty, large-file stress, and Turkish/Unicode tests."""

from __future__ import annotations

import gzip
import json
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from drift_gate.checker import check_dataset, diff_datasets
from drift_gate.models import Severity
from drift_gate.profiler import infer_contract

REPO_ROOT = Path(__file__).resolve().parents[1]


def _run_cli(args: list[str], *, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "drift_gate", *args],
        cwd=str(REPO_ROOT),
        input=stdin_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )


class TestDriftGateE2EAndStress(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_e2e_infer_check_diff_and_exit_codes(self) -> None:
        base = self.tmp / "base.jsonl"
        cand = self.tmp / "cand.jsonl"
        contract_file = self.tmp / "contract.json"

        base.write_text(
            "\n".join(
                json.dumps({"id": i, "tier": "free" if i % 2 == 0 else "pro", "score": 1.5})
                for i in range(1, 11)
            )
            + "\n",
            encoding="utf-8",
        )
        cand.write_text(
            "\n".join(
                [
                    json.dumps({"id": 1, "tier": "enterprise", "score": "bad_float"}),
                    json.dumps({"id": 2, "tier": "pro", "score": 2.0, "extra_col": "hi"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        # 1. --version
        ver = _run_cli(["--version"])
        self.assertEqual(ver.returncode, 0)
        self.assertIn("drift-gate", ver.stdout)

        # 2. infer -o contract.json
        r_infer = _run_cli(["infer", str(base), "-o", str(contract_file)])
        self.assertEqual(r_infer.returncode, 0, r_infer.stderr)
        self.assertTrue(contract_file.exists())

        # 3. check clean baseline -> exit 0
        r_clean = _run_cli(["check", str(base), "--contract", str(contract_file), "--format", "json"])
        self.assertEqual(r_clean.returncode, 0, r_clean.stderr)
        payload = json.loads(r_clean.stdout)
        self.assertEqual(payload["findings"], [])

        # 4. check drifted candidate -> exit 1 (CRITICAL DR002)
        r_drift = _run_cli(["check", str(cand), "--contract", str(contract_file), "--format", "json"])
        self.assertEqual(r_drift.returncode, 1)
        drift_data = json.loads(r_drift.stdout)
        rule_ids = {f["rule_id"] for f in drift_data["findings"]}
        self.assertIn("DR002", rule_ids)
        self.assertIn("DR005", rule_ids)
        self.assertIn("DR004", rule_ids)

        # 5. --fail-on none -> exit 0 even with CRITICAL findings
        r_none = _run_cli(
            ["diff", str(base), str(cand), "--format", "markdown", "--fail-on", "none"]
        )
        self.assertEqual(r_none.returncode, 0)
        self.assertIn("| Severity | Rule | Field | Line | Details |", r_none.stdout)

        # 6. --format github emits ::error annotations
        r_gh = _run_cli(["diff", str(base), str(cand), "--format", "github"])
        self.assertEqual(r_gh.returncode, 1)
        self.assertIn("::error ", r_gh.stdout)

    def test_e2e_stdin_jsonl_and_csv(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text('{"id": 1, "name": "ok"}\n{"id": 2, "name": "ok"}\n', encoding="utf-8")
        contract_file = self.tmp / "c.json"
        self.assertEqual(_run_cli(["infer", str(base), "-o", str(contract_file)]).returncode, 0)

        # Pipe clean JSONL via stdin '-'
        r_ok = _run_cli(
            ["check", "-", "--contract", str(contract_file)],
            stdin_text='{"id": 3, "name": "ok"}\n',
        )
        self.assertEqual(r_ok.returncode, 0, r_ok.stderr)

        # Pipe CSV via stdin '-' with --input-format csv
        r_csv = _run_cli(
            ["infer", "-", "--input-format", "csv"],
            stdin_text="id,price,active\n1,12.5,true\n2,19.0,false\n",
        )
        self.assertEqual(r_csv.returncode, 0, r_csv.stderr)
        c_data = json.loads(r_csv.stdout)
        self.assertEqual(c_data["input_format"], "csv")
        self.assertEqual(c_data["fields"]["price"]["types"], ["float"])
        self.assertEqual(c_data["fields"]["active"]["types"], ["bool"])

    def test_malformed_empty_oversized_and_deep_nesting(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text('{"id": 1, "msg": "ok"}\n', encoding="utf-8")
        contract = infer_contract(base)

        # 1. Empty 0-byte file triggers DR007 CRITICAL
        empty_file = self.tmp / "empty.jsonl"
        empty_file.write_text("", encoding="utf-8")
        rep_empty = check_dataset(empty_file, contract)
        self.assertTrue(
            any(f.rule_id == "DR007" and f.severity == Severity.CRITICAL for f in rep_empty.findings)
        )

        # 2. Non-object JSONL + oversized line + deep nesting + valid recovery line
        deep_obj: dict = {"leaf": 1}
        for _ in range(25):
            deep_obj = {"n": deep_obj}
        mixed = self.tmp / "mixed.jsonl"
        mixed.write_text(
            "\n".join(
                [
                    "[1, 2, 3]",
                    '"just a string"',
                    json.dumps({"id": 1, "msg": "x" * 2000}),  # oversized for max_line_bytes=256
                    json.dumps(deep_obj),  # exceeds max_depth=10
                    json.dumps({"id": 99, "msg": "valid_after_errors"}),
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        rep_mixed = check_dataset(mixed, contract, max_line_bytes=256, max_depth=10)
        self.assertEqual(rep_mixed.record_count, 1)
        self.assertEqual(rep_mixed.malformed_count, 4)
        self.assertTrue(any(f.rule_id == "DR007" for f in rep_mixed.findings))

        # 3. CSV with UTF-8 BOM and column count mismatch
        csv_file = self.tmp / "bom.csv"
        csv_file.write_text("\ufeffid,msg\n1,hello\n2,too,many,cols\n3,ok\n", encoding="utf-8")
        rep_csv = check_dataset(csv_file, contract)
        self.assertEqual(rep_csv.record_count, 2)
        self.assertEqual(rep_csv.malformed_count, 1)

        # 4. Invalid contract JSON returns exit code 2
        bad_contract = self.tmp / "bad_contract.json"
        bad_contract.write_text('{"not_fields": []}', encoding="utf-8")
        r_bad = _run_cli(["check", str(base), "--contract", str(bad_contract)])
        self.assertEqual(r_bad.returncode, 2)
        self.assertIn("drift-gate error:", r_bad.stderr)

    def test_large_streaming_dataset_25k_records(self) -> None:
        big_gz = self.tmp / "big_25k.jsonl.gz"
        n_rows = 25_000
        with gzip.open(big_gz, "wt", encoding="utf-8") as fh:
            for i in range(n_rows):
                fh.write(
                    f'{{"id":{i},"status":"{"ok" if i % 3 else "warn"}","uid":"user_{i}","val":{i % 100}}}\n'
                )

        t0 = time.perf_counter()
        contract = infer_contract(big_gz)
        elapsed_infer = time.perf_counter() - t0

        self.assertEqual(contract.record_count, n_rows)
        self.assertEqual(contract.malformed_count, 0)
        self.assertEqual(contract.fields["status"].enum_values, ["ok", "warn"])
        # High-cardinality string field must overflow enum cleanly to None (bounded memory)
        self.assertIsNone(contract.fields["uid"].enum_values)
        self.assertLess(elapsed_infer, 5.0, f"Streaming infer took too long: {elapsed_infer:.2f}s")

        t1 = time.perf_counter()
        report = check_dataset(big_gz, contract, check_pii=True)
        elapsed_check = time.perf_counter() - t1

        self.assertEqual(report.record_count, n_rows)
        self.assertEqual(report.findings, [])
        self.assertLess(elapsed_check, 6.0, f"Streaming check took too long: {elapsed_check:.2f}s")

    def test_turkish_and_multilingual_unicode_roundtrip(self) -> None:
        base = self.tmp / "veri_şeması_özel.jsonl"
        cand = self.tmp / "aday_şema_ğüşiöç.jsonl"
        contract_file = self.tmp / "sözleşme.json"

        turkish_rows = [
            {
                "kullanıcı_adı": f"Çağrı_Şahin_{i}",
                "şehir": "İstanbul" if i % 2 == 0 else "İzmir",
                "açıklama": f"Türkçe not #{i}: ğüşıöç ĞÜŞİÖÇ — 日本語 🚀",
            }
            for i in range(6)
        ]
        base.write_text(
            "\n".join(json.dumps(r, ensure_ascii=False) for r in turkish_rows) + "\n",
            encoding="utf-8",
        )
        cand.write_text(
            json.dumps(
                {
                    "kullanıcı_adı": "Özgür_Işık",
                    "şehir": "Muğla",  # enum drift outside ["İzmir", "İstanbul"]
                    "açıklama": "Yeni kayıt açıklaması",
                },
                ensure_ascii=False,
            )
            + "\n",
            encoding="utf-8",
        )

        r_inf = _run_cli(["infer", str(base), "-o", str(contract_file)])
        self.assertEqual(r_inf.returncode, 0, r_inf.stderr)
        contract_data = json.loads(contract_file.read_text(encoding="utf-8"))
        # Unique string columns must NOT be misclassified as enums
        self.assertNotIn("enum_values", contract_data["fields"]["kullanıcı_adı"])
        self.assertNotIn("enum_values", contract_data["fields"]["açıklama"])
        self.assertEqual(contract_data["fields"]["şehir"]["enum_values"], ["İstanbul", "İzmir"])

        r_chk = _run_cli(
            ["check", str(cand), "--contract", str(contract_file), "--format", "json", "--fail-on", "medium"]
        )
        self.assertEqual(r_chk.returncode, 1)
        data = json.loads(r_chk.stdout)
        dr005 = [f for f in data["findings"] if f["rule_id"] == "DR005"]
        self.assertEqual(len(dr005), 1)
        self.assertEqual(dr005[0]["field_path"], "şehir")
        self.assertEqual(dr005[0]["evidence"], "Muğla")

    def test_nested_array_objects_and_csv_gz_quoted_commas(self) -> None:
        # 1. Nested array of objects: type drift + PII leak inside array element
        base = self.tmp / "orders_base.jsonl"
        cand = self.tmp / "orders_cand.jsonl"
        base.write_text(
            json.dumps({"order_id": 1, "items": [{"sku": "A1", "qty": 2}]}) + "\n",
            encoding="utf-8",
        )
        cand.write_text(
            json.dumps(
                {"order_id": 1, "items": [{"sku": "leak@corp.example", "qty": "two"}]}
            )
            + "\n",
            encoding="utf-8",
        )
        rep = diff_datasets(base, cand)
        self.assertTrue(any(f.rule_id == "DR002" and f.field_path == "items[].qty" for f in rep.findings))
        self.assertTrue(any(f.rule_id == "DR006" and f.field_path == "items[].sku" for f in rep.findings))

        # 2. Gzipped CSV with quoted commas and escaped quotes
        csv_gz = self.tmp / "events.csv.gz"
        with gzip.open(csv_gz, "wt", encoding="utf-8") as fh:
            fh.write('id,label,amount\n1,"Istanbul, TR",42.5\n2,"Quote ""ok""",10.0\n')
        c = infer_contract(csv_gz)
        self.assertEqual(c.input_format, "csv")
        self.assertEqual(c.record_count, 2)
        self.assertEqual(c.fields["label"].types, ["str"])
        self.assertEqual(c.fields["amount"].types, ["float"])

    def test_action_yml_marketplace_constraints(self) -> None:
        action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
        m_desc = re.search(r'^description:\s*"([^"]+)"', action_text, re.MULTILINE)
        self.assertIsNotNone(m_desc, "action.yml missing top-level description")
        assert m_desc is not None
        self.assertLessEqual(len(m_desc.group(1)), 120)
        self.assertIn("branding:", action_text)
        self.assertIn("icon:", action_text)
        self.assertIn("color:", action_text)


if __name__ == "__main__":
    unittest.main()
