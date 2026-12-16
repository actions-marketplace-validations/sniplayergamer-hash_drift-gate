"""Adversarial security & regression test suite for drift-gate."""

from __future__ import annotations

import gzip
import json
import tempfile
import time
import unittest
from pathlib import Path

from drift_gate.checker import check_dataset, diff_datasets
from drift_gate.cli import main as cli_main
from drift_gate.formatters import format_report
from drift_gate.pii import scan_string_for_pii
from drift_gate.profiler import infer_contract
from drift_gate.reader import ReaderError


class TestDriftGateSecurityAdversarial(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_gzip_decompression_bomb_stopped_by_total_byte_cap(self) -> None:
        bomb = self.tmp / "bomb.jsonl.gz"
        # Highly compressible 2 MiB single line without newline (~3 KB compressed)
        with gzip.open(bomb, "wt", encoding="utf-8") as fh:
            fh.write("A" * (2 * 1024 * 1024))

        t0 = time.perf_counter()
        with self.assertRaises(ReaderError):
            infer_contract(bomb, max_line_bytes=4096, max_total_bytes=65536)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"Gzip bomb check took too long: {elapsed:.2f}s")

    def test_extreme_json_nesting_no_recursion_error_crash(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text('{"id": 1}\n', encoding="utf-8")
        deep = self.tmp / "deep_2500.jsonl"
        # 2500 nested objects exceeds Python default recursion limit (~1000)
        deep.write_text('{"a":' * 2500 + "1" + "}" * 2500 + "\n", encoding="utf-8")

        report = diff_datasets(base, deep)
        self.assertEqual(report.malformed_count, 1)
        self.assertTrue(any(f.rule_id == "DR007" for f in report.findings))

    def test_dynamic_key_flood_bounded_by_max_fields(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text('{"id": 1}\n', encoding="utf-8")
        flood = self.tmp / "flood.jsonl"
        flood.write_text(
            "\n".join(json.dumps({"id": i, f"dyn_{i}": i}) for i in range(200)) + "\n",
            encoding="utf-8",
        )

        # Contract inference caps tracked fields
        c = infer_contract(flood, max_fields=25)
        self.assertLessEqual(len(c.fields), 25)

        # Checker caps extra_fields and emits overflow summary finding
        rep = diff_datasets(base, flood, max_fields=25)
        dr004 = [f for f in rep.findings if f.rule_id == "DR004"]
        # 25 tracked extra fields + 1 overflow summary
        self.assertEqual(len(dr004), 26)
        self.assertTrue(any("tracking cap" in f.message for f in dr004))

    def test_dr005_enum_violation_redacts_leaked_secret(self) -> None:
        raw_aws = "AKIAIOSFODNN7EXAMPLE"
        raw_email = "ceo.private@corp.example"
        base = self.tmp / "base.jsonl"
        base.write_text(
            "\n".join(json.dumps({"status": "ok" if i % 2 == 0 else "err"}) for i in range(6))
            + "\n",
            encoding="utf-8",
        )
        cand = self.tmp / "cand.jsonl"
        cand.write_text(
            json.dumps({"status": f"leak {raw_aws} {raw_email}"}) + "\n",
            encoding="utf-8",
        )
        report = diff_datasets(base, cand)
        dr005 = [f for f in report.findings if f.rule_id == "DR005"]
        self.assertEqual(len(dr005), 1)
        self.assertEqual(dr005[0].evidence, "[REDACTED_SENSITIVE_VALUE]")

        # Raw secret must NEVER appear in ANY formatter output
        for fmt in ("text", "json", "markdown", "github"):
            out = format_report(report, fmt)
            self.assertNotIn(raw_aws, out)
            self.assertNotIn(raw_email, out)

    def test_output_injection_sanitization_all_formatters(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text(
            "\n".join(json.dumps({"tag": "a" if i % 2 == 0 else "b"}) for i in range(6)) + "\n",
            encoding="utf-8",
        )
        # Adversarial enum value + extra field name with workflow command, ANSI, C1 CSI, bidi, pipes
        evil_val = "x\n::error::INJECTED\x1b[31m\x9b31m\u202e|break|"
        evil_key = "k\n[CRITICAL] FAKE\x1b[0m|pipe`"
        cand = self.tmp / "cand.jsonl"
        cand.write_text(json.dumps({"tag": evil_val, evil_key: 1}) + "\n", encoding="utf-8")

        report = diff_datasets(base, cand)

        gh_out = format_report(report, "github")
        # Each annotation must be strictly one line (no injected ::error:: line)
        for line in gh_out.splitlines():
            self.assertTrue(line.startswith(("::error ", "::warning ", "::notice ")))
        self.assertNotIn("\x1b", gh_out)
        self.assertNotIn("\x9b", gh_out)
        self.assertNotIn("\u202e", gh_out)

        md_out = format_report(report, "markdown")
        self.assertNotIn("\x1b", md_out)
        self.assertNotIn("\u202e", md_out)
        self.assertIn("\\|", md_out)

        txt_out = format_report(report, "text")
        self.assertNotIn("\x1b", txt_out)
        self.assertNotIn("\x9b", txt_out)
        self.assertNotIn("\u202e", txt_out)
        # Forged line starting with "[CRITICAL] FAKE" must NOT appear on its own line
        self.assertFalse(any(line.startswith("[CRITICAL] FAKE") for line in txt_out.splitlines()))

    def test_redos_linear_time_on_adversarial_32kb_payloads(self) -> None:
        payloads = [
            "a" * 32768 + "@",
            "1 " * 16384 + "x",
            "-----BEGIN " + "A" * 32768,
            "eyJ" + "a" * 32768,
            "ghp_" + "!" * 32768,
        ]
        t0 = time.perf_counter()
        for p in payloads:
            self.assertEqual(scan_string_for_pii(p), [])
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.25, f"ReDoS regression detected: {elapsed:.3f}s")

    def test_cli_rejects_invalid_safety_limits_and_ratios(self) -> None:
        base = self.tmp / "base.jsonl"
        base.write_text('{"id": 1}\n', encoding="utf-8")
        self.assertEqual(cli_main(["infer", str(base), "--max-line-bytes", "0"]), 2)
        self.assertEqual(cli_main(["infer", str(base), "--max-records", "-1"]), 2)
        self.assertEqual(cli_main(["diff", str(base), str(base), "--max-null-delta", "1.5"]), 2)
        self.assertEqual(cli_main(["diff", str(base), str(base), "--required-ratio", "-0.1"]), 2)


if __name__ == "__main__":
    unittest.main()
