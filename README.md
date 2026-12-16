# drift-gate

Zero-dependency streaming schema-drift, null-spike, and masked PII/secret leak CI gate for JSONL, NDJSON, and CSV datasets (plain, `.gz`, or `stdin`).

Built in pure Python 3.10+ standard library—no `pandas`, no `polars`, no `pydantic`, and no JVM or database required.

## Why drift-gate?

Data pipelines, LLM fine-tuning corpora, webhook dumps, and ETL exports routinely fail silently: an upstream deploy changes an `int` to a `bool` or `str`, a nullable field spikes from 1% to 40% nulls, an enum gains an unhandled value, or a raw AWS key/email/payment card leaks into a text column.

`drift-gate` streams datasets in constant memory (`O(1)` per field), infers a portable JSON contract (`infer`), enforces it in CI (`check`), or diffs two datasets directly (`diff`) with masked-only secret evidence and GitHub Actions annotations.

## Installation

Install directly from GitHub (requires Python 3.10+):

```bash
pip install git+https://github.com/sniplayergamer-hash/drift-gate.git
```

Or run directly from a cloned checkout with zero installation:

```bash
git clone https://github.com/sniplayergamer-hash/drift-gate.git
cd drift-gate
python3 -m drift_gate --help
```

## Quick Start

### 1. Infer a baseline contract and check a candidate dataset

```bash
drift-gate infer baseline.jsonl -o contract.json
drift-gate check candidate.jsonl --contract contract.json --fail-on high
```

### 2. Diff two datasets directly (supports `.jsonl`, `.ndjson`, `.csv`, `.gz`, and `-` stdin)

```bash
drift-gate diff baseline.jsonl candidate.jsonl
```

Verified CLI output (exit code `1`):

```text
drift-gate diff: candidate.jsonl
Baseline: baseline.jsonl
Records: 3 valid, 0 malformed
Summary: critical=3 high=2 medium=2 low=1 info=0

[CRITICAL] DR002: Breaking field type drift (field=note, line=1)
  Field 'note' observed unexpected type 'null' in 2 record(s) (expected: str).
  Evidence: str -> null
[CRITICAL] DR002: Breaking field type drift (field=score, line=1)
  Field 'score' observed unexpected type 'str' in 1 record(s) (expected: float).
  Evidence: float -> str
[CRITICAL] DR006: Sensitive aws_access_key leak detected in dataset (field=note, line=2)
  Field 'note' contains aws_access_key in 1 record(s) (first at line 2).
  Evidence: AKIA***
[HIGH] DR003: Null-rate spike detected (field=note)
  Field 'note' null ratio increased from 0.0% to 66.7% (+66.7%, limit +5.0%).
[HIGH] DR006: Sensitive email leak detected in dataset (field=note, line=2)
  Field 'note' contains email in 1 record(s) (first at line 2).
  Evidence: o***@example.org
[MEDIUM] DR005: Unexpected enum value outside baseline domain (field=note, line=2)
  Field 'note' saw 1 record(s) outside baseline enum values (first: '[REDACTED_SENSITIVE_VALUE]' at line 2).
  Evidence: [REDACTED_SENSITIVE_VALUE]
[MEDIUM] DR005: Unexpected enum value outside baseline domain (field=tier, line=2)
  Field 'tier' saw 1 record(s) outside baseline enum values (first: 'enterprise' at line 2).
  Evidence: enterprise
[LOW] DR004: Unexpected new field detected (field=debug_flag)
  Field 'debug_flag' is not defined in the contract (seen in 1 record(s)).
```

### 3. Stream from `stdin` or gzipped CSV

```bash
zcat events.jsonl.gz | drift-gate check - --contract contract.json --format json
drift-gate diff baseline.csv.gz candidate.csv.gz --format markdown
```

### 4. Use as a GitHub Action

```yaml
- name: Run drift-gate
  uses: sniplayergamer-hash/drift-gate@main
  with:
    command: check
    target: data/candidate.jsonl.gz
    secondary: contracts/baseline.contract.json
    format: github
    fail-on: high
```

## Rules (DR001–DR007)

| Rule | Severity | What It Catches |
| :--- | :--- | :--- |
| `DR001` | `CRITICAL` / `HIGH` | Required field completely missing or presence ratio dropped below `--required-ratio` (default `0.99`). |
| `DR002` | `CRITICAL` | Breaking type drift across dotpaths and nested arrays (`items[].qty`), distinguishing `bool` from `int` (allows `int -> float` widening). |
| `DR003` | `HIGH` | Null-rate spike exceeding `--max-null-delta` (default `+0.05`, i.e., +5 percentage points). |
| `DR004` | `LOW` / `HIGH` | Unexpected new field outside contract (`HIGH` when `--strict-extra-fields` is enabled). |
| `DR005` | `MEDIUM` | Low-cardinality enum domain drift (auto-ignores high-uniqueness IDs/names via `<= 0.5` uniqueness ratio and redacts sensitive samples). |
| `DR006` | `CRITICAL` / `HIGH` | Linear-time (ReDoS-safe) PII and secret leak detection (PEM private keys, AWS keys, GitHub tokens, Stripe keys, JWTs, emails, and IIN/BIN + Luhn payment cards) with **masked-only** output. |
| `DR007` | `HIGH` / `CRITICAL` | Malformed JSONL/CSV rows, oversized lines, excessive nesting depth, or zero valid records. |

## CLI Reference & Exit Codes

- `drift-gate infer <dataset> [-o contract.json] [--input-format auto|jsonl|csv]`
- `drift-gate check <dataset> --contract <contract.json> [--format text|json|markdown|github] [--fail-on critical|high|medium|low|info|none] [--max-null-delta 0.05] [--required-ratio 0.99] [--strict-extra-fields] [--no-pii]`
- `drift-gate diff <baseline> <candidate> [same gate flags as check]`
- **Exit codes:** `0` = passed gate, `1` = finding met or exceeded `--fail-on`, `2` = CLI/IO/corrupt-stream error.

## Comparison with Existing Tools

| Capability | `drift-gate` | [rmoralespp/jsonl](https://github.com/rmoralespp/jsonl) | [Amarel-Taylor-Scott/jsonlkit](https://github.com/Amarel-Taylor-Scott/jsonlkit) | [MrFrayman/Schema-Drift-Detector-CLI](https://github.com/MrFrayman/Schema-Drift-Detector-CLI) |
| :--- | :---: | :---: | :---: | :---: |
| Zero external dependencies (Python stdlib) | Yes | Yes | Yes | No |
| Streaming `.jsonl` / `.ndjson` / `.csv` / `.gz` / `stdin` | Yes | JSONL only | JSONL only | Single JSON / URL |
| Contract inference (`infer`) + enforcement (`check`) | Yes | No | No | No |
| Null-rate spike (`DR003`) & enum drift (`DR005`) | Yes | No | No | No |
| Masked PII & secret leak gate (`DR006`, Luhn + IIN) | Yes | No | No | No |
| Composite GitHub Action (`action.yml`) | Yes | No | No | No |

## Security & Hardening Guarantees

- **Zero raw secret leakage:** `DR006` emits masked prefixes/last-4 only, and `DR005` automatically redacts sensitive values to `[REDACTED_SENSITIVE_VALUE]` across `text`, `json`, `markdown`, and `github` formatters.
- **Decompression & memory DoS bounds:** Enforces `max_line_bytes` (1 MiB), `max_total_bytes` (256 MiB decompressed stream cap), `max_depth` (32 + `RecursionError` catch), `max_records` (1,000,000), and `max_fields` (10,000).
- **Injection-safe reporting:** Strips C0/C1 control codes (including ESC/CSI), Unicode bidi overrides (Trojan Source), and escapes Markdown pipes/backticks and GitHub Actions workflow commands.
- **ReDoS-safe scanning:** All regexes in `drift_gate/pii.py` are strictly linear-time and verified against 32 KB adversarial payloads.

## When to Use / When NOT to Use

**Use `drift-gate` when:**
- You need a fast, zero-dependency CI gate for JSONL/NDJSON/CSV exports, ML/LLM training shards, or webhook archives.
- You want to catch silent schema breaks (`bool` vs `int`, dropped columns, null spikes) and accidental PII/secret leaks in one pass without installing `pandas`, `pydantic`, or `Great Expectations`.

**Do NOT use `drift-gate` when:**
- You need full SQL warehouse/Parquet/Avro orchestration or multi-table statistical anomaly modeling (use Great Expectations, Soda, or dbt tests instead).
- You need complex JSON Schema Draft 2020-12 conditional validation (`oneOf`/`allOf`/`$ref`).

## Development & Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see [LICENSE](LICENSE).
