"""drift-gate: Zero-dependency streaming JSONL/NDJSON/CSV schema-drift & PII leak gate."""

from .checker import check_dataset, diff_datasets
from .models import CheckReport, FieldProfile, Finding, SchemaContract, Severity
from .profiler import infer_contract

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "Severity",
    "Finding",
    "FieldProfile",
    "SchemaContract",
    "CheckReport",
    "infer_contract",
    "check_dataset",
    "diff_datasets",
]
