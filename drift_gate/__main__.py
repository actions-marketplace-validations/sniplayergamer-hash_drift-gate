"""Allow running drift-gate via `python -m drift_gate`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
