"""Allow ``python -m log_sentinel``."""

from __future__ import annotations

from log_sentinel.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
