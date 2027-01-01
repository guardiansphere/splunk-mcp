#!/usr/bin/env python3
"""Backward-compatible launcher for splunk-mcp."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"

# Prevent this file (splunk_mcp.py) from shadowing the splunk_mcp package in src/.
sys.path = [p for p in sys.path if Path(p or ".").resolve() != ROOT]
if SRC.is_dir() and str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

# Clear self-import if Python registered this script under module name "splunk_mcp".
if "splunk_mcp" in sys.modules and not hasattr(sys.modules["splunk_mcp"], "__path__"):
    del sys.modules["splunk_mcp"]

from splunk_mcp.cli import main  # noqa: E402

if __name__ == "__main__":
    main()
