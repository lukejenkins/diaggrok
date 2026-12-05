"""Add ``apps/diagcensus`` to sys.path so ``diagcensus.py`` imports as the
top-level module ``diagcensus`` (no package, like ``apps/diagreplay``)."""
from __future__ import annotations

import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parents[1]
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))
