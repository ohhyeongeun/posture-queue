"""Compatibility entry point. See posture_queue for the implementation."""

from posture_queue.cli import main, read
from posture_queue.core import compare, inspect_snapshot
from posture_queue.report import render

__all__ = ["compare", "inspect_snapshot", "main", "read", "render"]

if __name__ == "__main__":
    raise SystemExit(main())
