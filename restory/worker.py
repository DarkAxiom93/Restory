"""Classify one payload in a process of its own, so the hook can stop waiting.

Reads ``{"payload": ..., "repo_root": ...}`` on stdin and writes the result, or
``{"error": <exception name>}``, on stdout. A thread would not do: a stuck regex
or parser holds the interpreter lock and cannot be interrupted.
"""

from __future__ import annotations

import json
import sys
from dataclasses import asdict
from pathlib import Path

from .classify import classify


def main() -> None:
    try:
        request = json.loads(sys.stdin.buffer.read())
        root = request["repo_root"]
        result = classify(request["payload"], repo_root=Path(root) if root else None)
        response = asdict(result)
    except Exception as exc:
        print(f"restory: classifier failed: {exc}", file=sys.stderr)
        response = {"error": type(exc).__name__}
    sys.stdout.write(json.dumps(response))
