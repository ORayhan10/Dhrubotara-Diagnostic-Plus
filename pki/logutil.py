"""Structured JSON-lines logging for audit, rejected connections and alerts."""
from __future__ import annotations

import json
import sys
import threading
from datetime import datetime, timezone

from . import settings

_lock = threading.Lock()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def log(stream: str, event: str, **fields) -> dict:
    """Append one JSON record to logs/<stream>.jsonl and return it."""
    rec = {"ts": now_iso(), "event": event, **fields}
    lab = settings.lab()
    lab.logs.mkdir(parents=True, exist_ok=True)
    with _lock:
        with open(lab.logs / f"{stream}.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, default=str) + "\n")
    return rec


def alert(source: str, severity: str, message: str, **fields) -> dict:
    """Raise an operator alert: logs/alerts.jsonl + stderr.

    In a real deployment this would also go to e-mail/SMS of the two IT
    officers; in the lab the alerts file *is* the pager.
    """
    rec = log("alerts", "ALERT", source=source, severity=severity, message=message, **fields)
    print(f"[ALERT/{severity}] {source}: {message}", file=sys.stderr, flush=True)
    return rec


def read(stream: str) -> list[dict]:
    path = settings.lab().logs / f"{stream}.jsonl"
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]
