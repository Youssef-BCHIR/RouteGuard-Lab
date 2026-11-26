"""Persistent JSONL application log (survives restarts, rotated at ~10 MB)."""
from __future__ import annotations

import json
import threading
from datetime import datetime

from .config import LOG_DIR

LOG_FILE = LOG_DIR / "app.jsonl"
MAX_BYTES = 10 * 1024 * 1024
KEEP = 3
LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR"]
_lock = threading.Lock()


def _rotate() -> None:
    if LOG_FILE.exists() and LOG_FILE.stat().st_size > MAX_BYTES:
        for i in range(KEEP - 1, 0, -1):
            src = LOG_DIR / f"app.jsonl.{i}"
            if src.exists():
                src.replace(LOG_DIR / f"app.jsonl.{i + 1}")
        LOG_FILE.replace(LOG_DIR / "app.jsonl.1")


def log(level: str, component: str, message: str, *, router: str | None = None,
        experiment: str | None = None, **details) -> None:
    entry = {
        "ts": datetime.now().isoformat(timespec="milliseconds"),
        "level": level.upper(),
        "component": component,
        "router": router,
        "experiment": experiment,
        "message": message,
    }
    if details:
        entry["details"] = details
    line = json.dumps(entry, default=str, ensure_ascii=False)
    with _lock:
        _rotate()
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(line + "\n")


def read(limit: int = 2000, *, components: list[str] | None = None, min_level: str = "DEBUG",
         router: str | None = None, experiment: str | None = None, text: str | None = None,
         include_rotated: bool = False) -> list[dict]:
    files = [LOG_FILE]
    if include_rotated:
        files += [LOG_DIR / f"app.jsonl.{i}" for i in range(1, KEEP + 1)]
    min_idx = LEVELS.index(min_level.upper()) if min_level.upper() in LEVELS else 0
    out: list[dict] = []
    for f in files:
        if not f.exists():
            continue
        with f.open(encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        for line in reversed(lines):
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            lvl = e.get("level", "INFO")
            if lvl in LEVELS and LEVELS.index(lvl) < min_idx:
                continue
            if components and e.get("component") not in components:
                continue
            if router and e.get("router") != router:
                continue
            if experiment and e.get("experiment") != experiment:
                continue
            if text and text.lower() not in json.dumps(e, ensure_ascii=False).lower():
                continue
            out.append(e)
            if len(out) >= limit:
                return out
    return out


def known_values(field: str) -> list[str]:
    vals = set()
    for e in read(limit=20000):
        v = e.get(field)
        if v:
            vals.add(v)
    return sorted(vals)
