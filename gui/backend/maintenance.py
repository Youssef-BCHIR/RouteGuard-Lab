"""Opt-in, explicit maintenance actions. Nothing here runs automatically.

The only config-touching action is CRLF->LF normalisation, which the project's
own README calls the #1 pitfall for FRR. It is never silent: the user triggers
it, every file is backed up first under gui/data/backups/, and only the line
endings change (byte-for-byte identical otherwise).
"""
from __future__ import annotations

import shutil
from datetime import datetime
from pathlib import Path

from . import logstore
from .config import BACKUP_DIR, PROJECT_ROOT, rel, topologies
from .topology import load_topology


def crlf_files() -> list[Path]:
    """Config/topology files with CRLF line endings, across all known topologies."""
    found: set[Path] = set()
    for t in topologies():
        if not t["exists"]:
            continue
        try:
            topo = load_topology(t["path"])
        except Exception:
            continue
        found |= set(topo.crlf_files)
    return sorted(found)


def preview() -> list[dict]:
    return [{"file": rel(p), "crlf_lines": _count_crlf(p)} for p in crlf_files()]


def _count_crlf(p: Path) -> int:
    try:
        return p.read_bytes().count(b"\r\n")
    except OSError:
        return -1


def normalize_crlf(paths: list[str] | None = None) -> dict:
    """Convert CRLF -> LF in the given (or all detected) files. Backs up first."""
    targets = [PROJECT_ROOT / p for p in paths] if paths else crlf_files()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_root = BACKUP_DIR / f"crlf-{stamp}"
    done, skipped = [], []
    for p in targets:
        p = p.resolve()
        if PROJECT_ROOT not in p.parents:
            skipped.append({"file": str(p), "reason": "outside project"})
            continue
        try:
            data = p.read_bytes()
        except OSError as e:
            skipped.append({"file": rel(p), "reason": str(e)})
            continue
        if b"\r\n" not in data:
            skipped.append({"file": rel(p), "reason": "already LF"})
            continue
        bpath = backup_root / p.relative_to(PROJECT_ROOT)
        bpath.parent.mkdir(parents=True, exist_ok=True)
        bpath.write_bytes(data)
        p.write_bytes(data.replace(b"\r\n", b"\n"))
        done.append(rel(p))
        logstore.log("INFO", "maintenance", f"CRLF->LF {rel(p)} (backup: {rel(bpath)})")
    return {"ok": True, "converted": done, "skipped": skipped,
            "backup_dir": rel(backup_root) if done else None}
