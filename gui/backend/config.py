"""Locate the project and the GUI's own data directories (no hardcoded host paths)."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import yaml

GUI_DIR = Path(__file__).resolve().parent.parent
PROJECT_ROOT = Path(os.environ.get("BGPGUI_PROJECT_ROOT", GUI_DIR.parent)).resolve()
DATA_DIR = Path(os.environ.get("BGPGUI_DATA_DIR", GUI_DIR / "data")).resolve()
LOG_DIR = DATA_DIR / "logs"
EXP_DIR = DATA_DIR / "experiments"
BACKUP_DIR = DATA_DIR / "backups"
PROFILE_FILE = GUI_DIR / "lab_profile.yaml"

for _d in (LOG_DIR, EXP_DIR, BACKUP_DIR):
    _d.mkdir(parents=True, exist_ok=True)


@lru_cache(maxsize=1)
def profile() -> dict:
    return yaml.safe_load(PROFILE_FILE.read_text(encoding="utf-8"))


def project_path(rel_path: str) -> Path:
    """Resolve a project-relative path and refuse anything outside the project."""
    p = (PROJECT_ROOT / rel_path).resolve()
    if p != PROJECT_ROOT and PROJECT_ROOT not in p.parents:
        raise ValueError(f"path outside the project: {rel_path}")
    return p


def rel(p: Path | str) -> str:
    p = Path(p)
    try:
        return p.resolve().relative_to(PROJECT_ROOT).as_posix()
    except ValueError:
        return str(p)


def topologies() -> list[dict]:
    out = []
    for t in profile()["topologies"]:
        path = project_path(t["file"])
        out.append({**t, "path": path, "exists": path.is_file()})
    return out


def topology_by_id(tid: str) -> dict:
    for t in topologies():
        if t["id"] == tid:
            return t
    raise KeyError(tid)


def default_topology() -> dict:
    return topologies()[0]


def script(name: str) -> Path:
    return project_path(profile()["scripts"][name])


def allowed_scripts() -> set[Path]:
    return {project_path(v) for v in profile()["scripts"].values()}


def results_dir() -> Path:
    return project_path(profile().get("results_dir", "results"))


def is_wsl() -> bool:
    try:
        return "microsoft" in Path("/proc/version").read_text().lower()
    except OSError:
        return False


def on_windows_mount() -> bool:
    return str(PROJECT_ROOT).startswith("/mnt/")
