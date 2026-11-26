"""Containerlab CLI integration: deploy / destroy / inspect the project's topology."""
from __future__ import annotations

import re
import shutil

from .config import rel
from .runner import CmdResult, run


def containerlab_status() -> dict:
    path = shutil.which("containerlab")
    if not path:
        return {"installed": False, "version": None, "path": None,
                "error": "containerlab not found in PATH (see https://containerlab.dev/install/)"}
    r = run(["containerlab", "version"], timeout=20, component="containerlab")
    m = re.search(r"version:\s*(\S+)", r.stdout)
    return {"installed": True, "version": m.group(1) if m else None, "path": path,
            "error": None if r.ok else r.output}


def deploy(topo_path, experiment: str | None = None) -> CmdResult:
    # Same command as README step 1. --reconfigure recreates the lab directory (needed after a WSL restart).
    return run(["containerlab", "deploy", "-t", str(topo_path), "--reconfigure"], timeout=600,
               component="containerlab", mutating=True, experiment=experiment)


def destroy(topo_path, experiment: str | None = None) -> CmdResult:
    # Same command as README step 7. --cleanup only removes the generated topology/clab-<lab>/ directory.
    return run(["containerlab", "destroy", "-t", str(topo_path), "--cleanup"], timeout=300,
               component="containerlab", mutating=True, experiment=experiment)


def inspect(topo_path) -> CmdResult:
    return run(["containerlab", "inspect", "-t", str(topo_path), "--format", "json"], timeout=30,
               component="containerlab")


def describe(topo_path) -> str:
    return rel(topo_path)
