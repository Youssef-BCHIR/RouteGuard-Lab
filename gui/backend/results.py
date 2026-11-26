"""Read the project's existing results/ and the GUI's experiment runs; export CSV/JSON."""
from __future__ import annotations

import csv
import io
import json

from . import experiments
from .config import results_dir


def project_summary_csv() -> list[dict]:
    f = results_dir() / "summary.csv"
    if not f.exists():
        return []
    with f.open(encoding="utf-8", errors="replace") as fh:
        return list(csv.DictReader(fh))


def project_scenarios() -> list[dict]:
    """The <scenario>.txt evidence files recorded by run-scenarios.sh."""
    out = []
    for f in sorted(results_dir().glob("*.txt")):
        txt = f.read_text(encoding="utf-8", errors="replace")
        first = txt.splitlines()[0].lstrip("# ").strip() if txt.strip() else f.stem
        out.append({"id": f.stem, "title": first, "path": f, "text": txt, "size": f.stat().st_size,
                    "mtime": f.stat().st_mtime})
    return out


def experiment_runs() -> list[dict]:
    return experiments.history()


def experiments_csv() -> str:
    runs = experiments.history()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "experiment", "title", "status", "started", "finished", "steps_ok", "steps_failed",
                "steps_skipped", "metrics"])
    for r in runs:
        steps = r.get("steps", [])
        w.writerow([r["id"], r["experiment"], r["title"], r["status"], r["started"], r.get("finished", ""),
                    sum(s["status"] == "ok" for s in steps), sum(s["status"] == "failed" for s in steps),
                    sum(s["status"] == "skipped" for s in steps),
                    json.dumps(r.get("metrics", {}), default=str)])
    return buf.getvalue()


def experiments_json() -> str:
    return json.dumps(experiments.history(), indent=2, default=str)


def comparison_rows(run_ids: list[str]) -> list[dict]:
    rows = []
    for rid in run_ids:
        r = experiments.load_run(rid)
        if not r:
            continue
        steps = r.get("steps", [])
        rows.append({"id": r["id"], "experiment": r["experiment"], "status": r["status"],
                     "started": r["started"], "ok": sum(s["status"] == "ok" for s in steps),
                     "failed": sum(s["status"] == "failed" for s in steps),
                     "skipped": sum(s["status"] == "skipped" for s in steps), **r.get("metrics", {})})
    return rows
