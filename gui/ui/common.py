"""Shared Streamlit helpers: status chips, caching, long-running task runner."""
from __future__ import annotations

import threading
import time
from datetime import datetime

import streamlit as st

from backend import config, lab
from backend.runner import BusyError, current_operation

STATUS = {  # canonical status -> (emoji, color, label)
    "ok": ("🟢", "#1a7f37", "operational"),
    "fail": ("🔴", "#cf222e", "failed"),
    "warn": ("🟠", "#bf8700", "warning"),
    "na": ("⚪", "#6e7781", "unavailable"),
    "running": ("🟢", "#1a7f37", "running"),
    "stopped": ("⚪", "#6e7781", "stopped"),
    "partial": ("🟠", "#bf8700", "partial"),
    "absent": ("⚪", "#6e7781", "not deployed"),
    "docker-unavailable": ("🔴", "#cf222e", "docker down"),
    "unknown": ("⚪", "#6e7781", "unknown"),
}


def chip(status: str, text: str | None = None) -> str:
    emoji, color, label = STATUS.get(status, STATUS["unknown"])
    return f"<span style='background:{color}22;color:{color};border:1px solid {color}55;" \
           f"border-radius:12px;padding:2px 10px;font-size:0.82rem;font-weight:600;white-space:nowrap'>" \
           f"{emoji} {text or label}</span>"


def status_html(status: str, text: str | None = None):
    st.markdown(chip(status, text), unsafe_allow_html=True)


def bool_chip(ok, true_label="yes", false_label="no", na_label="n/a"):
    if ok is None:
        return chip("na", na_label)
    return chip("ok", true_label) if ok else chip("fail", false_label)


def topo_selector(key="topo_id"):
    opts = [t for t in config.topologies()]
    labels = {t["id"]: t["label"] + ("" if t["exists"] else "  (unavailable)") for t in opts}
    ids = [t["id"] for t in opts if t["exists"]] or [opts[0]["id"]]
    if len(ids) == 1:
        st.session_state[key] = ids[0]
        return ids[0]
    return st.selectbox("Topology", ids, format_func=lambda i: labels[i], key=key)


@st.cache_resource
def _task_registry():
    return {}


class Task:
    def __init__(self, name):
        self.name = name
        self.lines: list[str] = []
        self.result = None
        self.error = None
        self.done = False
        self.started = time.time()
        self._lock = threading.Lock()

    def log(self, msg):
        with self._lock:
            self.lines.append(f"[{datetime.now():%H:%M:%S}] {msg}")

    def snapshot(self):
        with self._lock:
            return list(self.lines)


def start_task(key: str, name: str, fn):
    """Run fn(progress) in a background thread; survives Streamlit reruns via cache_resource."""
    reg = _task_registry()
    task = Task(name)
    reg[key] = task

    def _runner():
        try:
            task.result = fn(task.log)
        except BusyError as e:
            task.error = f"Another operation is in progress: {e}"
        except Exception as e:  # noqa: BLE001
            task.error = f"{type(e).__name__}: {e}"
            task.log(f"ERROR: {task.error}")
        finally:
            task.done = True

    threading.Thread(target=_runner, daemon=True, name=f"task-{key}").start()
    return task


def get_task(key: str) -> Task | None:
    return _task_registry().get(key)


def render_task(key: str, *, poll=1.0, height=240):
    task = get_task(key)
    if not task:
        return None
    box = st.container()
    with box:
        st.caption(f"⏱ {task.name} — {'done' if task.done else 'running'} "
                   f"({time.time() - task.started:.0f}s)")
        st.code("\n".join(task.snapshot()[-400:]) or "starting…", language="text", height=height)
    if not task.done:
        time.sleep(poll)
        st.rerun()
    return task


def busy_banner():
    op = current_operation()
    if op:
        st.warning(f"⚙️ Lab operation in progress: **{op.get('operation', 'unknown')}**"
                   + (f" (experiment {op['experiment']})" if op.get("experiment") else "")
                   + ". Other actions that change the lab are blocked until it finishes.")
        return True
    return False


def require_running(topo, *, warn=True) -> bool:
    dep = lab.deployment(topo)
    if dep.state == "running":
        return True
    if warn:
        if dep.state == "docker-unavailable":
            st.error(f"Docker is not available: {dep.detail}")
        else:
            st.info(f"The lab is **{dep.state}**. Deploy it from the Dashboard (RUN LAB) first.")
    return False


def fmt_ts(ts):
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return str(ts)


@st.cache_data(ttl=4)
def cached_health(tid):
    from backend import health
    return health.lab_health(tid)


@st.cache_data(ttl=6)
def cached_deployment(tid):
    return lab.deployment(lab.topology(tid)).__dict__


def clear_caches():
    st.cache_data.clear()
