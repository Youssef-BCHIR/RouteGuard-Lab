"""Results & Reports: the project's recorded results/ plus GUI experiment runs, with exports."""
from __future__ import annotations

import io

import streamlit as st

from backend import results
from backend.config import rel, results_dir
from ui import common as C


def render():
    tabs = st.tabs(["Project results (results/)", "Experiment runs (this GUI)", "Export"])
    with tabs[0]:
        _project_results()
    with tabs[1]:
        _experiment_runs()
    with tabs[2]:
        _export()


def _project_results():
    st.caption(f"Pre-recorded evidence from `attacks/run-scenarios.sh`, read from `{rel(results_dir())}`. "
               "These are the project's own measurements, not live data.")
    summary = results.project_summary_csv()
    if summary:
        st.subheader("summary.csv")
        st.dataframe(summary, use_container_width=True, hide_index=True)
        _summary_chart(summary)
    else:
        st.info("No results/summary.csv found.")

    scen = results.project_scenarios()
    if scen:
        st.subheader("Scenario evidence files")
        pick = st.selectbox("Scenario", [s["id"] for s in scen],
                            format_func=lambda i: next(s["title"] for s in scen if s["id"] == i))
        s = next(x for x in scen if x["id"] == pick)
        st.code(s["text"], language="text")


def _summary_chart(summary):
    try:
        import plotly.graph_objects as go
    except ImportError:
        return
    rows = [r for r in summary if "/" in (r.get("routers_hijacked") or "")]
    if not rows:
        return

    def num(x):
        try:
            return int(str(x).split("/")[0])
        except (ValueError, AttributeError):
            return 0
    fig = go.Figure(go.Bar(x=[r["scenario"] for r in rows], y=[num(r["routers_hijacked"]) for r in rows],
                           marker_color="#d62728", text=[r["routers_hijacked"] for r in rows]))
    fig.update_layout(title="Routers hijacked per scenario (recorded)", height=360,
                      yaxis_title="routers with attacker in best path", margin=dict(t=40, b=80))
    fig.update_xaxes(tickangle=-45)
    st.plotly_chart(fig, use_container_width=True)


def _experiment_runs():
    runs = results.experiment_runs()
    if not runs:
        st.info("No experiment runs recorded yet. Run one from the Experiments page.")
        return
    st.dataframe([{"id": r["id"], "experiment": r["experiment"], "status": r["status"],
                   "started": r["started"], "metrics": r.get("metrics", {})} for r in runs],
                 use_container_width=True, hide_index=True)


def _export():
    st.caption("Exports cover the GUI's own experiment runs. Project results/ files are already on disk.")
    c1, c2 = st.columns(2)
    c1.download_button("⬇️ Experiments CSV", results.experiments_csv(), "experiments.csv", "text/csv",
                       use_container_width=True)
    c2.download_button("⬇️ Experiments JSON", results.experiments_json(), "experiments.json",
                       "application/json", use_container_width=True)

    st.divider()
    st.markdown("**PDF report**")
    try:
        import reportlab  # noqa: F401
        have = True
    except ImportError:
        have = False
    if not have:
        st.caption("Install `reportlab` (in requirements.txt) to enable PDF export.")
        return
    if st.button("Generate PDF report"):
        pdf = _build_pdf()
        if pdf:
            st.download_button("⬇️ Download report.pdf", pdf, "projet-bgp-report.pdf", "application/pdf")


def _build_pdf() -> bytes | None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
    except ImportError:
        return None
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, title="Projet-BGP report")
    styles = getSampleStyleSheet()
    story = [Paragraph("Projet-BGP — experiment report", styles["Title"]), Spacer(1, 12)]
    runs = results.experiment_runs()
    if not runs:
        story.append(Paragraph("No experiment runs recorded.", styles["Normal"]))
    for r in runs[:50]:
        story.append(Paragraph(f"{r['title']} — {r['status']} ({r['started']})", styles["Heading3"]))
        data = [["step", "status", "detail"]] + [[s["name"], s["status"], (s.get("detail") or "")[:70]]
                                                  for s in r.get("steps", [])]
        t = Table(data, colWidths=[150, 60, 260])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.grey),
                               ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                               ("FONTSIZE", (0, 0), (-1, -1), 7)]))
        story.append(t)
        if r.get("metrics"):
            story.append(Paragraph(f"metrics: {r['metrics']}", styles["Code"]))
        story.append(Spacer(1, 10))
    doc.build(story)
    return buf.getvalue()
