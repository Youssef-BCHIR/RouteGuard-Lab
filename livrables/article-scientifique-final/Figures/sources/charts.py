"""Data figures 8-10, computed only from the project's result files.

Inputs (read-only):
  ../../../../results/series-T{0..4}-*.json   final campaign (n = 5 per scenario, warm-up excluded)
  ../../../../results/<run_id>.json           per-run metrics and docker-stats samples
  ../../Donnees/matrice_attaques_20261208.json  attack x protection matrix (executed 2026-12-08)
Run:  python charts.py
"""
import json
import statistics as st
from pathlib import Path
from style import *

ROOT = Path(__file__).resolve().parents[4]           # Projet-BGP/
RES = ROOT / "results"
DATA = Path(__file__).resolve().parents[2] / "Donnees"
FINAL = {"T0": "series-T0-20261204-164807", "T1": "series-T1-20261204-165013",
         "T2": "series-T2-20261204-165230", "T3": "series-T3-20261204-165504",
         "T4": "series-T4-20261204-165814"}


def runs(key):
    s = json.loads((RES / f"{FINAL[key]}.json").read_text())
    return [json.loads((RES / f"{r}.json").read_text()) for r in s["runs"]]


# --------------------------------------------------------------------------- Fig 8
def fig08():
    metrics = [("detection_delay_s", "Détection"), ("filtering_delay_s", "Filtrage"),
               ("mitigation_delay_s", "Mitigation"), ("convergence_s", "Convergence")]
    fig, (a, b) = plt.subplots(1, 2, figsize=(17 / 2.54, 6.6 / 2.54),
                               gridspec_kw={"width_ratios": [2.3, 1]})
    series = [("T2", "T2 — mode A (ingress_reject)", NAVY, -0.17), ("T3", "T3 — mode B (ovs_downstream)", AMBER, 0.17)]
    for key, lab, col, off in series:
        R = runs(key)
        for i, (m, _) in enumerate(metrics):
            v = [r["metrics"][m] for r in R]
            xs = [i + off + (j - 2) * 0.035 for j in range(len(v))]
            a.scatter(xs, v, s=14, color=col, zorder=3, edgecolor="white", linewidth=0.4,
                      label=lab if i == 0 else None)
            med = st.median(v)
            a.plot([i + off - 0.12, i + off + 0.12], [med, med], color=col, lw=1.6, zorder=4)
    a.set_xticks(range(4)); a.set_xticklabels([m[1] for m in metrics])
    a.set_ylabel("délai depuis t_update (s)"); a.set_ylim(0, 3.3)
    a.set_title("(a) Annonce /25 sous protection — 5 runs par série", loc="left")
    a.legend(frameon=False, loc="upper left")
    a.grid(axis="y", color="#E3E7EC", lw=0.6); a.set_axisbelow(True)
    for sp in ("top", "right"):
        a.spines[sp].set_visible(False)
    a.text(3.98, 3.15, "trait = médiane", ha="right", fontsize=6.5, color=SLATE)
    # panel b
    T1 = [r["metrics"]["convergence_s"] for r in runs("T1")]
    T4 = runs("T4")
    groups = [("T1\nconv.", T1, CORAL), ("T4\nmitig.", [r["metrics"]["mitigation_delay_s"] for r in T4], GREEN),
              ("T4\nconv.", [r["metrics"]["convergence_s"] for r in T4], GREEN)]
    for i, (n, v, c) in enumerate(groups):
        xs = [i + (j - 2) * 0.05 for j in range(len(v))]
        b.scatter(xs, v, s=14, color=c, zorder=3, edgecolor="white", linewidth=0.4)
        med = st.median(v)
        b.plot([i - 0.17, i + 0.17], [med, med], color=c, lw=1.6, zorder=4)
    b.set_xticks(range(3)); b.set_xticklabels([g[0] for g in groups])
    b.set_ylim(0, 1.2); b.set_title("(b) T1 et T4", loc="left")
    b.grid(axis="y", color="#E3E7EC", lw=0.6); b.set_axisbelow(True)
    for sp in ("top", "right"):
        b.spines[sp].set_visible(False)
    fig.tight_layout(w_pad=1.6)
    save(fig, "fig08_delais_par_run")


# --------------------------------------------------------------------------- Fig 9
def fig09():
    conts = ["T-V", "T-A", "T-C", "rpki-routinator", "rpki-krill"]
    names = ["T-V", "T-A", "T-C", "Routinator", "Krill"]
    scen = [("T0", SLATE), ("T1", CORAL), ("T2", NAVY), ("T3", AMBER), ("T4", GREEN)]
    fig, (a, b) = plt.subplots(1, 2, figsize=(17 / 2.54, 5.8 / 2.54))
    w = 0.16
    for k, (s, col) in enumerate(scen):
        R = runs(s)
        cpu, mem = [], []
        for c in conts:
            vals = [r["metrics"]["resources"][c] for r in R if c in r["metrics"].get("resources", {})]
            cpu.append(st.mean(v["cpu_mean_pct"] for v in vals) if vals else 0)
            mem.append(st.mean(v["mem_mean_mib"] for v in vals) if vals else 0)
        xs = [i + (k - 2) * w for i in range(len(conts))]
        a.bar(xs, cpu, width=w, color=col, label=s)
        b.bar(xs, mem, width=w, color=col, label=s)
    for ax_, t, yl in ((a, "(a) CPU moyen par conteneur (%)", "% d'un cœur"), (b, "(b) Mémoire moyenne (Mio)", "Mio")):
        ax_.set_xticks(range(len(conts))); ax_.set_xticklabels(names)
        ax_.set_title(t, loc="left"); ax_.set_ylabel(yl)
        ax_.grid(axis="y", color="#E3E7EC", lw=0.6); ax_.set_axisbelow(True)
        for sp in ("top", "right"):
            ax_.spines[sp].set_visible(False)
    a.legend(frameon=False, ncol=5, loc="upper right", fontsize=6.5, handlelength=1.0, columnspacing=0.8)
    fig.tight_layout(w_pad=1.6)
    save(fig, "fig10_ressources")


# -------------------------------------------------------------------------- Fig 10
def fig10():
    f = DATA / "matrice_attaques_20261208.json"
    if not f.exists():
        print("matrix file missing, fig09 skipped"); return
    M = json.loads(f.read_text())
    prots = [("none", "Aucune\n(validation off)"), ("ingress_reject", "Mode A\ningress_reject"),
             ("ovs_downstream", "Mode B\novs_downstream")]
    atks = [("subprefix", "Sous-préfixe /25\n(origine 65030)"), ("exact", "Préfixe exact /24\n(origine 65030)"),
            ("subprefix-spoof", "/25, origine forgée\n(65030 65010)"), ("origin-spoof", "/24, origine forgée\n(65030 65010)")]
    fig, ax = plt.subplots(figsize=(17 / 2.54, 8.4 / 2.54))
    ax.set_xlim(0, len(prots)); ax.set_ylim(0, len(atks)); ax.invert_yaxis(); ax.axis("off")
    st_col = {"valid": GREEN, "invalid": CORAL, "notfound": GREY}
    for j, (p, pl) in enumerate(prots):
        ax.text(j + 0.5, -0.08, pl, ha="center", va="bottom", fontsize=7, fontweight="bold")
        for i, (k, kl) in enumerate(atks):
            cells = [c for c in M["cells"] if c["protection"] == p and c["attack"] == k]
            states = {c["T-A"]["rpki_state"] for c in cells}
            acc = sum(c["T-A"]["accepted_into_rib"] for c in cells)
            hij = [c["probe"]["reached"] for c in cells].count("attacker")
            n = len(cells)
            ovs = sum(1 for c in cells if c.get("ovs_at_T-C"))
            blind = p != "none" and states == {"valid"} and k.endswith("spoof")
            fc = "#FBECEB" if hij else ("#FFF6E5" if blind else "#EEF5F0")
            ax.add_patch(Rectangle((j + 0.03, i + 0.04), 0.94, 0.92, fc=fc, ec=AMBER if blind else "white", lw=1.2 if blind else 1))
            s = "/".join(sorted(states))
            ax.text(j + 0.07, i + 0.17, f"État FRR à T-A : {s}",
                    fontsize=6.2, va="center", color=st_col.get(s, INK), fontweight="bold")
            ax.text(j + 0.07, i + 0.34, f"acceptée par T-A : {acc}/{n}", fontsize=5.9, va="center")
            if p == "ovs_downstream":
                ax.text(j + 0.07, i + 0.51, f"« OVS:invalid » reçu par T-C : {ovs}/{n}", fontsize=5.9, va="center")
            ax.text(j + 0.07, i + 0.84, f"trafic client → attaquant : {hij}/{n}", fontsize=5.9, va="center",
                    color=CORAL if hij else GREEN, fontweight="bold")
            if blind:
                ax.text(j + 0.07, i + (0.67 if p == "ovs_downstream" else 0.51), "non bloquée par ROV", fontsize=5.9, va="center", color=AMBER, fontweight="bold")
    for i, (k, kl) in enumerate(atks):
        ax.text(-0.03, i + 0.5, kl, ha="right", va="center", fontsize=6.6)
    fig.subplots_adjust(left=0.165, right=0.995, top=0.9, bottom=0.01)
    save(fig, "fig09_matrice_attaques")


if __name__ == "__main__":
    fig08(); fig09(); fig10()
