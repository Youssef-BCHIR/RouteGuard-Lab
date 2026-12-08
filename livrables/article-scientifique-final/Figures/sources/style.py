"""Shared drawing style for every figure of the article (matplotlib only)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Rectangle
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent          # .../Figures
NAVY, SLATE, LIGHT, PALE = "#1F3A5F", "#5B6B7F", "#E8EDF3", "#F5F7FA"
GREEN, CORAL, AMBER, GREY = "#2E8B57", "#D9534F", "#C98A12", "#8A949E"
INK = "#1B1F24"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 8, "axes.titlesize": 9,
    "axes.labelsize": 8, "xtick.labelsize": 7.5, "ytick.labelsize": 7.5,
    "legend.fontsize": 7.5, "svg.fonttype": "none", "pdf.fonttype": 42,
    "axes.edgecolor": SLATE, "axes.labelcolor": INK, "text.color": INK,
    "xtick.color": INK, "ytick.color": INK,
})


def canvas(w_cm, h_cm, xlim=(0, 100), ylim=(0, 60)):
    fig = plt.figure(figsize=(w_cm / 2.54, h_cm / 2.54))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(*xlim); ax.set_ylim(*ylim); ax.axis("off")
    return fig, ax


def box(ax, x, y, w, h, text="", fc=PALE, ec=NAVY, lw=1.0, fs=7.5, bold=False,
        color=INK, r=1.2, ls="-", z=2, ha="center", va="center"):
    p = FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}",
                       fc=fc, ec=ec, lw=lw, ls=ls, zorder=z)
    ax.add_patch(p)
    if text:
        tx = x + w / 2 if ha == "center" else x + 1.2
        ty = y + h / 2 if va == "center" else y + h - 1.4
        ax.text(tx, ty, text, ha=ha, va=va, fontsize=fs, color=color,
                fontweight="bold" if bold else "normal", zorder=z + 1, linespacing=1.25)
    return p


def arrow(ax, x1, y1, x2, y2, color=NAVY, lw=1.1, ls="-", style="-|>", ms=8, z=3, rad=0.0):
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=ms,
                        color=color, lw=lw, ls=ls, zorder=z,
                        connectionstyle=f"arc3,rad={rad}", shrinkA=0, shrinkB=0)
    ax.add_patch(a)
    return a


def line(ax, x1, y1, x2, y2, color=SLATE, lw=1.0, ls="-", z=1):
    ax.plot([x1, x2], [y1, y2], color=color, lw=lw, ls=ls, zorder=z, solid_capstyle="round")


def label(ax, x, y, s, fs=6.8, color=INK, ha="center", va="center", bold=False, bg=None, z=6, italic=False):
    kw = {}
    if bg:
        kw["bbox"] = dict(boxstyle="round,pad=0.18", fc=bg, ec="none")
    ax.text(x, y, s, fontsize=fs, color=color, ha=ha, va=va, zorder=z,
            fontweight="bold" if bold else "normal", style="italic" if italic else "normal", **kw)


def save(fig, name):
    for ext in ("svg", "pdf"):
        fig.savefig(OUT / f"{name}.{ext}")
    fig.savefig(OUT / f"{name}.png", dpi=300)
    plt.close(fig)
    print("wrote", name)
