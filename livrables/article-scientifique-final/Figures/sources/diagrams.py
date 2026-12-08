"""Figures 1-7 of the article: architecture and mechanism diagrams.

All values (addresses, ASNs, route-map names, ports) are copied from the project:
topology/lab.clab.yml, configs/*/frr.conf, configs/T-*/secure.conf,
controller/policy.py, rpki/roas.json, scenarios/scenarios.py, measurement/metrics.py.
Run:  python diagrams.py   (writes SVG + PDF + PNG 300 dpi in ../)
"""
from style import *


def node(ax, x, y, name, sub="", fc="white", ec=NAVY, w=11, h=6.4, fs=7.6):
    box(ax, x - w / 2, y - h / 2, w, h, fc=fc, ec=ec, lw=1.1, r=1.0, z=4)
    ax.text(x, y + (1.0 if sub else 0), name, ha="center", va="center", fontsize=fs,
            fontweight="bold", color=INK, zorder=6)
    if sub:
        ax.text(x, y - 1.5, sub, ha="center", va="center", fontsize=5.6, color=SLATE, zorder=6)


def as_area(ax, x, y, w, h, title, sub, ec=NAVY, fc=LIGHT):
    box(ax, x, y, w, h, fc=fc, ec=ec, lw=0.9, r=2.0, z=1)
    ax.text(x + 1.4, y + h - 1.6, title, ha="left", va="top", fontsize=7.4, fontweight="bold", color=ec, zorder=2)
    ax.text(x + 1.4, y + h - 4.6, sub, ha="left", va="top", fontsize=6.0, color=SLATE, zorder=2)


# --------------------------------------------------------------------------- Fig 1
def fig01():
    fig, ax = canvas(17.0, 10.6, ylim=(0, 64))
    as_area(ax, 1, 21, 21, 31, "AS65010 — victime", "198.51.100.0/24")
    as_area(ax, 27, 21, 46, 31, "AS65020 — transit", "")
    ax.text(28.4, 22.4, "OSPF zone 0 +\niBGP full mesh\n(loopbacks)", fontsize=5.8, color=SLATE, zorder=2, linespacing=1.15)
    as_area(ax, 78, 21, 21, 31, "AS65040 — client", "203.0.113.0/24")
    as_area(ax, 27, 1, 46, 17, "AS65030 — attaquant", "198.51.100.0/25",
            ec=CORAL, fc="#FBECEB")
    # RPKI
    box(ax, 27, 55, 72, 8, fc="#EEF5F0", ec=GREEN, lw=0.9, r=1.6, z=1)
    ax.text(28.4, 61.6, "Chaîne RPKI locale (réseau de gestion 172.20.20.0/24)", ha="left", va="top",
            fontsize=7.0, fontweight="bold", color=GREEN)
    box(ax, 31, 55.9, 19, 4.2, "Krill 0.16.2 — CA « testbed »\nROA + publication RRDP", fc="white", ec=GREEN, fs=5.8, z=3)
    box(ax, 57, 55.9, 21, 4.2, "Routinator 0.16.2 — validateur\nTAL local, refresh 20 s", fc="white", ec=GREEN, fs=5.8, z=3)
    arrow(ax, 50, 58, 57, 58, color=GREEN, lw=0.9)
    label(ax, 88.5, 58.0, "RTR, TCP 323\n172.20.20.15", fs=5.8, color=GREEN)

    P = {"V-R": (11.5, 42), "H-V": (11.5, 27.5), "T-V": (36, 41), "T-C": (64, 41), "T-A": (50, 27.5),
         "C-R": (88.5, 42), "H-C": (88.5, 27.5), "A-R": (60, 7.5), "H-A": (39, 7.5)}
    # links
    L = [("H-V", "V-R", "198.51.100.10/24"), ("V-R", "T-V", "192.0.2.6/31 – .7"),
         ("T-V", "T-C", "192.0.2.2/31 – .3"), ("T-V", "T-A", "192.0.2.0/31 – .1"),
         ("T-A", "T-C", "192.0.2.4/31 – .5"), ("T-C", "C-R", "192.0.2.10/31 – .11"),
         ("C-R", "H-C", "203.0.113.10/24"), ("T-A", "A-R", "192.0.2.8/31 – .9"),
         ("A-R", "H-A", "")]
    for a, b, t in L:
        (x1, y1), (x2, y2) = P[a], P[b]
        col = CORAL if "A-R" in (a, b) else SLATE
        line(ax, x1, y1, x2, y2, color=col, lw=1.2, z=3)
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        if not t or (a, b) == ("T-A", "A-R"):
            continue
        dx = {("T-V", "T-A"): -5.5, ("T-A", "T-C"): 5.5}.get((a, b), 0)
        dy = 1.7 if abs(y1 - y2) < 2 else 0
        if (a, b) == ("T-V", "T-C"):
            dy, dx = -1.9, -3.0
        label(ax, mx + dx, my + dy, t, fs=5.4, color=SLATE, bg="white" if dy == 0 else None)
    for n, (x, y) in P.items():
        sub = {"V-R": "eBGP 65010", "T-V": "lo 10.0.0.1", "T-A": "lo 10.0.0.2", "T-C": "lo 10.0.0.3",
               "C-R": "eBGP 65040", "A-R": "eBGP 65030", "H-V": "serveur", "H-A": "faux serveur",
               "H-C": "client"}[n]
        ec = CORAL if n in ("A-R", "H-A") else NAVY
        fc = "white"
        if n.startswith("T-"):
            fc = "#F1F6FC"
        node(ax, x, y, n, sub, fc=fc, ec=ec)
    for r in ("T-V", "T-A", "T-C"):
        x, y = P[r]
        xx = 53.5 if r == "T-A" else x
        line(ax, xx, y + 3.2, xx, 55.0, color=GREEN, lw=0.7, ls=(0, (2, 2)), z=2)
    label(ax, 56.5, 19.6, "eBGP 192.0.2.8/31 – .9", fs=5.4, color=CORAL, ha="left")
    label(ax, 49.5, 4.2, "198.51.100.10/25", fs=5.4, color=SLATE)
    label(ax, 62.5, 14.4, "n'annonce rien\nau démarrage", fs=5.6, color=CORAL, italic=True, ha="left")
    save(fig, "fig01_architecture")


# --------------------------------------------------------------------------- Fig 2
def fig02():
    fig, ax = canvas(17.0, 8.6, ylim=(0, 52))
    ax.text(1, 50.5, "Plan de confiance (hors bande, asynchrone)", fontsize=7.2, fontweight="bold", color=GREEN, va="top")
    ax.text(1, 24.2, "Plan de routage (dans chaque routeur FRR du transit)", fontsize=7.2, fontweight="bold", color=NAVY, va="top")
    top = [("Ancre de confiance\nlocale + CA Krill", "certificat X.509\n(ressources IP/AS)"),
           ("ROA signées", "198.51.100.0/24–24 AS65010\n203.0.113.0/24–24 AS65040"),
           ("Publication RRDP", "HTTPS, notification /\nsnapshot / delta"),
           ("Routinator (RP)", "chaîne, manifestes,\nCRL, TAL local"),
           ("VRP", "(préfixe, maxLength,\nASN d'origine)")]
    xs = [1, 21.2, 41.4, 61.6, 81.8]
    for (t, s), x in zip(top, xs):
        box(ax, x, 30, 17.2, 15, fc="white", ec=GREEN, r=1.2)
        ax.text(x + 8.6, 41.6, t, ha="center", va="center", fontsize=6.8, fontweight="bold", linespacing=1.15)
        ax.text(x + 8.6, 34.4, s, ha="center", va="center", fontsize=5.7 if len(s) < 40 else 5.0, color=SLATE, linespacing=1.2)
    for x in xs[:-1]:
        arrow(ax, x + 17.2, 37.5, x + 20.2, 37.5, color=GREEN)
    bot = [("Session RTR", "TCP 323 — Reset/Serial\nQuery, Cache Response,\nIPv4 Prefix, End of Data"),
           ("Table VRP locale", "show rpki prefix-table\n(2 entrées)"),
           ("UPDATE eBGP reçu", "préfixe p, AS_PATH\n→ origine = dernier AS"),
           ("Décision RFC 6811", "Valid / Invalid /\nNotFound"),
           ("Politique locale", "route-map ROV-IN,\nROV-OVS ou OVS-IN")]
    for (t, s), x in zip(bot, xs):
        box(ax, x, 3, 17.2, 16, fc="white", ec=NAVY, r=1.2)
        ax.text(x + 8.6, 15.4, t, ha="center", va="center", fontsize=6.8, fontweight="bold")
        ax.text(x + 8.6, 8.6, s, ha="center", va="center", fontsize=5.6, color=SLATE, linespacing=1.2)
    for x in xs[:-1]:
        arrow(ax, x + 17.2, 11, x + 20.2, 11, color=NAVY)
    line(ax, 90.4, 30, 90.4, 27.4, color=GREEN, ls=(0, (3, 2)), lw=0.9)
    line(ax, 90.4, 27.4, 9.6, 27.4, color=GREEN, ls=(0, (3, 2)), lw=0.9)
    arrow(ax, 9.6, 27.4, 9.6, 19.2, color=GREEN, ls=(0, (3, 2)), lw=0.9)
    label(ax, 55, 27.4, "synchronisation périodique RTR (refresh 20 s) — aucune requête au validateur par UPDATE",
          fs=5.6, color=GREEN, bg="white", italic=True)
    save(fig, "fig02_chaine_rpki")


# ----------------------------------------------------------------------- Fig 3/4
def _modes_base(ax):
    P = {"A-R": (9, 24), "T-A": (36, 24), "T-V": (64, 40), "T-C": (64, 8), "V-R": (91, 40), "C-R": (91, 8)}
    for a, b in [("A-R", "T-A"), ("T-A", "T-V"), ("T-A", "T-C"), ("T-V", "T-C"), ("T-V", "V-R"), ("T-C", "C-R")]:
        (x1, y1), (x2, y2) = P[a], P[b]
        line(ax, x1, y1, x2, y2, color="#C5CDD6", lw=4.0, z=1)
    return P


def fig03():
    fig, ax = canvas(17.0, 7.8, ylim=(0, 48))
    P = _modes_base(ax)
    node(ax, *P["A-R"], "A-R", "AS65030", ec=CORAL)
    box(ax, 26, 15.5, 20, 17, fc="#FBECEB", ec=CORAL, lw=1.2, r=1.2, z=4)
    ax.text(36, 29.6, "T-A  (bordure eBGP)", ha="center", fontsize=7.2, fontweight="bold", zorder=6)
    ax.text(36, 24.0, "VRP 198.51.100.0/24–24\nAS65010 ⇒ /25 : Invalid", ha="center", fontsize=5.8, zorder=6, linespacing=1.2)
    ax.text(36, 18.4, "ROV-IN : deny\nmatch rpki invalid", ha="center", fontsize=5.8, color=CORAL, fontweight="bold", zorder=6)
    for n in ("T-V", "T-C"):
        node(ax, *P[n], n, "ROV-IN (eBGP)")
    node(ax, *P["V-R"], "V-R", "AS65010")
    node(ax, *P["C-R"], "C-R", "AS65040")
    arrow(ax, 14.6, 25.4, 25.8, 25.4, color=CORAL, lw=1.3)
    label(ax, 20.2, 28.6, "UPDATE\n198.51.100.0/25\nAS_PATH 65030", fs=5.5, color=CORAL)
    for (x, y) in [(50.5, 31.3), (50.5, 16.4)]:
        ax.text(x, y, "✕", fontsize=13, color=CORAL, ha="center", va="center", fontweight="bold", zorder=7)
    label(ax, 36, 9.5, "aucun UPDATE /25 en iBGP\n(PCAP lien T-A–T-C : 0 sur 5 runs T2)", fs=5.6, color=SLATE, bg="white")
    label(ax, 77.5, 17.2, "C-R : meilleure route\n198.51.100.0/24 [65020 65010]", fs=5.6, color=GREEN, bg="white")
    label(ax, 77.5, 31.5, "route légitime /24 : Valid\nset local-preference 200", fs=5.6, color=GREEN, bg="white")
    ax.text(1, 46.5, "Décision unique, à l'entrée du transit : la route Invalid n'entre ni dans la RIB ni dans la FIB d'aucun routeur de l'AS65020.",
            fontsize=6.2, color=NAVY, va="top", style="italic")
    save(fig, "fig04_mode_A_ingress_reject")


def fig04():
    fig, ax = canvas(17.0, 9.4, ylim=(0, 58))
    P = _modes_base(ax)
    node(ax, *P["A-R"], "A-R", "AS65030", ec=CORAL)
    box(ax, 25, 14.5, 22, 19, fc="#FFF6E5", ec=AMBER, lw=1.2, r=1.2, z=4)
    ax.text(36, 30.6, "T-A  (bordure eBGP)", ha="center", fontsize=7.2, fontweight="bold", zorder=6)
    ax.text(36, 25.0, "ROV-OVS : permit\n(Valid / Invalid / NotFound)", ha="center", fontsize=5.8, zorder=6, linespacing=1.2)
    ax.text(36, 18.6, "/25 Invalid installée\ndans la RIB et la FIB de T-A", ha="center", fontsize=5.6, color=CORAL, zorder=6, linespacing=1.2)
    for n, sub in (("T-V", "OVS-IN (iBGP)\n+ ROV-IN (eBGP)"), ("T-C", "OVS-IN (iBGP)")):
        x, y = P[n]
        box(ax, x - 7.5, y - 4.4, 15, 8.8, fc="white", ec=NAVY, lw=1.1, r=1.0, z=4)
        ax.text(x, y + 1.9, n, ha="center", fontsize=7.4, fontweight="bold", zorder=6)
        ax.text(x, y - 1.6, sub, ha="center", va="center", fontsize=5.4, color=SLATE, zorder=6, linespacing=1.15)
    node(ax, *P["V-R"], "V-R", "AS65010")
    node(ax, *P["C-R"], "C-R", "AS65040")
    arrow(ax, 14.6, 25.4, 24.8, 25.4, color=CORAL, lw=1.3)
    label(ax, 19.8, 29.0, "UPDATE /25\nAS_PATH 65030", fs=5.5, color=CORAL)
    arrow(ax, 47.2, 30.4, 56.0, 36.0, color=AMBER, lw=1.3)
    arrow(ax, 47.2, 17.6, 56.0, 12.0, color=AMBER, lw=1.3)
    label(ax, 37.5, 47.0, "UPDATE iBGP /25 + communauté étendue OVS\ntype 0x43, sous-type 0x00, valeur 2 = invalid (RFC 8097)",
          fs=5.6, color=AMBER, bg="white")
    ax.text(72.3, 40.0, "✕", fontsize=12, color=CORAL, ha="center", va="center", fontweight="bold", zorder=7)
    ax.text(72.3, 8.0, "✕", fontsize=12, color=CORAL, ha="center", va="center", fontweight="bold", zorder=7)
    label(ax, 86.0, 25.0, "deny  match\nrpki-extcommunity invalid\n→ /25 absente de C-R\n(PCAP client : 0 sur 5)",
          fs=5.5, color=SLATE, bg="white")
    ax.text(1, 57.0, "Décision répartie : T-A valide et marque, T-V et T-C filtrent. Chaque routeur du chemin de données doit filtrer ;",
            fontsize=6.2, color=NAVY, va="top", style="italic")
    ax.text(1, 53.6, "sans OVS-IN sur T-V, le client est détourné malgré le rejet par T-C (ablation, 3/3).",
            fontsize=6.2, color=NAVY, va="top", style="italic")
    save(fig, "fig05_mode_B_ovs_downstream")


# --------------------------------------------------------------------------- Fig 5
def fig05():
    fig, ax = canvas(17.0, 12.0, ylim=(0, 72))
    lanes = ["H-C", "C-R", "T-C", "T-V", "T-A", "A-R", "H-A", "H-V"]
    X = {n: 6 + i * 12.6 for i, n in enumerate(lanes)}
    for n in lanes:
        ec = CORAL if n in ("A-R", "H-A") else NAVY
        box(ax, X[n] - 5, 65, 10, 5, n, fc="white", ec=ec, fs=7.2, bold=True, z=4)
        line(ax, X[n], 65, X[n], 2, color="#B8C2CC", lw=0.8, ls=(0, (3, 2)))

    def msg(a, b, y, t, col=NAVY, ls="-", tl=None):
        arrow(ax, X[a], y, X[b], y, color=col, ls=ls, lw=1.0)
        label(ax, (X[a] + X[b]) / 2 if tl is None else tl, y + 1.5, t, fs=5.4, color=col, bg="white")

    box(ax, X["A-R"] - 6, 59.2, 12, 4.0, "ip route …/25 Null0\nnetwork …/25", fc="#FBECEB", ec=CORAL, fs=5.2, z=4)
    label(ax, X["A-R"] + 8.5, 61.3, "t₀ = t_update", fs=5.4, color=CORAL, ha="left", italic=True)
    msg("A-R", "T-A", 56.5, "UPDATE 198.51.100.0/25  AS_PATH 65030", CORAL)
    # alt frame 1
    box(ax, 1, 25.6, 98, 28.4, fc="none", ec=SLATE, lw=0.7, r=0.6, z=0)
    box(ax, 1, 50.6, 21, 3.4, "alt  [validation désactivée — T1]", fc=LIGHT, ec=SLATE, fs=5.6, z=2)
    msg("T-A", "T-V", 47.5, "iBGP /25", CORAL)
    msg("T-A", "T-C", 44.0, "iBGP /25", CORAL)
    msg("T-C", "C-R", 40.5, "UPDATE /25  65020 65030", CORAL)
    label(ax, X["C-R"] - 1.5, 36.8, "plus long préfixe : /25 ≻ /24", fs=5.4, color=CORAL, ha="left", italic=True)
    arrow(ax, X["H-C"], 33.0, X["T-C"], 33.0, color=CORAL, lw=1.4)
    arrow(ax, X["T-C"], 33.0, X["T-A"], 33.0, color=CORAL, lw=1.4)
    arrow(ax, X["T-A"], 33.0, X["H-A"], 33.0, color=CORAL, lw=1.4)
    label(ax, 50, 29.0, "ICMP / HTTP du client → reçus par H-A (5/5 runs HIJACKED, perte 0 %)", fs=5.8, color=CORAL, bg="white")
    # alt frame 2
    line(ax, 1, 25.6, 99, 25.6, color=SLATE, lw=0.7, ls=(0, (4, 2)))
    box(ax, 1, 22.2, 24, 3.4, "[ROV mode A — T2]", fc=LIGHT, ec=SLATE, fs=5.6, z=2)
    box(ax, X["T-A"] - 7, 15.0, 14, 5.0, "Invalid → ROV-IN deny\n(détection ≈ 0,36 s)", fc="#FBECEB", ec=CORAL, fs=5.2, z=4)
    label(ax, X["T-C"] + 1, 19.0, "aucune annonce iBGP", fs=5.4, color=SLATE, italic=True)
    for a, b in [("H-C", "C-R"), ("C-R", "T-C"), ("T-C", "T-V")]:
        arrow(ax, X[a], 9.0, X[b], 9.0, color=GREEN, lw=1.4)
    line(ax, X["T-V"], 9.0, X["H-V"] - 1, 9.0, color=GREEN, lw=1.4, z=3)
    arrow(ax, X["H-V"] - 1, 9.0, X["H-V"], 9.0, color=GREEN, lw=1.4)
    label(ax, 50, 5.0, "trafic du client → H-V par la route légitime /24 (5/5 runs SAFE)", fs=5.8, color=GREEN, bg="white")
    box(ax, 1, 1, 98, 24.6, fc="none", ec=SLATE, lw=0.7, r=0.6, z=0)
    save(fig, "fig06_sequence_attaque")


# --------------------------------------------------------------------------- Fig 6
def fig06():
    fig, ax = canvas(17.0, 10.4, ylim=(0, 62))
    layers = [
        (51, "Interfaces", [("lab.sh", "CLI shell : deploy, attack,\nsecure, scenario, campaign…"),
                             ("python -m controller", "CLI Python (--json)"),
                             ("gui/app.py", "Streamlit : 4 onglets,\ntopology.html")]),
        (39, "Orchestration", [("scenarios/scenarios.py", "T0–T4, run_series (warm-up,\nINCONCLUSIVE), C1–C4")]),
        (27, "Contrôle", [("controller.py", "façade Controller"), ("policy.py", "modes ROV,\nvalidation on/off"),
                           ("attacks.py", "4 attaques\n(Null0 + network)"), ("preconditions.py", "contrôles\nbloquants"),
                           ("rov.py / model.py", "RFC 6811 de\nréférence, agrégats")]),
        (15, "Mesure", [("metrics.py", "délais par polling\n(0,4 s)"), ("probe.py", "ping + compteurs\nInEchos H-V/H-A"),
                         ("capture.py", "tcpdump : 4 liens"), ("resources.py", "docker stats\nCPU / mémoire")]),
        (3, "Accès au lab", [("lab.py / runner.py", "docker exec … vtysh -c … json"),
                              ("Containerlab + FRR 10.2.1", "9 nœuds, 9 liens"),
                              ("rpki/rpki.sh", "Krill + Routinator\n(up / status / down)")]),
    ]
    for y, name, items in layers:
        box(ax, 1, y, 14, 9.5, name, fc=NAVY, ec=NAVY, color="white", bold=True, fs=6.8, z=2)
        n = len(items)
        w = (70 - 1.2 * (n - 1)) / n
        for i, (t, s) in enumerate(items):
            x = 17 + i * (w + 1.2)
            box(ax, x, y, w, 9.5, fc="white", ec=SLATE, lw=0.9, r=1.0, z=2)
            ax.text(x + w / 2, y + 6.8, t, ha="center", va="center", fontsize=6.0, fontweight="bold", zorder=4)
            ax.text(x + w / 2, y + 3.0, s, ha="center", va="center", fontsize=5.2, color=SLATE, zorder=4, linespacing=1.15)
    for y in (51, 39, 27, 15):
        arrow(ax, 52, y, 52, y - 2.5, color=NAVY, lw=1.0)
    box(ax, 89, 15, 10, 45.5, fc="#EEF5F0", ec=GREEN, lw=0.9, r=1.2, z=1)
    ax.text(94, 58.5, "Sorties", ha="center", fontsize=6.8, fontweight="bold", color=GREEN, va="top")
    for i, (t, s) in enumerate([("results/", "<run>.json\nseries-*.json"), ("results/", "*-resources.csv"),
                                ("captures/", "<run>-attacker\n-ibgp -client\n-rtr .pcap")]):
        y = 44 - i * 11
        box(ax, 89.8, y, 8.4, 9.4, fc="white", ec=GREEN, r=0.8, z=2)
        ax.text(94, y + 7.3, t, ha="center", fontsize=5.6, fontweight="bold", zorder=4)
        ax.text(94, y + 3.4, s, ha="center", va="center", fontsize=4.8, color=SLATE, zorder=4, linespacing=1.1)
    arrow(ax, 87.2, 30, 89.0, 30, color=GREEN)
    box(ax, 89, 3, 10, 9.5, "tests/\ntest_rov.py\n13 tests", fc="white", ec=SLATE, fs=5.4, z=2)
    save(fig, "fig03_architecture_logicielle")


# --------------------------------------------------------------------------- Fig 7
def fig07():
    fig, ax = canvas(17.0, 11.6, ylim=(0, 70))
    ax.text(1, 69, "(a) Protocole d'une exécution (scenarios.run_scenario)", fontsize=7.2, fontweight="bold", color=NAVY, va="top")
    steps = [("1. État propre", "retrait des attaques,\n/24 légitime à C-R"),
             ("2. Politique", "set_rov_mode +\nrelecture vtysh"),
             ("3. Préconditions", "eBGP, iBGP, OSPF,\nRTR, VRP, horloge,\nping préalable"),
             ("4. Instruments", "tcpdump ×4 +\ndocker stats"),
             ("5. Action", "announce /25\n(T4 : retrait)"),
             ("6. Mesures", "délais par polling\n+ ping ×5"),
             ("7. Verdict", "PASS / FAIL /\nINCONCLUSIVE"),
             ("8. Export", "JSON + CSV + PCAP\n+ révision cfg")]
    w = 11.3
    for i, (t, s) in enumerate(steps):
        x = 1 + i * (w + 1.0)
        col = CORAL if i == 2 else (AMBER if i == 6 else NAVY)
        box(ax, x, 47, w, 16, fc="white", ec=col, lw=1.0, r=1.0)
        ax.text(x + w / 2, 59.6, t, ha="center", fontsize=5.6, fontweight="bold", va="center")
        ax.text(x + w / 2, 52.6, s, ha="center", fontsize=5.1, color=SLATE, va="center", linespacing=1.15)
        if i < len(steps) - 1:
            arrow(ax, x + w, 55, x + w + 1.0, 55, color=NAVY, ms=6)
    arrow(ax, 1 + 2 * (w + 1) + w / 2, 47, 1 + 2 * (w + 1) + w / 2, 42.5, color=CORAL)
    label(ax, 1 + 2 * (w + 1) + w / 2, 40.8, "échec ⇒ INCONCLUSIVE (exclu des statistiques)", fs=5.6, color=CORAL, ha="left")
    label(ax, 99, 44.3, "Série : 1 warm-up exclu + n = 5 runs ; aggregate() → n, moyenne, médiane, σ, min, max",
          fs=5.4, color=NAVY, ha="right")
    # timeline
    ax.text(1, 35.5, "(b) Chronologie des quatre délais (measurement/metrics.py) — appels séquentiels, origine commune t_update",
            fontsize=7.2, fontweight="bold", color=NAVY, va="top")
    y0 = 8
    line(ax, 6, y0, 97, y0, color=INK, lw=0.9)
    arrow(ax, 96, y0, 98.5, y0, color=INK, ms=6)
    label(ax, 6, y0 - 3.0, "t_update", fs=5.8, bold=True)
    for k in range(0, 23):
        x = 6 + k * 4
        line(ax, x, y0 - 0.8, x, y0 + 0.8, color=SLATE, lw=0.5)
    label(ax, 57, y0 - 3.0, "pas de polling 0,4 s (+ latence d'un appel vtysh)", fs=5.4, color=SLATE)
    bars = [("détection : /25 Invalid lue à T-A (algorithme de référence sur la table VRP de T-A)", 6, 22, CORAL),
            ("filtrage : /25 absente de la table de C-R", 6, 30, AMBER),
            ("mitigation : meilleure route de C-R vers 198.51.100.10 = /24", 6, 38, GREEN),
            ("convergence : table BGP de C-R inchangée pendant 3 s  →  stable_since − t_update", 6, 46, NAVY)]
    for i, (t, x0, x1, c) in enumerate(bars):
        y = 27 - i * 4.6
        ax.add_patch(Rectangle((x0, y - 1.3), x1 - x0, 2.6, fc=c, ec="none", alpha=0.85, zorder=3))
        label(ax, x1 + 1.2, y, t, fs=5.5, ha="left")
    ax.add_patch(Rectangle((46, 10.2 + 0.0), 12, 2.0, fc="none", ec=NAVY, ls=(0, (2, 1.5)), lw=0.8, zorder=3))
    label(ax, 59, 11.2, "fenêtre de stabilité 3 s", fs=5.3, color=NAVY, ha="left", italic=True)
    save(fig, "fig07_methodologie")


if __name__ == "__main__":
    for f in (fig01, fig02, fig03, fig04, fig05, fig06, fig07):
        f()
