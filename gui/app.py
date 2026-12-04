"""Projet-BGP - panneau de contrôle (Streamlit).

Une seule question guide toute l'interface : quand le client H-C envoie du
trafic vers 198.51.100.10, atteint-il la VICTIME ou l'ATTAQUANT ?

* Laboratoire   : démarrer le lab, choisir la protection, lancer une attaque, vérifier.
* Expériences   : scénarios T0-T4 du rapport, une fois ou en série (statistiques).
* Classification: tests C1-C4 (Valid / Invalid / NotFound).
* Résultats     : toutes les exécutions exportées, moyennes, téléchargements.

Lancement : ``./gui/run.sh`` dans WSL / Linux, puis http://localhost:8501
"""
from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

import streamlit as st
import streamlit.components.v1 as components

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TEMPLATE = (Path(__file__).resolve().parent / "topology.html").read_text(encoding="utf-8")
RESULTS = ROOT / "results"

st.set_page_config(page_title="Labo BGP · RPKI/ROV", page_icon="🛡️", layout="wide")

if os.name == "nt":
    st.error("Lancez l'interface dans WSL / Linux (là où tournent Docker et Containerlab) : "
             "`./gui/run.sh`")
    st.stop()

from controller import attacks as attack_mod  # noqa: E402
from controller.controller import Controller  # noqa: E402
from controller.model import RovMode  # noqa: E402
from scenarios.scenarios import (CLASS_CASES, SCENARIOS, run_classification,  # noqa: E402
                                 run_scenario, run_series)

# ------------------------------------------------------------------ vocabulary
MODES = {
    "disabled": ("Aucune", "Ni validation RPKI ni filtrage : les routeurs acceptent toutes les "
                           "annonces sans vérifier qui a le droit d'annoncer quoi."),
    "ingress_reject": ("Mode A · rejet à l'entrée",
                       "T-A rejette la route Invalid dès qu'elle arrive de l'attaquant."),
    "ovs_downstream": ("Mode B · rejet en aval",
                       "T-A marque la route Invalid (communauté OVS) et la transmet ; "
                       "T-C la rejette avant de l'envoyer au client."),
}
ATTACKS_FR = {
    "subprefix": ("Sous-préfixe /25 (attaque principale)",
                  "L'attaquant annonce 198.51.100.0/25, plus précis que le /24 de la victime : "
                  "sans protection, le trafic part chez lui."),
    "exact": ("Même /24, mauvaise origine",
              "L'attaquant annonce exactement le /24 de la victime depuis son propre AS65030."),
    "subprefix-spoof": ("/25 avec origine falsifiée",
                        "Le /25 avec un faux AS_PATH « 65030 65010 ». L'origine semble correcte, "
                        "mais la longueur /25 dépasse le maxLength 24 : toujours Invalid."),
    "origin-spoof": ("/24 avec origine falsifiée (limite de ROV)",
                     "Le /24 avec un faux AS_PATH « 65030 65010 ». ROV ne vérifie que l'origine : "
                     "la route est Valid et passe. Il faudrait BGPsec / ASPA."),
}
SCEN_FR = {
    "T0": ("Référence, sans attaque", "Route /24 Valid, victime joignable"),
    "T1": ("Détournement sans protection (ni validation ni filtrage)",
           "Le /25 se propage, le client atteint l'attaquant"),
    "T2": ("Protection mode A (rejet à l'entrée)", "T-A rejette le /25, le client reste sur la victime"),
    "T3": ("Protection mode B (rejet en aval)", "T-C rejette le /25 grâce à l'OVS, client sûr"),
    "T4": ("Retrait et récupération", "Après retrait, les tables se stabilisent, victime joignable"),
}
STATE_FR = {"valid": "✅ Valid", "invalid": "⛔ Invalid", "notfound": "❔ NotFound", None: "—"}
METRIC_FR = {
    "detection_delay_s": "Détection (s)", "filtering_delay_s": "Filtrage (s)",
    "mitigation_delay_s": "Mitigation (s)", "convergence_s": "Convergence (s)",
    "loss_pct": "Pertes (%)", "rtt_avg_ms": "RTT moyen (ms)",
}

st.markdown("""
<style>
.block-container {padding-top: 1.6rem; max-width: 1400px;}
.verdict {border-radius: 14px; padding: 14px 20px; font-size: 1.25rem; font-weight: 700; margin: 4px 0 10px;}
.verdict small {display:block; font-weight: 400; font-size: .92rem; opacity: .85; margin-top: 2px;}
.v-safe {background: #e7f6ec; color: #1a7f37; border: 1px solid #a6dcb6;}
.v-bad {background: #fdecec; color: #b42318; border: 1px solid #f4b4b0;}
.v-off {background: #f2f3f5; color: #57606a; border: 1px solid #d8dbe0;}
.pills {display:flex; gap:8px; flex-wrap:wrap; margin-bottom: 4px;}
.pill {border-radius: 999px; padding: 3px 12px; font-size: .86rem; background:#f2f3f5; color:#24292f; border:1px solid #e1e4e8;}
.step {font-weight: 700; font-size: 1.05rem; margin-bottom: 2px;}
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------------ backend
@st.cache_resource
def controller() -> Controller:
    return Controller()


CTRL = controller()
SS = st.session_state


def safe(fn, default=None):
    try:
        return fn()
    except Exception as exc:  # noqa: BLE001 - show lab errors, never crash the page
        SS["last_error"] = f"{type(exc).__name__}: {exc}"
        return default


def lab_state() -> dict:
    return safe(CTRL.state, {"lab": "down", "attack": "off", "protection": "off",
                             "rov_mode": "disabled", "rpki": "down"})


def flash(kind: str, text: str) -> None:
    SS.setdefault("flash", []).append((kind, text))


# ------------------------------------------------------------------ actions
# Buttons only *queue* an action (callbacks); it is executed at the top of the next
# run, before the state is read, so the page always shows the state after the action.
def queue(action: str, arg=None) -> None:
    SS["pending"] = (action, arg)


def on_mode_change() -> None:
    val = SS.get("mode_ctl")
    if val:
        queue("mode", val)


def do_action(action: str, arg) -> None:
    if action == "deploy":
        with st.status("Démarrage du laboratoire (jusqu'à 3 minutes)…", expanded=True) as s:
            st.write("Containerlab déploie les 6 routeurs et les 3 hôtes, puis BGP converge.")
            res = safe(CTRL.deploy_lab, {"ok": False})
            ok = bool(res and res.get("ok"))
            s.update(label="Laboratoire démarré" if ok else "Échec du démarrage",
                     state="complete" if ok else "error")
        SS["event"] = "deploy"
        if not ok:
            flash("error", "Le déploiement a échoué : voir « Dernière erreur » en bas de page.")
            SS["last_error"] = (res or {}).get("output", "")
    elif action == "destroy":
        with st.spinner("Arrêt du laboratoire et des conteneurs RPKI…"):
            safe(CTRL.destroy_lab)
        flash("info", "Laboratoire arrêté.")
    elif action == "mode":
        mode = RovMode(arg)
        with st.status(f"Protection : {MODES[mode.value][0]}…", expanded=True) as s:
            if mode is RovMode.DISABLED:
                st.write("Retrait des filtres ROV et coupure de la validation RPKI (RTR) "
                         "sur T-V, T-A, T-C…")
                safe(CTRL.unsecure)
                time.sleep(3)
                s.update(label="Protection désactivée : ni validation ni filtrage",
                         state="complete")
                flash("info", f"Protection : **Aucune** — {MODES['disabled'][1]}")
                return
            if not safe(CTRL.rpki_secured, False):
                st.write("Démarrage de RPKI : Krill signe la ROA, Routinator la valide "
                         "et envoie les VRP aux routeurs (1 à 2 minutes la 1re fois)…")
                res = safe(CTRL.secure, {"ok": False})
                if not res or not res.get("ok"):
                    s.update(label="RPKI n'a pas démarré", state="error")
                    SS["last_error"] = json.dumps(res, indent=2, default=str)
                    return
                SS["event"] = "secure"
            st.write("Application des route-maps sur T-V, T-A, T-C…")
            safe(lambda: CTRL.set_rov_mode(mode))
            time.sleep(3)
            s.update(label=f"Protection active : {MODES[mode.value][0]}", state="complete")
        flash("success", f"Protection : **{MODES[mode.value][0]}** — {MODES[mode.value][1]}")
    elif action == "attack":
        with st.spinner(f"L'attaquant annonce {attack_mod.ATTACKS[arg].prefix}… "
                        "(attente de la propagation BGP)"):
            safe(lambda: CTRL.announce_prefix(arg))
            time.sleep(8)
        SS["event"] = "attack"
        SS["check"] = run_check()
    elif action == "withdraw":
        with st.spinner("Retrait de l'attaque…"):
            safe(lambda: CTRL.withdraw_prefix())
            time.sleep(5)
        SS["event"] = "clear"
        SS.pop("check", None)
        flash("info", "Attaque retirée.")
    elif action == "check":
        with st.spinner("Le client envoie 5 pings et une requête HTTP vers 198.51.100.10…"):
            SS["check"] = run_check()
    elif action == "preconditions":
        with st.spinner("Vérification des préconditions…"):
            SS["pre"] = safe(lambda: CTRL.check_preconditions(require_rpki=True).to_dict())


def run_check() -> dict | None:
    p = safe(lambda: CTRL.run_probe())
    if p is None:
        return None
    http = safe(lambda: CTRL.lab.http_get(), "")
    SS["pings"] = {"H-V": p.received if p.reached == "victim" else 0,
                   "H-A": p.received if p.reached == "attacker" else 0}
    return {"reached": p.reached, "sent": p.sent, "received": p.received,
            "loss": p.loss_pct, "rtt": p.rtt_avg_ms, "http": http}


# ------------------------------------------------------------------ widgets
def show_topology(s: dict, height: int = 520) -> None:
    data = dict(s, event=SS.pop("event", None), pings=SS.get("pings", {}))
    html = TEMPLATE.replace("__DATA__", json.dumps(data))
    if hasattr(st, "iframe"):
        try:
            st.iframe(srcdoc=html, height=height)
            return
        except TypeError:
            pass
    components.html(html, height=height)


def verdict_banner(s: dict) -> None:
    if s.get("lab") != "up":
        cls, txt, sub = "v-off", "⏸ Le laboratoire est arrêté", "Démarrez-le pour commencer."
    else:
        end = (s.get("path") or "").split()[-1:] or [""]
        if end[0] == "H-A":
            cls, txt = "v-bad", "🚨 DÉTOURNÉ : le trafic du client arrive chez l'attaquant"
            sub = "Le routage suit l'annonce de l'AS65030. Activez une protection (étape ①)."
        elif end[0] == "H-V":
            cls, txt = "v-safe", "✅ EN SÉCURITÉ : le trafic du client arrive chez la vraie victime"
            sub = ("Une attaque est en cours mais elle est bloquée."
                   if s.get("attack") != "off" else "Aucune attaque en cours.")
        else:
            cls, txt, sub = "v-off", "⚠️ Le trafic du client n'arrive nulle part", \
                "Le réseau converge peut-être encore : cliquez sur « Actualiser »."
    st.markdown(f'<div class="verdict {cls}">{txt}<small>{sub}</small></div>',
                unsafe_allow_html=True)


def status_pills(s: dict) -> None:
    up = s.get("lab") == "up"
    atk = s.get("attack", "off")
    pills = [
        f"Lab : {'🟢 en marche' if up else '⚪ arrêté'}",
        f"Validation RPKI : {'🟢 active' if s.get('validation') == 'on' else '⚪ désactivée'}",
        f"Protection : {MODES.get(s.get('rov_mode', 'disabled'), ('?',))[0]}",
        f"Attaque : {'aucune' if atk == 'off' else ATTACKS_FR.get(atk, (atk,))[0]}",
    ]
    st.markdown('<div class="pills">' + "".join(f'<span class="pill">{p}</span>' for p in pills)
                + "</div>", unsafe_allow_html=True)


def checklist(pre: dict) -> None:
    for c in pre.get("checks", []):
        st.markdown(f"{'✅' if c['ok'] else '❌'} **{c['name']}** — {c['detail']}")


def verdict_box(rec: dict) -> None:
    v, ok = rec.get("verdict", ""), rec.get("passed")
    title = f"**{rec['scenario']} · {SCEN_FR[rec['scenario']][0]} — {v}**"
    if ok is None:
        st.warning(f"{title}  \nNon concluant : une précondition a échoué, l'essai n'est pas compté.")
    elif ok:
        st.success(f"{title}  \nRésultat conforme à l'attendu : {SCEN_FR[rec['scenario']][1]}.")
    else:
        st.error(f"{title}  \nRésultat différent de l'attendu : {SCEN_FR[rec['scenario']][1]}.")


def run_details(rec: dict, ctx: str = "x") -> None:
    m = rec.get("metrics", {})
    shown = [(METRIC_FR[k], m.get(k)) for k in METRIC_FR if m.get(k) is not None]
    if shown:
        cols = st.columns(len(shown))
        for c, (label, val) in zip(cols, shown):
            c.metric(label, val)
    cfg = rec.get("config", {})
    with st.expander("Preuves détaillées de cette exécution"):
        t1, t2, t3, t4 = st.tabs(["Préconditions", "Routes & RPKI", "Plan de données", "Fichiers"])
        with t1:
            checklist(cfg.get("preconditions", {}))
            for a in rec.get("anomalies", []):
                st.warning(a)
        with t2:
            atk = cfg.get("attacker_route_at_T-A")
            if atk:
                st.markdown(f"Route de l'attaquant reçue par T-A : `{atk['prefix']}` "
                            f"AS_PATH `{atk['as_path']}` → {STATE_FR.get(atk['rpki_state'])} "
                            f"({atk.get('rpki_state_source', '')}) · "
                            f"{'acceptée' if atk.get('accepted_into_rib') else 'rejetée'} par T-A")
            if "ovs_received_at_T-C" in cfg:
                st.markdown(f"Communauté OVS reçue par T-C : `{cfg['ovs_received_at_T-C']}`")
            if "attack_route_received_by_T-C" in cfg:
                st.markdown("Le /25 est-il arrivé à T-C par iBGP ? "
                            f"**{'oui' if cfg['attack_route_received_by_T-C'] else 'non'}**")
            st.markdown("Meilleure route de chaque routeur vers 198.51.100.10 :")
            st.dataframe(routes_table(rec.get("routes", {})), hide_index=True)
        with t3:
            for p in rec.get("probes", []):
                st.markdown(f"Ping {p['source']} → {p['destination']} : {p['received']}/{p['sent']} "
                            f"reçus, pertes {p['loss_pct']} %, RTT {p.get('rtt_avg_ms')} ms, "
                            f"atteint : **{p.get('reached') or 'personne'}**")
            if cfg.get("http_answer"):
                st.markdown(f"Réponse HTTP : `{cfg['http_answer']}`")
            if cfg.get("traceroute"):
                st.code(cfg["traceroute"], language=None)
            res = m.get("resources")
            if res:
                st.markdown("CPU / mémoire pendant l'exécution :")
                st.dataframe([{"conteneur": k, **v} for k, v in res.items()], hide_index=True)
        with t4:
            st.caption(f"Révision de configuration : `{cfg.get('config_revision', '?')}`")
            downloads(rec, ctx)


def routes_table(routes: dict) -> list[dict]:
    rows = []
    for r, lst in routes.items():
        x = lst[0] if lst else {}
        rows.append({"routeur": r, "préfixe": x.get("prefix", "aucune route"),
                     "AS_PATH": x.get("as_path", ""), "RPKI": STATE_FR.get(x.get("rpki_state")),
                     "vers l'attaquant": "⚠️ oui" if x.get("to_attacker") else ""})
    return rows


def downloads(rec: dict, ctx: str = "x") -> None:
    rid = rec["run_id"]
    files = [RESULTS / f"{rid}.json", RESULTS / f"{rid}-probes.csv", RESULTS / f"{rid}-resources.csv"]
    files += [ROOT / p for p in rec.get("config", {}).get("captures", []) or []]
    cols = st.columns(3)
    i = 0
    for f in files:
        if f.exists():
            cols[i % 3].download_button(f"⬇ {f.name}", f.read_bytes(), file_name=f.name,
                                        key=f"dl-{ctx}-{f.name}", width="stretch")
            i += 1
    if i == 0:
        st.caption("Aucun fichier.")


# ================================================================== page
pending = SS.pop("pending", None)
if pending:
    do_action(*pending)

s = lab_state()
if SS.get("mode_ctl") != s.get("rov_mode") and not pending:
    SS["mode_ctl"] = s.get("rov_mode", "disabled")

st.markdown("## 🛡️ Détournement de préfixe BGP & protection RPKI / ROV")
st.caption("L'attaquant **AS65030** essaie d'attirer le trafic destiné au serveur de la victime "
           "**198.51.100.10** (préfixe 198.51.100.0/24 de l'AS65010). "
           "La question : le client atteint-il la **victime** ou l'**attaquant** ?")
status_pills(s)
verdict_banner(s)
for kind, text in SS.pop("flash", []):
    getattr(st, kind)(text)

tab_lab, tab_exp, tab_cls, tab_res = st.tabs(
    ["🎮 Laboratoire", "🧪 Expériences T0–T4", "✅ Classification C1–C4", "📊 Résultats"])

# ================================================================== laboratoire
with tab_lab:
    if s.get("lab") != "up":
        c = st.columns([1, 2, 1])[1]
        with c.container(border=True):
            st.markdown("### Le laboratoire est arrêté")
            st.write("Il comprend 4 systèmes autonomes : la **victime** (AS65010), le **transit** "
                     "(AS65020, 3 routeurs), l'**attaquant** (AS65030) et le **client** (AS65040).")
            st.button("▶ Démarrer le laboratoire", type="primary", width="stretch",
                      on_click=queue, args=("deploy",))
        show_topology(s, height=460)
    else:
        left, right = st.columns([3, 2], gap="large")
        with right:
            # ① protection
            with st.container(border=True):
                st.markdown('<div class="step">① Protection du transit</div>', unsafe_allow_html=True)
                st.segmented_control(
                    "Politique ROV", options=list(MODES), key="mode_ctl",
                    format_func=lambda k: MODES[k][0], on_change=on_mode_change,
                    label_visibility="collapsed")
                st.caption(MODES[s.get("rov_mode", "disabled")][1])

            # ② attaque
            with st.container(border=True):
                st.markdown('<div class="step">② Attaque</div>', unsafe_allow_html=True)
                akey = st.selectbox("Type d'attaque", list(attack_mod.ATTACKS),
                                    format_func=lambda k: ATTACKS_FR[k][0],
                                    label_visibility="collapsed")
                atk = attack_mod.ATTACKS[akey]
                st.caption(ATTACKS_FR[akey][1] + "  \n"
                           f"Préfixe `{atk.prefix}` · RPKI attendu : {STATE_FR[atk.expected_state]} · "
                           f"Bloquée par ROV : {'oui' if atk.rov_stops else '**non**'}")
                b1, b2 = st.columns(2)
                b1.button("⚔️ Lancer l'attaque", type="primary", width="stretch",
                          on_click=queue, args=("attack", akey))
                b2.button("✋ Arrêter l'attaque", width="stretch",
                          disabled=s.get("attack") == "off", on_click=queue, args=("withdraw",))

            # ③ vérifier
            with st.container(border=True):
                st.markdown('<div class="step">③ Vérifier le trafic du client</div>',
                            unsafe_allow_html=True)
                st.button("🔍 Tester (5 pings + HTTP)", width="stretch",
                          on_click=queue, args=("check",))
                chk = SS.get("check")
                if chk:
                    who = {"victim": "la **victime** (H-V)", "attacker": "l'**attaquant** (H-A)"}.get(
                        chk["reached"], "**personne**")
                    msg = (f"{chk['received']}/{chk['sent']} pings reçus par {who} · "
                           f"RTT {chk['rtt']} ms  \nRéponse HTTP : `{chk['http']}`")
                    (st.error if chk["reached"] == "attacker" else
                     st.success if chk["reached"] == "victim" else st.warning)(msg)

        with left:
            show_topology(s)
            st.button("🔄 Actualiser", on_click=lambda: None)

        with st.expander("🔎 Détails techniques : routes et état RPKI en direct"):
            c1, c2 = st.columns(2)
            with c1:
                st.markdown("**Meilleure route de chaque routeur vers 198.51.100.10**")
                st.dataframe(routes_table(safe(CTRL.route_snapshot, {})), hide_index=True)
            with c2:
                st.markdown("**Ce que T-A pense de l'annonce de l'attaquant**")
                if s.get("attack") != "off":
                    rs = safe(lambda: CTRL.read_route_state("T-A", s["attack_prefix"]), {}) or {}
                    st.markdown(
                        f"- Préfixe : `{rs.get('prefix')}` · AS_PATH `{rs.get('as_path')}`\n"
                        f"- État RPKI : {STATE_FR.get(rs.get('rpki_state'))} "
                        f"(calculé par {rs.get('rpki_state_source', '?')})\n"
                        f"- Décision : **{'acceptée' if rs.get('accepted_into_rib') else 'rejetée'}**")
                else:
                    st.caption("Aucune attaque en cours.")
                vrps = safe(lambda: CTRL.lab.vrp_table("T-A"), []) or []
                st.markdown("**VRP reçus par T-A (qui a le droit d'annoncer quoi)**")
                if vrps:
                    st.dataframe([{"préfixe": v.prefix, "maxLength": v.max_length, "AS autorisé": v.asn}
                                  for v in vrps], hide_index=True)
                else:
                    st.caption("Aucun VRP : la validation RPKI est désactivée "
                               "(choisissez Mode A ou B pour l'activer).")

        with st.expander("⚙️ Avancé"):
            a1, a2 = st.columns(2)
            a1.button("Vérifier les préconditions", width="stretch",
                      on_click=queue, args=("preconditions",))
            a2.button("⏹ Arrêter le laboratoire", width="stretch",
                      on_click=queue, args=("destroy",))
            if SS.get("pre"):
                checklist(SS["pre"])

# ================================================================== expériences
with tab_exp:
    st.markdown("Chaque expérience suit le protocole du rapport : nettoyage, politique ROV, "
                "**préconditions** (si l'une échoue, l'essai est *non concluant* et n'est pas compté), "
                "captures PCAP et mesures CPU/RAM, attaque, preuves, export dans `results/`.")
    st.dataframe([{"": k, "Scénario": v[0], "Résultat attendu": v[1]} for k, v in SCEN_FR.items()],
                 hide_index=True, width="stretch")

    with st.container(border=True):
        c1, c2, c3 = st.columns([3, 2, 2], vertical_alignment="bottom")
        choice = c1.pills("Scénario", list(SCENARIOS) + ["Tous"], default="T2", key="scn_pick")
        reps = c2.number_input("Répétitions", 1, 20, 1,
                               help="1 = une exécution. Plus de 1 = une exécution de chauffe, "
                                    "puis N exécutions et leurs statistiques (moyenne, médiane, écart-type).")
        go = c3.button("▶ Lancer", type="primary", width="stretch",
                       disabled=s.get("lab") != "up" or not choice)
        with st.expander("Options"):
            o1, o2 = st.columns(2)
            cap = o1.toggle("Captures PCAP", True)
            cpu = o2.toggle("Mesure CPU / mémoire", True)
        if s.get("lab") != "up":
            st.caption("Démarrez d'abord le laboratoire (onglet Laboratoire).")

    if go:
        keys = list(SCENARIOS) if choice == "Tous" else [choice]
        records, series = [], []
        with st.status("Expérience en cours…", expanded=True) as status:
            log = st.empty()
            for k in keys:
                if reps > 1:
                    summ = safe(lambda: run_series(
                        CTRL, k, n=int(reps), log=lambda m: log.write(m),
                        on_run=lambda r, i, n: records.append(r.to_dict())))
                    if summ:
                        series.append(summ)
                else:
                    rec = safe(lambda: run_scenario(CTRL, k, capture=cap, sample_cpu=cpu,
                                                    log=lambda m: log.write(f"{k} · {m}")))
                    if rec:
                        records.append(rec.to_dict())
            status.update(label="Expérience terminée", state="complete")
        SS["exp_records"], SS["exp_series"] = records, series
        st.rerun()

    for summ in SS.get("exp_series", []):
        st.markdown(f"#### Série {summ['scenario']} · {SCEN_FR[summ['scenario']][0]}")
        st.markdown(f"{summ['n_passed']}/{summ['n_conclusive']} exécutions conformes · "
                    f"{summ['n_inconclusive']} non concluante(s) · chauffe exclue")
        st.dataframe([{"mesure": METRIC_FR.get(m, m), **v} for m, v in summ["stats"].items()
                      if v["n"]], hide_index=True)
    recs = [r for r in SS.get("exp_records", []) if not r.get("config", {}).get("warmup")]
    for rec in recs[-6:]:
        verdict_box(rec)
        run_details(rec, "exp")

# ================================================================== classification
with tab_cls:
    st.markdown("Ces quatre cas testent **séparément** les deux conditions d'un VRP "
                "(AS d'origine et longueur maximale), avec la ROA `198.51.100.0/24 → AS65010, maxLength 24`.")
    st.dataframe([{"cas": c.key, "situation": c.title, "route": f"{c.prefix} origine AS{c.origin}",
                   "attendu": STATE_FR[c.expected]} for c in CLASS_CASES], hide_index=True)
    c1, c2 = st.columns([2, 1], vertical_alignment="center")
    live = c1.toggle("Annonces réelles dans le lab (état lu dans FRR)", True,
                     help="Désactivé : seul l'algorithme de référence est appliqué aux VRP du routeur.")
    if c2.button("▶ Lancer C1–C4", type="primary", width="stretch", disabled=s.get("lab") != "up"):
        with st.status("Classification en cours…", expanded=True) as status:
            log = st.empty()
            SS["class_res"] = safe(lambda: run_classification(CTRL, live=live,
                                                              log=lambda m: log.write(m)), [])
            status.update(label="Classification terminée", state="complete")
    res = SS.get("class_res")
    if res:
        allok = all(r["pass"] for r in res)
        (st.success if allok else st.error)(
            "Les 4 cas donnent l'état attendu ✅" if allok else "Au moins un cas ne donne pas l'état attendu ❌")
        st.dataframe([{"cas": r["case"], "route": f"{r['prefix']} ({r['origin']})",
                       "AS_PATH reçu": r.get("as_path", ""), "attendu": STATE_FR[r["expected"]],
                       "état FRR": STATE_FR.get(r.get("frr_state")),
                       "algorithme": STATE_FR.get(r.get("reference_state")),
                       "": "✅" if r["pass"] else "❌"} for r in res], hide_index=True)
        with st.expander("Pourquoi ?"):
            for r in res:
                st.markdown(f"**{r['case']}** — {r['reason']}")

# ================================================================== résultats
with tab_res:
    runs = []
    for f in sorted(RESULTS.glob("T*.json"), reverse=True) if RESULTS.exists() else []:
        try:
            runs.append(json.loads(f.read_text()))
        except Exception:  # noqa: BLE001
            continue
    if not runs:
        st.info("Aucune exécution pour l'instant : lancez une expérience.")
    else:
        st.markdown("#### Moyennes par scénario")
        st.caption("Seules les exécutions concluantes (hors chauffe) sont comptées.")
        agg_rows = []
        for k in SCENARIOS:
            ok_runs = [r for r in runs if r.get("scenario") == k and r.get("passed") is not None
                       and not r.get("config", {}).get("warmup")]
            if not ok_runs:
                continue
            row = {"scénario": k, "exécutions": len(ok_runs),
                   "conformes": sum(1 for r in ok_runs if r.get("passed"))}
            for m in ("detection_delay_s", "filtering_delay_s", "mitigation_delay_s", "loss_pct"):
                vals = [r["metrics"][m] for r in ok_runs
                        if isinstance(r.get("metrics", {}).get(m), (int, float))]
                row[METRIC_FR[m]] = round(sum(vals) / len(vals), 3) if vals else None
            agg_rows.append(row)
        st.dataframe(agg_rows, hide_index=True)

        series_files = sorted(RESULTS.glob("series-*.json"), reverse=True)
        if series_files:
            st.markdown("#### Séries répétées")
            rows = []
            for f in series_files[:20]:
                d = json.loads(f.read_text())
                for m, v in d["stats"].items():
                    if v["n"]:
                        rows.append({"série": d["series_id"], "mesure": METRIC_FR.get(m, m), **v})
            st.dataframe(rows, hide_index=True)

        st.markdown("#### Toutes les exécutions")
        filt = st.pills("Filtrer", list(SCENARIOS), selection_mode="multi", key="res_filter")
        shown = [r for r in runs if not filt or r.get("scenario") in filt]
        st.dataframe([{
            "exécution": r["run_id"], "scénario": r["scenario"], "verdict": r.get("verdict"),
            "conforme": {True: "✅", False: "❌", None: "non concluant"}[r.get("passed")],
            "chauffe": "oui" if r.get("config", {}).get("warmup") else "",
            **{METRIC_FR[m]: r.get("metrics", {}).get(m) for m in
               ("detection_delay_s", "filtering_delay_s", "mitigation_delay_s", "loss_pct")},
        } for r in shown[:200]], hide_index=True)
        pick = st.selectbox("Voir le détail d'une exécution", [r["run_id"] for r in shown[:200]])
        if pick:
            rec = next(r for r in shown if r["run_id"] == pick)
            verdict_box(rec)
            run_details(rec, "res")

if SS.get("last_error"):
    with st.expander("⚠️ Dernière erreur"):
        st.code(SS["last_error"])
        st.button("Effacer", on_click=lambda: SS.pop("last_error", None))
