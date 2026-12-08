// Builds Article_Scientifique_BGP_RPKI_ROV.docx from the text below and the project's data files.
// Usage: NODE_PATH=<node_modules> node build_article.js
const fs = require("fs");
const path = require("path");
const L = require("./lib");
const { d, P, H1, H2, H3, bullets, figure, table, equation, code, M, frac, sub, sup, runs } = L;
const { Document, Packer, Paragraph, TextRun, AlignmentType, LevelFormat, Header, Footer, PageNumber,
  BorderStyle, TabStopType, PageBreak } = d;

const HERE = __dirname;
const FINAL = path.resolve(HERE, "..");
const FIG = process.env.ARTICLE_FIG_DIR || path.join(FINAL, "Figures");
const DATA = process.env.ARTICLE_DATA_DIR || path.join(FINAL, "Donnees");
const ROOT = path.resolve(FINAL, "..", "..");
const RES = path.join(ROOT, "results");
const J = (f) => JSON.parse(fs.readFileSync(f, "utf8"));
const fr = (x, k = 3) => (x === null || x === undefined ? "—" : Number(x).toFixed(k).replace(".", ","));

// ------------------------------------------------------------------ data
const SERIES = { T0: "series-T0-20261204-164807", T1: "series-T1-20261204-165013", T2: "series-T2-20261204-165230",
  T3: "series-T3-20261204-165504", T4: "series-T4-20261204-165814" };
const S = Object.fromEntries(Object.entries(SERIES).map(([k, f]) => [k, J(path.join(RES, f + ".json"))]));
const CLASS = J(path.join(DATA, "classification_C1-C4_20261208.json"));
const MATRIX = J(path.join(DATA, "matrice_attaques_20261208.json"));
const ABL = J(path.join(DATA, "ablation_modeB_20261208.json"));
const PCAP = J(path.join(DATA, "audit_pcap_campagne.json"));

// ------------------------------------------------------------------ register figures/tables/equations in order
const F = {
  arch: figure(FIG, "fig01_architecture", "arch", "Architecture du laboratoire : quatre AS, transit AS65020 à trois routeurs (OSPF + iBGP en maillage complet sur les loopbacks) et chaîne RPKI locale sur le réseau de gestion. Adresses et ASN issus de `topology/lab.clab.yml` et `configs/*/frr.conf`."),
  rpki: figure(FIG, "fig02_chaine_rpki", "rpki", "Chaîne de validation RPKI mise en œuvre : plan de confiance (Krill, RRDP, Routinator) découplé du plan de routage (RTR, table VRP locale, décision RFC 6811, politique)."),
  soft: figure(FIG, "fig03_architecture_logicielle", "soft", "Architecture logicielle de l'outillage d'expérimentation (dépôt du projet) : interfaces, orchestration, contrôle, mesure et accès au laboratoire."),
  modeA: figure(FIG, "fig04_mode_A_ingress_reject", "modeA", "Mode A (`ingress_reject`) : T-A rejette la route Invalid sur sa session eBGP par la route-map `ROV-IN` ; aucune annonce n'atteint l'iBGP."),
  modeB: figure(FIG, "fig05_mode_B_ovs_downstream", "modeB", "Mode B (`ovs_downstream`) : T-A conserve la route, la propage en iBGP avec la communauté OVS « invalid », puis T-V et T-C la rejettent par `OVS-IN`."),
  seq: figure(FIG, "fig06_sequence_attaque", "seq", "Séquence du détournement de sous-préfixe : plan de contrôle puis plan de données, sans validation (T1) et avec le mode A (T2). Les valeurs rapportées proviennent de la campagne finale."),
  meth: figure(FIG, "fig07_methodologie", "meth", "Méthodologie : (a) protocole d'une exécution ; (b) définition des quatre délais, mesurés par interrogation périodique à partir de la même origine t~update~ (échelle schématique)."),
  delays: figure(FIG, "fig08_delais_par_run", "delays", "Délais par exécution (points) et médianes (traits), campagne finale du 4 décembre 2026 : (a) T2 et T3 ; (b) T1 (convergence de l'annonce /25 sans protection) et T4 (retour après retrait)."),
  matrix: figure(FIG, "fig09_matrice_attaques", "matrix", "Matrice attaque × protection exécutée le 8 décembre 2026 (3 répétitions par cellule) : état RPKI attribué par FRR à T-A, acceptation par T-A et serveur effectivement atteint par le client."),
  res: figure(FIG, "fig10_ressources", "res", "Consommation moyenne par conteneur (moyenne des moyennes par exécution, 3 à 5 échantillons `docker stats` par exécution), campagne finale."),
};
const T = {};
const E = {};

// tables are created where their data are available; register in order of appearance
function regTables() {
  T.mech = table("mech", "Mécanismes de sécurisation du routage inter-domaine et statut dans ce travail.",
    ["Mécanisme", "Ce qui est vérifié", "Ce qui ne l'est pas", "Statut ici"],
    [["ROV [7]", "origine (dernier AS) et longueur ≤ maxLength, contre les VRP", "authenticité de l'AS_PATH, relations entre AS", "implémenté, exécuté"],
     ["OVS en iBGP [9]", "transport de l'état de validation entre routeurs d'un AS", "aucune validation propre", "implémenté, exécuté (mode B)"],
     ["maxLength minimal [11]", "bloque les sous-préfixes non autorisés, même à origine forgée", "préfixe exact à origine forgée", "configuré (maxLength 24), exécuté"],
     ["BGPsec [13]", "signature de chaque saut de l'AS_PATH", "—", "non implémenté (perspective)"],
     ["ASPA [14]", "plausibilité de l'AS_PATH via les fournisseurs déclarés", "—", "non implémenté (perspective)"],
     ["Détection (ARTEMIS) [24]", "anomalies observées par des collecteurs", "prévention à l'import", "hors périmètre"]],
    [1900, 3000, 2638, 2100]);
  T.nodes = table("nodes", "Rôles et adressage (configurations du dépôt). Les ASN 65010–65040 relèvent de la plage d'usage privé [16] ; les préfixes sont des blocs de documentation [17].",
    ["AS", "Nœud(s)", "Rôle", "Préfixe / adresses"],
    [["65010", "V-R, H-V", "victime ; V-R annonce le /24", "198.51.100.0/24 ; H-V 198.51.100.10"],
     ["65020", "T-V, T-A, T-C", "transit ; OSPF zone 0, iBGP full mesh, `next-hop-self`", "loopbacks 10.0.0.1–3 ; liens 192.0.2.0/31…192.0.2.10/31"],
     ["65030", "A-R, H-A", "attaquant ; n'annonce rien au démarrage", "H-A 198.51.100.10/25 (même adresse que la victime)"],
     ["65040", "C-R, H-C", "client ; C-R annonce le /24", "203.0.113.0/24 ; H-C 203.0.113.10"],
     ["—", "Krill, Routinator", "CA « testbed », validateur, cache RTR", "172.20.20.15:323 (réseau de gestion)"]],
    [900, 1700, 3700, 3338]);
  T.roa = table("roa", "ROA publiées (`rpki/roas.json`) et VRP effectivement reçus par les routeurs (capture RTR `03-rpki-rov.pcap`, protocole version 1).",
    ["Préfixe", "maxLength", "AS d'origine autorisé", "Observé dans la capture RTR"],
    [["198.51.100.0/24", "24", "AS65010", "IPv4 Prefix PDU 198.51.100.0/24-24 AS65010"],
     ["203.0.113.0/24", "24", "AS65040", "IPv4 Prefix PDU 203.0.113.0/24-24 AS65040"]],
    [2000, 1300, 2400, 3938]);
  T.modes = table("modes", "Comparaison des deux points de décision (configuration de `controller/policy.py`).",
    ["Critère", "Mode A — `ingress_reject`", "Mode B — `ovs_downstream`"],
    [["Route-maps attachées", "`ROV-IN` en entrée eBGP sur T-V, T-A et T-C", "T-A : `ROV-OVS` (eBGP) + `send-community extended rpki` ; T-V et T-C : `OVS-IN` (iBGP) ; T-V : `ROV-IN` (eBGP)"],
     ["Où la décision est prise", "routeur de bordure qui reçoit l'annonce", "routeurs internes, sur l'état reçu"],
     ["Route Invalid dans T-A", "absente de la RIB (filtrée à l'import)", "présente dans la RIB et la FIB de T-A"],
     ["Annonce iBGP du /25", "aucune", "oui, avec OVS = invalid (type 0x43, sous-type 0x00, valeur 2)"],
     ["Condition de correction", "le routeur de bordure dispose des VRP", "chaque routeur susceptible d'acheminer le trafic filtre sur l'OVS"],
     ["Dépendance", "session RTR du routeur de bordure", "RTR de T-A + intégrité du marquage iBGP"],
     ["RFC 10102 [10]", "non concerné", "admis en iBGP si l'attribut n'est jamais exporté en eBGP"]],
    [2200, 3200, 4238]);
  T.atk = table("atk", "Attaques implémentées (`controller/attacks.py`). L'AS_PATH est celui reçu par T-A ; l'origine est l'AS que ROV interprète (dernier AS de l'AS_PATH).",
    ["Clé", "Préfixe annoncé", "AS_PATH reçu", "Origine interprétée", "Chemin authentique ?", "État RPKI attendu"],
    [["`subprefix`", "198.51.100.0/25", "65030", "AS65030", "oui", "Invalid (origine et longueur)"],
     ["`exact`", "198.51.100.0/24", "65030", "AS65030", "oui", "Invalid (origine)"],
     ["`subprefix-spoof`", "198.51.100.0/25", "65030 65010", "AS65010 (forgée)", "non", "Invalid (longueur > 24)"],
     ["`origin-spoof`", "198.51.100.0/24", "65030 65010", "AS65010 (forgée)", "non", "Valid"]],
    [1500, 1550, 1300, 1700, 1500, 2088]);
  T.scen = table("scen", "Scénarios (`scenarios/scenarios.py`) et critère de verdict.",
    ["Scénario", "Validation", "Mode ROV", "Action", "Verdict attendu"],
    [["T0", "active", "aucun filtre", "aucune (référence)", "SAFE"],
     ["T1", "désactivée", "aucun filtre", "annonce `subprefix`", "HIJACKED (client → H-A)"],
     ["T2", "active", "A `ingress_reject`", "annonce `subprefix`", "SAFE ; échec si T-C reçoit le /25 ou si C-R l'installe"],
     ["T3", "active", "B `ovs_downstream`", "annonce `subprefix`", "SAFE ; INCONCLUSIVE si T-C ne reçoit pas « OVS:invalid »"],
     ["T4", "active", "A", "annonce, 6 s, puis retrait", "RECOVERED ; délais mesurés depuis le retrait"]],
    [1100, 1300, 1900, 2000, 3338]);
  T.evid = table("evid", "Niveaux de preuve des affirmations principales.",
    ["Affirmation", "Niveau", "Source"],
    [["Topologie, adressage, ROA, route-maps", "configuré", "`topology/`, `configs/`, `rpki/roas.json`"],
     ["Modes A et B, quatre attaques, C1–C4", "implémenté", "`controller/`, `scenarios/`"],
     ["Algorithme RFC 6811 de référence", "implémenté + testé (13 tests)", "`controller/rov.py`, `tests/test_rov.py`"],
     ["T0–T4, 5 runs chacun", "exécuté (04/12/2026)", "`results/series-*.json`, `results/<run>.json`"],
     ["OVS « invalid » sur le lien iBGP", "observé (PCAP)", "`captures/T3-*-ibgp.pcap`"],
     ["Absence du /25 en iBGP (mode A)", "observé (PCAP, lien T-A–T-C)", "`captures/T2-*-ibgp.pcap`"],
     ["C1–C4 lus dans FRR", "exécuté (08/12/2026)", "`Donnees/classification_C1-C4_20261208.json`"],
     ["Matrice 4 attaques × 3 protections", "exécuté (08/12/2026)", "`Donnees/matrice_attaques_20261208.json`"],
     ["Mode B sans `OVS-IN` sur T-V", "exécuté (08/12/2026)", "`Donnees/ablation_modeB_20261208.json`"],
     ["Protection par BGPsec / ASPA", "attendu seulement (littérature)", "[13], [14]"]],
    [3800, 2500, 3338]);
}

// ------------------------------------------------------------------ results tables (data-driven)
function resultTables() {
  const P_ = PCAP.series;
  const cell = (k, link, field) => `${P_[k][link][field]}/${P_[k].n}`;
  T.out = table("out", "Résultats fonctionnels de la campagne finale (révision `71133d7+cfg-2f55f734b9`, 5 exécutions concluantes par scénario, tour de chauffe exclu). Colonnes PCAP : nombre d'exécutions où un UPDATE annonçant 198.51.100.0/25 apparaît sur le lien capturé.",
    ["Scén.", "Verdicts", "Serveur atteint", "/25 sur A-R–T-A", "/25 sur iBGP T-A–T-C (dont OVS invalid)", "/25 sur T-C–C-R", "Perte ICMP"],
    ["T0", "T1", "T2", "T3", "T4"].map((k) => {
      const s = S[k];
      const verdict = { T0: "SAFE", T1: "HIJACKED", T2: "SAFE", T3: "SAFE", T4: "RECOVERED" }[k];
      const srv = k === "T1" ? "H-A (attaquant)" : "H-V (victime)";
      return [k, `${s.n_passed}/${s.n_conclusive} ${verdict}`, srv, cell(k, "attacker", "announce_25"),
        `${cell(k, "ibgp", "announce_25")} (${P_[k].ibgp.announce_25_with_ovs})`, cell(k, "client", "announce_25"),
        `${fr(s.stats.loss_pct.mean, 0)} %`];
    }),
    [700, 1500, 1500, 1350, 2200, 1350, 1038], { align: [null, null, null, AlignmentType.CENTER, AlignmentType.CENTER, AlignmentType.CENTER, AlignmentType.CENTER] });

  const rows = [];
  const lab = { detection_delay_s: "détection", filtering_delay_s: "filtrage", mitigation_delay_s: "mitigation", convergence_s: "convergence" };
  for (const k of ["T1", "T2", "T3", "T4"]) for (const m of Object.keys(lab)) {
    const st = S[k].stats[m]; if (!st || !st.n) continue;
    rows.push([k, lab[m], st.n, fr(st.mean), fr(st.median), fr(st.stdev), `${fr(st.min)} – ${fr(st.max)}`]);
  }
  T.delays = table("delays", "Statistiques des délais (secondes), calculées par `aggregate()` sur les exécutions concluantes. T1 : temps jusqu'à une table de C-R stable après l'annonce non filtrée ; T4 : délais comptés depuis le retrait.",
    ["Scén.", "Métrique", "n", "Moyenne", "Médiane", "Écart-type", "Min – max"], rows,
    [900, 1700, 600, 1400, 1400, 1400, 2238], { align: [null, null, AlignmentType.CENTER, AlignmentType.RIGHT, AlignmentType.RIGHT, AlignmentType.RIGHT, AlignmentType.CENTER] });

  // ablation table
  const byV = {};
  for (const r of ABL.runs) (byV[r.variant] = byV[r.variant] || []).push(r);
  const ab = Object.entries(byV).map(([v, rs]) => [
    v === "ovs_complet" ? "mode B complet" : "mode B sans `OVS-IN` sur T-V",
    `${rs.filter((r) => r["T-V_has_OVS-IN"]).length ? "oui" : "non"}`,
    [...new Set(rs.map((r) => r["best_T-V"]))].join(" ; "),
    [...new Set(rs.map((r) => r["best_C-R"]))].join(" ; "),
    `${rs.filter((r) => r.probe.reached === "attacker").length}/${rs.length}`,
    [...new Set(rs.map((r) => (r.fib_path || []).join("→")))].join(" ; ")]);
  T.abl = table("abl", "Expérience d'ablation du mode B (8 décembre 2026, 3 répétitions par variante) : meilleure route vers 198.51.100.10 et chemin de données relevé.",
    ["Variante", "OVS-IN sur T-V", "Meilleure route à T-V", "Meilleure route à C-R", "Client → H-A", "Chemin FIB relevé"], ab,
    [1800, 1000, 1850, 1850, 950, 2188], { size: 16 });
  T.class = table("class", "Classification C1–C4 exécutée le 8 décembre 2026 (`python3 -m controller --json classify`) : état attribué par FRR, comparé à l'algorithme de référence.",
    ["Cas", "Route annoncée", "AS_PATH lu", "Attendu", "FRR", "Référence", "Motif"],
    CLASS.results.map((c) => [c.case, `${c.prefix} (${c.origin})`, c.as_path, c.expected, c.frr_state, c.reference_state,
      c.reason.replace(/^.*?: /, "").replace(" (not proven legitimate)", "")]),
    [600, 2150, 1100, 900, 900, 1000, 2988]);
}

// ------------------------------------------------------------------ equations
function regEquations() {
  E.rov = L.equationLines("rov", [
    [M("état(r)=Valid,          si ∃v∈C(r) : o(r)=v.asn ∧ ℓ(r)≤v.maxLength")],
    [M("état(r)=Invalid,       si C(r)≠∅ et aucun v∈C(r) ne la satisfait")],
    [M("état(r)=NotFound,   si C(r)=∅")],
  ]);
  E.delay = equation("delay", [
    sub([M("d")], [M("m")]), M("="), sub([M("t")], [M("m")]), M("−"), sub([M("t")], [M("update")]),
    M(",   "), sub([M("t")], [M("m")]), M("=min{"), sub([M("t")], [M("k")]), M(" : "), sub([M("π")], [M("m")]),
    M("("), sub([M("t")], [M("k")]), M(") vrai},   "), sub([M("t")], [M("k+1")]), M("−"), sub([M("t")], [M("k")]),
    M("=Δ+"), sub([M("δ")], [M("k")]),
  ]);
  E.bound = equation("bound", [
    new d.MathSubSuperScript({ children: [M("d")], subScript: [M("m")], superScript: [M("*")] }), M("≤"), sub([M("d")], [M("m")]), M("≤"),
    new d.MathSubSuperScript({ children: [M("d")], subScript: [M("m")], superScript: [M("*")] }), M("+Δ+"), sub([M("δ")], [M("max")]),
    M(",     Δ=0,4 s"),
  ]);
  E.stats = equation("stats", [
    M("x̄"), M("="), frac([M("1")], [M("n")]),
    new d.MathSum({ children: [sub([M("x")], [M("i")])], subScript: [M("i=1")], superScript: [M("n")] }),
    M(",     s="), new d.MathRadical({ children: [frac([M("1")], [M("n−1")]),
      new d.MathSum({ children: [sup([M("(" ), sub([M("x")], [M("i")]), M("−x̄)")], [M("2")])], subScript: [M("i=1")], superScript: [M("n")] })] }),
  ]);
}

regTables();
resultTables();
regEquations();
// re-order: numbers are assigned at registration; we registered result tables after design tables, which matches reading order.

// ------------------------------------------------------------------ data-driven paragraphs
function ablationText() {
  const ab = ABL.runs, full = ab.filter((r) => r.variant === "ovs_complet"), cut = ab.filter((r) => r.variant !== "ovs_complet");
  const hijCut = cut.filter((r) => r.probe.reached === "attacker").length, hijFull = full.filter((r) => r.probe.reached === "attacker").length;
  const crLegit = cut.filter((r) => (r["best_C-R"] || "").startsWith("198.51.100.0/24")).length;
  return `Avec le mode B complet, le client atteint l'attaquant dans ${hijFull} des ${full.length} exécutions. Sans \`OVS-IN\` sur T-V, il l'atteint dans ${hijCut} des ${cut.length} exécutions, alors que la meilleure route de C-R vers la victime reste le /24 légitime dans ${crLegit} cas sur ${cut.length}. Le plan de contrôle vu par le client est donc sain, mais le plan de données ne l'est pas : T-C achemine le trafic vers T-V, qui a installé le /25 appris de T-A et le renvoie vers l'attaquant. Ce résultat confirme la seconde partie de H2 et fournit un mécanisme compatible avec l'exécution exploratoire en échec, sans prouver qu'il en est la cause : en mode B, chaque routeur susceptible de porter le trafic doit filtrer sur l'OVS. Le contrôleur actuel applique \`OVS-IN\` sur T-V et T-C et vérifie la propagation de l'OVS avant chaque exécution T3.`;
}
function matrixText() {
  const cells = MATRIX.cells;
  const q = (p, a) => cells.filter((c) => c.protection === p && c.attack === a);
  const st = (p, a) => [...new Set(q(p, a).map((c) => c["T-A"].rpki_state))].join("/");
  const hij = (p, a) => q(p, a).filter((c) => c.probe.reached === "attacker").length;
  const acc = (p, a) => q(p, a).filter((c) => c["T-A"].accepted_into_rib).length;
  const n = q("ingress_reject", "origin-spoof").length;
  const ovs = (a) => q("ovs_downstream", a).filter((c) => c["ovs_at_T-C"]).length;
  return `La {fig:matrix} rassemble les ${cells.length} exécutions de la matrice. Sans validation, les deux attaques de sous-préfixe détournent le client (${hij("none", "subprefix")}/${n} et ${hij("none", "subprefix-spoof")}/${n}) ; les deux attaques sur le /24 ne le détournent pas (${hij("none", "exact")}/${n} et ${hij("none", "origin-spoof")}/${n}), car la sélection BGP du transit préfère la route de la victime. Avec ROV, \`subprefix\`, \`exact\` et \`subprefix-spoof\` sont classées ${st("ingress_reject", "subprefix")}, ${st("ingress_reject", "exact")} et ${st("ingress_reject", "subprefix-spoof")} par FRR à T-A et ne détournent jamais le client, dans les deux modes ; elles sont refusées par T-A en mode A (acceptées ${acc("ingress_reject", "subprefix")}/${n}, ${acc("ingress_reject", "exact")}/${n} et ${acc("ingress_reject", "subprefix-spoof")}/${n}) et acceptées puis marquées en mode B. L'annonce \`origin-spoof\` est en revanche classée ${st("ingress_reject", "origin-spoof")} et acceptée par T-A en mode A (${acc("ingress_reject", "origin-spoof")}/${n}) comme en mode B (${acc("ovs_downstream", "origin-spoof")}/${n}) : ROV ne la bloque pas, ce qui confirme H3. Elle ne détourne pas le client (${hij("ingress_reject", "origin-spoof")}/${n} et ${hij("ovs_downstream", "origin-spoof")}/${n}) uniquement parce qu'elle perd la sélection BGP face à la route légitime. En mode A, la route-map \`ROV-IN\` lui attribue même, par construction, la préférence locale 200 réservée aux routes Valid, comme à la route légitime : le départage se fait alors sur la longueur de l'AS_PATH (« 65030 65010 » contre « 65010 »). Enfin, en mode B, la communauté « OVS:invalid » n'est reçue par T-C que pour les deux attaques de sous-préfixe (${ovs("subprefix")}/${n} et ${ovs("subprefix-spoof")}/${n}) ; pour \`exact\` (${ovs("exact")}/${n}), la meilleure route de T-A reste le /24 légitime « 65010 » appris de T-V, si bien que le /24 invalide n'est pas réannoncé en iBGP : il n'y a alors rien à marquer.`;
}

// ------------------------------------------------------------------ text
const A = (...xs) => xs.flatMap((x) => (typeof x === "function" ? x() : Array.isArray(x) ? x : [x]));

const titlePage = [
  new Paragraph({ alignment: AlignmentType.LEFT, spacing: { before: 0, after: 60 },
    children: [new TextRun({ text: "ARTICLE SCIENTIFIQUE — PROJET RÉSEAUX IP", font: L.HEAD, size: 17, color: L.SLATE, bold: true, characterSpacing: 20 })] }),
  new Paragraph({ alignment: AlignmentType.LEFT, spacing: { after: 120, line: 300 },
    border: { bottom: { style: BorderStyle.SINGLE, size: 8, color: L.NAVY, space: 6 } },
    children: [new TextRun({ text: "Validation d'origine RPKI face au détournement de préfixes BGP : rejet à l'entrée ou rejet en aval par signalisation iBGP, et limites face à la falsification de l'AS_PATH", font: L.HEAD, size: 34, bold: true, color: L.NAVY })] }),
  new Paragraph({ spacing: { after: 160 }, children: [new TextRun({ text: "Étude expérimentale sur un laboratoire multi-AS conteneurisé et instrumenté", font: L.HEAD, size: 24, italics: true, color: L.SLATE })] }),
  new Paragraph({ spacing: { after: 60 }, children: [new TextRun({ text: "Bchir Youssef, Elarem Firas, Bedoui Azer, Miladi Karim, Riahi Youssef, Ben Slama Hakim, El behi Ahmed, Harzallah Mohamed Amine", font: L.HEAD, size: 21, bold: true })] }),
  new Paragraph({ spacing: { after: 40 }, children: [new TextRun({ text: "Institut National des Sciences Appliquées et de Technologie (INSAT), Tunis — Réseaux et Télécommunications (RT3) — Groupe [à renseigner]", font: L.HEAD, size: 18, color: L.SLATE })] }),
  new Paragraph({ spacing: { after: 200 }, children: [new TextRun({ text: "Décembre 2026", font: L.HEAD, size: 18, color: L.SLATE })] }),
];

const abstractFr = "Le protocole BGP-4 ne permet pas de vérifier qu'un système autonome (AS) est autorisé à annoncer un préfixe. Nous étudions la validation d'origine des routes (ROV, *Route Origin Validation*) fondée sur l'infrastructure RPKI dans un laboratoire de quatre AS entièrement conteneurisé (Containerlab, FRRouting 10.2.1, Krill et Routinator 0.16.2), en comparant deux points de décision au sein d'un AS de transit à trois routeurs : le rejet à l'entrée eBGP (mode A) et le rejet en aval, où l'état de validation est transporté en iBGP par la communauté étendue *Origin Validation State* de la RFC 8097 (mode B). Un contrôleur Python impose des préconditions bloquantes, capture le trafic de contrôle et exporte des preuves horodatées. Sur la campagne finale (cinq exécutions concluantes par scénario), le détournement de sous-préfixe réussit 5 fois sur 5 sans validation et échoue 5 fois sur 5 dans chaque mode. Les captures distinguent les deux mécanismes : en mode A, aucune annonce du /25 n'atteint le lien iBGP capturé ; en mode B, elle y circule marquée « invalid » avant d'être rejetée. Les délais médians de détection sont proches (0,343 s et 0,326 s), mais le mode B est plus dispersé et impose une condition de correction supplémentaire, vérifiée par ablation : si un routeur du chemin de données ne filtre pas sur l'état reçu, le trafic du client est détourné alors que le client ne voit qu'une route légitime. Enfin, une matrice attaque × protection montre que ROV accepte comme Valid une annonce dont l'AS_PATH forgé se termine par l'AS légitime : cette limite relève de la sécurisation du chemin (BGPsec, ASPA), traitée ici en perspective.";
const abstractEn = "BGP-4 cannot verify that an autonomous system is authorised to originate a prefix. We study RPKI-based Route Origin Validation (ROV) in a fully containerised four-AS laboratory (Containerlab, FRRouting 10.2.1, Krill and Routinator 0.16.2) and compare two decision points inside a three-router transit AS: rejection at the eBGP ingress (mode A) and downstream rejection driven by the RFC 8097 Origin Validation State extended community carried over iBGP (mode B). A Python controller enforces blocking preconditions, captures control-plane traffic and exports time-stamped evidence. In the final campaign (five conclusive runs per scenario), the sub-prefix hijack succeeds 5/5 without validation and fails 5/5 in each mode. Packet captures separate the two mechanisms: in mode A no /25 announcement reaches the captured iBGP link, whereas in mode B it does, tagged invalid, before being rejected. Median detection delays are close (0.343 s and 0.326 s), but mode B is more dispersed and carries an extra correctness condition, confirmed by ablation: if a router on the data path does not filter on the received state, client traffic is hijacked although the client only sees a legitimate route. Finally, an attack × protection matrix shows that ROV marks as Valid an announcement whose forged AS_PATH ends with the legitimate origin; this limit calls for path security (BGPsec, ASPA), discussed as future work.";

function abstractBlock() {
  const lab = (t) => new TextRun({ text: t, bold: true, font: L.HEAD, color: L.NAVY, size: 19 });
  return [
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80, line: 252 }, children: [lab("Résumé — "), ...runs(abstractFr, { size: 19 })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 160 }, children: [lab("Mots-clés — "), ...runs("BGP, détournement de préfixe, RPKI, ROA, RTR, validation d'origine (ROV), Origin Validation State (RFC 8097), iBGP, falsification d'AS_PATH, FRRouting, Containerlab.", { size: 19, italics: true })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 80, line: 252 }, children: [lab("Abstract — "), ...runs(abstractEn, { size: 19 })] }),
    new Paragraph({ alignment: AlignmentType.JUSTIFIED, spacing: { after: 200 }, children: [lab("Keywords — "), ...runs("BGP, prefix hijacking, RPKI, Route Origin Validation, Origin Validation State, iBGP, AS_PATH forgery, FRRouting, Containerlab.", { size: 19, italics: true })] }),
  ];
}

const body = A(
  H1("1. Introduction"),
  P("L'Internet est formé de dizaines de milliers de systèmes autonomes (AS, *Autonomous Systems*) qui échangent leurs informations de joignabilité avec BGP-4 (*Border Gateway Protocol*) [1]. Une annonce BGP n'apporte aucune preuve que l'AS d'origine détient le préfixe annoncé, ni que le chemin d'AS (AS_PATH) qu'elle transporte a réellement été parcouru ; ces faiblesses sont analysées depuis longtemps [2], [3]. Un AS mal configuré ou malveillant peut ainsi annoncer le préfixe d'un tiers. Le cas le plus efficace est le détournement de sous-préfixe : une annonce plus spécifique l'emporte partout par la règle de la plus longue correspondance. L'incident YouTube de février 2008, où un opérateur a annoncé un /24 plus spécifique que les annonces de YouTube et attiré son trafic à l'échelle mondiale, en est l'illustration classique [4]."),
  P("L'infrastructure à clés publiques des ressources (RPKI, *Resource Public Key Infrastructure*) [5] permet au titulaire d'un bloc d'adresses de publier une autorisation signée (ROA, *Route Origin Authorization*) [6] qui désigne l'AS autorisé à l'annoncer et la longueur maximale admise. Des validateurs transforment ces objets en VRP (*Validated ROA Payloads*) que les routeurs reçoivent par le protocole RTR (*RPKI-to-Router*) [8] ; chaque route est alors classée Valid, Invalid ou NotFound par la validation d'origine (ROV) [7]. Les études de mesure documentent la croissance de ce déploiement et de son filtrage effectif [18], [22], [23], mais aussi ses limites en déploiement partiel [19], [20]."),
  P("Deux questions restent souvent implicites dans les travaux de laboratoire. La première est le **lieu** de la décision dans un AS de plusieurs routeurs : rejeter dès l'entrée eBGP, ou valider à l'entrée et filtrer plus loin à partir d'un état transporté en iBGP par la communauté étendue *Origin Validation State* (OVS) [9]. La seconde est l'**objet** exact de la vérification : ROV contrôle l'AS d'origine, c'est-à-dire le dernier AS de l'AS_PATH annoncé, et non l'authenticité du chemin. Cet article répond à la question suivante : *dans un AS de transit à plusieurs routeurs, que changent réellement, sur le plan de contrôle et sur le plan de données, le rejet à l'entrée et le rejet en aval, et quelles annonces ROV laisse-t-il passer lorsque l'AS_PATH est falsifié ?*"),
  H2("1.1 Contributions de l'article"),
  ...bullets([
    "une comparaison expérimentale du rejet à l'entrée (mode A) et du rejet en aval fondé sur l'OVS de la RFC 8097 (mode B), étayée à la fois par l'état des tables, par le chemin effectif du trafic et par les captures des liens iBGP ;",
    "la mise en évidence et la vérification par ablation d'une condition de correction propre au mode B : tous les routeurs susceptibles d'acheminer le trafic doivent filtrer sur l'état reçu, sous peine d'une divergence entre plan de contrôle et plan de données ;",
    "une matrice exécutée de quatre attaques × trois protections qui sépare l'AS_PATH annoncé, l'origine interprétée par ROV et l'authenticité du chemin, et qui montre le rôle de maxLength ;",
    "une méthodologie de mesure explicitée (préconditions bloquantes, exclusion des exécutions non concluantes, délais bornés par l'interrogation périodique) et des données publiées avec leur provenance ;",
    "un laboratoire reproductible (Containerlab, FRRouting, Krill, Routinator) et son outillage d'expérimentation, utilisables à des fins pédagogiques.",
  ]),
  P("La section 2 présente les fondements et les travaux connexes, la section 3 la problématique, les sections 4 à 7 l'architecture, l'implémentation, les mécanismes de protection et les attaques. La section 8 décrit la méthodologie, la section 9 les résultats, la section 10 leur portée ; les sections 11 et 12 concluent."),

  H1("2. Fondements et travaux connexes"),
  H2("2.1 BGP et familles de détournement"),
  P("On distingue le détournement du **préfixe exact**, où l'attaquant annonce le même préfixe que la victime et n'attire que les AS qui préfèrent son annonce selon la sélection BGP ; le détournement de **sous-préfixe**, qui gagne partout par la plus longue correspondance ; et le détournement à **origine forgée**, où l'attaquant ajoute l'AS de la victime à la fin de l'AS_PATH pour paraître légitime. Les fuites de routes (*route leaks*) forment une catégorie distincte : l'origine reste légitime, mais une route est réannoncée en violation des relations entre AS [15]."),
  H2("2.2 RPKI, ROA, VRP et RTR"),
  P("La RPKI rattache les ressources d'adressage à des certificats X.509 émis depuis des ancres de confiance [5]. Une ROA associe un ou plusieurs préfixes, chacun avec une longueur maximale (maxLength), à un AS d'origine autorisé [6]. Un validateur (*relying party*) récupère les objets publiés, vérifie la chaîne de certification, les manifestes et les listes de révocation, puis produit les VRP, triplets (préfixe, maxLength, ASN). RTR [8] synchronise ce jeu de VRP vers les routeurs, qui le conservent localement : aucune requête n'est émise vers le validateur lors de la réception d'un UPDATE. La RFC 9319 recommande d'éviter maxLength sauf cas particulier, car une valeur permissive rend valides des sous-préfixes non annoncés que l'attaquant peut usurper avec une origine forgée [11] ; la RFC 7115 décrit l'exploitation opérationnelle de la validation [12]."),
  H2("2.3 Validation d'origine"),
  P("Soit r une route de préfixe p, de longueur ℓ(r) et d'origine o(r), et C(r) l'ensemble des VRP dont le préfixe couvre p. La RFC 6811 [7] définit l'état de r par l'équation {eq:rov}. La validation produit un état ; c'est la politique locale qui décide de son effet (rejet, préférence, simple marquage)."),
  E.rov,
  P("L'origine o(r) est lue dans l'AS_PATH reçu ; elle n'est jamais vérifiée cryptographiquement. Toute la suite de l'article repose sur cette distinction entre l'**AS_PATH annoncé**, l'**origine interprétée** par ROV et l'**authenticité du chemin**, que seuls des mécanismes de sécurisation du chemin peuvent établir."),
  H2("2.4 Transport de l'état de validation en iBGP"),
  P("La RFC 8097 [9] définit une communauté étendue [25] non transitive (type 0x43, sous-type 0x00) dont la valeur code l'état : 0 pour Valid, 1 pour NotFound, 2 pour Invalid. Elle permet de valider sur un routeur et de filtrer sur un autre au sein d'un même AS. La RFC 10102 (BCP 250, novembre 2026) [10] interdit (« MUST NOT ») de signaler les états de validation dans des attributs BGP transportés en eBGP au-delà d'une frontière administrative ; elle admet que certaines mises en œuvre aient besoin d'une signalisation entre routeurs iBGP d'un même AS, à condition que l'opérateur retire ces attributs avant toute annonce eBGP. Le mode B étudié ici relève de ce cas."),
  H2("2.5 Sécurisation du chemin"),
  P("BGPsec [13] fait signer chaque saut de l'AS_PATH par l'AS qui le traverse ; sa protection suppose un déploiement de proche en proche, et son bénéfice en déploiement partiel a été discuté [20]. ASPA (*Autonomous System Provider Authorization*), en cours de normalisation [14], publie dans la RPKI les fournisseurs de chaque AS et vérifie la plausibilité de l'AS_PATH, avec pour objectif la détection des fuites de routes et une protection partielle contre l'origine forgée. La validation de fin de chemin (*path-end validation*) poursuit un objectif voisin [21]."),
  H2("2.6 Travaux connexes"),
  P("Butler *et al.* ont dressé un état de l'art des vulnérabilités de BGP et des solutions proposées [3]. Chung *et al.* ont mené l'étude longitudinale du déploiement de la RPKI et des origines invalides [18]. Reuter *et al.* ont proposé une méthodologie de mesure de l'adoption du filtrage ROV [22] et Testart *et al.* ont quantifié le bénéfice de l'enregistrement dans la RPKI au regard du filtrage effectif [23]. Gilad *et al.* ont montré qu'environ un tiers des ROA de l'époque ne protégeaient pas leur préfixe et que le bénéfice de ROV dépend de son adoption par les grands fournisseurs [19]. ARTEMIS adopte une approche complémentaire de détection et de réaction rapide [24]. Ces travaux portent sur l'Internet réel et ses mesures ; ils n'isolent pas le placement de la décision à l'intérieur d'un AS, ni la condition de correction qui en découle, que notre laboratoire contrôlé permet d'observer directement. Le {tab:mech} situe les mécanismes évoqués."),
  T.mech,

  H1("3. Problématique et objectifs"),
  P("Le problème traité est le suivant : un AS de transit qui déploie ROV doit choisir où appliquer la décision, et doit savoir ce que cette décision couvre. Nous formulons trois questions de recherche."),
  ...bullets([
    "**QR1.** Le rejet à l'entrée (mode A) et le rejet en aval par OVS (mode B) produisent-ils le même effet sur le plan de contrôle et sur le plan de données, et à quelles conditions ?",
    "**QR2.** Quels délais et quel coût peut-on mesurer dans ce laboratoire, et que mesurent réellement ces grandeurs ?",
    "**QR3.** Quelles annonces illégitimes ROV laisse-t-il passer lorsque l'AS_PATH est falsifié, et quel rôle joue maxLength ?",
  ], "bul"),
  P("Les hypothèses associées sont : **H1** — sans validation, le détournement de sous-préfixe capte le trafic du client ; **H2** — les deux modes l'empêchent, mais le mode B exige que chaque routeur du chemin de données filtre sur l'état reçu ; **H3** — une annonce de même longueur que la ROA dont l'AS_PATH forgé se termine par l'AS légitime est Valid et n'est pas bloquée par ROV. Le périmètre est volontairement restreint : IPv4, un seul hôte physique, deux ROA, aucune implémentation de BGPsec ni d'ASPA."),

  H1("4. Architecture"),
  P("Le laboratoire ({fig:arch}) comprend neuf conteneurs reliés par neuf liens point à point, décrits dans `topology/lab.clab.yml`. L'AS65020 joue le rôle de transit avec trois routeurs : T-V côté victime, T-A côté attaquant et T-C côté client. OSPF (zone 0) assure la joignabilité des loopbacks, sur lesquelles reposent les sessions iBGP en maillage complet (`update-source lo`, `next-hop-self`). Chaque AS périphérique est relié au transit par une session eBGP sur un lien /31 ({tab:nodes}). Les routeurs utilisent FRRouting [27] (image `quay.io/frrouting/frr:10.2.1`), les hôtes `alpine:3.20` ; la topologie est déployée par Containerlab [29]."),
  F.arch,
  T.nodes,
  P("La documentation interne du projet (`explication.md`) qualifie les ASN 65010–65040 de numéros de documentation ; ils appartiennent en réalité à la plage d'usage privé 64512–65534 [16], les ASN de documentation étant définis séparément [26]. Les préfixes 198.51.100.0/24, 203.0.113.0/24 et 192.0.2.0/24 sont bien des blocs de documentation [17]."),
  P("La chaîne RPKI ({fig:rpki}) est locale et isolée : Krill 0.16.2 [28] opère une autorité de certification « testbed » sous une ancre de confiance locale et publie les ROA par RRDP ; Routinator 0.16.2 les valide à partir d'un TAL local (option `no-rir-tals`, rafraîchissement toutes les 20 s) et sert les VRP en RTR sur 172.20.20.15:323. Les images sont épinglées par empreinte sha256 dans `rpki/rpki.sh`. Les routeurs du transit s'y connectent par `rpki cache tcp 172.20.20.15 323 preference 1`. Le {tab:roa} recoupe les ROA publiées avec les VRP observés dans la capture RTR."),
  F.rpki,
  T.roa,

  H1("5. Conception et implémentation"),
  H2("5.1 Configuration des routeurs"),
  P("Les configurations de base (`configs/*/frr.conf`) appliquent des filtres permanents : `SANE-IN` écarte les préfixes non routables, `EXPORT-OUT` limite les exports, `maximum-prefix 20` protège la session eBGP, et `soft-reconfiguration inbound` conserve les routes reçues avant politique, ce qui permet de lire l'état RPKI d'une route même rejetée. La bibliothèque de politiques ROV (`configs/T-*/secure.conf`) est chargée sur les trois routeurs du transit ; son cœur est reproduit ci-dessous."),
  ...code([
    "route-map ROV-IN deny 5          ! mode A : rejet des Invalid à l'entrée eBGP",
    " match rpki invalid",
    "route-map ROV-IN permit 10",
    " match rpki valid",
    " set local-preference 200",
    "route-map ROV-IN permit 20",
    " match rpki notfound",
    "route-map ROV-OVS permit 10..30  ! mode B : T-A accepte les trois états",
    "route-map OVS-IN deny 10         ! mode B : rejet sur l'état reçu en iBGP",
    " match rpki-extcommunity invalid",
    "route-map OVS-IN permit 20",
  ]),
  P("Les routes-maps sont définies une fois ; le contrôleur ne fait que les attacher aux bons voisins (`controller/policy.py`), ce qui permet de basculer tout le transit d'un mode à l'autre en un appel, puis de relire la politique effectivement attachée.", { before: 100 }),
  H2("5.2 Outillage d'expérimentation"),
  P("L'outillage ({fig:soft}) est écrit en Python (≈ 2 700 lignes). Le paquetage `controller` pilote le laboratoire par `docker exec … vtysh -c … json` ; `scenarios` orchestre les scénarios, les séries répétées et la classification ; `measurement` mesure les délais, sonde le plan de données (ping et compteurs ICMP `InEchos` de H-V et H-A, qui identifient le serveur effectivement atteint), capture le trafic par `tcpdump` sur quatre liens et échantillonne CPU et mémoire par `docker stats`. Les interfaces sont un script `lab.sh`, une interface en ligne de commande (`python -m controller`, sortie `--json`) et une interface web Streamlit. Le module `rov.py` contient une implémentation de référence de l'algorithme de la RFC 6811 couverte par 13 tests unitaires (`tests/test_rov.py`, tous réussis le 8 décembre 2026)."),
  F.soft,
  H2("5.3 Injection des attaques et instrumentation"),
  P("Une attaque est lancée sur A-R par une route statique vers `Null0` suivie d'une instruction `network` pour le préfixe visé ; la falsification d'origine ajoute une route-map sortante `SPOOF-OUT` (`set as-path prepend 65010`) vers T-A, si bien que T-A reçoit l'AS_PATH « 65030 65010 ». Chaque exécution enregistre quatre captures : session eBGP A-R–T-A (`attacker`), session iBGP T-A–T-C (`ibgp`), lien T-C–C-R (`client`) et session RTR de T-A (`rtr`). Le lien iBGP T-A–T-V n'est pas capturé, limite dont nous tenons compte dans l'interprétation."),

  H1("6. Mécanismes de protection"),
  H2("6.1 Mode A : rejet à l'entrée"),
  P("En mode A ({fig:modeA}), `ROV-IN` est attachée en entrée de la session eBGP de chaque routeur du transit. T-A classe le /25 de l'attaquant Invalid (l'origine AS65030 n'est pas autorisée et la longueur 25 dépasse maxLength 24) et le rejette avant toute installation : la route n'entre ni dans la RIB ni dans la FIB d'aucun routeur du transit et n'est annoncée à aucun pair. La route légitime, Valid, reçoit une préférence locale de 200."),
  F.modeA,
  H2("6.2 Mode B : rejet en aval par OVS"),
  P("En mode B ({fig:modeB}), T-A applique `ROV-OVS`, qui accepte les trois états, et annonce les routes à ses pairs iBGP avec la communauté OVS (`send-community extended rpki`). T-V et T-C appliquent `OVS-IN` sur leurs sessions iBGP et rejettent les routes marquées « invalid ». T-V conserve en outre `ROV-IN` sur sa propre session eBGP. Ce mode répond à un besoin réel : déplacer la décision vers d'autres routeurs que la bordure, par exemple pour conserver la route à des fins d'analyse. Il a cependant une conséquence structurelle : T-A, qui accepte la route, l'installe dans sa propre FIB. Tout trafic qui traverserait T-A vers 198.51.100.0/25 serait détourné ; dans notre topologie, le trafic du client ne passe pas par T-A tant que T-V et T-C filtrent. Le {tab:modes} résume les différences entre les deux modes."),
  F.modeB,
  T.modes,

  H1("7. Attaques et scénarios"),
  P("Le {tab:atk} décrit les quatre attaques implémentées. Les deux dernières falsifient l'AS_PATH : l'AS_PATH annoncé contient l'AS de l'attaquant suivi de AS65010, l'origine interprétée par ROV est donc AS65010, alors que le chemin n'a jamais été parcouru. Pour le /24, ROV ne dispose d'aucun critère pour distinguer cette annonce de la route légitime ; pour le /25, maxLength 24 suffit à la rendre Invalid."),
  T.atk,
  P("Les scénarios T0 à T4 ({tab:scen}) combinent un état de validation, un mode de filtrage et une action. La {fig:seq} illustre la séquence de l'attaque de sous-préfixe avec et sans protection. Enfin, la classification C1–C4 isole les conditions de l'algorithme : C1 est la route légitime lue à T-V (Valid), C2 l'annonce du /24 par AS65030 (origine non autorisée), C3 le /25 à origine forgée AS65010 (longueur non autorisée), C4 le préfixe 192.0.2.128/25 non couvert (NotFound)."),
  T.scen,
  F.seq,

  H1("8. Méthodologie"),
  H2("8.1 Protocole d'une exécution"),
  P("Chaque exécution suit le protocole de la {fig:meth}(a). Le contrôleur ramène d'abord le laboratoire à un état propre (aucune attaque, /24 légitime chez C-R), applique la politique puis la relit. Il vérifie ensuite des **préconditions bloquantes** : conteneurs actifs, sessions eBGP et iBGP établies, voisinages OSPF *Full*, écart d'horloge inférieur à 1,5 s, route légitime présente chez C-R et, si la RPKI est requise, sessions RTR connectées, VRP 198.51.100.0/24 AS65010 présent et route légitime Valid ; un ping préalable vérifie que le client atteint la victime. En mode B, il vérifie en plus que T-A émet bien l'OVS vers T-C. Tout échec rend l'exécution INCONCLUSIVE : elle n'est comptée ni comme un succès ni comme un échec et elle est exclue des statistiques."),
  F.meth,
  H2("8.2 Métriques"),
  P("Quatre délais sont définis à partir de l'instant t~update~ de l'annonce (ou du retrait en T4) : **détection** (le /25 reçu par T-A est Invalid), **filtrage** (le /25 est absent de la table de C-R), **mitigation** (la meilleure route de C-R vers 198.51.100.10 est le /24) et **convergence** (la table BGP de C-R reste inchangée pendant 3 s). Chaque délai est obtenu par interrogation périodique d'un prédicat π~m~, toutes les Δ = 0,4 s, chaque interrogation coûtant en outre un appel `vtysh` de durée δ~k~ (équation {eq:delay})."),
  E.delay,
  P("Si d~m~^*^ désigne le délai réel de l'événement, la valeur mesurée d~m~ en est donc une borne supérieure, qui le dépasse d'au plus Δ + δ~max~ (équation {eq:bound}). Deux propriétés de l'implémentation doivent être soulignées. D'une part, les quatre fonctions sont appelées **séquentiellement** après l'annonce, avec la même origine t~update~ ; on a donc par construction détection ≤ filtrage ≤ mitigation ≤ convergence, et les trois derniers délais incluent le temps des interrogations précédentes. D'autre part, en T2 et T3 le /25 n'atteint jamais C-R : le prédicat de filtrage est vrai dès sa première évaluation, et filtrage et mitigation mesurent alors surtout le coût du protocole de mesure, non un événement de routage. Enfin, la détection est évaluée en appliquant l'algorithme de référence aux VRP lus sur T-A ; l'état propre de FRR est contrôlé séparément par la classification C1–C4."),
  E.bound,
  H2("8.3 Séries, statistiques et jeux de données"),
  P("Une série exécute un tour de chauffe, exclu, puis n = 5 exécutions ; `aggregate()` calcule n, moyenne, médiane, écart-type d'échantillon (équation {eq:stats}), minimum et maximum sur les seules exécutions concluantes."),
  E.stats,
  P("Le dossier `results/` contient 58 exécutions. Seule la **campagne finale** du 4 décembre 2026 (16 h 48 – 17 h 00, révision `71133d7+cfg-2f55f734b9`, validation enregistrée) est utilisée pour les statistiques. Les exécutions exploratoires antérieures (sans révision de configuration ou produites par une version antérieure du contrôleur) et une série T2 de deux exécutions ne sont pas mélangées à la campagne ; elles ne sont citées que comme observations qualitatives. Trois expériences complémentaires ont été exécutées le 8 décembre 2026 pour cet article, sur une copie du dépôt dont le code, les configurations et les ROA sont identiques (comparaison fichier à fichier) : la classification C1–C4, la matrice attaque × protection (3 répétitions par cellule) et une ablation du mode B (3 répétitions par variante). Les préconditions du contrôleur y sont vérifiées avant chaque bloc et chaque exécution part d'un état propre ; une première tentative de matrice, réalisée alors que le transit n'avait aucune route BGP, a été écartée et n'est pas exploitée. Le {tab:evid} résume le niveau de preuve de chaque affirmation."),
  T.evid,

  H1("9. Résultats"),
  H2("9.1 Efficacité de la protection"),
  P("Les 25 exécutions concluantes de la campagne finale sont conformes au résultat attendu, et aucune n'a été déclarée INCONCLUSIVE ({tab:out}). Sans validation (T1), le client atteint le faux serveur H-A à chaque exécution, sans aucune perte, ce qui rend le détournement invisible pour l'utilisateur ; le /25 est visible sur les trois liens capturés. Avec le mode A (T2), le /25 n'apparaît que sur la session eBGP de l'attaquant : il n'atteint jamais le lien iBGP T-A–T-C ni le lien du client. Avec le mode B (T3), le /25 circule sur le lien iBGP dans les cinq exécutions, chaque fois porteur d'une communauté étendue de type 0x43 ; le contrôleur a lu « OVS:invalid » à T-C dans les cinq exécutions, et le décodage Wireshark d'une trame (exécution T3-20261204-165531) montre « BGP Origin Validation state: 0x0002 » (Invalid), sous-type 0x00. Le /25 n'atteint jamais le lien du client. T4 montre le retour au /24 légitime après le retrait. H1 est donc confirmée et la partie « les deux modes protègent le client » de H2 l'est aussi."),
  T.out,
  H2("9.2 Délais"),
  P("Le {tab:delays} et la {fig:delays} présentent les délais. En mode A, la détection médiane est de 0,343 s et la convergence médiane de 0,589 s. Le mode B présente des médianes comparables (0,326 s et 0,570 s) mais une dispersion bien plus forte : deux exécutions sur cinq ont une détection de 0,982 s et 1,608 s, ce qui porte la moyenne à 0,705 s et l'écart-type à 0,521 s. Avec n = 5 et des valeurs bornées par une période d'interrogation de 0,4 s, ces données ne permettent pas d'affirmer que le mode B est plus lent ; la cause des deux valeurs élevées n'est pas établie par les fichiers disponibles. Sans protection, le /25 est installé chez C-R et la table se stabilise en 0,889 s en moyenne (T1). Après retrait (T4), le client revient sur le /24 en 0,348 s en moyenne."),
  F.delays,
  T.delays,
  H2("9.3 Mode A et mode B : une condition de correction"),
  P("Les captures montrent que les deux modes diffèrent par le chemin que suit l'annonce dans l'AS. Une exécution exploratoire du 4 décembre (T3-20261204-141416), produite par une version antérieure du contrôleur, a été déclarée FAILED : T-C ne détenait que le /24 Valid et C-R ne voyait que la route légitime (65020 65010), mais T-V avait installé le /25 Invalid reçu en iBGP et les cinq pings du client ont atteint H-A. La politique attachée lors de cette exécution n'est pas enregistrée, si bien que la cause ne peut pas être établie à partir de ce fichier ; nous avons donc testé une hypothèse en retirant uniquement `OVS-IN` des sessions iBGP de T-V ({tab:abl})."),
  T.abl,
  P(ablationText()),
  H2("9.4 Classification C1–C4"),
  P("Le {tab:class} montre que l'état attribué par FRR coïncide avec l'algorithme de référence dans les quatre cas. C2 n'enfreint que la condition d'origine, C3 seulement la condition de longueur (l'origine forgée vaut AS65010) : chacune des deux conditions suffit à invalider une annonce. C4 rappelle que NotFound signifie « non couvert », non « légitime »."),
  T.class,
  H2("9.5 Matrice attaque × protection"),
  P(matrixText()),
  F.matrix,
  H2("9.6 Coût en ressources"),
  P("La {fig:res} présente la consommation moyenne des conteneurs. Les routeurs du transit occupent 30 à 35 Mio de mémoire, Routinator environ 2,6 Mio et Krill environ 63 Mio, sans variation notable entre scénarios. La charge CPU moyenne de T-A varie de 0,71 % (T4) à 1,54 % (T0) d'un cœur ; elle est la plus élevée dans le scénario sans attaque, ce qui montre qu'à cette résolution (3 à 5 échantillons espacés d'environ 4 s par exécution) le coût de la validation ne se distingue pas du bruit de mesure. Avec deux VRP, ce résultat ne dit rien du coût à l'échelle de la RPKI réelle."),
  F.res,

  H1("10. Discussion et portée des résultats"),
  H2("10.1 Ce que mesurent les délais"),
  P("Seuls la détection et la convergence de T1 correspondent à un événement de routage effectivement observé ; en T2 et T3, filtrage et mitigation mesurent un état qui était déjà acquis, augmenté du coût des interrogations précédentes. Tous les délais sont des bornes supérieures à 0,4 s près, obtenus sur un seul hôte, sans latence de propagation. Ils caractérisent la réactivité de ce laboratoire et de FRR, non celle de l'Internet. Une mesure plus fine exigerait des horodatages issus des captures plutôt que de l'interrogation des tables, et des appels indépendants pour chaque métrique."),
  H2("10.2 Choisir entre rejet à l'entrée et rejet en aval"),
  P("Le mode A est plus simple et plus sûr : une seule décision, prise là où l'annonce entre, sans état à transporter, et aucun routeur de l'AS n'installe la route Invalid. Le mode B déplace la décision et crée une dépendance : sa correction suppose que chaque routeur susceptible d'acheminer le trafic filtre sur l'OVS, et que le marquage soit fidèlement transmis. Notre ablation montre que l'oubli d'un seul routeur ne se voit pas chez le client — qui ne reçoit que la route légitime — mais se manifeste dans le plan de données. Le routeur de bordure lui-même conserve la route Invalid dans sa FIB. Enfin, la RFC 10102 encadre ce mode : la signalisation doit rester interne à l'AS et ne jamais être exportée en eBGP [10]. Dans notre topologie, aucune annonce du /25 n'atteint le lien du client en mode B ; l'absence de l'attribut OVS sur les sessions eBGP n'a toutefois pas été vérifiée pour d'autres préfixes."),
  H2("10.3 ROV face à la falsification de l'AS_PATH"),
  P("La matrice illustre précisément ce que vérifie ROV. Pour l'attaque `origin-spoof`, l'AS_PATH annoncé est « 65030 65010 », l'origine interprétée est AS65010, et le chemin n'est pas authentique ; ROV, qui ne lit que l'origine, attribue l'état Valid. Si le client n'atteint pas l'attaquant, c'est parce que la sélection BGP préfère ailleurs un AS_PATH plus court, non parce que ROV a bloqué l'annonce : la protection est circonstancielle et disparaîtrait avec une autre topologie ou une autre politique. Le /25 à origine forgée reste en revanche Invalid grâce à maxLength 24 : une ROA à longueur maximale minimale, conforme à la RFC 9319 [11], neutralise cette variante. La protection contre l'origine forgée de même longueur relève de la sécurisation du chemin : BGPsec rejetterait un chemin non signé par les AS traversés [13], et ASPA vise à détecter un AS_PATH incompatible avec les fournisseurs déclarés par AS65010 [14]. Ces mécanismes ne sont pas implémentés dans ce travail ; leur effet est seulement attendu."),
  H2("10.4 Menaces à la validité"),
  ...bullets([
    "**Validité interne** — granularité de 0,4 s, appels séquentiels, n = 5 par scénario et n = 3 pour les expériences complémentaires : suffisant pour établir un comportement fonctionnel reproductible, insuffisant pour comparer finement des distributions.",
    "**Validité de construit** — la détection repose sur l'algorithme de référence appliqué aux VRP du routeur ; la concordance avec l'état de FRR n'est établie que pour les quatre cas C1–C4.",
    "**Validité externe** — un seul hôte, deux ROA, une topologie fixe, aucune latence ni perte injectée, IPv4 uniquement.",
    "**Couverture des captures** — le lien iBGP T-A–T-V n'est pas capturé ; l'absence du /25 sur ce lien en mode A est inférée de la politique et des tables, non observée.",
    "**Provenance** — les expériences du 8 décembre ont été exécutées sur une copie du dépôt aux fichiers de code et de configuration identiques ; leur révision est enregistrée dans les fichiers de données.",
  ]),

  H1("11. Contributions et perspectives"),
  P("Ce travail apporte une comparaison exécutée, et non seulement décrite, de deux placements de la décision ROV ; la démonstration par ablation d'une condition de correction du mode B, invisible depuis le client ; une matrice exécutée qui sépare l'AS_PATH annoncé, l'origine interprétée et l'authenticité du chemin ; et une méthodologie dont les limites de mesure sont explicitées et les données publiées avec leur provenance. Les perspectives sont : (i) ajouter un AS multi-domicilié pour étudier les fuites de routes et une implémentation d'ASPA ; (ii) comparer avec BGPsec sur un sous-ensemble de routeurs compatibles ; (iii) mesurer les délais à partir des horodatages des captures ; (iv) injecter latence et pertes sur les liens et passer à un jeu de VRP réaliste ; (v) étendre l'étude à IPv6 et vérifier l'absence de l'attribut OVS sur toutes les sessions eBGP."),

  H1("12. Conclusion"),
  P("Dans un AS de transit à trois routeurs, la validation d'origine RPKI neutralise systématiquement le détournement de sous-préfixe, que le rejet soit appliqué à l'entrée eBGP ou en aval à partir de l'état transporté en iBGP. Les deux modes ne sont cependant pas équivalents : le rejet en aval laisse la route Invalid dans la FIB du routeur de bordure et n'est correct que si chaque routeur du chemin de données filtre sur l'état reçu, faute de quoi le trafic est détourné sans que le plan de contrôle du client ne le révèle. Les délais mesurés, inférieurs à la seconde en médiane, sont des bornes supérieures propres au laboratoire. Enfin, ROV ne vérifie que l'origine interprétée : une annonce dont l'AS_PATH forgé se termine par l'AS légitime est Valid, et seule la sécurisation du chemin pourra la rejeter."),
);

// ------------------------------------------------------------------ references (IEEE style)
const REFS = [
  "Y. Rekhter, T. Li et S. Hares, « A Border Gateway Protocol 4 (BGP-4) », RFC 4271, IETF, janv. 2006.",
  "S. Murphy, « BGP Security Vulnerabilities Analysis », RFC 4272, IETF, janv. 2006.",
  "K. Butler, T. R. Farley, P. McDaniel et J. Rexford, « A Survey of BGP Security Issues and Solutions », *Proc. IEEE*, vol. 98, no 1, p. 100–122, janv. 2010, doi: 10.1109/JPROC.2009.2034031.",
  "RIPE NCC, « YouTube Hijacking: A RIPE NCC RIS case study », févr. 2008. [En ligne]. Disponible : https://www.ripe.net/publications/news/youtube-hijacking-a-ripe-ncc-ris-case-study/",
  "M. Lepinski et S. Kent, « An Infrastructure to Support Secure Internet Routing », RFC 6480, IETF, févr. 2012.",
  "J. Snijders, B. Maddison, M. Lepinski, D. Kong et S. Kent, « A Profile for Route Origin Authorizations (ROAs) », RFC 9582, IETF, mai 2024.",
  "P. Mohapatra, J. Scudder, D. Ward, R. Bush et R. Austein, « BGP Prefix Origin Validation », RFC 6811, IETF, janv. 2013.",
  "R. Bush et R. Austein, « The Resource Public Key Infrastructure (RPKI) to Router Protocol, Version 1 », RFC 8210, IETF, sept. 2017.",
  "P. Mohapatra, K. Patel, J. Scudder, D. Ward et R. Bush, « BGP Prefix Origin Validation State Extended Community », RFC 8097, IETF, mars 2017.",
  "J. Snijders, T. Fiebig et M. Stucchi, « Guidance to Avoid Carrying Resource Public Key Infrastructure (RPKI) Validation States in BGP Path Attributes », RFC 10102, BCP 250, IETF, nov. 2026.",
  "Y. Gilad, S. Goldberg, K. Sriram, J. Snijders et B. Maddison, « The Use of maxLength in the Resource Public Key Infrastructure (RPKI) », RFC 9319, BCP 185, IETF, oct. 2022.",
  "R. Bush, « Origin Validation Operation Based on the Resource Public Key Infrastructure (RPKI) », RFC 7115, BCP 185, IETF, janv. 2014.",
  "M. Lepinski et K. Sriram, Éds., « BGPsec Protocol Specification », RFC 8205, IETF, sept. 2017.",
  "A. Azimov *et al.*, « BGP AS_PATH Verification Based on Autonomous System Provider Authorization (ASPA) Objects », Internet-Draft draft-ietf-sidrops-aspa-verification-31, IETF, nov. 2026, travail en cours.",
  "K. Sriram, D. Montgomery, D. McPherson, E. Osterweil et B. Dickson, « Problem Definition and Classification of BGP Route Leaks », RFC 7908, IETF, juin 2016.",
  "J. Mitchell, « Autonomous System (AS) Reservation for Private Use », RFC 6996, IETF, juill. 2013.",
  "J. Arkko, M. Cotton et L. Vegoda, « IPv4 Address Blocks Reserved for Documentation », RFC 5737, IETF, janv. 2010.",
  "T. Chung *et al.*, « RPKI is Coming of Age: A Longitudinal Study of RPKI Deployment and Invalid Route Origins », dans *Proc. ACM IMC*, Amsterdam, 2019, p. 406–419, doi: 10.1145/3355369.3355596.",
  "Y. Gilad, A. Cohen, A. Herzberg, M. Schapira et H. Shulman, « Are We There Yet? On RPKI's Deployment and Security », dans *Proc. NDSS*, San Diego, 2017.",
  "R. Lychev, S. Goldberg et M. Schapira, « BGP Security in Partial Deployment: Is the Juice Worth the Squeeze? », dans *Proc. ACM SIGCOMM*, 2013, p. 171–182, doi: 10.1145/2486001.2486010.",
  "A. Cohen, Y. Gilad, A. Herzberg et M. Schapira, « Jumpstarting BGP Security with Path-End Validation », dans *Proc. ACM SIGCOMM*, 2016, p. 342–355, doi: 10.1145/2934872.2934883.",
  "A. Reuter, R. Bush, I. Cunha, E. Katz-Bassett, T. C. Schmidt et M. Wählisch, « Towards a Rigorous Methodology for Measuring Adoption of RPKI Route Validation and Filtering », *ACM SIGCOMM Comput. Commun. Rev.*, vol. 48, no 1, p. 19–27, 2018, doi: 10.1145/3211852.3211856.",
  "C. Testart, P. Richter, A. King, A. Dainotti et D. Clark, « To Filter or Not to Filter: Measuring the Benefits of Registering in the RPKI Today », dans *Proc. PAM*, LNCS 12048, Springer, 2020, p. 71–87.",
  "P. Sermpezis *et al.*, « ARTEMIS: Neutralizing BGP Hijacking Within a Minute », *IEEE/ACM Trans. Netw.*, vol. 26, no 6, p. 2471–2486, déc. 2018.",
  "S. Sangli, D. Tappan et Y. Rekhter, « BGP Extended Communities Attribute », RFC 4360, IETF, févr. 2006.",
  "G. Huston, « Autonomous System (AS) Number Reservation for Documentation Use », RFC 5398, IETF, déc. 2008.",
  "FRRouting Project, *FRR User Manual* (sections BGP et RPKI), version 10.x. [En ligne]. Disponible : https://docs.frrouting.org/",
  "NLnet Labs, *Krill* — documentation, et *Routinator* — page du projet. [En ligne]. Disponible : https://krill.docs.nlnetlabs.nl/ ; https://nlnetlabs.nl/projects/rpki/routinator/",
  "Containerlab, documentation officielle. [En ligne]. Disponible : https://containerlab.dev/",
];

function refBlock() {
  return REFS.map((r, i) => new Paragraph({
    alignment: AlignmentType.LEFT, spacing: { after: 40, line: 240 },
    indent: { left: 520, hanging: 520 }, tabStops: [{ type: TabStopType.LEFT, position: 520 }],
    children: [new TextRun({ text: `[${i + 1}]\t`, size: 17 }), ...runs(r, { size: 17 })],
  }));
}

const appendix = A(
  H1("Annexe A — Reproduction"),
  P("Depuis la racine du dépôt, sous Linux ou WSL avec Docker et Containerlab :", { keepNext: true }),
  ...code([
    "./lab.sh deploy                        # topologie, adressage, BGP/OSPF",
    "./rpki/rpki.sh up                      # Krill + Routinator (VRP servis en RTR)",
    "./lab.sh secure                        # bibliothèque ROV, mode A par défaut",
    "python3 -m controller campaign -n 5    # T0..T4, warm-up + 5 runs chacun",
    "python3 -m controller --json classify  # C1-C4 lus dans FRR",
    "python3 tests/test_rov.py              # 13 tests de l'algorithme de référence",
  ]),
  P("Les scripts de la matrice et de l'ablation, les données produites et l'audit des captures sont fournis dans `livrables/article-scientifique-final/Donnees/` ; les figures sont régénérées par `Figures/sources/diagrams.py` et `charts.py`.", { before: 100 }),
  H1("Annexe B — Acronymes"),
  P("AS : *Autonomous System* ; ASPA : *AS Provider Authorization* ; BGP : *Border Gateway Protocol* (eBGP externe, iBGP interne) ; CA : autorité de certification ; FIB : *Forwarding Information Base* ; MRAI : *Minimum Route Advertisement Interval* ; OSPF : *Open Shortest Path First* ; OVS : *Origin Validation State* ; PCAP : format de capture de paquets ; RIB : *Routing Information Base* ; ROA : *Route Origin Authorization* ; ROV : *Route Origin Validation* ; RPKI : *Resource Public Key Infrastructure* ; RRDP : *RPKI Repository Delta Protocol* ; RTR : protocole *RPKI-to-Router* ; TAL : *Trust Anchor Locator* ; VRP : *Validated ROA Payload*.", { run: { size: 19 } }),
);

// ------------------------------------------------------------------ document assembly
const headerText = "Bchir et al. — Validation d'origine RPKI : rejet à l'entrée ou en aval, et limites face à la falsification de l'AS_PATH";
const doc = new Document({
  creator: "Bchir Youssef, Elarem Firas, Bedoui Azer, Miladi Karim, Riahi Youssef, Ben Slama Hakim, El behi Ahmed, Harzallah Mohamed Amine",
  title: "Validation d'origine RPKI face au détournement de préfixes BGP",
  description: "Article scientifique — projet BGP / RPKI / ROV, INSAT RT3",
  styles: {
    default: { document: { run: { font: L.BODY, size: 21 }, paragraph: { spacing: { line: 264 } } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: L.HEAD, size: 26, bold: true, color: L.NAVY },
        paragraph: { spacing: { before: 280, after: 120 }, keepNext: true, keepLines: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: L.HEAD, size: 22, bold: true, color: L.NAVY },
        paragraph: { spacing: { before: 180, after: 80 }, keepNext: true, keepLines: true, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: L.HEAD, size: 21, bold: true, italics: true, color: L.INK },
        paragraph: { spacing: { before: 120, after: 60 }, keepNext: true, keepLines: true, outlineLevel: 2 } },
    ],
  },
  numbering: { config: [{ reference: "bul", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
    style: { paragraph: { indent: { left: 400, hanging: 240 } } } }] }] },
  sections: [{
    properties: {
      page: { size: { width: 11906, height: 16838 }, margin: { top: 1247, bottom: 1134, left: 1134, right: 1134, header: 567, footer: 567 } },
      titlePage: true,
    },
    headers: {
      default: new Header({ children: [new Paragraph({ alignment: AlignmentType.RIGHT,
        border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: "B8C2CC", space: 4 } },
        children: [new TextRun({ text: headerText, font: L.HEAD, size: 15, color: L.SLATE })] })] }),
      first: new Header({ children: [new Paragraph({ children: [] })] }),
    },
    footers: {
      default: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ text: "INSAT · RT3 · Décembre 2026   —   ", font: L.HEAD, size: 15, color: L.SLATE }),
          new TextRun({ children: [PageNumber.CURRENT], font: L.HEAD, size: 15, color: L.SLATE }),
          new TextRun({ text: " / ", font: L.HEAD, size: 15, color: L.SLATE }),
          new TextRun({ children: [PageNumber.TOTAL_PAGES], font: L.HEAD, size: 15, color: L.SLATE })] })] }),
      first: new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER,
        children: [new TextRun({ children: [PageNumber.CURRENT], font: L.HEAD, size: 15, color: L.SLATE }),
          new TextRun({ text: " / ", font: L.HEAD, size: 15, color: L.SLATE }),
          new TextRun({ children: [PageNumber.TOTAL_PAGES], font: L.HEAD, size: 15, color: L.SLATE })] })] }),
    },
    children: [
      ...titlePage, ...abstractBlock(), ...body,
      H1("Références"), ...refBlock(),
      ...appendix,
    ],
  }],
});

const OUT = process.env.ARTICLE_OUT || path.join(FINAL, "Article_Scientifique_BGP_RPKI_ROV.docx");
Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("wrote", OUT,
  "figures", L.counters.fig, "tables", L.counters.tab, "equations", L.counters.eq); });
