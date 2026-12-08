# Sources et vérification — Article scientifique BGP / RPKI / ROV

Ce document trace les sources de l'article `Article_Scientifique_BGP_RPKI_ROV`. Pour chaque affirmation, il indique le fichier qui la justifie, la provenance de chaque résultat et ce qui n'a pas pu être vérifié.

Vérification effectuée le 8 décembre 2026. Le dépôt d'origine `Projet-BGP` n'a pas été modifié. Seul le dossier `livrables/article-scientifique-final/` a été créé.

---

## 1. Règles appliquées

- Aucun résultat n'est inventé. Toutes les valeurs numériques de l'article sont lues dans `results/`, `captures/` ou `Donnees/` par les scripts du dossier. Les tableaux de résultats du DOCX sont générés depuis ces fichiers par `sources_docx/build_article.js`.
- Les exécutions INCONCLUSIVE ne comptent ni comme un succès ni comme un échec. Elles sont exclues des statistiques, comme le fait `run_series`.
- Les conditions expérimentales ne sont jamais mélangées. Seule la campagne finale du 04/12/2026 alimente les statistiques. Les exécutions exploratoires ne sont citées qu'à titre qualitatif. Les expériences du 08/12/2026 sont présentées séparément, avec leur date.
- Quatre niveaux de preuve sont distingués : *implémenté* (code), *configuré* (fichiers de configuration), *exécuté* (fichier de résultat) et *observé* (capture ou état de table). Ce qui n'est qu'*attendu* (BGPsec, ASPA) est signalé comme tel.

---

## 2. Références bibliographiques (style IEEE, numérotation de l'article)

Les métadonnées ont été vérifiées par recherche web le 08/12/2026, sur la page RFC Editor ou Datatracker, l'éditeur, DBLP ou Crossref. Aucun DOI n'a été inventé : un DOI absent signifie qu'il n'a pas été retrouvé dans les résultats de recherche.

| # | Référence | Identifiant / lien | Vérification |
|---|---|---|---|
| 1 | Rekhter, Li, Hares — BGP-4 | RFC 4271, janv. 2006 | RFC connue ; numéro, titre et date contrôlés |
| 2 | Murphy — BGP Security Vulnerabilities Analysis | RFC 4272, janv. 2006 | idem |
| 3 | Butler, Farley, McDaniel, Rexford — A Survey of BGP Security Issues and Solutions | Proc. IEEE 98(1):100–122, 2010, doi:10.1109/JPROC.2009.2034031 | IEEE Xplore 5357585 et notice BibTeX ✔ |
| 4 | RIPE NCC — YouTube Hijacking: A RIPE NCC RIS case study | https://www.ripe.net/publications/news/youtube-hijacking-a-ripe-ncc-ris-case-study/ | page RIPE et annonce sur les listes (28/02/2008) ✔ |
| 5 | Lepinski, Kent — An Infrastructure to Support Secure Internet Routing | RFC 6480, févr. 2012 | RFC connue |
| 6 | Snijders, Maddison, Lepinski, Kong, Kent — A Profile for ROAs | RFC 9582, mai 2024 (rend obsolète la RFC 6482) | rfc-editor.org/info/rfc9582 et Datatracker ✔ |
| 7 | Mohapatra *et al.* — BGP Prefix Origin Validation | RFC 6811, janv. 2013 | RFC connue |
| 8 | Bush, Austein — RPKI to Router Protocol, Version 1 | RFC 8210, sept. 2017 | rfc-editor ✔ ; version 1 confirmée dans `captures/03-rpki-rov.pcap` (`rpki-rtr.version = 1`) |
| 9 | Mohapatra, Patel, Scudder, Ward, Bush — BGP Prefix Origin Validation State Extended Community | RFC 8097, mars 2017 | citée en référence informative par la RFC 10102 ✔ |
| 10 | Snijders, Fiebig, Stucchi — Guidance to Avoid Carrying RPKI Validation States in BGP Path Attributes | RFC 10102, BCP 250, nov. 2026 | texte intégral lu sur rfc-editor.org ✔ (voir §2.1) |
| 11 | Gilad, Goldberg, Sriram, Snijders, Maddison — The Use of maxLength in the RPKI | RFC 9319, BCP 185, oct. 2022 | rfc-editor ✔ |
| 12 | Bush — Origin Validation Operation Based on the RPKI | RFC 7115, BCP 185, janv. 2014 | RFC connue ; la RFC 9319 indique qu'elle complète la RFC 7115 ✔ |
| 13 | Lepinski, Sriram (éds.) — BGPsec Protocol Specification | RFC 8205, sept. 2017 | RFC connue |
| 14 | Azimov *et al.* — BGP AS_PATH Verification Based on ASPA Objects | draft-ietf-sidrops-aspa-verification-31, nov. 2026 | ⚠ révision -31 (17/11/2026, en Last Call) lue sur la page du groupe SIDROPS ; métadonnées des miroirs incohérentes. À reconfirmer sur Datatracker avant diffusion. |
| 15 | Sriram *et al.* — Problem Definition and Classification of BGP Route Leaks | RFC 7908, juin 2016 | RFC connue |
| 16 | Mitchell — AS Reservation for Private Use | RFC 6996, juill. 2013 | RFC connue |
| 17 | Arkko, Cotton, Vegoda — IPv4 Address Blocks Reserved for Documentation | RFC 5737, janv. 2010 | RFC connue |
| 18 | Chung *et al.* — RPKI is Coming of Age | IMC 2019, p. 406–419, doi:10.1145/3355369.3355596 | plusieurs sources concordantes ✔ |
| 19 | Gilad, Cohen, Herzberg, Schapira, Shulman — Are We There Yet? On RPKI's Deployment and Security | NDSS 2017 | page du programme NDSS ✔ ; DOI non retrouvé, donc non cité |
| 20 | Lychev, Goldberg, Schapira — BGP Security in Partial Deployment | SIGCOMM 2013, p. 171–182, doi:10.1145/2486001.2486010 | Crossref et OpenAlex ✔ (une notice universitaire porte un DOI erroné, ignoré) |
| 21 | Cohen, Gilad, Herzberg, Schapira — Jumpstarting BGP Security with Path-End Validation | SIGCOMM 2016, p. 342–355, doi:10.1145/2934872.2934883 | Crossref et Unpaywall ✔ |
| 22 | Reuter *et al.* — Towards a Rigorous Methodology for Measuring Adoption of RPKI Route Validation and Filtering | ACM CCR 48(1):19–27, 2018, doi:10.1145/3211852.3211856 | dépôt HAW Hamburg et notice BibTeX ✔ |
| 23 | Testart, Richter, King, Dainotti, Clark — To Filter or Not to Filter | PAM 2020, LNCS 12048, p. 71–87 | DBLP et Researchr ✔ ; DOI non retrouvé, donc non cité |
| 24 | Sermpezis *et al.* — ARTEMIS: Neutralizing BGP Hijacking within a Minute | IEEE/ACM ToN 26(6):2471–2486, déc. 2018 | page CAIDA ✔ ; DOI du journal non retrouvé, donc non cité (prépublication : arXiv:1801.01085) |
| 25 | Sangli, Tappan, Rekhter — BGP Extended Communities Attribute | RFC 4360, févr. 2006 | RFC connue |
| 26 | Huston — AS Number Reservation for Documentation Use | RFC 5398, déc. 2008 | RFC connue |
| 27 | FRRouting — FRR User Manual | https://docs.frrouting.org/ | ⚠ domaine officiel ; la page RPKI précise n'a pas été récupérée (seul un miroir de `doc/user/rpki.rst` a été trouvé) |
| 28 | NLnet Labs — Krill (documentation), Routinator (page projet) | https://krill.docs.nlnetlabs.nl/ ; https://nlnetlabs.nl/projects/rpki/routinator/ | ✔ ; le site de documentation de Routinator n'a pas été confirmé, la page projet est donc citée |
| 29 | Containerlab — documentation | https://containerlab.dev/ | ✔ |

### 2.1 Points de la RFC 10102 utilisés dans l'article

Texte lu en entier sur rfc-editor.org :

- La seule exigence normative est : « Operators MUST NOT signal RPKI-derived validation states using BGP Path Attributes carried over EBGP sessions across administrative boundaries » (§6).
- Le §6 admet que certaines mises en œuvre aient besoin de « signal validation states between IBGP speakers within the same AS ». Dans ce cas, « the dependent operator MUST ensure that these attributes are removed before announcing » vers les voisins eBGP.
- La RFC 8097 n'est citée que dans l'introduction et en référence informative.
- Le document ne distingue pas les attributs transitifs des attributs non transitifs.

L'article en déduit seulement que le mode B (signalisation iBGP) relève du cas admis sous condition de retrait avant export eBGP. Il ne prétend pas que la RFC 10102 recommande le mode B.

---

## 3. Correspondance entre affirmations et fichiers

| Affirmation de l'article | Fichier(s) justificatif(s) |
|---|---|
| 9 conteneurs, 9 liens, interfaces | `topology/lab.clab.yml` |
| Adressage /31, loopbacks, AS, `next-hop-self`, `update-source lo` | `configs/*/frr.conf` |
| Hôtes H-V 198.51.100.10/24, H-A 198.51.100.10/25, H-C 203.0.113.10/24 | `lab.sh` (commande `deploy`) |
| `SANE-IN`, `EXPORT-OUT`, `maximum-prefix 20`, `soft-reconfiguration inbound` | `configs/*/frr.conf`, `configs/T-*/secure.conf` |
| Route-maps `ROV-IN`, `ROV-OVS`, `OVS-IN` ; `rpki cache tcp 172.20.20.15 323 preference 1` | `configs/T-*/secure.conf` |
| Attachement des modes A et B, `send-community extended rpki`, `OVS-IN` sur T-V et T-C | `controller/policy.py` (`set_rov_mode`) |
| Krill 0.16.2, Routinator 0.16.2, `no-rir-tals`, refresh 20 s, images épinglées sha256 | `rpki/rpki.sh` |
| ROA 198.51.100.0/24-24 AS65010 et 203.0.113.0/24-24 AS65040 | `rpki/roas.json` ; capture `captures/03-rpki-rov.pcap` |
| 4 attaques, `Null0` + `network`, `SPOOF-OUT` avec `set as-path prepend 65010` | `controller/attacks.py` |
| T0–T4, verdicts, INCONCLUSIVE, tour de chauffe exclu | `scenarios/scenarios.py` (`run_scenario`, `_verdict`, `run_series`) |
| Préconditions (sessions, OSPF, horloge ≤ 1,5 s, RTR, VRP, ping préalable) | `controller/preconditions.py` |
| Délais par polling de 0,4 s, appels séquentiels, stabilité de 3 s | `measurement/metrics.py` (`_poll`, `detection_delay`, `filtering_delay`, `mitigation_delay`, `convergence_time`) et ordre d'appel dans `scenarios/scenarios.py` |
| Détection évaluée par l'algorithme de référence sur les VRP de T-A | `measurement/metrics.py` (`detection_delay` appelle `validate`) |
| Serveur atteint identifié par les compteurs `InEchos` | `measurement/probe.py` |
| Quatre captures par exécution (liens attacker, ibgp, client, rtr) | `measurement/capture.py` |
| Algorithme RFC 6811 de référence et 13 tests | `controller/rov.py` ; `python tests/test_rov.py` → « 13/13 tests passed » (exécuté le 08/12/2026) |
| ≈ 2 700 lignes Python | `wc -l controller/*.py measurement/*.py scenarios/*.py gui/app.py` → 2 741 |
| 58 exécutions dans `results/` | comptage des fichiers `results/T*-2026*.json` |

---

## 4. Provenance des résultats

### 4.1 Campagne finale (statistiques de l'article)

- Révision : `71133d7+cfg-2f55f734b9` (champ `config_revision` de chaque exécution).
- Fenêtre : 04/12/2026, de 16 h 48 à 17 h 00.

| Série | Fichier | Exécutions retenues (warm-up exclu) |
|---|---|---|
| T0 | `results/series-T0-20261204-164807.json` | T0-20261204-164827, -164846, -164905, -164926, -164955 |
| T1 | `results/series-T1-20261204-165013.json` | T1-20261204-165034, -165057, -165123, -165143, -165206 |
| T2 | `results/series-T2-20261204-165230.json` | T2-20261204-165305, -165330, -165354, -165416, -165439 |
| T3 | `results/series-T3-20261204-165504.json` | T3-20261204-165531, -165556, -165619, -165702, -165748 |
| T4 | `results/series-T4-20261204-165814.json` | T4-20261204-165841, -165908, -165934, -170001, -170029 |

- Toutes les séries ont `n_conclusive = 5`, `n_passed = 5` et `n_inconclusive = 0`.
- Le Tableau 9 de l'article reproduit le champ `stats` de chaque série.
- La Fig. 8 lit les valeurs par exécution dans `results/<run>.json` (`metrics`).
- Les deux exécutions lentes de T3 sont T3-20261204-165619 (détection 0,982 s) et T3-20261204-165702 (1,608 s). Leur cause n'est pas établie.

**Audit des captures (Tableau 8).** Le script `Donnees/scripts/pcap_audit.py` applique tshark avec le filtre `bgp.type==2` aux fichiers `captures/<run>-{attacker,ibgp,client}.pcap` et `rpkirtr` aux fichiers `-rtr.pcap`. Les résultats sont dans `Donnees/audit_pcap_par_run.json` (toutes les exécutions) et `Donnees/audit_pcap_campagne.json` (campagne finale).

Exemple vérifié manuellement : `captures/T3-20261204-165531-ibgp.pcap`, trame 1. C'est un UPDATE 10.0.0.2 → 10.0.0.3, NLRI 198.51.100.0/25, avec l'attribut EXTENDED_COMMUNITIES « BGP Origin Validation state: 0x0000 0x0000 0x0002 [Non-Transitive Opaque] » (type 0x43, sous-type 0x00).

**Ressources (Fig. 10).** Les valeurs viennent de `metrics.resources` de chaque exécution, soit 3 à 5 échantillons `docker stats` par exécution. Les fichiers bruts sont `results/<run>-resources.csv`.

### 4.2 Données exploratoires (citées seulement qualitativement)

- **`results/T3-20261204-141416.json` (FAILED, « unexpected: reached=attacker »).** Ce fichier ne contient pas de révision de configuration. Il a été produit par une version antérieure du contrôleur, sans la précondition « T-A sends OVS to T-C ».
  - Routes enregistrées : à T-V, /25 Invalid (path 65030) ; à T-C, /24 Valid seul ; à C-R, /24 (65020 65010) ; ping du client vers H-A.
  - La politique attachée lors de cette exécution n'est pas enregistrée. La cause ne peut donc pas être établie à partir de ce fichier. L'ablation (§4.3–4.4) reproduit un mécanisme compatible avec les routes observées (/25 installé à T-V, C-R sain, client détourné), sans prouver qu'il s'agit de la cause de cette exécution.
- **`results/T3-20261204-151848.json` (INCONCLUSIVE).** La précondition « T-A sends OVS to T-C » a échoué. L'exécution est exclue.
- **`results/series-T2-20261204-152048.json` (n = 2).** Elle n'est pas mélangée à la série finale T2.

### 4.3 Expériences complémentaires du 08/12/2026 (exécutées pour cet article)

**Environnement.** Les trois expériences ont tourné sur la copie `~/bgp-shots/Projet-BGP` dans WSL Ubuntu, redéployée par `lab.sh destroy/deploy`, `rpki/rpki.sh up` et `lab.sh secure`.

Une comparaison `diff -rq` des dossiers `controller`, `scenarios`, `measurement`, `configs`, `topology`, `rpki` et `tests` avec le dépôt d'origine ne montre aucune différence de code, de configuration ou de ROA. Seuls diffèrent les fichiers d'état générés à l'exécution (`topology/clab-projet-bgp/*`, `rpki/state/*`).

| Expérience | Commande / script | Fichier de données | Répétitions |
|---|---|---|---|
| Classification C1–C4 | `python3 -m controller --json classify` (10 h 17) | `Donnees/classification_C1-C4_20261208.json` | 1 par cas |
| Matrice 4 attaques × 3 protections | `Donnees/scripts/matrix.py` | `Donnees/matrice_attaques_20261208.json` | 3 par cellule |
| Ablation du mode B (sans `OVS-IN` sur T-V) | `Donnees/scripts/ablation.py` | `Donnees/ablation_modeB_20261208.json` | 3 par variante |

- Chaque fichier enregistre ses horodatages de début et de fin et la révision calculée par `Controller.config_revision()`.
- La classification C1–C4 a été exécutée à 10 h 17, sur le laboratoire sain (AS_PATH réels lus dans FRR).
- `matrix.py` et `ablation.py` vérifient les préconditions du contrôleur (`preconditions.py` : laboratoire actif, sessions eBGP/iBGP établies, voisinages OSPF, RTR, VRP, route légitime) avant chaque bloc de protection ou variante, et s'interrompent si une cellule ne démarre pas d'un état propre. Toutes les préconditions sont **passées** (champ `preconditions` des JSON) et `clean_before` vaut vrai pour 36/36 cellules de la matrice et 6/6 exécutions de l'ablation.
- Ces expériences n'ont **pas** de captures pcap. Elles utilisent les primitives du contrôleur : retour à un état propre, annonce, attente de 5 s, lecture des tables et du ping.
- Leurs résultats sont des observations fonctionnelles. Ils ne fournissent pas de mesures de délai.

### 4.4 Résultats des expériences complémentaires

**Matrice** (10 h 46 – 10 h 55, révision `nogit+cfg-2f55f734b9`, n = 3 par cellule) :

| Protection | Attaque | État FRR à T-A | Acceptée par T-A | « OVS:invalid » à T-C | Client → attaquant |
|---|---|---|---|---|---|
| aucune (validation off) | subprefix | notfound | 3/3 | — | 3/3 |
| aucune | exact | notfound | 3/3 | — | 0/3 |
| aucune | subprefix-spoof | notfound | 3/3 | — | 3/3 |
| aucune | origin-spoof | notfound | 3/3 | — | 0/3 |
| mode A (ingress_reject) | subprefix | invalid | 0/3 | — | 0/3 |
| mode A | exact | invalid | 0/3 | — | 0/3 |
| mode A | subprefix-spoof | invalid | 0/3 | — | 0/3 |
| mode A | origin-spoof | **valid** | 3/3 | — | 0/3 |
| mode B (ovs_downstream) | subprefix | invalid | 3/3 | 3/3 | 0/3 |
| mode B | exact | invalid | 3/3 | 0/3 | 0/3 |
| mode B | subprefix-spoof | invalid | 3/3 | 3/3 | 0/3 |
| mode B | origin-spoof | **valid** | 3/3 | 0/3 | 0/3 |

- Mode B / `exact` : la meilleure route de T-A reste le /24 légitime `[65010]` appris de T-V (champ `best_T-A`), donc le /24 invalide n'est pas réannoncé en iBGP et aucune OVS n'atteint T-C.
- `origin-spoof` : Valid et acceptée dans les deux modes ; elle ne détourne pas le client uniquement parce qu'elle perd la sélection BGP (AS_PATH plus long ; en mode A, même préférence locale 200 que la route légitime).

**Ablation du mode B** (10 h 55 – 10 h 57, n = 3 par variante) :

| Variante | Client → attaquant | Meilleure route T-V | Meilleure route C-R | Chemin FIB |
|---|---|---|---|---|
| `ovs_complet` | 0/3 | — (/25 filtré) | 198.51.100.0/24 [65020 65010] | H-C→C-R→T-C→T-V→V-R→H-V |
| `sans_OVS-IN_sur_T-V` | 3/3 | 198.51.100.0/25 [65030] | 198.51.100.0/24 [65020 65010] | H-C→C-R→T-C→T-V→T-A→A-R→H-A |

**Tentative écartée.** Une première exécution de la matrice (10 h 19 – 10 h 43) est **invalide** : le transit n'avait aucune route BGP et `clean_before` était faux pour toutes les cellules. La cause n'a pas été établie ; la VM WSL a en outre redémarré à 10 h 43. Le fichier est conservé pour traçabilité dans `Donnees/rejete/matrice_tentative_invalide_20261208-1019.json` et n'est utilisé nulle part dans l'article. Le laboratoire a ensuite été redéployé (`Donnees/scripts/run_all.sh`) et les scripts ont reçu les vérifications de préconditions décrites ci-dessus avant la seconde exécution, seule retenue.

---

## 5. Données manquantes, limites et éléments non vérifiés

- **Affiliation.** INSAT Tunis et la filière RT3 sont confirmées par `Rapport_de_conception_BGP_RPKI_ROV.pdf` et `livrables/4-Rapport/Rapport-scientifique-BGP-RPKI-ROV.pdf`. Le **numéro de groupe** n'apparaît dans aucun document : il reste « [à renseigner] ». Aucun e-mail, ORCID ni contribution individuelle n'a été ajouté.
- **Lien iBGP T-A–T-V.** Il n'est pas capturé. L'absence du /25 sur ce lien en mode A découle de la politique et de l'état des tables, pas d'une observation PCAP.
- **Absence de l'attribut OVS sur les sessions eBGP.** Elle n'a été vérifiée que pour le /25, via la capture du lien client. Elle ne l'a pas été pour tous les préfixes.
- **Comportement par défaut de FRR 10 pour `send-community extended rpki`.** Il n'a pas été vérifié dans la documentation officielle. L'article dit seulement que le contrôleur configure explicitement cette option.
- **Cause des deux exécutions T3 lentes.** Elle n'est pas établie.
- **Coût de ROV à l'échelle de la RPKI réelle.** Il n'a pas été évalué : deux VRP seulement.
- **Délais.** Ce sont des bornes supérieures, avec une granularité de 0,4 s plus la latence de `vtysh`. Ils ne sont pas extrapolables à l'Internet.
- **Erreur dans la documentation interne.** `explication.md` qualifie les ASN 65010–65040 de numéros « de documentation ». Ce sont des ASN d'usage privé (RFC 6996). L'article le corrige et cite la RFC 5398 pour les ASN de documentation.
- **Rapport antérieur `livrables/4-Rapport/Rapport-scientifique-BGP-RPKI-ROV.pdf`.** Il présente un tableau C1–C4 et une matrice de 12 cases, sans aucun fichier de résultat correspondant dans `results/`. Ces résultats n'ont pas été repris tels quels : ils ont été **ré-exécutés** le 08/12/2026 et les données sont publiées dans `Donnees/`.
- **ASPA [14].** La révision et le statut du draft sont à reconfirmer avant diffusion.

---

## 6. Figures

Toutes les figures sont générées par du code. Pour chacune, les fichiers SVG et PDF (vectoriels) et PNG (300 dpi) sont dans `Figures/`.

| Fig. | Fichier | Généré par | Données |
|---|---|---|---|
| 1 | `fig01_architecture` | `diagrams.py` | `topology/lab.clab.yml`, `configs/*/frr.conf` |
| 2 | `fig02_chaine_rpki` | `diagrams.py` | `rpki/rpki.sh`, `rpki/roas.json`, capture RTR |
| 3 | `fig03_architecture_logicielle` | `diagrams.py` | arborescence du dépôt |
| 4 | `fig04_mode_A_ingress_reject` | `diagrams.py` | `secure.conf`, `policy.py`, audit PCAP T2 |
| 5 | `fig05_mode_B_ovs_downstream` | `diagrams.py` | `secure.conf`, `policy.py`, PCAP T3, `Donnees/ablation_modeB_20261208.json` |
| 6 | `fig06_sequence_attaque` | `diagrams.py` | `attacks.py`, séries T1 et T2 |
| 7 | `fig07_methodologie` | `diagrams.py` | `scenarios.py`, `metrics.py` (échelle schématique) |
| 8 | `fig08_delais_par_run` | `charts.py` | `results/series-T*.json`, `results/<run>.json` |
| 9 | `fig09_matrice_attaques` | `charts.py` | `Donnees/matrice_attaques_20261208.json` |
| 10 | `fig10_ressources` | `charts.py` | `results/<run>.json` (`metrics.resources`) |

---

## 7. Contrôle qualité final

Sortie de `python -X utf8 sources_docx/qa.py Article_Scientifique_BGP_RPKI_ROV.docx Article_Scientifique_BGP_RPKI_ROV.pdf` (8 décembre 2026, version finale) :

```
pages PDF : 18 (limite 25) -> OK
images dans le DOCX : 10
paragraphes DOCX absents du PDF : 0
références listées : 29 ; citées dans le texte : 29 ; jamais citées : [] ; citées hors liste : []
légendes figures : [1, 2, 3, 4, 5, 6, 7, 8, 9, 10] ; tableaux : [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]
figures non référencées hors légende : []
tableaux non référencés hors légende : []
auteurs (ordre) : OK
```

Contrôles complémentaires :

- **Rendu visuel.** Les 18 pages du PDF (conversion LibreOffice) ont été rendues et relues : pas de débordement, d'équation tronquée ni de chevauchement dans les figures. Les figures 5, 8 et 9 ont été corrigées en conséquence.
- **Cohérence DOCX/PDF.** Tous les paragraphes du DOCX se retrouvent dans le PDF.
- **Données.** Les phrases chiffrées des §9.3 à 9.5 (`ablationText()`, `matrixText()`) et les tableaux 8 à 11 sont générés directement à partir des fichiers JSON, sans recopie manuelle.
- **Formulations causales.** L'article ne présente pas l'ablation comme la cause démontrée de l'exécution `T3-20261204-141416`, seulement comme un mécanisme compatible.
- **Fichiers d'origine.** Aucun fichier du projet d'origine n'a été modifié ; les expériences du 08/12/2026 ont été exécutées sur une copie.
- **Points restant à compléter par les auteurs.** Numéro de groupe (« Groupe [à renseigner] » en page de titre) ; références marquées ⚠ en §1, à revérifier avant soumission externe.
