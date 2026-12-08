# Article scientifique — BGP / RPKI / ROV

Ce dossier contient l'article et tout ce qui permet de le vérifier ou de le régénérer. Aucun fichier du projet d'origine n'a été modifié.

| Élément | Contenu |
|---|---|
| `Article_Scientifique_BGP_RPKI_ROV.docx` | Article éditable : texte, tableaux, équations (OMML) et figures |
| `Article_Scientifique_BGP_RPKI_ROV.pdf` | Export PDF du même DOCX (LibreOffice) |
| `Sources_et_Verification.md` | Références vérifiées, correspondance affirmations → fichiers, provenance des résultats, éléments manquants |
| `Figures/` | Figures en SVG, PDF (vectoriel) et PNG 300 dpi |
| `Figures/sources/` | `diagrams.py` (Fig. 1–7), `charts.py` (Fig. 8–10), `style.py` |
| `Donnees/` | Données des expériences complémentaires du 08/12/2026, audit des captures et scripts associés |
| `Donnees/rejete/` | Première tentative de matrice, invalide (transit sans routes BGP) ; conservée pour traçabilité, non utilisée |
| `sources_docx/` | Générateur du DOCX (`build_article.js`, `lib.js`, docx-js) |

## Régénérer

```bash
# figures (Python 3 + matplotlib), depuis Figures/sources/
python diagrams.py && python charts.py

# DOCX (Node.js + paquet npm "docx"), depuis sources_docx/
node build_article.js

# PDF
soffice --headless --convert-to pdf --outdir .. ../Article_Scientifique_BGP_RPKI_ROV.docx
```

## Figures

Le numéro de chaque fichier est celui de la figure dans l'article :

| Fig. | Fichier | Contenu |
|---|---|---|
| 1 | `fig01_architecture` | Topologie, AS, adressage et chaîne RPKI |
| 2 | `fig02_chaine_rpki` | Chaîne de validation : Krill → RRDP → Routinator → RTR → FRR |
| 3 | `fig03_architecture_logicielle` | Outillage d'expérimentation |
| 4 | `fig04_mode_A_ingress_reject` | Mode A : rejet à l'entrée eBGP |
| 5 | `fig05_mode_B_ovs_downstream` | Mode B : rejet en aval sur la communauté OVS (RFC 8097) |
| 6 | `fig06_sequence_attaque` | Séquence de l'attaque, sans protection (T1) et en mode A (T2) |
| 7 | `fig07_methodologie` | Protocole d'une exécution et définition des délais |
| 8 | `fig08_delais_par_run` | Délais par exécution (`results/series-*.json`) |
| 9 | `fig09_matrice_attaques` | Matrice attaque × protection (`Donnees/matrice_attaques_20261208.json`) |
| 10 | `fig10_ressources` | CPU et mémoire par conteneur (`results/<run>.json`) |

## À compléter avant diffusion

- Le numéro de groupe : « Groupe [à renseigner] » sur la page de titre.
