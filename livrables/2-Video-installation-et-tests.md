# Vidéo 2 – Installation et tests du système (≤ 10 minutes)

Scénario de tournage, minute par minute : ce qu'il faut montrer à l'écran, les commandes à taper et le texte à dire. Durée cible : **9 min 30**.

## Avant de filmer

- Enregistreur d'écran : OBS Studio (gratuit) ou la Xbox Game Bar de Windows (`Win + Alt + R`). Résolution 1920×1080, micro activé.
- Agrandir la police du terminal Ubuntu (Ctrl + molette) pour que les commandes soient lisibles.
- Pour ne pas attendre à l'écran : **les images Docker doivent déjà être téléchargées** (faire un `./lab.sh deploy` puis `./lab.sh secure` une fois avant le tournage, puis `./lab.sh destroy`). Les temps d'attente restants peuvent être coupés au montage (indiquer « accéléré ×4 » à l'écran).
- Préparer deux fenêtres : le terminal Ubuntu (dans le dossier `Projet-BGP`) et le navigateur.

---

## Partie A – Les principales phases d'installation (0:00 → 3:30)

| Temps | À l'écran | À dire |
|---|---|---|
| 0:00 – 0:30 | Titre du projet, puis le schéma de la topologie (`explication.md` section 3 ou la page « Laboratoire » arrêtée). | « Notre système reproduit un petit Internet de quatre réseaux sur un seul PC : une victime, un opérateur de transit, un attaquant et un client. L'attaquant va voler le trafic de la victime ; nous allons le bloquer avec RPKI et la validation d'origine ROV. » |
| 0:30 – 1:00 | Terminal : `lsb_release -ds`, `docker --version`, `containerlab version`, `python3 --version`. | « Prérequis : Linux ou Windows avec WSL 2, Docker, Containerlab et Python. Le Readme détaille chaque installation ; voici les versions utilisées. » |
| 1:00 – 1:40 | Montrer rapidement les commandes d'installation du Readme (sections 3, étapes 2 et 3), sans les relancer : `sudo apt install -y docker.io jq curl openssl python3 python3-venv`, puis le script d'installation de Containerlab. | « Trois commandes suffisent : les outils et Docker par apt, Containerlab par son script officiel, puis l'ajout de l'utilisateur aux groupes docker et clab_admins. » |
| 1:40 – 2:10 | `cd Projet-BGP` puis `ls` ; ouvrir brièvement `topology/lab.clab.yml` et `rpki/roas.json`. | « Le dossier contient la topologie, la configuration de chaque routeur FRR, la ROA de la victime : 198.51.100.0/24, AS 65010, longueur maximale 24. » |
| 2:10 – 2:30 | `./lab.sh test` → `13/13 tests passed`. | « On vérifie d'abord l'algorithme de validation : treize tests unitaires, tous verts. » |
| 2:30 – 3:30 | `./lab.sh deploy` (accéléré au montage). Montrer la fin : tableau des meilleures routes et `RESULT: SAFE`. | « Le déploiement crée neuf conteneurs et leurs liens, configure BGP et OSPF, et attend la convergence. Au départ, le client atteint bien la vraie victime. » |

## Partie B – Les principales fonctionnalités (3:30 → 9:30)

### B1. L'attaque et la protection en ligne de commande (3:30 → 5:00)

| Temps | À l'écran | À dire |
|---|---|---|
| 3:30 – 4:00 | `./lab.sh attack` → `RESULT: HIJACKED`, les pings arrivent chez H-A. | « L'attaquant annonce un /25, plus précis que le /24 de la victime. BGP choisit toujours le plus précis : le trafic du client part chez l'attaquant. » |
| 4:00 – 4:40 | `./lab.sh secure` (accéléré). Montrer le VRP sur T-A et la ligne de la route de l'attaquant marquée `I` puis `REJECTED by T-A`. | « Krill signe la ROA, Routinator la valide et l'envoie aux routeurs par RTR. T-A classe l'annonce de l'attaquant Invalid et la rejette. » |
| 4:40 – 5:00 | `./lab.sh check` → `RESULT: SAFE`. | « L'attaque est toujours en cours, mais le client atteint de nouveau la victime. » |

### B2. L'interface graphique (5:00 → 7:30)

| Temps | À l'écran | À dire |
|---|---|---|
| 5:00 – 5:20 | `./gui/run.sh`, ouvrir http://localhost:8501. | « Tout est aussi pilotable depuis une interface web. » |
| 5:20 – 5:50 | Montrer les pastilles et le bandeau vert, la topologie animée. | « Le bandeau répond à une seule question : le trafic du client arrive-t-il chez la victime ou chez l'attaquant ? Les paquets animés suivent les vraies tables de routage. » |
| 5:50 – 6:20 | ① Protection → **Aucune** ; ② **Arrêter l'attaque** puis **Lancer** « Sous-préfixe /25 » → bandeau **rouge**. | « Sans protection : détourné. » |
| 6:20 – 6:50 | ① → **Mode A** → bandeau **vert**, ✖ sur T-A dans la topologie. Ouvrir « Détails techniques » : état Invalid, rejetée. | « Mode A : T-A rejette la route invalide dès l'entrée. » |
| 6:50 – 7:10 | ① → **Mode B** → toujours vert, ✖ sur T-C, T-A affiche « marque OVS ». | « Mode B : T-A transmet la route en la marquant Invalid, T-C la rejette avant le client. » |
| 7:10 – 7:30 | Arrêter l'attaque, lancer « /24 avec origine falsifiée », ouvrir les détails : **Valid, acceptée**. | « Limite de ROV : une origine falsifiée est jugée valide. Il faudrait BGPsec ou ASPA. » |

### B3. Les expériences et les preuves (7:30 → 9:30)

| Temps | À l'écran | À dire |
|---|---|---|
| 7:30 – 8:20 | Onglet **Expériences** → choisir **T3** → Lancer. Montrer les étapes qui défilent puis le verdict vert et les délais. Ouvrir « Preuves détaillées » : préconditions toutes ✅, `OVS:invalid` reçu par T-C. | « Chaque expérience suit le protocole du rapport : préconditions vérifiées — sinon l'essai est déclaré non concluant —, captures, attaque, mesures. Ici, T-C a bien reçu l'étiquette OVS Invalid. » |
| 8:20 – 8:45 | Onglet **Fichiers** : télécharger le PCAP `-ibgp`, l'ouvrir dans Wireshark, filtre `bgp`, montrer l'UPDATE et l'extended community. | « Toutes les preuves sont exportées : JSON, CSV et captures Wireshark. » |
| 8:45 – 9:05 | Onglet **Classification** → Lancer → 4 lignes ✅. | « Les tests C1 à C4 vérifient séparément l'AS d'origine et la longueur maximale, avec de vraies annonces. » |
| 9:05 – 9:30 | Onglet **Résultats** : moyennes par scénario et séries répétées. Puis `./lab.sh destroy`. | « Les campagnes répétées donnent moyenne, médiane et écart-type des délais. Une commande arrête tout. Merci. » |

---

## Conseils de montage

- Couper les attentes (déploiement, démarrage de RPKI) ou les accélérer ×4 avec un texte « accéléré ».
- Zoomer (recadrage) sur les lignes importantes : `RESULT: HIJACKED`, `RESULT: SAFE`, la ligne `I` de la route invalide, `OVS:invalid`.
- Sous-titrer les commandes tapées.
- Vérifier la durée finale : **moins de 10 minutes**.
