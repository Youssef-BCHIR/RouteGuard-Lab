# Script oral — Installation & tests (≤ 10 min, démo live incluse)

Support : `Presentation-Installation-Tests-RPKI-ROV.pptx` (14 diapositives ; le texte est aussi dans les notes).

**Durée cible : 9 min 30 s** = diapositives 6 min 15 s + démo live 3 min 15 s · marge : 30 s avant la limite des 10 min.
Débit des diapositives : 628 mots en 375 s (≈ 100 mots/min) : volontairement plus lent que le pitch, pour laisser lire les commandes à l'écran.

| # | Diapositive | Intervalle | Durée | Mots |
|---|---|---|---|---|
| 1 | Introduction et plan | 0:00 – 0:20 | 20 s | 33 |
| 2 | Partie A — Topologie | 0:20 – 0:55 | 35 s | 67 |
| 3 | Partie A — Rôles et adressage | 0:55 – 1:20 | 25 s | 40 |
| 4 | Partie B — BGP | 1:20 – 1:55 | 35 s | 68 |
| 5 | Partie C — Chaîne RPKI | 1:55 – 2:30 | 35 s | 67 |
| 6 | Partie C — Modes ROV et états | 2:30 – 3:00 | 30 s | 51 |
| 7 | Partie D — Attaques | 3:00 – 3:30 | 30 s | 53 |
| 8 | Partie E — Captures Wireshark | 3:30 – 4:00 | 30 s | 49 |
| 9 | Dépendances et installation | 4:00 – 4:25 | 25 s | 40 |
| 10 | CLI — lab.sh | 4:25 – 4:55 | 30 s | 45 |
| 11 | CLI — rpki.sh et contrôleur Python | 4:55 – 5:20 | 25 s | 38 |
| 12 | Scénarios, mesures, tests, GUI | 5:20 – 5:45 | 25 s | 39 |
| 13 | Transition — Démonstration live | 5:45 – 5:55 | 10 s | 10 |
| — | **Démo live** (voir guide) | 5:55 – 9:10 | 195 s | — |
| 14 | Conclusion | 9:10 – 9:30 | 20 s | 28 |
| | **Total** | | **570 s** | **628** |

---

## Diapositive 1 — Introduction et plan · 0:00 – 0:20 (20 s)

> Bonjour. Dans cette vidéo, nous présentons notre laboratoire BGP, RPKI et ROV : d'abord ce que nous avons réalisé, en cinq parties, puis l'installation, toutes les commandes disponibles, et enfin une démonstration en direct.

## Diapositive 2 — Partie A — Topologie · 0:20 – 0:55 (35 s)

> Partie A, la topologie, décrite dans topology/lab.clab.yml. Quatre systèmes autonomes. La victime, AS 65010, avec le routeur V-R et le serveur H-V. Le transit, AS 65020, avec trois routeurs : T-V face à la victime, T-A face à l'attaquant, T-C face au client. L'attaquant, AS 65030, avec A-R et le faux serveur H-A. Et le client, AS 65040, avec C-R et H-C. Les routeurs tournent sous FRRouting 10.2.1.

## Diapositive 3 — Partie A — Rôles et adressage · 0:55 – 1:20 (25 s)

> L'adressage vient des fichiers configs. Les liens inter-routeurs sont en /31 dans 192.0.2.0/24, les boucles locales du transit sont 10.0.0.1 à 10.0.0.3. Point clé : H-V et H-A portent la même adresse, 198.51.100.10. Seul le routage décide qui répond au client.

## Diapositive 4 — Partie B — BGP · 1:20 – 1:55 (35 s)

> Partie B, BGP. Trois sessions eBGP relient chaque AS externe à son routeur de transit. À l'intérieur, OSPF et un maillage iBGP complet entre les boucles locales. V-R annonce 198.51.100.0/24, C-R annonce 203.0.113.0/24. Des filtres sont toujours actifs : SANE-IN rejette bogons et espaces privés, EXPORT-OUT limite ce que chaque voisin reçoit. À l'état nominal, chaque routeur atteint la victime par l'AS 65010, et la commande check affiche SAFE.

## Diapositive 5 — Partie C — Chaîne RPKI · 1:55 – 2:30 (35 s)

> Partie C, la chaîne RPKI. Le fichier rpki/roas.json contient deux ROA : 198.51.100.0/24 pour l'AS 65010 et 203.0.113.0/24 pour l'AS 65040, longueur maximale 24. Krill, notre autorité locale, les signe et publie son ancre de confiance, le TAL. Routinator ne fait confiance qu'à ce TAL, valide les ROA et sert les VRP en RTR, sur le port 323. Les trois routeurs de transit s'y connectent grâce à secure.conf.

## Diapositive 6 — Partie C — Modes ROV et états · 2:30 – 3:00 (30 s)

> Chaque annonce reçoit un état : Valid, Invalid ou NotFound. Trois politiques existent. Disabled : aucun filtrage. Mode A : T-A rejette l'Invalid dès l'entrée avec la route-map ROV-IN. Mode B : T-A marque la route avec la communauté OVS, et T-C la rejette en aval. Les tests C1 à C4 vérifient chaque condition séparément.

## Diapositive 7 — Partie D — Attaques · 3:00 – 3:30 (30 s)

> Partie D, les attaques, dans controller/attacks.py. A-R crée une route vers Null0 puis l'annonce en BGP. Quatre variantes : sous-préfixe /25, préfixe exact, et deux usurpations d'origine. Sans ROV, le /25 plus précis détourne le client. Avec ROV, il est Invalid et rejeté. Seule l'usurpation du /24 reste Valid : c'est la limite de ROV.

## Diapositive 8 — Partie E — Captures Wireshark · 3:30 – 4:00 (30 s)

> Partie E, les captures. 01-normal montre l'UPDATE légitime du /24. bgp-attack montre l'UPDATE du /25 envoyé par A-R, avec l'AS_PATH 65030. 03-rpki-rov montre le dialogue RTR entre T-C et Routinator, avec le VRP de la victime. 04-rpki-attack, pendant l'attaque protégée : seulement la synchronisation RTR, aucun UPDATE du /25 propagé.

## Diapositive 9 — Dépendances et installation · 4:00 – 4:25 (25 s)

> Pour l'installation : Linux ou WSL 2, Docker, Containerlab, jq, Python 3, openssl et curl. Wireshark sert à lire les captures. Les images FRR, Alpine, Krill et Routinator se téléchargent seules. Ensuite, trois commandes : test, deploy, secure, puis gui/run.sh pour l'interface.

## Diapositive 10 — CLI — lab.sh · 4:25 – 4:55 (30 s)

> lab.sh est le point d'entrée unique. Il gère le cycle de vie : deploy, state, destroy. L'attaque : attack, avec un type optionnel, attacks et clear. La protection : secure, unsecure et rov-mode. La vérification : check, route, probe et preconditions. Et les expériences : scenario, repeat, campaign et classify.

## Diapositive 11 — CLI — rpki.sh et contrôleur Python · 4:55 – 5:20 (25 s)

> rpki.sh pilote la RPKI : up démarre Krill et Routinator et publie les ROA, status affiche les VRP servis, down supprime les conteneurs. lab.sh appelle le contrôleur Python, utilisable directement avec python3 -m controller, et l'option --json pour l'interface.

## Diapositive 12 — Scénarios, mesures, tests, GUI · 5:20 – 5:45 (25 s)

> Les scénarios T0 à T4 vérifient d'abord leurs préconditions, puis mesurent détection, filtrage, mitigation et convergence, avec captures et CPU. Tout est exporté dans results et captures. Les treize tests unitaires passent. L'interface reprend tout cela en quatre onglets.

## Diapositive 13 — Transition — Démonstration live · 5:45 – 5:55 (10 s)

> Passons maintenant à la démonstration en direct, en cinq étapes.

---

## 🎬 Guide minuté de la démonstration live · 5:55 – 9:10 (3 min 15 s)

### À préparer AVANT d'enregistrer (hors chrono)

Dans le dossier `Projet-BGP` (terminal WSL/Linux, police agrandie) :

```bash
./lab.sh deploy      # 2-3 min : topologie + convergence, se termine par RESULT: SAFE
./lab.sh secure      # 1er démarrage de Krill + Routinator (1-2 min) : images et CA prêtes
./lab.sh unsecure    # on repart SANS protection (RTR fermé, aucun filtrage)
./lab.sh clear       # aucune attaque en cours
```

Dans un **second terminal** : `./gui/run.sh`, puis ouvrir http://localhost:8501 dans le navigateur (onglet « 🎮 Laboratoire »).
Les conteneurs Krill/Routinator restent démarrés : à l'étape 3, `./lab.sh secure` ne fait que recharger `secure.conf` (quelques secondes).

### Déroulé

| Temps | Étape | Commande | Ce qu'on montre à l'écran | À dire |
|---|---|---|---|---|
| 5:55 – 6:15 (20 s) | 1. Vérification de l'état initial | `./lab.sh check` | Tableau des meilleures routes (chemin 65010) puis « RESULT: SAFE ». | « Le laboratoire est déployé, sans protection. Toutes les routes mènent à l'AS 65010 : le client atteint la vraie victime. » |
| 6:15 – 6:45 (30 s) | 2. Attaque sans ROV | `./lab.sh attack` | « <-- to the ATTACKER » sur T-V, T-A, T-C, C-R ; pings reçus par H-A ; « RESULT: HIJACKED ». | « A-R annonce le /25. Le préfixe est plus précis : tous les routeurs le suivent, et les pings du client arrivent chez l'attaquant. » |
| 6:45 – 7:30 (45 s) | 3. Activation de RPKI + ROV (mode A) | `./lab.sh secure` | VRP 198.51.100.0/24 24 65010 sur T-A ; ligne de la route /25 marquée « I » ; « -> REJECTED by T-A ». | « Krill et Routinator sont déjà démarrés, secure charge secure.conf sur les trois routeurs de transit. T-A reçoit le VRP, classe le /25 Invalid et le rejette. » |
| 7:30 – 7:55 (25 s) | 4. Même attaque, désormais bloquée | `./lab.sh check` | Plus de flèche vers l'attaquant ; pings reçus par H-V ; « RESULT: SAFE ». | « L'attaque est toujours active sur A-R, mais le client reste sur la victime. » |
| 7:55 – 9:00 (65 s) | 5. Interface graphique | `# déjà lancée dans un 2e terminal : ./gui/run.sh`<br>`# navigateur : http://localhost:8501` | Bandeau vert + ✖ sur T-A → ① « Mode B » : ✖ sur T-C → ① « Aucune » : bandeau rouge → ① « Mode A » : vert → ouvrir « 🔎 Détails techniques » (Invalid, rejetée) → coup d'œil à l'onglet « 📊 Résultats ». | « Même scénario dans l'interface. En mode B, la route est marquée puis rejetée sur T-C. Sans protection, le bandeau devient rouge ; en mode A il redevient vert. Les détails affichent l'état RPKI, et l'onglet Résultats nos séries mesurées. » |
| 9:00 – 9:10 (10 s) | 6. Nettoyage | `./lab.sh clear` | « attack stopped: A-R no longer announces 198.51.100.0/25 ». | « On arrête l'attaque, et on revient aux diapositives. » |

### Garde-fous pour tenir les 10 minutes
- **Si une commande est lente** (`./lab.sh attack` attend 10 s, `check` ~10 s) : parler pendant l'attente avec le texte prévu, ne pas relancer.
- **Si l'étape 3 dépasse 7:45** : sauter le changement de mode B dans l'interface (étape 5) et montrer seulement « Aucune » → rouge, « Mode A » → vert.
- **Si le résultat n'est pas celui attendu** (ex. `NO TRAFFIC`) : relancer `./lab.sh check` une seule fois, puis poursuivre ; ne jamais redéployer pendant l'enregistrement.
- Point de contrôle : à **9:10 au plus tard**, revenir à la diapositive 14 (conclusion, 20 s) → fin à **9:30**.

## Diapositive 14 — Conclusion · 9:10 – 9:30 (20 s)

> En résumé : une vraie chaîne RPKI, deux modes de filtrage, des attaques bloquées en moins d'une seconde, et des preuves exportées à chaque essai. Merci de votre attention.
