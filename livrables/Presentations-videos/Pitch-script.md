# Script oral — Pitch RPKI / ROV (≤ 3 min)

Support : `Pitch-RPKI-ROV.pptx` (6 diapositives ; le texte ci-dessous est aussi dans les notes de chaque diapositive).

**Durée cible : 2 min 50 s** · 368 mots (≈ 130 mots/min) · marge de sécurité : 10 s avant la limite des 3 min.

| # | Diapositive | Intervalle | Durée | Mots |
|---|---|---|---|---|
| 1 | Titre et accroche | 0:00 – 0:20 | 20 s | 47 |
| 2 | Le problème | 0:20 – 0:50 | 30 s | 69 |
| 3 | Notre solution | 0:50 – 1:25 | 35 s | 70 |
| 4 | Interface graphique (1/2) | 1:25 – 1:55 | 30 s | 64 |
| 5 | Interface graphique (2/2) | 1:55 – 2:20 | 25 s | 50 |
| 6 | Résultats et conclusion | 2:20 – 2:50 | 30 s | 68 |
| | **Total** | | **170 s** | **368** |

---

## Diapositive 1 — Titre et accroche · 0:00 – 0:20 (20 s)

*À l'écran : Slide titre. Visage en incrustation si possible.*

> Et si quelqu'un pouvait voler votre trafic Internet avec une seule annonce ? C'est possible : BGP, le protocole qui relie les réseaux d'Internet, ne vérifie pas qui a le droit d'annoncer quoi. Notre projet reproduit cette attaque dans un vrai laboratoire, et la bloque avec RPKI et ROV.

## Diapositive 2 — Le problème · 0:20 – 0:50 (30 s)

*À l'écran : Pointer le /25 rouge, puis les trois cartes de droite.*

> Le problème est simple. La victime, l'AS 65010, annonce le préfixe 198.51.100.0/24. L'attaquant, l'AS 65030, annonce un morceau plus précis : le /25. Les routeurs préfèrent toujours le plus précis : le trafic du client part chez l'attaquant, sans aucune perte visible. C'est ce type d'annonce qui a rendu YouTube injoignable en 2008. Et tester une défense est difficile : configurations manuelles, essais peu reproductibles, résultats enfouis dans les tables de routage.

## Diapositive 3 — Notre solution · 0:50 – 1:25 (35 s)

*À l'écran : Suivre les 5 blocs de gauche à droite, puis la ligne « Ce qui nous distingue ».*

> Notre solution : un laboratoire complet sur un seul PC. Containerlab lance quatre systèmes autonomes avec de vrais routeurs FRRouting. Krill, notre autorité RPKI locale, signe l'autorisation de la victime ; Routinator la valide et l'envoie aux routeurs de transit par le protocole RTR. Un contrôleur Python pilote les attaques, les politiques et les scénarios, et mesure tout : délais, captures Wireshark, processeur et mémoire. De vrais logiciels, une commande, des résultats reproductibles.

## Diapositive 4 — Interface graphique (1/2) · 1:25 – 1:55 (30 s)

*À l'écran : Captures GUI n°1 et n°2.*

> Pour rendre tout cela compréhensible, nous avons développé une interface web avec Streamlit. Un bandeau répond à une seule question : le trafic du client arrive-t-il chez la victime ou chez l'attaquant ? La topologie est animée : les paquets suivent les vraies tables de routage. À droite, trois étapes : choisir la protection, lancer une attaque, vérifier le trafic. Tout se lance avec une seule commande : gui/run.sh.

## Diapositive 5 — Interface graphique (2/2) · 1:55 – 2:20 (25 s)

*À l'écran : Captures GUI n°3, n°4, n°5, de gauche à droite.*

> Sans protection, le bandeau est rouge : détourné. On active le mode A : T-A classe l'annonce Invalid et la rejette dès l'entrée, le bandeau passe au vert. En mode B, la route est marquée puis rejetée plus loin, sur T-C. Les détails affichent l'état Valid, Invalid ou NotFound de chaque annonce.

## Diapositive 6 — Résultats et conclusion · 2:20 – 2:50 (30 s)

*À l'écran : Les quatre chiffres, puis la phrase finale.*

> Les résultats : vingt-cinq essais répétés, vingt-cinq conformes, aucun non concluant. Sans ROV, cinq attaques sur cinq réussissent. Avec ROV, dix sur dix sont bloquées, en mode A comme en mode B. L'annonce est classée Invalid en 0,36 seconde et le client est protégé en 0,56 seconde, sans perte. Et nous montrons aussi sa limite : l'usurpation d'origine reste Valid. Une protection standard, mesurée, et visible en un clic. Merci.

---

## Captures d'écran de l'interface à insérer (diapositives 4 et 5)

Lancer `./gui/run.sh` (WSL/Linux), ouvrir http://localhost:8501, onglet « 🎮 Laboratoire », laboratoire démarré.
Remplacer chaque encadré pointillé par la capture correspondante (clic droit sur l'encadré → supprimer, puis Insertion → Image, même taille).

| Encadré | Diapositive | Quoi capturer |
|---|---|---|
| Capture GUI n°1 — Vue globale | 4 | Haut de page (pastilles + bandeau) et topologie animée, en mode A, attaque lancée |
| Capture GUI n°2 — Panneau de pilotage | 4 | Colonne de droite : ① Protection du transit, ② Attaque, ③ Vérifier le trafic du client |
| Capture GUI n°3 | 5 | ① « Aucune » + ② « Sous-préfixe /25 » lancée : bandeau rouge 🚨 DÉTOURNÉ, résultat du test « ATTACKER H-A » |
| Capture GUI n°4 | 5 | ① « Mode A · rejet à l'entrée » : bandeau vert ✅ EN SÉCURITÉ, ✖ sur T-A dans la topologie |
| Capture GUI n°5 | 5 | Panneau « 🔎 Détails techniques » déplié : état RPKI de l'annonce à T-A (Invalid, rejetée) et VRP reçus |

## Conseils d'enregistrement
- Répéter avec un chronomètre : viser 2 min 50 s ; ne jamais dépasser 3 min 00.
- Avancer la diapositive au début de la phrase correspondante, pas avant.
- Chiffres cités : `results/series-T0…T4-*.json` (5 répétitions par scénario après une exécution de chauffe ; T2 : détection moyenne 0,363 s, mitigation moyenne 0,557 s ; pertes 0 % sur toutes les séries).
