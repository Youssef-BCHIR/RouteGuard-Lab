# Explication du projet : détournement de préfixe BGP et protection RPKI / ROV

Ce document explique le projet à quelqu'un qui le découvre : le problème étudié, la solution, ce que contient le laboratoire et comment se servir de l'interface graphique. Aucune connaissance préalable n'est nécessaire, à part l'idée générale qu'Internet est fait de réseaux reliés entre eux.

---

## 1. Le problème en une image

Internet n'est pas un réseau unique. C'est un assemblage de dizaines de milliers de réseaux indépendants appelés **systèmes autonomes** (AS) : un opérateur, une université, un hébergeur… Chaque AS porte un numéro (par exemple AS65010).

Pour savoir comment joindre une adresse IP, les AS s'échangent des **annonces** avec le protocole **BGP** (Border Gateway Protocol). Une annonce dit en substance :

> « Pour joindre les adresses 198.51.100.0 à 198.51.100.255 (le *préfixe* 198.51.100.0/24), passez par moi. »

Le défaut historique de BGP : **personne ne vérifie que celui qui annonce un préfixe en a le droit.** Un AS malveillant (ou simplement mal configuré) peut annoncer le préfixe d'un autre et attirer son trafic. C'est un **détournement de préfixe** (*prefix hijacking*).

Le cas le plus efficace est le **détournement de sous-préfixe** : l'attaquant annonce un morceau *plus précis* du préfixe de la victime (un /25 au lieu d'un /24). Les routeurs choisissent toujours la route la plus précise : tout le trafic vers ce morceau part chez l'attaquant, même si la vraie route existe toujours. C'est par exemple ce qui s'est produit en 2008 quand YouTube est devenu inaccessible dans le monde entier pendant environ deux heures.

## 2. La solution étudiée : RPKI et ROV

L'idée est d'ajouter à BGP une **preuve d'autorisation** :

1. Le propriétaire d'un préfixe publie une **ROA** (*Route Origin Authorization*), un certificat signé qui dit :
   « Le préfixe 198.51.100.0/24 ne peut être annoncé **que par AS65010**, et **pas plus précis que /24** » (c'est le *maxLength*).
2. Un **validateur** télécharge les ROA, vérifie leurs signatures et en tire une liste simple appelée **VRP** (*Validated ROA Payload*) : (préfixe, maxLength, AS autorisé).
3. Les routeurs reçoivent ces VRP par le protocole **RTR** et classent chaque annonce BGP :

| État | Signification |
|---|---|
| **Valid** | Un VRP couvre le préfixe, l'AS d'origine est le bon et la longueur est autorisée. |
| **Invalid** | Un VRP couvre le préfixe mais l'AS d'origine est faux ou le préfixe est trop précis. |
| **NotFound** | Aucun VRP ne couvre le préfixe : on ne sait rien (ce n'est **pas** une preuve de légitimité). |

4. La **ROV** (*Route Origin Validation*) est la politique qui **rejette les routes Invalid**.

L'ensemble des certificats, autorités et signatures s'appelle la **RPKI** (*Resource Public Key Infrastructure*).

**Limite importante :** ROV ne vérifie que **l'origine** (le dernier AS du chemin). Un attaquant qui falsifie le chemin pour faire croire que l'origine est la bonne n'est pas détecté. Il faut pour cela d'autres mécanismes (BGPsec, ASPA), hors du périmètre du projet.

## 3. Le laboratoire

Tout tourne sur un seul PC (Linux ou WSL 2), dans des conteneurs Docker orchestrés par **Containerlab**. Les routeurs utilisent **FRRouting** (FRR), un logiciel de routage réel utilisé en production.

```
  AS65010 victime        AS65020 transit (opérateur)        AS65030 attaquant
  H-V ── V-R ──────────── T-V ─────────── T-A ──────────── A-R ── H-A
  198.51.100.10            \             /                        faux 198.51.100.10
                            \           /
                                 T-C
                                  │
                                 C-R ── H-C          AS65040 client
                                        203.0.113.10
```

| Élément | Rôle |
|---|---|
| **V-R / H-V** (AS65010) | La victime. V-R annonce 198.51.100.0/24 ; H-V est le vrai serveur 198.51.100.10. |
| **T-V, T-A, T-C** (AS65020) | L'opérateur de transit, 3 routeurs reliés entre eux (OSPF + iBGP). T-V fait face à la victime, T-A à l'attaquant, T-C au client. |
| **A-R / H-A** (AS65030) | L'attaquant. H-A se fait passer pour le serveur avec **la même adresse** 198.51.100.10. |
| **C-R / H-C** (AS65040) | Le client. H-C envoie du trafic vers 198.51.100.10. |
| **Krill** | L'autorité RPKI locale : elle signe la ROA de la victime. |
| **Routinator** | Le validateur : il vérifie la ROA et envoie les VRP aux routeurs du transit. |

Toute l'expérience se résume à **une question** : *quand le client H-C contacte 198.51.100.10, est-ce le vrai serveur (victime) ou le faux (attaquant) qui répond ?*

Les adresses (198.51.100.0/24, 203.0.113.0/24, 192.0.2.0/24) et les numéros d'AS (65010 à 65040) sont réservés à la documentation et aux tests : rien ne sort du PC.

## 4. Les deux façons de se protéger (modes A et B)

| Mode | Où la route invalide est rejetée | Principe |
|---|---|---|
| **Aucune** | nulle part | Pas de validation RPKI, pas de filtrage : BGP « classique », vulnérable. |
| **Mode A** – rejet à l'entrée | sur **T-A**, dès l'arrivée | T-A classe la route de l'attaquant Invalid et la jette immédiatement. Le reste du réseau ne la voit jamais. |
| **Mode B** – rejet en aval | sur **T-C** (et T-V) | T-A garde la route mais la **marque** « Invalid » avec une étiquette BGP standard (la communauté étendue OVS, RFC 8097) et la transmet. T-C lit l'étiquette et rejette la route avant le client. Utile quand le routeur d'entrée ne peut pas filtrer lui-même. |

## 5. Les attaques disponibles

| Attaque | Ce que l'attaquant annonce | État RPKI | Résultat sans protection | Résultat avec mode A ou B |
|---|---|---|---|---|
| **Sous-préfixe /25** (principale) | 198.51.100.0/25 depuis AS65030 | Invalid (mauvais AS + trop précis) | 🔴 détourné | 🟢 bloquée |
| **/25 avec origine falsifiée** | le /25 avec un faux chemin « 65030 65010 » | Invalid (trop précis) | 🔴 détourné | 🟢 bloquée |
| **Même /24, mauvaise origine** | 198.51.100.0/24 depuis AS65030 | Invalid (mauvais AS) | 🟢 en général pas de détournement pour le client* | 🟢 bloquée |
| **/24 avec origine falsifiée** | le /24 avec un faux chemin « 65030 65010 » | **Valid** | 🟢 pas de détournement pour le client* | 🟢 acceptée par ROV mais pas choisie* |

\* Quand l'attaquant annonce *le même* /24 que la victime, il n'est pas plus précis : c'est la sélection BGP (chemin le plus court, préférences) qui décide, et dans cette topologie elle favorise la victime. Pour l'origine falsifiée, ROV **accepte** la route (elle est Valid) : c'est la limite de ROV, visible dans les détails techniques (« Valid, acceptée »).

**Attention :** une attaque lancée reste active jusqu'à ce qu'on clique sur « Arrêter l'attaque ». Pour tester une attaque seule, arrêtez la précédente d'abord.

## 6. L'interface graphique

On la lance avec `./gui/run.sh` (dans WSL / Linux) puis on ouvre **http://localhost:8501** dans un navigateur.

### Le haut de page (toujours visible)

- **Les pastilles** : état du laboratoire, de la validation RPKI sur les routeurs, de la protection choisie et de l'attaque en cours.
- **Le bandeau** répond à la question du laboratoire :
  - 🟢 **EN SÉCURITÉ** : le trafic du client arrive chez la vraie victime ;
  - 🔴 **DÉTOURNÉ** : il arrive chez l'attaquant ;
  - ⚪ laboratoire arrêté ou réseau en cours de convergence.

### Onglet « 🎮 Laboratoire » : manipuler à la main

Si le laboratoire est arrêté, un seul bouton : **▶ Démarrer le laboratoire** (2 à 3 minutes).

Ensuite, trois étapes numérotées, à droite :

1. **① Protection du transit** : *Aucune*, *Mode A* ou *Mode B*. Choisir A ou B démarre automatiquement Krill et Routinator (1 à 2 minutes la première fois) et active la validation sur les routeurs. Choisir *Aucune* coupe validation et filtrage.
2. **② Attaque** : choisir un type (chacun est expliqué sous la liste), puis **Lancer** ou **Arrêter**.
3. **③ Vérifier** : le client envoie 5 pings et une requête web. Le résultat dit qui a répondu (« VICTIM H-V » ou « ATTACKER H-A »).

À gauche, **la topologie animée** : les paquets suivent les vraies tables de routage. On voit le chemin réel du trafic, l'annonce de l'attaquant et l'endroit où elle est rejetée (✖ sur T-A en mode A, sur T-C en mode B).

En dessous, deux panneaux repliables :
- **🔎 Détails techniques** : la meilleure route de chaque routeur, ce que T-A pense de l'annonce de l'attaquant (Valid / Invalid / NotFound, acceptée ou rejetée) et les VRP reçus.
- **⚙️ Avancé** : vérifier les préconditions, arrêter le laboratoire.

**Parcours conseillé (5 minutes)** : Démarrer → Protection *Aucune* → attaque *Sous-préfixe /25* → bandeau rouge → Protection *Mode A* → bandeau vert → *Mode B* → toujours vert → arrêter l'attaque, lancer *origine falsifiée*, ouvrir les détails techniques : la route est « Valid, acceptée ».

### Onglet « 🧪 Expériences T0–T4 » : prouver et mesurer

Ce sont les cinq scénarios du rapport de conception, joués automatiquement :

| Scénario | Situation | Ce qu'on doit obtenir |
|---|---|---|
| **T0** | aucune attaque | route légitime Valid, victime joignable |
| **T1** | attaque /25, ni validation ni filtrage | le client est **détourné** |
| **T2** | attaque /25, mode A | T-A rejette, client en sécurité |
| **T3** | attaque /25, mode B | T-C rejette grâce à l'étiquette OVS, client en sécurité |
| **T4** | retrait de l'attaque | retour à la normale |

On choisit un scénario (ou « Tous »), un nombre de **répétitions**, puis **▶ Lancer**. Chaque exécution suit toujours le même protocole :

1. retrait de toute attaque restante ;
2. application de la politique et relecture de la configuration ;
3. **préconditions** : sessions BGP et OSPF établies, validateur connecté, VRP présent, route légitime Valid, client capable de joindre la victime, horloges synchronisées, captures démarrées. **Si une seule manque, l'essai est « non concluant »** et n'est pas compté (on ne confond jamais une panne avec un succès de la protection) ;
4. captures réseau (Wireshark) et mesure CPU/mémoire ;
5. attaque et chronométrage ;
6. collecte des preuves ;
7. export des fichiers dans `results/` et `captures/`.

Le résultat s'affiche en vert (conforme), rouge (inattendu) ou jaune (non concluant), avec les mesures :

| Mesure | Signification |
|---|---|
| **Détection** | temps entre l'annonce de l'attaque et son classement Invalid par T-A |
| **Filtrage** | temps jusqu'à ce que la route disparaisse côté client |
| **Mitigation** | temps jusqu'à ce que le client soit de nouveau sur la victime |
| **Convergence** | temps jusqu'à ce que les tables de routage ne bougent plus |
| **Pertes / RTT** | qualité du trafic du client pendant le test |

« Preuves détaillées » montre tout ce qui a été collecté (préconditions, routes, étiquette OVS, ping, traceroute, réponse web, CPU/RAM) et permet de **télécharger** les fichiers JSON, CSV et PCAP (à ouvrir dans Wireshark).

Avec plus d'une répétition, une exécution « de chauffe » est faite d'abord (non comptée), puis on obtient **moyenne, médiane, écart-type, minimum et maximum** de chaque mesure.

### Onglet « ✅ Classification C1–C4 » : vérifier la validation elle-même

L'attaque principale est Invalid pour **deux raisons à la fois** (mauvais AS *et* trop précise). Ces quatre tests vérifient chaque condition **séparément** :

| Cas | Route annoncée réellement dans le lab | Attendu |
|---|---|---|
| C1 | 198.51.100.0/24 par AS65010 (la vraie) | Valid |
| C2 | 198.51.100.0/24 par AS65030 (mauvais AS seulement) | Invalid |
| C3 | 198.51.100.0/25 par « AS65010 » (trop précise seulement) | Invalid |
| C4 | 192.0.2.128/25, couvert par aucune ROA | NotFound |

Le tableau compare l'état calculé **par le routeur FRR** et celui de **l'algorithme de référence** du rapport ; « Pourquoi ? » explique chaque résultat.

### Onglet « 📊 Résultats » : l'historique

- moyennes par scénario (seuls les essais concluants hors chauffe comptent) ;
- statistiques des séries répétées ;
- liste de toutes les exécutions, filtrable, avec le détail et les fichiers de chacune.

## 7. Où sont les fichiers

| Dossier / fichier | Contenu |
|---|---|
| `topology/lab.clab.yml` | la topologie Containerlab |
| `configs/<routeur>/frr.conf` | configuration de chaque routeur (BGP, OSPF, filtres d'import/export) |
| `configs/T-*/secure.conf` | la bibliothèque RPKI/ROV des routeurs du transit (route-maps des modes A et B) |
| `rpki/` | Krill, Routinator, la ROA (`roas.json`) |
| `controller/` | le contrôleur Python : accès au lab, algorithme ROV, politiques, attaques, préconditions |
| `measurement/` | sondes, captures, CPU/RAM, calcul des délais |
| `scenarios/` | scénarios T0–T4, séries répétées, classification C1–C4 |
| `gui/` | l'interface graphique |
| `results/` | les résultats de chaque exécution (JSON, CSV) |
| `captures/` | les captures réseau de chaque exécution (PCAP) |
| `tests/` | tests unitaires de l'algorithme |
| `lab.sh` | toutes les commandes en ligne |

## 8. Les commandes utiles (sans interface)

```bash
./lab.sh deploy              # démarrer la topologie
./lab.sh secure              # démarrer RPKI et activer la protection (mode A)
./lab.sh attack              # lancer l'attaque /25
./lab.sh check               # qui reçoit le trafic du client ?
./lab.sh clear               # arrêter l'attaque
./lab.sh unsecure            # retirer toute protection
./lab.sh rov-mode ovs_downstream   # passer en mode B
./lab.sh scenario T2         # un scénario complet
./lab.sh repeat T2 -n 5      # 5 répétitions + statistiques
./lab.sh campaign -n 5       # tous les scénarios, 5 fois chacun
./lab.sh classify            # tests C1–C4
./lab.sh destroy             # tout arrêter
./gui/run.sh                 # l'interface graphique
```

## 9. Petit glossaire

| Terme | Définition simple |
|---|---|
| **AS** | Système autonome : un réseau géré par une seule organisation, avec un numéro. |
| **BGP** | Le protocole par lequel les AS s'annoncent mutuellement les adresses qu'ils savent joindre. |
| **eBGP / iBGP** | BGP entre deux AS différents / BGP entre routeurs d'un même AS. |
| **OSPF** | Protocole de routage interne au transit (permet aux 3 routeurs de se joindre). |
| **Préfixe** | Un bloc d'adresses, par ex. 198.51.100.0/24 (256 adresses) ; un /25 en est la moitié. |
| **AS_PATH** | La liste des AS traversés par une annonce ; le dernier est l'**origine**. |
| **Détournement** | Annonce d'un préfixe par quelqu'un qui n'en a pas le droit. |
| **ROA** | Autorisation signée : quel AS peut annoncer quel préfixe, jusqu'à quelle précision. |
| **maxLength** | La précision maximale autorisée par la ROA (ici /24 : un /25 est interdit). |
| **VRP** | ROA validée, transmise aux routeurs. |
| **RTR** | Protocole qui transporte les VRP du validateur vers les routeurs. |
| **ROV** | Politique de routeur qui rejette les routes Invalid. |
| **OVS** | Étiquette BGP qui transporte l'état Valid/Invalid/NotFound entre routeurs d'un même AS (mode B). |
| **Krill / Routinator** | Logiciels libres de NLnet Labs : autorité RPKI / validateur. |
| **FRR** | FRRouting, le logiciel de routage des routeurs du laboratoire. |
| **Containerlab** | Outil qui crée la topologie de conteneurs et leurs liens. |
| **PCAP** | Fichier de capture réseau, lisible avec Wireshark. |
| **Précondition** | Condition vérifiée avant un essai (sessions établies, validateur joignable…). Si elle manque, l'essai est non concluant. |
