# Vidéo 3 – Pitch (≤ 3 minutes)

Support : `Pitch-RPKI-ROV.pptx` (et sa version PDF) (6 diapositives ; le texte à dire est aussi dans les notes de chaque diapositive).
Format conseillé : caméra (visage) dans un coin + diapositives en plein écran, ou diapositives + 20 secondes de démonstration de l'interface. Parler vite et clairement : environ 400 mots au total.

Les chiffres cités proviennent de la campagne de mesures (`results/series-*.json`) : ils sont déjà reportés dans les diapositives.

---

### Diapositive 1 – L'accroche (0:00 → 0:20)
> « Et si quelqu'un pouvait voler votre trafic Internet avec une seule annonce ? C'est possible aujourd'hui : BGP, le protocole qui relie tous les réseaux d'Internet, croit n'importe quelle annonce. En 2008, une seule annonce erronée a rendu YouTube injoignable dans le monde entier. Nous avons construit le bouclier — et nous l'avons mesuré. »

### Diapositive 2 – Le problème (0:20 → 0:45)
> « Dans notre laboratoire, quatre réseaux : une victime, un opérateur, un attaquant et un client. L'attaquant annonce un morceau plus précis de l'adresse de la victime. Les routeurs choisissent toujours le plus précis : sur toutes nos exécutions sans protection, le client parle au faux serveur. Zéro perte : l'utilisateur ne voit rien. »

*(Option : 10 secondes de l'interface, bandeau rouge « DÉTOURNÉ ».)*

### Diapositive 3 – La solution (0:45 → 1:15)
> « Notre solution s'appuie sur la RPKI. La victime publie une autorisation signée : "seul mon réseau peut annoncer ce bloc, et pas plus précis". Notre validateur la vérifie et la pousse aux routeurs. Le routeur qui reçoit l'annonce frauduleuse la classe "Invalid" et la rejette — soit dès l'entrée du réseau, c'est le mode A, soit plus loin grâce à une étiquette BGP standard, c'est le mode B. Nous avons implémenté et comparé les deux. »

*(Option : 10 secondes de l'interface, passage en Mode A, bandeau vert.)*

### Diapositive 4 – Les résultats (1:15 → 1:50)
> « Les résultats : cent pour cent des attaques invalides bloquées, dans les deux modes. L'annonce est classée invalide en 0,4 seconde, le client est protégé en 0,6 seconde, sans aucune perte. Chaque essai vérifie d'abord ses préconditions — sessions, validateur, autorisations — et exporte captures Wireshark et mesures : aucun succès ne peut venir d'une panne. »

### Diapositive 5 – Pourquoi nous (1:50 → 2:30)
> « Pourquoi cette approche ? Les filtres manuels sont fragiles. La surveillance réagit après coup : le trafic est déjà perdu. BGPsec signe chaque saut mais il est si lourd qu'il n'est quasiment pas déployé. ROV est préventif, normalisé par l'IETF et gratuit. Et nous sommes transparents sur sa limite : une origine falsifiée passe — notre matrice d'attaques le montre aussi. »

### Diapositive 6 – Conclusion (2:30 → 3:00)
> « Un laboratoire complet qui se déploie en trois minutes, une protection standard, des résultats mesurés et une interface qui fait passer le détournement du rouge au vert sous vos yeux. Merci. »

---

## Conseils
- Répéter avec un chronomètre : viser 2 min 45.
- Diapositives : avancer au rythme des phrases, pas avant.
- Terminer sur l'image de l'interface avec le bandeau vert, si possible.
