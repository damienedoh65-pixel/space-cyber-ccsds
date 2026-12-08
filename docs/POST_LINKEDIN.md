# Post LinkedIn (version prête à publier)

> Joindre `docs/img/demo_terminal.png`, publier le mardi ou le jeudi matin, ajouter le lien GitHub **en premier commentaire** si vous voulez maximiser la portée.

---

🛰️ **Et si un pirate rejouait la commande « FIRE_THRUSTER » envoyée à un satellite ?**

Pendant 2 semaines, j'ai construit une simulation de liaison de télécommande satellite en Python — station au sol, canal radio, satellite et attaquant.

**Étape 1 — la faille.** Sans protection, un pirate enregistre une trame et la rejoue 5 secondes plus tard : le satellite exécute l'ordre une deuxième fois. Aucune clé nécessaire.

**Étape 2 — la défense**, inspirée de la norme CCSDS SDLS :
🔐 AES-256-GCM (confidentialité + intégrité)
🔢 numéro de séquence anti-rejeu, vérifié *après* authentification
🏷️ en-tête authentifié (AAD) pour qu'on ne puisse pas falsifier le compteur

**Étape 3 — le bruit spatial.** J'inverse 1 bit au hasard pour simuler une interférence cosmique : le tag GCM détecte la corruption, le satellite alerte… et ne plante pas.

✅ 36 tests, dont les 568 inversions de bit possibles d'une trame
✅ démo automatisée qui valide 7 critères
✅ modèle de menace avec limites assumées (compteur en RAM, gestion de clés…)

Ce que j'en retiens : en sécurité spatiale, on ne peut pas « patcher en urgence » un satellite. La conception doit être juste dès le départ.

Code, schémas et plan de 14 jours 👉 [https://github.com/damienedoh65-pixel/space-cyber-ccsds]

#CyberSécurité #Spatial #CCSDS #Python #AESGCM #NewSpace #CNES #ESA

---

## Variante courte (si vous préférez)

🛰️ J'ai simulé une attaque par rejeu sur un satellite… puis je l'ai bloquée.
Python, AES-256-GCM, numéros de séquence anti-rejeu, bruit spatial simulé (bit-flip), 36 tests, démo auto-évaluée. Inspiré de CCSDS SDLS.
Code + modèle de menace : [https://github.com/damienedoh65-pixel/space-cyber-ccsds]

## Ligne CV

**Implémentation d'un protocole de télécommande satellite sécurisé inspiré de la norme CCSDS SDLS** *(Python, AES-256-GCM, protection anti-rejeu, tests de robustesse par fuzzing, CI GitHub Actions)* — Simulation station sol / satellite / attaquant ; détection de rejeu, d'altération et de forgerie ; modèle de menace documenté.
