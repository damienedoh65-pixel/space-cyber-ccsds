# Plan de travail — 14 jours

Règle d'or : **chaque jour se termine par un commit qui s'exécute**. Un dépôt avec 14 commits propres et progressifs raconte votre démarche mieux qu'un gros commit final.

Durée estimée : 1 h 30 à 2 h par jour. Les fichiers de ce dépôt sont la **solution de référence** : essayez d'abord d'écrire chaque étape vous-même, puis comparez.

---

## Étape 1 — Jours 1 à 3 : liaison non sécurisée & démonstration de la faille

| Jour | Objectif | Livrable | Critère « terminé » |
|---|---|---|---|
| **1** | Mettre en place l'environnement | Dépôt `space-cyber-ccsds/`, venv, `requirements.txt`, `.gitignore` (dont `keys/`), 1er commit | `python --version` ≥ 3.10 ; `pip install -r requirements.txt` OK |
| **2** | Client/serveur UDP minimal | `satellite.py` (écoute :5005) et `ground_station.py` envoient/reçoivent un texte | Le satellite affiche ce que la station envoie |
| **3** | Les 3 commandes + **première attaque** | `ORIENT_CAMERA`, `FIRE_THRUSTER`, `DOWNLOAD_DATA` ; `attacker.py` rejoue `FIRE_THRUSTER` 5 s plus tard | Le satellite exécute `FIRE_THRUSTER` **deux fois** → faille documentée (log copié) |

> Mode de référence : `satellite.py --insecure` + `ground_station.py --insecure` + `attacker.py replay`.
> **À conserver** : le log de la faille, il fera le « avant / après » de votre README.

## Étape 2 — Jours 4 à 8 : défense cryptographique (AES-GCM & anti-rejeu)

| Jour | Objectif | Livrable | Critère « terminé » |
|---|---|---|---|
| **4** | Comprendre AES-GCM (nonce, tag, AAD) et générer la clé | `keygen.py`, clé de 32 octets hors du code | Chiffrer/déchiffrer un message dans un script jetable ; modifier 1 bit → `InvalidTag` |
| **5** | Définir le format de trame | `sdls.py` : constantes + `build_frame()` | Trame de 71 octets ; la commande n'apparaît pas en clair |
| **6** | Numéro de séquence strictement croissant | `ground_station.py` incrémente `seq` ; option `--seq-file` | Les `seq` 1, 2, 3 sont visibles dans les logs de la station |
| **7** | Vérification côté satellite | `SecureReceiver` : auth → anti-rejeu → liste blanche | Test nominal : 3 commandes exécutées dans l'ordre |
| **8** | Tests de sécurité | `tests/test_sdls.py` : rejeu, mauvaise clé, en-tête falsifié, fuzzing | `pytest` vert ; **le rejeu du jour 3 déclenche `[ALERTE REJEU]`** |

Pièges classiques à éviter (et à mentionner dans le README, ça se remarque) :

- Réutiliser un nonce avec la même clé casse AES-GCM : ici, nonce aléatoire de 96 bits par trame.
- Juger le numéro de séquence **avant** d'avoir authentifié la trame : un attaquant pourrait faire avancer le compteur.
- Oublier d'authentifier l'en-tête (AAD) : le numéro de séquence en clair serait falsifiable.
- `except Exception` partout : préférez des verdicts explicites, sans jamais laisser planter le récepteur.

## Étape 3 — Jours 9 à 11 : simulation du bruit spatial (bit-flip)

| Jour | Objectif | Livrable | Critère « terminé » |
|---|---|---|---|
| **9** | Canal radio intermédiaire | `relay.py` : écoute :5004, transmet à :5005, enregistre dans `captures.jsonl` | La chaîne station → relais → satellite fonctionne ; `attacker.py list` affiche les captures |
| **10** | Mode « interférence cosmique » | `--bitflip-prob`, `--seed` (reproductible) | Le relais loggue le bit inversé ; le satellite loggue `[ALERTE SÉCURITÉ]` |
| **11** | Robustesse & preuve | Test exhaustif des 568 inversions de bit ; `demo.py` | Le satellite **ne plante pas** ; il accepte la trame propre suivante |

## Étape 4 — Jours 12 à 14 : documentation GitHub & valorisation LinkedIn

| Jour | Objectif | Livrable | Critère « terminé » |
|---|---|---|---|
| **12** | README + schémas + modèle de menace | `README.md`, `docs/MODELE_DE_MENACE.md`, capture terminal de `demo.py` | Un inconnu comprend le projet en 2 minutes |
| **13** | Industrialisation | CI GitHub Actions (tests + démo), LICENSE, `Makefile`, tag `v1.0` | Badge CI vert ; un `git clone` frais fonctionne en 3 commandes |
| **14** | Valorisation | Post LinkedIn, ligne CV, dépôt épinglé sur votre profil GitHub | Post publié avec capture + lien |

---

## Check-list « qualité agence spatiale »

Ce qui distingue un projet d'étudiant d'un projet dont un ingénieur de l'ESA, du CNES ou de la NASA dira « sérieux » :

- [ ] **Démonstration avant / après** : la faille est prouvée *avant* d'être corrigée.
- [ ] **Preuves automatiques** : tests + démo avec code de sortie ; CI verte.
- [ ] **Modèle de menace** explicite (qui attaque, que peut-il faire, que couvrons-nous ?).
- [ ] **Limites assumées** et pistes v2 : l'honnêteté est la marque de fabrique d'un ingénieur sûreté.
- [ ] **Vocabulaire exact** : SDLS, SPI, ARSN, AAD, tag d'authentification, nonce, liaison montante (*uplink*).
- [ ] **Aucun secret dans le dépôt** : vérifiez `git log -p | grep -i key`.
- [ ] **Reproductible** : `--seed`, ports libres automatiques dans la démo, Python 3.10 → 3.13.
- [ ] **Pas de sur-promesse** : écrire « inspiré de CCSDS SDLS », jamais « conforme ».

## Si vous prenez du retard

| Priorité | Contenu |
|---|---|
| **Indispensable** | Faille démontrée → AES-GCM + anti-rejeu → test de bit-flip → README |
| **Important** | Relais bruité, tests automatisés, modèle de menace |
| **Bonus** | CI, Wireshark, `--seq-file`, fenêtre glissante, Docker |

## Questions d'entretien que ce projet prépare

1. Pourquoi AES-GCM plutôt que AES-CBC + HMAC ? *(un seul primitive, authentification intégrée, parallélisable)*
2. Pourquoi authentifier l'en-tête alors qu'il est en clair ? *(AAD : empêche la falsification du numéro de séquence)*
3. Que se passe-t-il si le satellite redémarre ? *(le compteur en RAM retombe à 0 → NVM requise ; limite connue)*
4. Que se passe-t-il si le même nonce est réutilisé ? *(fuite du XOR des messages clairs et compromission de l'authentification)*
5. Pourquoi ne pas faire avancer le compteur sur une trame invalide ? *(sinon un attaquant bloque la liaison légitime)*
6. Quelle différence entre rejeu et altération ? *(rejeu : trame authentique mais périmée ; altération : trame modifiée)*
