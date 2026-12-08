# 🛰️ space-cyber-ccsds
[![CI](https://github.com/damienedoh65-pixel/space-cyber-ccsds/actions/workflows/ci.yml/badge.svg)](https://github.com/damienedoh65-pixel/space-cyber-ccsds/actions)

**Implémentation d'un protocole de télécommande satellite sécurisé inspiré de la norme CCSDS SDLS**
*(Python · AES-256-GCM · protection anti-rejeu · simulation de bruit spatial)*

Simulation complète d'une liaison montante : une **station au sol**, un **satellite**, un **canal radio** bruité et un **pirate** qui tente de rejouer, d'altérer ou de forger des télécommandes. Le projet démontre la faille, puis la corrige, puis prouve que la correction tient — le tout vérifié automatiquement.

![Démo dans le terminal](docs/img/06c-demo-scenario-C-grille.png).
![Démo : scénario A](docs/img/06a-demo-scenario-A.png)
![Démo : scénario B](docs/img/06b-demo-scenario-B.png)

---
## Mon point de départ

Je suis passionné d'astronomie. Tout a commencé au lycée, avec les mathématiques et surtout la physique : les lois de Kepler, les orbites, les satellites et les formules qui permettent de calculer les distances entre eux. Les premiers pas de l'homme sur la Lune, en juillet 1969, m'ont aussi marqué, puis les travaux de Stephen Hawking sur les trous noirs, que j'ai suivis grâce aux vidéos et aux tutoriels sur YouTube. Voir émerger les ingénieurs et le secteur spatial m'a donné envie de m'y mettre à mon tour.

Ce dépôt est l'un de mes premiers projets dans ce domaine. Un satellite, une fois en orbite, on ne peut plus le toucher : si un ordre non autorisé est exécuté, il n'y a pas de seconde chance. J'ai voulu comprendre comment on protège ces liaisons, alors j'ai monté une simulation en Python pour l'attaquer, puis la défendre.

C'est un projet d'apprentissage, inspiré de la norme CCSDS SDLS, pas une implémentation officielle. Les limites sont décrites plus bas.

## Pourquoi ce projet ?

Un satellite ne se « redémarre » pas physiquement. Si un attaquant parvient à faire exécuter une télécommande (`FIRE_THRUSTER`, par exemple), il n'y a ni correctif d'urgence ni accès physique. Les agences spatiales (NASA, ESA, CNES) protègent donc leurs liaisons de télécommande contre trois menaces :

| Menace | Exemple | Contre-mesure ici |
|---|---|---|
| **Rejeu** (replay) | Enregistrer une commande légitime et la renvoyer plus tard | Numéro de séquence strictement croissant, vérifié *après* authentification |
| **Altération** | Modifier des bits en transit (malveillant ou rayonnement cosmique) | Tag d'authentification AES-GCM (128 bits) |
| **Usurpation** | Fabriquer une commande sans connaître la clé | Authentification AES-GCM + liste blanche de commandes |

La norme de référence est **CCSDS SDLS** (*Space Data Link Security*, Blue Book 355.0-B) ; ce dépôt en reprend les idées structurantes (identifiant d'association de sécurité SPI, numéro de séquence anti-rejeu ARSN, en-tête authentifié, chiffrement authentifié AES-GCM). **Ce n'est pas une implémentation conforme** : voir [les limites](#limites-assumées).


## Avant / après

| ❌ Sans protection (`--insecure`) | ✅ Avec AES-GCM + anti-rejeu |
|---|---|
| ![Faille : FIRE_THRUSTER exécuté 2 fois](docs/img/01-faille-insecure.png) | ![Satellite sécurisé](docs/img/02-satellite-securise.png) |

### Bruit spatial (bit-flip)

![Relais : interférence cosmique](docs/img/03-relais-bitflip.png)

![Reprise après bruit](docs/img/04-reprise-apres-bruit.png)
### Preuves automatiques

![36 tests passent](docs/img/05-tests.png)

## Architecture

```
 ┌────────────────┐   UDP :5004    ┌──────────────────┐   UDP :5005    ┌─────────────────┐
 │ ground_station │ ─────────────▶ │     relay.py     │ ─────────────▶ │  satellite.py   │
 │  chiffre+signe │  (liaison RF)  │ canal + bruit    │                │ vérifie, exécute│
 └────────────────┘                │ (bit-flip) + REC │                │   ou bloque     │
                                   └────────┬─────────┘                └────────▲────────┘
                                            │ captures.jsonl                    │
                                            ▼                                   │ rejeu / altération
                                   ┌──────────────────┐                         │ / forgerie
                                   │   attacker.py    │ ────────────────────────┘
                                   └──────────────────┘
```

### Format de trame (71 octets, taille fixe)

```
 0        1        3                11               23                          55          71
 ├────────┼────────┼─────────────────┼────────────────┼───────────────────────────┼───────────┤
 │Version │  SPI   │ N° de séquence  │  Nonce (IV)    │  Commande chiffrée (32 o) │ Tag GCM   │
 │  1 o   │  2 o   │      8 o        │     12 o       │                           │   16 o    │
 └────────┴────────┴─────────────────┴────────────────┴───────────────────────────┴───────────┘
 └────────── en-tête : clair mais AUTHENTIFIÉ (AAD) ───┘└──────── chiffré + authentifié ───────┘
```

Décisions de conception clés :

1. **L'en-tête est authentifié (AAD).** Un pirate qui gonfle le numéro de séquence pour contourner l'anti-rejeu invalide le tag.
2. **Le numéro de séquence n'est jugé qu'après authentification.** Une trame forgée avec `seq = 10⁹` ne fait pas avancer le compteur du satellite (pas de déni de service par épuisement de compteur).
3. **Une trame bruitée ne « consomme » pas son numéro.** La retransmission propre avec le même `seq` est acceptée.
4. **Le satellite ne plante jamais.** `SecureReceiver.process()` renvoie un verdict (`ACCEPTED`, `REPLAY`, `INTEGRITY`, `MALFORMED`, `UNKNOWN_COMMAND`) pour *n'importe quelle* entrée ; vérifié par fuzzing.
5. **Liste blanche de commandes** : même authentique, une commande inconnue est refusée.
6. **Aucune clé en dur** : générée par `keygen.py`, lue depuis un fichier (`keys/` est ignoré par git).
7. **Buffer de réception > taille de trame** : une trame trop longue n'est jamais tronquée en trame valide.

## Démarrage rapide

```bash
git clone https://github.com/damienedoh65-pixel/space-cyber-ccsds.git && cd space-cyber-ccsds
python -m venv .venv && source .venv/bin/activate        # Windows : .venv\Scripts\activate
pip install -r requirements.txt

python demo.py                 # démo complète, 3 scénarios, grille auto-évaluée
python demo.py --realistic     # rejeu après 5 s, comme dans le cahier des charges
pytest                         # 36 tests (dont les 568 inversions de bit possibles)
```

### Le faire « à la main » (4 terminaux)

```bash
python keygen.py                                        # une fois
# Terminal 1 — satellite
python satellite.py
# Terminal 2 — canal radio (ajoutez --bitflip-prob 0.5 pour le bruit spatial)
python relay.py
# Terminal 3 — station au sol (passe par le relais : port 5004)
python ground_station.py --port 5004
# Terminal 4 — pirate
python attacker.py list
python attacker.py replay --index 1 --delay 5           # rejeu de FIRE_THRUSTER
python attacker.py tamper --index 1                     # 1 bit inversé
python attacker.py forge  --command FIRE_THRUSTER       # sans la clé
```

Pour reproduire la **faille** (étape 1), ajoutez `--insecure` à `satellite.py` et `ground_station.py` : le satellite exécutera deux fois le même `FIRE_THRUSTER`.

*Bonus Wireshark* : capturez l'interface Loopback avec le filtre `udp.port == 5004 || udp.port == 5005`. En mode `--insecure`, `FIRE_THRUSTER` est lisible dans la charge utile ; en mode sécurisé, seule l'en-tête de 11 octets est lisible.

## Résultats attendus (grille d'auto-évaluation)

`python demo.py` vérifie automatiquement :

| Critère | Résultat attendu |
|---|---|
| Faille démontrée (étape 1) | `FIRE_THRUSTER` exécuté 3 fois (légitime + rejeu + forgerie) |
| Test nominal | Seq 1, 2, 3 reçues, déchiffrées, exécutées dans l'ordre |
| Test anti-rejeu | `[ALERTE REJEU]` |
| Test intégrité (bit-flip) | `[ALERTE SÉCURITÉ]` (trame altérée et trame forgée) |
| Pas de déni de service | Une commande légitime passe encore après les attaques |
| Bruit spatial | 3 trames bruitées détectées par le tag GCM, sans crash |
| Reprise après bruit | La trame propre suivante est acceptée |

Journal réel : [`docs/demo_output.txt`](docs/demo_output.txt).

## Structure du dépôt

```
sdls.py            Protocole + toute la logique de sécurité (sans réseau, 100 % testable)
satellite.py       Récepteur UDP (mode sécurisé ou --insecure), journal JSON Lines
ground_station.py  Émetteur UDP, compteur persistant optionnel (--seq-file)
relay.py           Canal radio : relais + enregistrement + interférence cosmique
attacker.py        Pirate : list / replay / tamper / forge
demo.py            Orchestration des 3 scénarios + grille PASS/FAIL (code de sortie CI)
keygen.py          Génération de la clé AES-256
console.py         Affichage (couleurs, UTF-8)
tests/             36 tests : unitaires, propriétés, fuzzing, intégration bout en bout
docs/              Plan de 14 jours, modèle de menace, post LinkedIn, journal de démo
.github/workflows  CI : tests + démo sur Python 3.10 → 3.14
```

## Limites assumées

Un bon dossier de sécurité dit ce qu'il ne couvre pas :

- **Inspiré de, pas conforme à** SDLS : trames et en-têtes simplifiés, UDP au lieu de trames TC CCSDS réelles sur RF.
- **Le compteur du satellite est en mémoire.** Après un redémarrage, `last_seq` retombe à 0 et d'anciennes trames seraient rejouables. En vol, il faut le stocker en mémoire non volatile. Côté sol, `--seq-file` évite la réutilisation de numéros.
- **Pas de fenêtre glissante** : une trame arrivant en retard après une plus récente est rejetée (choix strict du cahier des charges, adapté à une liaison ordonnée).
- **Pas de gestion de clés** (rotation, dérivation HKDF, clés par mission) : une seule clé statique partagée.
- **Nonce aléatoire de 96 bits** : sûr pour ce volume ; au-delà d'environ 2³² messages par clé, il faut une rotation (recommandation NIST SP 800-38D).
- **Pas de protection contre le brouillage** (disponibilité) : la cryptographie ne remplace pas la robustesse RF.

Détail et pistes : [`docs/MODELE_DE_MENACE.md`](docs/MODELE_DE_MENACE.md).

## Pistes d'évolution (v2)

- Persistance du `last_seq` côté satellite + fenêtre anti-rejeu glissante
- Dérivation de clés (HKDF) et rotation par SPI
- Vraies trames TC/TM CCSDS (en-tête de transfert, FECF/CRC)
- Fuzzing avec `hypothesis`, export `.pcap` pour Wireshark
- Image Docker + `docker compose` à 4 conteneurs

## Références

- CCSDS 355.0-B — *Space Data Link Security Protocol* (SDLS) et CCSDS 352.0-B — *Cryptographic Algorithms* (vérifier la version en vigueur sur [public.ccsds.org](https://public.ccsds.org))
- CCSDS 350.1-G — *Security Threats against Space Missions* (Green Book)
- NIST SP 800-38D — *Recommendation for GCM and GMAC*

## Licence

MIT — voir [`LICENSE`](LICENSE). Projet pédagogique : n'utilisez pas ce code pour protéger un vrai engin spatial.
