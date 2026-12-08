# Modèle de menace

## Actifs à protéger

| Actif | Pourquoi c'est critique |
|---|---|
| Intégrité des télécommandes | Une commande non autorisée peut endommager ou perdre l'engin |
| Disponibilité de la liaison montante | La station légitime doit rester capable de commander le satellite |
| Confidentialité de la clé AES-256 | Sa compromission annule toutes les garanties |
| Confidentialité des ordres | Révèle les intentions opérationnelles (secondaire ici) |

## Attaquant considéré

Un adversaire **passif et actif sur la liaison radio** : il enregistre toutes les trames, peut en émettre, en rejouer, en modifier. Il **ne possède pas** la clé et ne contrôle ni la station ni le satellite.

## Menaces et contre-mesures

| # | Menace (STRIDE) | Scénario | Contre-mesure | Preuve dans le dépôt |
|---|---|---|---|---|
| T1 | Usurpation | Forger `FIRE_THRUSTER` sans la clé | Tag AES-GCM | `test_wrong_key_is_rejected`, démo B |
| T2 | Altération | Inverser des bits en transit | Tag AES-GCM | `test_every_single_bit_flip_is_rejected` (568 cas), démo B et C |
| T3 | Rejeu | Renvoyer une trame capturée | Numéro de séquence strictement croissant | `test_exact_replay_is_blocked`, démo B |
| T4 | Altération de l'en-tête | Gonfler `seq` pour contourner T3 | En-tête authentifié (AAD) | `test_header_bits_are_authenticated` |
| T5 | Déni de service logique | Faire avancer le compteur avec une trame forgée à `seq` énorme | `seq` jugé uniquement après authentification | `test_forged_high_sequence_does_not_advance_counter` |
| T6 | Déni de service par plantage | Envoyer des octets malformés | Récepteur total (jamais d'exception), fuzzing | `test_fuzz_never_raises`, `test_wrong_sizes_are_malformed` |
| T7 | Troncature | Datagramme trop long coupé en trame « valide » | Buffer de réception 4096 o > 71 o + contrôle de taille exacte | `RECV_BUFFER`, `test_wrong_sizes_are_malformed` |
| T8 | Élévation de privilège | Commande authentique mais hors périmètre | Liste blanche de commandes | `test_authentic_but_unknown_command_is_refused` |
| T9 | Divulgation | Lire les ordres en transit | Chiffrement (confidentialité de la commande) | `test_command_is_not_visible_in_clear` |
| T10 | Fuite de secret | Clé committée sur GitHub | Clé hors code, `keys/` dans `.gitignore` | `keygen.py`, `.gitignore` |

## Hors périmètre (risques résiduels)

| Risque | Statut | Piste |
|---|---|---|
| **Redémarrage du satellite** : `last_seq` en RAM retombe à 0, d'anciennes trames deviennent rejouables | **Non couvert** | Stockage en mémoire non volatile, ou compteur lié à une horloge de bord |
| **Compromission de la clé / de la station au sol** | Non couvert | Gestion de clés, séparation des rôles, HSM |
| **Brouillage RF** (disponibilité) | Non couvert (la crypto n'y peut rien) | Étalement de spectre, redondance de stations |
| **Épuisement du nonce aléatoire** (> ~2³² trames/clé) | Non atteint ici | Rotation de clés, dérivation HKDF par SPI |
| **Analyse de trafic** (fréquence, moment des ordres) | Non couvert | Trames de remplissage (*padding* / *idle frames*) |
| **Retard légitime** (trame ancienne mais authentique arrivant après une plus récente) | Rejetée par choix | Fenêtre glissante, comme dans les implémentations SDLS réelles |
| **Rejeu avec retard borné** (le pirate retarde une trame *jamais reçue* par le satellite) | Non couvert : elle sera acceptée si fraîche | Horodatage authentifié + tolérance |

## Hypothèses

- La clé a été échangée par un canal sûr avant la mission.
- Le canal est modélisé en UDP sur boucle locale : latence, perte et réordonnancement ne sont pas simulés (hormis le bruit de bits).
- Le projet ne vise **pas** la conformité CCSDS : il en illustre les principes.
