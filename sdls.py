"""Mini-protocole de télécommande sécurisée, inspiré de CCSDS SDLS.

Format d'une trame sécurisée (taille fixe : 71 octets)::

    +---------+---------+-------------+-----------+----------------------+---------+
    | Version |   SPI   |  ARSN (seq) |   Nonce   |  Commande chiffrée   |   Tag   |
    |  1 o    |  2 o    |    8 o      |   12 o    |        32 o          |  16 o   |
    +---------+---------+-------------+-----------+----------------------+---------+
    \\_______ En-tête (AAD : authentifié, non chiffré) ______/

* L'en-tête est transmis en clair mais **authentifié** (AAD d'AES-GCM) : modifier
  le numéro de séquence invalide le tag.
* Le numéro de séquence (équivalent de l'ARSN de SDLS) n'est jugé qu'APRÈS
  authentification : un attaquant sans la clé ne peut ni sonder ni faire avancer
  le compteur du satellite.

Ce module est volontairement indépendant du réseau : toute la logique de sécurité
est testable sans ouvrir une seule socket.

AVERTISSEMENT : projet pédagogique « inspiré de » CCSDS SDLS, pas une
implémentation conforme du Blue Book.
"""

from __future__ import annotations

import os
import struct
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --------------------------------------------------------------------------- #
# Constantes du protocole
# --------------------------------------------------------------------------- #
PROTOCOL_VERSION = 1
DEFAULT_SPI = 1  # Security Parameter Index : identifie l'association de sécurité
HEADER_FMT = "!BHQ"  # version (1 o), SPI (2 o), numéro de séquence (8 o)
HEADER_LEN = struct.calcsize(HEADER_FMT)  # 11
NONCE_LEN = 12
TAG_LEN = 16
CMD_LEN = 32
FRAME_LEN = HEADER_LEN + NONCE_LEN + CMD_LEN + TAG_LEN  # 71
KEY_LEN = 32  # AES-256
MAX_SEQ = 2**64 - 1
RECV_BUFFER = 4096  # > FRAME_LEN : une trame trop longue n'est jamais tronquée en trame valide

DEFAULT_PORT_SATELLITE = 5005
DEFAULT_PORT_RELAY = 5004
DEFAULT_KEY_FILE = Path("keys") / "sdls.key"

# Liste blanche des télécommandes que le satellite accepte d'exécuter.
COMMAND_SEQUENCE = ("ORIENT_CAMERA", "FIRE_THRUSTER", "DOWNLOAD_DATA")
COMMANDS = frozenset(COMMAND_SEQUENCE)


class Verdict(str, Enum):
    ACCEPTED = "ACCEPTED"  # authentifiée, fraîche, connue -> exécutée
    REPLAY = "REPLAY"  # authentique mais séquence <= dernière acceptée
    INTEGRITY = "INTEGRITY"  # tag GCM invalide : altérée, bruitée ou forgée
    MALFORMED = "MALFORMED"  # mauvaise taille / version / SPI
    UNKNOWN_COMMAND = "UNKNOWN_COMMAND"  # authentique mais hors liste blanche


@dataclass(frozen=True)
class Result:
    verdict: Verdict
    seq: int | None = None
    command: str | None = None
    detail: str = ""


# --------------------------------------------------------------------------- #
# Gestion de la clé (jamais en dur dans le code)
# --------------------------------------------------------------------------- #
def generate_key_file(path: Path | str = DEFAULT_KEY_FILE, overwrite: bool = False) -> Path:
    """Crée une clé AES-256 aléatoire (hex) avec des droits restreints."""
    path = Path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"{path} existe déjà (utilisez --force pour l'écraser)")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(os.urandom(KEY_LEN).hex() + "\n", encoding="ascii")
    try:
        path.chmod(0o600)
    except OSError:  # pragma: no cover - systèmes de fichiers sans chmod
        pass
    return path


def load_key(path: Path | str | None = None) -> bytes:
    """Charge la clé depuis --key-file, $SDLS_KEY_FILE ou keys/sdls.key."""
    path = Path(path or os.environ.get("SDLS_KEY_FILE") or DEFAULT_KEY_FILE)
    try:
        key = bytes.fromhex(path.read_text(encoding="ascii").strip())
    except FileNotFoundError:
        raise SystemExit(
            f"Clé introuvable : {path}\n"
            f"Générez-la avec :  python keygen.py   (ou pointez --key-file vers la vôtre)"
        )
    except ValueError:
        raise SystemExit(f"Clé invalide dans {path} : 64 caractères hexadécimaux attendus")
    if len(key) != KEY_LEN:
        raise SystemExit(f"Clé invalide dans {path} : {KEY_LEN} octets attendus, {len(key)} trouvés")
    return key


# --------------------------------------------------------------------------- #
# Émission (station au sol)
# --------------------------------------------------------------------------- #
def build_frame(
    key: bytes,
    seq: int,
    command: str,
    spi: int = DEFAULT_SPI,
    nonce: bytes | None = None,
) -> bytes:
    """Construit une trame chiffrée + authentifiée (71 octets)."""
    if not 1 <= seq <= MAX_SEQ:
        raise ValueError(f"seq doit être dans [1, 2^64-1], reçu {seq}")
    raw = command.encode("ascii")  # UnicodeEncodeError (ValueError) si non-ASCII
    if not 0 < len(raw) <= CMD_LEN or b"\x00" in raw:
        raise ValueError(f"commande invalide (1 à {CMD_LEN} caractères ASCII, sans NUL)")
    header = struct.pack(HEADER_FMT, PROTOCOL_VERSION, spi, seq)
    nonce = os.urandom(NONCE_LEN) if nonce is None else nonce
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"nonce de {NONCE_LEN} octets requis")
    plaintext = raw.ljust(CMD_LEN, b"\x00")
    return header + nonce + AESGCM(key).encrypt(nonce, plaintext, header)


def build_insecure_frame(command: str) -> bytes:
    """Étape 1 du projet : télécommande en clair, sans compteur ni signature."""
    return command.encode("ascii")


# --------------------------------------------------------------------------- #
# Réception (satellite)
# --------------------------------------------------------------------------- #
class SecureReceiver:
    """Machine à états du satellite : vérifie, décide, ne lève jamais d'exception.

    Ordre des contrôles (le plus bon marché et le moins informatif d'abord) :
      1. taille, version, SPI        -> MALFORMED
      2. authentification AES-GCM    -> INTEGRITY
      3. fraîcheur (anti-rejeu)      -> REPLAY
      4. liste blanche de commandes  -> UNKNOWN_COMMAND
    """

    def __init__(self, key: bytes, spi: int = DEFAULT_SPI, allowed=COMMANDS):
        if len(key) != KEY_LEN:
            raise ValueError(f"clé de {KEY_LEN} octets requise")
        self._aead = AESGCM(key)
        self.spi = spi
        self.allowed = frozenset(allowed)
        self.last_seq = 0
        self.stats: Counter[Verdict] = Counter()

    def process(self, frame: bytes) -> Result:
        result = self._process(frame)
        self.stats[result.verdict] += 1
        return result

    def _process(self, frame: bytes) -> Result:
        if len(frame) != FRAME_LEN:
            return Result(Verdict.MALFORMED, detail=f"taille {len(frame)} o (attendu {FRAME_LEN})")

        header = frame[:HEADER_LEN]
        nonce = frame[HEADER_LEN : HEADER_LEN + NONCE_LEN]
        ciphertext = frame[HEADER_LEN + NONCE_LEN :]
        version, spi, seq = struct.unpack(HEADER_FMT, header)

        if version != PROTOCOL_VERSION:
            return Result(Verdict.MALFORMED, detail=f"version {version} non supportée")
        if spi != self.spi:
            return Result(Verdict.MALFORMED, detail=f"SPI {spi} inconnu")

        try:
            plaintext = self._aead.decrypt(nonce, ciphertext, header)
        except InvalidTag:
            return Result(Verdict.INTEGRITY, detail="tag AES-GCM invalide")

        # À partir d'ici, la trame est AUTHENTIQUE : seq est digne de confiance.
        if seq <= self.last_seq:
            return Result(
                Verdict.REPLAY,
                seq=seq,
                detail=f"séquence reçue ({seq}) <= dernière acceptée ({self.last_seq})",
            )
        self.last_seq = seq

        try:
            command = plaintext.rstrip(b"\x00").decode("ascii")
        except UnicodeDecodeError:
            return Result(Verdict.MALFORMED, seq=seq, detail="commande non ASCII")
        if command not in self.allowed:
            return Result(Verdict.UNKNOWN_COMMAND, seq=seq, command=command, detail="hors liste blanche")
        return Result(Verdict.ACCEPTED, seq=seq, command=command)


class InsecureReceiver:
    """Satellite VULNÉRABLE (étape 1) : exécute tout ce qui ressemble à une commande."""

    def __init__(self, allowed=COMMANDS):
        self.allowed = frozenset(allowed)
        self.stats: Counter[Verdict] = Counter()

    def process(self, frame: bytes) -> Result:
        try:
            command = frame.decode("ascii").strip()
        except UnicodeDecodeError:
            result = Result(Verdict.MALFORMED, detail="non ASCII")
        else:
            if command in self.allowed:
                result = Result(Verdict.ACCEPTED, command=command, detail="aucune vérification")
            else:
                result = Result(Verdict.UNKNOWN_COMMAND, command=command[:32])
        self.stats[result.verdict] += 1
        return result
