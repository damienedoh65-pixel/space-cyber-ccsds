#!/usr/bin/env python3
"""Station au sol : construit, chiffre, signe et émet les télécommandes en UDP."""

from __future__ import annotations

import argparse
import socket
import time
from pathlib import Path

from console import paint, say, setup_utf8
from sdls import (
    COMMAND_SEQUENCE,
    COMMANDS,
    DEFAULT_PORT_SATELLITE,
    build_frame,
    build_insecure_frame,
    load_key,
)


def read_seq_file(path: Path) -> int:
    try:
        return int(path.read_text(encoding="ascii").strip())
    except (FileNotFoundError, ValueError):
        return 0


def write_seq_file(path: Path, seq: int) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(f"{seq}\n", encoding="ascii")
    tmp.replace(path)  # remplacement atomique : pas de compteur à moitié écrit


def main(argv=None) -> int:
    setup_utf8()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=DEFAULT_PORT_SATELLITE, help="5005 = direct, 5004 = via relais")
    p.add_argument("--key-file", help="clé AES-256 (défaut : $SDLS_KEY_FILE ou keys/sdls.key)")
    p.add_argument("--insecure", action="store_true", help="mode VULNÉRABLE (étape 1), sans crypto")
    p.add_argument("--commands", nargs="+", default=list(COMMAND_SEQUENCE), metavar="CMD")
    p.add_argument("--interval", type=float, default=2.0, help="secondes entre deux télécommandes")
    p.add_argument("--start-seq", type=int, default=1, help="premier numéro de séquence")
    p.add_argument(
        "--seq-file",
        type=Path,
        help="fichier persistant du compteur : évite de réutiliser un numéro après un redémarrage",
    )
    args = p.parse_args(argv)

    unknown = [c for c in args.commands if c not in COMMANDS]
    if unknown:
        p.error(f"commande(s) inconnue(s) : {unknown} (valides : {sorted(COMMANDS)})")

    key = None if args.insecure else load_key(args.key_file)
    seq = args.start_seq
    if args.seq_file:
        seq = max(seq, read_seq_file(args.seq_file) + 1)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    target = (args.host, args.port)
    with sock:
        for i, command in enumerate(args.commands):
            if args.insecure:
                frame = build_insecure_frame(command)
                label = "(en clair)"
            else:
                frame = build_frame(key, seq, command)
                label = f"(Seq {seq})"
            sock.sendto(frame, target)
            say(paint(f"[STATION SOL] Télécommande envoyée {label} : {command}  -> {args.host}:{args.port}", "cyan"))
            if args.seq_file and not args.insecure:
                write_seq_file(args.seq_file, seq)
            seq += 1
            if i < len(args.commands) - 1:
                time.sleep(args.interval)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
