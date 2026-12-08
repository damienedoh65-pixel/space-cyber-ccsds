#!/usr/bin/env python3
"""Génère la clé secrète partagée AES-256 (station au sol <-> satellite)."""

from __future__ import annotations

import argparse

from console import say, setup_utf8
from sdls import DEFAULT_KEY_FILE, generate_key_file


def main(argv=None) -> int:
    setup_utf8()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(DEFAULT_KEY_FILE), help="fichier de sortie")
    parser.add_argument("--force", action="store_true", help="écraser une clé existante")
    args = parser.parse_args(argv)
    try:
        path = generate_key_file(args.out, overwrite=args.force)
    except FileExistsError as exc:
        say(f"[KEYGEN] {exc}")
        return 1
    say(f"[KEYGEN] Clé AES-256 générée : {path}  (ne jamais la committer !)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
