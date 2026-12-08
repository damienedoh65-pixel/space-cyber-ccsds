#!/usr/bin/env python3
"""Pirate : rejoue, altère ou forge des trames pour attaquer la liaison montante.

Prérequis : avoir laissé tourner relay.py pour disposer de captures (captures.jsonl).

    python attacker.py list
    python attacker.py replay --index 1 --delay 5      # rejeu 5 s plus tard
    python attacker.py tamper --index 1 --bit 300      # altération d'un seul bit
    python attacker.py forge  --command FIRE_THRUSTER  # forgerie sans connaître la clé
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import time

from console import paint, say, setup_utf8
from relay import flip_bit
from sdls import COMMANDS, DEFAULT_PORT_SATELLITE, build_frame, build_insecure_frame


def load_captures(path: str) -> list[bytes]:
    try:
        with open(path, encoding="utf-8") as fh:
            return [bytes.fromhex(json.loads(line)["hex"]) for line in fh if line.strip()]
    except FileNotFoundError:
        raise SystemExit(f"Aucune capture : {path} introuvable. Lancez d'abord relay.py puis ground_station.py.")


def pick(captures: list[bytes], index: int) -> bytes:
    if not 0 <= index < len(captures):
        raise SystemExit(f"Index {index} invalide : {len(captures)} trame(s) capturée(s)")
    return captures[index]


def main(argv=None) -> int:
    setup_utf8()
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=DEFAULT_PORT_SATELLITE, help="le pirate émet directement vers le satellite")
    p.add_argument("--capture", default="captures.jsonl")
    sub = p.add_subparsers(dest="mode", required=True)

    sub.add_parser("list", help="afficher les trames interceptées")

    r = sub.add_parser("replay", help="rejouer une trame capturée telle quelle")
    r.add_argument("--index", type=int, required=True)
    r.add_argument("--delay", type=float, default=5.0, help="secondes d'attente avant le rejeu")
    r.add_argument("--count", type=int, default=1, help="nombre de rejeux")

    t = sub.add_parser("tamper", help="inverser un bit d'une trame capturée puis l'émettre")
    t.add_argument("--index", type=int, required=True)
    t.add_argument("--bit", type=int, default=300, help="index du bit à inverser")

    f = sub.add_parser("forge", help="fabriquer une trame sans connaître la clé")
    f.add_argument("--command", default="FIRE_THRUSTER", choices=sorted(COMMANDS))
    f.add_argument("--seq", type=int, default=999, help="numéro de séquence que le pirate espère « supérieur »")
    f.add_argument("--insecure", action="store_true", help="forger une trame en clair (satellite vulnérable)")

    args = p.parse_args(argv)
    target = (args.host, args.port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    with sock:
        if args.mode == "list":
            for i, frame in enumerate(load_captures(args.capture)):
                say(f"#{i:<3} {len(frame):>3} o  {frame.hex()[:48]}{'…' if len(frame) > 24 else ''}")
            return 0

        if args.mode == "replay":
            frame = pick(load_captures(args.capture), args.index)
            say(paint(f"[PIRATE] Trame #{args.index} capturée. Rejeu dans {args.delay:g} s...", "red"))
            for _ in range(args.count):
                time.sleep(args.delay)
                sock.sendto(frame, target)
                say(paint(f"[PIRATE] Trame #{args.index} REJOUÉE vers {args.host}:{args.port}", "red"))
        elif args.mode == "tamper":
            frame = pick(load_captures(args.capture), args.index)
            bit = args.bit % (len(frame) * 8)
            sock.sendto(flip_bit(frame, bit), target)
            say(paint(f"[PIRATE] Trame #{args.index} ALTÉRÉE (bit {bit}) et émise vers {args.host}:{args.port}", "red"))
        elif args.mode == "forge":
            if args.insecure:
                frame = build_insecure_frame(args.command)
            else:
                frame = build_frame(os.urandom(32), args.seq, args.command)  # mauvaise clé : le pirate n'a pas la vraie
            sock.sendto(frame, target)
            say(paint(f"[PIRATE] Trame FORGÉE ({args.command}) émise vers {args.host}:{args.port}", "red"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
