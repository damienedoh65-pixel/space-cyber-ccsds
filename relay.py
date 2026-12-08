#!/usr/bin/env python3
"""Canal radio simulé : relaie les trames, les enregistre et peut les bruiter.

* enregistre chaque trame vue passer (c'est ce que « entend » un pirate à l'écoute) ;
* mode « interférence cosmique » : inverse 1 bit aléatoire avec une probabilité donnée.
"""

from __future__ import annotations

import argparse
import json
import random
import signal
import socket
import threading
import time

from console import paint, say, setup_utf8
from sdls import DEFAULT_PORT_RELAY, DEFAULT_PORT_SATELLITE, RECV_BUFFER


def flip_bit(frame: bytes, bit_index: int) -> bytes:
    """Retourne une copie de `frame` dont le bit `bit_index` (0 = MSB du 1er octet) est inversé."""
    if not 0 <= bit_index < len(frame) * 8:
        raise IndexError("bit hors trame")
    data = bytearray(frame)
    data[bit_index // 8] ^= 0x80 >> (bit_index % 8)
    return bytes(data)


def cosmic_interference(frame: bytes, rng: random.Random) -> tuple[bytes, int]:
    """Inverse un bit choisi uniformément dans la trame. Retourne (trame bruitée, index du bit)."""
    bit = rng.randrange(len(frame) * 8)
    return flip_bit(frame, bit), bit


def main(argv=None) -> int:
    setup_utf8()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--listen-port", type=int, default=DEFAULT_PORT_RELAY)
    p.add_argument("--target-port", type=int, default=DEFAULT_PORT_SATELLITE)
    p.add_argument("--bitflip-prob", type=float, default=0.0, help="probabilité (0..1) d'inverser 1 bit par trame")
    p.add_argument("--seed", type=int, help="graine du générateur aléatoire (démos reproductibles)")
    p.add_argument("--record", default="captures.jsonl", help="fichier des trames capturées (JSON Lines)")
    p.add_argument("--max-frames", type=int, default=0, help="s'arrêter après N trames (0 = illimité)")
    args = p.parse_args(argv)
    if not 0.0 <= args.bitflip_prob <= 1.0:
        p.error("--bitflip-prob doit être dans [0, 1]")

    rng = random.Random(args.seed)
    stop = threading.Event()
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())

    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind((args.host, args.listen_port))
    rx.settimeout(0.25)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    mode = f"interférence cosmique p={args.bitflip_prob}" if args.bitflip_prob else "canal propre"
    say(f"[RELAIS] :{args.listen_port} -> :{args.target_port} — {mode} — captures : {args.record}")

    index = 0
    with open(args.record, "w", encoding="utf-8") as rec:
        try:
            while not stop.is_set():
                try:
                    frame, _ = rx.recvfrom(RECV_BUFFER)
                except socket.timeout:
                    continue
                rec.write(
                    json.dumps({"index": index, "ts": time.time(), "len": len(frame), "hex": frame.hex()}) + "\n"
                )
                rec.flush()

                out = frame
                if args.bitflip_prob and rng.random() < args.bitflip_prob:
                    out, bit = cosmic_interference(frame, rng)
                    say(paint(f"[RELAIS] Trame #{index} : INTERFÉRENCE COSMIQUE — bit {bit} inversé (octet {bit // 8})", "yellow"))
                else:
                    say(paint(f"[RELAIS] Trame #{index} ({len(frame)} o) relayée intacte", "grey"))
                tx.sendto(out, (args.host, args.target_port))
                index += 1
                if args.max_frames and index >= args.max_frames:
                    break
        finally:
            rx.close()
            tx.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
