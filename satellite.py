#!/usr/bin/env python3
"""Satellite en orbite : écoute les télécommandes UDP, vérifie, exécute ou bloque."""

from __future__ import annotations

import argparse
import json
import signal
import socket
import threading
from datetime import datetime, timezone

from console import paint, say, setup_utf8
from sdls import (
    DEFAULT_PORT_SATELLITE,
    RECV_BUFFER,
    InsecureReceiver,
    SecureReceiver,
    Verdict,
    load_key,
)


def render(result, insecure: bool) -> str:
    v = result.verdict
    if v is Verdict.ACCEPTED and insecure:
        return paint(f"[VULNÉRABLE] Commande exécutée SANS aucune vérification : {result.command}", "yellow")
    if v is Verdict.ACCEPTED:
        return paint(f"[OK - SEQ {result.seq}] Commande authentifiée exécutée : {result.command}", "green")
    if v is Verdict.REPLAY:
        return paint(f"[ALERTE REJEU] Paquet bloqué ! {result.detail[0].upper()}{result.detail[1:]}", "red")
    if v is Verdict.INTEGRITY:
        return paint("[ALERTE SÉCURITÉ] Trame corrompue ou signature invalide rejetée !", "red")
    if v is Verdict.UNKNOWN_COMMAND:
        return paint(f"[COMMANDE REFUSÉE] {result.command!r} : {result.detail or 'inconnue'}", "magenta")
    return paint(f"[TRAME INVALIDE] {result.detail}", "magenta")


def main(argv=None) -> int:
    setup_utf8()
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=DEFAULT_PORT_SATELLITE)
    p.add_argument("--key-file", help="clé AES-256 (défaut : $SDLS_KEY_FILE ou keys/sdls.key)")
    p.add_argument("--insecure", action="store_true", help="mode VULNÉRABLE (étape 1), sans crypto")
    p.add_argument("--log-json", help="journal d'événements JSON Lines (un événement par trame)")
    p.add_argument("--max-frames", type=int, default=0, help="s'arrêter après N trames (0 = illimité)")
    args = p.parse_args(argv)

    receiver = InsecureReceiver() if args.insecure else SecureReceiver(load_key(args.key_file))

    stop = threading.Event()
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    sock.settimeout(0.25)  # réveil régulier pour réagir à SIGINT/SIGTERM
    log = open(args.log_json, "a", encoding="utf-8") if args.log_json else None

    mode = "VULNÉRABLE (aucune sécurité)" if args.insecure else "sécurisé (AES-256-GCM + anti-rejeu)"
    say(f"[SATELLITE] En orbite sur {args.host}:{args.port} — mode {mode}. En attente de télécommandes...")

    seen = 0
    try:
        while not stop.is_set():
            try:
                frame, addr = sock.recvfrom(RECV_BUFFER)
            except socket.timeout:
                continue
            result = receiver.process(frame)
            say(render(result, args.insecure))
            if log:
                log.write(
                    json.dumps(
                        {
                            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                            "src": f"{addr[0]}:{addr[1]}",
                            "verdict": result.verdict.value,
                            "seq": result.seq,
                            "command": result.command,
                            "detail": result.detail,
                        }
                    )
                    + "\n"
                )
                log.flush()
            seen += 1
            if args.max_frames and seen >= args.max_frames:
                break
    finally:
        sock.close()
        if log:
            log.close()
        summary = ", ".join(f"{v.value}={n}" for v, n in sorted(receiver.stats.items())) or "aucune trame"
        say(f"[SATELLITE] Fin de session — bilan : {summary}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
