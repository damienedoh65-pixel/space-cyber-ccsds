#!/usr/bin/env python3
"""Démo de bout en bout, auto-évaluée : joue les 3 scénarios et vérifie la grille de validation.

    python demo.py              # rapide (rejeu après 1 s)
    python demo.py --realistic  # rejeu après 5 s, comme dans le cahier des charges

Chaque scénario lance les vrais scripts (satellite.py, relay.py, ground_station.py,
attacker.py) comme autant de processus, sur des ports UDP libres et une clé jetable.
Code de sortie 0 si tous les critères passent, 1 sinon.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from console import paint, say, setup_utf8
from sdls import generate_key_file

HERE = Path(__file__).resolve().parent


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def launch(script: str, *args: object) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-u", str(HERE / script), *map(str, args)], cwd=HERE)


def run(script: str, *args: object) -> None:
    subprocess.run([sys.executable, "-u", str(HERE / script), *map(str, args)], cwd=HERE, check=True)


def stop(*procs: subprocess.Popen) -> None:
    for proc in procs:
        proc.terminate()
    for proc in procs:
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:  # pragma: no cover
            proc.kill()


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def title(text: str) -> None:
    say()
    say(paint("═" * 78, "bold"))
    say(paint(f"  {text}", "bold"))
    say(paint("═" * 78, "bold"))


def step(text: str) -> None:
    say(paint(f"\n▶ {text}", "bold"))


def main(argv=None) -> int:
    setup_utf8()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--realistic", action="store_true", help="délai de rejeu de 5 s au lieu de 1 s")
    args = ap.parse_args(argv)
    delay = 5 if args.realistic else 1
    settle = 0.6  # laisse aux processus le temps de se mettre à l'écoute

    results: list[tuple[str, str, bool]] = []
    with tempfile.TemporaryDirectory(prefix="ccsds-demo-") as tmp:
        tmp = Path(tmp)
        key = generate_key_file(tmp / "demo.key")

        # ------------------------------------------------------------------ A
        title("SCÉNARIO A — Liaison NON sécurisée : la faille (étape 1)")
        sat_p, relay_p = free_port(), free_port()
        log, cap = tmp / "a.jsonl", tmp / "a_captures.jsonl"
        sat = launch("satellite.py", "--insecure", "--port", sat_p, "--log-json", log)
        relay = launch("relay.py", "--listen-port", relay_p, "--target-port", sat_p, "--record", cap)
        time.sleep(settle)
        step("La station envoie 3 télécommandes en clair")
        run("ground_station.py", "--insecure", "--port", relay_p, "--interval", 0.3)
        time.sleep(0.4)
        step(f"Le pirate rejoue FIRE_THRUSTER ({delay} s plus tard)")
        run("attacker.py", "--port", sat_p, "--capture", cap, "replay", "--index", 1, "--delay", delay)
        step("Le pirate forge une commande de toutes pièces")
        run("attacker.py", "--port", sat_p, "forge", "--insecure", "--command", "FIRE_THRUSTER")
        time.sleep(0.5)
        stop(sat, relay)
        ev = events(log)
        fired = sum(e["verdict"] == "ACCEPTED" and e["command"] == "FIRE_THRUSTER" for e in ev)
        results.append(("Faille démontrée (étape 1)", "FIRE_THRUSTER exécuté 3 fois (1 légitime + rejeu + forgerie)", fired == 3))

        # ------------------------------------------------------------------ B
        title("SCÉNARIO B — Liaison sécurisée AES-256-GCM + anti-rejeu")
        sat_p, relay_p = free_port(), free_port()
        log, cap = tmp / "b.jsonl", tmp / "b_captures.jsonl"
        sat = launch("satellite.py", "--key-file", key, "--port", sat_p, "--log-json", log)
        relay = launch("relay.py", "--listen-port", relay_p, "--target-port", sat_p, "--record", cap)
        time.sleep(settle)
        step("Test nominal : la station envoie 3 télécommandes chiffrées")
        run("ground_station.py", "--key-file", key, "--port", relay_p, "--interval", 0.3)
        time.sleep(0.4)
        step(f"Test anti-rejeu : le pirate rejoue FIRE_THRUSTER ({delay} s plus tard)")
        run("attacker.py", "--port", sat_p, "--capture", cap, "replay", "--index", 1, "--delay", delay)
        step("Test intégrité : le pirate inverse UN SEUL bit d'une trame capturée")
        run("attacker.py", "--port", sat_p, "--capture", cap, "tamper", "--index", 2, "--bit", 300)
        step("Forgerie : le pirate fabrique une trame sans connaître la clé (seq = 999)")
        run("attacker.py", "--port", sat_p, "forge", "--command", "FIRE_THRUSTER", "--seq", 999)
        time.sleep(0.5)
        step("Après toutes ces attaques, la station légitime continue de fonctionner (seq 4)")
        run("ground_station.py", "--key-file", key, "--port", sat_p, "--start-seq", 4, "--commands", "ORIENT_CAMERA")
        time.sleep(0.5)
        stop(sat, relay)
        ev = events(log)
        accepted = [e["seq"] for e in ev if e["verdict"] == "ACCEPTED"]
        results.append(("Test nominal", "Seq 1, 2, 3 exécutées dans l'ordre", accepted[:3] == [1, 2, 3]))
        results.append(("Test anti-rejeu", "[ALERTE REJEU] sur la trame rejouée", sum(e["verdict"] == "REPLAY" for e in ev) == 1))
        results.append(("Test intégrité (bit-flip)", "[ALERTE SÉCURITÉ] sur trame altérée + forgée", sum(e["verdict"] == "INTEGRITY" for e in ev) == 2))
        results.append(("Pas de déni de service", "La commande légitime Seq 4 passe encore", accepted == [1, 2, 3, 4]))

        # ------------------------------------------------------------------ C
        title("SCÉNARIO C — Bruit spatial : interférence cosmique (bit-flip)")
        sat_p, relay_p = free_port(), free_port()
        log, cap = tmp / "c.jsonl", tmp / "c_captures.jsonl"
        sat = launch("satellite.py", "--key-file", key, "--port", sat_p, "--log-json", log)
        relay = launch(
            "relay.py", "--listen-port", relay_p, "--target-port", sat_p, "--record", cap,
            "--bitflip-prob", 1.0, "--seed", 42,
        )
        time.sleep(settle)
        step("Chaque trame subit une inversion aléatoire d'un bit dans le canal")
        run("ground_station.py", "--key-file", key, "--port", relay_p, "--interval", 0.3)
        time.sleep(0.5)
        step("Le satellite a-t-il survécu ? On lui envoie une trame propre (seq 4)")
        run("ground_station.py", "--key-file", key, "--port", sat_p, "--start-seq", 4, "--commands", "DOWNLOAD_DATA")
        time.sleep(0.5)
        alive = sat.poll() is None
        stop(sat, relay)
        ev = events(log)
        results.append(("Bruit spatial (bit-flip)", "3 trames bruitées détectées via le tag GCM, sans crash", alive and sum(e["verdict"] == "INTEGRITY" for e in ev) == 3))
        results.append(("Reprise après bruit", "La trame propre Seq 4 est acceptée", [e["seq"] for e in ev if e["verdict"] == "ACCEPTED"] == [4]))

    title("GRILLE D'AUTO-ÉVALUATION")
    width = max(len(r[0]) for r in results)
    for name, expected, ok in results:
        badge = paint(" PASS ", "green") if ok else paint(" FAIL ", "red")
        say(f"  [{badge}] {name.ljust(width)}  {expected}")
    passed = sum(ok for *_, ok in results)
    say(f"\n  {passed}/{len(results)} critères validés")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
