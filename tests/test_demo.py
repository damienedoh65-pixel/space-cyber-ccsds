"""Test d'intégration : la démo complète (vrais processus, vraies sockets UDP) doit être 100 % verte."""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_full_demo_passes():
    proc = subprocess.run(
        [sys.executable, "demo.py"], cwd=ROOT, capture_output=True, text=True, timeout=120, encoding="utf-8"
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "7/7 critères validés" in proc.stdout
