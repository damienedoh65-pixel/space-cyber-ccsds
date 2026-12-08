"""Petits utilitaires d'affichage terminal (couleurs optionnelles, UTF-8 sûr)."""

from __future__ import annotations

import os
import sys

_COLORS = {
    "green": "32",
    "red": "31",
    "yellow": "33",
    "cyan": "36",
    "magenta": "35",
    "grey": "90",
    "bold": "1",
}


def setup_utf8() -> None:
    """Évite les UnicodeEncodeError sur les consoles Windows / redirections CI."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):  # pragma: no cover
            pass


def _use_color() -> bool:
    return sys.stdout.isatty() and "NO_COLOR" not in os.environ


def paint(text: str, color: str) -> str:
    if not _use_color():
        return text
    return f"\033[{_COLORS[color]}m{text}\033[0m"


def say(text: str = "") -> None:
    print(text, flush=True)
