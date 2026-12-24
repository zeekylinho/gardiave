"""Le bloc score des alertes, en image pour les cartes Teams.

Une Adaptive Card n'accepte ni police ni couleur libres : le seul moyen d'y
retrouver le bloc de l'interface est une image. Elle voyage dans le message
(data URI) : Teams n'a donc pas a joindre Gardiave, souvent sur un reseau interne.
Les images sont dessinees a l'avance par tools/score_images.py.
"""
from __future__ import annotations

import base64
from functools import lru_cache
from pathlib import Path

FOLDER = Path(__file__).parent / "assets" / "score"


def name(cvss: float | None, kev: bool) -> str:
    return "%s%s.png" % ("inconnu" if cvss is None else "%.1f" % cvss, "-kev" if kev else "")


@lru_cache(maxsize=256)
def _data_uri(filename: str) -> str:
    return "data:image/png;base64," + base64.b64encode((FOLDER / filename).read_bytes()).decode()


def score(cvss: float | None, kev: bool) -> str:
    return _data_uri(name(cvss, kev))


def logo() -> str:
    return _data_uri("logo.png")
