"""Le bloc score des alertes, dessine pour les cartes Teams.

Une Adaptive Card n'accepte ni police ni couleur libres : le seul moyen d'y
retrouver le bloc de l'interface est une image. Elle voyage dans le message
(data URI) : Teams n'a donc pas a joindre Gardiave, souvent sur un reseau interne.
"""
from __future__ import annotations

import base64
import io
from functools import lru_cache
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from ..scoring import severity

# Montserrat ExtraBold, reduite aux signes ecrits ici (OFL, voir assets/OFL.txt).
FONT = Path(__file__).parent / "assets" / "montserrat-800-score.ttf"
NAVY, WHITE, YELLOW = "#00203f", "#ffffff", "#e1cf17"
LEVELS = {  # memes couleurs que ui/src/styles.css
    "critical": ("#d92d34", WHITE, "Critique"),
    "high": ("#f5862a", NAVY, "Élevée"),
    "medium": (YELLOW, NAVY, "Moyenne"),
    "low": ("#8fcbff", NAVY, "Faible"),
    "none": ("#dce6f0", NAVY, "Sans score"),
}
SIDE = 216  # affichee a 88 px : nette sur les ecrans denses


def _data_uri(image: Image.Image) -> str:
    out = io.BytesIO()
    image.quantize(32).save(out, "PNG", optimize=True)
    return "data:image/png;base64," + base64.b64encode(out.getvalue()).decode()


@lru_cache(maxsize=256)
def score(cvss: float | None, kev: bool) -> str:
    background, ink, label = LEVELS[severity(cvss)]
    image = Image.new("RGBA", (SIDE, SIDE), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, SIDE - 1, SIDE - 1), 14, fill=background)

    def write(text: str, size: int, y: int) -> None:
        draw.text((SIDE / 2, y), text, font=ImageFont.truetype(str(FONT), size), fill=ink, anchor="mm")

    write(label, 29, 38)
    write("?" if cvss is None else "%.1f" % cvss, 82, 110 if kev else 122)
    if kev:
        write("Exploitée", 29, 180)
    return _data_uri(image)


@lru_cache(maxsize=1)
def logo() -> str:
    image = Image.new("RGBA", (96, 96), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, 95, 95), 16, fill=NAVY)
    draw.polygon([(48, 16), (76, 35), (76, 80), (20, 80), (20, 35)], fill=YELLOW)
    draw.rounded_rectangle((35, 40, 61, 92), 13, fill=NAVY)
    return _data_uri(image)
