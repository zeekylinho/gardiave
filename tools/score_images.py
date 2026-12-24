"""Redessine les images de la carte Teams dans app/notify/assets/score.

A relancer si un palier, une couleur ou un libelle change :
    pip install pillow && python -m tools.score_images
Pillow ne sert qu'ici : l'application lit les images, elle n'a pas a l'embarquer.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

from app.notify.score_image import FOLDER, name
from app.scoring import severity

# Montserrat ExtraBold, reduite aux signes ecrits ici (OFL, voir OFL.txt).
FONT = Path(__file__).parent / "montserrat-800-score.ttf"
NAVY, WHITE, YELLOW = "#00203f", "#ffffff", "#e1cf17"
LEVELS = {  # memes couleurs que ui/src/styles.css
    "critical": ("#d92d34", WHITE, "Critique"),
    "high": ("#f5862a", NAVY, "Élevée"),
    "medium": (YELLOW, NAVY, "Moyenne"),
    "low": ("#8fcbff", NAVY, "Faible"),
    "none": ("#dce6f0", NAVY, "Sans score"),
}
SIDE = 216  # affichee a 88 px : nette sur les ecrans denses


def save(image: Image.Image, filename: str) -> None:
    image.quantize(32).save(FOLDER / filename, "PNG", optimize=True)


def score(cvss: float | None, kev: bool) -> Image.Image:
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
    return image


def logo() -> Image.Image:
    image = Image.new("RGBA", (96, 96), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((0, 0, 95, 95), 16, fill=NAVY)
    draw.polygon([(48, 16), (76, 35), (76, 80), (20, 80), (20, 35)], fill=YELLOW)
    draw.rounded_rectangle((35, 40, 61, 92), 13, fill=NAVY)
    return image


if __name__ == "__main__":
    save(logo(), "logo.png")
    for value in [None, *(n / 10 for n in range(101))]:
        for exploited in (False, True):
            save(score(value, exploited), name(value, exploited))
