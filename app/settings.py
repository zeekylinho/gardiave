"""Reglages modifiables dans l'interface.

Le `.env` donne la valeur de depart, la base gagne quand un reglage y est
enregistre. Tout passe par `config`, que le reste du code lit deja.
"""
from __future__ import annotations

import re

from . import channels, config, db, scheduler

PREFIX = "config."


def _number(low, high, scale=1, unit=""):
    """`scale` et `unit` : ce que l'interface affiche, pour que l'erreur parle la même langue."""
    def check(value):
        try:
            number = float(value)
        except (TypeError, ValueError):
            raise ValueError("un nombre est attendu") from None
        if not low <= number <= high:
            raise ValueError("doit être compris entre %g et %g%s" % (low * scale, high * scale, unit))
        return number
    return check


def _bool(value):
    return value in (True, 1, "1", "true", "True")


def _port(value):
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError("port invalide")
    return number


def _hours(value):
    scheduler.parse_hours(str(value))
    return str(value)


def _days(value):
    scheduler.parse_days(str(value))
    return str(value).lower()


def _emails(value):
    text = str(value).strip()
    for address in filter(None, (a.strip() for a in text.split(","))):
        if not re.match(r"^[^@\s]+@[^@\s]+$", address):
            raise ValueError("adresse invalide : %s" % address)
    return text


def _host(value):
    text = str(value).strip()
    if re.search(r"[\s/]", text):
        raise ValueError("nom d'hôte invalide")
    return text


def _url(value):
    text = str(value).strip().rstrip("/")
    if not re.match(r"^https?://[^\s/]+", text):
        raise ValueError("doit commencer par http:// ou https://")
    return text


# cle de config -> controle. L'ordre est celui de l'interface.
FIELDS = {
    "EPSS_P0": _number(0, 1, 100, " %"), "EPSS_P1": _number(0, 1, 100, " %"),
    "CVSS_P0": _number(0, 10), "CVSS_P1": _number(0, 10),
    "CVE_MATURE_HOURS": _number(0, 720), "NEW_WINDOW_HOURS": _number(24, 8760, 1 / 24, " jours"),
    "SCHEDULE_HOURS": _hours, "SCHEDULE_DAYS": _days, "PUSH_P0_ANYTIME": _bool,
    "PUBLIC_BASE_URL": _url,
    "SMTP_HOST": _host, "SMTP_PORT": _port, "SMTP_STARTTLS": _bool,
    "SMTP_USER": lambda v: str(v).strip(), "SMTP_PASSWORD": str,
    "MAIL_FROM": _emails, "MAIL_TO": _emails,
}
SECRETS = {"SMTP_PASSWORD"}
LABELS = {
    "EPSS_P0": "Risque EPSS de P0", "EPSS_P1": "Risque EPSS de P1",
    "CVSS_P0": "Gravité CVSS de P0", "CVSS_P1": "Gravité CVSS de P1",
    "CVE_MATURE_HOURS": "CVE mûre", "NEW_WINDOW_HOURS": "Fenêtre d'alerte",
    "PUBLIC_BASE_URL": "Adresse de Gardiave", "SMTP_HOST": "Serveur", "SMTP_PORT": "Port",
    "MAIL_FROM": "Expéditeur", "MAIL_TO": "Destinataires",
    "SCHEDULE_HOURS": "Heures des P1", "SCHEDULE_DAYS": "Jours des P1", "PUSH_P0_ANYTIME": "P0 à toute heure",
    "SMTP_USER": "Compte SMTP", "SMTP_PASSWORD": "Mot de passe SMTP", "SMTP_STARTTLS": "STARTTLS",
}
LIMITS = ("EPSS_P0", "EPSS_P1", "CVSS_P0", "CVSS_P1")


def clean(values: dict) -> dict:
    """Controle un lot de reglages. ValueError avec le nom du champ fautif."""
    out = {}
    for key, raw in values.items():
        if key not in FIELDS:
            raise ValueError("réglage inconnu : %s" % key)
        try:
            out[key] = FIELDS[key](raw)
        except (TypeError, ValueError) as exc:
            raise ValueError("%s : %s" % (LABELS.get(key, key), exc)) from exc
    merged = {k: out.get(k, getattr(config, k)) for k in LIMITS}
    for metric in ("EPSS", "CVSS"):
        if merged[metric + "_P1"] > merged[metric + "_P0"]:
            raise ValueError("%s : le seuil P1 doit rester sous le seuil P0" % metric)
    return out


def current() -> dict:
    """Valeurs en vigueur. Un secret n'est jamais renvoye, on dit seulement s'il existe."""
    out = {key: getattr(config, key) for key in FIELDS if key not in SECRETS}
    out["SMTP_PASSWORD_SET"] = bool(config.SMTP_PASSWORD)
    return out


def save(con, values: dict) -> dict:
    checked = clean(values)
    for key, value in checked.items():
        stored = channels.seal(value) if key in SECRETS else value
        db.set_setting(con, PREFIX + key, stored)
    apply(con)
    return current()


def apply(con) -> None:
    """Injecte les reglages enregistres dans la config du process."""
    rows = con.execute("SELECT key, value FROM settings WHERE key LIKE 'config.%'").fetchall()
    for row in rows:
        key = row["key"][len(PREFIX):]
        if key not in FIELDS:
            continue
        value = channels.unseal(row["value"]) if key in SECRETS else row["value"]
        setattr(config, key, FIELDS[key](value))
        if key in ("SMTP_HOST", "MAIL_TO"):
            config.UI_CHANNELS.add("mail")
