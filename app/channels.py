"""Configuration des canaux de notification, stockee en base et gerable en UI.

Avant, un canal se configurait uniquement par variable d'environnement, donc un
redemarrage pour chaque essai. Maintenant l'UI peut lier un webhook, le tester,
le desactiver, sans toucher au conteneur.

Les webhooks sont des secrets : ils sont chiffres au repos (PBKDF2 + Fernet) avec
une cle derivee de SECRET_KEY, ou de ADMIN_PASSWORD si elle est vide.
"""
from __future__ import annotations

import base64
import hashlib
import logging

from . import config, db

log = logging.getLogger(__name__)

# Les canaux proposes dans l'UI, avec leur libelle et ce qu'il faut fournir.
CHANNELS = [
    {"key": "teams", "label": "Microsoft Teams", "kind": "webhook",
     "hint": "Workflows > « Publier dans un canal lorsqu'une demande de webhook est reçue »"},
    {"key": "slack", "label": "Slack", "kind": "webhook",
     "hint": "App Slack > Incoming Webhooks > Add New Webhook to Workspace"},
    {"key": "discord", "label": "Discord", "kind": "webhook",
     "hint": "Paramètres du salon > Intégrations > Webhooks > Nouveau webhook"},
    {"key": "mail", "label": "E-mail", "kind": "smtp",
     "hint": "Relais SMTP, expéditeur et destinataire"},
]

SETTING_KEYS = {
    "teams": "channel.teams.webhook",
    "slack": "channel.slack.webhook",
    "discord": "channel.discord.webhook",
    "mail_to": "channel.mail.to",
    "schedule": "cycle.schedule",
}


def _fernet(secret: str | None = None):
    """Retourne un Fernet derive de la cle, ou None si indisponible."""
    try:
        from cryptography.fernet import Fernet
    except Exception:  # noqa: BLE001
        return None
    secret = secret or config.SECRET_KEY or config.ADMIN_PASSWORD
    if not secret:
        return None
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode(),
                                 b"gardiave-settings-v1", 200_000)
    return Fernet(base64.urlsafe_b64encode(digest))


def seal(value: str) -> str:
    """Chiffre une valeur sensible avant stockage.

    Sans ADMIN_PASSWORD, on ne peut pas chiffrer (pas de cle) et stocker un HMAC
    donnerait un webhook qui ne peut plus jamais etre utilise : l'UI dirait
    « lie » puis echouerait a l'envoi. On refuse donc explicitement, et
    l'utilisateur est envoye configure son mot de passe admin.
    """
    if not value:
        return ""
    fernet = _fernet()
    if fernet is None:
        raise ValueError("ADMIN_PASSWORD est requis pour enregistrer un webhook "
                         "(il sert de clé de chiffrement)")
    return "fernet:" + fernet.encrypt(value.encode()).decode()


def unseal(stored: str) -> str:
    """Dechiffre une valeur stockee. Retourne '' si impossible."""
    if not stored:
        return ""
    if stored.startswith("unsealed:"):
        return ""
    if stored.startswith("fernet:"):
        # Les deux cles : ajouter SECRET_KEY apres coup ne doit pas delier les canaux.
        for secret in (config.SECRET_KEY, config.ADMIN_PASSWORD):
            fernet = _fernet(secret) if secret else None
            if fernet is None:
                continue
            try:
                return fernet.decrypt(stored[len("fernet:"):].encode()).decode()
            except Exception:  # noqa: BLE001
                continue
        log.warning("impossible de dechiffrer un secret (mot de passe change ?)")
        return ""
    return stored  # valeur posee a la main, non chiffree


def channel_status(con) -> list[dict]:
    """Etat de chaque canal : lie ou non, depuis quelle source, et reellement actif."""
    from .notify import active_channels

    active = active_channels()
    out = []
    for channel in CHANNELS:
        key = channel["key"]
        broken = False
        if key == "mail":
            linked = bool(config.SMTP_HOST and config.MAIL_TO)
            source = ("ui" if "mail" in config.UI_CHANNELS else "env") if linked else None
        else:
            stored = db.get_setting(con, SETTING_KEYS[key])
            linked = bool(unseal(stored) if stored else "")
            source = "ui" if stored else None
            broken = bool(stored) and not linked  # enregistre, mais cle changee
            if not linked:
                env_value = getattr(config, "%s_WEBHOOK_URL" % key.upper(), "")
                if env_value:
                    linked, source = True, "env"
        out.append({**channel, "linked": linked, "source": source, "broken": broken,
                    "active": linked and key in active})
    return out


def set_channel(con, key: str, webhook: str) -> None:
    if key not in SETTING_KEYS or key == "mail_to":
        raise ValueError("canal inconnu : %s" % key)
    db.set_setting(con, SETTING_KEYS[key], seal(webhook.strip()))


def clear_channel(con, key: str) -> None:
    """Delie un canal : on efface la base ET la valeur injectee dans la config.

    Sans l'effacement en memoire, un canal delie depuis l'UI resterait « connecte »
    jusqu'au redemarrage, parce que `_fernet` a deja ecrit dans config.
    """
    if key == "mail":
        db.set_setting(con, SETTING_KEYS["mail_to"], "")
        db.set_setting(con, "config.MAIL_TO", "")
        config.MAIL_TO = ""
        config.UI_CHANNELS.discard("mail")
        return
    db.set_setting(con, SETTING_KEYS[key], "")
    config.UI_CHANNELS.discard(key)
    if key in ("teams", "slack", "discord"):
        setattr(config, "%s_WEBHOOK_URL" % key.upper(), "")


def apply_to_config(con) -> None:
    """Injecte les webhooks stockes dans la config du process.

    Appele au demarrage et apres chaque modification depuis l'UI : le gateway
    lit `config.TEAMS_WEBHOOK_URL` etc., dont la valeur vient de l'environnement
    par defaut. La base gagne sur l'environnement quand elle est renseignee.
    """
    for key in ("teams", "slack", "discord"):
        stored = db.get_setting(con, SETTING_KEYS[key])
        value = unseal(stored) if stored else ""
        if value:
            setattr(config, "%s_WEBHOOK_URL" % key.upper(), value)
            config.UI_CHANNELS.add(key)
    mail_to = db.get_setting(con, SETTING_KEYS["mail_to"]) or ""
    if mail_to:
        config.MAIL_TO = mail_to


# --- frequence du cycle ----------------------------------------------------

SCHEDULES = [
    ("1m", "Toutes les minutes", 1),
    ("5m", "Toutes les 5 minutes", 5),
    ("15m", "Toutes les 15 minutes", 15),
    ("1h", "Toutes les heures", 60),
    ("2h", "Toutes les 2 heures", 120),
    ("1d", "Une fois par jour", 1440),
    ("1w", "Une fois par semaine", 10080),
]
SCHEDULE_MINUTES = {key: minutes for key, _, minutes in SCHEDULES}


def get_schedule(con) -> str:
    value = (db.get_setting(con, SETTING_KEYS["schedule"]) or config.SCHEDULE_KEY).strip()
    return value if value in SCHEDULE_MINUTES else "1h"


def set_schedule(con, key: str) -> str:
    if key not in SCHEDULE_MINUTES:
        raise ValueError("fréquence inconnue : %s" % key)
    db.set_setting(con, SETTING_KEYS["schedule"], key)
    return key
