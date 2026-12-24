"""Gateway de notification : un contrat unique, plusieurs canaux interchangeables.

Principe : le pipeline produit des `AlertGroup` (une techno, une vague de CVEs),
le gateway les livre aux canaux actifs et renvoie un recu par canal. Un canal qui
echoue ne bloque jamais les autres, et l'echec est remonte (jamais avale).

Contrat :
    class Notifier(Protocol):
        name: str
        def available(self) -> bool: ...
        def send(self, groups: list[AlertGroup]) -> Receipt: ...

Canaux cables : teams (Adaptive Card), slack (Block Kit), discord (embeds),
mail (SMTP), dryrun (log, tant qu'aucun canal n'est configure).
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field

import httpx

from .. import config

log = logging.getLogger(__name__)


@dataclass
class AlertGroup:
    """Une techno touchee, avec sa vague de CVE du jour.

    Un seul message par (techno, jour) : c est la regle anti-bruit du message.
    """

    techno: str
    priority: str
    window_date: str
    cves: list[dict] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.cves)

    @property
    def max_cvss(self) -> float | None:
        scores = [c["cvss"] for c in self.cves if c.get("cvss") is not None]
        return max(scores) if scores else None

    @property
    def headline(self) -> str:
        n = self.count
        label = "faille critique" if n == 1 else "failles critiques"
        return "%s : %d %s" % (self.techno.upper(), n, label)

    def fixes(self) -> list[str]:
        """Versions de correctif citees dans les enregistrements (best effort)."""
        out = []
        for cve in self.cves:
            for fix in (cve.get("fixed_versions") or []):
                if fix not in out:
                    out.append(fix)
        return out

    def to_dict(self) -> dict:
        return {"techno": self.techno, "priority": self.priority, "date": self.window_date,
                "count": self.count, "max_cvss": self.max_cvss, "headline": self.headline,
                "cves": self.cves}


@dataclass
class Receipt:
    channel: str
    ok: bool
    detail: str = ""
    status_code: int | None = None
    # CVE reellement livrees quand l'envoi en plusieurs messages s'arrete en route.
    delivered: set[str] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {"channel": self.channel, "ok": self.ok, "detail": self.detail,
                "status_code": self.status_code}


class Notifier:
    name = "abstract"

    def available(self) -> bool:
        raise NotImplementedError

    def send(self, groups: list[AlertGroup]) -> Receipt:
        raise NotImplementedError


class DryRunNotifier(Notifier):
    """Canal par defaut : trace ce qui aurait ete envoye, ne sort jamais rien."""

    name = "dryrun"

    def available(self) -> bool:
        return True

    def send(self, groups: list[AlertGroup]) -> Receipt:
        for group in groups:
            log.info("[dryrun] %s | %s | %s", group.priority, group.headline,
                     ", ".join(c["id"] for c in group.cves))
        return Receipt(self.name, True, "tracé dans les logs (%d groupe(s))" % len(groups))


def cve_url(cve_id: str) -> str:
    return "%s/cve/%s" % (config.PUBLIC_BASE_URL.rstrip("/"), cve_id)


def send_in_chunks(name: str, groups: list[AlertGroup], render, post, max_groups: int,
                   max_bytes: int) -> Receipt:
    """Decoupe les groupes en autant de messages que la plateforme l'exige.

    `render(groups)` construit le message, `post(message)` l'envoie et rend
    (ok, detail, code). Au premier echec on s'arrete : le recu dit ce qui est
    parti, le reste sera relance au cycle suivant.
    """
    chunks: list[list[AlertGroup]] = []
    for group in groups:
        candidate = chunks[-1] + [group] if chunks else [group]
        fits = len(candidate) <= max_groups and len(json.dumps(render(candidate)).encode()) <= max_bytes
        if chunks and fits:
            chunks[-1] = candidate
        else:
            chunks.append([group])
    sent: set[str] = set()
    code = None
    for index, chunk in enumerate(chunks):
        ok, detail, code = post(render(chunk))
        if not ok:
            pending = {c["id"] for rest in chunks[index:] for g in rest for c in g.cves}
            return Receipt(name, False, detail, code, sent - pending)
        sent |= {c["id"] for g in chunk for c in g.cves}
    return Receipt(name, True, "livré" if len(chunks) < 2 else "livré en %d messages" % len(chunks), code, sent)


def post_json(url: str, payload: dict) -> tuple[bool, str, int | None]:
    """POST avec trois essais. 429 et 5xx se retentent, les autres 4xx non."""
    last, code = "echec", None
    for attempt in range(3):
        try:
            resp = httpx.post(url, json=payload, timeout=20)
            code = resp.status_code
            if 200 <= code < 300:
                return True, "livré", code
            last = "HTTP %s" % code
            if code < 500 and code != 429:
                return False, last, code
        except Exception as exc:  # noqa: BLE001
            # Le message de httpx contient l'URL, donc le secret : on ne garde que le type.
            last, code = "serveur injoignable (%s)" % type(exc).__name__, None
        time.sleep(1.5 * (attempt + 1))
    return False, last, None


def active_channels() -> list[str]:
    """Canaux qui recevront le prochain message (voir config.NOTIFY_CHANNELS)."""
    listed = [n.strip().lower() for n in (config.NOTIFY_CHANNELS or "").split(",") if n.strip()]
    if not [n for n in listed if n != "dryrun"]:
        listed = ["teams", "slack", "discord", "mail"]
    names = list(dict.fromkeys(listed + sorted(config.UI_CHANNELS)))
    ready = {"teams": config.TEAMS_WEBHOOK_URL, "slack": config.SLACK_WEBHOOK_URL,
             "discord": config.DISCORD_WEBHOOK_URL, "mail": config.SMTP_HOST and config.MAIL_TO}
    return [n for n in names if ready.get(n)]


def build_gateway(channels: list[str] | None = None) -> "Gateway":
    """Gateway des canaux demandes, ou de tous les canaux actifs (repli : dryrun)."""
    from .discord import DiscordNotifier
    from .mail import MailNotifier
    from .slack import SlackNotifier
    from .teams import TeamsNotifier

    registry = {
        "teams": TeamsNotifier,
        "slack": SlackNotifier,
        "discord": DiscordNotifier,
        "mail": MailNotifier,
        "dryrun": DryRunNotifier,
    }
    names = channels if channels is not None else active_channels()
    notifiers: list[Notifier] = []
    for name in names:
        factory = registry.get(name)
        if factory is None:
            log.warning("canal inconnu ignore : %s", name)
            continue
        instance = factory()
        if not instance.available():
            log.warning("canal %s configure mais indisponible (variable manquante), ignore", name)
            continue
        notifiers.append(instance)
    if not notifiers:
        notifiers = [DryRunNotifier()]
    return Gateway(notifiers)


class Gateway:
    def __init__(self, notifiers: list[Notifier]):
        self.notifiers = notifiers

    def channels(self) -> list[dict]:
        return [{"name": n.name, "available": n.available()} for n in self.notifiers]

    def send(self, groups: list[AlertGroup]) -> list[Receipt]:
        """Livre a tous les canaux. Un echec n empeche pas les suivants."""
        if not groups:
            return []
        receipts = []
        for notifier in self.notifiers:
            try:
                receipts.append(notifier.send(groups))
            except Exception as exc:  # noqa: BLE001
                log.exception("canal %s en echec", notifier.name)
                receipts.append(Receipt(notifier.name, False, "exception : %r" % (exc,)))
        return receipts
