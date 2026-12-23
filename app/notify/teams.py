"""Adaptive Card Teams via le trigger Workflows « When a Teams webhook request is received ».

Les Office 365 Connectors (webhook.office.com) ont ete retires en mai 2026 : on
poste un Adaptive Card au webhook Workflows, pas un MessageCard.
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, send_in_chunks

PRIORITY_COLOR = {"P0": "attention", "P1": "warning", "P2": "default"}


def card_for(groups: list[AlertGroup]) -> dict:
    """Une Adaptive Card : un bloc par techno, un fait par CVE (limite a 10)."""
    blocks = []
    for group in groups:
        facts = []
        for cve in group.cves[:10]:
            cvss = "%.1f" % cve["cvss"] if cve.get("cvss") is not None else "n/a"
            epss = "%.3f" % cve["epss"] if cve.get("epss") is not None else "n/a"
            facts.append({"title": cve["id"], "value": "%sCVSS %s · EPSS %s · %s · [ouvrir](%s)"
                          % ("**aggravée** · " if cve.get("escalated") else "", cvss, epss,
                             (cve.get("title") or "")[:80], cve_url(cve["id"]))})
        if group.count > 10:
            facts.append({"title": "…", "value": "%d de plus dans l'interface" % (group.count - 10)})
        header = group.headline
        fixes = group.fixes()
        if fixes:
            header += ", correctif %s" % ", ".join(fixes[:5])
        blocks.append({
            "type": "Container",
            "style": PRIORITY_COLOR.get(group.priority, "default"),
            "items": [
                {"type": "TextBlock", "text": "%s %s" % (group.priority, header),
                 "weight": "Bolder", "size": "Medium", "wrap": True},
                {"type": "FactSet", "facts": facts},
            ],
        })
    total = sum(g.count for g in groups)
    return {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "body": [
            {"type": "TextBlock", "text": "Gardiave : %d groupe(s), %d CVE" % (len(groups), total),
             "size": "Large", "weight": "Bolder", "wrap": True},
        ] + blocks,
        "actions": [{"type": "Action.OpenUrl", "title": "Traiter dans Gardiave",
                     "url": config.PUBLIC_BASE_URL.rstrip("/") + "/alertes"}],
    }


class TeamsNotifier(Notifier):
    name = "teams"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.TEAMS_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        # Teams refuse un message au-delà de 28 Ko : on découpe avant.
        return send_in_chunks(
            self.name, groups,
            lambda part: {"type": "message",
                          "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                           "contentUrl": None, "content": card_for(part)}]},
            lambda payload: post_json(self.webhook_url, payload), max_groups=20, max_bytes=24_000)
