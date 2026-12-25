"""Adaptive Card Teams via le trigger Workflows « When a Teams webhook request is received ».

Les Office 365 Connectors (webhook.office.com) ont ete retires en mai 2026 : on
poste un Adaptive Card au webhook Workflows, pas un MessageCard.
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, score_image, send_in_chunks, wording


def _text(text: str, **style) -> dict:
    return {"type": "TextBlock", "text": text, "wrap": True, **style}


def _link(cve_id: str) -> str:
    return "[%s](%s)" % (cve_id, cve_url(cve_id))


def _block(group: AlertGroup) -> dict:
    kev, fix = wording.exploited(group), wording.fix(group)
    return {
        "type": "ColumnSet", "separator": True, "spacing": "Medium",
        "columns": [
            {"type": "Column", "width": "auto", "items": [{
                "type": "Image", "url": score_image.score(group.max_cvss, kev), "width": "88px",
                "altText": "CVSS %s%s" % (wording.score(group), ", exploitée" if kev else "")}]},
            {"type": "Column", "width": "stretch", "verticalContentAlignment": "Center", "items": [
                _text(wording.plain(group.techno).upper(), weight="Bolder", size="Medium"),
                _text(wording.title(group), spacing="None", maxLines=2),
                *([_text(fix, weight="Bolder", color="Accent", spacing="Small")] if fix else
                  [_text(wording.NO_FIX, isSubtle=True, spacing="Small")]
                  if group.count == 1 else []),
                # Le CVSS y est repete : l'image du score peut ne pas s'afficher.
                _text(wording.details(group, _link), isSubtle=True, size="Small", spacing="Small"),
            ]},
        ],
    }


def card_for(groups: list[AlertGroup]) -> dict:
    """La carte Teams : le score se lit d'abord, puis quoi installer. Meme ordre que l'interface."""
    headline, groups = wording.headline(groups), wording.worst_first(groups)
    body = [{
        "type": "ColumnSet", "columns": [
            {"type": "Column", "width": "auto", "verticalContentAlignment": "Center", "items": [
                {"type": "Image", "url": score_image.logo(), "width": "36px", "altText": "Gardiave"}]},
            {"type": "Column", "width": "stretch", "verticalContentAlignment": "Center", "items": [
                _text(headline, size="Large", weight="Bolder")]},
        ]}] + [_block(g) for g in groups[:wording.DETAILED]]
    if groups[wording.DETAILED:]:
        body.append(_text("Et aussi", weight="Bolder", separator=True, spacing="Medium"))
        body += [_text("**%s**  %s" % (wording.score(g), wording.one_line(g, _link)), spacing="Small") for g in groups[wording.DETAILED:]]
    base = config.PUBLIC_BASE_URL.rstrip("/")
    actions = [{"type": "Action.OpenUrl", "title": "Traiter dans Gardiave", "style": "positive", "url": base + "/alertes"}]
    if len(groups) == 1 and groups[0].count == 1:
        actions = [{"type": "Action.OpenUrl", "title": "Ouvrir la fiche", "style": "positive",
                    "url": cve_url(groups[0].cves[0]["id"])}]
    return {
        "type": "AdaptiveCard",
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "version": "1.4",
        "fallbackText": "Gardiave : %s" % headline,
        "msteams": {"width": "Full"},
        "body": body,
        "actions": actions,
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
