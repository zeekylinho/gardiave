"""Canal Slack (Incoming Webhook). Même contrat que Teams, payload Block Kit.

Le webhook Slack s'obtient dans une app Slack : « Incoming Webhooks » > Add New
Webhook > choisir le canal > copier l'URL (`https://hooks.slack.com/services/...`).
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, send_in_chunks, wording


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _link(cve_id: str) -> str:
    return "<%s|%s>" % (cve_url(cve_id), cve_id)


def _section(text: str) -> dict:
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def message_for(groups: list[AlertGroup]) -> dict:
    """Slack n'a ni police ni bloc de couleur : la gravite est la barre a gauche de chaque techno."""
    headline, groups = "Gardiave : %s" % wording.headline(groups), wording.worst_first(groups)
    attachments = []
    for group in groups[:wording.DETAILED]:
        color, _ink, label = wording.level(group)
        fix = wording.fix(group)
        lines = ["*%s  %s*" % (wording.score(group), _escape(wording.plain(group.techno).upper())),
                 "%s%s" % (label, ", exploitée" if wording.exploited(group) else ""),
                 _escape(wording.title(group)[:300])]
        if fix or group.count == 1:
            lines.append("*%s*" % _escape(fix) if fix else "_%s_" % wording.NO_FIX)
        attachments.append({"color": color, "fallback": "%s %s" % (wording.score(group), group.techno), "blocks": [
            _section("\n".join(lines)),
            {"type": "context", "elements": [{"type": "mrkdwn", "text": wording.details(group, _link)}]}]})
    if groups[wording.DETAILED:]:
        rest = "\n".join("*%s*  %s" % (wording.score(g), _escape(wording.plain(g.techno)) + ", " +
                                       (_link(g.cves[0]["id"]) if g.count == 1 else wording.plural(g.count, "faille")))
                         for g in groups[wording.DETAILED:])
        attachments.append({"color": "#01315f", "fallback": "Et aussi", "blocks": [_section("*Et aussi*\n" + rest)]})
    attachments.append({"color": "#01315f", "fallback": "Gardiave", "blocks": [{"type": "actions", "elements": [{
        "type": "button", "style": "primary", "text": {"type": "plain_text", "text": "Traiter dans Gardiave"},
        "url": config.PUBLIC_BASE_URL.rstrip("/") + "/alertes"}]}]})
    return {"text": headline, "attachments": attachments,
            "blocks": [{"type": "header", "text": {"type": "plain_text", "text": headline}}]}


class SlackNotifier(Notifier):
    name = "slack"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.SLACK_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        return send_in_chunks(
            self.name, groups,
            message_for,
            lambda payload: post_json(self.webhook_url, payload), max_groups=16, max_bytes=100_000)
