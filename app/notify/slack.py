"""Canal Slack (Incoming Webhook). Même contrat que Teams, payload Block Kit.

Le webhook Slack s'obtient dans une app Slack : « Incoming Webhooks » > Add New
Webhook > choisir le canal > copier l'URL (`https://hooks.slack.com/services/...`).
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, send_in_chunks


def _escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def blocks_for(groups: list[AlertGroup]) -> list[dict]:
    """Block Kit : un en-tête, puis trois blocs par techno (limite Slack : 50 blocs)."""
    blocks: list[dict] = [
        {"type": "header",
         "text": {"type": "plain_text",
                  "text": "Gardiave : %d groupe(s), %d CVE"
                          % (len(groups), sum(g.count for g in groups))}}
    ]
    emoji = {"P0": ":rotating_light:", "P1": ":warning:", "P2": ":information_source:"}
    for group in groups:
        text = "%s *%s*" % (emoji.get(group.priority, ""), _escape(group.headline))
        fixes = group.fixes()
        if fixes:
            text += "\nCorrectif : `%s`" % "`, `".join(_escape(f) for f in fixes[:5])
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
        lines = "\n".join(
            "• <%s|%s> %s%s%s" % (cve_url(cve["id"]), cve["id"],
                                  "*aggravée* " if cve.get("escalated") else "",
                                  _escape((cve.get("title") or "")[:90]),
                                  " (CVSS %.1f)" % cve["cvss"] if cve.get("cvss") is not None else "")
            for cve in group.cves[:10])
        if group.count > 10:
            lines += "\n%d de plus dans Gardiave" % (group.count - 10)
        if lines:
            blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": lines}})
        blocks.append({"type": "divider"})
    return blocks


class SlackNotifier(Notifier):
    name = "slack"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.SLACK_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        return send_in_chunks(
            self.name, groups,
            lambda part: {"text": "Gardiave : %d groupe(s)" % len(part), "blocks": blocks_for(part)},
            lambda payload: post_json(self.webhook_url, payload), max_groups=16, max_bytes=100_000)
