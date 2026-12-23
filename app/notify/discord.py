"""Canal Discord (webhook de salon). Même contrat, payload en embeds.

Le webhook Discord s'obtient dans les paramètres du salon : « Intégrations » >
« Webhooks » > Nouveau webhook > copier l'URL (`https://discord.com/api/webhooks/...`).
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, send_in_chunks

COLOR = {"P0": 0xF85149, "P1": 0xD29922, "P2": 0x58A6FF}


def embeds_for(groups: list[AlertGroup]) -> list[dict]:
    """Un embed par groupe (Discord en accepte 10 par message)."""
    embeds = []
    for group in groups[:10]:
        fixes = group.fixes()
        lines = "\n".join(
            "[%s](%s) %s%s%s" % (cve["id"], cve_url(cve["id"]),
                                 "**aggravée** " if cve.get("escalated") else "",
                                 (cve.get("title") or "")[:90],
                                 " · CVSS %.1f" % cve["cvss"] if cve.get("cvss") is not None else "")
            for cve in group.cves[:10])
        if group.count > 10:
            lines += "\n%d de plus dans Gardiave" % (group.count - 10)
        embeds.append({
            "title": "%s %s" % (group.priority, group.headline),
            "description": lines,
            "color": COLOR.get(group.priority, 0x8B949E),
            "footer": {"text": ("Correctif : %s" % ", ".join(fixes)) if fixes else "Gardiave"},
        })
    return embeds


class DiscordNotifier(Notifier):
    name = "discord"

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url if webhook_url is not None else config.DISCORD_WEBHOOK_URL

    def available(self) -> bool:
        return bool(self.webhook_url)

    def send(self, groups: list[AlertGroup]) -> Receipt:
        # 10 embeds et 6 000 caractères de texte par message, limites de Discord.
        return send_in_chunks(
            self.name, groups,
            lambda part: {"content": "Gardiave : %d groupe(s), %d CVE" % (len(part), sum(g.count for g in part)),
                          "embeds": embeds_for(part)},
            lambda payload: post_json(self.webhook_url, payload), max_groups=10, max_bytes=5_800)
