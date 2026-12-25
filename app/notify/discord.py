"""Canal Discord (webhook de salon). Même contrat, payload en embeds.

Le webhook Discord s'obtient dans les paramètres du salon : « Intégrations » >
« Webhooks » > Nouveau webhook > copier l'URL (`https://discord.com/api/webhooks/...`).
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, send_in_chunks, wording

def _link(cve_id: str) -> str:
    return "[%s](%s)" % (cve_id, cve_url(cve_id))


def embeds_for(groups: list[AlertGroup]) -> list[dict]:
    """Un embed par techno (Discord en accepte 10 par message). La barre de couleur dit la gravite."""
    embeds = []
    for group in wording.worst_first(groups)[:10]:
        color, _ink, label = wording.level(group)
        fix = wording.fix(group) or (wording.NO_FIX if group.count == 1 else "")
        lines = [label + (", exploitée" if wording.exploited(group) else ""), wording.title(group)[:300],
                 "**%s**" % fix if fix else "", wording.details(group, _link)]
        embeds.append({"title": "%s  %s" % (wording.score(group), wording.plain(group.techno).upper()),
                       "description": "\n".join(filter(None, lines)), "color": int(color[1:], 16)})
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
            lambda part: {"content": "Gardiave : %s" % wording.headline(part),
                          "embeds": embeds_for(part)},
            lambda payload: post_json(self.webhook_url, payload), max_groups=10, max_bytes=5_800)
