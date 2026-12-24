"""Adaptive Card Teams via le trigger Workflows « When a Teams webhook request is received ».

Les Office 365 Connectors (webhook.office.com) ont ete retires en mai 2026 : on
poste un Adaptive Card au webhook Workflows, pas un MessageCard.
"""
from __future__ import annotations

from .. import config
from . import AlertGroup, Notifier, Receipt, cve_url, post_json, score_image, send_in_chunks

DETAILED = 5  # technos avec leur bloc score, les suivantes tiennent sur une ligne


def _text(text: str, **style) -> dict:
    return {"type": "TextBlock", "text": text, "wrap": True, **style}


def _plain(text: str | None) -> str:
    """Un titre de CVE vient de l'exterieur : il ne doit pas pouvoir poser un lien dans la carte."""
    return (text or "Sans titre").translate(str.maketrans({"[": "(", "]": ")", "*": "", "`": ""}))


def _link(cve: dict) -> str:
    return "[%s](%s)" % (cve["id"], cve_url(cve["id"]))


def _plural(count: int, word: str) -> str:
    return "%d %s%s" % (count, word, "s" if count > 1 else "")


def _fix(group: AlertGroup) -> str:
    """Quoi installer. La version declaree dans le perimetre passe avant les correctifs generaux."""
    touched = [c["version"] for c in group.cves if (c.get("version") or {}).get("state") == "affected"]
    if touched:
        goal = touched[0].get("fix") if group.count == 1 else None
        return "Ta version %s est touchée%s" % (touched[0]["installed"], ". Passe en %s" % goal if goal else "")
    fixes = group.fixes()[:3] if group.count == 1 else []
    if fixes:
        return "Passe en " + " ou ".join(filter(None, [", ".join(fixes[:-1]), fixes[-1]]))
    return ""


def _facts(group: AlertGroup) -> str:
    """La ligne de detail. Le CVSS y est repete : l'image du score peut ne pas s'afficher."""
    top = group.cves[0]
    if group.count > 1:
        links = [_link(c) for c in group.cves[:3]]
        rest = group.count - len(links)
        return ", ".join(links) + (" et %d de plus dans Gardiave" % rest if rest else "")
    parts = [_link(top), group.priority, "CVSS %s" % ("%.1f" % top["cvss"] if top.get("cvss") is not None else "non évalué")]
    if top.get("epss") is not None:
        parts.append("EPSS %s %%" % ("%.1f" % (top["epss"] * 100)).replace(".", ","))
    if top.get("kev"):
        parts.append("exploitée")
    if top.get("escalated"):
        parts.append("**aggravée**")
    return ", ".join(parts)


def _block(group: AlertGroup) -> dict:
    top = group.cves[0]
    kev = any(c.get("kev") for c in group.cves)
    cvss = group.max_cvss
    title = _plain(top.get("title"))
    if group.count > 1:
        title = "%s, la plus grave : %s" % (_plural(group.count, "faille"), title)
    fix = _fix(group)
    return {
        "type": "ColumnSet", "separator": True, "spacing": "Medium",
        "columns": [
            {"type": "Column", "width": "auto", "items": [{
                "type": "Image", "url": score_image.score(cvss, kev), "width": "88px",
                "altText": "CVSS %s%s" % ("%.1f" % cvss if cvss is not None else "non évalué", ", exploitée" if kev else "")}]},
            {"type": "Column", "width": "stretch", "verticalContentAlignment": "Center", "items": [
                _text(_plain(group.techno).upper(), weight="Bolder", size="Medium"),
                _text(title, spacing="None", maxLines=2),
                *([_text(fix, weight="Bolder", color="Accent", spacing="Small")] if fix else
                  [_text("Pas de correctif publié dans la fiche", isSubtle=True, spacing="Small")]
                  if group.count == 1 else []),
                _text(_facts(group), isSubtle=True, size="Small", spacing="Small"),
            ]},
        ],
    }


def _line(group: AlertGroup) -> str:
    score = "%.1f" % group.max_cvss if group.max_cvss is not None else "?"
    what = _link(group.cves[0]) if group.count == 1 else _plural(group.count, "faille")
    return "**%s**  %s, %s" % (score, _plain(group.techno), what)


def _headline(groups: list[AlertGroup]) -> str:
    """Une CVE peut toucher deux technos : on compte des failles, pas des lignes."""
    ids = {p: {c["id"] for g in groups if g.priority == p for c in g.cves} for p in ("P0", "P1")}
    if ids["P0"]:
        return "%s à traiter tout de suite" % _plural(len(ids["P0"]), "faille")
    return "%s à planifier" % _plural(len(ids["P1"]), "faille")


def card_for(groups: list[AlertGroup]) -> dict:
    """La carte Teams : le score se lit d'abord, puis quoi installer. Meme ordre que l'interface."""
    headline = _headline(groups)
    # Les plus graves d'abord, comme a l'ecran.
    groups = sorted(groups, key=lambda g: (g.priority, -(g.max_cvss or 0)))
    body = [{
        "type": "ColumnSet", "columns": [
            {"type": "Column", "width": "auto", "verticalContentAlignment": "Center", "items": [
                {"type": "Image", "url": score_image.logo(), "width": "36px", "altText": "Gardiave"}]},
            {"type": "Column", "width": "stretch", "verticalContentAlignment": "Center", "items": [
                _text(headline, size="Large", weight="Bolder")]},
        ]}] + [_block(g) for g in groups[:DETAILED]]
    if groups[DETAILED:]:
        body.append(_text("Et aussi", weight="Bolder", separator=True, spacing="Medium"))
        body += [_text(_line(g), spacing="Small") for g in groups[DETAILED:]]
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
