"""Ce que disent les messages, le meme sur Teams, Slack, Discord et mail.

Chaque canal ne garde que sa mise en forme : le score d'abord, puis la techno, ce
qu'il faut installer, et la CVE.
"""
from __future__ import annotations

from ..scoring import severity
from . import AlertGroup

DETAILED = 5  # technos detaillees dans une messagerie, les suivantes tiennent sur une ligne
LEVELS = {  # fond, texte, libelle : memes couleurs que ui/src/styles.css
    "critical": ("#d92d34", "#ffffff", "Critique"),
    "high": ("#f5862a", "#00203f", "Élevée"),
    "medium": ("#e1cf17", "#00203f", "Moyenne"),
    "low": ("#8fcbff", "#00203f", "Faible"),
    "none": ("#dce6f0", "#00203f", "Sans score"),
}


def level(group: AlertGroup) -> tuple[str, str, str]:
    return LEVELS[severity(group.max_cvss)]


def score(group: AlertGroup) -> str:
    return "%.1f" % group.max_cvss if group.max_cvss is not None else "?"


def exploited(group: AlertGroup) -> bool:
    return any(c.get("kev") for c in group.cves)


def plural(count: int, word: str) -> str:
    return "%d %s%s" % (count, word, "s" if count > 1 else "")


def plain(text: str | None) -> str:
    """Un titre de CVE vient de l'exterieur : il ne doit pas pouvoir poser un lien dans le message."""
    return (text or "Sans titre").translate(str.maketrans({"[": "(", "]": ")", "*": "", "`": ""}))


def headline(groups: list[AlertGroup]) -> str:
    """Une CVE peut toucher deux technos : on compte des failles, pas des lignes."""
    ids = {p: {c["id"] for g in groups if g.priority == p for c in g.cves} for p in ("P0", "P1")}
    if ids["P0"]:
        return "%s à traiter tout de suite" % plural(len(ids["P0"]), "faille")
    return "%s à planifier" % plural(len(ids["P1"]), "faille")


def worst_first(groups: list[AlertGroup]) -> list[AlertGroup]:
    return sorted(groups, key=lambda g: (g.priority, -(g.max_cvss or 0)))


def title(group: AlertGroup) -> str:
    text = plain(group.cves[0].get("title")) if group.cves else ""
    return "%s, la plus grave : %s" % (plural(group.count, "faille"), text) if group.count > 1 else text


def fix(group: AlertGroup) -> str:
    """Quoi installer. La version declaree dans le perimetre passe avant les correctifs generaux."""
    touched = [c["version"] for c in group.cves if (c.get("version") or {}).get("state") == "affected"]
    if touched:
        goal = touched[0].get("fix") if group.count == 1 else None
        return "Ta version %s est touchée%s" % (touched[0]["installed"], ". Passe en %s" % goal if goal else "")
    fixes = group.fixes()[:3] if group.count == 1 else []
    if fixes:
        return "Passe en " + " ou ".join(filter(None, [", ".join(fixes[:-1]), fixes[-1]]))
    return ""


NO_FIX = "Pas de correctif publié dans la fiche"


def facts(cve: dict, priority: str) -> list[str]:
    """La ligne de detail d'une CVE, sans son identifiant : chaque canal ecrit les liens a sa facon."""
    parts = [priority, "CVSS %s" % ("%.1f" % cve["cvss"] if cve.get("cvss") is not None else "non évalué")]
    if cve.get("epss") is not None:
        parts.append("EPSS %s %%" % ("%.1f" % (cve["epss"] * 100)).replace(".", ","))
    if cve.get("kev"):
        parts.append("exploitée")
    if cve.get("escalated"):
        parts.append("aggravée")
    return parts


def details(group: AlertGroup, link) -> str:
    """`link(cve_id)` rend un lien dans la syntaxe du canal."""
    if group.count > 1:
        links = [link(c["id"]) for c in group.cves[:3]]
        rest = group.count - len(links)
        return ", ".join(links) + (" et %d de plus dans Gardiave" % rest if rest else "")
    return ", ".join([link(c["id"]) for c in group.cves] + (facts(group.cves[0], group.priority) if group.cves else []))


def one_line(group: AlertGroup, link) -> str:
    """Ce qui suit le score pour une techno non detaillee."""
    return "%s, %s" % (plain(group.techno), link(group.cves[0]["id"]) if group.count == 1 else plural(group.count, "faille"))
