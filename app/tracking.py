"""Suivi d'etat des alertes : nouvelle, en cours, patchee, ignoree.

Une alerte sans suivi oblige a fouiller sa boite mail pour savoir si la faille
d'il y a trois semaines a ete traitee. L'etat est un choix explicite, horodate
et attribue : on sait qui a decide quoi.
"""
from __future__ import annotations

import logging

from . import db, util

log = logging.getLogger(__name__)

STATUSES = [
    ("nouvelle", "Nouvelle", "Pas encore regardée"),
    ("en_cours", "En cours", "Quelqu'un travaille dessus"),
    ("patchee", "Patchée", "Correctif appliqué et vérifié"),
    ("ignoree", "Ignorée", "Hors périmètre ou faux positif, assumé"),
]
STATUS_KEYS = [key for key, _, _ in STATUSES]
STATUS_LABELS = {key: label for key, label, _ in STATUSES}
CLOSED = ("patchee", "ignoree")


def add_event(con, cve_id: str, action: str, by: str = "", note: str = "") -> None:
    con.execute("INSERT INTO alert_events (cve_id, at, by, action, note) VALUES (?,?,?,?,?)",
                (cve_id, util.iso(util.now_utc()), by, action, note))


def record_escalation(con, cve_id: str, before: str, after: str, why: str) -> None:
    """Une alerte s'aggrave. Si elle avait ete ignoree, la decision est a revoir."""
    add_event(con, cve_id, "aggravée de %s à %s" % (before, after), "Gardiave", why)
    con.execute("UPDATE alert_states SET status='nouvelle' WHERE cve_id=? AND status='ignoree'", (cve_id,))


def history(con, cve_id: str) -> list[dict]:
    rows = con.execute("SELECT at, by, action, note FROM alert_events WHERE cve_id=? ORDER BY id DESC",
                       (cve_id,)).fetchall()
    return [dict(row) for row in rows]


def ensure_rows(con) -> None:
    """Toute alerte existante sans etat explicite est 'nouvelle'."""
    con.execute(
        "INSERT OR IGNORE INTO alert_states (cve_id, status, updated_at) "
        "SELECT cve_id, 'nouvelle', ? FROM alerts", (util.iso(util.now_utc()),))
    con.commit()


def statuses(con, cve_ids: list[str]) -> dict[str, dict]:
    if not cve_ids:
        return {}
    rows = con.execute(
        "SELECT cve_id, status, note, updated_by, updated_at FROM alert_states "
        "WHERE cve_id IN (%s)" % ",".join("?" for _ in cve_ids), cve_ids).fetchall()
    return {row["cve_id"]: dict(row) for row in rows}


def last_owner(con, cve_id: str) -> str:
    """Dernier responsable connu : celui qui l'a prise, ou a qui elle a ete confiee."""
    for event in history(con, cve_id):
        if event["action"] == "en cours":
            return event["by"]
        if event["action"].startswith("confiée à "):
            return event["action"].removeprefix("confiée à ")
    return ""


def set_status(con, cve_id: str, status: str, by: str = "", note: str = "", undo: bool = False) -> dict:
    """`undo` : retour en arriere. Une alerte « en cours » revient a son responsable, pas a celui qui annule."""
    if status not in STATUS_KEYS:
        raise ValueError("statut inconnu : %s" % status)
    owner = last_owner(con, cve_id) if undo and status == "en_cours" else ""
    if owner and owner != by:
        return assign(con, cve_id, owner, by)
    con.execute(
        "INSERT INTO alert_states (cve_id, status, note, updated_by, updated_at) "
        "VALUES (?,?,?,?,?) ON CONFLICT(cve_id) DO UPDATE SET status=excluded.status, "
        "note=excluded.note, updated_by=excluded.updated_by, updated_at=excluded.updated_at",
        (cve_id, status, note, by, util.iso(util.now_utc())))
    add_event(con, cve_id, STATUS_LABELS[status].lower(), by, note)
    con.commit()
    return {"cve_id": cve_id, "status": status, "by": by, "note": note}


def assign(con, cve_id: str, owner: str, by: str) -> dict:
    """Confie une alerte a quelqu'un : il en devient responsable, l'historique dit qui a decide."""
    con.execute(
        "INSERT INTO alert_states (cve_id, status, updated_by, updated_at) VALUES (?, 'en_cours', ?, ?) "
        "ON CONFLICT(cve_id) DO UPDATE SET status='en_cours', updated_by=excluded.updated_by, "
        "updated_at=excluded.updated_at", (cve_id, owner, util.iso(util.now_utc())))
    add_event(con, cve_id, "confiée à %s" % owner, by)
    con.commit()
    return {"cve_id": cve_id, "status": "en_cours", "by": owner}


def counts(con) -> dict[str, int]:
    rows = con.execute("SELECT status, COUNT(*) AS n FROM alert_states GROUP BY status").fetchall()
    out = {key: 0 for key in STATUS_KEYS}
    for row in rows:
        out[row["status"]] = row["n"]
    return out


def backlog(con) -> list[dict]:
    """Alertes P0/P1 encore ouvertes (ni patchees ni ignorees)."""
    rows = con.execute(
        "SELECT a.cve_id, a.priority, a.technos, c.cvss, c.published, s.status "
        "FROM alerts a LEFT JOIN alert_states s ON s.cve_id = a.cve_id "
        "LEFT JOIN cves c ON c.id = a.cve_id "
        "WHERE COALESCE(s.status,'nouvelle') IN ('nouvelle','en_cours') "
        "ORDER BY a.priority, c.cvss DESC").fetchall()
    return [dict(row) for row in rows]
