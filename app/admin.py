"""Tableau de bord de l'administrateur : ce qui bloque, qui fait quoi, qui a change quoi.

Le journal `audit` garde les gestes d'administration (comptes, canaux, seuils,
perimetre). Le traitement des alertes a deja le sien, `alert_events`.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter
from datetime import timedelta

from . import channels, config, incremental, scheduler, scoring, users, util

DAYS = 30
OPEN = ("SELECT a.cve_id, a.priority, a.created_at, c.cvss, COALESCE(s.status, 'nouvelle') AS status, "
        "s.updated_by FROM alerts a LEFT JOIN cves c ON c.id = a.cve_id "
        "LEFT JOIN alert_states s ON s.cve_id = a.cve_id "
        "WHERE a.priority != 'P2' AND COALESCE(s.status, 'nouvelle') IN ('nouvelle', 'en_cours')")


def record(con, user: dict, action: str) -> None:
    con.execute("INSERT INTO audit (at, by, action) VALUES (?,?,?)",
                (util.iso(util.now_utc()), user["name"], action))
    con.commit()


def _hours(start: str | None, end: str | None) -> float | None:
    first, last = util.parse_dt(start), util.parse_dt(end)
    return max(0.0, (last - first).total_seconds() / 3600) if first and last else None


def _median_take(con, since: str) -> float | None:
    """Heures entre la creation d'une alerte et sa premiere prise en charge."""
    rows = con.execute(
        "SELECT a.created_at, MIN(e.at) AS taken FROM alerts a JOIN alert_events e ON e.cve_id = a.cve_id "
        "WHERE e.by != 'Gardiave' GROUP BY a.cve_id HAVING taken >= ?", (since,)).fetchall()
    delays = [h for h in (_hours(r["created_at"], r["taken"]) for r in rows) if h is not None]
    return round(statistics.median(delays), 1) if delays else None


def _people(con, opened: list, since: str) -> list[dict]:
    """Une ligne par compte, plus les noms qui n'en ont plus mais tiennent encore une alerte."""
    accounts = {u["display_name"] or u["username"]: u["role"] for u in users.list_users(con)
                if u["role"] != users.PENDING}
    accounts = {"admin": "admin", **accounts}
    load = Counter(row["updated_by"] for row in opened if row["status"] == "en_cours" and row["updated_by"])
    done = {r["by"]: r["n"] for r in con.execute(
        "SELECT by, COUNT(DISTINCT cve_id) AS n FROM alert_events "
        "WHERE action IN ('patchée', 'ignorée') AND at >= ? GROUP BY by", (since,))}
    last = {r["by"]: r["at"] for r in con.execute("SELECT by, MAX(at) AS at FROM alert_events GROUP BY by")}
    names = list(accounts) + sorted(n for n in load if n not in accounts)
    return [{"name": n, "role": accounts.get(n), "open": load.get(n, 0), "done": done.get(n, 0),
             "last_at": last.get(n)} for n in names]


def _todo(con, opened: list, sources: list, linked: list, run: dict) -> list[dict]:
    """Ce qui empeche Gardiave de faire son travail, du plus bloquant au simple conseil."""
    out = []

    def add(level: str, text: str, to: str, go: str) -> None:
        out.append({"level": level, "text": text, "to": to, "go": go})

    if run.get("error"):
        add("bad", "Le dernier cycle a échoué : %s" % run["error"], "/journal/cycles", "Voir les cycles")
    down = [s["label"] for s in sources if s["state"] != "ok"]
    if down:
        add("bad", "Sources à vérifier : %s" % ", ".join(down), "/admin/cycle", "Voir les sources")
    for receipt in run.get("receipts") or []:
        if not receipt.get("ok"):
            add("bad", "Dernier envoi %s en échec : %s" % (receipt.get("channel"), receipt.get("detail")),
                "/admin/canaux", "Vérifier le canal")
    for channel in linked:
        if channel["broken"]:
            add("bad", "%s est enregistré mais illisible : la clé de chiffrement a changé" % channel["label"],
                "/admin/canaux", "Relier à nouveau")
    if not scheduler.watch_list(con):
        add("bad", "Aucune techno surveillée", "/perimetre", "Choisir le périmètre")
    active = [c for c in linked if c["active"]]
    if config.DRY_RUN:
        add("warn", "Mode simulation : aucun message ne part (DRY_RUN=1 dans le .env)", "/admin/canaux", "Voir les canaux")
    elif not active:
        add("warn", "Aucun canal relié : personne n'est prévenu", "/admin/canaux", "Relier un canal")
    elif "127.0.0.1" in config.PUBLIC_BASE_URL or "localhost" in config.PUBLIC_BASE_URL:
        add("warn", "Les liens des messages pointent vers cette machine seulement", "/admin/cycle", "Donner l'adresse")
    limit = util.iso(util.now_utc() - timedelta(hours=24))
    late = sum(1 for r in opened if r["priority"] == "P0" and r["status"] == "nouvelle" and r["created_at"] < limit)
    if late:
        add("warn", "%d P0 sans responsable depuis plus de 24 h" % late,
            "/alertes?suivi=a-prendre&priorite=P0", "Les répartir")
    waiting = sum(1 for u in users.list_users(con) if u["role"] == users.PENDING)
    if waiting:
        add("warn", "%d demande%s de compte à examiner" % (waiting, "s" if waiting > 1 else ""),
            "/admin/comptes", "Voir les demandes")
    if config.PUBLIC_READ:
        add("info", "Les alertes et le périmètre se lisent sans connexion (PUBLIC_READ=1 dans le .env)",
            "/admin/comptes", "Voir les comptes")
    if users.user_count(con) == 0:
        add("info", "Un seul compte : avec un compte par personne, on sait qui traite quoi",
            "/admin/comptes", "Ajouter un compte")
    return out


def overview(con) -> dict:
    since = util.iso(util.now_utc() - timedelta(days=DAYS))
    opened = con.execute(OPEN).fetchall()
    sources = incremental.source_states(con)
    linked = channels.channel_status(con)
    last = con.execute("SELECT started_at, stats FROM runs ORDER BY id DESC LIMIT 1").fetchone()
    run = json.loads(last["stats"] or "{}") if last else {}
    closed = {r["action"]: r["n"] for r in con.execute(
        "SELECT action, COUNT(DISTINCT cve_id) AS n FROM alert_events WHERE at >= ? GROUP BY action", (since,))}
    # Les deux journaux en un : une alerte porte son identifiant, un reglage n'en a pas.
    activity = con.execute(
        "SELECT at, by, action, cve_id, note FROM alert_events UNION ALL "
        "SELECT at, by, action, NULL, NULL FROM audit ORDER BY at DESC LIMIT 12").fetchall()
    return {
        "todo": _todo(con, opened, sources, linked, run),
        "alerts": {"open": len(opened), "free": sum(1 for r in opened if r["status"] == "nouvelle"),
                   "severity": Counter(scoring.severity(r["cvss"]) for r in opened)},
        "median_take_hours": _median_take(con, since),
        "patched": closed.get("patchée", 0), "ignored": closed.get("ignorée", 0), "days": DAYS,
        "people": _people(con, opened, since),
        "channels": linked, "sources": sources,
        "last_run": last["started_at"] if last else None,
        "running": scheduler.CYCLE_LOCK.locked(),
        "sessions": con.execute("SELECT COUNT(DISTINCT username) FROM sessions WHERE expires_at > ?",
                                (util.iso(util.now_utc()),)).fetchone()[0],
        "activity": [dict(r) for r in activity],
    }
