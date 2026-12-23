"""Collecte incrementale : flux NVD "recent" et avis GitHub.

Le feed annuel sert a batir le catalogue une fois ; le feed "recent" porte les
8 516 dernieres CVE (mesure du 2026-12-13, 3 Mo compresses) et suffit a un
cycle horaire sans toucher au quota de l'API NVD.

Les avis GitHub (GHSA) couvrent les dependances npm/PyPI/Maven mieux que le
CPE : un avis porte l'ecosysteme et la plage de versions.
"""
from __future__ import annotations

import logging
from pathlib import Path

import httpx

from . import config, db, ingest, util

log = logging.getLogger(__name__)


def fetch_recent(dest: Path | None = None) -> Path:
    """Telecharge le feed NVD recent et retourne le chemin local."""
    dest = dest or (config.RAW_DIR / "nvdcve-recent.json.gz")
    dest.parent.mkdir(parents=True, exist_ok=True)
    resp = httpx.get(config.NVD_RECENT_URL, timeout=180, follow_redirects=True,
                     headers={"User-Agent": config.USER_AGENT})
    resp.raise_for_status()
    dest.write_bytes(resp.content)
    log.info("feed recent : %s octets", len(resp.content))
    return dest


def ingest_recent(con, path: Path | None = None) -> int:
    """Charge le feed recent dans la base (meme chemin que le feed annuel)."""
    return ingest.ingest_nvd(con, path or (config.RAW_DIR / "nvdcve-recent.json.gz"))


def _download(url: str, name: str) -> Path:
    """Telecharge dans un fichier temporaire puis renomme : jamais de fichier tronque."""
    dest = config.RAW_DIR / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    body = util.http_get(url, timeout=300).content
    partial = dest.with_suffix(dest.suffix + ".part")
    partial.write_bytes(body)
    partial.replace(dest)
    return dest


def _refresh_nvd(con) -> int:
    count = ingest_recent(con, fetch_recent())
    ingest.extend_catalog(con)
    return count


def _refresh_kev(con) -> int:
    return ingest.ingest_kev(con, _download(config.KEV_URL, "kev.json"))


def _refresh_epss(con) -> int:
    return ingest.ingest_epss_bulk(con, _download(config.EPSS_BULK_URL, "epss_scores-current.csv.gz"))


def _refresh_advisories(con) -> int:
    from . import advisories
    totals = advisories.refresh_all(con)
    if not any(totals.values()):
        raise RuntimeError("aucun flux editeur n'a repondu")
    return sum(totals.values())


# (cle, libelle, collecte, intervalle minimal en minutes, age maximal en heures).
# L'intervalle evite de marteler les sources quand le cycle tourne toutes les
# minutes ; au-dela de l'age maximal, la donnee est annoncee comme perimee.
SOURCES = [
    ("nvd", "NVD", _refresh_nvd, 15, 26),
    ("kev", "CISA KEV", _refresh_kev, 60, 26),
    ("epss", "EPSS", _refresh_epss, 720, 50),
    ("advisories", "Avis éditeurs", _refresh_advisories, 60, 50),
]


def refresh_sources(con) -> dict:
    """Rafraichit chaque source due. Une panne n'arrete pas les autres et se note."""
    out = {}
    states = {row["name"]: row["last_ok"] for row in con.execute("SELECT name, last_ok FROM sources")}
    for name, _label, refresh, every, _max_age in SOURCES:
        age = util.age_hours(states.get(name))
        if age is not None and age * 60 < every:
            continue
        try:
            items = refresh(con)
            db.set_source(con, name, items=items)
            out[name] = {"ok": True, "items": items}
        except Exception as exc:  # noqa: BLE001
            con.rollback()
            log.warning("source %s en echec : %r", name, exc)
            db.set_source(con, name, error=str(exc)[:300])
            out[name] = {"ok": False, "error": str(exc)[:300]}
    return out


def source_states(con) -> list[dict]:
    """Etat affichable de chaque source : ok, perimee, en panne ou jamais chargee."""
    rows = {row["name"]: dict(row) for row in con.execute("SELECT * FROM sources")}
    out = []
    for name, label, _refresh, _every, max_age in SOURCES:
        row = rows.get(name) or {}
        age = util.age_hours(row.get("last_ok"))
        if age is None:
            state = "error" if row.get("error") else "never"
        elif age > max_age:
            state = "stale"
        else:
            state = "error" if row.get("error") else "ok"
        out.append({"name": name, "label": label, "state": state, "last_ok": row.get("last_ok"),
                    "items": row.get("items"), "error": row.get("error")})
    # Interrogees CVE par CVE ou paquet par paquet : presentes si elles ont servi.
    for name, label in (("cve5", "CVE v5"), ("osv", "OSV")):
        if name in rows:
            row = rows[name]
            out.append({"name": name, "label": label, "state": "error" if row["error"] else "ok",
                        "last_ok": row["last_ok"], "items": row["items"], "error": row["error"]})
    return out


def fetch_github_advisories(since: str | None = None, ecosystem: str | None = None) -> list[dict]:
    """Avis GitHub (GHSA). Sans jeton : 60 requetes/heure, suffisant pour un cycle.

    `since` est au format ISO 8601 : on ne recupere que ce qui a bouge.
    """
    params = {"per_page": 100}
    if ecosystem:
        params["ecosystem"] = ecosystem
    if since:
        params["published"] = since
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": config.USER_AGENT}
    if config.GITHUB_TOKEN:
        headers["Authorization"] = "Bearer %s" % config.GITHUB_TOKEN
    try:
        resp = httpx.get(config.GH_ADVISORIES_URL, params=params, headers=headers,
                         timeout=60, follow_redirects=True)
        resp.raise_for_status()
        return resp.json()
    except Exception as exc:  # noqa: BLE001
        log.warning("avis GitHub en echec : %r", exc)
        return []
