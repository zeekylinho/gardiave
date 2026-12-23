"""OSV.dev : vulnerabilites des dependances (npm, PyPI, Maven, Go, crates.io...).

Complement du CPE NVD : une faille `lodash` a une version precise n'est pas
toujours rattachee au produit `lodash` dans NVD, alors qu'OSV la donne
directement pour l'ecosysteme et la version.

Quirks verifies le 2026-12-13 :
  - une requete nom + version renvoie les avis qui touchent cette version ;
  - une requete nom seul renvoie TOUT l'historique de l'ecosysteme : inutile ;
  - l identifiant est un GHSA, les CVE sont dans `aliases`.
"""
from __future__ import annotations

import logging

import httpx

from . import config

log = logging.getLogger(__name__)

ECOSYSTEMS = {
    "npm": "npm",
    "pypi": "PyPI",
    "python": "PyPI",
    "maven": "Maven",
    "go": "Go",
    "golang": "Go",
    "crates": "crates.io",
    "rust": "crates.io",
    "nuget": "NuGet",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
}

# Paquets sans reponse au dernier passage : le cycle les remonte dans l'etat des sources.
FAILED: list[str] = []

SEVERITY_TO_CVSS = {"CRITICAL": 9.5, "HIGH": 8.0, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 3.0}


def parse_package(label: str):
    """`npm:lodash@4.17.15` -> ('npm', 'lodash', '4.17.15').

    Accepte aussi `pypi:requests` (sans version) et renvoie None si le format
    n'est pas un paquet OSV (ce n'est alors pas une dependance).
    """
    if ":" not in label:
        return None
    ecosystem, _, rest = label.partition(":")
    eco_key = ecosystem.strip().lower()
    canonical = ECOSYSTEMS.get(eco_key)
    if canonical is None or not rest.strip():
        return None
    rest = rest.strip()
    version = None
    if "@" in rest:
        name, _, version = rest.rpartition("@")
    else:
        name = rest
    name = name.strip()
    if not name:
        return None
    return canonical, name, (version or None)


def query(ecosystem: str, name: str, version: str | None = None) -> list[dict]:
    """Interroge OSV et normalise les avis en dicts proches de nos CVE."""
    body: dict = {"package": {"name": name, "ecosystem": ecosystem}}
    if version:
        body["version"] = version
    try:
        resp = httpx.post(config.OSV_API_URL, json=body, timeout=30,
                          headers={"User-Agent": config.USER_AGENT})
        resp.raise_for_status()
    except Exception as exc:  # noqa: BLE001
        log.warning("OSV %s:%s en echec : %r", ecosystem, name, exc)
        FAILED.append("%s:%s" % (ecosystem, name))
        return []

    out = []
    for vuln in resp.json().get("vulns", []) or []:
        severity = (vuln.get("database_specific") or {}).get("severity")
        aliases = vuln.get("aliases") or []
        cve_ids = [a for a in aliases if a.startswith("CVE-")]
        fixed = []
        for affected in vuln.get("affected", []) or []:
            for rng in affected.get("ranges", []) or []:
                for event in rng.get("events", []) or []:
                    if event.get("fixed") and event["fixed"] not in fixed:
                        fixed.append(event["fixed"])
        out.append({
            "id": cve_ids[0] if cve_ids else vuln.get("id"),
            "osv_id": vuln.get("id"),
            "aliases": aliases,
            "title": vuln.get("summary"),
            "cvss": SEVERITY_TO_CVSS.get((severity or "").upper()),
            "severity": severity,
            "published": vuln.get("published"),
            "fixed_versions": fixed[:3],
            "package": "%s:%s%s" % (ecosystem, name, "@" + version if version else ""),
        })
    return out
