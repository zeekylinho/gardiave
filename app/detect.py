"""Detection de l'inventaire reel depuis les fichiers de dependances.

Cocher a la main ce qu'on croit utiliser est toujours incomplet. Ce module lit
les manifestes d'un projet et en sort deux choses :
  - les paquets avec leur version (`npm:lodash@4.17.15`), suivis par OSV ;
  - les familles du catalogue que ces paquets supposent (psycopg2 -> PostgreSQL).

Formats reconnus : requirements.txt, package.json, composer.json, go.mod,
Gemfile, pyproject.toml (section project.dependencies), et un CSV libre.

Chaque detecteur est tolerant : un fichier mal forme ne fait pas echouer les
autres, et ce qui n'est pas reconnu est remonte comme "non classe" au lieu
d'etre jete en silence.
"""
from __future__ import annotations

import csv
import io
import json
import logging
import re

from . import families, util

log = logging.getLogger(__name__)

# Paquet -> famille du catalogue (cle de app/families.py). Noms exacts : chercher un
# morceau de nom rangeait `apache-airflow` dans Apache et `mongoose` dans MongoDB.
PACKAGE_FAMILIES = {
    "php": "php", "laravel": "laravel", "laravel/framework": "laravel",
    "symfony": "symfony", "symfony/symfony": "symfony", "symfony/framework-bundle": "symfony",
    "drupal": "drupal", "drupal/core": "drupal", "drupal/core-recommended": "drupal",
    "wordpress": "wordpress", "joomla": "joomla", "magento": "magento", "prestashop": "prestashop",
    "django": "django", "spring": "spring", "struts": "struts",
    "nginx": "nginx", "apache": "apache", "httpd": "apache", "tomcat": "java-server",
    "postgres": "postgresql", "postgresql": "postgresql", "psycopg": "postgresql",
    "psycopg2": "postgresql", "psycopg2-binary": "postgresql", "asyncpg": "postgresql",
    "pg": "postgresql", "github.com/lib/pq": "postgresql", "github.com/jackc/pgx": "postgresql",
    "mysql": "mysql", "mariadb": "mysql", "mysql2": "mysql", "mysqlclient": "mysql", "pymysql": "mysql",
    "mongo": "mongodb", "mongodb": "mongodb", "pymongo": "mongodb", "mongoose": "mongodb",
    "redis": "redis", "ioredis": "redis", "elastic": "elastic", "elasticsearch": "elastic",
    "@elastic/elasticsearch": "elastic", "docker": "docker", "kubernetes": "kubernetes",
    "openssl": "openssl", "openssh": "openssl",
}

_EXACT = re.compile(r"^[~^>=v\s]*(\d+(?:\.\d+)*(?:[-.+]?[0-9A-Za-z.]+)?)")


def _version(raw) -> str | None:
    """Version utilisable d'une contrainte : `^4.17.15` -> `4.17.15`.

    C'est la version minimale declaree. `<5`, `*` ou `latest` ne disent pas ce
    qui est installe : None.
    """
    found = _EXACT.match(str(raw or "").strip())
    return found.group(1) if found else None


def detect_requirements_txt(text: str) -> list[str]:
    """requirements.txt : `django==4.2.1`, `requests>=2`, `-r base.txt`, commentaires."""
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-") or "://" in line:
            continue
        name = re.split(r"[=<>!~\[; ]", line, maxsplit=1)[0].strip()
        if name:
            out.append(name)
    return out


def detect_package_json(text: str) -> list[str]:
    """package.json : dependances et devDependances, sans les scripts."""
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    names = []
    for section in ("dependencies", "devDependencies", "peerDependencies"):
        names.extend((payload.get(section) or {}).keys())
    return sorted(set(names))


def detect_composer_json(text: str) -> list[str]:
    """composer.json : `vendor/package` des sections require."""
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    names = []
    for section in ("require", "require-dev"):
        for name in (payload.get(section) or {}):
            if name.startswith("php") or name.startswith("ext-"):
                continue  # plateforme, pas une dependance
            names.append(name.split("/")[-1])
    return sorted(set(names))


def detect_go_mod(text: str) -> list[str]:
    """go.mod : modules de tous les blocs require."""
    out = []
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("require ("):
            in_block = True
            continue
        if in_block and line == ")":
            in_block = False
            continue
        if in_block and line:
            out.append(line.split()[0].rstrip("/").split("/")[-1])
        elif line.startswith("require "):
            out.append(line.split()[1].rstrip("/").split("/")[-1])
    return sorted(set(out))


def detect_gemfile(text: str) -> list[str]:
    out = []
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("gem "):
            match = re.search(r"gem\s+[\"']([^\"']+)[\"']", line)
            if match:
                out.append(match.group(1))
    return sorted(set(out))


def detect_csv(text: str) -> list[str]:
    """CSV libre : une colonne `techno`, `vendor` ou `produit`, ou la 1re colonne."""
    reader = csv.DictReader(io.StringIO(text))
    rows = list(reader)
    if not rows:
        return []
    columns = list(rows[0].keys())
    lowered = [c.lower() for c in columns]
    column = columns[0]
    for candidate in ("techno", "vendor", "produit", "product"):
        if candidate in lowered:
            column = columns[lowered.index(candidate)]
            break
    return sorted({(row.get(column) or "").strip() for row in rows if (row.get(column) or "").strip()})


DETECTORS = [
    ("requirements.txt", detect_requirements_txt, "PyPI"),
    ("package.json", detect_package_json, "npm"),
    ("composer.json", detect_composer_json, "Packagist"),
    ("go.mod", detect_go_mod, "Go"),
    ("Gemfile", detect_gemfile, "RubyGems"),
]


def detect(filename: str, content: str) -> dict:
    """Choisit le detecteur d'apres le nom de fichier."""
    base = (filename or "").split("/")[-1].lower()
    for name, detector, ecosystem in DETECTORS:
        if base == name.lower():
            packages = detector(content)
            return {"file": filename, "ecosystem": ecosystem, "packages": packages,
                    "count": len(packages)}
    if base.endswith(".csv"):
        packages = detect_csv(content)
        return {"file": filename, "ecosystem": "csv", "packages": packages,
                "count": len(packages)}
    return {"file": filename, "ecosystem": "inconnu", "packages": [], "count": 0,
            "error": "format non reconnu (attendu : requirements.txt, package.json, "
                     "composer.json, go.mod, Gemfile ou CSV)"}


def to_families(packages: list[str]) -> list[str]:
    """Traduit des noms de paquets en familles du catalogue quand c'est connu."""
    return sorted({PACKAGE_FAMILIES.get(package.lower(), package) for package in packages})


# --- paquets avec version, au format surveille par OSV ----------------------

def _requirements(text: str) -> list[tuple]:
    out = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        found = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(.*)$", line)
        if found and "://" not in line and not line.startswith("-"):
            out.append((found.group(1), _version(found.group(2))))
    return out


def _json_sections(text: str, sections: tuple) -> list[tuple]:
    try:
        payload = json.loads(text)
    except ValueError:
        return []
    if not isinstance(payload, dict):
        return []
    return [(name, _version(version)) for section in sections
            for name, version in (payload.get(section) or {}).items()]


def _go_mod(text: str) -> list[tuple]:
    return [(name, version.lstrip("v")) for name, version in
            re.findall(r"^\s*(?:require\s+)?([\w.-]+\.[\w./-]+)\s+(v[\w.+-]+)", text, re.MULTILINE)]


def _gemfile(text: str) -> list[tuple]:
    found = re.findall(r"^\s*gem\s+[\"']([^\"']+)[\"'](?:\s*,\s*[\"']([^\"']+)[\"'])?", text, re.MULTILINE)
    return [(name, _version(version)) for name, version in found]


_VERSIONED = {
    "requirements.txt": ("pypi", _requirements),
    "package.json": ("npm", lambda t: _json_sections(t, ("dependencies", "devDependencies", "peerDependencies"))),
    "composer.json": ("packagist", lambda t: [
        (n, v) for n, v in _json_sections(t, ("require", "require-dev")) if "/" in n]),
    "go.mod": ("go", _go_mod),
    "gemfile": ("rubygems", _gemfile),
}


def _csv_items(text: str) -> list[dict]:
    """CSV d'inventaire : une techno par ligne, colonne `version` facultative."""
    items = []
    for row in csv.DictReader(io.StringIO(text)):
        cells = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(v, str)}
        name = next((cells[c] for c in ("techno", "vendor", "produit", "product") if cells.get(c)),
                    next(iter(cells.values()), ""))
        if name:
            items.append({"name": name, "version": cells.get("version") or None})
    return items


def watchable(filename: str, content: str) -> list[dict]:
    """Entrees d'inventaire proposees pour un manifeste.

    Chaque entree : `entry` (ce qui sera surveille, ou None), `label`, `version`,
    `kind` (`package`, `family` ou `product`) et `reason` quand rien n'est possible.
    """
    base = (filename or "").split("/")[-1].lower()
    out: dict[str, dict] = {}

    def family(name):
        key = PACKAGE_FAMILIES.get(name.lower())
        if key is None:
            wanted = util.normalize(name)
            key = next((k for k, label in families.known() if wanted in (util.normalize(k), util.normalize(label))),
                       None)
        return key

    if base.endswith(".csv"):
        for item in _csv_items(content):
            key = family(item["name"])
            entry = "family:" + key if key else item["name"]
            out[entry] = {"entry": entry, "label": families.family_label(key) if key else item["name"],
                          "version": item["version"], "kind": "family" if key else "product", "reason": None}
        return list(out.values())

    if base not in _VERSIONED:
        return []
    ecosystem, reader = _VERSIONED[base]
    for name, version in reader(content):
        entry = "%s:%s@%s" % (ecosystem, name, version) if version else None
        out["%s:%s" % (ecosystem, name)] = {
            "entry": entry, "label": name, "version": version, "kind": "package",
            "reason": None if entry else "version non déclarée"}
        # Le paquet django EST Django, OSV le suit deja ; psycopg2 suppose un serveur
        # PostgreSQL a cote, qu'il faut surveiller lui aussi.
        key = PACKAGE_FAMILIES.get(name.lower())
        if key and key not in ("django", "laravel", "symfony", "drupal"):
            out["family:" + key] = {"entry": "family:" + key, "label": families.family_label(key),
                                    "version": None, "kind": "family", "reason": None}
    return list(out.values())
