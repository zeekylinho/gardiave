"""Comparaison d'une version installee avec les plages affectees d'une CVE.

La version est facultative. Quand l'utilisateur la donne (« PHP 8.3.30 »), on
sait dire si la faille le concerne et vers quelle version aller. Au moindre
doute, le verdict est `unknown` et l'alerte est conservee : rater une faille
coute plus cher qu'une verification a la main.
"""
from __future__ import annotations

import json
import re

from . import util

_NUMERIC = re.compile(r"^v?(\d+(?:\.\d+)*)$", re.IGNORECASE)


def parse(value) -> tuple | None:
    """`8.3.30` -> (8, 3, 30). None si la version n'est pas purement numerique."""
    found = _NUMERIC.match(str(value or "").strip())
    if not found:
        return None
    parts = [int(p) for p in found.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()  # 8.3 et 8.3.0 sont la meme version
    return tuple(parts)


def _in_range(installed: tuple, entry: dict):
    """True, False, ou None si la plage n'est pas comparable."""
    raw_start = str(entry.get("version") or "").strip()
    start = parse(raw_start)
    if start is None and raw_start not in ("", "0", "*", "unspecified", "n/a"):
        return None
    for key, inclusive in (("lessThan", False), ("lessThanOrEqual", True)):
        if entry.get(key) is None:
            continue
        end = parse(entry[key])
        if end is None:
            return None
        below = installed <= end if inclusive else installed < end
        return below and (start is None or installed >= start)
    # Pas de borne haute : une version ponctuelle, ou « tout » si rien n'est precise.
    return None if start is None else installed == start


def _concerns(entry: dict, techno: dict) -> bool:
    from . import pipeline
    return bool(pipeline.Matcher([techno]).match(util.normalize(entry.get("vendor")),
                                                 util.normalize(entry.get("product"))))


def verdict(affected_json, techno: dict) -> dict:
    """{state, fix} : `affected`, `safe`, `unknown`, ou `none` sans version declaree."""
    installed = parse(techno.get("version"))
    if not techno.get("version"):
        return {"state": "none", "fix": None}
    try:
        affected = json.loads(affected_json) if isinstance(affected_json, str) else (affected_json or [])
    except ValueError:
        affected = []
    entries = [entry for entry in affected if _concerns(entry, techno)]
    if installed is None or not entries:
        return {"state": "unknown", "fix": None}
    checked = False
    doubt = False
    for entry in entries:
        for item in entry.get("versions") or []:
            if item.get("status") not in (None, "affected"):
                continue
            checked = True
            hit = _in_range(installed, item)
            if hit:
                return {"state": "affected", "fix": item.get("lessThan")}
            doubt = doubt or hit is None
        # `affected` par defaut : ce qui n'est pas liste est touche.
        doubt = doubt or entry.get("defaultStatus") == "affected"
    return {"state": "unknown" if doubt or not checked else "safe", "fix": None}
