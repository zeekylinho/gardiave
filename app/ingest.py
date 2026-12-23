"""Ingestion des sources : KEV (CISA), EPSS (FIRST), feed NVD 2.0, CVE v5 (MITRE)."""
import gzip
import json
import re
import sys
from pathlib import Path

from . import config, db, util


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def _pick_cvss(metrics):
    """Retourne (score, version, severite) le plus eleve parmi les metriques NVD."""
    best = (None, None, None)
    if isinstance(metrics, dict):
        metrics = [metrics]
    for metric in metrics or []:
        if not isinstance(metric, dict):
            continue
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            for entry in metric.get(key, []) or []:
                data = entry.get("cvssData") or {}
                score = data.get("baseScore")
                if score is None:
                    continue
                severity = data.get("baseSeverity") or entry.get("baseSeverity")
                if best[0] is None or float(score) > best[0]:
                    best = (float(score), data.get("version") or key, severity)
    return best


def _pick_cvss_cve5(cna):
    best = (None, None, None)
    for item in cna.get("metrics", []) or []:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
            data = item.get(key)
            if not isinstance(data, dict):
                continue
            score = data.get("baseScore")
            if score is None:
                continue
            if best[0] is None or float(score) > best[0]:
                best = (float(score), data.get("version") or key, data.get("baseSeverity"))
    return best


def load_nvd_feed(path):
    path = Path(path)
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8") as handle:
        return json.load(handle)


def _nvd_products(cve_obj):
    """Couples (vendor, product) des configurations CPE vulnerables.

    Applications (`a`), systemes (`o`) et materiel (`h`) : FortiOS, Cisco IOS XE ou
    Windows Server sont des CPE `o`, c'est le coeur d'un parc d'infrastructure.
    """
    out = []
    for cfg in cve_obj.get("configurations", []) or []:
        for node in cfg.get("nodes", []) or []:
            for match in node.get("cpeMatch", []) or []:
                if not match.get("vulnerable"):
                    continue
                parsed = util.parse_cpe(match.get("criteria", ""))
                if parsed and parsed[0] in ("a", "o", "h"):
                    out.append((parsed[1], parsed[2]))
    return out


def _nvd_affected_products(cve_obj):
    out = []
    for block in cve_obj.get("affected", []) or []:
        for entry in block.get("affectedData", []) or []:
            vendor, product = entry.get("vendor"), entry.get("product")
            if vendor and product:
                out.append((vendor, product))
    return out


def _has_versions_nvd(cve_obj):
    for block in cve_obj.get("affected", []) or []:
        for entry in block.get("affectedData", []) or []:
            for version in entry.get("versions", []) or []:
                if version.get("status") in (None, "affected"):
                    return True
    return False


def ingest_nvd(con, path, year=None, limit=None):
    """Charge un feed NVD, annuel ou recent (gz ou json). Idempotent : upsert par CVE.

    Une CVE que NVD n'a pas modifiee depuis le dernier passage est laissee telle
    quelle. Une CVE modifiee repasse par l'enrichissement CVE v5.
    """
    label = "NVD %s" % (year or Path(path).name)
    _log("ingestion %s" % label)
    payload = load_nvd_feed(path)
    known = {row[0]: row[1] for row in con.execute("SELECT id, nvd_modified FROM cves")}
    count = 0
    for wrapper in payload.get("vulnerabilities", []):
        cve_obj = wrapper.get("cve", {})
        cve_id = cve_obj.get("id")
        if not cve_id or cve_obj.get("vulnStatus") == "Rejected":
            continue
        count += 1
        # Toujours rejoue : une base d'avant la prise en compte des CPE `o` les rattrape.
        db.add_products(con, cve_id, _nvd_products(cve_obj) + _nvd_affected_products(cve_obj), "nvd")
        modified = cve_obj.get("lastModified")
        if known.get(cve_id) is None or known[cve_id] != modified:
            score, version, severity = _pick_cvss(cve_obj.get("metrics"))
            descriptions = {d.get("lang"): d.get("value") for d in cve_obj.get("descriptions", []) or []}
            db.upsert_cve(con, {
                "id": cve_id, "description": descriptions.get("en"),
                "published": cve_obj.get("published"), "last_modified": modified,
                "cvss": score, "cvss_version": version, "severity": severity,
                "has_versions": 1 if _has_versions_nvd(cve_obj) else None,
                "enriched": 0, "nvd_modified": modified,
            })
        if count % 20000 == 0:
            con.commit()
            _log("  %s CVE traitees" % count)
        if limit and count >= limit:
            break
    con.commit()
    _log("%s : %s CVE" % (label, count))
    return count


def ingest_kev(con, path):
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = payload.get("vulnerabilities", [])
    for entry in entries:
        cve_id = entry.get("cveID")
        if not cve_id:
            continue
        # Le KEV ne connait ni CVSS ni date de publication : il complete, il n'ecrase pas.
        con.execute(
            "INSERT INTO cves (id, title, description, kev, kev_date, kev_ransomware) VALUES (?,?,?,1,?,?) "
            "ON CONFLICT(id) DO UPDATE SET kev=1, kev_date=excluded.kev_date, "
            "kev_ransomware=excluded.kev_ransomware, title=COALESCE(title, excluded.title), "
            "description=COALESCE(description, excluded.description)",
            (cve_id, entry.get("vulnerabilityName"), entry.get("shortDescription"),
             entry.get("dateAdded"), entry.get("knownRansomwareCampaignUse")))
        db.add_products(con, cve_id, [(entry.get("vendorProject"), entry.get("product"))], "kev")
    con.commit()
    _log("KEV : %s entrees" % len(entries))
    return len(entries)


_EPSS_DATE_RE = re.compile(r"score_date:([0-9T:\-Z\.]+)")


def ingest_epss_bulk(con, path):
    """CSV gzippe FIRST (en-tete '#model_version:...,score_date:...'). Met a jour cves.epss."""
    path = Path(path)
    opener = gzip.open if str(path).endswith(".gz") else open
    score_date = "unknown"
    updated = 0
    seen = 0
    with opener(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            if line.startswith("#"):
                found = _EPSS_DATE_RE.search(line)
                if found:
                    score_date = found.group(1)[:10]
                continue
            parts = line.split(",")
            if len(parts) < 3 or not parts[0].startswith("CVE-"):
                continue
            try:
                score = float(parts[1])
            except ValueError:
                continue
            seen += 1
            cur = con.execute(
                "UPDATE cves SET epss_p0_date = CASE WHEN epss < ? AND ? >= ? THEN ? ELSE epss_p0_date END, "
                "epss=?, epss_date=? WHERE id=?",
                (config.EPSS_P0, score, config.EPSS_P0, util.today_iso(), score, score_date, parts[0]))
            updated += cur.rowcount
            if seen % 50000 == 0:
                con.commit()
    con.commit()
    _log("EPSS bulk (%s) : %s lignes lues, %s CVE mises a jour" % (score_date, seen, updated))
    return updated


def update_epss_api(con, cve_ids, chunk=50):
    """Fallback : API FIRST par paquets de CVE (utile quand le CSV ne couvre pas la CVE)."""
    updated = 0
    cve_ids = list(cve_ids)
    for start in range(0, len(cve_ids), chunk):
        batch = cve_ids[start:start + chunk]
        url = "%s?cve=%s" % (config.EPSS_API_URL, ",".join(batch))
        payload = util.http_get_json(url)
        for row in payload.get("data", []):
            con.execute("UPDATE cves SET epss=?, epss_date=? WHERE id=?",
                        (float(row["epss"]), row.get("date"), row["cve"]))
            updated += 1
        con.commit()
    _log("EPSS API : %s CVE mises a jour" % updated)
    return updated


# Emetteurs de CVE qui ne sont pas l'editeur du produit : leur avis ne vaut pas un
# « advisory editeur » et ne doit donc pas suffire a declencher une P0.
THIRD_PARTY_CNAS = {
    "mitre", "nvd", "cve", "vuldb", "cisa-adp", "cisa-ics", "cisa-cg", "icscert", "certcc",
    "github_m", "patchstack", "wordfence", "wpscan", "vulncheck", "hackerone", "zdi", "snyk",
    "tenable", "talos", "jpcert", "twcert", "incibe", "cert-pl", "certvde", "krcert", "fluid attacks",
    "huntr_ai", "@huntrdev", "bugcrowd", "synack", "trellix", "flexera",
}


def enrich_cve5(con, cve_id):
    """Complete une CVE via l API CVE v5 : titre, CVSS CNA, versions affectees, produits."""
    payload = util.http_get_json(config.CVE_API_URL.format(cve=cve_id))
    meta = payload.get("cveMetadata", {})
    containers = payload.get("containers", {})
    cna = containers.get("cna", {}) or {}
    score, version, severity = _pick_cvss_cve5(cna)
    affected = []
    has_versions = False
    for entry in cna.get("affected", []) or []:
        vendor, product = entry.get("vendor"), entry.get("product")
        if vendor and product:
            affected.append({"vendor": vendor, "product": product,
                             "defaultStatus": entry.get("defaultStatus"),
                             "versions": entry.get("versions", [])})
            for ver in entry.get("versions", []) or []:
                if ver.get("status") == "affected":
                    has_versions = True
    short_name = meta.get("assignerShortName") or ""
    con.execute(
        "UPDATE cves SET title=COALESCE(?, title), cvss=COALESCE(?, cvss), cvss_version=COALESCE(?, cvss_version),"
        " severity=COALESCE(?, severity), has_versions=?, vendor_cna=?, affected_json=?, enriched=1,"
        " last_modified=COALESCE(?, last_modified), published=COALESCE(published, ?) WHERE id=?",
        (cna.get("title"), score, version, severity, 1 if has_versions else 0,
         0 if short_name.lower() in THIRD_PARTY_CNAS or not short_name else 1,
         json.dumps(affected, ensure_ascii=False), meta.get("dateUpdated"), meta.get("datePublished"), cve_id))
    con.commit()
    db.add_products(con, cve_id, [(a["vendor"], a["product"]) for a in affected], "cve5")
    con.commit()
    return payload


def prettify(key):
    """teamviewer_quick_support -> Teamviewer Quick Support (affichage seulement)."""
    return " ".join(part.capitalize() for part in key.split("_") if part)


def extend_catalog(con):
    """Ajoute au catalogue les couples apparus depuis sa derniere construction."""
    rows = con.execute(
        "SELECT p.vendor_n, p.product_n, GROUP_CONCAT(DISTINCT p.source) FROM cve_products p "
        "LEFT JOIN technos t ON t.vendor_n = p.vendor_n AND t.product_n = p.product_n "
        "WHERE t.id IS NULL GROUP BY p.vendor_n, p.product_n").fetchall()
    con.executemany(
        "INSERT OR IGNORE INTO technos (vendor, product, cpe, sources, vendor_n, product_n) "
        "VALUES (?,?,?,?,?,?)",
        [(prettify(v), prettify(p), None, s, v, p) for v, p, s in rows])
    con.commit()
    return len(rows)


def build_catalog(con):
    """Catalogue local des technos : couples vendor:product derives du CPE NVD, du KEV et du CNA."""
    con.execute("DELETE FROM technos")
    rows = con.execute(
        "SELECT vendor_n, product_n, GROUP_CONCAT(DISTINCT source) FROM cve_products "
        "GROUP BY vendor_n, product_n").fetchall()
    con.executemany(
        "INSERT OR IGNORE INTO technos (vendor, product, cpe, sources, vendor_n, product_n) "
        "VALUES (?,?,?,?,?,?)",
        [(prettify(v), prettify(p), None, s, v, p) for v, p, s in rows])
    con.commit()
    total = con.execute("SELECT COUNT(*) FROM technos").fetchone()[0]
    vendors = con.execute("SELECT COUNT(DISTINCT vendor_n) FROM technos").fetchone()[0]
    _log("catalogue : %s couples vendor:product, %s vendors" % (total, vendors))
    return total
