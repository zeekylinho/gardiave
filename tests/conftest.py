import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config, db, ingest, util  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"

CVE_FIXTURES = [
    "CVE-2026-125690.json",  # TeamViewer, CVSS 10, absente du KEV
    "CVE-2026-129481.json",  # PHP 8.3 use-after-free, CVSS 9.2
    "CVE-2026-115560.json",  # PHP serializer, CVSS 9.2, EPSS 0.881
    "CVE-2026-126714.json",  # PHP phpAfterShell, EPSS 0.316
    "CVE-2026-109618.json",  # PHP2Shell, dans le KEV
]


@pytest.fixture()
def con(tmp_path):
    conn = db.connect(tmp_path / "test.db")
    db.init_db(conn)
    yield conn
    conn.close()


@pytest.fixture(scope="session")
def epss_map():
    payload = json.loads((FIXTURES / "epss_sample.json").read_text())
    return {row["cve"]: float(row["epss"]) for row in payload["data"]}


@pytest.fixture()
def loaded(con, epss_map):
    """Charge les 5 CVE reelles (CVE v5) + KEV dans une base temporaire."""
    kev = json.loads((FIXTURES / "kev_sample.json").read_text())
    kev_ids = {entry["cveID"]: entry for entry in kev["vulnerabilities"]}
    for name in CVE_FIXTURES:
        payload = json.loads((FIXTURES / name).read_text())
        cve_id = payload["cveMetadata"]["cveId"]
        cna = payload["containers"]["cna"]
        score, version, severity = ingest._pick_cvss_cve5(cna)
        affected = []
        has_versions = False
        for entry in cna.get("affected", []):
            affected.append({"vendor": entry.get("vendor"), "product": entry.get("product"),
                             "versions": entry.get("versions", [])})
            if any(v.get("status") == "affected" for v in entry.get("versions", [])):
                has_versions = True
        short = payload["cveMetadata"].get("assignerShortName", "")
        in_kev = cve_id in kev_ids
        db.upsert_cve(con, {
            "id": cve_id, "title": cna.get("title"),
            "description": (cna.get("descriptions") or [{}])[0].get("value"),
            "published": payload["cveMetadata"].get("datePublished"),
            "last_modified": payload["cveMetadata"].get("dateUpdated"),
            "cvss": score, "cvss_version": version, "severity": severity,
            "epss": epss_map.get(cve_id), "epss_date": "2026-12-11",
            "kev": 1 if in_kev else 0,
            "kev_date": kev_ids.get(cve_id, {}).get("dateAdded"),
            "kev_ransomware": None,
            "vendor_cna": 0 if short.lower() in {"mitre", "nvd", "cve"} or not short else 1,
            "has_versions": 1 if has_versions else 0,
            "affected_json": json.dumps(affected), "enriched": 1,
        })
        db.add_products(con, cve_id, [(a["vendor"], a["product"]) for a in affected], "cve5")
    con.commit()
    ingest.build_catalog(con)
    return con
