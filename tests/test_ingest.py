"""Tests d'ingestion : parsing NVD, KEV, EPSS, CVE v5, catalogue."""
import gzip
import json
from pathlib import Path

import pytest

from app import db, ingest

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _nvd_cve(cve_id="CVE-2026-0001", cvss=9.8, cpe=None, versions=None, status=None):
    obj = {
        "id": cve_id,
        "published": "2026-12-01T10:00:00.000",
        "lastModified": "2026-12-02T10:00:00.000",
        "vulnStatus": status or "Analyzed",
        "descriptions": [{"lang": "en", "value": "Une faille de test"}],
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": cvss, "baseSeverity": "CRITICAL"},
                                       "type": "Primary"}]},
    }
    if cpe:
        obj["configurations"] = [{"nodes": [{"operator": "OR", "cpeMatch": [
            {"vulnerable": True, "criteria": cpe}]}]}]
    if versions:
        obj["affected"] = [{"affectedData": [{"vendor": "PHP", "product": "PHP",
                                              "versions": [{"status": versions}]}]}]
    return obj


def _write_feed(tmp_path, cves, name="nvdcve-2.0-2026.json.gz", compress=True):
    payload = {"vulnerabilities": [{"cve": c} for c in cves]}
    target = tmp_path / name
    raw = json.dumps(payload).encode()
    if compress:
        target.write_bytes(gzip.compress(raw))
    else:
        target.write_bytes(raw)
    return target


# --- CVSS -----------------------------------------------------------------

def test_pick_cvss_v31_prioritaire():
    metrics = {
        "cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}],
        "cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}],
    }
    score, version, severity = ingest._pick_cvss(metrics)
    assert score == 9.8 and severity == "CRITICAL"


def test_pick_cvss_sans_metriques():
    assert ingest._pick_cvss({}) == (None, None, None)
    assert ingest._pick_cvss(None) == (None, None, None)


def test_pick_cvss_cve5_depuis_record_reel():
    payload = json.loads((FIXTURES / "CVE-2026-125690.json").read_text())
    score, version, severity = ingest._pick_cvss_cve5(payload["containers"]["cna"])
    assert score == 10.0
    assert severity == "CRITICAL"


# --- parsing NVD ----------------------------------------------------------

def test_nvd_products_extrait_les_cpe_vulnerables():
    obj = _nvd_cve(cpe="cpe:2.3:a:teamviewer:teamviewer:15.0:*:*:*:*:*:*:*")
    assert ingest._nvd_products(obj) == [("teamviewer", "teamviewer")]


def test_nvd_products_ignore_les_cpe_non_vulnerables():
    obj = {"configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": False, "criteria": "cpe:2.3:a:foo:bar:1.0:*:*:*:*:*:*:*"}]}]}]}
    assert ingest._nvd_products(obj) == []


@pytest.mark.parametrize("cpe,expected", [
    ("cpe:2.3:o:fortinet:fortios:7.4:*:*:*:*:*:*:*", ("fortinet", "fortios")),
    ("cpe:2.3:o:cisco:ios_xe:17.9:*:*:*:*:*:*:*", ("cisco", "ios_xe")),
    ("cpe:2.3:h:zyxel:nas326:-:*:*:*:*:*:*:*", ("zyxel", "nas326")),
])
def test_nvd_products_garde_systemes_et_materiel(cpe, expected):
    """Un parc d'infrastructure, c'est d'abord des CPE `o`."""
    assert ingest._nvd_products(_nvd_cve(cpe=cpe)) == [expected]


def test_nvd_has_versions():
    assert ingest._has_versions_nvd(_nvd_cve(versions="affected")) is True
    assert ingest._has_versions_nvd(_nvd_cve(versions="unaffected")) is False
    assert ingest._has_versions_nvd(_nvd_cve()) is False


def test_ingest_nvd_gz(tmp_path, con):
    feed = _write_feed(tmp_path, [
        _nvd_cve("CVE-2026-0001", cpe="cpe:2.3:a:php:php:8.1:*:*:*:*:*:*:*"),
        _nvd_cve("CVE-2026-0002", cpe="cpe:2.3:a:nginx:nginx:1.2:*:*:*:*:*:*:*"),
    ])
    assert ingest.ingest_nvd(con, feed, year=2026) == 2
    assert con.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 2
    assert con.execute("SELECT COUNT(*) FROM cve_products").fetchone()[0] == 2


def test_ingest_nvd_json_non_compresse(tmp_path, con):
    feed = _write_feed(tmp_path, [_nvd_cve()], name="feed.json", compress=False)
    assert ingest.ingest_nvd(con, feed) == 1


def test_ingest_nvd_ignore_les_rejected(tmp_path, con):
    feed = _write_feed(tmp_path, [_nvd_cve("CVE-2026-0003", status="Rejected")])
    assert ingest.ingest_nvd(con, feed) == 0


def test_ingest_nvd_idempotent(tmp_path, con):
    feed = _write_feed(tmp_path, [_nvd_cve()])
    ingest.ingest_nvd(con, feed)
    ingest.ingest_nvd(con, feed)
    assert con.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 1


def test_ingest_nvd_limit(tmp_path, con):
    feed = _write_feed(tmp_path, [_nvd_cve("CVE-2026-00%02d" % i) for i in range(5)])
    assert ingest.ingest_nvd(con, feed, limit=2) == 2


# --- KEV ------------------------------------------------------------------

def test_ingest_kev(tmp_path, con):
    api_dir = tmp_path
    (api_dir / "kev.json").write_text(json.dumps({"vulnerabilities": [{
        "cveID": "CVE-2026-109618", "vulnerabilityName": "PHP2Shell",
        "shortDescription": "RCE", "dateAdded": "2026-10-26",
        "vendorProject": "PHP Group", "product": "PHP",
        "knownRansomwareCampaignUse": "Unknown"}]}))
    assert ingest.ingest_kev(con, api_dir / "kev.json") == 1
    row = con.execute("SELECT * FROM cves WHERE id='CVE-2026-109618'").fetchone()
    assert row["kev"] == 1 and row["kev_date"] == "2026-10-26"
    assert con.execute("SELECT source FROM cve_products").fetchone()["source"] == "kev"


def test_ingest_kev_ignore_sans_cveid(tmp_path, con):
    (tmp_path / "k.json").write_text(json.dumps({"vulnerabilities": [{"product": "x"}]}))
    ingest.ingest_kev(con, tmp_path / "k.json")
    assert con.execute("SELECT COUNT(*) FROM cves").fetchone()[0] == 0


# --- CVE v5 ---------------------------------------------------------------

def test_enrich_cve5_remplit_les_versions(con, monkeypatch):
    payload = json.loads((FIXTURES / "CVE-2026-125690.json").read_text())
    monkeypatch.setattr(ingest.util, "http_get_json", lambda *a, **k: payload)
    monkeypatch.setattr(ingest.util, "cve5_sleep", lambda: None)
    db.upsert_cve(con, {"id": "CVE-2026-125690"})
    con.commit()
    ingest.enrich_cve5(con, "CVE-2026-125690")
    row = con.execute("SELECT * FROM cves WHERE id='CVE-2026-125690'").fetchone()
    assert row["enriched"] == 1
    assert row["has_versions"] == 1
    assert row["vendor_cna"] == 1
    assert row["cvss"] == 10.0
    assert "teamviewer" in row["affected_json"].lower()


# --- catalogue ------------------------------------------------------------

def test_build_catalog_depuis_cve_products(con):
    db.upsert_cve(con, {"id": "CVE-1"})
    db.add_products(con, "CVE-1", [("PHP", "PHP"), ("TeamViewer", "Full Client")], "nvd")
    con.commit()
    total = ingest.build_catalog(con)
    assert total == 2
    rows = con.execute("SELECT vendor_n FROM technos ORDER BY vendor_n").fetchall()
    assert [r[0] for r in rows] == ["php", "teamviewer"]


def test_build_catalog_idempotent(con):
    db.upsert_cve(con, {"id": "CVE-1"})
    db.add_products(con, "CVE-1", [("php", "php")], "nvd")
    con.commit()
    ingest.build_catalog(con)
    ingest.build_catalog(con)
    assert con.execute("SELECT COUNT(*) FROM technos").fetchone()[0] == 1


def test_prettify():
    assert ingest.prettify("full_client") == "Full Client"


# --- EPSS -----------------------------------------------------------------

def test_ingest_epss_bulk(tmp_path, con):
    path = tmp_path / "epss.csv"
    path.write_text("cve,epss,percentile\n"
                    "CVE-2026-125690,0.0742,0.947\n"
                    "CVE-2026-115560,0.881,0.99\n")
    db.upsert_cve(con, {"id": "CVE-2026-125690"})
    con.commit()
    count = ingest.ingest_epss_bulk(con, path)
    assert count >= 1
    row = con.execute("SELECT epss FROM cves WHERE id='CVE-2026-125690'").fetchone()
    assert abs(row["epss"] - 0.0742) < 1e-6
