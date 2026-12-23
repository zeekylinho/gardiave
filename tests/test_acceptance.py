"""Test d acceptation Sprint 0 : vrais enregistrements CVE v5 et vrais scores EPSS.

Cas imposes :
  - CVE-2026-125690 (TeamViewer, CVSS 10, EPSS 0.0742, hors KEV) doit sortir en P0.
  - la vague PHP de novembre 2026 doit sortir en P0/P1.
"""
import json
from datetime import timedelta

from app import pipeline, scoring, util

TEAMVIEWER = "CVE-2026-125690"
PHP_WAVE = ["CVE-2026-129481", "CVE-2026-115560", "CVE-2026-126714"]
PHP2SHELL = "CVE-2026-109618"


def _by_id(alerts):
    return {alert["id"]: alert for alert in alerts}


def test_catalogue_teamviewer_est_vendor_level(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    teamviewer = [t for t in technos if t["label"] == "teamviewer"][0]
    assert teamviewer["vendor_n"] == "teamviewer"
    assert teamviewer["product_n"] == "*", "option A : alerte au niveau vendor"


def test_teamviewer_sort_en_p0(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    alert = alerts[TEAMVIEWER]
    assert alert["priority"] == scoring.P0, alert["reasons"]
    assert alert["kev"] == 0, "le cas d ecole est bien hors KEV"
    assert alert["epss"] < 0.5, "EPSS seul ne suffirait pas"
    assert alert["cvss"] == 10.0
    assert any("mûre" in reason for reason in alert["reasons"])


def test_vague_php_au_moins_p1(loaded):
    technos = pipeline.resolve_technos(loaded, ["php"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    for cve_id in PHP_WAVE:
        assert cve_id in alerts, "%s non detectee" % cve_id
        assert alerts[cve_id]["priority"] in (scoring.P0, scoring.P1), alerts[cve_id]["reasons"]
    assert alerts["CVE-2026-115560"]["priority"] == scoring.P1  # EPSS 0.881 + CVSS 9.2
    assert alerts["CVE-2026-129481"]["priority"] == scoring.P1  # CVSS 9.2, EPSS 0.086


def test_php2shell_kev_sort_en_p0(loaded):
    technos = pipeline.resolve_technos(loaded, ["php"])
    alerts = _by_id(pipeline.evaluate(loaded, technos, enrich=False))
    assert alerts[PHP2SHELL]["priority"] == scoring.P0
    assert alerts[PHP2SHELL]["kev"] == 1


def test_idempotence_une_cve_une_alerte(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    now = util.parse_dt("2026-12-11T23:00:00Z")
    first, _ = pipeline.persist(loaded, alerts, now=now, only_new=False)
    second, _ = pipeline.persist(loaded, alerts, now=now, only_new=False)
    assert first == 5, first
    assert second == 0, second
    total = loaded.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert total == 5


def test_p2_jamais_persistee(loaded):
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    p2 = [a for a in alerts if a["priority"] == scoring.P2]
    pipeline.persist(loaded, alerts, now=util.parse_dt("2026-12-11T23:00:00Z"), only_new=False)
    for alert in p2:
        row = loaded.execute("SELECT 1 FROM alerts WHERE cve_id=?", (alert["id"],)).fetchone()
        assert row is None


# --- filtre de nouveaute ---------------------------------------------------

def test_historique_jamais_alerte(loaded):
    """CVE-2024-4577 (PHP, KEV, EPSS 0.9997) est bien P0 mais date de 2024."""
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    # On simule le passage du robot 5 jours apres la publication TeamViewer.
    now = util.parse_dt("2026-12-12T23:00:00Z")
    created, skipped = pipeline.persist(loaded, alerts, now=now)
    ids = {row["cve_id"] for row in loaded.execute("SELECT cve_id FROM alerts")}
    assert "CVE-2024-4577" not in ids, "une CVE de 2024 ne doit pas partir en alerte"
    assert "CVE-2026-125690" in ids, "la TeamViewer de la semaine doit partir"
    assert created >= 1 and skipped >= 1, (created, skipped)


def test_cve_fraiche_est_nouvelle(loaded):
    alert = {"id": "CVE-2026-125690", "published": "2026-12-11T10:00:00Z", "kev_date": None}
    assert pipeline.is_new(alert, now=util.parse_dt("2026-12-11T23:00:00Z")) is True


def test_cve_ancienne_n_est_pas_nouvelle(loaded):
    alert = {"id": "CVE-2024-4577", "published": "2024-06-07T00:00:00Z", "kev_date": "2024-06-12"}
    assert pipeline.is_new(alert, now=util.parse_dt("2026-12-11T23:00:00Z")) is False


def test_entree_kev_recente_est_nouvelle(loaded):
    """Une vieille CVE qui vient d'entrer au KEV doit alerter : c'est le signal."""
    alert = {"id": "CVE-2019-11043", "published": "2019-10-01T00:00:00Z", "kev_date": "2026-12-10"}
    assert pipeline.is_new(alert, now=util.parse_dt("2026-12-11T23:00:00Z")) is True


def test_fenetre_surchargeable(loaded):
    alert = {"id": "CVE-2024-4577", "published": "2024-06-07T00:00:00Z", "kev_date": None}
    now = util.parse_dt("2026-12-11T23:00:00Z")
    assert pipeline.is_new(alert, now=now, window_hours=24) is False
    assert pipeline.is_new(alert, now=now, window_hours=100000) is True


def test_push_ne_repasse_jamais(loaded):
    """Une alerte deja notifiee n'est jamais re-poussee."""
    technos = pipeline.resolve_technos(loaded, ["teamviewer", "php"])
    alerts = pipeline.evaluate(loaded, technos, enrich=False)
    now = util.parse_dt("2026-12-11T23:00:00Z")
    pipeline.persist(loaded, alerts, now=now)
    fresh = pipeline.fresh_alerts(loaded, alerts, now=now)
    assert fresh, "il doit rester au moins la TeamViewer fraiche"
    pipeline.mark_notified(loaded, fresh, now=now)
    assert pipeline.fresh_alerts(loaded, alerts, now=now) == []


def test_frankenphp_n_est_pas_php(loaded):
    """Le CPE range FrankenPHP sous vendor=php : ce n'est pas le langage."""
    loaded.execute("INSERT INTO cve_products (cve_id, vendor_n, product_n, source) "
                   "VALUES ('CVE-2026-125690', 'php', 'frankenphp', 'nvd')")
    loaded.commit()
    technos = pipeline.resolve_technos(loaded, ["php"])
    labels = pipeline._matching_labels(loaded, TEAMVIEWER, technos)
    assert labels == [], labels
