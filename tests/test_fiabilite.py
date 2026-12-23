"""La chaine d'alerte ne perd rien : un test par panne deja constatee."""
import gzip
import json
from datetime import timedelta

import pytest

from app import config, db, incremental, ingest, notify, osv, pipeline, scheduler, scoring, tracking, util

NOW = util.now_utc()


def _feed(tmp_path, cves, name="recent.json.gz"):
    path = tmp_path / name
    path.write_bytes(gzip.compress(json.dumps({"vulnerabilities": [{"cve": c} for c in cves]}).encode()))
    return path


def _cve(cve_id="CVE-2026-0001", cvss=9.2, cpe="a:php:php", days=2, modified=None):
    published = (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"id": cve_id, "published": published, "lastModified": modified or published,
            "descriptions": [{"lang": "en", "value": "x"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": cvss, "baseSeverity": "CRITICAL"}}]},
            "configurations": [{"nodes": [{"cpeMatch": [
                {"vulnerable": True, "criteria": "cpe:2.3:%s:*:*:*:*:*:*:*:*" % cpe}]}]}]}


def _kev(tmp_path, cve_id="CVE-2026-0001", day=None):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({"vulnerabilities": [{
        "cveID": cve_id, "vendorProject": "PHP", "product": "PHP", "vulnerabilityName": "Nom KEV",
        "dateAdded": day or NOW.date().isoformat()}]}))
    return path


class Channel(notify.Notifier):
    """Canal de test : retient ce qu'il recoit, et peut tomber en panne."""

    def __init__(self, name, ok=True):
        self.name, self.ok, self.got = name, ok, []

    def available(self):
        return True

    def send(self, groups):
        if self.ok:
            self.got += [c["id"] for g in groups for c in g.cves]
        return notify.Receipt(self.name, self.ok, "ok" if self.ok else "panne")


@pytest.fixture()
def ready(con, tmp_path, monkeypatch):
    """Une CVE PHP P1 en base, aucun reseau, plage de bureau ouverte."""
    monkeypatch.setattr(ingest, "enrich_cve5", lambda *a: None)
    monkeypatch.setattr(util, "cve5_sleep", lambda: None)
    monkeypatch.setattr(scheduler, "business_hours_now", lambda: True)
    ingest.ingest_nvd(con, _feed(tmp_path, [_cve()]))
    ingest.build_catalog(con)
    return con


def _use(monkeypatch, *channels):
    monkeypatch.setattr(notify, "build_gateway", lambda names=None: notify.Gateway(list(channels)))


# --- les sources ne s'effacent plus entre elles ----------------------------

def test_le_feed_recent_garde_kev_et_epss(ready, tmp_path):
    ingest.ingest_kev(ready, _kev(tmp_path))
    ready.execute("UPDATE cves SET epss=0.97")
    incremental.ingest_recent(ready, _feed(tmp_path, [_cve(modified="2026-12-23T00:00:00")]))
    row = ready.execute("SELECT * FROM cves").fetchone()
    assert (row["kev"], row["epss"], row["cvss"]) == (1, 0.97, 9.2)
    assert scoring.score(row)[0] == "P0"


def test_l_ordre_des_sources_ne_compte_pas(con, tmp_path):
    ingest.ingest_kev(con, _kev(tmp_path))
    ingest.ingest_nvd(con, _feed(tmp_path, [_cve()]))
    ingest.ingest_kev(con, _kev(tmp_path))
    row = con.execute("SELECT * FROM cves").fetchone()
    assert row["kev"] == 1 and row["cvss"] == 9.2 and row["published"]


def test_une_cve_modifiee_repasse_par_l_enrichissement(ready, tmp_path):
    ready.execute("UPDATE cves SET enriched=1")
    ingest.ingest_nvd(ready, _feed(tmp_path, [_cve()]))
    assert ready.execute("SELECT enriched FROM cves").fetchone()[0] == 1, "rien n'a change"
    ingest.ingest_nvd(ready, _feed(tmp_path, [_cve(modified="2026-12-23T00:00:00")]))
    assert ready.execute("SELECT enriched FROM cves").fetchone()[0] == 0


# --- livraison --------------------------------------------------------------

def test_un_canal_lie_dans_l_interface_est_actif(monkeypatch):
    for env in ("", "dryrun"):
        monkeypatch.setattr(config, "NOTIFY_CHANNELS", env)
        monkeypatch.setattr(config, "SLACK_WEBHOOK_URL", "https://x")
        assert [n.name for n in notify.build_gateway().notifiers] == ["slack"]


def test_une_liste_explicite_restreint_le_env_mais_pas_l_interface(monkeypatch):
    monkeypatch.setattr(config, "NOTIFY_CHANNELS", "teams")
    monkeypatch.setattr(config, "TEAMS_WEBHOOK_URL", "https://x")
    monkeypatch.setattr(config, "SLACK_WEBHOOK_URL", "https://x")
    monkeypatch.setattr(config, "UI_CHANNELS", set())
    assert notify.active_channels() == ["teams"]
    monkeypatch.setattr(config, "UI_CHANNELS", {"slack"})
    assert notify.active_channels() == ["teams", "slack"]


def test_dryrun_ne_marque_rien_comme_envoye(ready, monkeypatch):
    _use(monkeypatch, notify.DryRunNotifier())
    pipeline.run_cycle(ready, ["php"])
    assert ready.execute("SELECT notified FROM alerts").fetchone()[0] == 0
    slack = Channel("slack")
    _use(monkeypatch, slack)
    pipeline.run_cycle(ready, ["php"])
    assert slack.got == ["CVE-2026-0001"]


def test_seul_le_canal_en_panne_est_relance(ready, monkeypatch):
    slack, teams = Channel("slack"), Channel("teams", ok=False)
    _use(monkeypatch, slack, teams)
    pipeline.run_cycle(ready, ["php"])
    assert ready.execute("SELECT notified FROM alerts").fetchone()[0] == 0
    teams.ok = True
    pipeline.run_cycle(ready, ["php"])
    pipeline.run_cycle(ready, ["php"])
    assert slack.got == ["CVE-2026-0001"] and teams.got == ["CVE-2026-0001"]
    assert ready.execute("SELECT notified FROM alerts").fetchone()[0] == 1


def test_une_p1_qui_entre_au_kev_repart_en_p0(ready, tmp_path, monkeypatch):
    slack = Channel("slack")
    _use(monkeypatch, slack)
    pipeline.run_cycle(ready, ["php"])
    ingest.ingest_kev(ready, _kev(tmp_path))
    pipeline.run_cycle(ready, ["php"])
    pipeline.run_cycle(ready, ["php"])
    assert slack.got == ["CVE-2026-0001"] * 2, "une fois en P1, une fois en P0, pas davantage"
    row = ready.execute("SELECT * FROM alerts").fetchone()
    assert row["priority"] == "P0" and row["escalated_at"]
    assert "aggravée" in tracking.history(ready, "CVE-2026-0001")[0]["action"]


def test_aggravation_rouvre_une_alerte_ignoree_pas_une_patchee(ready, tmp_path, monkeypatch):
    slack = Channel("slack")
    _use(monkeypatch, slack)
    pipeline.run_cycle(ready, ["php"])
    for status, expected in (("patchee", 1), ("ignoree", 2)):
        ready.execute("UPDATE alerts SET priority='P1', notified=1")
        ready.execute("DELETE FROM deliveries WHERE priority='P0'")
        tracking.set_status(ready, "CVE-2026-0001", status)
        ingest.ingest_kev(ready, _kev(tmp_path))
        pipeline.run_cycle(ready, ["php"])
        assert len(slack.got) == expected, status


def test_une_priorite_ne_redescend_pas(ready, tmp_path, monkeypatch):
    _use(monkeypatch, Channel("slack"))
    ready.execute("UPDATE cves SET epss=0.95")
    pipeline.run_cycle(ready, ["php"])
    ready.execute("UPDATE cves SET epss=0.85")
    pipeline.run_cycle(ready, ["php"])
    assert ready.execute("SELECT priority FROM alerts").fetchone()[0] == "P0"


def test_la_nuit_p0_part_et_p1_attend(ready, tmp_path, monkeypatch):
    monkeypatch.setattr(scheduler, "business_hours_now", lambda: False)
    slack = Channel("slack")
    _use(monkeypatch, slack)
    _, stats = pipeline.run_cycle(ready, ["php"])
    assert slack.got == [] and stats["held"] == 1
    ingest.ingest_kev(ready, _kev(tmp_path))
    pipeline.run_cycle(ready, ["php"])
    assert slack.got == ["CVE-2026-0001"]


def test_un_epss_qui_franchit_le_seuil_rend_une_vieille_cve_actuelle(con, tmp_path):
    ingest.ingest_nvd(con, _feed(tmp_path, [_cve(days=200)]))
    epss = tmp_path / "epss.csv"
    for score, expected in (("0.2", False), ("0.95", True)):
        epss.write_text("cve,epss,percentile\nCVE-2026-0001,%s,0.9\n" % score)
        ingest.ingest_epss_bulk(con, epss)
        assert pipeline.is_new(dict(con.execute("SELECT * FROM cves").fetchone())) is expected


# --- perimetre large, pannes visibles, verrou -------------------------------

def test_un_inventaire_de_cinq_mille_entrees_passe(ready):
    technos = [{"label": "v%d" % i, "vendor_n": "v%d" % i, "product_n": "*"} for i in range(5000)]
    technos.append({"label": "php", "vendor_n": "php", "product_n": "*"})
    assert pipeline.candidate_ids(ready, technos) == ["CVE-2026-0001"]


def _sources(monkeypatch, **results):
    def refresh(name):
        def run(con):
            if isinstance(results[name], Exception):
                raise results[name]
            return results[name]
        return run
    monkeypatch.setattr(incremental, "SOURCES",
                        [(name, name.upper(), refresh(name), 15, 26) for name in results])


def test_une_source_en_panne_se_voit_et_n_arrete_pas_les_autres(ready, monkeypatch):
    _use(monkeypatch, Channel("slack"))
    _sources(monkeypatch, nvd=RuntimeError("NVD coupe"), kev=12)
    _, stats = pipeline.run_cycle(ready, ["php"], refresh_sources=True)
    assert stats["source_errors"] == {"nvd": "NVD coupe"}
    states = {s["name"]: s["state"] for s in incremental.source_states(ready)}
    assert (states["nvd"], states["kev"]) == ("error", "ok")


def test_une_source_recente_n_est_pas_retelechargee(ready, monkeypatch):
    _sources(monkeypatch, nvd=1)
    assert incremental.refresh_sources(ready) == {"nvd": {"ok": True, "items": 1}}
    assert incremental.refresh_sources(ready) == {}


def test_une_source_trop_vieille_est_perimee(ready, monkeypatch):
    _sources(monkeypatch, nvd=1)
    db.set_source(ready, "nvd", items=1)
    ready.execute("UPDATE sources SET last_ok=?", (util.iso(NOW - timedelta(hours=30)),))
    assert incremental.source_states(ready)[0]["state"] == "stale"


def test_l_api_cve_coupee_ne_bloque_pas_le_cycle(ready, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ingest, "enrich_cve5", lambda con, cve_id: calls.append(cve_id) or 1 / 0)
    ingest.ingest_nvd(ready, _feed(tmp_path, [_cve("CVE-2026-%04d" % n) for n in range(2, 40)]))
    alerts = pipeline.evaluate(ready, pipeline.resolve_technos(ready, ["php"]))
    assert len(calls) == pipeline.MAX_ENRICH_FAILURES and len(alerts) == 39
    states = {s["name"]: s["state"] for s in incremental.source_states(ready)}
    assert states["cve5"] == "error"


def test_un_cycle_en_echec_laisse_une_trace(ready, monkeypatch):
    monkeypatch.setattr(pipeline, "evaluate", lambda *a, **k: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        pipeline.run_cycle(ready, ["php"])
    assert "ZeroDivisionError" in json.loads(ready.execute("SELECT stats FROM runs").fetchone()[0])["error"]


def test_un_seul_cycle_a_la_fois(monkeypatch):
    monkeypatch.setattr(scheduler, "_cycle", lambda: pytest.fail("deux cycles en meme temps"))
    with scheduler.CYCLE_LOCK:
        assert scheduler.run_now() is False and scheduler.start_now() is False
        scheduler._job()


def test_deux_heures_n_est_pas_une_heure():
    assert str(scheduler.build_trigger("2h")) != str(scheduler.build_trigger("1h"))
    assert "*/2" in str(scheduler.build_trigger("2h"))


@pytest.mark.parametrize("value,expected", [
    ("mon-fri", {0, 1, 2, 3, 4}), ("sat-mon", {5, 6, 0}), ("mon,wed", {0, 2})])
def test_jours_ouvres(value, expected):
    assert scheduler.parse_days(value) == expected


# --- OSV --------------------------------------------------------------------

def _advisory(cve_id="CVE-2021-23337"):
    return [{"id": cve_id, "title": "Injection lodash", "cvss": 8.0, "severity": "HIGH",
             "published": "2021-02-15T00:00:00Z", "fixed_versions": ["4.17.21"]}]


def test_osv_cree_la_fiche_et_reste_silencieux_sur_l_historique(ready, monkeypatch):
    monkeypatch.setattr(osv, "query", lambda *a: _advisory())
    slack = Channel("slack")
    _use(monkeypatch, slack)
    pipeline.run_cycle(ready, ["npm:lodash@4.17.15"])
    row = ready.execute("SELECT c.title, c.cvss FROM alerts a JOIN cves c ON c.id=a.cve_id").fetchone()
    assert tuple(row) == ("Injection lodash", 8.0)
    assert slack.got == [], "avis de 2021 : visible dans l'interface, pas de message"


def test_osv_profite_du_kev_local(ready, tmp_path, monkeypatch):
    monkeypatch.setattr(osv, "query", lambda *a: _advisory("CVE-2026-0001"))
    ingest.ingest_kev(ready, _kev(tmp_path))
    alert = pipeline.osv_alerts(["npm:lodash@4.17.15"], con=ready)[0]
    assert alert["priority"] == "P0"


def test_une_cve_vue_par_deux_chemins_reste_une_alerte(ready, monkeypatch):
    monkeypatch.setattr(osv, "query", lambda *a: _advisory("CVE-2026-0001"))
    _use(monkeypatch, Channel("slack"))
    pipeline.run_cycle(ready, ["php", "npm:lodash@4.17.15"])
    rows = ready.execute("SELECT technos FROM alerts").fetchall()
    assert [json.loads(r[0]) for r in rows] == [["php", "npm:lodash@4.17.15"]]
