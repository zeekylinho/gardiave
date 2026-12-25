"""Connexion, droits, reglages et traitement des alertes par l'API."""
import pytest
from fastapi.testclient import TestClient

from app import channels, config, db, notify, scheduler, settings, tracking
from app.api import create_app

ADMIN = {"X-Admin-Token": "s3cret"}


@pytest.fixture()
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "api.db")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "s3cret")
    monkeypatch.setattr(config, "UI_CHANNELS", set())
    for key in settings.FIELDS:  # rendus a leur valeur en fin de test
        monkeypatch.setattr(config, key, getattr(config, key))
    con = db.connect()
    db.init_db(con)
    for n, vendor, product in ((1, "microsoft", "office"), (2, "microsoft", "azure"), (3, "php_group", "php")):
        cve_id = "CVE-2026-000%d" % n
        db.upsert_cve(con, {"id": cve_id, "title": product, "cvss": 9.1, "published": "2026-12-0%d" % n})
        db.add_products(con, cve_id, [(vendor, product)], "nvd")
        con.execute("INSERT INTO alerts (cve_id, priority, technos, created_at) VALUES (?, 'P1', '[\"x\"]', 'd')",
                    (cve_id,))
        con.execute("INSERT INTO technos (vendor, product, vendor_n, product_n) VALUES (?,?,?,?)",
                    (vendor, product, vendor, product))
    con.commit()
    con.close()
    return TestClient(create_app())


def _member(api):
    api.post("/users", headers=ADMIN, json={"username": "lea", "password": "motdepasse1", "display_name": "Léa"})
    assert api.post("/login", json={"username": "lea", "password": "motdepasse1"}).status_code == 200


# --- connexion --------------------------------------------------------------

def test_annuler_rend_l_alerte_a_son_responsable(tmp_path):
    con = db.connect(tmp_path / "suivi.db")
    db.init_db(con)
    tracking.assign(con, "CVE-2026-0001", "Karim", by="admin")
    tracking.set_status(con, "CVE-2026-0001", "patchee", by="Léa")
    assert tracking.set_status(con, "CVE-2026-0001", "en_cours", by="Léa", undo=True)["by"] == "Karim"
    assert tracking.statuses(con, ["CVE-2026-0001"])["CVE-2026-0001"]["updated_by"] == "Karim"
    tracking.set_status(con, "CVE-2026-0001", "patchee", by="Karim")
    assert tracking.set_status(con, "CVE-2026-0001", "en_cours", by="Léa")["by"] == "Léa"  # vraie reprise


def test_connexion_et_deconnexion(api):
    assert api.get("/me").json()["user"] is None
    resp = api.post("/login", json={"password": "s3cret"})
    assert "HttpOnly" in resp.headers["set-cookie"] and "s3cret" not in resp.headers["set-cookie"]
    assert api.get("/me").json()["user"]["role"] == "admin"
    api.post("/logout")
    assert api.get("/me").json()["user"] is None


def test_un_membre_traite_les_alertes_mais_ne_configure_pas(api):
    _member(api)
    resp = api.post("/alerts/CVE-2026-0001/status", json={"status": "en_cours", "by": "quelqu'un d'autre"})
    assert resp.json()["by"] == "Léa", "le nom vient de la session, pas du corps"
    assert api.put("/settings", json={"EPSS_P0": 0.8}).status_code == 403
    assert api.post("/families/php", json={"watch": True}).status_code == 403
    assert api.get("/users").status_code == 403


def test_changer_de_role_ferme_les_sessions(api):
    _member(api)
    assert api.get("/api/admin/overview").status_code == 403
    assert api.patch("/users/lea", headers=ADMIN, json={"role": "admin"}).status_code == 200
    assert api.get("/me").json()["user"] is None, "l'ancienne session portait l'ancien rôle"
    api.post("/login", json={"username": "lea", "password": "motdepasse1"})
    assert api.get("/api/admin/overview").status_code == 200


def test_changer_un_mot_de_passe(api):
    _member(api)
    assert api.patch("/users/lea", headers=ADMIN, json={"password": "court"}).status_code == 400
    assert api.patch("/users/lea", headers=ADMIN, json={"password": "nouveaumdp"}).status_code == 200
    assert api.post("/login", json={"username": "lea", "password": "motdepasse1"}).status_code == 401
    assert api.post("/login", json={"username": "lea", "password": "nouveaumdp"}).status_code == 200
    assert api.patch("/users/inconnu", headers=ADMIN, json={"role": "admin"}).status_code == 404
    assert api.patch("/users/lea", headers=ADMIN, json={"role": "chef"}).status_code == 400


def test_confier_une_alerte(api):
    _member(api)
    body = {"cve_ids": ["CVE-2026-0001"], "to": "lea"}
    assert api.post("/alerts/assign", json=body).status_code == 403, "un membre ne distribue pas le travail"
    assert api.post("/alerts/assign", headers=ADMIN, json=body).json()["items"][0]["by"] == "Léa"
    detail = api.get("/api/cve/CVE-2026-0001").json()
    assert (detail["alert"]["status"], detail["alert"]["updated_by"]) == ("en_cours", "Léa")
    assert (detail["history"][0]["by"], detail["history"][0]["action"]) == ("admin", "confiée à Léa")
    assert api.post("/alerts/assign", headers=ADMIN, json={**body, "to": "x"}).status_code == 404
    assert api.post("/alerts/assign", headers=ADMIN, json={"cve_ids": [], "to": "lea"}).status_code == 404


def test_tableau_de_bord(api, monkeypatch):
    monkeypatch.setattr(config, "PUBLIC_READ", True)
    con = db.connect()
    con.execute("UPDATE alerts SET priority='P0', created_at='2026-01-01T00:00:00+00:00'")
    con.commit()
    con.close()
    _member(api)
    api.post("/alerts/status", json={"cve_ids": ["CVE-2026-0001"], "status": "en_cours"})
    api.post("/alerts/status", json={"cve_ids": ["CVE-2026-0002"], "status": "patchee"})
    api.put("/settings", headers=ADMIN, json={"EPSS_P0": 0.8})
    board = api.get("/api/admin/overview", headers=ADMIN).json()
    assert board["alerts"] == {"open": 2, "free": 1, "severity": {"critical": 2}}
    lea = next(p for p in board["people"] if p["name"] == "Léa")
    assert (lea["role"], lea["open"], lea["done"]) == ("member", 1, 1)
    assert board["patched"] == 1 and board["median_take_hours"] > 24
    texts = [t["text"] for t in board["todo"]]
    assert "1 P0 sans responsable depuis plus de 24 h" in texts and "Aucune techno surveillée" in texts
    assert board["todo"][0]["level"] == "bad", "le plus bloquant d'abord"
    assert {"réglages : Risque EPSS de P0", "compte lea créé", "patchée"} <= {a["action"] for a in board["activity"]}


def test_un_compte_supprime_perd_sa_session(api):
    _member(api)
    api.delete("/users/lea", headers=ADMIN)
    assert api.get("/me").json()["user"] is None


@pytest.mark.parametrize("attempt", [
    lambda api: api.post("/login", json={"password": "faux"}),
    lambda api: api.get("/users", headers={"X-Admin-Token": "faux"}),
])
def test_les_essais_de_mot_de_passe_sont_freines(api, attempt):
    for _ in range(10):
        assert attempt(api).status_code == 401
    assert api.post("/login", json={"password": "s3cret"}).status_code == 429
    assert api.get("/users", headers=ADMIN).status_code == 401


def test_lecture_fermee(api, monkeypatch):
    monkeypatch.setattr(config, "PUBLIC_READ", False)
    for path in ("/inventory", "/alerts", "/tracking", "/runs", "/channels", "/api/admin/overview", "/export.md", "/overview",
                 "/api/cve/CVE-2026-0001", "/settings", "/docs", "/openapi.json", "/advisories"):
        assert api.get(path).status_code == 401, path
    assert set(api.get("/health").json()) == {"status", "data", "degraded"}
    api.post("/login", json={"password": "s3cret"})
    assert api.get("/alerts").status_code == 200


# --- perimetre --------------------------------------------------------------

def _watched(api):
    return [f["label"] for f in api.get("/families").json()["families"] if f["watched"]]


def test_cocher_puis_decocher_une_famille_ne_touche_pas_les_autres(api):
    api.post("/families/microsoft-office", headers=ADMIN, json={"watch": True})
    assert _watched(api) == ["Microsoft Office"]
    api.post("/families/microsoft-azure", headers=ADMIN, json={"watch": True})
    api.post("/families/microsoft-office", headers=ADMIN, json={"watch": False})
    assert _watched(api) == ["Microsoft Azure et infrastructure"]


def test_l_ancien_inventaire_se_convertit(api):
    api.put("/inventory", headers=ADMIN, json={"technos": ["php_group", "nginx"]})
    out = api.post("/inventory/convert", headers=ADMIN).json()
    assert out == {"families": ["PHP"], "replaced": 1, "kept": 1}
    assert api.get("/inventory").json()["technos"] == ["family:php", "nginx"]


def test_import_et_mise_a_jour_d_un_paquet(api):
    for version in ("4.17.15", "4.17.21"):
        api.post("/inventory/import", headers=ADMIN, json={
            "filename": "package.json", "content": '{"dependencies":{"lodash":"%s"}}' % version})
    assert api.get("/inventory").json()["technos"] == ["npm:lodash@4.17.21"]


def test_declarer_une_version(api):
    api.post("/families/php", headers=ADMIN, json={"watch": True})
    assert api.post("/inventory/version", headers=ADMIN,
                    json={"entry": "family:php", "version": "8.3.30"}).status_code == 200
    item = api.get("/inventory").json()["items"][0]
    assert (item["label"], item["version"]) == ("PHP", "8.3.30")
    assert api.post("/inventory/version", headers=ADMIN, json={"entry": "absent"}).status_code == 404


# --- alertes ----------------------------------------------------------------

def test_une_alerte_traitee_quitte_les_ouvertes_et_peut_revenir(api):
    ids = ["CVE-2026-0001", "CVE-2026-0002"]
    api.post("/alerts/status", headers=ADMIN, json={"cve_ids": ids, "status": "patchee"})
    assert api.get("/alerts?status=open").json()["total"] == 1
    assert api.get("/alerts?status=closed").json()["total"] == 2
    api.post("/alerts/status", headers=ADMIN, json={"cve_ids": ids[:1], "status": "nouvelle"})
    detail = api.get("/api/cve/CVE-2026-0001").json()
    assert detail["alert"]["status"] == "nouvelle"
    assert [e["action"] for e in detail["history"]] == ["nouvelle", "patchée"]


def test_ignorer_demande_un_motif(api):
    url = "/alerts/CVE-2026-0001/status"
    assert api.post(url, headers=ADMIN, json={"status": "ignoree"}).status_code == 400
    assert api.post(url, headers=ADMIN, json={"status": "ignoree", "note": "non exposé"}).status_code == 200
    assert api.post("/alerts/CVE-1999-1/status", headers=ADMIN, json={"status": "patchee"}).status_code == 404


def test_overview_distingue_vide_et_jamais_lance(api):
    body = api.get("/overview").json()
    assert body["scope"] == 0 and body["last_run"] is None
    assert {s["state"] for s in body["sources"]} == {"never"}
    assert api.get("/health").json()["data"] == "degraded"


# --- reglages ---------------------------------------------------------------

def test_un_reglage_est_applique_et_survit_au_redemarrage(api, monkeypatch):
    assert api.put("/settings", headers=ADMIN, json={"EPSS_P0": 0.8, "MAIL_TO": "a@b.fr",
                                                     "SMTP_PASSWORD": "tres-secret"}).status_code == 200
    body = api.get("/settings", headers=ADMIN).json()["values"]
    assert body["EPSS_P0"] == 0.8 and body["SMTP_PASSWORD_SET"] and "tres-secret" not in str(body)
    con = db.connect()
    assert "tres-secret" not in str([tuple(r) for r in con.execute("SELECT * FROM settings")])
    monkeypatch.setattr(config, "EPSS_P0", 0.9)
    settings.apply(con)
    con.close()
    assert config.EPSS_P0 == 0.8


@pytest.mark.parametrize("bad", [
    {"EPSS_P0": 2}, {"CVSS_P1": 9.9, "CVSS_P0": 9}, {"SCHEDULE_HOURS": "20-8"}, {"SCHEDULE_DAYS": "lundi"},
    {"MAIL_TO": "pas une adresse"}, {"PUBLIC_BASE_URL": "javascript:x"}, {"ADMIN_PASSWORD": "x"}, {"EPSS_P0": None},
])
def test_reglage_refuse(api, bad):
    assert api.put("/settings", headers=ADMIN, json=bad).status_code == 400


def test_apercu_des_seuils(api):
    api.post("/families/php", headers=ADMIN, json={"watch": True})
    strict = api.post("/settings/preview", headers=ADMIN, json={"CVSS_P1": 9.5}).json()
    large = api.post("/settings/preview", headers=ADMIN, json={"CVSS_P1": 9.0}).json()
    assert (strict["P1"], large["P1"]) == (0, 1)
    assert config.CVSS_P1 == 9.0, "un apercu n'enregistre rien"


def test_tester_un_canal_absent_echoue(api, monkeypatch):
    monkeypatch.setattr(config, "SLACK_WEBHOOK_URL", "")
    assert api.post("/channels/slack/test", headers=ADMIN).status_code == 400


def test_lier_un_canal_l_active(api, monkeypatch):
    monkeypatch.setattr(config, "SLACK_WEBHOOK_URL", "")
    api.post("/channels/slack", headers=ADMIN, json={"webhook": "https://hooks.slack.com/x"})
    slack = {c["key"]: c for c in api.get("/channels", headers=ADMIN).json()["channels"]}["slack"]
    assert slack["active"] and "slack" in notify.active_channels()


def test_une_cle_dediee_laisse_changer_le_mot_de_passe(monkeypatch):
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "avant")
    monkeypatch.setattr(config, "SECRET_KEY", "")
    old = channels.seal("https://x")
    monkeypatch.setattr(config, "SECRET_KEY", "cle")
    assert channels.unseal(old) == "https://x"
    new = channels.seal("https://y")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "apres")
    assert channels.unseal(new) == "https://y"


def test_cycle_deja_en_cours(api):
    with scheduler.CYCLE_LOCK:
        assert api.post("/cycle/run", headers=ADMIN).status_code == 409


def test_erreur_de_reglage_parle_comme_l_interface():
    """L'écran affiche des pourcentages et des jours, l'erreur aussi."""
    from app import settings
    for values, message in (({"EPSS_P0": 1.5}, "Risque EPSS de P0 : doit être compris entre 0 et 100 %"),
                            ({"NEW_WINDOW_HOURS": 1}, "Fenêtre d'alerte : doit être compris entre 1 et 365 jours"),
                            ({"CVSS_P0": ""}, "Gravité CVSS de P0 : un nombre est attendu")):
        with pytest.raises(ValueError) as err:
            settings.clean(values)
        assert str(err.value) == message
