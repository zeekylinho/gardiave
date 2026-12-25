"""Connexion Entra ID : ce que Gardiave accepte et refuse au retour de Microsoft."""
import time
from types import SimpleNamespace
from urllib.parse import parse_qs, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app import config, db, entra, users
from app.api import create_app

TENANT, CLIENT = "11111111-aaaa", "22222222-bbbb"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ADMIN = {"X-Admin-Token": "s3cret"}


@pytest.fixture()
def api(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", tmp_path / "entra.db")
    monkeypatch.setattr(config, "ADMIN_PASSWORD", "s3cret")
    monkeypatch.setattr(config, "PUBLIC_READ", False)
    monkeypatch.setattr(config, "PUBLIC_BASE_URL", "http://testserver")
    monkeypatch.setattr(config, "ENTRA_TENANT_ID", TENANT)
    monkeypatch.setattr(config, "ENTRA_CLIENT_ID", CLIENT)
    monkeypatch.setattr(config, "ENTRA_CLIENT_SECRET", "secret-entra")
    monkeypatch.setattr(entra, "_keys", lambda url: SimpleNamespace(
        get_signing_key_from_jwt=lambda token: SimpleNamespace(key=KEY.public_key())))
    con = db.connect()
    db.init_db(con)
    con.close()
    return TestClient(create_app(), follow_redirects=False)


def sign_in(api, monkeypatch, back="/alertes/kanban", key=KEY, state=None, **claims):
    """Joue l'aller-retour. `claims` remplace ce que Microsoft mettrait dans le jeton."""
    asked = parse_qs(urlsplit(api.get("/auth/entra/login", params={"back": back}).headers["location"]).query)
    sent = {}

    def token_endpoint(url, data, timeout):
        sent.update(data, url=url)
        body = {"iss": "https://login.microsoftonline.com/%s/v2.0" % TENANT, "aud": CLIENT, "iat": int(time.time()),
                "exp": int(time.time()) + 600, "nonce": asked["nonce"][0], "oid": "oid-1", "name": "Paul Martin",
                "preferred_username": "Paul@Exemple.fr", "roles": ["admin"], **claims}
        return SimpleNamespace(json=lambda: {"id_token": jwt.encode(body, key, algorithm="RS256")})

    monkeypatch.setattr(entra.httpx, "post", token_endpoint)
    answer = api.get(entra.CALLBACK, params={"state": state or asked["state"][0], "code": "le-code"})
    return answer, asked, sent


def test_connexion_complete(api, monkeypatch):
    answer, asked, sent = sign_in(api, monkeypatch)
    assert answer.headers["location"] == "/alertes/kanban"
    assert asked["redirect_uri"] == ["http://testserver/auth/entra/callback"]
    assert asked["code_challenge_method"] == ["S256"]
    assert sent["code"] == "le-code" and sent["client_secret"] == "secret-entra" and sent["code_verifier"]
    assert api.get("/me").json()["user"] == {"username": "paul@exemple.fr", "role": "admin", "name": "Paul Martin"}
    account, = api.get("/users").json()["users"]
    assert account["entra"] == 1 and account["display_name"] == "Paul Martin"


@pytest.mark.parametrize("why,change", [
    ("role", {"roles": []}),
    ("role", {"roles": ["lecteur"]}),
    ("echec", {"aud": "une-autre-application"}),
    ("echec", {"iss": "https://login.microsoftonline.com/un-autre-tenant/v2.0"}),
    ("echec", {"exp": int(time.time()) - 3600}),
    ("echec", {"nonce": "rejoue"}),
    ("echec", {"key": OTHER_KEY}),
    ("echec", {"state": "forge"}),
])
def test_retours_refuses(api, monkeypatch, why, change):
    answer, _, _ = sign_in(api, monkeypatch, **change)
    assert answer.headers["location"] == "/alertes?connexion=" + why
    assert api.get("/me").json()["user"] is None
    assert api.get("/overview").status_code == 401


def test_retour_sans_aller(api):
    """Un lien de retour envoye par quelqu'un d'autre ne connecte personne."""
    answer = api.get(entra.CALLBACK, params={"state": "x", "code": "y"})
    assert answer.headers["location"] == "/alertes?connexion=expiree"


def test_le_role_suit_entra(api, monkeypatch):
    sign_in(api, monkeypatch)
    old = dict(api.cookies)
    sign_in(api, monkeypatch, roles=["member"])
    assert api.get("/users").status_code == 403
    stale = TestClient(create_app(), cookies=old)
    assert stale.get("/me").json()["user"] is None  # l'ancienne session admin est tombee


def test_un_compte_local_du_meme_nom_n_est_pas_repris(api, monkeypatch):
    api.post("/users", headers=ADMIN, json={"username": "paul@exemple.fr", "password": "motdepasse1", "role": "admin"})
    answer, _, _ = sign_in(api, monkeypatch, roles=["member"])
    assert answer.headers["location"] == "/alertes?connexion=doublon"
    assert api.post("/login", json={"username": "paul@exemple.fr", "password": "motdepasse1"}).status_code == 200


def test_compte_entra_sans_mot_de_passe(api, monkeypatch):
    sign_in(api, monkeypatch)
    change = {"password": "motdepasse2"}
    assert api.patch("/users/paul@exemple.fr", headers=ADMIN, json=change).status_code == 400
    assert api.patch("/users/paul@exemple.fr", headers=ADMIN, json={"role": "member"}).status_code == 400
    api.cookies.clear()
    for password in ("", "motdepasse2"):
        assert api.post("/login", json={"username": "paul@exemple.fr", "password": password}).status_code == 401


@pytest.mark.parametrize("back", ["https://pirate.example", "//pirate.example", "/\\pirate.example", "javascript:alert(1)", ""])
def test_retour_seulement_chez_nous(back):
    assert entra.local_path(back) == "/alertes"


def test_inactif_sans_reglage(api, monkeypatch):
    monkeypatch.setattr(config, "ENTRA_CLIENT_SECRET", "")
    assert api.get("/me").json()["entra"] is False
    assert api.get("/auth/entra/login").status_code == 404


def test_identifiant_admin_reserve(tmp_path):
    con = db.connect(tmp_path / "t.db")
    db.init_db(con)
    with pytest.raises(ValueError):
        users.from_entra(con, {"oid": "o", "username": "admin", "name": "x", "role": "member"})
