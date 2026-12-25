"""Envoi mail (SMTP moque), HTTP poli, et point d'entree serveur."""
import smtplib

import pytest

from app import config, util
from app.notify import AlertGroup
from app.notify.mail import MailNotifier


def _group():
    return AlertGroup(techno="php", priority="P0", window_date="2026-11-19",
                      cves=[{"id": "CVE-2026-115560", "title": "Session mismatch",
                             "cvss": 9.2, "epss": 0.88, "reasons": ["test"],
                             "fixed_versions": ["8.4.28"]}])


class FakeSMTP:
    instances = []

    def __init__(self, host, port, timeout=None):
        self.host, self.port = host, port
        self.started_tls = False
        self.logged = None
        self.sent = []
        FakeSMTP.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        self.started_tls = True

    def login(self, user, password):
        self.logged = (user, password)

    def send_message(self, msg):
        self.sent.append(msg)


@pytest.fixture(autouse=True)
def reset():
    FakeSMTP.instances = []


def _configure(monkeypatch, **kw):
    monkeypatch.setattr(config, "SMTP_HOST", kw.get("host", "smtp.example.com"))
    monkeypatch.setattr(config, "SMTP_PORT", kw.get("port", 587))
    monkeypatch.setattr(config, "SMTP_USER", kw.get("user", ""))
    monkeypatch.setattr(config, "SMTP_PASSWORD", kw.get("password", ""))
    monkeypatch.setattr(config, "SMTP_STARTTLS", kw.get("starttls", True))
    monkeypatch.setattr(config, "MAIL_FROM", "gardiave@example.com")
    monkeypatch.setattr(config, "MAIL_TO", kw.get("to", "secu@example.com"))


def test_mail_envoie_le_message(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    receipt = MailNotifier().send([_group()])
    assert receipt.ok, receipt.detail
    assert len(FakeSMTP.instances) == 1
    msg = FakeSMTP.instances[0].sent[0]
    assert "Gardiave" in msg["Subject"]
    assert "1 faille" in msg["Subject"]
    text, html = (part.get_content() for part in msg.iter_parts())
    assert "CVE-2026-115560" in text and "CVE-2026-115560" in html and "#d92d34" in html
    assert FakeSMTP.instances[0].started_tls is True


def test_mail_sujet_priorite_p0(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    MailNotifier().send([_group()])
    assert "[Gardiave P0]" in FakeSMTP.instances[0].sent[0]["Subject"]


def test_mail_sans_auth_ne_logge_pas(monkeypatch):
    _configure(monkeypatch)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    MailNotifier().send([_group()])
    assert FakeSMTP.instances[0].logged is None


def test_mail_avec_auth_logge(monkeypatch):
    _configure(monkeypatch, user="apikey", password="secret")
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    MailNotifier().send([_group()])
    assert FakeSMTP.instances[0].logged == ("apikey", "secret")


def test_mail_sans_starttls(monkeypatch):
    _configure(monkeypatch, starttls=False)
    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    MailNotifier().send([_group()])
    assert FakeSMTP.instances[0].started_tls is False


def test_mail_echec_smtp_renvoie_un_receipt_ko(monkeypatch):
    _configure(monkeypatch)

    class Boom:
        def __init__(self, *a, **k):
            raise OSError("connexion refusee")

    monkeypatch.setattr(smtplib, "SMTP", Boom)
    receipt = MailNotifier().send([_group()])
    assert receipt.ok is False
    assert "connexion refusee" in receipt.detail


# --- util.http_get --------------------------------------------------------

class FakeResp:
    def __init__(self, status_code, text="{}"):
        self.status_code = status_code
        self.text = text


def test_http_get_succes(monkeypatch):
    monkeypatch.setattr(util.httpx, "get", lambda *a, **k: FakeResp(200, '{"a": 1}'))
    assert util.http_get_json("https://x") == {"a": 1}


def test_http_get_404_abandonne_immediatement(monkeypatch):
    appels = []

    def fake_get(*a, **k):
        appels.append(1)
        return FakeResp(404)

    monkeypatch.setattr(util.httpx, "get", fake_get)
    monkeypatch.setattr(util.time, "sleep", lambda *_: None)
    with pytest.raises(RuntimeError):
        util.http_get("https://x")
    assert len(appels) == 1


def test_http_get_500_retente(monkeypatch):
    appels = []

    def fake_get(*a, **k):
        appels.append(1)
        return FakeResp(500)

    monkeypatch.setattr(util.httpx, "get", fake_get)
    monkeypatch.setattr(util.time, "sleep", lambda *_: None)
    with pytest.raises(RuntimeError):
        util.http_get("https://x", retries=3)
    assert len(appels) == 3


def test_http_get_exception_puis_succes(monkeypatch):
    state = {"n": 0}

    def fake_get(*a, **k):
        state["n"] += 1
        if state["n"] == 1:
            raise OSError("timeout")
        return FakeResp(200, "{}")

    monkeypatch.setattr(util.httpx, "get", fake_get)
    monkeypatch.setattr(util.time, "sleep", lambda *_: None)
    assert util.http_get("https://x").status_code == 200


def test_nvd_headers_avec_cle(monkeypatch):
    monkeypatch.setattr(config, "NVD_API_KEY", "abc")
    assert util.nvd_headers() == {"apiKey": "abc"}


def test_nvd_headers_sans_cle(monkeypatch):
    monkeypatch.setattr(config, "NVD_API_KEY", "")
    assert util.nvd_headers() == {}


# --- point d'entree -------------------------------------------------------

def test_main_run_appelle_uvicorn(monkeypatch):
    from app import main
    appels = {}
    monkeypatch.setattr(main.uvicorn, "run",
                        lambda app, **kw: appels.update({"host": kw.get("host"),
                                                         "port": kw.get("port")}))
    main.run()
    assert appels["port"] == config.PORT
