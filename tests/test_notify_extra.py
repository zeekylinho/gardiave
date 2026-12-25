"""Gateway : rendu mail, retries reseau, receipts, robustesse."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import notify, pipeline, scoring
from app.notify import AlertGroup, Receipt


def _group(n=1, techno="php", priority=scoring.P0, fixed=("8.4.28",)):
    cves = [{"id": "CVE-2026-%04d" % i, "title": "Titre %d" % i, "cvss": 9.8,
             "epss": 0.9, "reasons": ["test"], "fixed_versions": list(fixed)}
            for i in range(n)]
    return AlertGroup(techno=techno, priority=priority, window_date="2026-11-19", cves=cves)


# --- rendu mail -----------------------------------------------------------

def test_rendu_mail_contient_tout():
    from app.notify.mail import render_text
    texte = render_text([_group(2)])
    assert "Gardiave" in texte
    assert "PHP" in texte.upper()
    assert "CVE-2026-0000" in texte and "CVE-2026-0001" in texte
    assert "8.4.28" in texte


def test_rendu_mail_sans_correctif():
    from app.notify.mail import render_text
    texte = render_text([_group(1, fixed=())])
    assert "Pas de correctif publié" in texte and "Passe en" not in texte


def test_mail_indisponible_sans_config(monkeypatch):
    from app import config
    from app.notify.mail import MailNotifier
    monkeypatch.setattr(config, "SMTP_HOST", "")
    monkeypatch.setattr(config, "MAIL_TO", "")
    assert MailNotifier().available() is False


def test_mail_disponible_avec_config(monkeypatch):
    from app import config
    from app.notify.mail import MailNotifier
    monkeypatch.setattr(config, "SMTP_HOST", "smtp.example.com")
    monkeypatch.setattr(config, "MAIL_TO", "secu@example.com")
    assert MailNotifier().available() is True


# --- AlertGroup -----------------------------------------------------------

def test_headline_pluriel_et_singulier():
    assert _group(1).headline == "PHP : 1 faille critique"
    assert _group(3).headline == "PHP : 3 failles critiques"


def test_fixes_dedoublonne_et_ordonne():
    group = AlertGroup(techno="php", priority="P0", window_date="2026-11-19",
                       cves=[{"id": "A", "fixed_versions": ["8.4.28", "8.3.37"]},
                             {"id": "B", "fixed_versions": ["8.4.28"]}])
    assert group.fixes() == ["8.4.28", "8.3.37"]


def test_max_cvss():
    group = AlertGroup(techno="php", priority="P0", window_date="x",
                       cves=[{"id": "A", "cvss": 7.0}, {"id": "B", "cvss": 9.8},
                             {"id": "C", "cvss": None}])
    assert group.max_cvss == 9.8


def test_max_cvss_sans_valeur():
    group = AlertGroup(techno="php", priority="P2", window_date="x",
                       cves=[{"id": "A", "cvss": None}])
    assert group.max_cvss is None


def test_to_dict_serialisable():
    payload = _group(2).to_dict()
    assert json.loads(json.dumps(payload))["count"] == 2


# --- Receipt --------------------------------------------------------------

def test_receipt_dict():
    assert Receipt("teams", True, "ok", 202).to_dict() == {
        "channel": "teams", "ok": True, "detail": "ok", "status_code": 202}


# --- retries --------------------------------------------------------------

@pytest.fixture()
def flaky_webhook():
    """Serveur qui renvoie une suite de codes, puis 200."""
    state = {"codes": [500, 500], "body": None}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            n = int(self.headers.get("Content-Length", 0))
            state["body"] = json.loads(self.rfile.read(n))
            state["attempts"] = state.get("attempts", 0) + 1
            code = state["codes"].pop(0) if state["codes"] else 200
            self.send_response(code)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield "http://127.0.0.1:%d/h" % server.server_port, state
    server.shutdown()


def test_teams_retente_sur_500(flaky_webhook, monkeypatch):
    url, state = flaky_webhook
    monkeypatch.setattr("time.sleep", lambda *_: None)
    from app.notify.teams import TeamsNotifier
    receipt = TeamsNotifier(url).send([_group(1)])
    assert receipt.ok is True
    assert state["attempts"] == 3


def test_teams_ne_retente_pas_sur_404(flaky_webhook, monkeypatch):
    url, state = flaky_webhook
    state["codes"] = [404]
    monkeypatch.setattr("time.sleep", lambda *_: None)
    from app.notify.teams import TeamsNotifier
    receipt = TeamsNotifier(url).send([_group(1)])
    assert receipt.ok is False and receipt.status_code == 404
    assert state["attempts"] == 1


def test_teams_abandonne_apres_trois_echecs(flaky_webhook, monkeypatch):
    url, state = flaky_webhook
    state["codes"] = [500, 500, 500]
    monkeypatch.setattr("time.sleep", lambda *_: None)
    from app.notify.teams import TeamsNotifier
    receipt = TeamsNotifier(url).send([_group(1)])
    assert receipt.ok is False
    assert state["attempts"] == 3


def test_slack_retente_sur_429(flaky_webhook, monkeypatch):
    url, state = flaky_webhook
    state["codes"] = [429]
    monkeypatch.setattr("time.sleep", lambda *_: None)
    from app.notify.slack import SlackNotifier
    assert SlackNotifier(url).send([_group(1)]).ok is True


def test_discord_retente_sur_500(flaky_webhook, monkeypatch):
    url, state = flaky_webhook
    state["codes"] = [500]
    monkeypatch.setattr("time.sleep", lambda *_: None)
    from app.notify.discord import DiscordNotifier
    assert DiscordNotifier(url).send([_group(1)]).ok is True


# --- gateway --------------------------------------------------------------

def test_channels_liste():
    gateway = notify.build_gateway(["dryrun"])
    assert gateway.channels() == [{"name": "dryrun", "available": True}]


def test_canal_inconnu_ignore():
    gateway = notify.build_gateway(["irc", "dryrun"])
    assert [n.name for n in gateway.notifiers] == ["dryrun"]


def test_gateway_repli_dryrun():
    assert [n.name for n in notify.build_gateway([]).notifiers] == ["dryrun"]


def test_gateway_continue_apres_exception():
    class Boom(notify.Notifier):
        name = "boom"

        def available(self):
            return True

        def send(self, groups):
            raise ValueError("boum")

    class Ok(notify.Notifier):
        name = "ok"

        def available(self):
            return True

        def send(self, groups):
            return Receipt("ok", True)

    receipts = notify.Gateway([Boom(), Ok()]).send([_group(1)])
    assert [r.ok for r in receipts] == [False, True]
    assert "boum" in receipts[0].detail


def test_carte_teams_titre_global():
    from app.notify.teams import card_for
    card = card_for([_group(2), _group(1, techno="nginx", priority=scoring.P1)])
    blocks = [b for b in card["body"] if b["type"] == "ColumnSet"]
    assert blocks[0]["columns"][1]["items"][0]["text"] == "2 failles à traiter tout de suite"
    assert len(blocks) == 3, "l'en-tête, puis un bloc par techno"


def _recorder(monkeypatch, codes=None):
    """Remplace le POST par un enregistreur ; `codes` donne les reponses successives."""
    sent, answers = [], list(codes or [])

    def fake(url, payload):
        code = answers.pop(0) if answers else 200
        if code == 200:
            sent.append(payload)
        return code == 200, "HTTP %s" % code, code

    for name in ("slack", "discord", "teams"):
        monkeypatch.setattr("app.notify.%s.post_json" % name, fake)
    return sent


def test_slack_reste_sous_ses_limites(monkeypatch):
    from app.notify.slack import SlackNotifier
    sent = _recorder(monkeypatch)
    receipt = SlackNotifier("https://x").send([_group(1, techno="t%d" % i) for i in range(40)])
    assert receipt.ok and len(sent) == 3
    texts = [b["text"]["text"] for p in sent for a in p["attachments"] for b in a["blocks"] if b["type"] == "section"]
    assert max(map(len, texts)) < 3000
    assert all("T%d*" % i in "".join(texts) or "t%d, " % i in "".join(texts) for i in range(40))


def test_un_titre_ne_pose_ni_lien_ni_html():
    from app.notify.mail import render_html
    from app.notify.slack import message_for
    group = _group(1)
    group.cves[0]["title"] = "<https://pirate.example|ici> <script>x</script>"
    assert "<https://pirate" not in json.dumps(message_for([group]))
    assert "<script>" not in render_html([group])


def test_discord_envoie_au_dela_de_dix_groupes(monkeypatch):
    from app.notify.discord import DiscordNotifier
    sent = _recorder(monkeypatch)
    assert DiscordNotifier("https://x").send([_group(1, techno="t%d" % i) for i in range(23)]).ok
    assert sum(len(p["embeds"]) for p in sent) == 23


def test_teams_reste_sous_la_limite_de_taille(monkeypatch):
    from app.notify.teams import TeamsNotifier
    sent = _recorder(monkeypatch)
    assert TeamsNotifier("https://x").send([_group(10, techno="t%d" % i) for i in range(30)]).ok
    assert len(sent) > 1 and all(len(json.dumps(p).encode()) < 28_000 for p in sent)


def test_un_envoi_interrompu_dit_ce_qui_est_parti(monkeypatch):
    from app.notify.discord import DiscordNotifier
    _recorder(monkeypatch, [200, 500])
    groups = [AlertGroup(techno="t%d" % i, priority="P1", window_date="x", cves=[{"id": "CVE-%d" % i}])
              for i in range(15)]
    receipt = DiscordNotifier("https://x").send(groups)
    assert receipt.ok is False
    assert receipt.delivered == {"CVE-%d" % i for i in range(10)}


def test_une_erreur_reseau_ne_montre_pas_le_webhook(monkeypatch):
    monkeypatch.setattr("time.sleep", lambda *_: None)
    ok, detail, _ = notify.post_json("http://127.0.0.1:9/secret-token", {})
    assert ok is False and "secret-token" not in detail


def test_embeds_discord_limites_a_dix():
    from app.notify.discord import embeds_for
    embeds = embeds_for([_group(1, techno="t%d" % i) for i in range(15)])
    assert len(embeds) == 10


def test_groupe_vide_ne_casse_pas_les_rendus():
    from app.notify.discord import embeds_for
    from app.notify.slack import message_for
    from app.notify.teams import card_for
    assert embeds_for([]) == []
    assert message_for([])["blocks"][0]["type"] == "header"
    assert card_for([])["type"] == "AdaptiveCard"
