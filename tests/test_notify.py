"""Tests du gateway de notification : contrat, regroupement, panne d'un canal."""
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from app import notify, pipeline, scoring
from app.notify import AlertGroup, DryRunNotifier, Receipt


def _alert(cve_id, techno="php", cvss=9.8, epss=0.9, priority=scoring.P0, published="2026-11-19T10:00:00Z"):
    return {"id": cve_id, "title": "Test %s" % cve_id, "priority": priority, "technos": [techno],
            "cvss": cvss, "epss": epss, "published": published, "kev": 0,
            "reasons": ["test"], "fixed_versions": ["8.4.28"]}


# --- regroupement ---------------------------------------------------------

def test_une_vague_editeur_fait_un_message():
    alerts = [_alert("CVE-2026-000%d" % i) for i in range(7)]
    groups = pipeline.group_by_techno(alerts)
    assert len(groups) == 1
    assert groups[0].techno == "php"
    assert groups[0].count == 7
    assert groups[0].headline == "PHP : 7 failles critiques"
    assert groups[0].fixes() == ["8.4.28"]


def test_technos_differentes_font_des_messages_differents():
    alerts = [_alert("CVE-2026-0001", techno="php"), _alert("CVE-2026-0002", techno="teamviewer")]
    groups = pipeline.group_by_techno(alerts)
    assert len(groups) == 2
    assert {g.techno for g in groups} == {"php", "teamviewer"}


def test_priorite_du_groupe_est_la_plus_haute():
    alerts = [_alert("CVE-2026-0001", priority=scoring.P1), _alert("CVE-2026-0002", priority=scoring.P0)]
    groups = pipeline.group_by_techno(alerts)
    assert len(groups) == 1
    assert groups[0].priority == scoring.P0


def test_p2_jamais_dans_un_groupe():
    alerts = [_alert("CVE-2026-0001", priority=scoring.P2)]
    assert pipeline.group_by_techno(alerts) == []


def test_jours_differents_separent():
    a = _alert("CVE-2026-0001", published="2026-11-19T10:00:00Z")
    b = _alert("CVE-2026-0002", published="2026-11-20T10:00:00Z")
    groups = pipeline.group_by_techno([a, b])
    assert len(groups) == 2


def test_headline_singulier():
    group = AlertGroup(techno="php", priority=scoring.P0, window_date="2026-11-19",
                       cves=[{"id": "CVE-2026-0001", "cvss": 9.8}])
    assert group.headline == "PHP : 1 faille critique"


# --- carte Adaptive Card --------------------------------------------------

def test_carte_teams_est_une_adaptive_card():
    groups = pipeline.group_by_techno([_alert("CVE-2026-0001")])
    from app.notify.teams import card_for
    card = card_for(groups)
    assert card["type"] == "AdaptiveCard"
    assert card["$schema"].endswith("adaptive-card.json")
    assert card["version"]
    textes = json.dumps(card)
    assert "CVE-2026-0001" in textes
    assert "PHP" in textes


def test_carte_tronque_au_dela_de_dix_cve():
    groups = pipeline.group_by_techno([_alert("CVE-2026-001%d" % i) for i in range(12)])
    from app.notify.teams import card_for
    card = json.dumps(card_for(groups))
    assert "de plus dans" in card


def _card(*alerts, technos=None):
    from app.notify.teams import card_for
    return card_for(pipeline.group_by_techno(list(alerts), technos=technos))


def test_carte_teams_dit_quoi_installer_et_ouvre_la_fiche():
    card = _card({**_alert("CVE-2026-0001"), "cvss": 9.8, "epss": 0.074, "kev": 1, "fixed_versions": ["8.4.1", "8.3.9"]})
    text = json.dumps(card, ensure_ascii=False)
    assert "1 faille à traiter tout de suite" in text and "Passe en 8.4.1 ou 8.3.9" in text
    assert "CVSS 9.8, EPSS 7,4 %, exploitée" in text, "lisible même sans l'image"
    assert card["actions"][0]["url"].endswith("/cve/CVE-2026-0001")


def test_carte_teams_neutralise_un_titre_piege():
    text = json.dumps(_card({**_alert("CVE-2026-0001"), "title": "Clique [ici](https://mechant.example)"}))
    assert "[ici]" not in text


def test_carte_teams_reste_sous_la_limite():
    """Cinq blocs avec image, le reste en lignes : vingt technos tiennent dans un message."""
    alerts = [{**_alert("CVE-2026-00%02d" % i), "technos": ["Produit %d" % i], "cvss": 9.9 - i / 10} for i in range(20)]
    card = _card(*alerts)
    assert sum(1 for b in card["body"] if b["type"] == "ColumnSet") == 6
    assert "Et aussi" in json.dumps(card)
    assert len(json.dumps(card)) < 24_000


@pytest.mark.parametrize("cvss,color", [(9.0, (217, 45, 52)), (8.9, (245, 134, 42)), (6.9, (225, 207, 23)),
                                        (3.9, (143, 203, 255)), (None, (220, 230, 240))])
def test_couleur_du_bloc_score(cvss, color):
    import base64

    from app.notify import score_image
    raw = base64.b64decode(score_image.score(cvss, False).split(",")[1])
    start = raw.index(b"PLTE") + 4
    palette = [tuple(raw[k:k + 3]) for k in range(start, start + int.from_bytes(raw[start - 8:start - 4], "big"), 3)]
    assert any(all(abs(a - b) <= 4 for a, b in zip(entry, color)) for entry in palette), palette


def test_une_image_par_score_possible():
    from app.notify import score_image
    for value in [None, *(n / 10 for n in range(101))]:
        for kev in (False, True):
            assert (score_image.FOLDER / score_image.name(value, kev)).is_file(), (value, kev)


# --- gateway --------------------------------------------------------------

class FakeTeams(notify.Notifier):
    name = "fake-teams"

    def available(self):
        return True

    def send(self, groups):
        self.sent = groups
        return Receipt(self.name, True, "ok", 200)


class Broken(notify.Notifier):
    name = "broken"

    def available(self):
        return True

    def send(self, groups):
        raise RuntimeError("canal mort")


def test_un_canal_en_panne_ne_bloque_pas_les_autres():
    good = FakeTeams()
    gateway = notify.Gateway([Broken(), good])
    receipts = gateway.send(pipeline.group_by_techno([_alert("CVE-2026-0001")]))
    assert [r.channel for r in receipts] == ["broken", "fake-teams"]
    assert receipts[0].ok is False
    assert receipts[1].ok is True
    assert good.sent


def test_gateway_sans_groupe_n_envoie_rien():
    gateway = notify.Gateway([FakeTeams()])
    assert gateway.send([]) == []


def test_dryrun_est_le_defaut():
    gateway = notify.build_gateway([])
    assert [n.name for n in gateway.notifiers] == ["dryrun"]
    assert isinstance(gateway.notifiers[0], DryRunNotifier)


def test_stub_slack_ignore():
    gateway = notify.build_gateway(["slack", "dryrun"])
    assert [n.name for n in gateway.notifiers] == ["dryrun"]


def test_canal_sans_configuration_est_ignore():
    gateway = notify.build_gateway(["teams", "dryrun"])
    # pas de TEAMS_WEBHOOK_URL en test : teams est disponible() == False
    assert [n.name for n in gateway.notifiers] == ["dryrun"]


# --- canal Teams contre un vrai serveur HTTP local ------------------------

@pytest.fixture()
def fake_webhook():
    received = {}

    class Handler(BaseHTTPRequestHandler):
        status = 200

        def do_POST(self):
            length = int(self.headers.get("Content-Length", 0))
            received["body"] = json.loads(self.rfile.read(length))
            self.send_response(Handler.status)
            self.end_headers()
            self.wfile.write(b"1")

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = "http://127.0.0.1:%d/hook" % server.server_port
    yield url, received, Handler
    server.shutdown()


def test_teams_poste_un_payload_valide(fake_webhook):
    url, received, _ = fake_webhook
    from app.notify.teams import TeamsNotifier
    notifier = TeamsNotifier(webhook_url=url)
    groups = pipeline.group_by_techno([_alert("CVE-2026-0001")])
    receipt = notifier.send(groups)
    assert receipt.ok, receipt.detail
    assert receipt.status_code == 200
    body = received["body"]
    assert body["type"] == "message"
    assert body["attachments"][0]["contentType"] == "application/vnd.microsoft.card.adaptive"
    assert body["attachments"][0]["content"]["type"] == "AdaptiveCard"


def test_teams_non_configure_est_indisponible():
    from app.notify.teams import TeamsNotifier
    assert TeamsNotifier(webhook_url="").available() is False


def test_mail_non_configure_est_indisponible():
    from app.notify.mail import MailNotifier
    assert MailNotifier().available() is False


def test_rendu_mail_contient_les_cve():
    from app.notify.mail import render_text
    groups = pipeline.group_by_techno([_alert("CVE-2026-0001")])
    texte = render_text(groups)
    assert "CVE-2026-0001" in texte
    assert "PHP" in texte


def test_groupe_depuis_l_api_utilise_cve_id():
    """L'API renvoie `id` (cle SQL) + `cve_id` : le message doit citer la CVE."""
    rows = [{"id": 2, "cve_id": "CVE-2026-128027", "priority": "P0", "technos": ["php"],
             "cvss": 9.8, "epss": 0.0089, "published": "2026-11-13T10:00:00Z",
             "title": "FrankenPHP", "reasons": []}]
    groups = pipeline.group_by_techno(rows)
    assert groups[0].cves[0]["id"] == "CVE-2026-128027"


# --- slack et discord : meme contrat, payloads propres --------------------

def test_slack_poste_du_block_kit(fake_webhook):
    url, received, _ = fake_webhook
    from app.notify.slack import SlackNotifier
    groups = pipeline.group_by_techno([_alert("CVE-2026-0001")])
    receipt = SlackNotifier(webhook_url=url).send(groups)
    assert receipt.ok, receipt.detail
    body = received["body"]
    assert body["blocks"][0]["type"] == "header"
    assert body["attachments"][0]["color"] == "#d92d34" and "CVE-2026-0001" in json.dumps(body["attachments"][0])


def test_discord_poste_des_embeds(fake_webhook):
    url, received, _ = fake_webhook
    from app.notify.discord import DiscordNotifier
    groups = pipeline.group_by_techno([_alert("CVE-2026-0001")])
    receipt = DiscordNotifier(webhook_url=url).send(groups)
    assert receipt.ok, receipt.detail
    body = received["body"]
    assert body["embeds"][0]["title"].startswith("9.8")
    assert "CVE-2026-0001" in body["embeds"][0]["description"]


def test_slack_et_discord_indisponibles_sans_url():
    from app.notify.discord import DiscordNotifier
    from app.notify.slack import SlackNotifier
    assert SlackNotifier(webhook_url="").available() is False
    assert DiscordNotifier(webhook_url="").available() is False


def test_quatre_canaux_dans_le_gateway(fake_webhook):
    url, _, _ = fake_webhook
    from app.notify.discord import DiscordNotifier
    from app.notify.slack import SlackNotifier
    from app.notify.teams import TeamsNotifier
    gateway = notify.Gateway([TeamsNotifier(url), SlackNotifier(url), DiscordNotifier(url)])
    receipts = gateway.send(pipeline.group_by_techno([_alert("CVE-2026-0001")]))
    assert [r.channel for r in receipts] == ["teams", "slack", "discord"]
    assert all(r.ok for r in receipts)


# --- OSV : parsing des libs ------------------------------------------------

def test_parse_package():
    from app.osv import parse_package
    assert parse_package("npm:lodash@4.17.15") == ("npm", "lodash", "4.17.15")
    assert parse_package("pypi:requests") == ("PyPI", "requests", None)
    assert parse_package("python:django@4.2") == ("PyPI", "django", "4.2")
    assert parse_package("teamviewer") is None
    assert parse_package("vendor:product") is None
    assert parse_package("npm:@scope/pkg@1.0.0") == ("npm", "@scope/pkg", "1.0.0")


def test_osv_alertes_groupables():
    """Une alerte OSV doit passer dans le regroupement sans casser."""
    alert = {"id": "CVE-2021-23337", "cve_id": "CVE-2021-23337", "priority": "P1",
             "technos": ["npm:lodash@4.17.15"], "cvss": 8.0, "epss": None,
             "published": "2021-02-15T11:15:00Z", "title": "Command Injection in lodash",
             "reasons": ["CVSS 8.0 >= 9.0"], "fixed_versions": ["4.17.21"]}
    groups = pipeline.group_by_techno([alert])
    assert groups[0].techno == "npm:lodash@4.17.15"
    assert "4.17.21" in groups[0].fixes()
