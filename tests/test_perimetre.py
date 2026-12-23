"""Le perimetre surveille exactement ce qui est coche."""
import json

import pytest

from app import advisories, detect, families, ingest, pipeline, versions


@pytest.mark.parametrize("pair,key", [
    (("microsoft", "office_2019"), "microsoft-office"),
    (("microsoft", "windows_server_2022"), "microsoft-windows"),
    (("microsoft", "dynamics_365"), "microsoft-azure"),
    (("microsoft", "internet_explorer"), "microsoft-edge"),
    (("cisco", "ios_xe"), "cisco"),
    (("cisco", "ios"), "cisco"),
    (("apple", "iphone_os"), "ios"),
    (("apple", "macos"), "macos"),
    (("apache", "http_server"), "apache"),
    (("apache", "tomcat"), "java-server"),
    (("apache", "struts"), "struts"),
    (("apache", "airflow"), "vendor:apache"),
    (("acme", "word_count_plugin"), "vendor:acme"),
    (("acme", "pdf_invoices"), "vendor:acme"),
    (("php", "frankenphp"), "php-apps"),
    (("php_group", "php"), "php"),
    (("redhat", "enterprise_linux"), "linux-distro"),
    (("linux", "linux_kernel"), "linux"),
    (("paloaltonetworks", "pan_os"), "paloalto"),
])
def test_famille_d_un_couple(pair, key):
    assert families.family_key(*pair) == key


def _matches(names, con, *pair):
    return [t["label"] for t in pipeline.Matcher(pipeline.resolve_technos(con, names)).match(*pair)]


def test_cocher_office_ne_surveille_pas_azure(con):
    assert _matches(["family:microsoft-office"], con, "microsoft", "office") == ["Microsoft Office"]
    assert _matches(["family:microsoft-office"], con, "microsoft", "azure") == []


def test_un_produit_inconnu_entre_seul_dans_sa_famille(con):
    """La famille est evaluee a chaque cycle : pas besoin de recocher Windows en 2028."""
    assert _matches(["family:microsoft-windows"], con, "microsoft", "windows_server_2028")


@pytest.mark.parametrize("name,pair,expected", [
    ("php", ("php_group", "php"), True), ("php", ("phpmyadmin", "phpmyadmin"), False),
    ("php", ("php", "frankenphp"), False),
    ("vmware:esxi", ("vmware", "esxi"), True), ("vmware:esxi", ("vmware", "vcenter"), False),
])
def test_libelles_libres(con, name, pair, expected):
    assert bool(_matches([name], con, *pair)) is expected


def test_un_paquet_n_est_pas_une_techno_du_catalogue(con):
    assert pipeline.resolve_technos(con, ["npm:lodash@4.17.15"]) == []


# --- versions ---------------------------------------------------------------

PHP = {"label": "PHP", "family": "php"}
AFFECTED = json.dumps([{"vendor": "PHP Group", "product": "PHP", "versions": [
    {"version": "8.3.0", "lessThan": "8.3.37", "status": "affected"},
    {"version": "8.4.0", "lessThan": "8.4.28", "status": "affected"}]}])


@pytest.mark.parametrize("installed,state,fix", [
    ("8.3.30", "affected", "8.3.37"), ("8.4.2", "affected", "8.4.28"),
    ("8.3.37", "safe", None), ("8.2.10", "safe", None), ("8.3", "affected", "8.3.37"),
    ("8.3-dev", "unknown", None), (None, "none", None),
])
def test_verdict_de_version(installed, state, fix):
    assert versions.verdict(AFFECTED, {**PHP, "version": installed}) == {"state": state, "fix": fix}


@pytest.mark.parametrize("affected", [
    None, "[]", "pas du json",
    '[{"vendor":"PHP Group","product":"PHP","versions":[{"version":"abc123","lessThan":"def","status":"affected"}]}]',
    '[{"vendor":"PHP Group","product":"PHP","defaultStatus":"affected","versions":'
    '[{"version":"8.3.37","status":"unaffected"}]}]',
])
def test_dans_le_doute_on_garde_l_alerte(affected):
    assert versions.verdict(affected, {**PHP, "version": "8.3.30"})["state"] == "unknown"


def test_une_version_a_jour_ne_leve_pas_d_alerte(loaded):
    loaded.execute("INSERT INTO inventory (techno) VALUES ('family:php')")
    names = ["family:php"]

    def found(version):
        loaded.execute("UPDATE inventory SET version=?", (version,))
        rows = pipeline.evaluate(loaded, pipeline.resolve_technos(loaded, names), enrich=False)
        return {a["id"] for a in rows}

    assert "CVE-2026-129481" in found(None)
    assert "CVE-2026-129481" in found("8.3.30")
    assert "CVE-2026-129481" not in found("8.3.99")


def test_le_correctif_affiche_est_celui_de_la_branche_installee(loaded):
    loaded.execute("INSERT INTO inventory (techno, version) VALUES ('family:php', '8.3.30')")
    technos = pipeline.resolve_technos(loaded, ["family:php"])
    alerts = [a for a in pipeline.evaluate(loaded, technos, enrich=False) if a["id"] == "CVE-2026-129481"]
    brief = pipeline.group_by_techno(alerts, technos=technos)[0].cves[0]
    assert brief["version"]["state"] == "affected"
    assert brief["fixed_versions"][0].startswith("8.3.")


def test_les_correctifs_ecartent_les_jokers_et_les_hash_git():
    ranges = [{"lessThan": v} for v in ("*", "08264d5bba0bdd3a79bc2984fee09286aba0c4eb", "6.1.2")]
    assert pipeline.fixed_versions({"affected_json": json.dumps([{"versions": ranges}])}) == ["6.1.2"]


def test_une_plage_saine_n_est_pas_un_correctif():
    """Noyau Linux : `unaffected < 4.5` s'affichait « corrige en 4.5 »."""
    ranges = [{"version": "4.5", "status": "affected"}, {"version": "0", "lessThan": "4.5", "status": "unaffected"},
              {"version": "3", "lessThan": "8.5.0", "status": "unknown"}]
    assert pipeline.fixed_versions({"affected_json": json.dumps([{"versions": ranges}])}) == []


def test_une_vieille_cve_au_kev_porte_la_date_du_kev():
    alert = {"id": "CVE-2024-38474", "priority": "P0", "technos": ["Apache"], "published": "2024-07-01",
             "kev": 1, "kev_date": "2026-12-16"}
    assert pipeline.group_by_techno([alert])[0].window_date == "2026-12-16"


# --- import -----------------------------------------------------------------

def _entries(filename, content):
    return {i["entry"] for i in detect.watchable(filename, content)}


def test_l_import_garde_les_versions():
    text = json.dumps({"dependencies": {"lodash": "^4.17.15", "mongoose": "8.0.0", "x": "latest"}})
    assert _entries("package.json", text) == {
        "npm:lodash@4.17.15", "npm:mongoose@8.0.0", "family:mongodb", None}


def test_l_import_ne_confond_plus_les_noms():
    assert _entries("requirements.txt", "apache-airflow==2.8\npsycopg2-binary==2.9.9\ndjango==4.2.1") == {
        "pypi:apache-airflow@2.8", "pypi:psycopg2-binary@2.9.9", "family:postgresql", "pypi:django@4.2.1"}


def test_go_garde_le_chemin_du_module():
    assert _entries("go.mod", "module github.com/a/b\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n)") == {
        "go:github.com/gin-gonic/gin@1.9.0"}


def test_csv_avec_version():
    items = detect.watchable("parc.csv", "techno,version\nPHP,8.3.30\nvmware:esxi,8.0\n")
    assert [(i["entry"], i["version"]) for i in items] == [("family:php", "8.3.30"), ("vmware:esxi", "8.0")]


# --- avis editeurs ----------------------------------------------------------

def test_les_avis_sont_tries_et_relies_au_perimetre(con):
    advisories.store(con, "cert-fr", [
        {"title": t, "url": u, "published": advisories._iso_date(d), "summary": ""} for t, u, d in (
            ("Vulnérabilité dans Fortinet FortiOS", "https://a", "Wed, 28 Oct 2026 10:00:00 +0000"),
            ("Multiples vulnérabilités dans Microsoft Office", "https://b", "Mon, 21 Dec 2026 10:00:00 +0000"),
            ("Vulnérabilité dans GLPI", "https://c", "2026-12-22T10:00:00Z"))])
    technos = pipeline.resolve_technos(con, ["family:microsoft-office", "family:fortinet"])
    items = advisories.in_scope(advisories.recent(con), technos)
    assert [i["url"] for i in items] == ["https://c", "https://b", "https://a"]
    assert [i["technos"] for i in items] == [[], ["Microsoft Office"], ["Fortinet"]]


def test_un_flux_hostile_est_neutralise():
    item = "<rss><item><title>x</title><link>javascript:alert(1)</link></item></rss>"
    assert advisories.parse_feed(item)[0]["url"] == ""
    assert advisories.parse_feed('<!DOCTYPE a [<!ENTITY b "c">]>' + item) == []


def test_le_catalogue_s_etend_sans_reconstruction(con):
    from app import db
    db.add_products(con, "CVE-1", [("php", "php")], "nvd")
    ingest.build_catalog(con)
    db.add_products(con, "CVE-2", [("nouveau", "produit")], "nvd")
    assert ingest.extend_catalog(con) == 1 and ingest.extend_catalog(con) == 0
