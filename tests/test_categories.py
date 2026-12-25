"""Tests de categorisation : cas reels du catalogue et robustesse."""
import pytest

from app import categories, db, families
from app.categories import CATEGORY_LABELS, classify


@pytest.mark.parametrize("vendor,product,expected", [
    # clients : ce que l'utilisateur veut retrouver dans "bureautique et clients"
    ("mozilla", "firefox", "client"),
    ("google", "chrome", "client"),
    ("microsoft", "edge", "client"),
    ("microsoft", "office", "client"),
    ("teamviewer", "teamviewer", "client"),
    ("adobe", "acrobat_reader", "client"),
    ("zoom", "zoom", "bureautique_serveur"),
    # langages
    ("php_group", "php", "langage"),
    ("python", "python", "langage"),
    ("oracle", "oracle_jre", "langage"),
    ("nodejs", "node_js", "langage"),
    # serveurs et bases
    ("nginx", "nginx", "serveur"),
    ("apache", "http_server", "serveur"),
    ("postgresql", "postgresql", "serveur"),
    ("docker", "docker", "virtualisation"),
    ("openssl", "openssl", "serveur"),
    # systemes
    ("microsoft", "windows", "systeme"),
    ("linux", "linux_kernel", "systeme"),
    ("apple", "macos", "systeme"),
    # web
    ("wordpress", "wordpress", "web"),
    ("automattic", "woocommerce", "web"),
    ("drupal", "drupal", "web"),
    # reseau
    ("cisco", "ios_xe", "reseau"),
    ("fortinet", "fortigate", "reseau"),
    ("synology", "dsm", "virtualisation"),
    # agent
    ("00kisumi00", "mcp_file_analyzer", "agent"),
    ("github", "github_mcp_server", "agent"),
    # editeurs d'infrastructure, longtemps ranges dans "autre"
    ("vmware", "vcenter_server", "virtualisation"),
    ("veeam", "backup_and_replication", "virtualisation"),
    ("ivanti", "connect_secure", "securite"),
    ("solarwinds", "web_help_desk", "supervision"),
    ("sap_se", "netweaver", "metier"),
    # industriel
    ("siemens", "simatic", "industriel"),
    ("mitsubishi_electric_corporation", "room_air_conditioners", "industriel"),
])
def test_classification_cas_reels(vendor, product, expected):
    assert classify(vendor, product) == expected


def test_faux_positifs_evites():
    """`acrobat_for_edge` ne doit pas classer Adobe en navigateur."""
    assert classify("adobe", "adobe_acrobat_pdf_extension_chrome") == "client"
    # un appareil qui embarque Linux est classe systeme : c'est defendable
    assert classify("advantech", "iot_edge_linux_docker") == "systeme"
    assert classify("apache", "openoffice") == "client"


@pytest.mark.parametrize("vendor,product", [
    ("", ""), (None, None), ("xyz_inconnu", "truc_mystere"),
])
def test_le_reste_tombe_dans_autre(vendor, product):
    assert classify(vendor, product) == "autre"


def test_aucune_categorie_vide_dans_la_liste():
    keys = [key for key, _, _ in categories.CATEGORIES]
    assert "autre" in keys
    assert len(keys) == len(set(keys))
    assert all(CATEGORY_LABELS[key] == label for key, label, _ in categories.CATEGORIES)


def test_toutes_les_categories_des_regles_existent():
    declared = {key for key, _, _ in categories.CATEGORIES}
    for category, _keywords in categories.RULES:
        assert category in declared


def test_classify_technos_repartit_sans_perdre_de_ligne():
    rows = [("php_group", "php"), ("nginx", "nginx"), ("inconnu", "inconnu")]
    buckets = categories.classify_technos(rows)
    assert sum(len(v) for v in buckets.values()) == 3
    assert ("php_group", "php") in buckets["langage"]


@pytest.mark.parametrize("text,expected", [
    ("The Foo Slider plugin for WordPress is vulnerable to Stored XSS", "extension"),
    ("Missing Authorization in Foo Bar. This issue affects Bar: from n/a through <= 1.2.", "extension"),
    ("A flaw was found in Foo AX3000 routers, in the web interface", "reseau"),
    ("foo is an npm package that merges objects", "librairie"),
    ("Foo is an MCP server for calendars", "agent"),
    ("Foo is a hospital scheduling tool", "metier"),
    ("An attacker may read files.", "autre"),
    (None, "autre"),
])
def test_la_description_range_un_produit_inconnu(text, expected):
    assert categories.from_descriptions(text) == expected


def test_un_produit_muet_suit_son_editeur():
    found = categories.categorize([("acme_x", "ax1", "Acme router"), ("acme_x", "ax2", "Acme router"), ("acme_x", "z", None)])
    assert found["acme_x", "z"] == "reseau"


def test_editeurs_fusionnes_sans_perdre_ce_qui_est_coche(tmp_path):
    buckets = families.family_buckets([("sap", "a"), ("sap_se", "b")])
    assert list(buckets) == ["vendor:sap"] and buckets["vendor:sap"]["label"] == "SAP"
    con = db.connect(tmp_path / "t.db")
    db.init_db(con)
    con.executemany("INSERT INTO inventory (techno, added_at) VALUES (?, 'd')", [("family:vendor:sap_se",), ("family:php",)])
    con.commit()
    db.init_db(con)
    assert {r["techno"] for r in con.execute("SELECT techno FROM inventory")} == {"family:vendor:sap", "family:php"}
