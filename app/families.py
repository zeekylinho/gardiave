"""Regroupement en FAMILLES de produits pour la page de coche.

Pourquoi pas le vendor brut : `microsoft` porte 678 technos (Office, Windows,
Exchange, Copilot, Azure...). Une case "microsoft" seule est inutilisable.
Pourquoi pas le produit precis : `Oracle` publie 346 couples, et cocher
`oracle:database_server_19c` est un travail de comptable.

La famille est le bon grain : "Microsoft Office", "Microsoft Windows", "PHP",
"Apache HTTP Server". Le catalogue NVD est indexe par versions d'un meme
produit ; on ne veut pas 8000 cases pour PHP, on veut une case.
"""
from __future__ import annotations

import re
from collections import Counter
from functools import lru_cache

from .util import normalize

# Familles connues : (regex sur vendor+produit, cle, libelle lisible).
# L'ordre compte : le premier motif qui matche gagne, donc du plus precis au plus
# general (Struts et Tomcat avant Apache, les distributions avant Linux).
# Un `_` dans un motif vaut aussi pour un espace.
FAMILIES = [
    # --- Microsoft (678 technos brutes) ---
    (r"\b(office|word|excel|powerpoint|outlook|onenote|visio|365_apps|microsoft_365)\b",
     "microsoft-office", "Microsoft Office", "client"),
    (r"\b(windows|win_?32k?|win_?64|win_?server|winsxs|windows_server)\b",
     "microsoft-windows", "Microsoft Windows", "systeme"),
    (r"\b(exchange|sharepoint|lync|skype_for_business|microsoft_teams)\b",
     "microsoft-365-server", "Microsoft 365 côté serveur", "bureautique_serveur"),
    (r"\b(edge|internet_explorer|ie_?[0-9]+)\b", "microsoft-edge", "Microsoft Edge", "client"),
    (r"\b(sql_server|mssql|azure|dynamics|defender|intune|entra|active_directory)\b",
     "microsoft-azure", "Microsoft Azure et infrastructure", "serveur"),
    (r"\b(copilot)\b", "microsoft-copilot", "Microsoft Copilot", "agent"),
    (r"\b(visual_studio_code|vscode|visual_studio)\b", "microsoft-devtools",
     "Microsoft outils de dev", "client"),

    # --- Langages ---
    # Marques rangees sous le vendor `php` dans le CPE : ce n'est pas le langage.
    (r"\b(frankenphp|phpmyadmin|phpbb|phpmyfaq|phpgurukul|phpoffice|phpipam|phpseclib)\b",
     "php-apps", "Applications PHP tierces", "web"),
    (r"\bphp\b", "php", "PHP", "langage"),
    (r"\bpython\b", "python", "Python", "langage"),
    (r"\b(node(js|_js)?|npm)\b", "nodejs", "Node.js", "langage"),
    (r"\b(java|jre|jdk|openjdk)\b", "java", "Java", "langage"),
    (r"\b(dotnet|\.net|net_framework|asp_net|c#)\b", "dotnet", ".NET", "langage"),
    (r"\b(ruby|rails)\b", "ruby", "Ruby", "langage"),
    (r"\b(golang|go_standard_library|go_toolchain)\b", "golang", "Go", "langage"),
    (r"\b(rust|cargo)\b", "rust", "Rust", "langage"),
    (r"\b(perl)\b", "perl", "Perl", "langage"),

    # --- Serveurs web et bases ---
    (r"\bnginx\b", "nginx", "nginx", "serveur"),
    (r"\b(tomcat|jetty|wildfly|jboss)\b", "java-server", "Serveurs d'applications Java", "serveur"),
    (r"\b(struts)\b", "struts", "Apache Struts", "web"),
    (r"\b(apache_http_server|httpd)\b", "apache", "Apache HTTP Server", "serveur"),
    (r"\b(postgres(ql)?)\b", "postgresql", "PostgreSQL", "serveur"),
    (r"\b(mysql|mariadb)\b", "mysql", "MySQL / MariaDB", "serveur"),
    (r"\b(mongodb|mongo)\b", "mongodb", "MongoDB", "serveur"),
    (r"\b(redis)\b", "redis", "Redis", "serveur"),
    (r"\b(elastic_?search|elastic|opensearch)\b", "elastic", "Elasticsearch", "serveur"),
    (r"\b(openssl|openssh|ssh)\b", "openssl", "OpenSSL / OpenSSH", "serveur"),
    (r"\b(docker|containerd|podman)\b", "docker", "Docker", "virtualisation"),
    (r"\b(kubernetes|k8s|openshift)\b", "kubernetes", "Kubernetes", "virtualisation"),

    # --- Clients ---
    (r"\b(chrome|chromium)\b", "chrome", "Google Chrome", "client"),
    (r"\b(firefox|thunderbird)\b", "firefox", "Mozilla Firefox", "client"),
    (r"\b(safari)\b", "safari", "Safari", "client"),
    (r"\b(teamviewer)\b", "teamviewer", "TeamViewer", "client"),
    (r"\b(anydesk|rustdesk)\b", "anydesk", "AnyDesk / RustDesk", "client"),
    (r"\b(acrobat|adobe_reader|foxit|pdf_reader|pdf_xchange|sumatra_?pdf)\b", "pdf-reader", "Lecteurs PDF", "client"),
    (r"\b(zoom|webex|skype)\b", "visio", "Visioconférence", "bureautique_serveur"),
    (r"\b(slack|discord|telegram|whatsapp|signal)\b", "messaging", "Messagerie instantanée", "bureautique_serveur"),
    (r"\b(bitwarden|1password|keepass|lastpass)\b", "password-manager", "Gestionnaires de mots de passe", "securite"),
    (r"\b(jetbrains|intellij|pycharm|webstorm|goland)\b", "jetbrains", "JetBrains", "client"),

    # --- Systèmes ---
    (r"\b(ubuntu|debian|fedora|centos|red_?hat|rhel|alpine|suse|opensuse|rocky|almalinux)\b",
     "linux-distro", "Distributions Linux", "systeme"),
    (r"\blinux\b", "linux", "Linux", "systeme"),
    (r"\b(ios|iphone_os|ipados|ios_and_ipados)\b", "ios", "iOS", "systeme"),
    (r"\b(macos|mac_os|mac_os_x|os_x)\b", "macos", "macOS", "systeme"),
    (r"\b(android)\b", "android", "Android", "systeme"),

    # --- Web ---
    (r"\b(wordpress|woocommerce|elementor)\b", "wordpress", "WordPress", "web"),
    (r"\b(drupal)\b", "drupal", "Drupal", "web"),
    (r"\b(joomla)\b", "joomla", "Joomla", "web"),
    (r"\b(magento|adobe_commerce)\b", "magento", "Magento", "web"),
    (r"\b(prestashop)\b", "prestashop", "PrestaShop", "web"),
    (r"\b(laravel)\b", "laravel", "Laravel", "web"),
    (r"\b(symfony)\b", "symfony", "Symfony", "web"),
    (r"\b(django)\b", "django", "Django", "web"),
    (r"\b(spring)\b", "spring", "Spring", "web"),

    # --- Réseau ---
    (r"\b(cisco)\b", "cisco", "Cisco", "reseau"),
    (r"\b(fortinet|fortigate|fortios)\b", "fortinet", "Fortinet", "reseau"),
    (r"\b(juniper)\b", "juniper", "Juniper", "reseau"),
    (r"\b(palo_?alto(_?networks)?)\b", "paloalto", "Palo Alto Networks", "reseau"),
    (r"\b(netgear|tp_?link|d_?link|zyxel|tenda)\b", "soho-router", "Routeurs grand public", "reseau"),
    (r"\b(synology|qnap|nas)\b", "nas", "NAS (Synology, QNAP)", "virtualisation"),
    (r"\b(camera|ip_camera|dvr|nvr|hikvision|dahua|milesight)\b", "camera", "Caméras IP", "industriel"),
    (r"\b(printer|imprimante|canon|epson|brother|xerox|kyocera)\b", "printer", "Imprimantes", "materiel"),
    (r"\b(f5|big_?ip|citrix|netscaler)\b", "adc", "Répartiteurs de charge", "reseau"),

    # --- Agents ---
    (r"\bmcp\b", "mcp", "Serveurs MCP", "agent"),
    (r"\b(langchain|llamaindex)\b", "agent-framework", "Frameworks d'agents", "agent"),

    # --- Industriel ---
    (r"\b(siemens|simatic|simotion)\b", "siemens", "Siemens", "industriel"),
    (r"\b(mitsubishi)\b", "mitsubishi", "Mitsubishi Electric", "industriel"),
    (r"\b(schneider|rockwell|allen_?bradley|honeywell|abb)\b", "automation",
     "Automatisation industrielle", "industriel"),
]

# Familles reservees a un editeur : `word` ou `ios` seuls designent aussi des
# extensions WordPress et le systeme des routeurs Cisco.
_OWNERS = {"microsoft-office": "microsoft", "microsoft-windows": "microsoft",
           "microsoft-365-server": "microsoft", "microsoft-edge": "microsoft",
           "microsoft-azure": "microsoft", "microsoft-copilot": "microsoft",
           "microsoft-devtools": "microsoft", "ios": "apple", "macos": "apple"}

_COMP = [(re.compile(re.sub(r"_(?!\?)", "[ _]", pattern).replace("_?", "[ _]?")), key, label, category)
         for pattern, key, label, category in FAMILIES]
_LABELS = {key: label for _pattern, key, label, _category in FAMILIES}


def family_of(vendor_n: str, product_n: str, category: str | None = None):
    """Retourne (cle, libelle, categorie) de la famille, ou None.

    On teste sur `vendor produit` pour attraper `microsoft / office_2019`
    comme `microsoft_office / 2019`.
    """
    haystack = "%s %s" % ((vendor_n or "").replace("_", " "),
                          (product_n or "").replace("_", " "))
    for regex, key, label, family_category in _COMP:
        owner = _OWNERS.get(key)
        if owner and owner not in haystack:
            continue
        if regex.search(haystack):
            return key, label, family_category
    return None


@lru_cache(maxsize=200_000)
def family_key(vendor_n: str, product_n: str) -> str:
    """Cle de famille d'un couple. Tout couple en a une : a defaut, son editeur.

    Le resultat ne depend que du couple, d'ou le cache : une regex par famille et
    par couple a chaque cycle couterait plusieurs secondes.
    """
    found = family_of(vendor_n, product_n)
    return found[0] if found else "vendor:" + canonical_vendor(vendor_n)


def family_label(key: str) -> str:
    if key.startswith("vendor:"):
        return _vendor_label(key[len("vendor:"):])
    return _LABELS.get(key, key)


def known() -> list[tuple[str, str]]:
    """Familles nommees : (cle, libelle)."""
    return list(_LABELS.items())


def families_in_text(text: str) -> set[str]:
    """Familles nommees citees dans un texte libre (titre d'avis editeur)."""
    haystack = " %s " % normalize(text).replace("_", " ")
    return {key for regex, key, _label, _category in _COMP
            if (_OWNERS.get(key) or "") in haystack and regex.search(haystack)}


# Variantes de raison sociale -> nom canonique. Sans ca, `microsoft`,
# `microsoft_corporation` et `microsoft_inc` font trois familles distinctes.
_VENDOR_NOISE = {"inc", "corp", "corporation", "company", "co", "ltd", "limited", "llc",
                 "gmbh", "sa", "sas", "bv", "ag", "plc", "software", "technologies",
                 "technology", "systems", "system", "group", "international", "the"}

# Nom de marque quand le vendor normalise ne suffit pas a le deviner.
_VENDOR_DISPLAY = {
    "microsoft": "Microsoft (autres produits)", "oracle": "Oracle (autres produits)",
    "adobe": "Adobe (autres produits)", "cisco": "Cisco (autres produits)",
    # Sigles et marques que la capitalisation automatique ecrit mal.
    **{name.lower().replace(" ", "_").replace("-", "_").replace(".", "_"): name for name in (
        "AMD", "AWS", "BMC", "CrushFTP", "D-Link", "F5", "GFI", "GitHub", "GitLab", "GNOME", "GNU", "HCL", "HP",
        "IBM", "ISC", "JFrog", "KDE", "MSI", "NVIDIA", "N-able", "NetApp", "OpenAI", "OpenBSD", "OpenStack", "PTC",
        "SAP", "SICK", "VMware", "WAGO", "WSO2", "ZTE", "TOTOLINK", "DrayTek", "SonicWall", "MikroTik", "MediaTek",
        "MinIO", "TerraMaster", "SolarWinds", "ServiceNow", "SysAid", "PaperCut", "BeyondTrust", "ConnectWise",
        "WatchGuard", "TanStack", "MLflow", "ImageMagick", "FreeType", "WebKitGTK", "WebRTC", "ONLYOFFICE", "XWiki",
        "ownCloud", "SmarterTools", "MDaemon", "UnrealIRCd", "dotCMS", "ThinkPHP", "ZKTeco", "LiteSpeed", "ProFTPD",
        "TIBCO", "Pi-hole", "PHPUnit", "CODESYS", "SugarCRM", "DD-WRT", "ASUS", "TYPO3", "HashiCorp", "OpenPLC",
        "NAKIVO", "UiPath", "TrueConf", "SaltStack", "ScienceLogic", "LangGenius", "LangFlow")},
    "n8n": "n8n", "n8n_io": "n8n", "gl_inet": "GL.iNet", "dotnetnuke_dnn": "DNN (DotNetNuke)", "hp_inc": "HP",
    "huggingface": "Hugging Face", "apache": "Apache (autres produits)", "google": "Google (autres produits)",
    "apple": "Apple (autres produits)", "mozilla": "Mozilla (autres produits)", "ubiquiti": "Ubiquiti",
    "f_secure": "F-Secure", "hewlett_packard": "Hewlett Packard", "yiiframework": "Yii",
    "unknown": "Éditeur non renseigné", "n_a": "Éditeur non renseigné",
}


# Un meme editeur sous deux noms : ancien nom, filiale, ou orthographe du declarant.
VENDOR_ALIASES = {
    "sap_se": "sap", "vitejs": "vite", "vatesfr": "vates", "xen_orchestra": "vates",
    "argoproj": "argo_project", "project_monia": "project_monai", "checkpoint": "check_point",
    "zohocorp": "zoho", "hclsoftware": "hcl", "hcltech": "hcl", "hugging_face": "huggingface",
    "eclipse_foundation": "eclipse", "apache_foundation": "apache", "open_telemetry": "opentelemetry",
    "github_com": "github", "cloudfoundry": "cloud_foundry", "cloudfoundry_foundation": "cloud_foundry",
    "amazon": "aws", "elemntor": "elementor", "hitachienergy": "hitachi_energy", "jenkins_project": "jenkins",
    "grafana_labs": "grafana", "arubanetworks": "aruba", "samsung_mobile": "samsung",
    "samsung_semiconductor": "samsung", "samsung_open": "samsung", "thermofisher": "thermo_fisher",
    "nlnetlabs": "nlnet_labs", "ruijie_networks": "ruijie", "silabs_com": "silicon_labs",
    "arista_networks": "arista", "johnsoncontrols": "johnson_controls", "deltaww": "delta_electronics",
    "efm_networks": "efm", "wp_manageninja": "wpmanageninja", "brainstormforce": "brainstorm_force",
    "eset_spol": "eset", "craftcms": "craft_cms", "octobercms": "october_cms", "tassos_gr": "tassos",
    "unisoc_shanghai": "unisoc", "anthropics": "anthropic", "ui": "ubiquiti", "pulse_secure": "ivanti",
    "aquasec": "aquasecurity",
}


def canonical_vendor(vendor_n: str) -> str:
    parts = [p for p in (vendor_n or "").split("_") if p]
    if not parts:
        return "inconnu"
    kept = [p for p in parts if p not in _VENDOR_NOISE] or parts[:1]
    name = "_".join(kept[:2])
    return VENDOR_ALIASES.get(name, name)


def _vendor_label(vendor_n: str) -> str:
    if vendor_n in _VENDOR_DISPLAY:
        return _VENDOR_DISPLAY[vendor_n]
    return " ".join(w.capitalize() for w in (vendor_n or "inconnu").split("_"))


def family_buckets(rows, categories: dict[tuple[str, str], str] | None = None):
    """Regroupe les couples (vendor_n, product_n) par famille.

    Les couples sans famille connue sont regroupes par vendor : une case par
    editeur, rangee dans la categorie de la majorite de ses produits.
    """
    from .categories import VENDOR_CATEGORY

    buckets: dict[str, dict] = {}
    for row in rows:
        vendor_n, product_n = row[0], row[1]
        category = (categories or {}).get((vendor_n, product_n), "autre")
        found = family_of(vendor_n, product_n, category)
        if found:
            key, label, family_category = found
        else:
            # Vendor canonique : on rabat les variantes de raison sociale sur
            # la meme case. `microsoft`, `microsoft_corporation` et `microsoft_inc`
            # sont un seul editeur, pas trois lignes dans la page de coche.
            canonical = canonical_vendor(vendor_n)
            key = "vendor:" + canonical
            label = _vendor_label(canonical)
            family_category = None
        bucket = buckets.setdefault(key, {"key": key, "label": label,
                                          "category": family_category,
                                          "vendors": set(), "count": 0, "votes": Counter()})
        bucket["vendors"].add(vendor_n)
        bucket["count"] += 1
        bucket["votes"][category] += 1
    for bucket in buckets.values():
        votes = bucket.pop("votes")
        if bucket["category"] is None:
            bucket["category"] = VENDOR_CATEGORY.get(bucket["key"].removeprefix("vendor:"))
        if bucket["category"] is None:
            sure = [(category, n) for category, n in votes.most_common() if category != "autre"]
            bucket["category"] = sure[0][0] if sure else "autre"
        bucket["vendors"] = sorted(bucket["vendors"])
    return buckets
