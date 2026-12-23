"""Categorisation des technos pour la page de coche.

Le NVD ne fournit pas de categorie metier (le dictionnaire CPE officiel n'est
accessible ni ici ni via l'API, qui n'expose que application/os/hardware).
On classe donc par domaine a partir du vendor et du produit, avec des regles
ordonnees : la premiere qui matche gagne. Chaque regle est justifiee par un
exemple reel du catalogue, et le reste tombe dans "autre" plutot que d'etre
mal range.
"""
from __future__ import annotations

from functools import lru_cache

CATEGORIES = [
    ("client", "Bureautique et clients", "Navigateurs, bureautique, accès distant, visio"),
    ("langage", "Langages et runtimes", "PHP, Python, Node, Java, .NET, Ruby, Go"),
    ("serveur", "Serveurs et bases", "Serveurs web, bases de données, conteneurs"),
    ("systeme", "Systèmes d'exploitation", "Windows, Linux, macOS, Android, iOS"),
    ("web", "Écosystème web", "CMS, e-commerce, frameworks et plugins"),
    ("reseau", "Réseau et matériel", "Pare-feu, routeurs, NAS, caméras, imprimantes"),
    ("librairie", "Librairies et SDK", "Bibliothèques, SDK, packages"),
    ("agent", "Agents et MCP", "Serveurs MCP, add-ins d'IA, agents"),
    ("bureautique_serveur", "Messagerie et collaboration", "Exchange, SharePoint, Teams, mail"),
    ("industriel", "Industriel et IoT", "Automates, SCADA, matériel et objets connectés"),
    ("autre", "Autre", "Pas encore classé automatiquement"),
]

CATEGORY_LABELS = {key: label for key, label, _ in CATEGORIES}
CATEGORY_DESCRIPTIONS = {key: desc for key, _, desc in CATEGORIES}
CATEGORY_ORDER = {key: index for index, (key, _, _) in enumerate(CATEGORIES)}

# Regles (categorie, mots cles sur vendor_n OU product_n). L'ordre compte.
AGENT_KEYWORDS = ["mcp", "model_context_protocol", "mcp_server", "mcp_client",
                  "copilot", "cursor", "continue_dev", "langchain"]

# Mots-cles trop generiques pour etre cherches dans le NOM DU PRODUIT : ils
# matchent des produits sans rapport (`iot_edge_linux`, `knowledge_base`).
# Ils restent valides sur le vendor, ou `microsoft`+`edge` est sans ambiguite.
AMBIGUOUS_PRODUCT_KEYWORDS = {"edge", "ios", "drive", "reader", "word", "signal", "code_oss",
                              "device", "controller", "library", "framework", "plugin",
                              "module", "package", "connector", "gateway", "core"}

RULES = [
    # Clients et bureautique : l'utilisateur veut y voir Edge, Chrome, Firefox, Office.
    ("client", [
        "teamviewer", "anydesk", "rustdesk", "vnc",
        "chrome", "chromium", "firefox", "edge", "edge_chromium", "safari", "opera", "brave",
        "office", "microsoft_365", "microsoft_office", "word", "excel", "powerpoint", "outlook",
        "libreoffice", "openoffice", "thunderbird", "acrobat", "reader", "foxit",
        "zoom", "slack", "discord", "telegram", "whatsapp", "signal", "skype", "webex",
        "obsidian", "notion", "1password", "bitwarden", "keepass", "dropbox", "onedrive",
        "google_drive", "drive", "notepad", "7_zip", "winrar", "vlc", "spotify",
        "visual_studio_code", "code_oss", "jetbrains", "intellij", "pycharm", "postman",
    ]),

    # Systemes.
    ("systeme", [
        "windows", "microsoft_windows", "linux", "linux_kernel", "kernel",
        "macos", "mac_os", "os_x", "android", "ios", "ipados", "ubuntu", "debian", "fedora",
        "centos", "red_hat", "rhel", "alpine", "suse", "freebsd", "aix", "solaris",
    ]),

    # Langages et runtimes.
    ("langage", [
        "php_group", "php", "python", "python_software_foundation", "node", "nodejs", "node_js",
        "java", "oracle_java", "oracle_jre", "openjdk", "jdk", "jre", "jre_and_jdk", "golang", "go_lang", "dotnet",
        "dot_net", "net_framework", "asp_net", "ruby", "perl", "rust", "scala", "kotlin",
        "elixir", "erlang", "swift", "dart", "haskell", "lua", "lua_lang", "matlab", "r_lang",
        "typescript", "javascript", "wasm", "webassembly", "v8", "deno", "bun",
    ]),

    # Serveurs, bases, conteneurs.
    ("serveur", [
        "nginx", "apache", "apache_http_server", "http_server", "iis", "lighttpd", "caddy",
        "tomcat", "wildfly", "jboss", "jetty", "weblogic", "websphere",
        "postgresql", "postgres", "mysql", "mariadb", "mongodb", "mongo", "redis", "elasticsearch",
        "opensearch", "cassandra", "couchdb", "sqlite", "oracle_database", "sql_server",
        "mssql", "clickhouse", "influxdb", "neo4j",
        "docker", "kubernetes", "k8s", "containerd", "podman", "rancher", "openshift",
        "haproxy", "traefik", "envoy", "consul", "etcd", "rabbitmq", "kafka", "zookeeper",
        "openssl", "openssh", "ssh", "openvpn", "wireguard",
        "jenkins", "gitlab", "github_enterprise", "sonarqube", "nexus", "artifactory",
        "nagios", "zabbix", "grafana", "prometheus", "ansible", "terraform",
    ]),

    # Ecosysteme web.
    ("web", [
        "wordpress", "drupal", "joomla", "magento", "adobe_commerce", "prestashop", "shopify",
        "typo3", "concrete_cms", "concrete5", "ghost", "strapi", "contentful", "sanity",
        "woocommerce", "elementor", "divi", "wpbakery", "contact_form_7", "wpforms",
        "gravity_forms", "ninja_forms", "forminator", "yith", "surecart", "themerex",
        "codecanyon", "envato", "sourcecodester", "code_projects", "phpgurukul",
        "laravel", "symfony", "codeigniter", "cakephp", "yii", "zend", "slim",
        "django", "flask", "fastapi", "pyramid", "tornado", "rails", "ruby_on_rails", "sinatra",
        "spring", "spring_framework", "spring_boot", "struts", "hibernate", "quarkus",
        "react", "vue", "angular", "next_js", "nuxt", "svelte", "jquery", "bootstrap",
        "backdrop_cms", "mediawiki", "phpbb", "phpmyadmin", "phpmyfaq", "globalprotect",
    ]),

    # Automatisation industrielle et IoT : deux gros blocs du catalogue (climatiseurs,
    # automates Siemens, cameras Milesight, imprimantes).
    ("reseau", [
        "cisco", "fortinet", "fortigate", "juniper", "palo_alto", "paloaltonetworks",
        "netgear", "tp_link", "tplink", "d_link", "dlink", "zyxel", "ubiquiti", "aruba",
        "mikrotik", "huawei", "h3c", "sonicwall", "checkpoint", "sophos", "f5", "citrix",
        "netscaler", "avaya", "polycom", "yealink", "tenda", "milesight", "dahua", "hikvision",
        "synology", "qnap", "western_digital", "seagate", "netapp", "drobo",
        "camera", "ip_camera", "dvr", "nvr", "printer", "imprimante", "router", "routeur",
        "switch", "modem", "firewall", "access_point", "nas", "gateway",
        "qualcomm", "mediatek", "broadcom", "realtek", "intel_corporation", "amd",
    ]),

    # Automatisation industrielle, batiment, IoT grand public.
    ("industriel", [
        "siemens", "simatic", "simotion", "sinumerik", "scada", "plc", "modbus", "profinet",
        "schneider", "rockwell", "allen_bradley", "abb", "honeywell", "emerson", "yokogawa",
        "mitsubishi_electric", "mitsubishi_electric_corporation", "mitsubishi",
        "conditioners", "air_conditioner", "climatiseur", "heat_pump",
        "fujifilm", "canon", "epson", "brother", "xerox", "kyocera", "ricoh", "konica_minolta",
        "dell", "hp_inc", "hewlett_packard", "lenovo", "asus", "acer", "toshiba", "samsung",
        "lg_electronics", "sony", "panasonic", "philips", "bosch", "whirlpool",
        "firmware", "device", "iot", "embedded", "industrial", "controller",
    ]),

    # Librairies et SDK.
    ("librairie", [
        "sdk", "lib", "library", "framework", "package", "module", "connector", "plugin",
        "log4j", "log4net", "slf4j", "jackson", "gson", "xstream", "commons",
        "axios", "lodash", "express", "mongoose", "socket_io", "webpack", "babel",
        "requests", "urllib3", "pillow", "numpy", "pandas", "pytorch", "tensorflow",
        "scikit_learn", "opencv", "jinja", "werkzeug", "paramiko", "cryptography",
        "guava", "netty", "okhttp", "retrofit", "glide", "picasso", "exoplayer",
    ]),

    # Messagerie et collaboration serveur.
    ("bureautique_serveur", [
        "exchange", "exchange_server", "sharepoint", "teams", "microsoft_teams",
        "skype_for_business", "lync", "microsoft_graph", "active_directory", "azure_ad",
        "entra", "postfix", "exim", "sendmail", "dovecot", "zimbra", "roundcube",
        "confluence", "jira", "mattermost", "rocketchat", "nextcloud", "owncloud",
    ]),
]


def _haystack(vendor_n: str, product_n: str) -> list[str]:
    """Jetons sur lesquels on cherche : vendor et produit, entiers et decoupes."""
    out = []
    for raw in (vendor_n or "", product_n or ""):
        if not raw:
            continue
        out.append(raw)
        out.extend(part for part in raw.split("_") if part)
    return out


# Vendors dont la categorie est connue sans ambiguite. Le produit ne peut pas
# la contredire : `microsoft` publie `edge`, `office`, `windows`, `exchange`,
# et deviner a partir du produit seul produit des faux positifs (`iot_edge`).
VENDOR_CATEGORY = {
    "microsoft": "client", "mozilla": "client", "google": "client",
    "teamviewer": "client", "anydesk": "client", "adobe": "client",
    "zoom": "client", "slack": "client", "discord": "client", "signal": "client",
    "bitwarden": "client", "1password": "client", "obsidian": "client", "notion": "client",
    "microsoft_windows": "systeme", "linux": "systeme", "linux_kernel": "systeme",
    "apple": "systeme", "canonical": "systeme", "debian": "systeme",
    "php_group": "langage", "php": "langage", "python": "langage",
    "python_software_foundation": "langage", "nodejs": "langage", "oracle": "langage",
    "openjdk": "langage", "golang": "langage", "ruby_lang": "langage",
    "nginx": "serveur", "apache": "serveur", "apache_software_foundation": "serveur",
    "postgresql": "serveur", "mysql": "serveur", "mariadb": "serveur",
    "mongodb": "serveur", "redis": "serveur", "docker": "serveur",
    "kubernetes": "serveur", "openssl": "serveur", "openssh": "serveur",
    "elastic": "serveur", "jenkins": "serveur", "gitlab": "serveur",
    "cisco": "reseau", "fortinet": "reseau", "juniper": "reseau",
    "netgear": "reseau", "synology": "reseau", "qnap": "reseau",
    "zyxel": "reseau", "tp_link": "reseau", "d_link": "reseau",
    "ubiquiti": "reseau", "mikrotik": "reseau", "huawei": "reseau",
    "palo_alto_networks": "reseau", "f5": "reseau", "citrix": "reseau",
    "siemens": "industriel", "mitsubishi_electric_corporation": "industriel",
    "schneider_electric": "industriel", "rockwell_automation": "industriel",
    "honeywell": "industriel", "abb": "industriel",
}


# Produit -> categorie, prioritaire sur la table vendor.
PRODUCT_OVERRIDES = [
    ("windows", "systeme"), ("linux", "systeme"), ("macos", "systeme"),
    ("android", "systeme"), ("ios", "systeme"), ("ubuntu", "systeme"),
    ("openoffice", "client"), ("libreoffice", "client"), ("office", "client"),
    ("openjre", "langage"),
    ("ios_xe", "reseau"), ("ios_xr", "reseau"),
    ("exchange", "bureautique_serveur"), ("sharepoint", "bureautique_serveur"),
    ("teams", "bureautique_serveur"),
]


def _tokens(value: str) -> set[str]:
    return set((value or "").split("_")) | {value or ""}


@lru_cache(maxsize=200_000)
def classify(vendor_n: str, product_n: str) -> str:
    """Retourne la cle de categorie. 'autre' si rien ne matche.

    Ordre de decision, de la source la plus fiable a la plus faible :
      1. le vendor est connu (table exhaustive des gros editeurs) ;
      2. le produit designe une techno sans ambiguite (firefox, nginx, mcp...) ;
      3. le vendor contient un mot-cle specifique (long) ;
      4. 'autre', plutot qu'un rangement hasardeux.

    Pourquoi une table de vendors : `microsoft` publie edge, office, windows et
    exchange ; categoriser sur le produit seul rangeait `iot_edge_linux` en
    navigateur. La table tranche avant.
    """
    vendor = (vendor_n or "").strip()
    product = (product_n or "").strip()
    vendor_tokens, product_tokens = _tokens(vendor), _tokens(product)

    # Exceptions produit : un editeur couvre plusieurs metiers. `microsoft`
    # vend Windows (systeme) et Edge (client) ; `apache` vend un serveur web
    # et une suite bureautique. Le produit precis gagne sur la table vendor.
    # du plus specifique au plus general : `ios_xe` avant `ios`.
    for keyword, category in sorted(PRODUCT_OVERRIDES, key=lambda kv: -len(kv[0])):
        if keyword in product_tokens or product == keyword:
            return category

    if vendor in VENDOR_CATEGORY:
        return VENDOR_CATEGORY[vendor]

    for keyword in AGENT_KEYWORDS:
        if keyword in product_tokens or keyword in vendor_tokens:
            return "agent"
        if any(t.startswith(keyword) or t.endswith(keyword) for t in product_tokens):
            return "agent"

    for category, keywords in RULES:
        for keyword in keywords:
            if len(keyword) < 5 or keyword in AMBIGUOUS_PRODUCT_KEYWORDS:
                continue
            if keyword in product_tokens:
                return category
            if any(t.startswith(keyword + "_") or t.endswith("_" + keyword)
                   for t in product_tokens):
                return category

    for category, keywords in RULES:
        for keyword in keywords:
            if len(keyword) >= 5 and keyword in vendor_tokens:
                return category

    return "autre"


def classify_technos(rows) -> dict[str, list]:
    """rows : iterable de (vendor_n, product_n, ...). Retourne categorie -> lignes."""
    buckets: dict[str, list] = {key: [] for key, _, _ in CATEGORIES}
    for row in rows:
        buckets[classify(row[0], row[1])].append(row)
    return buckets
