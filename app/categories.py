"""Categorisation des technos pour la page de coche.

Le NVD ne fournit pas de categorie metier. On classe donc du plus sur au moins sur :
  1. le produit ou l'editeur est connu (tables et mots cles ci-dessous) ;
  2. sinon, ce que disent les descriptions de ses CVE : « plugin for WordPress »,
     « router », « npm package »... (`from_descriptions`).
Le reste tombe dans "autre" plutot que d'etre mal range.
"""
from __future__ import annotations

import re
from collections import Counter
from functools import lru_cache

from .families import canonical_vendor

CATEGORIES = [
    ("systeme", "Systèmes d'exploitation", "Windows, Linux, macOS, Android, iOS"),
    ("reseau", "Réseau et télécoms", "Pare-feu, routeurs, commutateurs, Wi-Fi, téléphonie"),
    ("securite", "Sécurité et accès", "Antivirus, VPN, identité, mots de passe, SIEM"),
    ("virtualisation", "Virtualisation, sauvegarde et stockage", "Hyperviseurs, conteneurs, sauvegarde, NAS"),
    ("serveur", "Serveurs et bases de données", "Serveurs web, bases de données, transfert de fichiers"),
    ("supervision", "Supervision et administration", "Supervision, tickets, parc, prise en main à distance"),
    ("bureautique_serveur", "Messagerie et collaboration", "Exchange, SharePoint, Teams, mail, visio"),
    ("client", "Postes de travail", "Navigateurs, bureautique, PDF, accès distant"),
    ("materiel", "Matériel et composants", "PC, serveurs, processeurs, puces, imprimantes"),
    ("metier", "Applications métier", "ERP, CRM, RH, santé, école, décisionnel"),
    ("industriel", "Industriel, IoT et vidéo", "Automates, SCADA, objets connectés, caméras"),
    ("langage", "Langages et runtimes", "PHP, Python, Node, Java, .NET, Ruby, Go"),
    ("librairie", "Développement et librairies", "Librairies, SDK, paquets, outils de build, CI"),
    ("agent", "IA et agents", "Serveurs MCP, modèles, assistants, agents"),
    ("web", "Sites web et CMS", "CMS, e-commerce, frameworks web"),
    ("extension", "Extensions WordPress", "Extensions et thèmes, une case par auteur"),
    ("autre", "Autres éditeurs", "Domaine inconnu : cherche par nom"),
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
        "obsidian", "notion", "dropbox", "onedrive",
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
        "haproxy", "traefik", "envoy", "consul", "etcd", "rabbitmq", "kafka", "zookeeper",
        "openssl", "openssh", "ssh",
    ]),

    ("virtualisation", [
        "docker", "kubernetes", "k8s", "containerd", "podman", "rancher", "openshift",
        "synology", "qnap", "western_digital", "seagate", "netapp", "drobo", "proxmox", "qemu",
    ]),
    ("securite", ["openvpn", "wireguard", "bitwarden", "1password", "keepass", "lastpass", "keycloak"]),
    ("supervision", ["nagios", "zabbix", "grafana", "prometheus", "ansible", "terraform", "centreon"]),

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
        "backdrop_cms", "mediawiki", "phpbb", "phpmyadmin", "phpmyfaq",
    ]),

    # Equipements reseau.
    ("reseau", [
        "cisco", "fortinet", "fortigate", "juniper", "palo_alto", "paloaltonetworks",
        "netgear", "tp_link", "tplink", "d_link", "dlink", "zyxel", "ubiquiti", "aruba",
        "mikrotik", "huawei", "h3c", "sonicwall", "checkpoint", "sophos", "f5", "citrix",
        "netscaler", "avaya", "polycom", "yealink", "tenda", "globalprotect",
        "router", "routeur", "switch", "modem", "firewall", "access_point", "gateway",
    ]),

    # Automatisation industrielle, batiment, IoT grand public.
    ("industriel", [
        "siemens", "simatic", "simotion", "sinumerik", "scada", "plc", "modbus", "profinet",
        "schneider", "rockwell", "allen_bradley", "abb", "honeywell", "emerson", "yokogawa",
        "mitsubishi_electric", "mitsubishi_electric_corporation", "mitsubishi",
        "conditioners", "air_conditioner", "climatiseur", "heat_pump",
        "camera", "ip_camera", "dvr", "nvr", "milesight", "dahua", "hikvision",
        "lg_electronics", "panasonic", "philips", "bosch", "whirlpool",
        "firmware", "device", "iot", "embedded", "industrial", "controller",
    ]),

    # Ordinateurs, puces, imprimantes.
    ("materiel", [
        "fujifilm", "canon", "epson", "brother", "xerox", "kyocera", "ricoh", "konica_minolta",
        "hp_inc", "hewlett_packard", "lenovo", "toshiba", "samsung", "printer", "imprimante",
        "qualcomm", "mediatek", "realtek", "intel_corporation", "chipset", "processors",
    ]),

    # Librairies et SDK.
    ("librairie", [
        "sdk", "lib", "library", "framework", "package", "module", "connector", "plugin",
        "log4j", "log4net", "slf4j", "jackson", "gson", "xstream", "commons",
        "jenkins", "gitlab", "github_enterprise", "sonarqube", "nexus", "artifactory",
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


# Editeurs dont le domaine est connu, sous leur nom court (`families.canonical_vendor`).
# Un editeur qui fait de tout (IBM, Zoho) est range la ou une equipe infra le cherche.
_VENDORS = {
    "client": "microsoft mozilla google teamviewer anydesk adobe slack discord signal obsidian notion rarlab"
              " realvnc devolutions simplehelp videolan artifex foxit autodesk sketchup corel blender gimp"
              " libreoffice document_foundation brave opera vivaldi tightvnc ultravnc iobit canva dropbox"
              " 7_zip notepad irfanview xnview winamp plex audacity inkscape putty winscp filezilla",
    "systeme": "microsoft_windows linux linux_kernel apple canonical debian freebsd openbsd netbsd suse redhat"
               " openwrt gnome kde freedesktop systemd x_org flatpak sudo igel openharmony huawei_harmonyos"
               " webkitgtk oneplus oppo vivo xiaomi ietf treck_tcp code_aurora",
    "langage": "php_group php python python_software nodejs oracle openjdk golang ruby_lang ruby rust_lang"
               " perl haskell ocaml erlang elixir_lang kotlin swift lua chakracore",
    "serveur": "nginx apache apache_foundation postgresql mysql mariadb mongodb redis openssl openssh elastic"
               " snowflake tibco liferay wso2 progress crushftp wing_ftp rejetto cleo gladinet accellion"
               " kiteworks proftpd filecloud litespeed litespeedtech caddyserver embedthis nostromo samba"
               " isc nlnet_labs nlnetlabs powerdns enterprisedb pgedge couchbase redislabs clickhouse"
               " influxdata cockroachlabs opengauss_server gnutls libssh wolfssl geoserver osgeo adminer"
               " hazelcast emqx eclipse_foundation eclipse ibm projectsend fortra",
    "virtualisation": "docker kubernetes vmware broadcom xen citrix_hypervisor proxmox qemu veeam acronis"
               " commvault veritas arcserve nakivo ahsay backup_exec dell_emc netapp nutanix parallels"
               " omnissa vates vatesfr xen_orchestra unraid quantum hitachi_vantara minio synology qnap"
               " terramaster asustor truenas ixsystems purestorage rancher portainer containerd moby lxc"
               " openstack cloud_foundry cloudfoundry cloudfoundry_foundation gigamon redhat_openshift aws"
               " amazon google_cloud seagate western_digital wdc aomei everpure ceph longhorn",
    "securite": "trend_micro symantec mcafee trellix sophos kaspersky eset eset_spol bitdefender avast avg"
               " gen_digital norton f_secure withsecure malwarebytes crowdstrike sentinelone tenable rapid7"
               " qualys wazuh ivanti pulse_secure check_point checkpoint beyondtrust cyberark okta auth0 ory"
               " ping_identity forgerock keycloak authentik goauthentik onelogin duo thales thalesgroup"
               " bitwarden 1password lastpass keepass passbolt vaultwarden barracuda_networks watchguard"
               " zscaler netskope teamt5 eg_secure aquasecurity aquasec anchore snyk black_duck motex skysea"
               " netwrix libraesva misp nozomi_networks txone_networks genians simplesamlphp array_networks"
               " mullvad openvpn wireguard hashicorp yubico sailpoint delinea miniorange privasys daemon"
               " soliton soliton_k qihoo_360 proofpoint mimecast forcepoint seppmail simalliance smartbedded"
               " absolute zkteco gfi blackberry strongswan",
    "supervision": "solarwinds zoho zohocorp manageengine n_able kaseya connectwise sysaid servicenow paessler"
               " splunk nagios zabbix icinga centreon cacti librenms grafana datadog dynatrace new_relic"
               " opentelemetry open_telemetry prometheus eyesofnetwork sciencelogic saltstack ansible puppet"
               " chef tanium bmc quest flexera papercut pluginsglpi glpi_project teclib zammad otrs jumpserver"
               " fit2cloud webmin cpanel plesk webpros cyberpersons cwp aapanel 1panel_dev softaculous rconfig"
               " hcl hclsoftware hcltech micro_focus opentext lansweeper snipe_it freshworks zendesk ami",
    "bureautique_serveur": "zoom exim postfix dovecot zimbra synacor roundcube horde mdaemon smartertools"
               " openwave_messaging atlassian mattermost rocketchat rocket_chat nextcloud owncloud seafile"
               " onlyoffice collabora element_hq matrix_org ignite_realtime unrealircd telemessage trueconf"
               " jitsi xwiki liveon bigbluebutton discourse synacor_zimbra qualitia proton tuta open_xchange",
    "reseau": "cisco fortinet juniper netgear zyxel tp_link d_link ubiquiti mikrotik huawei palo_alto f5 citrix"
               " arista aruba arubanetworks ruckus_wireless ruckus_networks ruijie ruijie_networks draytek"
               " totolink tenda wavlink linksys belkin edimax asuswrt gl_inet netis comfast zte ciena nokia"
               " ericsson avaya mitel grandstream sangoma freepbx yealink polycom poly alcatel audiocodes 3cx"
               " snom unify brocade extreme_networks sonicwall netgate opnsense pfsense pi_hole aviatrix versa"
               " fatpipe infoblox cloudflare akamai a10_networks radware kemp h3c dasan dd_wrt sierra_wireless"
               " digi teltonika_networks lantronix peplink free5gc open5gs openairinterface osmocom efm"
               " efm_networks netcore shenzhen_cudy buffalo elecom iptime nec_platforms fxc signalwire asterisk"
               " digium intelbras hgiga cambium_networks allied_telesis inhand_networks beetel planet",
    "materiel": "intel amd nvidia arm qualcomm mediatek realtek unisoc unisoc_shanghai samsung dell hp"
               " hewlett_packard hpe lenovo asus acer msi gigabyte biostar supermicro smci razer logitech"
               " canon epson brother xerox kyocera ricoh lexmark konica_minolta sharp toshiba fujitsu"
               " microchip nxp stmicroelectronics infineon silicon_labs silabs_com espressif broadcom_wifi"
               " nordic_semiconductor semtech phison_electronics solidigm insyde phoenix american_megatrends"
               " imagination_technologies creative_labs synaptics elan texas_instruments bouffalo_lab",
    "metier": "sap sap_se oracle_ebs salesforce sugarcrm suitecrm dolibarr odoo frappe erpnext workday uipath"
               " qlik tableau metabase jaspersoft spotfire apache_superset sitecore pega outsystems mendix"
               " claris filemaker esri dassault_systemes ptc trimble altair siemens_plm hyland nextgen_healthcare"
               " compugroup_medical orthanc hapifhir openemr ellucian moodle instructure pretix advantive"
               " bqe icrtouch novi_survey vertigis acclaim thermo_fisher thermofisher opexus",
    "industriel": "siemens mitsubishi_electric mitsubishi schneider_electric rockwell_automation honeywell abb"
               " emerson yokogawa omron phoenix_contact moxa wago codesys advantech hitachi hitachi_energy"
               " hitachienergy johnson_controls delta_electronics deltaww danfoss sick murrelektronik ifm eaton"
               " contec pepperl_fuchs weidmueller_interface keyence fuji_electric beckhoff aveva inductive_automation"
               " indusoft trihedral unitronics openplc knx_association crestron loytec sauter kieback_and lenze"
               " helmholz mb_connect carlo_gavazzi janitza_electronics cirrus_link bosch hikvision dahua"
               " geovision merit_lilin axis_communications milesight reolink tvt nuuo digiever ptzoptics vivotek"
               " hanwha genetec milestone pelco brickcom ezviz tiandy dji aqara switchbot hubitat tuya sonos"
               " audinate justice_av daktronics wolfvision solarview sunhillo copeland yamaha pioneer autel"
               " home_assistant kenik gallagher gardyn meari anviz dormakaba tattile_s zenitel panasonic lg philips",
    "librairie": "jenkins gitlab github github_com git gitea gogs jetbrains sonarsource jfrog perforce argoproj"
               " argo_project tj_actions reviewdog nx prettier vite vitejs vercel tanstack fastify clerk nuxt"
               " sveltejs hapijs honojs vaadin webrtc freetype imagemagick libyal gnu backstage postman npm"
               " adodb pear phpunit kludex ajax_net spreadsheet_parseexcel codehaus dromara steeltoeoss"
               " better_auth bouncycastle conda pypa pydantic ex_aws ash_project rustcrypto tauri electron"
               " temporal qt twig thymeleaf i18next libp2p sigstore chainguard mend twilio rrwo oalders"
               " neilcochran egor web_token project_monai project_monia appium jupyter jupyterlab marimo",
    "agent": "openai anthropic huggingface hugging_face langflow langgenius n8n ollama berriai gpustack mlflow"
               " ray_project kestra flowise flowiseai openclaw modelcontextprotocol lobehub deepseek_ai mistral"
               " kubeflow hkuds modelscope openbmb nasa_ammos mervinpraison agenticmail ruvnet comfyui a2aproject",
    "web": "wordpress drupal joomla typo3 typo3_core magento prestashop shopware shopify opencart craft_cms"
               " craftcms october_cms octobercms dotcms umbraco dotnetnuke_dnn kentico optimizely six_apart alfasado"
               " fuel_cms bolt silverstripe plone pimcore spip contao getgrav statamic strapi ghost directus"
               " concretecms tinacms apostrophecms humhub vbulletin phpbb mybb flarum xenforo thinkphp yiiframework"
               " yii laravel symfony django rails primetek kedro_org ec_cube mirasvit webkul sylius thelia"
               " itsourcecode sourcecodester code_projects codeastro phpgurukul campcodes projectworlds oretnom23"
               " fabian janobe carmelo joomlack joomshaper balbooa icagenda tassos tassos_gr joomunited mediawiki"
               " wikimedia playsms dtsearch",
    "extension": "elementor elemntor yoast wpbakery themeisle ancorathemes mikado_themes elated_themes"
               " axiomthemes edge_themes select_themes brainstorm_force brainstormforce ays_pro bplugins wedevs"
               " wpmanageninja wp_manageninja crocoblock stellarwp liquid_web syed_balkhi awesomemotive smub",
}
VENDOR_CATEGORY = {vendor: category for category, names in _VENDORS.items() for vendor in names.split()}


# Produit -> categorie, prioritaire sur la table vendor.
PRODUCT_OVERRIDES = [
    ("windows", "systeme"), ("linux", "systeme"), ("macos", "systeme"),
    ("android", "systeme"), ("ios", "systeme"), ("ubuntu", "systeme"),
    ("openoffice", "client"), ("libreoffice", "client"), ("office", "client"),
    ("openjre", "langage"),
    ("ios_xe", "reseau"), ("ios_xr", "reseau"),
    ("exchange", "bureautique_serveur"), ("sharepoint", "bureautique_serveur"),
    ("teams", "bureautique_serveur"), ("jira", "bureautique_serveur"),
    ("jenkins", "librairie"), ("vsphere", "virtualisation"), ("vcenter", "virtualisation"), ("esxi", "virtualisation"),
]


def _tokens(value: str) -> set[str]:
    return set((value or "").split("_")) | {value or ""}


@lru_cache(maxsize=200_000)
def classify(vendor_n: str, product_n: str) -> str:
    """Retourne la cle de categorie. 'autre' si rien ne matche.

    Ordre de decision, de la source la plus fiable a la plus faible :
      1. le produit est un serveur MCP ou un agent ;
      2. le vendor est connu (table des editeurs) ;
      3. le produit designe une techno sans ambiguite (firefox, nginx...) ;
      4. le vendor contient un mot-cle specifique (long) ;
      5. 'autre', plutot qu'un rangement hasardeux.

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

    for keyword in AGENT_KEYWORDS:
        if keyword in product_tokens or keyword in vendor_tokens:
            return "agent"
        if any(t.startswith(keyword) or t.endswith(keyword) for t in product_tokens):
            return "agent"

    for name in (vendor, canonical_vendor(vendor)):
        if name in VENDOR_CATEGORY:
            return VENDOR_CATEGORY[name]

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


# Ce que les descriptions de CVE disent du produit. Le premier motif qui matche gagne :
# du plus specifique (la formule d'un organisme) au plus vague.
_DESCRIPTIONS = [(category, re.compile(pattern, re.I)) for category, pattern in [
    # « from n/a through » et « <= 1.2 versions. » sont les formules de Patchstack, qui ne
    # couvre guere que WordPress.
    ("extension", r"for wordpress|wordpress (plugin|theme)|from n/a (through|before)|<= [\d.]+ versions?\.|\bwoocommerce\b"),
    ("web", r"sourcecodester|itsourcecode|code-projects|campcodes|phpgurukul|\b(joomla|drupal|typo3|magento|prestashop)\b"),
    ("agent", r"\b(mcp|llms?|ai (agents?|assistants?|gateway|coding|models?)|model context protocol|language models?"
              r"|chatbots?|machine learning|prompt injection)\b"),
    ("industriel", r"\b(plcs?|scada|hmi|modbus|bacnet|industrial|building (automation|management)|ip cameras?|cameras?|dvrs?|nvrs?"
                   r"|iot|smart (home|lock|plug)|charging stations?|ev chargers?|inverters?|drones?|vehicles?"
                   r"|medical devices?|dicom|infusion|robots?)\b"),
    ("reseau", r"\b(routers?|switches|access points?|firewalls?|modems?|wi-?fi|5g|lte|voip|pbx|sip|dns (server|resolver)|repeater"
               r"|network (devices?|appliances?|equipment))\b"),
    ("librairie", r"\b(npm|pypi|crates?|rubygems|nuget|composer package|(python|node\.?js|javascript|typescript|java|go|rust|ruby|php|c|c\+\+)"
                  r" (package|library|module|framework|implementation|sdk|parser|client|bindings?)|versions? .{0,40} for perl|for perl"
                  r"|library|sdk|toolkit|parser|compiler|middleware|orm|web framework|ci/cd|build (tool|system)|git)\b"),
    ("virtualisation", r"\b(backups?|hypervisors?|virtual machines?|virtualization|containers?|kubernetes|nas|storage (system|server|array)s?)\b"),
    ("securite", r"\b(antivirus|endpoint (protection|security)|password managers?|identity (provider|management)|single sign-on|sso|siem|vpn"
                 r"|oauth2?|openid|saml|access control system|zero trust)\b"),
    ("supervision", r"\b(monitoring|observability|remote (management|support|desktop)|help ?desk|ticketing|asset management"
                    r"|control panel|hosting panel|device management)\b"),
    ("bureautique_serveur", r"\b(mail server|webmail|e?mail (client|server|platform)|groupware|collaborati(on|ve)|video ?conferenc\w+|messaging|chat|forum|wiki)\b"),
    ("metier", r"\b(erp|crm|accounting|invoic\w+|payroll|human resources?|hr|hospital|clinic|patients?|school|student|learning management"
               r"|booking|reservation|inventory|point of sale|pos|management system|business intelligence|project management|payments?)\b"),
    ("web", r"\b(cms|content management|e-?commerce|website builder|web portal|blog\w*|static site)\b"),
    ("serveur", r"\b(web server|http server|ftp|databases?|sql engine|reverse proxy|message broker|file (transfer|sharing)|object storage|self-hosted)\b"),
    ("client", r"\b(browser|pdf|desktop (app\w*|client)|media player|image (editor|viewer)|for (windows|macos|android|ios)|(android|ios|mobile) app\w*"
               r"|local (attacker|privilege).{0,60}windows|installer)\b"),
    ("systeme", r"\b(operating system|kernel|bootloader|linux distribution|init system)\b"),
    ("materiel", r"\b(bios|uefi|firmware|chipset|gpu|processors?|printers?|baseband|bluetooth)\b"),
    ("web", r"\bphp\b"),
    # Un fichier source cite dans l'avis : un projet open source, a defaut de mieux.
    ("librairie", r"\w\.(py|js|jsx|ts|tsx|go|rs|cc?|cpp|h|java|rb|cs)\b"),
]]


@lru_cache(maxsize=200_000)
def from_descriptions(text: str) -> str:
    """Categorie d'un produit inconnu, d'apres la description de ses CVE. 'autre' si elle n'en dit rien."""
    return next((category for category, pattern in _DESCRIPTIONS if pattern.search(text or "")), "autre")


def categorize(rows) -> dict[tuple[str, str], str]:
    """rows : (vendor_n, product_n, description). Categorie de chaque couple.

    Un produit muet suit les autres produits de son editeur.
    """
    found, votes = {}, {}
    for vendor, product, text in rows:
        category = classify(vendor, product)
        if category == "autre":
            category = from_descriptions(text)
        found[vendor, product] = category
        if category != "autre":
            votes.setdefault(vendor, Counter())[category] += 1
    return {couple: votes[couple[0]].most_common(1)[0][0] if category == "autre" and couple[0] in votes else category
            for couple, category in found.items()}


def classify_technos(rows) -> dict[str, list]:
    """rows : iterable de (vendor_n, product_n, ...). Retourne categorie -> lignes."""
    buckets: dict[str, list] = {key: [] for key, _, _ in CATEGORIES}
    for row in rows:
        buckets[classify(row[0], row[1])].append(row)
    return buckets
