"""Configuration centrale. Toutes les valeurs surchargeables par variables d environnement (.env)."""
import os
from pathlib import Path

BASE_DIR = Path(os.environ.get("APP_BASE_DIR", Path(__file__).resolve().parent.parent))


def _load_dotenv():
    path = BASE_DIR / ".env"
    if not path.exists():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip("\"").strip("\x27"))


_load_dotenv()

DB_PATH = Path(os.environ.get("DB_PATH", str(BASE_DIR / "data" / "veille.db")))
RAW_DIR = Path(os.environ.get("RAW_DIR", str(BASE_DIR / "data" / "raw")))
PORT = int(os.environ.get("PORT", "8080"))
HOST = os.environ.get("HOST", "0.0.0.0")
TEAMS_WEBHOOK_URL = os.environ.get("TEAMS_WEBHOOK_URL", "").strip()
SLACK_WEBHOOK_URL = os.environ.get("SLACK_WEBHOOK_URL", "").strip()
DISCORD_WEBHOOK_URL = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
NVD_API_KEY = os.environ.get("NVD_API_KEY", "").strip()
WATCH_TECHNOS = os.environ.get("WATCH_TECHNOS", "")
DRY_RUN = os.environ.get("DRY_RUN", "0") in ("1", "true", "True")
LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

NVD_FEED_URL = os.environ.get("NVD_FEED_URL", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz")
KEV_URL = os.environ.get("KEV_URL", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EPSS_BULK_URL = os.environ.get("EPSS_BULK_URL", "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz")
EPSS_API_URL = os.environ.get("EPSS_API_URL", "https://api.first.org/data/v1/epss")
CVE_API_URL = os.environ.get("CVE_API_URL", "https://cveawg.mitre.org/api/cve/{cve}")
OSV_API_URL = os.environ.get("OSV_API_URL", "https://api.osv.dev/v1/query")
NVD_RECENT_URL = os.environ.get(
    "NVD_RECENT_URL", "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-recent.json.gz")
GH_ADVISORIES_URL = os.environ.get(
    "GH_ADVISORIES_URL", "https://api.github.com/advisories")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
# 1 = le cron telecharge le feed NVD recent a chaque cycle (recommande).
REFRESH_SOURCES = os.environ.get("REFRESH_SOURCES", "1") in ("1", "true", "True")

# Scoring
EPSS_P0 = float(os.environ.get("EPSS_P0", "0.9"))
EPSS_P1 = float(os.environ.get("EPSS_P1", "0.5"))
CVSS_P0 = float(os.environ.get("CVSS_P0", "10.0"))
CVSS_P1 = float(os.environ.get("CVSS_P1", "9.0"))
CVE_MATURE_HOURS = float(os.environ.get("CVE_MATURE_HOURS", "24"))

# Nouveaute : horizon en heures dans lequel une CVE publiee (ou entree au KEV)
# est consideree comme nouvelle et donc alertable. 0 ou negatif = pas de filtre.
# 720 h = 30 jours : couvre une vague de correctifs mensuelle (ex. PHP de
# novembre 2026) sans remonter les failles de 2012 ou 2019.
NEW_WINDOW_HOURS = float(os.environ.get("NEW_WINDOW_HOURS", "720"))
ONLY_NEW_ALERTS = os.environ.get("ONLY_NEW_ALERTS", "1") in ("1", "true", "True")

# Collecte
SCHEDULE_HOURS = os.environ.get("SCHEDULE_HOURS", "8-20")
SCHEDULE_DAYS = os.environ.get("SCHEDULE_DAYS", "mon-fri")
SCHEDULE_TZ = os.environ.get("SCHEDULE_TZ", "Europe/Paris")
# Frequence par defaut si rien n'est configure en base depuis l'UI.
SCHEDULE_KEY = os.environ.get("SCHEDULE_KEY", "1h")
# La collecte tourne en continu. La plage ci-dessus ne retient que les messages P1 ;
# une P0 part tout de suite, sauf si ce reglage vaut 0.
PUSH_P0_ANYTIME = os.environ.get("PUSH_P0_ANYTIME", "1") in ("1", "true", "True")
NVD_SLEEP_WITHOUT_KEY = float(os.environ.get("NVD_SLEEP_WITHOUT_KEY", "6.5"))

USER_AGENT = "gardiave/0.1 (+https://github.com/zeekFPS/gardiave)"

# Notification (gateway). Vide (ou `dryrun`) : tous les canaux configures sont actifs.
# Une liste (`teams,mail`) restreint les canaux venus du .env ; un canal lie dans
# l'interface est toujours actif. Pour ne rien envoyer du tout : DRY_RUN=1.
NOTIFY_CHANNELS = os.environ.get("NOTIFY_CHANNELS", "")
# Canaux lies depuis l'interface, remplis par channels.apply_to_config.
UI_CHANNELS: set[str] = set()
PUBLIC_BASE_URL = os.environ.get("PUBLIC_BASE_URL", "http://127.0.0.1:8080")

# SMTP (mail desactive tant que SMTP_HOST et MAIL_TO sont vides)
SMTP_HOST = os.environ.get("SMTP_HOST", "").strip()
SMTP_PORT = int(os.environ.get("SMTP_PORT", "587"))
SMTP_USER = os.environ.get("SMTP_USER", "").strip()
SMTP_PASSWORD = os.environ.get("SMTP_PASSWORD", "")
SMTP_STARTTLS = os.environ.get("SMTP_STARTTLS", "1") in ("1", "true", "True")
MAIL_FROM = os.environ.get("MAIL_FROM", "gardiave@localhost")
MAIL_TO = os.environ.get("MAIL_TO", "").strip()

# Mot de passe du compte `admin`.
# Vide = ecriture desactivee (refus 503) : jamais de page ouverte en ecriture.
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "").strip()
# Cle de chiffrement des webhooks et du mot de passe SMTP. Vide = derivee de
# ADMIN_PASSWORD, qu'on ne peut alors plus changer sans relier les canaux.
SECRET_KEY = os.environ.get("SECRET_KEY", "").strip()
# 1 = consultation sans connexion (usage local). A mettre a 0 des que l'outil est
# partage : l'inventaire et les alertes ouvertes disent ou frapper.
PUBLIC_READ = os.environ.get("PUBLIC_READ", "1") in ("1", "true", "True")
# Connexion Microsoft Entra ID, active quand les trois premieres valeurs sont la.
ENTRA_TENANT_ID = os.environ.get("ENTRA_TENANT_ID", "").strip()
ENTRA_CLIENT_ID = os.environ.get("ENTRA_CLIENT_ID", "").strip()
ENTRA_CLIENT_SECRET = os.environ.get("ENTRA_CLIENT_SECRET", "").strip()
ENTRA_AUTHORITY = os.environ.get("ENTRA_AUTHORITY", "").strip() or "https://login.microsoftonline.com"
# Connexion Google. GOOGLE_DOMAIN la reserve a une organisation Google Workspace.
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
GOOGLE_DOMAIN = os.environ.get("GOOGLE_DOMAIN", "").strip().lower()
SESSION_HOURS = float(os.environ.get("SESSION_HOURS", "12"))
