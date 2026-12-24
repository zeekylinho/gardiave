"""Moteur de scoring anti-bruit : P0 (alerte immediate), P1 (recap), P2 (silencieux).

Regles (dans cet ordre, la premiere qui matche fixe la priorite) :
  P0 : dans le KEV
  P0 : EPSS >= 0.9
  P0 : CVSS 10 sur une CVE mure (>= 24 h et versions affectees documentees)
  P0 : advisory editeur critique (CNA editeur, CVSS >= 9.5, versions documentees)
  P1 : CVSS >= 9
  P1 : EPSS >= 0.5
  P2 : tout le reste (stocke, jamais pousse)
"""
from . import config, util

P0 = "P0"
P1 = "P1"
P2 = "P2"


def is_mature(cve, now=None):
    """CVE mure : publiee depuis >= CVE_MATURE_HOURS et avec des versions affectees documentees."""
    if not cve.get("has_versions"):
        return False
    age = util.age_hours(cve.get("published"), now=now)
    if age is None:
        return False
    return age >= config.CVE_MATURE_HOURS


def _get(cve, key, default=None):
    try:
        value = cve[key]
    except (KeyError, IndexError):
        return default
    return default if value is None else value


def score(cve, now=None, limits=None):
    """cve : dict ou sqlite3.Row avec kev, epss, cvss, published, has_versions, vendor_cna.

    `limits` remplace les seuils de la configuration (`EPSS_P0`...) le temps d'un
    calcul : c'est ce qui permet l'apercu avant d'enregistrer un reglage.
    """
    limits = limits or {}
    epss_p0, epss_p1 = limits.get("EPSS_P0", config.EPSS_P0), limits.get("EPSS_P1", config.EPSS_P1)
    cvss_p0, cvss_p1 = limits.get("CVSS_P0", config.CVSS_P0), limits.get("CVSS_P1", config.CVSS_P1)

    def get(key, default=None):
        try:
            value = cve[key]
        except (KeyError, IndexError):
            return default
        return default if value is None else value

    kev = bool(get("kev", 0))
    epss = get("epss")
    cvss = get("cvss")
    vendor_cna = bool(get("vendor_cna", 0))
    reasons = []

    if kev:
        reasons.append("KEV (exploitation active connue)")
    if epss is not None and float(epss) >= epss_p0:
        reasons.append("EPSS %.3f >= %.2f" % (float(epss), epss_p0))
    if cvss is not None and float(cvss) >= cvss_p0 and is_mature(cve, now):
        reasons.append("CVSS %.1f et CVE mûre (>= %dh, versions documentées)"
                       % (float(cvss), int(config.CVE_MATURE_HOURS)))
    if vendor_cna and cvss is not None and float(cvss) >= 9.5 and bool(get("has_versions", 0)):
        reasons.append("avis critique de l'éditeur lui-même (CVSS %.1f)" % float(cvss))

    if reasons:
        return P0, reasons

    if cvss is not None and float(cvss) >= cvss_p1:
        reasons.append("CVSS %.1f >= %.1f" % (float(cvss), cvss_p1))
    if epss is not None and float(epss) >= epss_p1:
        reasons.append("EPSS %.3f >= %.2f" % (float(epss), epss_p1))
    if reasons:
        return P1, reasons

    return P2, ["sous les seuils"]



def score_value(cve, priority):
    """Valeur numerique de tri (CVSS x10 + EPSS), purement indicative."""
    cvss = _get(cve, "cvss")
    epss = _get(cve, "epss")
    base = float(cvss) if cvss is not None else 0.0
    eps = float(epss) if epss is not None else 0.0
    bonus = 1.0 if priority == P0 else 0.0
    return round(base * 10 + eps + bonus, 3)


def severity(cvss: float | None) -> str:
    """Paliers officiels du CVSS. Le meme decoupage que `severity()` dans l'interface."""
    if cvss is None:
        return "none"
    return "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
