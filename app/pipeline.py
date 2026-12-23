"""Selection des CVE qui touchent une techno surveillee, scoring, alerte idempotente."""
import json
import re
import sys

from . import config, db, families, ingest, osv, scoring, tracking, util, versions

RANK = {scoring.P0: 0, scoring.P1: 1, scoring.P2: 2}
_GIT_HASH = re.compile(r"^[0-9a-f]{12,40}$")
# API CVE v5 coupee : on renonce vite, sinon 300 CVE x 3 essais bloquent le cycle.
MAX_ENRICH_FAILURES = 3


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def resolve_technos(con, names):
    """Traduit des noms libres (teamviewer, php, apache:http_server) en entrees de veille.

    Regles :
      - "vendor" seul          -> tout le vendor (product_n = "*"), c est l option A.
      - "vendor:product"       -> couple exact.
      - nom de produit unique  -> ce couple.
      - "family:php"           -> la famille, telle que cochee dans l'interface.
    Un paquet (`npm:lodash@4.17.15`) est l'affaire d'OSV, il est ignore ici.
    """
    resolved = []
    for raw in names:
        raw = (raw or "").strip()
        if not raw:
            continue
        if raw.startswith("family:"):
            key = raw[len("family:"):]
            resolved.append({"label": families.family_label(key), "family": key, "entry": raw})
            continue
        if osv.parse_package(raw):
            continue
        if ":" in raw:
            vendor, _, product = raw.partition(":")
            resolved.append({"label": raw, "vendor_n": util.normalize(vendor),
                             "product_n": util.normalize(product)})
            continue
        key = util.normalize(raw)
        vendors = con.execute("SELECT COUNT(*) FROM technos WHERE vendor_n=?", (key,)).fetchone()[0]
        if vendors:
            resolved.append({"label": raw, "vendor_n": key, "product_n": "*"})
            continue
        products = con.execute("SELECT vendor_n, product_n FROM technos WHERE product_n=?", (key,)).fetchall()
        if len(products) == 1:
            resolved.append({"label": raw, "vendor_n": products[0]["vendor_n"],
                             "product_n": products[0]["product_n"]})
            continue
        resolved.append({"label": raw, "vendor_n": None, "product_n": key, "unresolved": True})
    declared = {row["techno"]: row["version"] for row in
                con.execute("SELECT techno, version FROM inventory WHERE version IS NOT NULL")}
    for techno in resolved:
        techno["version"] = declared.get(techno.get("entry") or techno["label"])
    return resolved


def _compact(value):
    """Cle de rapprochement : minuscules, alnum, sans separateur.

    `frankenphp`, `franken_php` et `FrankenPHP` donnent la meme cle. Le CPE
    ecrit `vendor=php, product=frankenphp`, la CVE v5 `vendor=FrankenPHP` :
    sans ca, FrankenPHP remonte sous la techno `php` par la clause product_n.
    """
    return "".join(ch for ch in str(value or "").lower() if ch.isalnum())


def _brands(key):
    """Substituts connus : une marque peut etre rangee sous le nom de la techno.

    `vendor=php, product=frankenphp` : FrankenPHP est un runtime ecrit en Go,
    pas le langage PHP. On ne veut pas qu'une CVE FrankenPHP sorte sous `php`.
    """
    return _BRANDS.get(key, {})


_BRANDS = {
    # techno -> {cle produit collee: libelle}. Verifie sur le feed NVD 2026.
    "php": {
        "frankenphp": "FrankenPHP",
        "phpmyadmin": "phpMyAdmin",
        "phpbb": "phpBB",
        "phpmyfaq": "phpMyFAQ",
        "phpgurukul": "PHPGurukul",
        "phpoffice": "PHPOffice",
        "phpipam": "PHPIPAM",
        "phpseclib": "phpseclib",
    },
}


def _is_false_positive(row, techno):
    """Vrai si le couple est en realite une autre marque.

    Cas vise : CPE `vendor=php, product=frankenphp` rattache a la techno `php`.
    Si la cle compressee du produit (ou du vendor) n a pas la techno en prefixe,
    c est un autre produit qui partage un mot.
    """
    key = _compact(techno.get("vendor_n") or techno.get("product_n"))
    if not key:
        return False
    vendor_n = row["vendor_n"]
    product_n = row["product_n"]
    if _compact(vendor_n) == key:
        # Le CPE range souvent une marque sous le vendor du langage
        # (`vendor=php, product=frankenphp`) : la techno `php` ne doit pas
        # heriter de ces marques. `full_client`, `quick_support`... sont de
        # vrais produits de la techno, on ne filtre que la liste connue.
        return _compact(product_n) in _brands(key)
    # Autre vendor : `wordpress` sur `php` reste legitime, on ne filtre rien.
    return False


class Matcher:
    """Dit quelles technos surveillees un couple (vendor, produit) concerne.

    Tout passe par des dictionnaires : le cout ne depend plus de la taille de
    l'inventaire. L'ancienne requete empilait un `OR` par techno et SQLite la
    refusait au-dela de 996 entrees.

    Une techno "php" couvre `php` et `php_group` (prefixe de token), mais pas
    `phpmyadmin`.
    """

    def __init__(self, technos):
        self.families: dict[str, list] = {}
        self.names: dict[str, list] = {}
        self.pairs: dict[tuple, list] = {}
        for techno in technos:
            vendor, product = techno.get("vendor_n"), techno.get("product_n")
            if techno.get("family"):
                self.families.setdefault(techno["family"], []).append(techno)
            elif vendor and product != "*":
                self.pairs.setdefault((vendor, product), []).append(techno)
            else:
                self.names.setdefault(vendor or product, []).append(techno)

    @staticmethod
    def _prefixes(name):
        parts = name.split("_")
        return ["_".join(parts[:n]) for n in range(1, len(parts) + 1)]

    def match(self, vendor_n, product_n) -> list:
        found = []
        if self.families:
            found += self.families.get(families.family_key(vendor_n, product_n), [])
        row = {"vendor_n": vendor_n, "product_n": product_n}
        if self.names:
            for name in dict.fromkeys(self._prefixes(vendor_n) + self._prefixes(product_n)):
                found += [t for t in self.names.get(name, []) if not _is_false_positive(row, t)]
        if self.pairs:
            for name in self._prefixes(product_n):
                found += [t for t in self.pairs.get((vendor_n, name), []) if not _is_false_positive(row, t)]
        return found


def candidate_ids(con, technos):
    """Ids de CVE dont au moins un produit correspond a une techno surveillee."""
    if not technos:
        return []
    matcher = Matcher(technos)
    pairs = [(row[0], row[1]) for row in con.execute("SELECT DISTINCT vendor_n, product_n FROM cve_products")
             if matcher.match(row[0], row[1])]
    con.execute("CREATE TEMP TABLE IF NOT EXISTS watched_pairs (vendor_n TEXT, product_n TEXT)")
    con.execute("DELETE FROM watched_pairs")
    con.executemany("INSERT INTO watched_pairs VALUES (?,?)", pairs)
    rows = con.execute("SELECT DISTINCT p.cve_id FROM watched_pairs w JOIN cve_products p "
                       "ON p.vendor_n = w.vendor_n AND p.product_n = w.product_n").fetchall()
    con.commit()
    # Les plus recentes d'abord : l'enrichissement est plafonne par cycle, il doit
    # servir aux CVE du mois avant celles de 2012.
    return sorted((row[0] for row in rows), key=_cve_order, reverse=True)


def _cve_order(cve_id):
    parts = cve_id.split("-")
    if len(parts) == 3 and parts[1].isdigit() and parts[2].isdigit():
        return (int(parts[1]), int(parts[2]), cve_id)
    return (0, 0, cve_id)


def _row_to_dict(row):
    return {key: row[key] for key in row.keys()}


def evaluate(con, technos, until=None, since=None, enrich=True, max_enrich=300, now=None, limits=None):
    """Score toutes les CVE candidates. Retourne la liste triee (P0 d abord)."""
    now = now or util.now_utc()
    until = until or now
    matcher = Matcher(technos)
    ids = candidate_ids(con, technos)
    alerts = []
    enriched = 0
    failed = []
    streak = 0  # echecs d'affilee : une fiche absente (404) n'est pas une panne
    for cve_id in ids:
        row = con.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        if row is None:
            continue
        published = util.parse_dt(row["published"])
        if since and published and published < since:
            continue
        if until and published and published > until:
            continue
        if enrich and not row["enriched"] and enriched < max_enrich and streak < MAX_ENRICH_FAILURES:
            try:
                ingest.enrich_cve5(con, cve_id)
                enriched += 1
                streak = 0
                util.cve5_sleep()
            except Exception as exc:  # noqa: BLE001
                if "HTTP 404" not in str(exc):
                    streak += 1
                    failed.append((cve_id, repr(exc)))
            row = con.execute("SELECT * FROM cves WHERE id=?", (cve_id,)).fetchone()
        cve = _row_to_dict(row)
        priority, reasons = scoring.score(cve, now=now, limits=limits)
        cve["priority"] = priority
        cve["reasons"] = reasons
        cve["value"] = scoring.score_value(cve, priority)
        matched = _matching(con, cve_id, matcher)
        # Version declaree et correctement comparee : la faille ne nous concerne
        # pas, ce n'est pas une alerte. Dans le doute, on garde.
        matched = [t for t in matched if versions.verdict(cve.get("affected_json"), t)["state"] != "safe"]
        if not matched:
            continue
        cve["technos"] = list(dict.fromkeys(t["label"] for t in matched))
        alerts.append(cve)
    alerts.sort(key=lambda c: (RANK[c["priority"]], -c["value"], c["id"]))
    if enriched or failed:
        db.set_source(con, "cve5", items=enriched or None, error=failed[0][1][:300] if failed else None)
    if failed:
        _log("enrichissement en echec pour %s CVE (ex: %s)" % (len(failed), failed[0]))
    return alerts


def _matching(con, cve_id, matcher):
    """Technos surveillees que cette CVE touche, sans doublon."""
    found = {}
    for row in con.execute("SELECT DISTINCT vendor_n, product_n FROM cve_products WHERE cve_id=?", (cve_id,)):
        for techno in matcher.match(row[0], row[1]):
            found[techno.get("entry") or techno["label"]] = techno
    return list(found.values())


def _matching_labels(con, cve_id, technos):
    return [t["label"] for t in _matching(con, cve_id, Matcher(technos))]


def is_new(alert, now=None, window_hours=None):
    """Une CVE est-elle *nouvelle* au sens de l'alerte ?

    Le piege : le premier cycle sur `php` remonte CVE-2012-1823 et CVE-2019-11043
    (vraies KEV, historiques). On ne veut pas les pousser. Trois cas comptent :
      - la CVE vient d etre publiee (published >= now - window) ;
      - elle vient d entrer au KEV (kev_date >= now - window) ;
      - son EPSS vient de franchir le seuil P0 (epss_p0_date >= now - window).
    Une CVE sans date de publication (uniquement vue dans le KEV) n est nouvelle
    que si sa date KEV est dans la fenetre.
    """
    from datetime import timedelta
    now = now or util.now_utc()
    window = timedelta(hours=window_hours or config.NEW_WINDOW_HOURS)
    published = util.parse_dt(alert.get("published"))
    if published is not None and published >= now - window:
        return True
    for key in ("kev_date", "epss_p0_date"):
        moment = util.parse_dt(alert.get(key))
        if moment is not None and moment >= now - window:
            return True
    return False


def persist(con, alerts, now=None, only_new=None, window_hours=None):
    """Idempotence : UNIQUE(cve_id) sur alerts, une CVE = une alerte au maximum.

    `only_new` (defaut True) : n insere que les CVE nouvelles au sens de
    `is_new`. Les historiques au-dessus du seuil restent consultables via
    l API et le feed, elles ne deviennent jamais une alerte poussee.

    Une alerte existante qui passe de P1 a P0 est aggravee : c'est toujours la
    meme alerte, mais elle repart vers les canaux. Une priorite ne redescend pas.
    """
    now = now or util.now_utc()
    if only_new is None:
        only_new = config.ONLY_NEW_ALERTS
    created = 0
    skipped = 0
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        reasons = json.dumps(alert["reasons"], ensure_ascii=False)
        technos = json.dumps(alert["technos"], ensure_ascii=False)
        known = con.execute("SELECT priority FROM alerts WHERE cve_id=?", (alert["id"],)).fetchone()
        if known is not None:
            if RANK[alert["priority"]] < RANK[known["priority"]]:
                con.execute("UPDATE alerts SET priority=?, reasons=?, technos=?, escalated_at=?, notified=0 "
                            "WHERE cve_id=?", (alert["priority"], reasons, technos, util.iso(now), alert["id"]))
                tracking.record_escalation(con, alert["id"], known["priority"], alert["priority"],
                                           "; ".join(alert["reasons"]))
            elif alert["priority"] == known["priority"]:
                con.execute("UPDATE alerts SET reasons=?, technos=? WHERE cve_id=?",
                            (reasons, technos, alert["id"]))
            continue
        fresh = is_new(alert, now=now, window_hours=window_hours)
        # Une dependance dont la version exacte est touchee merite d'etre vue meme
        # si l'avis est ancien, mais elle reste dans l'interface, sans message.
        if only_new and not fresh and not alert.get("confirmed"):
            skipped += 1
            continue
        con.execute(
            "INSERT INTO alerts (cve_id, priority, reasons, technos, created_at, notified) VALUES (?,?,?,?,?,?)",
            (alert["id"], alert["priority"], reasons, technos, util.iso(now),
             1 if only_new and not fresh else 0))
        created += 1
    con.commit()
    return created, skipped


def format_alert_line(alert):
    cvss = "%.1f" % alert["cvss"] if alert.get("cvss") is not None else "n/a"
    epss = "%.4f" % alert["epss"] if alert.get("epss") is not None else "n/a"
    return "%s %-4s %s | CVSS %s | EPSS %s | %s | %s" % (
        alert["priority"], alert["id"], (alert.get("title") or "")[:60], cvss, epss,
        ",".join(alert.get("technos") or []), "; ".join(alert["reasons"]))


def group_by_techno(alerts, day=None, technos=None):
    """Regroupe les alertes par (techno, jour) : une vague editeur = un message.

    7 CVE PHP du 19/11 donnent UN groupe « PHP : 7 failles critiques », pas 7
    lignes. La priorite du groupe est la plus haute de ses CVE.

    Les alertes viennent soit du pipeline (`id` = identifiant CVE), soit de l API
    (`cve_id` + `id` = cle primaire SQL) : on normalise sur `cve_id`.

    `technos` (sortie de `resolve_technos`) apporte les versions declarees : le
    correctif affiche devient celui de la branche installee.
    """
    from .notify import AlertGroup

    buckets: dict[tuple, list] = {}
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        # Date de l'evenement : une CVE de 2024 qui entre au KEV aujourd'hui est d'aujourd'hui.
        moments = [m for m in (util.parse_dt(alert.get("published")), util.parse_dt(alert.get("kev_date"))) if m]
        key_date = max(moments).date().isoformat() if moments else (day or "inconnu")
        for techno in (alert.get("technos") or ["?"]):
            buckets.setdefault((techno, key_date), []).append(alert)

    declared = {t["label"]: t for t in technos or [] if t.get("version")}
    groups = []
    for (techno, key_date), items in buckets.items():
        priority = min((a["priority"] for a in items), key=lambda p: RANK.get(p, 9))
        items.sort(key=lambda a: (-(a.get("cvss") or 0), a["id"]))
        groups.append(AlertGroup(techno=techno, priority=priority, window_date=key_date,
                                 cves=[_cve_brief(a, declared.get(techno)) for a in items]))
    # A priorite egale, la vague la plus recente d'abord.
    groups.sort(key=lambda g: g.window_date, reverse=True)
    groups.sort(key=lambda g: RANK.get(g.priority, 9))
    return groups


def _cve_brief(alert, techno=None):
    brief = {"id": alert.get("cve_id") or alert.get("id"), "title": alert.get("title"),
             "cvss": alert.get("cvss"),
             "epss": alert.get("epss"), "reasons": alert.get("reasons") or [],
             "fixed_versions": fixed_versions(alert), "priority": alert.get("priority"),
             "kev": bool(alert.get("kev")), "escalated": bool(alert.get("escalated_at"))}
    if techno:
        verdict = versions.verdict(alert.get("affected_json"), techno)
        brief["version"] = {"installed": techno["version"], **verdict}
        if verdict["fix"]:
            brief["fixed_versions"] = [verdict["fix"]]
    # Suivi, present quand l'alerte vient de l'API.
    for key in ("status", "note", "updated_by", "updated_at", "created_at"):
        if key in alert:
            brief[key] = alert[key]
    return brief


def fixed_versions(alert):
    """Versions de correctif deduites des plages `lessThan` de la CVE v5.

    `{"version": "0", "lessThan": "15.84.7"}` veut dire « corrige en 15.84.7 » :
    c est l action a afficher, pas la version affectee.

    Un record contient plusieurs plages (TeamViewer 15.84.7 pour toutes les
    plateformes, plus des versions ponctuelles 15.84.3xx pour des builds
    specifiques). On garde la version citee par le plus de produits : c est le
    correctif general que l utilisateur doit installer.
    """
    raw = alert.get("affected_json")
    if not raw:
        return list(alert.get("fixed_versions") or [])
    try:
        affected = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return list(alert.get("fixed_versions") or [])
    counts: dict[str, int] = {}
    order: list[str] = []
    for entry in affected or []:
        for version in (entry.get("versions") or []):
            if version.get("status") not in (None, "affected"):
                continue  # `unaffected < 4.5` ou `unknown < 8.5.0` : une borne, pas un correctif
            fixed = str(version.get("lessThan") or "")
            # `*` veut dire « pas de correctif », et un hash git n'aide personne a patcher.
            if fixed in ("", "*") or _GIT_HASH.match(fixed):
                continue
            counts[fixed] = counts.get(fixed, 0) + 1
            if fixed not in order:
                order.append(fixed)
    if not counts:
        return list(alert.get("fixed_versions") or [])

    def key(v):
        return (counts[v], [int(p) if p.isdigit() else 0 for p in v.replace("-", ".").split(".")])

    return sorted(counts, key=key, reverse=True)[:3]


def fresh_alerts(con, alerts, now=None, window_hours=None):
    """Alertes encore a pousser : ni historique, ni deja envoyee, ni deja traitee."""
    out = []
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        row = con.execute(
            "SELECT a.notified, a.priority, a.escalated_at, s.status FROM alerts a "
            "LEFT JOIN alert_states s ON s.cve_id = a.cve_id WHERE a.cve_id=?", (alert["id"],)).fetchone()
        if row is not None:
            if row["notified"] or row["status"] in tracking.CLOSED:
                continue
            alert = {**alert, "priority": row["priority"], "escalated_at": row["escalated_at"]}
        if not (row is not None and row["escalated_at"]) and \
                not is_new(alert, now=now, window_hours=window_hours):
            continue
        out.append(alert)
    return out


def mark_notified(con, alerts, now=None):
    ids = [a["id"] for a in alerts]
    if not ids:
        return 0
    con.executemany("UPDATE alerts SET notified=1 WHERE cve_id=?", [(i,) for i in ids])
    con.commit()
    return len(ids)


def push(con, fresh, technos=None, gateway=None, p1_allowed=True, p0_allowed=True):
    """Envoie les alertes a chaque canal, et ne considere livre que ce qui l'est.

    Chaque canal a sa propre file : celui qui echoue sera relance au cycle
    suivant, sans doublon pour les autres. Le canal `dryrun` ne livre rien, il ne
    marque donc jamais une alerte comme envoyee.
    """
    from .notify import Gateway, build_gateway

    gateway = gateway or build_gateway()
    due = [a for a in fresh if (p0_allowed if a["priority"] == scoring.P0 else p1_allowed)]
    receipts = []
    real = [n for n in gateway.notifiers if n.name != "dryrun"]
    for notifier in gateway.notifiers:
        todo = [a for a in due if not _delivered(con, a, notifier.name)]
        if not todo:
            continue
        receipt = Gateway([notifier]).send(group_by_techno(todo, technos=technos))[0]
        receipts.append(receipt)
        if notifier not in real:
            continue
        done = [a for a in todo if receipt.ok or a["id"] in receipt.delivered]
        con.executemany("INSERT OR IGNORE INTO deliveries (cve_id, priority, channel, sent_at) VALUES (?,?,?,?)",
                        [(a["id"], a["priority"], notifier.name, util.iso(util.now_utc())) for a in done])
        con.commit()
    if real:
        mark_notified(con, [a for a in due if all(_delivered(con, a, n.name) for n in real)])
    return receipts, len(fresh) - len(due), group_by_techno(due, technos=technos)


def _delivered(con, alert, channel):
    return con.execute("SELECT 1 FROM deliveries WHERE cve_id=? AND priority=? AND channel=?",
                       (alert["id"], alert["priority"], channel)).fetchone() is not None


def run_cycle(con, watch, dry_run=False, now=None, refresh_sources=False):
    """Un cycle complet : rafraichissement des flux, evaluation, push.

    `refresh_sources` telecharge les sources dues (NVD recent, KEV, EPSS, avis
    editeurs) avant d'evaluer : sans ca, un cron horaire relit une base figee a
    l'installation. Tout cycle laisse une ligne dans `runs`, echec compris.
    """
    started = util.iso(now or util.now_utc())
    try:
        alerts, stats = _cycle(con, watch, dry_run, now or util.now_utc(), refresh_sources)
    except Exception as exc:
        con.rollback()
        _save_run(con, started, {"error": repr(exc)[:300], "dry_run": dry_run})
        raise
    _save_run(con, started, stats)
    return alerts, stats


def _save_run(con, started, stats):
    con.execute("INSERT INTO runs (started_at, finished_at, stats) VALUES (?,?,?)",
                (started, util.iso(util.now_utc()), json.dumps(stats, ensure_ascii=False)))
    con.commit()


def _cycle(con, watch, dry_run, now, refresh_sources):
    from . import incremental, scheduler

    sources = incremental.refresh_sources(con) if refresh_sources else {}
    technos = resolve_technos(con, watch)
    alerts = evaluate(con, technos, now=now, enrich=True)
    # Les libs (npm:lodash@4.17.15) ne sont pas dans le CPE NVD : OSV les couvre.
    packages = [label for label in watch if osv.parse_package(label)]
    if packages and (not refresh_sources or _osv_due(con)):
        found = osv_alerts(packages, now=now, con=con)
        if not dry_run:
            _store_osv(con, found)
        alerts = _merge(alerts + found)
        failed = "%d paquet(s) sans reponse : %s" % (len(osv.FAILED), ", ".join(osv.FAILED[:3])) \
            if osv.FAILED else None
        db.set_source(con, "osv", items=len(packages), error=failed)
        if failed:
            sources["osv"] = {"ok": False, "error": failed}
    created, skipped = (0, 0) if dry_run else persist(con, alerts, now=now)
    groups, receipts, held = [], [], 0
    if not dry_run:
        open_hours = scheduler.business_hours_now()
        receipts, held, groups = push(con, fresh_alerts(con, alerts, now=now), technos=technos,
                                      p1_allowed=open_hours,
                                      p0_allowed=open_hours or config.PUSH_P0_ANYTIME)
    return alerts, {
        "technos": [t["label"] for t in technos] + packages,
        "candidates": len(alerts),
        "P0": sum(1 for a in alerts if a["priority"] == "P0"),
        "P1": sum(1 for a in alerts if a["priority"] == "P1"),
        "P2": sum(1 for a in alerts if a["priority"] == "P2"),
        "created": created, "historical_skipped": skipped,
        "refreshed": (sources.get("nvd") or {}).get("items") or 0,
        "source_errors": {k: v["error"] for k, v in sources.items() if not v["ok"]},
        "groups": len(groups), "held": held, "pushed": sum(1 for r in receipts if r.ok),
        "receipts": [r.to_dict() for r in receipts], "dry_run": dry_run}


def _merge(alerts):
    """Une CVE vue par deux chemins (CPE et OSV, ou deux paquets) reste une alerte."""
    merged: dict[str, dict] = {}
    for alert in alerts:
        known = merged.get(alert["id"])
        if known is None:
            merged[alert["id"]] = alert
            continue
        best = min(known, alert, key=lambda a: RANK[a["priority"]])
        merged[alert["id"]] = {**known, "priority": best["priority"], "reasons": best["reasons"],
                               "technos": list(dict.fromkeys(known["technos"] + alert["technos"])),
                               "confirmed": known.get("confirmed") or alert.get("confirmed")}
    return list(merged.values())


def _osv_due(con):
    row = con.execute("SELECT last_ok, error FROM sources WHERE name='osv'").fetchone()
    age = util.age_hours(row["last_ok"]) if row else None
    return age is None or bool(row["error"]) or age >= 1


def _store_osv(con, alerts):
    """Fiche CVE des avis OSV : sans elle, l'alerte n'a ni titre, ni score, ni page."""
    for alert in alerts:
        if alert["priority"] == scoring.P2:
            continue
        known = con.execute("SELECT 1 FROM cves WHERE id=?", (alert["id"],)).fetchone()
        if known is None:
            db.upsert_cve(con, alert)
        else:
            con.execute("UPDATE cves SET title=COALESCE(title, ?), cvss=COALESCE(cvss, ?), "
                        "affected_json=COALESCE(affected_json, ?) WHERE id=?",
                        (alert["title"], alert["cvss"], alert["affected_json"], alert["id"]))
    con.commit()


def osv_alerts(watch, now=None, con=None):
    """Alertes issues d'OSV pour les libs declarees `ecosystem:nom@version`.

    Avec `con`, le KEV et l'EPSS deja en base completent l'avis OSV.
    """
    now = now or util.now_utc()
    osv.FAILED.clear()
    out = []
    for label in watch:
        parsed = osv.parse_package(label)
        if parsed is None:
            continue
        ecosystem, name, version = parsed
        for vuln in osv.query(ecosystem, name, version):
            cvss = vuln.get("cvss")
            local = con.execute("SELECT kev, kev_date, epss, epss_date, epss_p0_date FROM cves WHERE id=?",
                                (vuln["id"],)).fetchone() if con is not None else None
            local = dict(local) if local else {}
            cve = {
                "id": vuln["id"], "title": vuln.get("title"), "description": vuln.get("title"),
                "published": vuln.get("published"), "last_modified": vuln.get("published"),
                "cvss": cvss, "cvss_version": "osv", "severity": vuln.get("severity"),
                "epss": local.get("epss"), "epss_date": local.get("epss_date"),
                "epss_p0_date": local.get("epss_p0_date"),
                "kev": local.get("kev") or 0, "kev_date": local.get("kev_date"),
                "kev_ransomware": None, "vendor_cna": 0, "has_versions": 1 if vuln.get("fixed_versions") else 0,
                "affected_json": json.dumps([{"vendor": ecosystem, "product": name,
                                              "versions": [{"status": "affected",
                                                            "lessThan": v}
                                                           for v in (vuln.get("fixed_versions") or [])]}]),
                "enriched": 1,
            }
            priority, reasons = scoring.score(cve, now=now)
            # Une dependance qu on execute, avec un avis HIGH ou CRITICAL, merite
            # au moins le recap : le bareme CVSS general (P1 >= 9.0) la laisserait
            # en P2, donc invisible. On plancher a P1 pour les avis graves.
            if priority == scoring.P2 and (vuln.get("severity") or "").upper() in ("HIGH", "CRITICAL"):
                priority = scoring.P1
                reasons = reasons + ["avis OSV %s sur une dependance" % vuln.get("severity")]
            out.append({**cve, "priority": priority, "reasons": reasons,
                        "value": scoring.score_value(cve, priority),
                        "technos": [label], "confirmed": version is not None})
    return out
