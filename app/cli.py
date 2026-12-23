"""CLI : setup, init, fetch, ingest, catalog, dry-run, once, serve.

Exemples :
  python -m app.cli fetch --year 2026
  python -m app.cli ingest --all
  python -m app.cli catalog
  python -m app.cli dry-run --technos teamviewer,php --since 2026-11-01
"""
import argparse
import gzip
import json
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

from . import config, db, ingest, pipeline, scoring, util


def _raw(name):
    config.RAW_DIR.mkdir(parents=True, exist_ok=True)
    return config.RAW_DIR / name


def cmd_init(_args):
    con = db.connect()
    db.init_db(con)
    print("base initialisee : %s" % config.DB_PATH)
    con.close()


def cmd_fetch(args):
    target = _raw("kev.json")
    payload = util.http_get(config.KEV_URL, timeout=120).content
    target.write_bytes(payload)
    print("KEV : %s (%s octets)" % (target, len(payload)))

    year = args.year
    nvd_gz = _raw("nvdcve-2.0-%s.json.gz" % year)
    url = config.NVD_FEED_URL.format(year=year)
    body = util.http_get(url, timeout=900).content
    nvd_gz.write_bytes(body)
    print("NVD %s : %s (%s octets)" % (year, nvd_gz, len(body)))

    epss_gz = _raw("epss_scores-current.csv.gz")
    try:
        body = util.http_get(config.EPSS_BULK_URL, timeout=300).content
        epss_gz.write_bytes(body)
        print("EPSS bulk : %s (%s octets)" % (epss_gz, len(body)))
    except Exception as exc:  # noqa: BLE001
        print("EPSS bulk indisponible (%r) : on utilisera l API par CVE" % exc, file=sys.stderr)


def cmd_ingest(args):
    con = db.connect()
    db.init_db(con)
    kev = _raw("kev.json")
    nvd = _raw("nvdcve-2.0-%s.json.gz" % args.year)
    epss = _raw("epss_scores-current.csv.gz")
    if args.kev if args.kev is not None else True:
        if kev.exists():
            db.set_source(con, "kev", items=ingest.ingest_kev(con, kev))
        else:
            print("KEV absent : lance d abord `fetch`", file=sys.stderr)
    if args.nvd if args.nvd is not None else True:
        if nvd.exists():
            db.set_source(con, "nvd", items=ingest.ingest_nvd(con, nvd, year=args.year))
        else:
            print("NVD absent : lance d abord `fetch`", file=sys.stderr)
    if args.epss if args.epss is not None else True:
        if epss.exists():
            db.set_source(con, "epss", items=ingest.ingest_epss_bulk(con, epss))
        else:
            print("EPSS bulk absent : enrichissement via API uniquement", file=sys.stderr)
    con.close()


def cmd_catalog(_args):
    con = db.connect()
    db.init_db(con)
    ingest.build_catalog(con)
    con.close()


def cmd_setup(args):
    """Installation complete : les quatre etapes dans l'ordre."""
    args.kev = args.nvd = args.epss = None
    for step in (cmd_init, cmd_fetch, cmd_ingest, cmd_catalog):
        step(args)


def _print_alerts(alerts, show_p2=False, limit=None):
    shown = [a for a in alerts if show_p2 or a["priority"] != scoring.P2]
    print("%s alerte(s) affichee(s) sur %s CVE evaluees" % (len(shown), len(alerts)))
    print("-" * 100)
    for alert in shown[:limit] if limit else shown:
        print(pipeline.format_alert_line(alert))


def cmd_dry_run(args):
    con = db.connect()
    db.init_db(con)
    names = [n.strip() for n in args.technos.split(",") if n.strip()]
    technos = pipeline.resolve_technos(con, names)
    for techno in technos:
        mode = "vendor" if techno.get("product_n") == "*" else "vendor:product"
        print("techno %-20s -> %s %s:%s" % (techno["label"], mode,
                                            techno.get("vendor_n"), techno.get("product_n")),
              file=sys.stderr)
    since = util.parse_dt(args.since) if args.since else None
    alerts = pipeline.evaluate(con, technos, since=since, enrich=not args.no_enrich,
                              max_enrich=args.max_enrich, now=util.now_utc())
    _print_alerts(alerts, show_p2=args.show_p2, limit=args.limit)
    if args.persist:
        created, skipped = pipeline.persist(con, alerts, only_new=not args.backfill)
        print("persistees : %s (ignorees comme historiques : %s)" % (created, skipped))
    counts = {p: sum(1 for a in alerts if a["priority"] == p) for p in ("P0", "P1", "P2")}
    print("recap : %s" % json.dumps(counts))
    con.close()


def cmd_once(args):
    con = db.connect()
    db.init_db(con)
    watch = [n.strip() for n in args.technos.split(",") if n.strip()]
    alerts, stats = pipeline.run_cycle(con, watch, dry_run=args.dry_run)
    _print_alerts(alerts, limit=args.limit)
    print("stats : %s" % json.dumps(stats, ensure_ascii=False))
    con.close()


def cmd_serve(_args):
    from .main import run
    run()


def build_parser():
    parser = argparse.ArgumentParser(prog="gardiave", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="cree la base SQLite").set_defaults(func=cmd_init)

    setup = sub.add_parser("setup", help="installation : init, fetch, ingest et catalog a la suite")
    setup.add_argument("--year", default=str(datetime.now(timezone.utc).year))
    setup.set_defaults(func=cmd_setup)

    fetch = sub.add_parser("fetch", help="telecharge KEV, NVD et EPSS")
    fetch.add_argument("--year", default=str(datetime.now(timezone.utc).year))
    fetch.set_defaults(func=cmd_fetch)

    ing = sub.add_parser("ingest", help="charge les fichiers locaux dans SQLite")
    ing.add_argument("--year", default=str(datetime.now(timezone.utc).year))
    ing.add_argument("--kev", dest="kev", action="store_true", default=None)
    ing.add_argument("--no-kev", dest="kev", action="store_false")
    ing.add_argument("--nvd", dest="nvd", action="store_true", default=None)
    ing.add_argument("--no-nvd", dest="nvd", action="store_false")
    ing.add_argument("--epss", dest="epss", action="store_true", default=None)
    ing.add_argument("--no-epss", dest="epss", action="store_false")
    ing.add_argument("--all", action="store_true", help="les trois sources (defaut)")
    ing.set_defaults(func=cmd_ingest)

    sub.add_parser("catalog", help="reconstruit le catalogue vendor:product").set_defaults(func=cmd_catalog)

    dry = sub.add_parser("dry-run", help="rejoue l historique sans rien pousser")
    dry.add_argument("--technos", required=True, help="liste separee par des virgules, ex: teamviewer,php")
    dry.add_argument("--since", default=None, help="AAAA-MM-JJ")
    dry.add_argument("--limit", type=int, default=50)
    dry.add_argument("--show-p2", action="store_true")
    dry.add_argument("--no-enrich", action="store_true", help="ne pas appeler l API CVE v5")
    dry.add_argument("--max-enrich", type=int, default=300)
    dry.add_argument("--persist", action="store_true", help="ecrit les alertes en base")
    dry.add_argument("--backfill", action="store_true",
                     help="persiste aussi les CVE historiques (par defaut, seules les nouvelles)")
    dry.set_defaults(func=cmd_dry_run)

    once = sub.add_parser("once", help="un cycle complet (collecte deja faite)")
    once.add_argument("--technos", required=True)
    once.add_argument("--dry-run", action="store_true")
    once.add_argument("--limit", type=int, default=50)
    once.set_defaults(func=cmd_once)

    sub.add_parser("serve", help="API + planificateur").set_defaults(func=cmd_serve)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
