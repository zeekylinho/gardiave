"""Cron interne : frequence configurable en base, collecte jour et nuit.

Seuls les messages P1 attendent la plage de bureau : une faille exploitee publiee
un vendredi soir ne doit pas dormir jusqu'au lundi.

La frequence vient de la table `settings` (modifiable depuis l'UI) et non plus
d'une variable d'environnement seules, donc changer le rythme ne demande pas de
redemarrer le conteneur : `reschedule()` reprend le job a la volee.

La liste surveillee vient de la table `inventory`, avec `WATCH_TECHNOS` en
repli pour un deploiement sans UI.
"""
import logging
import threading
from datetime import datetime
from zoneinfo import ZoneInfo

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from . import channels, config, db, pipeline

log = logging.getLogger("gardiave.scheduler")

_SCHEDULER: BackgroundScheduler | None = None

# Un seul cycle a la fois, d'ou qu'il vienne : deux cycles concurrents enverraient
# les memes alertes en double.
CYCLE_LOCK = threading.Lock()


def watch_list(con=None):
    """Inventaire en base d'abord, WATCH_TECHNOS en repli."""
    own = con is None
    con = con or db.connect()
    try:
        rows = con.execute("SELECT techno FROM inventory ORDER BY techno").fetchall()
        stored = [row["techno"] for row in rows]
    except Exception:  # noqa: BLE001 - base pas encore initialisee
        stored = []
    finally:
        if own:
            con.close()
    if stored:
        return stored
    return [item.strip() for item in config.WATCH_TECHNOS.split(",") if item.strip()]


DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def parse_days(value: str) -> set[int]:
    """`mon-fri` ou `mon,wed,sat` -> numeros de jour. Leve ValueError si illisible."""
    out: set[int] = set()
    for part in value.lower().split(","):
        start, _, end = part.strip().partition("-")
        first = DAYS.index(start)
        last = DAYS.index(end) if end else first
        out |= {(first + n) % 7 for n in range((last - first) % 7 + 1)}
    return out


def parse_hours(value: str) -> tuple[int, int]:
    """`8-20` -> (8, 20). Leve ValueError si illisible."""
    start, _, end = value.partition("-")
    first, last = int(start), int(end)
    if not 0 <= first < last <= 24:
        raise ValueError("plage horaire invalide : %s" % value)
    return first, last


def business_hours_now() -> bool:
    """Vrai dans la plage SCHEDULE_DAYS / SCHEDULE_HOURS, a l'heure de SCHEDULE_TZ."""
    now = datetime.now(ZoneInfo(config.SCHEDULE_TZ))
    start, end = parse_hours(config.SCHEDULE_HOURS)
    return now.weekday() in parse_days(config.SCHEDULE_DAYS) and start <= now.hour < end


def run_now() -> bool:
    """Lance un cycle. False si un autre tourne deja (cron ou bouton)."""
    if not CYCLE_LOCK.acquire(blocking=False):
        return False
    try:
        _cycle()
    finally:
        CYCLE_LOCK.release()
    return True


def start_now() -> bool:
    """Comme `run_now`, en tache de fond. Le verrou est pris avant de repondre."""
    if not CYCLE_LOCK.acquire(blocking=False):
        return False

    def work():
        try:
            _cycle()
        finally:
            CYCLE_LOCK.release()

    threading.Thread(target=work, daemon=True).start()
    return True


def _job():
    if not run_now():
        log.info("cycle deja en cours, passage saute")


def _cycle():
    con = db.connect()
    try:
        technos = watch_list(con)
        if not technos:
            log.warning("aucune techno surveillee (inventaire vide et WATCH_TECHNOS vide)")
            return
        # On rafraichit les flux a chaque cycle : sinon le cron relit une base
        # figee depuis l'installation et ne voit aucune CVE nouvelle.
        _, stats = pipeline.run_cycle(con, technos, dry_run=config.DRY_RUN,
                                      refresh_sources=config.REFRESH_SOURCES)
        log.info("cycle termine : %s", stats)
    except Exception:  # noqa: BLE001
        log.exception("cycle en echec")
    finally:
        con.close()


def build_trigger(schedule_key: str):
    """Traduit une cle de frequence (`1m`, `15m`, `2h`, `1d`, `1w`) en trigger.

    Une fois par jour ou par semaine : a l'ouverture de la plage de bureau.
    """
    minutes = channels.SCHEDULE_MINUTES.get(schedule_key, 60)
    tz = ZoneInfo(config.SCHEDULE_TZ)
    if minutes < 60:
        return IntervalTrigger(minutes=minutes, timezone=tz)
    if minutes < 1440:
        return CronTrigger(hour="*/%d" % (minutes // 60), minute="0", timezone=tz)
    opening = parse_hours(config.SCHEDULE_HOURS)[0]
    if minutes < 10080:
        return CronTrigger(hour=opening, minute="0", timezone=tz)
    return CronTrigger(day_of_week="mon", hour=opening, minute="0", timezone=tz)


def build_scheduler(schedule_key: str | None = None) -> BackgroundScheduler:
    global _SCHEDULER
    if schedule_key is None:
        con = db.connect()
        try:
            schedule_key = channels.get_schedule(con)
        finally:
            con.close()
    scheduler = BackgroundScheduler(timezone=ZoneInfo(config.SCHEDULE_TZ))
    scheduler.add_job(_job, build_trigger(schedule_key), id="collecte",
                      replace_existing=True, max_instances=1, coalesce=True)
    _SCHEDULER = scheduler
    return scheduler


def reschedule(schedule_key: str) -> bool:
    """Change la frequence a chaud. False si aucun scheduler ne tourne."""
    if _SCHEDULER is None:
        return False
    _SCHEDULER.reschedule_job("collecte", trigger=build_trigger(schedule_key))
    log.info("frequence du cycle : %s", schedule_key)
    return True
