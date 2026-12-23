"""Point d entree serveur : API + planificateur APScheduler dans le meme process."""
import logging
import threading
from contextlib import asynccontextmanager

import uvicorn

from . import channels, config, db, prewarm, scheduler, settings
from .api import app


@asynccontextmanager
async def lifespan(_app):
    con = db.connect()
    db.init_db(con)
    # Les webhooks configures depuis l'UI vivent en base : on les injecte dans
    # la config du process avant que le gateway ne les lise.
    channels.apply_to_config(con)
    settings.apply(con)
    con.close()
    # Le catalogue ne change qu'a l'ingestion : on calcule les familles une
    # fois au demarrage plutot qu'a la premiere requete de l'utilisateur.
    threading.Thread(target=prewarm.prewarm, daemon=True).start()
    sched = scheduler.build_scheduler()
    sched.start()
    try:
        yield
    finally:
        sched.shutdown(wait=False)


app.router.lifespan_context = lifespan


def run():
    logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    uvicorn.run(app, host=config.HOST, port=config.PORT, log_level=config.LOG_LEVEL.lower())
