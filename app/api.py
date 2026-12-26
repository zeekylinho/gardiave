"""API Gardiave : lecture selon PUBLIC_READ, ecriture reservee aux comptes connectes."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import (admin, advisories, auth, channels, config, db, detect, export,
               incremental, pipeline, scheduler, settings, sso, tracking, users, util,
               versions)

APP_DIR = Path(__file__).resolve().parent
UI_DIST = APP_DIR.parent / "ui" / "dist"

# Ecrans de l'interface : le serveur rend la meme page, le navigateur lit l'URL.
UI_PATHS = ("/alertes", "/perimetre", "/journal", "/admin")


def _looks_like_garbage(vendor_n: str) -> bool:
    """Vrai si le champ vendor contient une phrase au lieu d'un nom d'editeur.

    Le feed NVD a des lignes ou le champ `vendor` contient la description
    entiere de la CVE. Un vrai vendor fait quelques tokens, pas quinze.
    """
    tokens = (vendor_n or "").split("_")
    if len(tokens) > 6:
        return True
    return any(len(t) > 40 for t in tokens)


_FAMILY_CACHE: dict = {"key": None, "payload": None}


def _family_payload(con) -> dict:
    """Calcule (et met en cache) les familles a partir du catalogue en base.

    Le catalogue ne bouge qu'a l'ingestion : la cle est son nombre de lignes et
    son dernier identifiant. Les classifications elles-memes sont memorisees par
    couple, donc une mise a jour ne recalcule que les nouveaux.
    """
    from .categories import categorize
    from .families import family_buckets

    key = tuple(con.execute("SELECT COUNT(*), MAX(id) FROM technos").fetchone())
    if _FAMILY_CACHE["key"] != key:
        # MAX(c.id) : SQLite rend la description de cette ligne, celle de la CVE la plus recente.
        rows = con.execute(
            "SELECT t.vendor_n, t.product_n, c.description, MAX(c.id) FROM technos t "
            "LEFT JOIN cve_products p ON p.vendor_n = t.vendor_n AND p.product_n = t.product_n "
            "LEFT JOIN cves c ON c.id = p.cve_id GROUP BY t.id").fetchall()
        cats = categorize([(r[0], r[1], r[2]) for r in rows])
        clean = [(r[0], r[1]) for r in rows if not _looks_like_garbage(r[0])]
        _FAMILY_CACHE["payload"] = {"buckets": family_buckets(clean, cats), "total": len(rows)}
        _FAMILY_CACHE["key"] = key
    return _FAMILY_CACHE["payload"]


def _watch(con, entry: str, version: str | None = None) -> None:
    """Ajoute une entree a l'inventaire. Un paquet reimporte remplace son ancienne version."""
    from .osv import parse_package

    if parse_package(entry) and "@" in entry:
        stem = entry.rpartition("@")[0]
        for row in con.execute("SELECT techno FROM inventory").fetchall():
            if row["techno"].rpartition("@")[0] == stem:
                con.execute("DELETE FROM inventory WHERE techno=?", (row["techno"],))
        con.execute("DELETE FROM sources WHERE name='osv'")  # a evaluer des le prochain cycle
    con.execute("INSERT INTO inventory (techno, added_at, version) VALUES (?, datetime('now'), ?) "
                "ON CONFLICT(techno) DO UPDATE SET version=COALESCE(excluded.version, version)",
                (entry, version))


def _text(payload: dict, key: str, limit: int = 500) -> str:
    """Champ texte d'un corps JSON libre : absent, nul ou d'un autre type -> chaine vide."""
    value = payload.get(key)
    return value.strip()[:limit] if isinstance(value, str) else ""


def _some(names: list[str], verb: str) -> str:
    """« php, nginx ajoutés » ou « 42 entrées ajoutées » : le journal reste lisible."""
    if len(names) > 3:
        return "%d entrées %ses" % (len(names), verb)
    return "%s %s%s" % (", ".join(names), verb, "s" if len(names) > 1 else "")


class InventoryPayload(BaseModel):
    technos: list[str] = Field(default_factory=list, description="labels `vendor` ou `vendor:product`")


def create_app():
    app = FastAPI(title="gardiave", version="0.3.0",
                  description="Veille de failles par techno, alertes rares et justes.")
    guard = auth.Guard()
    require_admin = guard.require("admin")
    require_member = guard.require("member")

    @app.middleware("http")
    async def private_read(request: Request, call_next):
        """Avec PUBLIC_READ=0, tout est ferme sauf l'interface et la connexion."""
        path = request.url.path
        open_path = path in ("/", "/health", "/login", "/logout", "/me", "/signup") or \
            path.startswith(("/assets/", "/app", "/cve/", "/auth/") + UI_PATHS)
        if not config.PUBLIC_READ and not open_path and guard.identify(request) is None:
            return JSONResponse({"detail": "connexion requise"}, status_code=401)
        return await call_next(request)

    # ---- connexion -------------------------------------------------------
    @app.get("/me")
    def me(request: Request):
        user = guard.identify(request)
        return {"user": user, "public_read": config.PUBLIC_READ, "writable": bool(config.ADMIN_PASSWORD),
                "sso": sso.enabled()}

    @app.post("/login")
    def login(payload: dict, request: Request, response: Response):
        user, token = guard.login(request, _text(payload, "username") or "admin",
                                  payload.get("password") if isinstance(payload.get("password"), str) else "")
        response.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https",
                            max_age=int(config.SESSION_HOURS * 3600))
        return {"user": user}

    @app.post("/signup", status_code=202)
    def signup(payload: dict, request: Request):
        """Demande de compte. Rien ne s'ouvre avant l'accord d'un administrateur."""
        if not config.ADMIN_PASSWORD:
            raise HTTPException(status_code=503, detail="ADMIN_PASSWORD non configuré : création de compte désactivée")
        guard.attempt(request)
        username, name = _text(payload, "username", 60).lower(), _text(payload, "display_name", 80)
        password = payload.get("password")
        if not username or username == "admin":
            raise HTTPException(status_code=400, detail="identifiant vide ou réservé")
        con = db.connect()
        try:
            users.request_account(con, username, password if isinstance(password, str) else "", name)
            admin.record(con, {"name": name or username}, "compte %s demandé" % username)
            return {"pending": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="cet identifiant existe déjà")
        finally:
            con.close()

    def _sso(name: str) -> sso.Provider:
        found = sso.provider(name)
        if found is None:
            raise HTTPException(status_code=404, detail="connexion non configurée")
        return found

    @app.get("/auth/{name}/login", include_in_schema=False)
    def sso_login(name: str, back: str = "/alertes"):
        url, cookie = sso.start(_sso(name), back)
        response = RedirectResponse(url, status_code=303)
        # `lax` : le navigateur revient de chez le fournisseur, un cookie `strict` ne suivrait pas.
        response.set_cookie(sso.COOKIE, cookie, httponly=True, samesite="lax", path="/auth/%s" % name,
                            secure=config.PUBLIC_BASE_URL.startswith("https://"), max_age=sso.COOKIE_SECONDS)
        return response

    @app.get("/auth/{name}/callback", include_in_schema=False)
    def sso_callback(name: str, request: Request, state: str = "", code: str = ""):
        who = _sso(name)
        con = db.connect()
        try:
            identity, back = sso.finish(who, request.cookies.get(sso.COOKIE), state, code)
            user, created = users.from_sso(con, name, identity)
            if created:
                admin.record(con, user, "compte %s depuis %s" % (
                    "demandé" if user["role"] == users.PENDING else "créé",
                    {"entra": "Entra ID", "google": "Google"}[name]))
            if user["role"] == users.PENDING:
                raise sso.Refused("attente")
            response = RedirectResponse(back, status_code=303)
            response.set_cookie(auth.COOKIE, auth.open_session(con, user["username"], user["role"]),
                                httponly=True, samesite="strict",
                                secure=config.PUBLIC_BASE_URL.startswith("https://"),
                                max_age=int(config.SESSION_HOURS * 3600))
        except sso.Refused as refused:
            response = RedirectResponse("/alertes?connexion=%s" % refused, status_code=303)
        except ValueError:
            response = RedirectResponse("/alertes?connexion=doublon", status_code=303)
        finally:
            con.close()
        response.delete_cookie(sso.COOKIE, path="/auth/%s" % name)
        return response

    @app.post("/logout")
    def logout(request: Request, response: Response):
        auth.close_session(request.cookies.get(auth.COOKIE))
        response.delete_cookie(auth.COOKIE)
        return {"ok": True}

    # ---- comptes ---------------------------------------------------------
    @app.get("/users", dependencies=[Depends(require_admin)])
    def users_list():
        con = db.connect()
        try:
            return {"users": users.list_users(con)}
        finally:
            con.close()

    @app.post("/users")
    def users_create(payload: dict, user: dict = Depends(require_admin)):
        username = _text(payload, "username", 60).lower()
        password = payload.get("password")
        if not username or username == "admin":
            raise HTTPException(status_code=400, detail="identifiant vide ou réservé")
        con = db.connect()
        try:
            made = users.create_user(con, username, password if isinstance(password, str) else "",
                                     display_name=_text(payload, "display_name", 80),
                                     role=_text(payload, "role") or "member")
            admin.record(con, user, "compte %s créé" % username)
            return made
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="cet identifiant existe déjà")
        finally:
            con.close()

    @app.delete("/users/{username}")
    def users_delete(username: str, user: dict = Depends(require_admin)):
        con = db.connect()
        try:
            if not users.delete_user(con, username):
                raise HTTPException(status_code=404, detail="compte inconnu")
            con.execute("DELETE FROM sessions WHERE username=?", (username.strip().lower(),))
            admin.record(con, user, "compte %s supprimé" % username)
            return {"ok": True}
        finally:
            con.close()

    @app.patch("/users/{username}")
    def users_update(username: str, payload: dict, user: dict = Depends(require_admin)):
        """Change le role ou le mot de passe d'un compte, et ferme ses sessions."""
        role = _text(payload, "role")
        password = payload.get("password") if isinstance(payload.get("password"), str) else ""
        if not role and not password:
            raise HTTPException(status_code=400, detail="rien à changer")
        con = db.connect()
        try:
            if not users.update_user(con, username, role, password):
                raise HTTPException(status_code=404, detail="compte inconnu")
            if role:
                admin.record(con, user, "%s devient %s" % (username, "administrateur" if role == "admin" else "membre"))
            if password:
                admin.record(con, user, "mot de passe de %s changé" % username)
            return {"ok": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.get("/api/admin/overview", dependencies=[Depends(require_admin)])
    def admin_overview():
        con = db.connect()
        try:
            return admin.overview(con)
        finally:
            con.close()

    @app.get("/health")
    def health(request: Request):
        """`status` dit que le serveur repond, `data` que la donnee est a jour."""
        con = db.connect()
        try:
            states = incremental.source_states(con)
            bad = [row["name"] for row in states if row["state"] != "ok"]
            out = {"status": "ok", "data": "ok" if not bad else "degraded", "degraded": bad}
            if config.PUBLIC_READ or guard.identify(request):
                out.update({name: con.execute("SELECT COUNT(*) FROM " + name).fetchone()[0]
                            for name in ("cves", "technos", "alerts")})
            return out
        finally:
            con.close()

    @app.get("/overview")
    def overview():
        """De quoi dire honnetement ce que vaut un ecran d'alertes vide."""
        con = db.connect()
        try:
            last = con.execute("SELECT started_at, stats FROM runs ORDER BY id DESC LIMIT 1").fetchone()
            stats = json.loads(last["stats"] or "{}") if last else {}
            return {"scope": len(scheduler.watch_list(con)), "sources": incremental.source_states(con),
                    "catalog": con.execute("SELECT COUNT(*) FROM technos").fetchone()[0],
                    "channels": [c["label"] for c in channels.channel_status(con) if c["active"]],
                    "dry_run": config.DRY_RUN, "window_days": round(config.NEW_WINDOW_HOURS / 24),
                    "held": stats.get("held") or 0, "last_run": last["started_at"] if last else None,
                    "last_error": stats.get("error")}
        finally:
            con.close()

    # ---- catalogue -------------------------------------------------------
    @app.get("/technos")
    def technos(q: str = "", limit: int = Query(50, ge=1, le=500), offset: int = 0):
        con = db.connect()
        try:
            where, params = "", []
            if q:
                where = "WHERE vendor_n LIKE ? OR product_n LIKE ?"
                params = ["%" + q.lower() + "%", "%" + q.lower() + "%"]
            total = con.execute("SELECT COUNT(*) FROM technos " + where, params).fetchone()[0]
            rows = con.execute(
                "SELECT id, vendor, product, sources FROM technos " + where +
                " ORDER BY vendor_n, product_n LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            return {"total": total, "items": [dict(row) for row in rows]}
        finally:
            con.close()

    # ---- inventaire (ce que l'utilisateur surveille) ---------------------
    @app.get("/inventory")
    def get_inventory():
        con = db.connect()
        try:
            rows = con.execute("SELECT techno, added_at, version FROM inventory ORDER BY techno").fetchall()
            labels = {t.get("entry") or t["label"]: t["label"]
                      for t in pipeline.resolve_technos(con, [r["techno"] for r in rows])}
            return {"technos": [r["techno"] for r in rows],
                    "items": [{**dict(r), "label": labels.get(r["techno"], r["techno"])} for r in rows]}
        finally:
            con.close()

    @app.post("/inventory/items")
    def inventory_add(payload: dict, user: dict = Depends(require_admin)):
        """Ajoute des entrees : `{"items": [{"entry": "family:php", "version": "8.3.30"}]}`."""
        items = payload.get("items")
        if not isinstance(items, list) or not items or not all(isinstance(i, dict) for i in items):
            raise HTTPException(status_code=400, detail="liste d'entrées attendue")
        con = db.connect()
        try:
            for item in items:
                entry = _text(item, "entry", 300)
                if not util.normalize(entry):
                    raise HTTPException(status_code=400, detail="entrée vide")
                _watch(con, entry, _text(item, "version", 60) or None)
            admin.record(con, user, "périmètre : %s" % _some([_text(i, "entry", 80) for i in items], "ajouté"))
            return {"added": len(items), "inventory_size": len(scheduler.watch_list(con))}
        finally:
            con.close()

    @app.post("/inventory/remove")
    def inventory_remove(payload: dict, user: dict = Depends(require_admin)):
        entries = [e for e in payload.get("entries") or [] if isinstance(e, str)]
        con = db.connect()
        try:
            con.executemany("DELETE FROM inventory WHERE techno=?", [(e,) for e in entries])
            admin.record(con, user, "périmètre : %s" % _some(entries, "retiré"))
            return {"removed": len(entries), "inventory_size": len(scheduler.watch_list(con))}
        finally:
            con.close()

    @app.post("/inventory/version", dependencies=[Depends(require_admin)])
    def inventory_version(payload: dict):
        """Declare (ou efface) la version installee d'une entree."""
        con = db.connect()
        try:
            cur = con.execute("UPDATE inventory SET version=? WHERE techno=?",
                              (_text(payload, "version", 60) or None, _text(payload, "entry", 300)))
            con.commit()
            if not cur.rowcount:
                raise HTTPException(status_code=404, detail="entrée inconnue")
            return {"ok": True}
        finally:
            con.close()

    @app.post("/inventory/convert")
    def inventory_convert(user: dict = Depends(require_admin)):
        """Remplace les editeurs coches par l'ancienne version par les familles visees.

        Avant, cocher PHP ecrivait 72 editeurs entiers. Une famille nommee est
        reconnue quand tous ses editeurs sont dans l'inventaire.
        """
        con = db.connect()
        try:
            raw = {row["techno"] for row in con.execute("SELECT techno FROM inventory")
                   if ":" not in row["techno"]}
            found = {key: bucket for key, bucket in _family_payload(con)["buckets"].items()
                     if not key.startswith("vendor:") and set(bucket["vendors"]) <= raw}
            replaced = {vendor for bucket in found.values() for vendor in bucket["vendors"]}
            for key in found:
                _watch(con, "family:" + key)
            con.executemany("DELETE FROM inventory WHERE techno=?", [(v,) for v in replaced])
            admin.record(con, user, "périmètre : %d éditeurs convertis en familles" % len(replaced))
            return {"families": sorted(b["label"] for b in found.values()), "replaced": len(replaced),
                    "kept": len(raw - replaced)}
        finally:
            con.close()

    @app.put("/inventory")
    def put_inventory(payload: InventoryPayload, user: dict = Depends(require_admin)):
        from .util import normalize

        cleaned, rejected = [], []
        for raw in payload.technos:
            label = (raw or "").strip()
            if not label:
                continue
            if ":" in label:
                vendor, _, product = label.partition(":")
                if not normalize(vendor) or not normalize(product):
                    rejected.append(label)
                    continue
            elif not normalize(label):
                rejected.append(label)
                continue
            cleaned.append(label)
        con = db.connect()
        try:
            con.execute("DELETE FROM inventory")
            con.executemany("INSERT OR IGNORE INTO inventory (techno, added_at) VALUES (?, datetime('now'))",
                            [(label,) for label in cleaned])
            admin.record(con, user, "périmètre remplacé : %d entrées" % len(cleaned))
            return {"saved": len(cleaned), "rejected": rejected, "technos": cleaned}
        finally:
            con.close()

    # ---- categories (page de coche) --------------------------------------
    @app.get("/categories")
    def categories(watched_only: bool = False):
        """Categorise tout le catalogue, avec le compte de ce qui est surveille.

        La page de coche affiche ces categories en accordeon plutot que de
        demander a l'utilisateur de deviner un nom de vendor.
        """
        from .categories import CATEGORIES, classify

        con = db.connect()
        try:
            rows = con.execute("SELECT vendor_n, product_n FROM technos").fetchall()
            watched = {r["techno"] for r in con.execute("SELECT techno FROM inventory")}
        finally:
            con.close()

        buckets: dict[str, dict] = {
            key: {"key": key, "label": label, "description": desc, "count": 0,
                  "watched_count": 0, "vendors": []}
            for key, label, desc in CATEGORIES}
        for row in rows:
            key = classify(row["vendor_n"], row["product_n"])
            bucket = buckets[key]
            bucket["count"] += 1
            if row["vendor_n"] in watched:
                bucket["watched_count"] += 1
            if len(bucket["vendors"]) < 40 and row["vendor_n"] not in bucket["vendors"]:
                bucket["vendors"].append(row["vendor_n"])
        items = [b for b in buckets.values() if not watched_only or b["count"] > 0]
        return {"total": len(rows), "categories": items}

    @app.get("/categories/{key}")
    def category_detail(key: str, q: str = "", limit: int = Query(200, ge=1, le=2000),
                        offset: int = 0):
        """Les technos d'une categorie, filtrables : la liste a cocher."""
        from .categories import CATEGORY_LABELS, classify

        if key not in CATEGORY_LABELS:
            raise HTTPException(status_code=404, detail="catégorie inconnue")
        con = db.connect()
        try:
            rows = con.execute("SELECT vendor, product, vendor_n, product_n, sources FROM technos"
                               " ORDER BY vendor_n, product_n").fetchall()
            items = []
            for row in rows:
                if classify(row["vendor_n"], row["product_n"]) != key:
                    continue
                if q and q.lower() not in row["vendor_n"] and q.lower() not in row["product_n"]:
                    continue
                items.append({"vendor": row["vendor"], "product": row["product"],
                              "label": row["vendor_n"], "sources": row["sources"]})
            total = len(items)
            return {"key": key, "label": CATEGORY_LABELS[key], "total": total,
                    "items": items[offset:offset + limit]}
        finally:
            con.close()

    # ---- familles de produits (page de coche) ----------------------------
    @app.get("/families")
    def families(q: str = ""):
        """Le catalogue regroupe en familles lisibles, une case par famille.

        C'est la reponse au grain de coche : on ne veut pas 8000 cases pour PHP
        ni une case "microsoft" qui melange Office, Windows et Azure.
        """
        from .categories import CATEGORIES

        con = db.connect()
        try:
            payload = _family_payload(con)
            watched = {r["techno"] for r in con.execute("SELECT techno FROM inventory")}
        finally:
            con.close()

        needle = q.strip().lower()
        items = []
        for bucket in payload["buckets"].values():
            if needle and needle not in bucket["label"].lower() \
                    and not any(needle in v for v in bucket["vendors"]):
                continue
            if bucket["key"] in ("vendor:unknown", "vendor:n_a") and "family:" + bucket["key"] not in watched:
                continue  # des centaines de produits sans editeur : rien qu'on puisse vouloir cocher
            items.append({
                "key": bucket["key"], "label": bucket["label"],
                "category": bucket["category"], "count": bucket["count"],
                "vendors": bucket["vendors"][:12],
                "watched": "family:" + bucket["key"] in watched,
            })
        items.sort(key=lambda f: (-f["count"], f["label"]))
        counts: dict[str, int] = {}
        for item in items:
            counts[item["category"]] = counts.get(item["category"], 0) + 1
        return {"total": payload["total"], "families": items,
                "categories": [{"key": k, "label": lbl, "description": desc,
                                "count": counts.get(k, 0)} for k, lbl, desc in CATEGORIES]}

    @app.post("/families/{key:path}")
    def toggle_family(key: str, payload: dict, user: dict = Depends(require_admin)):
        """Coche ou decoche une famille.

        L'inventaire retient la famille, pas ses editeurs : cocher Office
        surveillait tout Microsoft, et le decocher coupait aussi Windows.
        """
        watch = bool(payload.get("watch", True))
        con = db.connect()
        try:
            buckets = _family_payload(con)["buckets"]
            bucket = buckets.get(key)
            if bucket is None:
                raise HTTPException(status_code=404, detail="famille inconnue")
            if watch:
                _watch(con, "family:" + key)
            else:
                con.execute("DELETE FROM inventory WHERE techno=?", ("family:" + key,))
            admin.record(con, user, "périmètre : %s %s" % (bucket["label"], "ajouté" if watch else "retiré"))
            saved = con.execute("SELECT COUNT(*) FROM inventory").fetchone()[0]
            return {"ok": True, "family": key, "watched": watch,
                    "vendors": bucket["vendors"], "saved": saved}
        finally:
            con.close()

    # ---- configuration des canaux ----------------------------------------
    @app.get("/channels", dependencies=[Depends(require_admin)])
    def channels_list():
        con = db.connect()
        try:
            return {"channels": channels.channel_status(con)}
        finally:
            con.close()

    @app.post("/channels/{key}")
    def channels_set(key: str, payload: dict, user: dict = Depends(require_admin)):
        con = db.connect()
        try:
            webhook = _text(payload, "webhook", 2000)
            if not webhook:
                raise HTTPException(status_code=400, detail="webhook vide")
            if not webhook.startswith("https://"):
                raise HTTPException(status_code=400,
                                    detail="le webhook doit être une URL https")
            channels.set_channel(con, key, webhook)
            channels.apply_to_config(con)
            admin.record(con, user, "canal %s relié" % key)
            return {"ok": True, "key": key, "linked": True}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.delete("/channels/{key}")
    def channels_clear(key: str, user: dict = Depends(require_admin)):
        con = db.connect()
        try:
            channels.clear_channel(con, key)
            admin.record(con, user, "canal %s délié" % key)
            return {"ok": True, "key": key, "linked": False}
        finally:
            con.close()

    @app.post("/channels/{key}/test", dependencies=[Depends(require_admin)])
    def channels_test(key: str):
        """Envoie une carte de test sur un seul canal et renvoie le recu."""
        from .notify import AlertGroup, build_gateway

        if key not in ("teams", "slack", "discord", "mail"):
            raise HTTPException(status_code=404, detail="canal inconnu")
        gateway = build_gateway([key])
        if gateway.notifiers[0].name != key:
            # Le repli dryrun repondrait « envoye » alors que rien n'est parti.
            raise HTTPException(status_code=400, detail="canal non configuré")
        sample = AlertGroup(techno="gardiave", priority="P1", window_date=util.today_iso(),
                            cves=[{"id": "CVE-0000-0000", "title": "Message de test du canal %s" % key,
                                   "cvss": 9.0, "epss": 0.5, "reasons": ["test"],
                                   "fixed_versions": ["1.0.1"]}])
        receipts = gateway.send([sample])
        return {"key": key, "receipts": [r.to_dict() for r in receipts]}

    # ---- cycle : frequence et lancement manuel ---------------------------
    @app.get("/cycle")
    def cycle_status():
        con = db.connect()
        try:
            last = con.execute("SELECT started_at, stats FROM runs ORDER BY id DESC LIMIT 1").fetchone()
            return {
                "schedule": channels.get_schedule(con),
                "schedules": [{"key": k, "label": label, "minutes": m}
                              for k, label, m in channels.SCHEDULES],
                "running": scheduler.CYCLE_LOCK.locked(),
                "sources": incremental.source_states(con),
                "last_run": dict(last) | {"stats": json.loads(last["stats"] or "{}")} if last else None,
            }
        finally:
            con.close()

    @app.post("/cycle/schedule")
    def cycle_set_schedule(payload: dict, user: dict = Depends(require_admin)):
        con = db.connect()
        try:
            key = channels.set_schedule(con, _text(payload, "schedule"))
            rescheduled = scheduler.reschedule(key)
            admin.record(con, user, "fréquence de collecte : %s"
                         % {k: label for k, label, _ in channels.SCHEDULES}[key].lower())
            return {"ok": True, "schedule": key, "rescheduled": rescheduled}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.post("/cycle/run", dependencies=[Depends(require_member)])
    def cycle_run(background: bool = True):
        """Lance un cycle tout de suite, sans attendre le prochain creneau."""
        if not (scheduler.start_now() if background else scheduler.run_now()):
            raise HTTPException(status_code=409, detail="un cycle est déjà en cours")
        return {"started": True, "background": background}

    # ---- reglages --------------------------------------------------------
    @app.get("/settings", dependencies=[Depends(require_admin)])
    def settings_get():
        return {"values": settings.current()}

    @app.put("/settings")
    def settings_put(payload: dict, user: dict = Depends(require_admin)):
        con = db.connect()
        try:
            before = settings.current()
            values = settings.save(con, payload)
            changed = [settings.LABELS.get(k, k) for k in payload
                       if k in settings.SECRETS or before.get(k) != values.get(k)]
            if changed:
                admin.record(con, user, "réglages : %s" % ", ".join(changed))
            scheduler.reschedule(channels.get_schedule(con))
            return {"values": values}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.post("/settings/preview", dependencies=[Depends(require_member)])
    def settings_preview(payload: dict):
        """Combien d'alertes ces seuils auraient donnees sur la fenetre de nouveaute."""
        con = db.connect()
        try:
            wanted = settings.clean({k: v for k, v in payload.items() if k in settings.LIMITS})
            technos = pipeline.resolve_technos(con, scheduler.watch_list(con))
            rows = [a for a in pipeline.evaluate(con, technos, enrich=False, limits=wanted) if pipeline.is_new(a)]
            return {p: sum(1 for a in rows if a["priority"] == p) for p in ("P0", "P1")} | {
                "days": round(config.NEW_WINDOW_HOURS / 24)}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    # ---- suivi d'etat des alertes ----------------------------------------
    @app.get("/tracking")
    def tracking_status():
        con = db.connect()
        try:
            tracking.ensure_rows(con)
            return {"counts": tracking.counts(con),
                    "statuses": [{"key": k, "label": label, "description": desc}
                                 for k, label, desc in tracking.STATUSES],
                    "backlog": tracking.backlog(con)}
        finally:
            con.close()

    @app.post("/alerts/status")
    def alerts_set_status(payload: dict, user: dict = Depends(require_member)):
        """Change le statut d'une ou plusieurs alertes (une vague se traite d'un geste)."""
        ids = [c.upper() for c in payload.get("cve_ids") or [] if isinstance(c, str)]
        status, note = _text(payload, "status"), _text(payload, "note", 1000)
        if not ids:
            raise HTTPException(status_code=400, detail="aucune alerte indiquée")
        if status == "ignoree" and not note:
            raise HTTPException(status_code=400, detail="un motif est requis pour ignorer une alerte")
        con = db.connect()
        try:
            for cve_id in ids:
                if con.execute("SELECT 1 FROM alerts WHERE cve_id=?", (cve_id,)).fetchone() is None:
                    raise HTTPException(status_code=404, detail="alerte inconnue : %s" % cve_id)
            return {"items": [tracking.set_status(con, c, status, by=user["name"], note=note,
                                                  undo=payload.get("undo") is True) for c in ids]}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            con.close()

    @app.post("/alerts/assign")
    def alerts_assign(payload: dict, user: dict = Depends(require_admin)):
        """Confie une ou plusieurs alertes a un compte."""
        ids = [c.upper() for c in payload.get("cve_ids") or [] if isinstance(c, str)]
        con = db.connect()
        try:
            names = {u["username"]: u["display_name"] or u["username"] for u in users.list_users(con)
                     if u["role"] != users.PENDING}
            owner = {"admin": "admin", **names}.get(_text(payload, "to", 60).lower())
            if owner is None:
                raise HTTPException(status_code=404, detail="compte inconnu")
            known = {r["cve_id"] for r in con.execute(
                "SELECT cve_id FROM alerts WHERE cve_id IN (%s)" % ",".join("?" for _ in ids), ids)}
            if not ids or set(ids) - known:
                raise HTTPException(status_code=404, detail="alerte inconnue")
            return {"items": [tracking.assign(con, c, owner, user["name"]) for c in ids]}
        finally:
            con.close()

    @app.post("/alerts/{cve_id}/status")
    def alert_set_status(cve_id: str, payload: dict, user: dict = Depends(require_member)):
        return alerts_set_status({**payload, "cve_ids": [cve_id]}, user)["items"][0]

    # ---- detection d'inventaire ------------------------------------------
    @app.post("/inventory/detect", dependencies=[Depends(require_admin)])
    def inventory_detect(payload: dict):
        """Analyse un manifeste colle (requirements.txt, package.json...) et
        propose ce qui peut etre surveille, sans rien ecrire."""
        content = _text(payload, "content", 2_000_000)
        filename = _text(payload, "filename") or "requirements.txt"
        if not content:
            raise HTTPException(status_code=400, detail="contenu vide")
        return {**detect.detect(filename, content), "items": detect.watchable(filename, content)}

    @app.post("/inventory/import")
    def inventory_import(payload: dict, user: dict = Depends(require_admin)):
        """Ajoute au perimetre tout ce qu'un manifeste permet de surveiller."""
        content = _text(payload, "content", 2_000_000)
        filename = _text(payload, "filename") or "requirements.txt"
        items = [i for i in detect.watchable(filename, content) if i["entry"]]
        con = db.connect()
        try:
            for item in items:
                _watch(con, item["entry"], None if item["kind"] == "package" else item["version"])
            admin.record(con, user, "périmètre : %s" % _some([i["entry"] for i in items], "importé"))
            return {"imported": len(items), "entries": [i["entry"] for i in items],
                    "inventory_size": len(scheduler.watch_list(con))}
        finally:
            con.close()

    # ---- avis editeurs ---------------------------------------------------
    @app.get("/advisories")
    def advisories_list(limit: int = Query(50, ge=1, le=500)):
        con = db.connect()
        try:
            technos = pipeline.resolve_technos(con, scheduler.watch_list(con))
            return {"items": advisories.in_scope(advisories.recent(con, limit), technos)}
        finally:
            con.close()

    @app.post("/advisories/refresh", dependencies=[Depends(require_admin)])
    def advisories_refresh():
        con = db.connect()
        try:
            return {"totals": advisories.refresh_all(con)}
        finally:
            con.close()

    # ---- export ----------------------------------------------------------
    @app.get("/export.md")
    def export_markdown():
        con = db.connect()
        try:
            body = export.build_markdown(con)
        finally:
            con.close()
        return Response(content=body, media_type="text/markdown",
                        headers={"Content-Disposition":
                                 'attachment; filename="gardiave-rapport.md"'})

    @app.get("/export.pdf")
    def export_pdf():
        con = db.connect()
        try:
            body = export.build_pdf(con)
        finally:
            con.close()
        return Response(content=body, media_type="application/pdf",
                        headers={"Content-Disposition":
                                 'attachment; filename="gardiave-rapport.pdf"'})

    # ---- alertes ---------------------------------------------------------
    @app.get("/alerts")
    def alerts(priority: str = "", status: str = "", grouped: bool = False,
               limit: int = Query(50, ge=1, le=500), offset: int = 0):
        """`status` : `open` (nouvelle, en cours), `closed` (patchee, ignoree), ou rien."""
        con = db.connect()
        try:
            clauses, params = [], []
            if priority:
                clauses.append("a.priority = ?")
                params.append(priority.upper())
            if status in ("open", "closed"):
                clauses.append("COALESCE(s.status, 'nouvelle') %s ('patchee', 'ignoree')"
                               % ("IN" if status == "closed" else "NOT IN"))
            where = "WHERE " + " AND ".join(clauses) if clauses else ""
            base = (" FROM alerts a LEFT JOIN cves c ON c.id = a.cve_id"
                    " LEFT JOIN alert_states s ON s.cve_id = a.cve_id " + where)
            total = con.execute("SELECT COUNT(*)" + base, params).fetchone()[0]
            rows = con.execute(
                "SELECT a.id, a.cve_id, a.priority, a.reasons, a.technos, a.created_at, a.notified,"
                " a.escalated_at, c.title, c.cvss, c.epss, c.kev, c.kev_date, c.published, c.affected_json,"
                " COALESCE(s.status, 'nouvelle') AS status, s.note, s.updated_by, s.updated_at" + base +
                " ORDER BY a.priority, MAX(COALESCE(c.published, ''), COALESCE(c.kev_date, '')) DESC, c.cvss DESC"
                " LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                item["reasons"] = json.loads(item["reasons"] or "[]")
                item["technos"] = json.loads(item["technos"] or "[]")
                items.append(item)
            if grouped:
                technos = pipeline.resolve_technos(con, scheduler.watch_list(con))
                groups = pipeline.group_by_techno(items, technos=technos)
                return {"groups": [g.to_dict() for g in groups], "items": items, "total": total}
            return {"items": items, "total": total}
        finally:
            con.close()

    @app.get("/runs")
    def runs(limit: int = Query(20, ge=1, le=200)):
        con = db.connect()
        try:
            rows = con.execute("SELECT * FROM runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            out = []
            for row in rows:
                item = dict(row)
                item["stats"] = json.loads(item["stats"] or "{}")
                out.append(item)
            return {"items": out}
        finally:
            con.close()

    @app.get("/api/cve/{cve_id}")
    def cve(cve_id: str):
        con = db.connect()
        try:
            row = con.execute("SELECT * FROM cves WHERE id = ?", (cve_id.upper(),)).fetchone()
            if row is None:
                raise HTTPException(status_code=404, detail="CVE inconnue")
            item = dict(row)
            item["products"] = [dict(p) for p in con.execute(
                "SELECT vendor_n, product_n, source FROM cve_products WHERE cve_id = ?",
                (cve_id.upper(),))]
            alert = con.execute(
                "SELECT a.priority, a.reasons, a.technos, a.created_at, a.escalated_at, "
                "COALESCE(s.status, 'nouvelle') AS status, s.note, s.updated_by, s.updated_at "
                "FROM alerts a LEFT JOIN alert_states s ON s.cve_id = a.cve_id WHERE a.cve_id = ?",
                (cve_id.upper(),)).fetchone()
            item["alert"] = None
            if alert:
                known = {t["label"]: t for t in pipeline.resolve_technos(con, scheduler.watch_list(con))}
                labels = json.loads(alert["technos"] or "[]")
                item["alert"] = {
                    **dict(alert), "reasons": json.loads(alert["reasons"] or "[]"), "technos": labels,
                    "fixed_versions": pipeline.fixed_versions(item),
                    "versions": [{"techno": name, "installed": known[name]["version"],
                                  **versions.verdict(item["affected_json"], known[name])}
                                 for name in labels if name in known and known[name].get("version")]}
            item["history"] = tracking.history(con, cve_id.upper())
            return item
        finally:
            con.close()

    # ---- notification ----------------------------------------------------
    @app.get("/notify/channels")
    def notify_channels():
        from .notify import build_gateway
        return {"configured": config.NOTIFY_CHANNELS,
                "channels": build_gateway().channels()}

    @app.post("/notify/test", dependencies=[Depends(require_admin)])
    def notify_test():
        from .notify import AlertGroup, build_gateway
        sample = AlertGroup(techno="gardiave", priority="P1", window_date="2026-12-13",
                            cves=[{"id": "CVE-0000-0000", "title": "Message de test du gateway",
                                   "cvss": 9.0, "epss": 0.5, "reasons": ["test"],
                                   "fixed_versions": ["1.0.1"]}])
        receipts = build_gateway().send([sample])
        return {"receipts": [r.to_dict() for r in receipts]}

    # ---- UI --------------------------------------------------------------
    if UI_DIST.exists():
        # Vite sort index.html + assets/ : le HTML est servi sur /, les fichiers
        # statiques sur /assets (base "./" dans vite.config.ts).
        if (UI_DIST / "assets").exists():
            app.mount("/assets", StaticFiles(directory=str(UI_DIST / "assets")), name="assets")
        app.mount("/app", StaticFiles(directory=str(UI_DIST), html=True), name="ui")

        @app.get("/")
        def index():
            return FileResponse(str(UI_DIST / "index.html"))

        @app.get("/cve/{cve_id}")
        def cve_page(cve_id: str):
            """Page HTML de la fiche CVE : le SPA la rend cote navigateur.

            La route JSON vit sur /api/cve/{id} : sans ca, le navigateur recevait
            le JSON brut au lieu de l'application.
            """
            return FileResponse(str(UI_DIST / "index.html"))

        for prefix in UI_PATHS:
            app.add_api_route(prefix, index, include_in_schema=False)
            app.add_api_route(prefix + "/{tab}", index, include_in_schema=False)
    else:
        @app.get("/")
        def index_placeholder():
            return {"service": "gardiave", "ui": "build React non présent", "docs": "/docs"}

    return app


app = create_app()
