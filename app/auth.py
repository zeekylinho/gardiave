"""Connexion : le compte `admin` (ADMIN_PASSWORD) et les comptes de la table `users`.

L'interface ouvre une session, portee par un cookie que le JavaScript ne peut
pas lire. L'en-tete `X-Admin-Token` reste accepte pour les scripts.
"""
from __future__ import annotations

import hashlib
import secrets
import time
from datetime import timedelta

from fastapi import HTTPException, Request

from . import config, db, users, util

COOKIE = "gardiave_session"
ADMIN = {"username": "admin", "name": "admin", "role": "admin"}
MAX_FAILURES = 10
FAILURE_WINDOW = 300  # secondes


def _same(given: str | None, expected: str) -> bool:
    return bool(given) and secrets.compare_digest(given.encode(), expected.encode())


def _digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _source(request: Request) -> str:
    return request.client.host if request.client else "?"


def open_session(con, username: str, role: str) -> str:
    if role not in users.ROLES:
        raise ValueError("pas de session pour le rôle %s" % role)
    token = secrets.token_urlsafe(32)
    now = util.now_utc()
    con.execute("DELETE FROM sessions WHERE expires_at < ?", (util.iso(now),))
    con.execute("INSERT INTO sessions (token_hash, username, role, expires_at) VALUES (?,?,?,?)",
                (_digest(token), username, role, util.iso(now + timedelta(hours=config.SESSION_HOURS))))
    con.commit()
    return token


def close_session(token: str | None) -> None:
    if not token:
        return
    con = db.connect()
    try:
        con.execute("DELETE FROM sessions WHERE token_hash=?", (_digest(token),))
        con.commit()
    finally:
        con.close()


class Guard:
    """Identification et droits. Freine les essais de mot de passe, par adresse."""

    def __init__(self):
        self._failures: dict[str, list[float]] = {}

    def _limited(self, source: str) -> bool:
        since = time.monotonic() - FAILURE_WINDOW
        self._failures[source] = [t for t in self._failures.get(source, []) if t > since]
        return len(self._failures[source]) >= MAX_FAILURES

    def _failed(self, source: str) -> None:
        self._failures.setdefault(source, []).append(time.monotonic())

    def attempt(self, request: Request) -> None:
        """Compte une demande de compte comme un essai : meme frein, meme adresse."""
        source = _source(request)
        if self._limited(source):
            raise HTTPException(status_code=429, detail="trop d'essais, réessaie dans quelques minutes")
        self._failed(source)

    def login(self, request: Request, username: str, password: str) -> tuple[dict, str]:
        if not config.ADMIN_PASSWORD:
            raise HTTPException(status_code=503, detail="ADMIN_PASSWORD non configuré : connexion désactivée")
        source = _source(request)
        if self._limited(source):
            raise HTTPException(status_code=429, detail="trop d'essais, réessaie dans quelques minutes")
        con = db.connect()
        try:
            username = username.strip().lower()
            if username == "admin":
                user = ADMIN if _same(password, config.ADMIN_PASSWORD) else None
            else:
                found = users.authenticate(con, username, password)
                user = found and {"username": found["username"], "role": found["role"],
                                  "name": found["display_name"] or found["username"]}
            if not user:
                self._failed(source)
                raise HTTPException(status_code=401, detail="identifiant ou mot de passe incorrect")
            if user["role"] == users.PENDING:
                raise HTTPException(status_code=403, detail="ton compte attend l'accord d'un administrateur")
            return user, open_session(con, user["username"], user["role"])
        finally:
            con.close()

    def identify(self, request: Request) -> dict | None:
        """Utilisateur de la requete, ou None. Calcule une fois par requete."""
        if not hasattr(request.state, "user"):
            request.state.user = self._identify(request)
        return request.state.user

    def _identify(self, request: Request) -> dict | None:
        if not config.ADMIN_PASSWORD:
            return None
        header = request.headers.get("x-admin-token")
        if header:
            # Limite verifiee avant de comparer : au-dela, meme le bon jeton attend.
            source = _source(request)
            if self._limited(source):
                return None
            if _same(header, config.ADMIN_PASSWORD):
                return ADMIN
            self._failed(source)
        token = request.cookies.get(COOKIE)
        if not token:
            return None
        con = db.connect()
        try:
            row = con.execute(
                "SELECT s.username, s.role, u.display_name FROM sessions s "
                "LEFT JOIN users u ON u.username = s.username WHERE s.token_hash=? AND s.expires_at > ?",
                (_digest(token), util.iso(util.now_utc()))).fetchone()
        finally:
            con.close()
        if row is None:
            return None
        return {"username": row["username"], "role": row["role"], "name": row["display_name"] or row["username"]}

    def require(self, role: str):
        """Dependance FastAPI : `member` pour traiter les alertes, `admin` pour configurer."""
        def dependency(request: Request) -> dict:
            if not config.ADMIN_PASSWORD:
                raise HTTPException(status_code=503, detail="ADMIN_PASSWORD non configuré : écriture désactivée")
            user = self.identify(request)
            if user is None:
                raise HTTPException(status_code=401, detail="connexion requise")
            if role == "admin" and user["role"] != "admin":
                raise HTTPException(status_code=403, detail="réservé aux administrateurs")
            return user
        return dependency
