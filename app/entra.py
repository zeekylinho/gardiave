"""Connexion avec Microsoft Entra ID (OpenID Connect, code d'autorisation et PKCE).

Entra decide qui entre et avec quel role : l'application declaree dans Azure porte
deux roles, `admin` et `member`, attribues a des personnes ou a des groupes. Sans
role, pas d'entree. Le compte `admin` du .env reste le secours si Entra est en panne.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from functools import lru_cache
from urllib.parse import urlencode

import httpx
import jwt

from . import config

log = logging.getLogger(__name__)

COOKIE = "gardiave_entra"
COOKIE_SECONDS = 600  # le temps de taper son mot de passe et de valider le MFA
CALLBACK = "/auth/entra/callback"


class Refused(Exception):
    """Connexion refusee. Le message est un code que l'interface sait expliquer."""


def enabled() -> bool:
    return bool(config.ENTRA_TENANT_ID and config.ENTRA_CLIENT_ID and config.ENTRA_CLIENT_SECRET)


def _tenant() -> str:
    return "%s/%s" % (config.ENTRA_AUTHORITY.rstrip("/"), config.ENTRA_TENANT_ID)


def redirect_uri() -> str:
    return config.PUBLIC_BASE_URL.rstrip("/") + CALLBACK


def local_path(raw: str) -> str:
    """Page ou revenir apres connexion. Seulement chez nous : jamais une adresse complete."""
    return raw if raw.startswith("/") and not raw.startswith("//") and "\\" not in raw and raw.isprintable() else "/alertes"


def start(back: str) -> tuple[str, str]:
    """Adresse Microsoft ou envoyer le navigateur, et le cookie qui permettra de verifier son retour."""
    trip = {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "verifier": secrets.token_urlsafe(64), "back": local_path(back)}
    challenge = base64.urlsafe_b64encode(hashlib.sha256(trip["verifier"].encode()).digest()).rstrip(b"=").decode()
    query = urlencode({
        "client_id": config.ENTRA_CLIENT_ID, "response_type": "code", "response_mode": "query",
        "redirect_uri": redirect_uri(), "scope": "openid profile", "state": trip["state"], "nonce": trip["nonce"],
        "code_challenge": challenge, "code_challenge_method": "S256"})
    cookie = base64.urlsafe_b64encode(json.dumps(trip).encode()).decode()
    return "%s/oauth2/v2.0/authorize?%s" % (_tenant(), query), cookie


def finish(cookie: str | None, state: str, code: str) -> tuple[dict, str]:
    """Verifie le retour de Microsoft. Rend l'identite {oid, username, name, role} et la page ou revenir."""
    try:
        trip = json.loads(base64.urlsafe_b64decode(cookie or ""))
        expected, nonce, verifier, back = (trip[key] for key in ("state", "nonce", "verifier", "back"))
    except (ValueError, KeyError, TypeError):
        raise Refused("expiree")
    if not code or not secrets.compare_digest(state.encode(), str(expected).encode()):
        raise Refused("echec")
    claims = _claims(_exchange(code, verifier), nonce)
    # `preferred_username` et `name` peuvent changer : ils servent a l'affichage, `oid` identifie.
    role = next((r for r in ("admin", "member") if r in (claims.get("roles") or [])), None)
    if role is None:
        raise Refused("role")
    username = str(claims.get("preferred_username") or claims["oid"]).strip().lower()
    return {"oid": claims["oid"], "username": username, "name": str(claims.get("name") or username), "role": role}, \
        local_path(str(back))


def _exchange(code: str, verifier: str) -> str:
    try:
        response = httpx.post(_tenant() + "/oauth2/v2.0/token", timeout=15, data={
            "client_id": config.ENTRA_CLIENT_ID, "client_secret": config.ENTRA_CLIENT_SECRET,
            "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(),
            "code_verifier": verifier})
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.error("Entra ID injoignable : %s", type(exc).__name__)
        raise Refused("echec")
    if not isinstance(body, dict) or "id_token" not in body:
        # Le code AADSTS dit quoi corriger (secret expire, adresse de retour...). Il ne contient pas de secret.
        log.error("Entra ID refuse l'echange : %s", str(body.get("error_description") if isinstance(body, dict) else body)[:300])
        raise Refused("echec")
    return body["id_token"]


@lru_cache(maxsize=1)
def _keys(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, timeout=15)


def _claims(token: str, nonce: str) -> dict:
    try:
        key = _keys(_tenant() + "/discovery/v2.0/keys").get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=config.ENTRA_CLIENT_ID,
                            issuer=_tenant() + "/v2.0", leeway=60,
                            options={"require": ["exp", "iat", "iss", "aud", "oid", "nonce"]})
    except jwt.PyJWTError as exc:
        log.error("jeton Entra ID refuse : %s", exc)
        raise Refused("echec")
    if not secrets.compare_digest(str(claims["nonce"]).encode(), nonce.encode()):
        log.error("jeton Entra ID refuse : nonce inattendu")
        raise Refused("echec")
    return claims
