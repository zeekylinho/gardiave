"""Connexion avec Microsoft Entra ID ou Google (OpenID Connect, code d'autorisation et PKCE).

Entra porte deux roles, `admin` et `member`, attribues dans Azure : sans role, pas
d'entree. Google n'en a pas : une nouvelle personne attend l'accord d'un
administrateur de Gardiave. Le compte `admin` du .env reste le secours.
"""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlencode

import httpx
import jwt

from . import config

log = logging.getLogger(__name__)

COOKIE = "gardiave_sso"
COOKIE_SECONDS = 600  # le temps de taper son mot de passe et de valider le MFA


class Refused(Exception):
    """Connexion refusee. Le message est un code que l'interface sait expliquer."""


@dataclass(frozen=True)
class Provider:
    name: str
    client_id: str
    client_secret: str
    authorize: str
    token: str
    keys: str
    issuers: tuple[str, ...]
    scope: str
    subject: str  # le champ du jeton qui identifie la personne pour toujours


def provider(name: str) -> Provider | None:
    """Fournisseur configure, ou None. Lu a chaque appel : la configuration peut changer."""
    if name == "entra" and config.ENTRA_TENANT_ID and config.ENTRA_CLIENT_ID and config.ENTRA_CLIENT_SECRET:
        tenant = "%s/%s" % (config.ENTRA_AUTHORITY.rstrip("/"), config.ENTRA_TENANT_ID)
        return Provider(name, config.ENTRA_CLIENT_ID, config.ENTRA_CLIENT_SECRET,
                        tenant + "/oauth2/v2.0/authorize", tenant + "/oauth2/v2.0/token",
                        tenant + "/discovery/v2.0/keys", (tenant + "/v2.0",), "openid profile", "oid")
    if name == "google" and config.GOOGLE_CLIENT_ID and config.GOOGLE_CLIENT_SECRET:
        return Provider(name, config.GOOGLE_CLIENT_ID, config.GOOGLE_CLIENT_SECRET,
                        "https://accounts.google.com/o/oauth2/v2/auth", "https://oauth2.googleapis.com/token",
                        "https://www.googleapis.com/oauth2/v3/certs",
                        ("https://accounts.google.com", "accounts.google.com"), "openid email profile", "sub")
    return None


def enabled() -> list[str]:
    return [name for name in ("entra", "google") if provider(name)]


def redirect_uri(name: str) -> str:
    return "%s/auth/%s/callback" % (config.PUBLIC_BASE_URL.rstrip("/"), name)


def local_path(raw: str) -> str:
    """Page ou revenir apres connexion. Seulement chez nous : jamais une adresse complete."""
    return raw if raw.startswith("/") and not raw.startswith("//") and "\\" not in raw and raw.isprintable() else "/alertes"


def start(who: Provider, back: str) -> tuple[str, str]:
    """Adresse ou envoyer le navigateur, et le cookie qui permettra de verifier son retour."""
    trip = {"state": secrets.token_urlsafe(32), "nonce": secrets.token_urlsafe(32),
            "verifier": secrets.token_urlsafe(64), "back": local_path(back)}
    challenge = base64.urlsafe_b64encode(hashlib.sha256(trip["verifier"].encode()).digest()).rstrip(b"=").decode()
    query = {"client_id": who.client_id, "response_type": "code", "response_mode": "query",
             "redirect_uri": redirect_uri(who.name), "scope": who.scope, "state": trip["state"],
             "nonce": trip["nonce"], "code_challenge": challenge, "code_challenge_method": "S256"}
    if who.name == "google":
        query["prompt"] = "select_account"
        if config.GOOGLE_DOMAIN:
            query["hd"] = config.GOOGLE_DOMAIN  # simple filtre a l'ecran, la verification est au retour
    return "%s?%s" % (who.authorize, urlencode(query)), base64.urlsafe_b64encode(json.dumps(trip).encode()).decode()


def finish(who: Provider, cookie: str | None, state: str, code: str) -> tuple[dict, str]:
    """Verifie le retour. Rend l'identite {subject, username, name, role} et la page ou revenir.

    `role` vaut None quand le fournisseur ne le connait pas : c'est a Gardiave de le donner.
    """
    try:
        trip = json.loads(base64.urlsafe_b64decode(cookie or ""))
        expected, nonce, verifier, back = (trip[key] for key in ("state", "nonce", "verifier", "back"))
    except (ValueError, KeyError, TypeError):
        raise Refused("expiree")
    if not code or not secrets.compare_digest(state.encode(), str(expected).encode()):
        raise Refused("echec")
    claims = _claims(who, _exchange(who, code, verifier), nonce)
    subject = str(claims[who.subject])
    # Nom et adresse peuvent changer : ils servent a l'affichage, `subject` identifie.
    if who.name == "entra":
        role = next((r for r in ("admin", "member") if r in (claims.get("roles") or [])), None)
        if role is None:
            raise Refused("role")
        address = claims.get("preferred_username")
    else:
        # `hd` et non la fin de l'adresse : Google seul garantit l'appartenance a une organisation.
        if config.GOOGLE_DOMAIN and str(claims.get("hd") or "").lower() != config.GOOGLE_DOMAIN:
            raise Refused("domaine")
        role, address = None, claims.get("email") if claims.get("email_verified") is True else None
    username = str(address or subject).strip().lower()
    return {"subject": subject, "username": username, "name": str(claims.get("name") or username), "role": role}, \
        local_path(str(back))


def _exchange(who: Provider, code: str, verifier: str) -> str:
    try:
        response = httpx.post(who.token, timeout=15, data={
            "client_id": who.client_id, "client_secret": who.client_secret, "grant_type": "authorization_code",
            "code": code, "redirect_uri": redirect_uri(who.name), "code_verifier": verifier})
        body = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        log.error("connexion %s, serveur injoignable : %s", who.name, type(exc).__name__)
        raise Refused("echec")
    if not isinstance(body, dict) or "id_token" not in body:
        # La reponse dit quoi corriger (secret expire, adresse de retour...). Elle ne contient pas de secret.
        why = (body.get("error_description") or body.get("error")) if isinstance(body, dict) else body
        log.error("connexion %s, echange refuse : %s", who.name, str(why)[:300])
        raise Refused("echec")
    return body["id_token"]


@lru_cache(maxsize=2)
def _keys(url: str) -> jwt.PyJWKClient:
    return jwt.PyJWKClient(url, timeout=15)


def _claims(who: Provider, token: str, nonce: str) -> dict:
    try:
        key = _keys(who.keys).get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], audience=who.client_id, issuer=list(who.issuers),
                            leeway=60, options={"require": ["exp", "iat", "iss", "aud", "nonce", who.subject]})
    except jwt.PyJWTError as exc:
        log.error("connexion %s, jeton refuse : %s", who.name, exc)
        raise Refused("echec")
    if not secrets.compare_digest(str(claims["nonce"]).encode(), nonce.encode()):
        log.error("connexion %s, jeton refuse : nonce inattendu", who.name)
        raise Refused("echec")
    return claims
