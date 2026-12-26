"""Utilisateurs et perimetres par equipe.

Un seul mot de passe partage ne dit pas qui a patche quoi, et une equipe data
n'a pas le meme perimetre qu'une equipe dev. Ce module pose le minimum : des
comptes, un role, une equipe, et un inventaire par equipe.

Mots de passe : PBKDF2-HMAC-SHA256, 200 000 iterations, sel aleatoire. Aucune
dependance externe, et pas de mot de passe en clair nulle part.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets

from . import db, util

log = logging.getLogger(__name__)

ROLES = ("admin", "member")
PENDING = "pending"  # compte demande, pas encore accepte : aucune session possible
MAX_PENDING = 50
ITERATIONS = 200_000


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), ITERATIONS)
    return "pbkdf2$%s$%s" % (salt, digest.hex())


def verify_password(password: str, stored: str) -> bool:
    try:
        _scheme, salt, _digest = stored.split("$", 2)
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(password, salt), stored)


def create_user(con, username: str, password: str, display_name: str = "",
                role: str = "member", team: str = "") -> dict:
    if role not in ROLES:
        raise ValueError("role inconnu : %s" % role)
    if len(password) < 8:
        raise ValueError("mot de passe trop court (8 caractères minimum)")
    con.execute(
        "INSERT INTO users (username, display_name, password_hash, role, team, created_at) "
        "VALUES (?,?,?,?,?,?)",
        (username.strip().lower(), display_name or username, hash_password(password),
         role, team, util.iso(util.now_utc())))
    con.commit()
    return {"username": username.strip().lower(), "role": role, "team": team}


def request_account(con, username: str, password: str, display_name: str = "") -> None:
    """Compte demande depuis l'ecran de connexion. Un administrateur l'accepte ou le refuse."""
    if con.execute("SELECT COUNT(*) FROM users WHERE role = ?", (PENDING,)).fetchone()[0] >= MAX_PENDING:
        raise ValueError("trop de demandes en attente, préviens un administrateur")
    create_user(con, username, password, display_name)
    con.execute("UPDATE users SET role = ? WHERE username = ?", (PENDING, username.strip().lower()))
    con.commit()


SUBJECTS = {"entra": "entra_oid", "google": "google_sub"}


def from_sso(con, provider: str, identity: dict) -> tuple[dict, bool]:
    """Compte Gardiave d'une personne connectee par Entra ID ou Google, cree a sa premiere visite.

    On la reconnait a son identifiant chez le fournisseur, jamais a son nom : un compte du meme
    nom venu d'ailleurs n'est pas a elle. Rend le compte et s'il vient d'etre cree.
    """
    column = SUBJECTS[provider]
    known = con.execute("SELECT username, role FROM users WHERE %s = ?" % column, (identity["subject"],)).fetchone()
    taken = con.execute("SELECT 1 FROM users WHERE username = ? AND %s IS NOT ?" % column,
                        (identity["username"], identity["subject"])).fetchone()
    if taken or identity["username"] == "admin":
        raise ValueError("un autre compte porte déjà l'identifiant %s" % identity["username"])
    role = identity["role"] or (known["role"] if known else PENDING)
    if known:
        con.execute("UPDATE users SET username = ?, display_name = ?, role = ? WHERE %s = ?" % column,
                    (identity["username"], identity["name"], role, identity["subject"]))
        # Le role vient d'etre relu chez Microsoft : les sessions ouvertes avec l'ancien tombent.
        con.execute("DELETE FROM sessions WHERE username = ? AND (role <> ? OR username <> ?)",
                    (known["username"], role, identity["username"]))
    else:
        if role == PENDING and con.execute("SELECT COUNT(*) FROM users WHERE role = ?",
                                           (PENDING,)).fetchone()[0] >= MAX_PENDING:
            raise ValueError("trop de demandes en attente")
        con.execute("INSERT INTO users (username, display_name, password_hash, role, %s, created_at) "
                    "VALUES (?,?,'',?,?,?)" % column, (identity["username"], identity["name"], role,
                                                       identity["subject"], util.iso(util.now_utc())))
    con.commit()
    return {"username": identity["username"], "role": role, "name": identity["name"]}, not known


def authenticate(con, username: str, password: str) -> dict | None:
    row = con.execute("SELECT * FROM users WHERE username = ?",
                      (username.strip().lower(),)).fetchone()
    if row is None or not verify_password(password, row["password_hash"]):
        return None
    return {"username": row["username"], "display_name": row["display_name"],
            "role": row["role"], "team": row["team"]}


def list_users(con) -> list[dict]:
    rows = con.execute("SELECT username, display_name, role, team, created_at, CASE WHEN entra_oid IS NOT NULL THEN 'entra' "
                       "WHEN google_sub IS NOT NULL THEN 'google' ELSE 'local' END AS source FROM users "
                       "ORDER BY username").fetchall()
    return [dict(row) for row in rows]


def update_user(con, username: str, role: str = "", password: str = "") -> bool:
    """Change le role ou le mot de passe. Les sessions ouvertes tombent : elles portent l'ancien role."""
    username = username.strip().lower()
    if role and role not in ROLES:
        raise ValueError("rôle inconnu : %s" % role)
    if password and len(password) < 8:
        raise ValueError("mot de passe trop court (8 caractères minimum)")
    row = con.execute("SELECT entra_oid, google_sub FROM users WHERE username = ?", (username,)).fetchone()
    if row is None:
        return False
    if row["entra_oid"]:
        raise ValueError("compte Entra ID : son rôle et son mot de passe se changent chez Microsoft")
    if row["google_sub"] and password:
        raise ValueError("compte Google : il n'a pas de mot de passe ici")
    if role:
        con.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
    if password:
        con.execute("UPDATE users SET password_hash = ? WHERE username = ?", (hash_password(password), username))
    con.execute("DELETE FROM sessions WHERE username = ?", (username,))
    con.commit()
    return True


def delete_user(con, username: str) -> bool:
    cur = con.execute("DELETE FROM users WHERE username = ?", (username.strip().lower(),))
    con.commit()
    return cur.rowcount > 0


def user_count(con) -> int:
    return con.execute("SELECT COUNT(*) FROM users").fetchone()[0]


# --- perimetre par equipe --------------------------------------------------

def team_scope(con, team: str) -> list[str]:
    rows = con.execute("SELECT techno FROM team_inventory WHERE team = ? ORDER BY techno",
                       (team,)).fetchall()
    return [row["techno"] for row in rows]


def set_team_scope(con, team: str, technos: list[str]) -> int:
    con.execute("DELETE FROM team_inventory WHERE team = ?", (team,))
    con.executemany(
        "INSERT OR IGNORE INTO team_inventory (team, techno, added_at) VALUES (?,?,?)",
        [(team, t, util.iso(util.now_utc())) for t in technos if t])
    con.commit()
    return len(technos)


def teams(con) -> list[dict]:
    rows = con.execute(
        "SELECT team, COUNT(*) AS n FROM team_inventory WHERE team IS NOT NULL "
        "GROUP BY team ORDER BY team").fetchall()
    return [dict(row) for row in rows]
