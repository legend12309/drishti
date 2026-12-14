"""
DRISHTI Multi-User Authentication, Password Hashing & JWT Service.
Provides SQLite + PostgreSQL compatible user persistence, PBKDF2-HMAC-SHA256
password hashing (stdlib only, PyInstaller-safe), and HS256 JWT tokens.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt

from backend.db.database import db_queue, get_db

JWT_ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_DAYS = 7
PBKDF2_ITERATIONS = 200_000
_INSECURE_JWT_SECRETS = {
    "",
    "drishti-local-dev-secret-key",
    "drishti-change-in-production",
    "change-this-to-a-32-character-random-secret-key",
}


_EPHEMERAL_LOCAL_JWT_SECRET = secrets.token_urlsafe(32)


def _get_jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET", "").strip()
    saas_mode = os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
    if saas_mode and secret in _INSECURE_JWT_SECRETS:
        raise RuntimeError("Insecure or missing JWT_SECRET in DRISHTI_PUBLIC_SAAS_MODE=true")
    if secret:
        return secret
    return _EPHEMERAL_LOCAL_JWT_SECRET


async def ensure_users_table() -> None:
    """Create the users table and indexes if they do not already exist."""
    await db_queue.execute_write(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'analyst',
            org_id TEXT NOT NULL DEFAULT 'default-org',
            is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        )
        """
    )
    await db_queue.execute_write(
        "CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)"
    )
    await db_queue.execute_write(
        "CREATE INDEX IF NOT EXISTS idx_users_org_id ON users(org_id)"
    )


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte hex salt."""
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a plaintext password against a stored PBKDF2-HMAC-SHA256 hash."""
    if not password or not stored_hash:
        return False
    try:
        algo, iter_str, salt, expected_hex = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            iterations,
        )
        return hmac.compare_digest(dk.hex(), expected_hex)
    except (ValueError, TypeError):
        return False


def _row_to_user_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "email": row["email"],
        "name": row["name"],
        "role": row["role"],
        "org_id": row["org_id"],
        "is_active": row["is_active"],
        "created_at": row["created_at"],
    }


async def create_user(
    email: str,
    password: str,
    name: str,
    role: str = "analyst",
    org_id: str = "default-org",
) -> Dict[str, Any]:
    """Create a new user in the database and return their public profile dict."""
    await ensure_users_table()
    normalized_email = email.strip().lower()
    clean_name = name.strip()
    clean_org = (org_id or "default-org").strip() or "default-org"
    clean_role = (role or "analyst").strip() or "analyst"
    user_id = f"usr-{uuid.uuid4().hex[:12]}"
    created_at = datetime.now(timezone.utc).isoformat()
    password_hash = hash_password(password)

    await db_queue.execute_write(
        """
        INSERT INTO users (id, email, name, password_hash, role, org_id, is_active, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (user_id, normalized_email, clean_name, password_hash, clean_role, clean_org, 1, created_at),
    )

    return {
        "id": user_id,
        "email": normalized_email,
        "name": clean_name,
        "role": clean_role,
        "org_id": clean_org,
        "is_active": 1,
        "created_at": created_at,
    }


async def get_user_by_email(email: str) -> Optional[Dict[str, Any]]:
    """Fetch a user's public profile by email, or None if not found."""
    await ensure_users_table()
    normalized_email = email.strip().lower()
    async with get_db() as db:
        async with db.execute(
            "SELECT id, email, name, role, org_id, is_active, created_at FROM users WHERE email = ?",
            (normalized_email,),
        ) as cursor:
            row = await cursor.fetchone()
            return _row_to_user_dict(row) if row is not None else None


async def get_user_by_id(user_id: str) -> Optional[Dict[str, Any]]:
    """Fetch a user's public profile by ID, or None if not found."""
    await ensure_users_table()
    async with get_db() as db:
        async with db.execute(
            "SELECT id, email, name, role, org_id, is_active, created_at FROM users WHERE id = ?",
            (user_id,),
        ) as cursor:
            row = await cursor.fetchone()
            return _row_to_user_dict(row) if row is not None else None


async def count_users() -> int:
    """Return total number of registered users."""
    await ensure_users_table()
    async with get_db() as db:
        async with db.execute("SELECT COUNT(*) FROM users") as cursor:
            row = await cursor.fetchone()
            return int(row[0]) if row is not None else 0


async def authenticate_user(email: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify user credentials against the database and return public user dict or None."""
    await ensure_users_table()
    normalized_email = email.strip().lower()
    async with get_db() as db:
        async with db.execute(
            "SELECT id, email, name, password_hash, role, org_id, is_active, created_at FROM users WHERE email = ?",
            (normalized_email,),
        ) as cursor:
            row = await cursor.fetchone()
            if row is None:
                return None
            if not row["is_active"]:
                return None
            if not verify_password(password, row["password_hash"]):
                return None
            return _row_to_user_dict(row)


def create_access_token(
    user_dict: Dict[str, Any],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """Issue a signed HS256 JWT access token for the given user/operator dict."""
    now = datetime.now(timezone.utc)
    exp = now + (expires_delta or timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS))
    payload = {
        "sub": str(user_dict.get("id", "")),
        "email": user_dict.get("email", ""),
        "name": user_dict.get("name", ""),
        "role": user_dict.get("role", "analyst"),
        "org_id": user_dict.get("org_id", "default-org"),
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, _get_jwt_secret(), algorithm=JWT_ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and verify an HS256 JWT access token."""
    return jwt.decode(
        token,
        _get_jwt_secret(),
        algorithms=[JWT_ALGORITHM],
        options={"require": ["exp", "sub"]},
    )
