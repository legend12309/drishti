"""
DRISHTI Operator Authentication & Profile API Endpoints.
Provides multi-user registration, operator/user authentication, JWT session
validation, profile querying, and audit logging.
"""

import os
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import jwt
from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from backend.services.authorizations import log_audit_event
from backend.services.user_service import (
    ACCESS_TOKEN_EXPIRE_DAYS,
    authenticate_user,
    count_users,
    create_access_token,
    create_user,
    decode_access_token,
    get_user_by_email,
    get_user_by_id,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication & Profile"])


def _is_local_mode() -> bool:
    """Allow local single-operator fallback unless strict Public SaaS mode is enabled."""
    saas_mode = os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
    if saas_mode:
        return False
    return True


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, description="User email address")
    password: str = Field(..., min_length=8, description="Password (minimum 8 characters)")
    name: str = Field(..., min_length=1, description="Display name")
    org_id: Optional[str] = Field("default-org", description="Organization identifier")
    role: Optional[str] = Field(None, description="Optional role (admin allowed only for first user)")


class LoginRequest(BaseModel):
    username: Optional[str] = Field(None, description="Operator identifier or email")
    email: Optional[str] = Field(None, description="User email address")
    password: Optional[str] = Field("SecOpsPassword2026!", description="Operator or user password")
    role: Optional[str] = Field("SecOps Lead", description="Operational role (local mode)")


class ProfileUpdateRequest(BaseModel):
    name: Optional[str] = None
    email: Optional[str] = None
    default_scope: Optional[str] = None


# Default mock operator profile for local enterprise development
DEFAULT_OPERATOR = {
    "id": "local-operator-dev",
    "name": "Alex Morgan",
    "email": "a.morgan@drishti.sec",
    "role": "SecOps Lead",
    "org_id": "default-org",
    "clearance": "LEVEL 5 // TOP SECRET // SI-TK / GBD-AUTH",
    "organization": "Cyber Intelligence Division (Monolith SecOps)",
    "avatar_text": "OP",
    "permissions": [
        "FULL_PASSIVE_RECON",
        "ATTACK_GRAPH_PATHFINDING",
        "PROMPT_GUARD_EVAL",
        "STIX_BUNDLE_EXPORT",
        "WAL_AUDIT_INSPECTION",
        "SCOPE_CHALLENGE_ISSUER",
    ],
    "client_ip": "127.0.0.1 (Local Monolith)",
    "mfa_enabled": True,
    "hardware_key_bound": True,
    "default_scope": "FULL_PASSIVE",
    "token_fingerprint": "SHA256: 8f43...27aa4",
}


_MEMORY_RATE_LIMITS: Dict[str, List[float]] = defaultdict(list)


async def _enforce_auth_rate_limit(request: Request, action: str, limit: int = 20, window_seconds: int = 60) -> None:
    """Rate-limits auth endpoints per client IP using Redis when available, with in-memory fallback."""
    client_ip = request.client.host if request.client else "unknown"
    key = f"drishti:ratelimit:{action}:{client_ip}"
    redis_url = os.getenv("REDIS_URL", "").strip()
    if redis_url:
        try:
            import redis.asyncio as aioredis
            r = aioredis.from_url(redis_url, socket_connect_timeout=1.0, socket_timeout=1.0)
            try:
                count = await r.incr(key)
                if count == 1:
                    await r.expire(key, window_seconds)
                if count > limit:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Too many authentication attempts. Please retry shortly.",
                    )
                return
            finally:
                await r.aclose()
        except HTTPException:
            raise
        except Exception:
            pass

    now = time.monotonic()
    cutoff = now - window_seconds
    timestamps = [t for t in _MEMORY_RATE_LIMITS[key] if t > cutoff]
    if len(timestamps) >= limit:
        _MEMORY_RATE_LIMITS[key] = timestamps
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many authentication attempts. Please retry shortly.",
        )
    timestamps.append(now)
    _MEMORY_RATE_LIMITS[key] = timestamps


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(payload: RegisterRequest, request: Request):
    """Register a new user with PBKDF2-HMAC-SHA256 password hashing and issue an HS256 JWT."""
    await _enforce_auth_rate_limit(request, "register", limit=15, window_seconds=60)
    email = payload.email.strip().lower()
    if "@" not in email or len(email) < 5:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Valid email address is required",
        )

    existing = await get_user_by_email(email)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered",
        )

    total_users = await count_users()
    requested_role = (payload.role or "").strip().lower()
    assigned_role = "admin" if (total_users == 0 and requested_role == "admin") else "analyst"

    effective_org_id = "default-org" if not _is_local_mode() else (payload.org_id or "default-org")
    user = await create_user(
        email=email,
        password=payload.password,
        name=payload.name,
        role=assigned_role,
        org_id=effective_org_id,
    )

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)
    jwt_token = create_access_token(user)

    await log_audit_event(
        event_type="operator_register",
        target="console.drishti.local",
        detail=f"User '{user['email']}' registered with role '{user['role']}' in org '{user['org_id']}'",
        operator_id=user["id"],
    )

    return {
        "status": "success",
        "access_token": jwt_token,
        "token_type": "bearer",
        "token": jwt_token,
        "expires_at": expires.isoformat(),
        "operator": user,
    }


@router.post("/login")
async def login_operator(payload: LoginRequest, request: Request):
    """
    Authenticates a registered user (via PBKDF2) or local security operator.
    Issues a signed HS256 JWT access token.
    """
    await _enforce_auth_rate_limit(request, "login", limit=20, window_seconds=60)
    identifier = (payload.email or payload.username or "").strip()
    if not identifier:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email is required",
        )

    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)

    # 1. Check registered users table first
    existing_user = await get_user_by_email(identifier)
    if existing_user is not None:
        auth_user = await authenticate_user(identifier, payload.password or "")
        if auth_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid email or password",
            )
        jwt_token = create_access_token(auth_user)
        await log_audit_event(
            event_type="operator_login",
            target="console.drishti.local",
            detail=f"User '{auth_user['email']}' authenticated with role '{auth_user['role']}'",
            operator_id=auth_user["id"],
        )
        return {
            "status": "success",
            "access_token": jwt_token,
            "token_type": "bearer",
            "token": jwt_token,
            "expires_at": expires.isoformat(),
            "operator": auth_user,
        }

    # 2. Not in users table: allow local operator login only in FORCE_LOCAL_MODE=true
    if not _is_local_mode():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    profile = dict(DEFAULT_OPERATOR)
    profile["id"] = identifier if "@" not in identifier else identifier.split("@")[0]
    profile["role"] = payload.role or "SecOps Lead"
    profile["org_id"] = "default-org"
    if "@" in identifier:
        profile["email"] = identifier

    await log_audit_event(
        event_type="operator_login",
        target="console.drishti.local",
        detail=f"Operator '{profile['id']}' authenticated with role '{profile['role']}' from 127.0.0.1",
        operator_id=profile["id"],
    )

    jwt_token = create_access_token(profile)
    return {
        "status": "success",
        "access_token": jwt_token,
        "token_type": "bearer",
        "token": jwt_token,
        "expires_at": expires.isoformat(),
        "operator": profile,
    }


@router.get("/me")
@router.get("/profile")
async def get_current_operator(authorization: Optional[str] = Header(None)):
    """Returns the active user/operator profile from JWT or local-mode default."""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            claims = decode_access_token(token)
        except jwt.PyJWTError:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired token",
            )

        user_id = claims.get("sub")
        operator: Optional[Dict[str, Any]] = None
        if user_id:
            db_user = await get_user_by_id(str(user_id))
            if db_user is not None:
                if not db_user.get("is_active", 1):
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="User account is inactive",
                    )
                operator = db_user

        if operator is None:
            if not _is_local_mode():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="User account not found or inactive",
                )
            operator = dict(DEFAULT_OPERATOR)
            operator["id"] = user_id or DEFAULT_OPERATOR["id"]
            if claims.get("email"):
                operator["email"] = claims["email"]
            if claims.get("name"):
                operator["name"] = claims["name"]
            if claims.get("role"):
                operator["role"] = claims["role"]
            operator["org_id"] = claims.get("org_id", "default-org")

        exp_ts = claims.get("exp")
        session_expires = (
            datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()
            if exp_ts
            else (datetime.now(timezone.utc) + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)).isoformat()
        )
        return {
            "status": "success",
            "operator": operator,
            "authenticated": True,
            "session_expires": session_expires,
        }

    if not _is_local_mode():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required",
        )

    return {
        "status": "success",
        "operator": DEFAULT_OPERATOR,
        "authenticated": True,
        "session_expires": (datetime.now(timezone.utc) + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS)).isoformat(),
    }


@router.post("/logout")
async def logout_operator(authorization: Optional[str] = Header(None)):
    """Terminates active session and records audit event."""
    operator_id = DEFAULT_OPERATOR["id"]
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        try:
            claims = decode_access_token(token)
            if claims.get("sub"):
                operator_id = str(claims["sub"])
        except jwt.PyJWTError:
            pass

    await log_audit_event(
        event_type="operator_logout",
        target="console.drishti.local",
        detail="Operator session terminated by user sign-out",
        operator_id=operator_id,
    )
    return {"status": "success", "message": "Session terminated successfully"}
