import os
from typing import Any, Callable, Dict

import jwt
from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.services.user_service import decode_access_token, get_user_by_id

security = HTTPBearer(auto_error=False)


def is_public_saas_mode() -> bool:
    return os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on")


async def verify_consent_token(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> Dict[str, Any]:
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required",
        )
    try:
        return decode_access_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(security),
) -> Dict[str, Any]:
    """Strict JWT authentication dependency returning the active user or operator profile."""
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication token required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        payload = decode_access_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user_id = payload.get("sub")
    if user_id:
        db_user = await get_user_by_id(str(user_id))
        if db_user is not None:
            if not db_user.get("is_active", 1):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="User account is inactive",
                )
            return db_user

    if os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return {
        "id": user_id or "",
        "email": payload.get("email", ""),
        "name": payload.get("name", ""),
        "role": payload.get("role", "analyst"),
        "org_id": payload.get("org_id", "default-org"),
    }


def require_role(*roles: str) -> Callable[..., Any]:
    """RBAC dependency factory enforcing that the authenticated user holds one of the allowed roles."""
    allowed = {r.strip().lower() for r in roles if r and r.strip()}

    async def _role_guard(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        user_role = str(current_user.get("role", "")).strip().lower()
        if allowed and user_role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Insufficient permissions. Required role: {', '.join(roles)}",
            )
        return current_user

    return _role_guard


def require_saas_role(*roles: str) -> Callable[..., Any]:
    """Enforces JWT + RBAC when DRISHTI_PUBLIC_SAAS_MODE=true; allows local operator fallback otherwise."""
    allowed = {r.strip().lower() for r in roles if r and r.strip()}

    async def _saas_role_guard(
        credentials: HTTPAuthorizationCredentials = Security(security),
    ) -> Dict[str, Any]:
        if is_public_saas_mode() or (credentials and credentials.credentials):
            current_user = await get_current_user(credentials)
            user_role = str(current_user.get("role", "")).strip().lower()
            if allowed and user_role not in allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Insufficient permissions. Required role: {', '.join(roles)}",
                )
            return current_user
        return {
            "id": "local-operator-dev",
            "email": "a.morgan@drishti.sec",
            "name": "Alex Morgan",
            "role": "admin",
            "org_id": "default-org",
        }

    return _saas_role_guard
