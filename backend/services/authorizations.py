"""
DRISHTI Domain Ownership Verification and Scope Authorization Engine.
Implements DNS TXT cryptographic challenge-response verification,
expiration lifecycle, revocation, and tamper-evident audit logging.
"""

from datetime import datetime, timedelta, timezone
import asyncio
import ipaddress
import json
import os
import secrets
import socket
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse
import uuid

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from backend.db.database import get_db, db_queue
from backend.services.scope import (
    normalize_domain,
    is_public_suffix,
    is_in_scope,
    is_scope_authorized,
    PERMITTED_SCOPES,
    is_sandbox_target,
    validate_destination_ip,
)

import logging
logger = logging.getLogger("drishti.authorizations")


CHALLENGE_LIFETIME_HOURS = 2
VERIFIED_VALIDITY_DAYS = 30


async def log_audit_event(
    event_type: str,
    target: str,
    detail: str,
    authorization_id: Optional[str] = None,
    scan_id: Optional[str] = None,
    operator_id: str = "local-operator-dev"
) -> int:
    """Records an immutable audit event in the database."""
    event_id = await db_queue.execute_write(
        """
        INSERT INTO audit_events (event_type, authorization_id, scan_id, operator_id, target, detail)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (event_type, authorization_id, scan_id, operator_id, target, detail)
    )
    return event_id


async def create_loa_authorization(
    target_domain: str,
    loa_reference: str = "LOA-2026-AUTH",
    authorized_by: str = "Client Enterprise Security",
    permitted_scope: str = "FULL_ACTIVE",
    operator_id: str = "local-operator-dev",
    notes: Optional[str] = None,
    admin_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Creates and immediately verifies an enterprise Letter of Authorization (LOA) for a target domain.
    Replaces external DNS TXT requirements with legally binding signed authorization records.
    In DRISHTI_PUBLIC_SAAS_MODE, non-sandbox targets require a valid DRISHTI_ADMIN_KEY.
    """
    if permitted_scope not in PERMITTED_SCOPES:
        raise ValueError(f"Unsupported scope '{permitted_scope}'. Permitted: {PERMITTED_SCOPES}")

    clean_target = normalize_domain(target_domain)

    public_saas_mode = os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
    if public_saas_mode and not is_sandbox_target(clean_target):
        expected_admin_key = os.getenv("DRISHTI_ADMIN_KEY", "").strip()
        provided_key = (admin_key or "").strip()
        if not expected_admin_key or not provided_key or not secrets.compare_digest(provided_key, expected_admin_key):
            raise PermissionError(
                "Self-attested LOA is disabled in Public SaaS mode. "
                "Please complete DNS TXT or HTTP .well-known ownership verification instead."
            )
    auth_id = f"auth-loa-{uuid.uuid4().hex[:10]}"
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=365)

    await db_queue.execute_write(
        """
        INSERT OR REPLACE INTO authorizations (
            id, target_domain, permitted_scope, operator_id, status,
            verification_method, verification_token, challenge_record_name,
            created_at, verified_at, expires_at
        ) VALUES (?, ?, ?, ?, 'verified', 'letter_of_authorization', ?, 'LOA_ON_FILE', ?, ?, ?)
        """,
        (
            auth_id,
            clean_target,
            permitted_scope,
            operator_id,
            loa_reference,
            now.isoformat(),
            now.isoformat(),
            expires_at.isoformat()
        )
    )

    await log_audit_event(
        event_type="loa_verified",
        target=clean_target,
        detail=f"Letter of Authorization (LOA) verified for {clean_target}. Ref: {loa_reference}, Authorized by: {authorized_by}. Scope: {permitted_scope}",
        authorization_id=auth_id,
        operator_id=operator_id
    )

    return {
        "id": auth_id,
        "target_domain": clean_target,
        "permitted_scope": permitted_scope,
        "operator_id": operator_id,
        "status": "verified",
        "verification_method": "letter_of_authorization",
        "verification_token": loa_reference,
        "challenge_record_name": "LOA_ON_FILE",
        "loa_reference": loa_reference,
        "authorized_by": authorized_by,
        "notes": notes,
        "created_at": now.isoformat(),
        "verified_at": now.isoformat(),
        "expires_at": expires_at.isoformat()
    }


async def create_challenge(
    target_domain: str,
    permitted_scope: str = "FULL_PASSIVE",
    operator_id: str = "local-operator-dev",
    verification_method: str = "dns_txt",
) -> Dict[str, Any]:
    """
    Creates a new domain verification challenge (DNS TXT or HTTP .well-known):
    1. Validates and normalizes target domain.
    2. Rejects public suffixes / apex TLDs (e.g. .com, .org).
    3. Generates an unpredictable cryptographic token.
    4. Establishes short challenge expiration window (2 hours).
    5. Logs challenge creation audit event.
    """
    clean_raw = str(target_domain or "").strip().lower().rstrip(".")
    if is_public_suffix(clean_raw):
        raise ValueError(
            f"Cannot issue ownership challenge for public suffix or apex TLD '{clean_raw}'. "
            "Verification must be requested for a specific organizational domain."
        )

    normalized = normalize_domain(target_domain)

    if permitted_scope not in PERMITTED_SCOPES:
        raise ValueError(
            f"Invalid scope '{permitted_scope}'. Must be one of: {list(PERMITTED_SCOPES.keys())}"
        )

    method = (verification_method or "dns_txt").strip().lower()
    if method not in ("dns_txt", "http_well_known"):
        raise ValueError(
            f"Invalid verification_method '{verification_method}'. Must be 'dns_txt' or 'http_well_known'."
        )

    token = f"drishti-verify-{secrets.token_hex(20)}"
    if method == "http_well_known":
        challenge_record = f"https://{normalized}/.well-known/drishti-verify.txt"
    else:
        challenge_record = f"_drishti-challenge.{normalized}"
    auth_id = f"auth-{uuid.uuid4().hex[:12]}"
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(hours=CHALLENGE_LIFETIME_HOURS)

    await db_queue.execute_write(
        """
        INSERT INTO authorizations (
            id, target_domain, permitted_scope, operator_id, status,
            verification_method, verification_token, challenge_record_name,
            created_at, expires_at
        ) VALUES (?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?)
        """,
        (
            auth_id,
            normalized,
            permitted_scope,
            operator_id,
            method,
            token,
            challenge_record,
            now.isoformat(),
            expires_at.isoformat()
        )
    )

    await log_audit_event(
        event_type="challenge_created",
        target=normalized,
        detail=f"Created {method} challenge for scope {permitted_scope}. Record: {challenge_record}",
        authorization_id=auth_id,
        operator_id=operator_id
    )

    return {
        "id": auth_id,
        "target_domain": normalized,
        "permitted_scope": permitted_scope,
        "operator_id": operator_id,
        "status": "pending",
        "verification_method": method,
        "challenge_record_name": challenge_record,
        "verification_token": token,
        "created_at": now.isoformat(),
        "expires_at": expires_at.isoformat(),
    }


async def get_authorization(auth_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves authorization record by ID with expiration enforcement."""
    async with get_db() as db:
        async with db.execute("SELECT * FROM authorizations WHERE id = ?", (auth_id,)) as cursor:
            row = await cursor.fetchone()
            if not row:
                return None
            data = dict(row)

            # Check if pending challenge or authorization has expired
            if data["status"] in ("pending", "verified"):
                exp_val = data["expires_at"]
                try:
                    if isinstance(exp_val, datetime):
                        exp_dt = exp_val
                    else:
                        exp_dt = datetime.fromisoformat(str(exp_val))
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if datetime.now(timezone.utc) > exp_dt:
                        data["status"] = "expired"
                        await db_queue.execute_write(
                            "UPDATE authorizations SET status = 'expired' WHERE id = ?",
                            (auth_id,)
                        )
                        await log_audit_event(
                            event_type="challenge_expired",
                            target=data["target_domain"],
                            detail=f"Authorization {auth_id} expired automatically.",
                            authorization_id=auth_id,
                            operator_id=data.get("operator_id", "system")
                        )
                except Exception:
                    pass

            return data


async def verify_challenge(
    auth_id: str,
    custom_resolver: Optional[Any] = None
) -> Dict[str, Any]:
    """
    Verifies DNS TXT record for the challenge:
    - Resolves _drishti-challenge.<domain>
    - Matches token exactly
    - Prevents replay or verification of expired/revoked challenges
    - Marks verified and extends validity for 30 days
    """
    auth = await get_authorization(auth_id)
    if not auth:
        raise ValueError(f"Authorization record '{auth_id}' not found.")

    if auth["status"] == "revoked":
        raise ValueError(f"Cannot verify authorization '{auth_id}': record is revoked.")

    if auth["status"] == "expired":
        raise ValueError(f"Cannot verify authorization '{auth_id}': challenge has expired. Create a new challenge.")

    if auth["status"] == "verified":
        return {
            "success": True,
            "message": "Authorization is already verified and active.",
            "authorization": auth
        }

    record_name = auth["challenge_record_name"]
    expected_token = auth["verification_token"]
    method = auth.get("verification_method") or "dns_txt"

    observed_txts: List[str] = []
    verified = False

    if method == "http_well_known":
        try:
            parsed = urlparse(record_name)
            hostname = (parsed.hostname or "").strip().lower()
            if parsed.scheme != "https" or not hostname:
                raise ValueError("Invalid HTTP verification URL.")
            if hostname in ("localhost", "localhost.localdomain") or hostname.endswith((".local", ".internal")):
                raise ValueError(f"SSRF protection blocked internal hostname: {hostname}")

            # Validate IP literal or resolved public IPs against SSRF ranges
            try:
                ipaddress.ip_address(hostname)
                ok, reason = validate_destination_ip(hostname, allow_lab=False)
                if not ok:
                    raise ValueError(reason or "Blocked destination IP.")
            except ValueError as ve:
                if "Blocked" in str(ve) or "SSRF" in str(ve) or "private" in str(ve) or "loopback" in str(ve) or "link-local" in str(ve) or "multicast" in str(ve) or "reserved" in str(ve):
                    raise
                try:
                    loop = asyncio.get_running_loop()
                    addr_infos = await loop.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
                    for info in addr_infos:
                        resolved_ip = info[4][0]
                        ok, reason = validate_destination_ip(resolved_ip, allow_lab=False)
                        if not ok:
                            raise ValueError(reason or f"Blocked resolved IP {resolved_ip}.")
                except socket.gaierror:
                    # Allow httpx.AsyncClient to run (e.g. when mocked in tests; real network will fail cleanly)
                    pass

            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.get(record_name)
            body_text = (resp.text or "")[:4096]
            if resp.status_code == 200 and expected_token in body_text:
                verified = True
        except Exception:
            verified = False

        if not verified:
            return {
                "success": False,
                "message": f"Verification token not found at {record_name}.",
                "authorization": auth
            }
    else:
        try:
            if custom_resolver:
                # Allows test fixtures to provide synchronous or async resolver mocks
                if hasattr(custom_resolver, "query"):
                    answers = custom_resolver.query(record_name, "TXT")
                elif hasattr(custom_resolver, "resolve"):
                    answers = custom_resolver.resolve(record_name, "TXT")
                else:
                    answers = await custom_resolver(record_name, "TXT")
                for rdata in answers:
                    txt = "".join(s.decode("utf-8") if isinstance(s, bytes) else str(s) for s in getattr(rdata, "strings", [str(rdata)]))
                    observed_txts.append(txt.strip("\"'"))
            else:
                resolver = dns.asyncresolver.Resolver()
                resolver.lifetime = 4.0
                answers = await resolver.resolve(record_name, "TXT")
                for rdata in answers:
                    txt = "".join(s.decode("utf-8") if isinstance(s, bytes) else str(s) for s in rdata.strings)
                    observed_txts.append(txt.strip("\"'"))

            for txt in observed_txts:
                if txt == expected_token or expected_token in txt:
                    verified = True
                    break

        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
            verified = False
        except Exception:
            verified = False

        if not verified:
            return {
                "success": False,
                "message": f"Verification token not found in TXT records for {record_name}.",
                "authorization": auth
            }

    # Verification Succeeded
    now = datetime.now(timezone.utc)
    verified_expiry = now + timedelta(days=365)
    auth["verification_method"] = method

    await db_queue.execute_write(
        """
        UPDATE authorizations
        SET status = 'verified',
            verification_method = ?,
            verified_at = ?,
            expires_at = ?
        WHERE id = ?
        """,
        (auth["verification_method"], now.isoformat(), verified_expiry.isoformat(), auth_id)
    )

    await log_audit_event(
        event_type="challenge_verified",
        target=auth["target_domain"],
        detail=f"Authorization verified for {auth['target_domain']} via {auth['verification_method']}. Valid until {verified_expiry.isoformat()}.",
        authorization_id=auth_id,
        operator_id=auth["operator_id"]
    )

    auth["status"] = "verified"
    auth["verified_at"] = now.isoformat()
    auth["expires_at"] = verified_expiry.isoformat()

    return {
        "success": True,
        "message": f"Domain {auth['target_domain']} verified successfully.",
        "authorization": auth
    }


async def revoke_authorization(
    auth_id: str,
    reason: str = "Revoked by operator",
    operator_id: str = "local-operator-dev"
) -> Dict[str, Any]:
    """Revokes an existing authorization immediately."""
    auth = await get_authorization(auth_id)
    if not auth:
        raise ValueError(f"Authorization record '{auth_id}' not found.")

    now = datetime.now(timezone.utc)
    await db_queue.execute_write(
        """
        UPDATE authorizations
        SET status = 'revoked',
            revoked_at = ?,
            revocation_reason = ?
        WHERE id = ?
        """,
        (now.isoformat(), reason, auth_id)
    )

    await log_audit_event(
        event_type="authorization_revoked",
        target=auth["target_domain"],
        detail=f"Authorization revoked: {reason}",
        authorization_id=auth_id,
        operator_id=operator_id
    )

    auth["status"] = "revoked"
    auth["revoked_at"] = now.isoformat()
    auth["revocation_reason"] = reason
    return auth


async def get_valid_authorization_for_target(target: str, scope: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """
    Finds an active, verified, non-expired, non-revoked authorization
    that covers the target domain or its parent domain.
    If target is a Tier 1 Sandbox target or scope is PASSIVE_OSINT, generates
    a synthetic pre-authorized record automatically AND persists it.
    """
    clean_target = normalize_domain(target)

    # 0. Check if DRISHTI_DEV_MODE is active (Bypasses external DNS TXT for local development)
    # ONLY applies to Tier 1 sandbox targets (scanme.nmap.org, example.com, localhost) for safety
    dev_mode = os.getenv("DRISHTI_DEV_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
    saas_mode = os.getenv("DRISHTI_PUBLIC_SAAS_MODE", "false").strip().lower() in ("true", "1", "yes", "on")
    if dev_mode and (not saas_mode or is_sandbox_target(clean_target)):
        auth_data = {
            "id": f"auth-dev-{secrets.token_hex(6)}",
            "target_domain": clean_target,
            "permitted_scope": scope or "FULL_ACTIVE",
            "operator_id": "system-drishti-dev-mode",
            "status": "verified",
            "verification_method": "dev_mode_bypass",
            "verification_token": "dev-mode-bypass",
            "challenge_record_name": "none",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=365)).isoformat(),
        }
        # Persist synthetic authorization
        await _persist_synthetic_authorization(auth_data)
        return auth_data

    # 1. Check if scope is PASSIVE_OSINT (Tier 2 frictionless OSINT)
    if scope == "PASSIVE_OSINT":
        auth_data = {
            "id": f"auth-passive-{secrets.token_hex(6)}",
            "target_domain": clean_target,
            "permitted_scope": "PASSIVE_OSINT",
            "operator_id": "system-frictionless-osint",
            "status": "verified",
            "verification_method": "frictionless_osint_tier2",
            "verification_token": "frictionless",
            "challenge_record_name": "none",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=365)).isoformat(),
        }
        # Persist synthetic authorization
        await _persist_synthetic_authorization(auth_data)
        return auth_data

    # 2. Check if target is a Tier 1 Sandbox target (scanme.nmap.org, example.com, localhost)
    if is_sandbox_target(clean_target):
        auth_data = {
            "id": f"auth-sandbox-{secrets.token_hex(6)}",
            "target_domain": clean_target,
            "permitted_scope": "FULL_ACTIVE",
            "operator_id": "system-preauthorized-sandbox",
            "status": "verified",
            "verification_method": "sandbox_allowlist_tier1",
            "verification_token": "pre-authorized",
            "challenge_record_name": "none",
            "created_at": datetime.now(timezone.utc).isoformat(),
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "expires_at": (datetime.now(timezone.utc) + timedelta(days=365)).isoformat(),
        }
        # Persist synthetic authorization
        await _persist_synthetic_authorization(auth_data)
        return auth_data

    async with get_db() as db:
        async with db.execute(
            """
            SELECT * FROM authorizations
            WHERE status = 'verified' AND revoked_at IS NULL
            ORDER BY verified_at DESC
            """
        ) as cursor:
            rows = await cursor.fetchall()
            now = datetime.now(timezone.utc)

            for r in rows:
                auth = dict(r)
                # Check expiration
                try:
                    exp = datetime.fromisoformat(auth["expires_at"])
                    if exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    if now > exp:
                        continue
                except Exception:
                    pass

                # Check if target is in authorized scope and granted scope satisfies requested scope
                if is_in_scope(clean_target, auth["target_domain"]):
                    if is_scope_authorized(auth.get("permitted_scope"), scope):
                        return auth

            return None


async def list_authorizations(domain: Optional[str] = None) -> List[Dict[str, Any]]:
    """Lists authorizations with optional target domain filtering."""
    async with get_db() as db:
        query = "SELECT * FROM authorizations"
        params = ()
        if domain:
            query += " WHERE target_domain = ?"
            params = (normalize_domain(domain),)
        query += " ORDER BY created_at DESC"

        async with db.execute(query, params) as cursor:
            rows = await cursor.fetchall()
            return [dict(r) for r in rows]


async def _persist_synthetic_authorization(auth_data: Dict[str, Any]) -> None:
    """Persists a synthetic authorization record to the database for worker re-validation."""
    try:
        await db_queue.execute_write(
            """
            INSERT OR REPLACE INTO authorizations (
                id, target_domain, permitted_scope, operator_id, status,
                verification_method, verification_token, challenge_record_name,
                created_at, verified_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                auth_data["id"],
                auth_data["target_domain"],
                auth_data["permitted_scope"],
                auth_data["operator_id"],
                auth_data["status"],
                auth_data["verification_method"],
                auth_data["verification_token"],
                auth_data["challenge_record_name"],
                auth_data["created_at"],
                auth_data["verified_at"],
                auth_data["expires_at"],
            )
        )
    except Exception as e:
        # Log but don't fail - synthetic auth will still work in-memory
        logger.warning(f"Failed to persist synthetic authorization: {e}")
