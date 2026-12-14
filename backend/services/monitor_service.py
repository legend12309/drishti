"""
DRISHTI Scheduled Monitoring & Webhook Alerting Service.
Manages recurring target perimeter monitors and delivers SSRF-safe webhook alerts.
"""

import ipaddress
import logging
import socket
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import httpx

from backend.db.database import db_queue, get_db
from backend.services.report_engine import synthesize_text_report
from backend.services.scope import (
    PERMITTED_SCOPES,
    normalize_domain,
    validate_destination_ip,
)

logger = logging.getLogger("drishti.monitor_service")

_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata",
}


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def validate_webhook_url(webhook_url: str) -> str:
    """
    Validates that webhook_url uses http/https and does not target localhost,
    link-local metadata endpoints, or private RFC1918/loopback IP ranges (SSRF protection).
    """
    if not webhook_url or not isinstance(webhook_url, str):
        raise ValueError("Webhook URL cannot be empty.")

    cleaned = webhook_url.strip()
    parsed = urlparse(cleaned)

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Webhook URL must use http:// or https:// scheme.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Webhook URL must include a valid hostname.")

    host_lower = hostname.strip().lower().rstrip(".")
    if host_lower in _BLOCKED_HOSTNAMES or host_lower.endswith((".local", ".internal")):
        raise ValueError(f"Webhook target hostname '{hostname}' is blocked (SSRF protection).")

    # Check IP literal directly
    try:
        ipaddress.ip_address(host_lower)
        ok, err = validate_destination_ip(host_lower, allow_lab=False)
        if not ok:
            raise ValueError(err or f"Webhook IP '{host_lower}' is blocked (SSRF protection).")
        return cleaned
    except ValueError as exc:
        # Distinguish between "not an IP literal" vs "blocked IP literal"
        if "SSRF" in str(exc) or "private" in str(exc) or "link-local" in str(exc) or "loopback" in str(exc) or "multicast" in str(exc) or "reserved" in str(exc):
            raise

    # Resolve DNS if available and verify none of the resolved IPs are private/loopback/metadata
    try:
        addr_info = socket.getaddrinfo(host_lower, None)
        for family, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ok, err = validate_destination_ip(ip_str, allow_lab=False)
            if not ok:
                raise ValueError(err or f"Webhook hostname '{host_lower}' resolves to blocked IP '{ip_str}'.")
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve webhook hostname '{host_lower}': {exc}") from exc

    return cleaned


def _row_to_dict(row: Any) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "target_domain": row["target_domain"],
        "interval_hours": int(row["interval_hours"]),
        "scope": row["scope"],
        "webhook_url": row["webhook_url"],
        "enabled": bool(row["enabled"]),
        "last_run_at": row["last_run_at"],
        "last_status": row["last_status"],
        "last_findings_count": int(row["last_findings_count"] or 0),
        "created_at": row["created_at"],
    }


async def ensure_monitors_table() -> None:
    """Creates the scheduled_monitors table if it does not already exist."""
    await db_queue.execute_write(
        """
        CREATE TABLE IF NOT EXISTS scheduled_monitors (
            id TEXT PRIMARY KEY,
            target_domain TEXT NOT NULL,
            interval_hours INTEGER NOT NULL DEFAULT 24,
            scope TEXT NOT NULL DEFAULT 'PASSIVE_OSINT',
            webhook_url TEXT,
            enabled INTEGER NOT NULL DEFAULT 1,
            last_run_at TEXT,
            last_status TEXT,
            last_findings_count INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
        """
    )


async def create_monitor(
    target_domain: str,
    interval_hours: int = 24,
    scope: str = "PASSIVE_OSINT",
    webhook_url: Optional[str] = None,
    enabled: bool = True,
) -> Dict[str, Any]:
    """Creates and persists a new scheduled monitor."""
    await ensure_monitors_table()

    norm_domain = normalize_domain(target_domain)
    norm_scope = (scope or "PASSIVE_OSINT").strip().upper()
    if norm_scope not in PERMITTED_SCOPES:
        raise ValueError(f"Unsupported scope '{scope}'. Must be one of: {', '.join(PERMITTED_SCOPES.keys())}")

    if interval_hours < 1 or interval_hours > 8760:
        raise ValueError("interval_hours must be between 1 and 8760.")

    validated_webhook: Optional[str] = None
    if webhook_url is not None and webhook_url.strip():
        validated_webhook = validate_webhook_url(webhook_url)

    monitor_id = f"mon-{uuid.uuid4().hex[:12]}"
    created_at = _utc_now_iso()
    enabled_int = 1 if enabled else 0

    await db_queue.execute_write(
        """
        INSERT INTO scheduled_monitors (
            id, target_domain, interval_hours, scope, webhook_url,
            enabled, last_run_at, last_status, last_findings_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, 0, ?)
        """,
        (monitor_id, norm_domain, interval_hours, norm_scope, validated_webhook, enabled_int, created_at),
    )

    monitor = await get_monitor(monitor_id)
    if not monitor:
        raise RuntimeError("Failed to retrieve newly created monitor.")
    return monitor


async def list_monitors() -> List[Dict[str, Any]]:
    """Returns all scheduled monitors ordered by creation time descending."""
    await ensure_monitors_table()
    async with get_db() as db:
        async with db.execute(
            """
            SELECT id, target_domain, interval_hours, scope, webhook_url,
                   enabled, last_run_at, last_status, last_findings_count, created_at
            FROM scheduled_monitors
            ORDER BY created_at DESC
            """
        ) as cur:
            rows = await cur.fetchall()
            return [_row_to_dict(r) for r in rows]


async def get_monitor(monitor_id: str) -> Optional[Dict[str, Any]]:
    """Retrieves a single scheduled monitor by ID."""
    await ensure_monitors_table()
    async with get_db() as db:
        async with db.execute(
            """
            SELECT id, target_domain, interval_hours, scope, webhook_url,
                   enabled, last_run_at, last_status, last_findings_count, created_at
            FROM scheduled_monitors
            WHERE id = ?
            """,
            (monitor_id,),
        ) as cur:
            row = await cur.fetchone()
            return _row_to_dict(row) if row else None


async def toggle_monitor(monitor_id: str, enabled: bool) -> Optional[Dict[str, Any]]:
    """Enables or disables a scheduled monitor."""
    existing = await get_monitor(monitor_id)
    if not existing:
        return None
    await db_queue.execute_write(
        "UPDATE scheduled_monitors SET enabled = ? WHERE id = ?",
        (1 if enabled else 0, monitor_id),
    )
    return await get_monitor(monitor_id)


async def update_monitor(
    monitor_id: str,
    enabled: Optional[bool] = None,
    interval_hours: Optional[int] = None,
    webhook_url: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Updates enabled state, interval_hours, and/or webhook_url on an existing monitor."""
    existing = await get_monitor(monitor_id)
    if not existing:
        return None

    new_enabled = existing["enabled"] if enabled is None else bool(enabled)
    new_interval = existing["interval_hours"] if interval_hours is None else interval_hours
    if new_interval < 1 or new_interval > 8760:
        raise ValueError("interval_hours must be between 1 and 8760.")

    new_webhook = existing["webhook_url"]
    if webhook_url is not None:
        cleaned = webhook_url.strip()
        new_webhook = validate_webhook_url(cleaned) if cleaned else None

    await db_queue.execute_write(
        """
        UPDATE scheduled_monitors
        SET enabled = ?, interval_hours = ?, webhook_url = ?
        WHERE id = ?
        """,
        (1 if new_enabled else 0, new_interval, new_webhook, monitor_id),
    )
    return await get_monitor(monitor_id)


async def delete_monitor(monitor_id: str) -> bool:
    """Deletes a scheduled monitor by ID. Returns True if it existed."""
    existing = await get_monitor(monitor_id)
    if not existing:
        return False
    await db_queue.execute_write("DELETE FROM scheduled_monitors WHERE id = ?", (monitor_id,))
    return True


async def send_webhook_alert(webhook_url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """
    Delivers a JSON alert payload to webhook_url using httpx.AsyncClient(timeout=5.0).
    Validates against SSRF (blocks localhost, private, and cloud metadata IPs).
    """
    validated_url = validate_webhook_url(webhook_url)

    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        response = await client.post(
            validated_url,
            json=payload,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "DRISHTI-Monitor/1.0",
            },
        )
        return {
            "sent": True,
            "status_code": response.status_code,
            "ok": 200 <= response.status_code < 300,
        }


async def run_monitor_once(monitor_id: str) -> Optional[Dict[str, Any]]:
    """
    Executes a single passive/authorized check for monitor_id via synthesize_text_report,
    updates last_run_at/last_status/last_findings_count, and triggers send_webhook_alert
    if webhook_url is configured.
    """
    monitor = await get_monitor(monitor_id)
    if not monitor:
        return None

    run_at = _utc_now_iso()
    findings_count = 0
    status_str = "completed"
    report_summary: Dict[str, Any] = {}
    error_detail: Optional[str] = None

    try:
        report = await synthesize_text_report(
            target=monitor["target_domain"],
            scan_id="latest",
        )
        report_summary = report.get("summary", {})
        findings_count = int(report_summary.get("confirmed_vulns_count", 0)) + int(
            report_summary.get("correlated_vulns_count", 0)
        )
    except Exception as exc:
        logger.error("Monitor %s execution failed: %s", monitor_id, exc)
        status_str = "failed"
        error_detail = str(exc)

    await db_queue.execute_write(
        """
        UPDATE scheduled_monitors
        SET last_run_at = ?, last_status = ?, last_findings_count = ?
        WHERE id = ?
        """,
        (run_at, status_str, findings_count, monitor_id),
    )

    webhook_result: Optional[Dict[str, Any]] = None
    if monitor.get("webhook_url"):
        payload = {
            "event": "drishti.monitor.run",
            "monitor_id": monitor_id,
            "target_domain": monitor["target_domain"],
            "scope": monitor["scope"],
            "status": status_str,
            "findings_count": findings_count,
            "summary": report_summary,
            "run_at": run_at,
        }
        if error_detail:
            payload["error"] = error_detail
        try:
            webhook_result = await send_webhook_alert(monitor["webhook_url"], payload)
        except Exception as exc:
            logger.warning("Webhook delivery failed for monitor %s: %s", monitor_id, exc)
            webhook_result = {"sent": False, "error": str(exc)}

    updated = await get_monitor(monitor_id)
    return {
        "monitor": updated,
        "run_at": run_at,
        "status": status_str,
        "findings_count": findings_count,
        "summary": report_summary,
        "webhook_result": webhook_result,
        **({"error": error_detail} if error_detail else {}),
    }
