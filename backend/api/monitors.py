"""
DRISHTI Scheduled Monitoring & Webhook Alerting API Router.
"""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from backend.middleware.auth import require_saas_role

from backend.services.monitor_service import (
    create_monitor,
    delete_monitor,
    list_monitors,
    run_monitor_once,
    update_monitor,
)

router = APIRouter(prefix="/api/monitors", tags=["Scheduled Monitors"])


class CreateMonitorRequest(BaseModel):
    target_domain: str = Field(..., description="Target domain to monitor, e.g. example.com")
    interval_hours: int = Field(24, ge=1, le=8760, description="Check interval in hours")
    scope: str = Field("PASSIVE_OSINT", description="Monitoring scope (e.g. PASSIVE_OSINT, FULL_PASSIVE)")
    webhook_url: Optional[str] = Field(None, description="Optional HTTP/HTTPS webhook URL for alerts")


class UpdateMonitorRequest(BaseModel):
    enabled: Optional[bool] = Field(None, description="Enable or disable the monitor")
    interval_hours: Optional[int] = Field(None, ge=1, le=8760, description="Updated check interval in hours")
    webhook_url: Optional[str] = Field(None, description="Updated webhook URL (empty string clears it)")


@router.get("")
async def list_monitors_endpoint(
    _current_user: Dict[str, Any] = Depends(require_saas_role("admin", "operator", "analyst")),
) -> Dict[str, Any]:
    """Lists all scheduled monitors."""
    monitors: List[Dict[str, Any]] = await list_monitors()
    return {"monitors": monitors, "count": len(monitors)}


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_monitor_endpoint(
    req: CreateMonitorRequest,
    _current_user: Dict[str, Any] = Depends(require_saas_role("admin", "operator", "analyst")),
) -> Dict[str, Any]:
    """Creates a new scheduled monitor."""
    try:
        monitor = await create_monitor(
            target_domain=req.target_domain,
            interval_hours=req.interval_hours,
            scope=req.scope,
            webhook_url=req.webhook_url,
        )
        return {"status": "created", "monitor": monitor}
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )


@router.patch("/{monitor_id}")
async def update_monitor_endpoint(
    monitor_id: str,
    req: UpdateMonitorRequest,
    _current_user: Dict[str, Any] = Depends(require_saas_role("admin", "operator")),
) -> Dict[str, Any]:
    """Enables/disables a monitor or updates its interval or webhook URL."""
    try:
        monitor = await update_monitor(
            monitor_id=monitor_id,
            enabled=req.enabled,
            interval_hours=req.interval_hours,
            webhook_url=req.webhook_url,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    if not monitor:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Monitor '{monitor_id}' not found.",
        )
    return {"status": "updated", "monitor": monitor}


@router.post("/{monitor_id}/run")
async def run_monitor_endpoint(
    monitor_id: str,
    _current_user: Dict[str, Any] = Depends(require_saas_role("admin", "operator")),
) -> Dict[str, Any]:
    """Triggers an immediate monitor check and optional webhook alert delivery."""
    result = await run_monitor_once(monitor_id)
    if not result:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Monitor '{monitor_id}' not found.",
        )
    return result


@router.delete("/{monitor_id}")
async def delete_monitor_endpoint(
    monitor_id: str,
    _current_user: Dict[str, Any] = Depends(require_saas_role("admin", "operator")),
) -> Dict[str, Any]:
    """Removes a scheduled monitor."""
    deleted = await delete_monitor(monitor_id)
    if not deleted:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Monitor '{monitor_id}' not found.",
        )
    return {"status": "deleted", "id": monitor_id}
