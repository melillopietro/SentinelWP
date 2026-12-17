"""
Async Scan Runner with ThreadPoolExecutor and Live Progress tracking.
"""
import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from core.models import ScanResult, ScanStatus
from core import repository
from scanners.base import BaseScanner
from scanners.orchestrator import SCAN_PROFILES

logger = logging.getLogger("sentinelwp.async_runner")

# Thread pool for asynchronous background scans (max 5 concurrent scans)
_executor = ThreadPoolExecutor(max_workers=5)

# In-memory progress tracking: scan_id -> dict(progress, current_step, total_steps, status)
_scan_progress: Dict[str, Dict[str, Any]] = {}
_lock = threading.Lock()


def get_scan_progress(scan_id: str) -> Dict[str, Any]:
    """Retrieve current progress state for a scan."""
    with _lock:
        if scan_id in _scan_progress:
            return dict(_scan_progress[scan_id])
    
    # Fallback to DB check
    scan = repository.get_scan(scan_id)
    if scan:
        status_val = scan.status.value if hasattr(scan.status, "value") else str(scan.status)
        is_done = status_val in ("completed", "failed")
        return {
            "scan_id": scan_id,
            "status": status_val,
            "progress": 100 if is_done else 0,
            "current_step": "Complete" if is_done else "Pending",
            "total_steps": 1,
            "current_step_num": 1 if is_done else 0,
        }
    return {"scan_id": scan_id, "status": "unknown", "progress": 0, "current_step": "Not found"}


def _update_progress(scan_id: str, current_step: str, step_num: int, total_steps: int, status: str = "running"):
    """Update progress tracking dictionary and persist to ScanJob entity."""
    progress_pct = int((step_num / max(1, total_steps)) * 100)
    with _lock:
        _scan_progress[scan_id] = {
            "scan_id": scan_id,
            "status": status,
            "progress": min(100, progress_pct),
            "current_step": current_step,
            "step_num": step_num,
            "total_steps": total_steps,
        }
    try:
        job = repository.get_scan_job_by_scan_id(scan_id)
        if job:
            repository.update_scan_job_progress(job.id, min(100, progress_pct), current_step)
            if status == "completed":
                repository.mark_scan_job_status(job.id, "completed")
            elif status == "failed":
                repository.mark_scan_job_status(job.id, "failed")
    except Exception:
        logging.getLogger(__name__).debug("Suppressed exception", exc_info=True)


def _clear_progress(scan_id: str) -> None:
    """Drop the in-memory entry once a scan is terminal (the DB has the state)."""
    with _lock:
        _scan_progress.pop(scan_id, None)


def _execute_async_scan(scan_id: str, target_url: str, initiated_by: str, scan_mode: str):
    """Background task executed by the ThreadPoolExecutor.

    Every exit path leaves the scan terminal: COMPLETED, FAILED, or the
    state a user cancellation already wrote. Nothing can stay RUNNING.
    """
    from core.scan_engine import (
        ScanCancelled,
        complete_scan,
        persist_completed_scan,
        record_scan_failure,
        run_scanners,
        scan_job_cancelled,
    )

    scanners = SCAN_PROFILES.get(scan_mode, SCAN_PROFILES["passive"])
    total_steps = len(scanners)

    def on_step(idx: int, total: int, name: str) -> None:
        if scan_job_cancelled(scan_id):
            raise ScanCancelled(f"Scan {scan_id} cancelled")
        _update_progress(scan_id, f"Running {name}", idx, total, status="running")

    try:
        job = repository.get_scan_job_by_scan_id(scan_id)
        if job:
            repository.mark_scan_job_status(job.id, "running")
        _update_progress(scan_id, "Initializing scan", 0, total_steps, status="running")

        all_findings = run_scanners(
            scan_id, target_url, scan_mode, scanner_classes=scanners, on_step=on_step,
        )

        scan = repository.get_scan(scan_id)
        if scan is None:
            raise RuntimeError("scan record not found after scanning")
        # A cancellation during the last scanner must not be overwritten.
        if scan_job_cancelled(scan_id):
            raise ScanCancelled(f"Scan {scan_id} cancelled")

        complete_scan(scan, all_findings)
        persist_completed_scan(scan)
        _update_progress(scan_id, "Completed", total_steps, total_steps, status="completed")
    except ScanCancelled:
        logger.info("[%s] Scan cancelled; stopping.", scan_id)
    except Exception as exc:
        logger.exception("[%s] Async scan failed", scan_id)
        record_scan_failure(scan_id, f"Execution error: {str(exc)[:200]}", error_code="SCAN_EXECUTION_ERROR")
    finally:
        _clear_progress(scan_id)


def start_async_scan(
    target_url: str,
    initiated_by: str = "",
    scan_mode: str = "passive",
    tenant_id: str = "default-tenant",
    asset_id: Optional[str] = None,
    scan_id: Optional[str] = None,
) -> ScanResult:
    """
    Create a new scan record in DB and queue it for async background execution.
    Returns ScanResult immediately (in PENDING/RUNNING state).
    """
    if not target_url.startswith("http"):
        target_url = "https://" + target_url

    is_valid, error_msg = BaseScanner.validate_target(target_url)
    if not is_valid:
        raise ValueError(f"Target blocked: {error_msg}")

    if scan_mode not in SCAN_PROFILES:
        scan_mode = "passive"

    # Link to asset if not explicitly passed
    if not asset_id:
        try:
            asset = repository.ensure_asset_for_target(tenant_id, target_url)
            asset_id = asset.id
        except Exception:
            asset_id = None

    if scan_id:
        existing_scan = repository.get_scan(scan_id, tenant_id=tenant_id)
        if existing_scan:
            scan = existing_scan
            scan.status = ScanStatus.RUNNING
            repository.save_scan(scan)
        else:
            scan = ScanResult(
                id=scan_id,
                target_url=target_url,
                status=ScanStatus.RUNNING,
                scan_mode=scan_mode,
                initiated_by=initiated_by,
                tenant_id=tenant_id or "default-tenant",
                asset_id=asset_id,
            )
            repository.save_scan(scan)
    else:
        scan = ScanResult(
            target_url=target_url,
            status=ScanStatus.RUNNING,
            scan_mode=scan_mode,
            initiated_by=initiated_by,
            tenant_id=tenant_id or "default-tenant",
            asset_id=asset_id,
        )
        repository.save_scan(scan)

    # Ensure a ScanJob exists for persistent tracking
    from core.models import ScanJob, ScanJobStatus
    existing_job = repository.get_scan_job_by_scan_id(scan.id)
    if not existing_job:
        job = ScanJob(
            tenant_id=tenant_id or "default-tenant",
            asset_id=asset_id,
            scan_id=scan.id,
            status=ScanJobStatus.RUNNING.value,
            requested_by=initiated_by or "analyst",
            profile=scan_mode,
            started_at=datetime.now(timezone.utc).isoformat(),
        )
        repository.create_scan_job(job)

    # Initialize progress state
    _update_progress(scan.id, "Queued", 0, len(SCAN_PROFILES[scan_mode]), status="running")

    # Dispatch to background thread pool
    _executor.submit(_execute_async_scan, scan.id, target_url, initiated_by, scan_mode)

    return scan
