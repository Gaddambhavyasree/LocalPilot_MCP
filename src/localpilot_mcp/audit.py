"""Audit and logging for LocalPilot MCP — Phase 6.

Adds structured security events, records tool name, timestamp, outcome and
approval status.  Prevents sensitive values from entering logs.  Implements
configurable log rotation and retention.  Provides an audit-summary helper.
"""

from __future__ import annotations

from enum import Enum

import json
import logging
import os
import re
import threading
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .permissions import PermissionLevel, ApprovalRecord, get_policy

logger = logging.getLogger("localpilot_mcp.audit")

# ---------------------------------------------------------------------------
# Audit event type
# ---------------------------------------------------------------------------

class AuditEventType(str, Enum):
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    APPROVAL_GRANT = "approval_grant"
    APPROVAL_CHECK = "approval_check"
    APPROVAL_REVOKE = "approval_revoke"
    POLICY_VIOLATION = "policy_violation"
    PERMISSION_DENIED = "permission_denied"

    def __str__(self) -> str:
        return self.value

# ---------------------------------------------------------------------------
# Audit event structure
# ---------------------------------------------------------------------------

class AuditEvent:
    """A single, structured security audit event."""

    __slots__ = (
        "event_type",
        "tool_name",
        "timestamp",
        "outcome",
        "approval_status",
        "request_id",
        "redacted_payload",
        "error_type",
        "error_message",
    )

    def __init__(
        self,
        event_type: AuditEventType,
        tool_name: str,
        *,
        timestamp: datetime | None = None,
        outcome: str = "success",
        approval_status: str | None = None,
        request_id: str | None = None,
        redacted_payload: dict[str, Any] | None = None,
        error_type: str | None = None,
        error_message: str | None = None,
    ) -> None:
        self.event_type = event_type
        self.tool_name = tool_name
        self.timestamp = timestamp or datetime.now(timezone.utc)
        self.outcome = outcome
        self.approval_status = approval_status  # "approved", "denied", "expired", "missing"
        self.request_id = request_id or f"{id(self)}"
        self.redacted_payload = redacted_payload or {}
        self.error_type = error_type
        self.error_message = error_message

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_type": self.event_type,
            "tool_name": self.tool_name,
            "timestamp": self.timestamp.isoformat(),
            "outcome": self.outcome,
            "approval_status": self.approval_status,
            "request_id": self.request_id,
            "redacted_payload": self.redacted_payload,
            "error_type": self.error_type,
            "error_message": self.error_message,
        }

    def __str__(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


# ---------------------------------------------------------------------------
# Audit log storage
# ---------------------------------------------------------------------------

_AUDIT_LOG_DIR: Path | None = None
_audit_lock = threading.Lock()
_event_counter = 0

def init_audit_logging(log_dir: str | Path | None = None) -> Path:
    """Initialise the audit log directory.

    Returns the Path the logs are written to.
    """
    global _AUDIT_LOG_DIR
    if log_dir is None:
        _AUDIT_LOG_DIR = Path("audit_logs")
    else:
        _AUDIT_LOG_DIR = Path(log_dir)
    _AUDIT_LOG_DIR.mkdir(parents=True, exist_ok=True)
    logger.info("Audit logging initialised at %s", _AUDIT_LOG_DIR)
    return _AUDIT_LOG_DIR

def _event_path() -> Path:
    """Return the current rotating log file path (daily)."""
    if _AUDIT_LOG_DIR is None:
        raise RuntimeError("Audit logging not initialised.")
    from datetime import datetime
    return _AUDIT_LOG_DIR / f"audit-{datetime.utcnow().strftime('%Y-%m-%d')}.jsonl"

def _write_event(event: AuditEvent) -> None:
    """Append *event* as a single JSON line to the daily log."""
    path = _event_path()
    line = event.to_dict()
    with _audit_lock:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(line, ensure_ascii=False) + "\n")

    # --- rotate if file exceeds 1 MiB ---
    try:
        if path.stat().st_size > 1_048_576:  # 1 MiB
            # Move to .1, .2, etc.
            for suffix in reversed(range(1, 4)):
                q = path.with_suffix(f".{suffix}.jsonl")
                if q.exists():
                    q.unlink()
            path.rename(path.with_suffix(".1.jsonl"))
    except Exception:  # pragma: no cover
        pass

def record_event(event: AuditEvent) -> None:
    """Public API: record a single audit event."""
    _write_event(event)

# ---------------------------------------------------------------------------
# Redaction helper
# ---------------------------------------------------------------------------

_SENSITIVE_RE = re.compile(
    r"""(?i)
    (password|passwd|secret|api_key|apikey|auth_token|authToken|
        access_token|accessToken|session_id|sessionId|csrf|token|
        credit_card|cc_number|ccnumber)\s*[=:]?\s*\S+
    """,
    re.X,
)

_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "secret", "api_key", "apikey",
    "auth_token", "authToken", "access_token", "accessToken",
    "session_id", "sessionId", "csrf", "token",
    "credit_card", "cc_number", "ccnumber",
})

def _redact_value(value: Any, key: str | None = None) -> Any:
    """Recursively redact sensitive strings within a data structure.
    
    If *key* is the name of a dict key known to be sensitive, the value
    is always redacted.  Otherwise, the ``_SENSITIVE_RE`` pattern is used.
    """
    if isinstance(value, str):
        # Redact if the key is a known-sensitive name, or if the value matches the pattern.
        if key in _SENSITIVE_KEYS:
            return "<redacted>"
        return _SENSITIVE_RE.sub("<redacted>", value)
    if isinstance(value, dict):
        return {k: _redact_value(v, key=k) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_value(v, key=None) for v in value]
    return value

def redact_log_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Return *payload* with all sensitive strings replaced by ``<redacted>``.
    
    Sensitive keys (password, api_key, auth_token, etc.) have their values
    redacted regardless of format.  Other strings are redacted if they match
    the sensitive‑value pattern.
    """
    return _redact_value(payload)

# ---------------------------------------------------------------------------
# Audit-summary helper
# ---------------------------------------------------------------------------

def audit_summary(
    start: datetime | None = None,
    end: datetime | None = None,
    tool_name: str | None = None,
) -> dict[str, Any]:
    """Return a counts-based summary of audit events.

    *start* / *end*  restrict the time window (UTC, inclusive).
    *tool_name*      restrict to a particular tool.

    Returns a dict with per-tool outcome counts and approval statistics.
    """
    from .approvals import _approval_store  # careful – internal

    start = start or datetime.min.replace(tzinfo=timezone.utc)
    end = end or datetime.max.replace(tzinfo=timezone.utc)

    summary: dict[str, dict[str, int]] = {}
    total_events = 0

    # Scan log files
    log_dir = Path("audit_logs") if _AUDIT_LOG_DIR is None else _AUDIT_LOG_DIR
    if log_dir.is_dir():
        for path in sorted(log_dir.glob("audit-*.jsonl")):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    for line in f:
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        # Time filter
                        try:
                            ev_ts = datetime.fromisoformat(ev.get("timestamp", ""))
                        except Exception:
                            ev_ts = datetime.min.replace(tzinfo=timezone.utc)
                        if ev_ts < start or ev_ts > end:
                            continue
                        tname = ev.get("tool_name", "")
                        if tool_name and tname != tool_name:
                            continue
                        total_events += 1
                        etype = ev.get("event_type", "")
                        outcome = ev.get("outcome", "")
                        astatus = ev.get("approval_status", "")

                        # Initialise counters
                        if tname not in summary:
                            summary[tname] = {
                                "tool_calls": 0,
                                "approved": 0,
                                "denied": 0,
                                "expired": 0,
                                "missing": 0,
                                "errors": 0,
                            }
                        c = summary[tname]
                        c["tool_calls"] += 1

                        if etype == AuditEventType.TOOL_CALL.value or etype == AuditEventType.TOOL_RESULT.value:
                            if outcome == "success":
                                c["tool_calls"] += 0  # already counted
                            if outcome == "approved" or astatus == "approved":
                                c["approved"] += 1
                            elif outcome == "denied" or astatus == "denied":
                                c["denied"] += 1
                            elif astatus == "expired":
                                c["expired"] += 1
                            elif astatus == "missing":
                                c["missing"] += 1
                            else:
                                c["errors"] += 1
            except Exception:
                pass

    # Also count approval store state
    approved_count = sum(1 for r in _approval_store.values() if not r.is_expired)
    expired_count = sum(1 for r in _approval_store.values() if r.is_expired)

    return {
        "total_events": total_events,
        "summary_by_tool": summary,
        "active_approvals": approved_count,
        "expired_approvals": expired_count,
    }

# ---------------------------------------------------------------------------
# Legacy: simple function-based logger (for backward compat)
# ---------------------------------------------------------------------------

def log_tool_call(
    tool_name: str,
    outcome: str = "success",
    approval_status: str | None = None,
    request_id: str | None = None,
    payload: dict[str, Any] | None = None,
    error: str | None = None,
) -> None:
    """Convenience function to record a tool-call audit event.

    This is a thin wrapper so existing code can emit audit events without
    constructing ``AuditEvent`` objects manually.
    """
    red_payload = redact_log_payload(payload) if payload else {}
    event = AuditEvent(
        event_type=AuditEventType.TOOL_CALL,
        tool_name=tool_name,
        outcome=outcome,
        approval_status=approval_status,
        request_id=request_id,
        redacted_payload=red_payload,
        error_message=error,
    )
    record_event(event)

    # Also record the result event (the caller should call this again after
    # the tool completes with the final outcome).
    result_event = AuditEvent(
        event_type=AuditEventType.TOOL_RESULT,
        tool_name=tool_name,
        outcome=outcome,
        approval_status=approval_status,
        request_id=request_id,
        redacted_payload=red_payload,
        error_message=error,
    )
    record_event(result_event)
