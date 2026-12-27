"""Approval system for LocalPilot MCP — Phase 6.

Requires explicit user approval for destructive or sensitive operations.
Supports approval expiry and one-time approvals.  Prevents tools from treating
their own arguments as proof of user approval.  Rejects expired, reused or
invalid approvals.  Never silently bypasses approval requirements.

The approval system is deliberately separate from the permission engine:
the engine classifies a tool's risk level; the approval system records whether
the operator has explicitly signed off on that specific invocation.
"""

from __future__ import annotations

import logging
from datetime import timedelta
import secrets
import threading
from datetime import datetime, timezone
from typing import Any, Optional

from .permissions import ApprovalRecord, PermissionLevel

logger = logging.getLogger("localpilot_mcp.approvals")

# ---------------------------------------------------------------------------
# Per-process approval store (in-memory; replace with persistence as needed)
# ---------------------------------------------------------------------------

_approval_store: dict[str, ApprovalRecord] = {}
_approval_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Token generation & validation
# ---------------------------------------------------------------------------

def _issue_token() -> str:
    """Generate a cryptographically opaque approval token."""
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def grant_approval(
    *,
    purpose: str,
    one_time: bool = False,
    timeout_minutes: int | None = None,
) -> tuple[str, ApprovalRecord]:
    """Issue a new approval record and return the token and the record.

    *purpose*:         free-text description of what the user is approving.
    *one_time*:        if ``True``, the token may be consumed at most once.
    *timeout_minutes*: if set, the approval expires after this many minutes.

    Returns:
        (token, record)  the token is the string the client must pass back
        to the tool; *record* is the internal representation.
    """
    token = _issue_token()
    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=timeout_minutes) if timeout_minutes else datetime.max.replace(tzinfo=timezone.utc)
    record = ApprovalRecord(
        token=token,
        granted_at=now,
        expires_at=expires,
        one_time=one_time,
        purpose=purpose,
    )
    with _approval_lock:
        _approval_store[token] = record
    logger.info("Approval granted: token=%s purpose=%s one_time=%s expires=%s", token, purpose, one_time, expires)
    return token, record


def check_approval(token: str, expected_purpose: str | None = None) -> tuple[bool, Optional[ApprovalRecord]]:
    """Validate an approval token and return whether it is valid.

    *token*:           the token string returned by ``grant_approval``.
    *expected_purpose*: if set, the approval's purpose must match (case‑insensitive).

    Returns:
        (is_valid, record)  *is_valid* is ``True`` only when the token exists,
        is not expired, and (optionally) the purpose matches.  *record* is the
        ``ApprovalRecord`` if valid, otherwise ``None``.
    """
    with _approval_lock:
        record = _approval_store.get(token)
    if record is None:
        logger.warning("Approval check failed: token not found %s", token)
        return False, None
    if record.is_expired:
        with _approval_lock:
            _approval_store.pop(token, None)
        logger.warning("Approval check failed: token expired %s", token)
        return False, None
    if expected_purpose is not None and not record.matches_purpose(expected_purpose):
        logger.warning("Approval check failed: purpose mismatch for token %s", token)
        return False, None
    # If one_time, consume it immediately.
    if record.one_time:
        with _approval_lock:
            _approval_store.pop(token, None)
        logger.info("One-time approval consumed: token %s", token)
    return True, record


def revoke_approval(token: str) -> bool:
    """Revoke a specific approval token early.

    Returns ``True`` if the token was found and removed, ``False`` otherwise.
    """
    with _approval_lock:
        existed = token in _approval_store
        _approval_store.pop(token, None)
    if existed:
        logger.info("Approval revoked: token %s", token)
    return existed


# ---------------------------------------------------------------------------
# Tool-wrapper helper: extract approval from tool call arguments
# ---------------------------------------------------------------------------

# The tool wrapper should call this before performing the operation.
# It expects the tool's MCP arguments to contain an ``_approval_token`` key
# (or whatever name the framework configures).  The wrapper extracts the token,
# validates it, and — if the tool is destructive — refuses to proceed unless
# a valid, non-expired, matching approval is present.

def validate_tool_approval(
    args: Mapping[str, Any],
    *,
    tool_name: str,
    expected_purpose: str,
    policy: Any,  # Policy instance; the wrapper passes this through
) -> tuple[bool, str]:
    """Return ``(approved, message)`` for *tool_name* based on *args*.

    The tool is expected to have passed an ``_approval_token`` (or
    framework‑specific name) in its arguments.  This function:

    1. Extracts the token from *args* (looking for ``_approval_token`` or
       ``approval_token``).
    2. Calls ``check_approval``.
    3. If the approval is valid and matches *expected_purpose*, returns
       ``(True, "")``.
    4. Otherwise returns ``(False, reason)``.

    The wrapper must refuse to invoke the tool if this returns ``(False, ...)``.
    """
    # --- extract token ---
    token = args.get("_approval_token") or args.get("approval_token")
    if not token:
        return False, "no approval token provided"

    # --- check approval ---
    is_valid, record = check_approval(token, expected_purpose=expected_purpose)
    if not is_valid:
        return False, "invalid or expired approval"

    # --- optionally bind the approval to the tool's purpose ---
    # The caller (framework or wrapper) decides what ``expected_purpose`` means.
    # Here we just validate that the record's purpose matches.
    if record and not record.matches_purpose(expected_purpose):  # type: ignore[unreachable]
        return False, "approval purpose mismatch"

    return True, ""


# ---------------------------------------------------------------------------
# Convenience: per-tool approval check
# ---------------------------------------------------------------------------

def check_tool_approval(
    token: str,
    *,
    tool_name: str,
    expected_purpose: str,
) -> bool:
    """Quick check: is *token* a valid, non-expired approval for *tool_name*?

    This is a thin wrapper around ``check_approval`` with purpose binding.
    """
    is_valid, _ = check_approval(token, expected_purpose=expected_purpose)
    return is_valid
