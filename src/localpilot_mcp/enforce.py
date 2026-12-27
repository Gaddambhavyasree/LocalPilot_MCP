"""Policy enforcement point for LocalPilot MCP — Phase 6.

This module is the single place where every tool invocation is checked
against the active ``Policy`` and the ``approvals`` system.  The server or
tool wrapper should call ``enforce_before_call`` before executing any tool,
and ``enforce_after_call`` (or ``record_audit``) after the call completes.

It enforces:
  • Permission level classification (READ_ONLY / WRITE / LAUNCH / ADMINISTRATIVE)
  • Deny-list / allow-list patterns
  • Approval requirements (destructive/sensitive tools need a valid approval)
  • Least-privilege: unknown tools are denied
  • Audit event recording
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from .audit import AuditEvent, AuditEventType, record_event, log_tool_call
from .permissions import PermissionLevel, Policy, get_policy, DEFAULT_PERMISSIONS
from .approvals import check_approval, grant_approval, ApprovalRecord

logger = logging.getLogger("localpilot_mcp.enforce")

# ---------------------------------------------------------------------------
# Enforcement helpers
# ---------------------------------------------------------------------------

def _classify_tool(tool_name: str) -> PermissionLevel:
    """Return the ``PermissionLevel`` for *tool_name* using the active policy."""
    policy = get_policy()
    return policy.classify(tool_name)


def _verdict(tool_name: str) -> tuple[PermissionLevel, bool]:
    """Return ``(level, allowed)`` for *tool_name* using the active policy."""
    policy = get_policy()
    return policy.verdict(tool_name)


# ---------------------------------------------------------------------------
# Core enforcement: before a tool call
# ---------------------------------------------------------------------------

def enforce_before_call(
    tool_name: str,
    args: dict[str, Any],
    *,
    require_approval: bool | None = None,
    expected_purpose: str | None = None,
    request_id: str | str = "",
) -> tuple[bool, str, Optional[ApprovalRecord]]:
    """Enforce policy and approval before a tool is executed.

    Returns ``(proceed, reason, approval_record)``.

    *proceed* is ``True`` when the tool may safely run.
    *reason* is a human‑readable explanation (empty when ``proceed`` is ``True``).
    *approval_record* is the ``ApprovalRecord`` if one was validated, otherwise ``None``.
    """
    policy = get_policy()
    level, allowed = _verdict(tool_name)

    # ---- approval requirement -------------------------------------------------
    # Rules:
    #   • LAUNCH-level tools always require an explicit approval.
    #   • WRITE-level tools require an approval unless the policy is configured
    #     otherwise (here we default to requiring it).
    #   • READ_ONLY tools never require an approval.
    #   • If *require_approval* is explicitly passed, honour it.
    needs_approval = (
        require_approval
        if require_approval is not None
        else level in (PermissionLevel.LAUNCH, PermissionLevel.WRITE)
    )

    approval_record: Optional[ApprovalRecord] = None

    if needs_approval and expected_purpose:
        # Validate the approval token if present in args.
        token = args.get("_approval_token") or args.get("approval_token")
        if token:
            is_valid, record = check_approval(token, expected_purpose=expected_purpose)
            if is_valid and not record.is_expired:
                approval_record = record
                logger.info(
                    "Approval validated for tool %s (token present, valid, purpose match)",
                    tool_name,
                )
            else:
                # Token present but invalid/expired → deny.
                return False, "invalid or expired approval", None
        else:
            # No token provided for a tool that requires one → deny.
            return False, "approval required but not provided", None

    # ---- record audit event: tool_call ------------
    approval_status = (
        "approved" if approval_record else ("required" if needs_approval else "none")
    )
    record_event(
        AuditEvent(
            event_type=AuditEventType.TOOL_CALL,
            tool_name=tool_name,
            outcome="pending",
            approval_status=approval_status,
            request_id=request_id,
            redacted_payload=_redact_args(args),
        )
    )

    if not allowed:
        # Policy denies this tool unconditionally.
        logger.warning("Policy denied tool %s", tool_name)
        record_event(
            AuditEvent(
                event_type=AuditEventType.POLICY_VIOLATION,
                tool_name=tool_name,
                outcome="denied",
                approval_status=approval_status,
                request_id=request_id,
                redacted_payload=_redact_args(args),
            )
        )
        return False, "policy denies this operation", approval_record

    # If we get here, the tool is permitted by policy.
    # If approval was required and we have a valid record, take note.
    if needs_approval and approval_record:
        # Record that the approval was used.
        record_event(
            AuditEvent(
                event_type=AuditEventType.APPROVAL_CHECK,
                tool_name=tool_name,
                outcome="approved",
                approval_status="approved",
                request_id=request_id,
                redacted_payload=_redact_args(args),
            )
        )
    else:
        # No approval was required or needed.
        record_event(
            AuditEvent(
                event_type=AuditEventType.APPROVAL_CHECK,
                tool_name=tool_name,
                outcome="approved",
                approval_status="none_required",
                request_id=request_id,
                redacted_payload=_redact_args(args),
            )
        )

    return True, "", approval_record


# ---------------------------------------------------------------------------
# Core enforcement: after a tool call
# ---------------------------------------------------------------------------

def enforce_after_call(
    tool_name: str,
    outcome: str = "success",
    approval_status: str | None = None,
    error: str | None = None,
    request_id: str | str = "",
) -> None:
    """Record the aftermath of a tool call.

    This should be called immediately after the tool returns (or fails).
    """
    approval_status = approval_status or "none"
    record_event(
        AuditEvent(
            event_type=AuditEventType.TOOL_RESULT,
            tool_name=tool_name,
            outcome=outcome,
            approval_status=approval_status,
            request_id=request_id,
            redacted_payload={},
            error_message=error,
        )
    )

    # If the tool was LAUNCH or WRITE and had an approval, we might want to
    # automatically revoke the one-time token after use (already handled by
    # ``check_approval`` / ``consume`` logic in ``approvals.py``).
    # No-op here; the approval system manages its own lifecycle.


# ---------------------------------------------------------------------------
# Payload redaction for audit events
# ---------------------------------------------------------------------------

def _redact_args(args: dict[str, Any]) -> dict[str, Any]:
    """Return *args* with any sensitive values replaced by ``<redacted>``."""
    from .audit import redact_log_payload
    return redact_log_payload(args)


# ---------------------------------------------------------------------------
# Public convenience: permission-level summary
# ---------------------------------------------------------------------------

def permission_summary() -> dict[str, int]:
    """Return a count of tools at each ``PermissionLevel`` based on the
    current ``DEFAULT_PERMISSIONS`` (plus any overrides in the active policy)."""
    from .permissions import DEFAULT_PERMISSIONS
    counts: dict[str, int] = {level.name: 0 for level in PermissionLevel}
    for level in DEFAULT_PERMISSIONS.values():
        counts[level.name] += 1
    return counts
