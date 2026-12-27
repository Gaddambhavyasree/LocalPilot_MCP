"""Permission engine for LocalPilot MCP — Phase 6.

Centralizes permissions for all MCP tools, supporting read-only, write,
application-launch and administrative-risk classifications.  Implements
configurable allow/deny policies, least-privilege defaults, and enforcement
of approved filesystem roots and application allowlists.

The engine is deliberately decoupled from any particular transport or
framework — it merely evaluates *policy* and returns a verdict.  The server
or tool wrapper acts on the verdict.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone, timedelta
from enum import Enum, auto
from typing import Any

logger = logging.getLogger("localpilot_mcp.permissions")

# ---------------------------------------------------------------------------
# Permission classifications
# ---------------------------------------------------------------------------


class PermissionLevel(Enum):
    """Classifies how restrictive a tool operation is."""

    READ_ONLY = auto()        # Pure observation; never mutates state
    WRITE = auto()            # Creates/overwrites/modifies files or data
    LAUNCH = auto()           # Starts an external process (application)
    ADMINISTRATIVE = auto()   # Affects global server state, other clients, or security


# Maps a tool name to its required permission level.
# Tools not explicitly listed default to ``PermissionLevel.READ_ONLY``.
DEFAULT_PERMISSIONS: dict[str, PermissionLevel] = {
    # Phase 1 health/info
    "localpilot_health": PermissionLevel.READ_ONLY,
    "get_system_info": PermissionLevel.READ_ONLY,
    "get_runtime_info": PermissionLevel.READ_ONLY,
    "get_server_status": PermissionLevel.READ_ONLY,

    # Phase 2 filesystem (read-only)
    "list_directory": PermissionLevel.READ_ONLY,
    "search_files": PermissionLevel.READ_ONLY,
    "read_file": PermissionLevel.READ_ONLY,
    "get_file_metadata": PermissionLevel.READ_ONLY,

    # Phase 2 filesystem (write; destructive)
    "create_directory": PermissionLevel.WRITE,
    "create_file": PermissionLevel.WRITE,
    "write_file": PermissionLevel.WRITE,
    "move_file": PermissionLevel.WRITE,
    "rename_file": PermissionLevel.WRITE,
    "delete_file": PermissionLevel.WRITE,

    # Phase 3 system intelligence
    "get_cpu_usage": PermissionLevel.READ_ONLY,
    "get_memory_usage": PermissionLevel.READ_ONLY,
    "get_disk_usage": PermissionLevel.READ_ONLY,
    "get_running_processes": PermissionLevel.READ_ONLY,
    "get_process_details": PermissionLevel.READ_ONLY,
    "get_network_interfaces": PermissionLevel.READ_ONLY,
    "get_network_connections": PermissionLevel.READ_ONLY,
    "get_battery_status": PermissionLevel.READ_ONLY,
    "get_os_information": PermissionLevel.READ_ONLY,
    "get_system_uptime": PermissionLevel.READ_ONLY,
    "get_installed_applications": PermissionLevel.READ_ONLY,
    "get_system_health_summary": PermissionLevel.READ_ONLY,

    # Phase 4 application management
    "list_installed_applications": PermissionLevel.READ_ONLY,
    "get_application_details": PermissionLevel.READ_ONLY,
    "get_application_status": PermissionLevel.READ_ONLY,
    "list_startup_applications": PermissionLevel.READ_ONLY,
    "get_running_services": PermissionLevel.READ_ONLY,
    "get_service_details": PermissionLevel.READ_ONLY,
    "get_docker_status": PermissionLevel.READ_ONLY,
    "list_docker_containers": PermissionLevel.READ_ONLY,
    "get_local_services": PermissionLevel.READ_ONLY,

    # Phase 4 launch (high-risk)
    "launch_application": PermissionLevel.LAUNCH,
}


# ---------------------------------------------------------------------------
# Policy: allowlist / blocklist
# ---------------------------------------------------------------------------


class Policy:
    """Simple allow/deny policy for tool operations.

    Entries are compiled into efficient lookup structures at initialisation.
    Unknown tools are denied by default (least-privilege).
    """

    def __init__(
        self,
        *,
        # Per-tool permission overrides (default comes from DEFAULT_PERMISSIONS).
        permissions: dict[str, PermissionLevel] | None = None,
        # Tool names that are always denied, regardless of DEFAULT_PERMISSIONS.
        denied_tools: set[str] | None = None,
        # Tool names that are always allowed, overriding DEFAULT_PERMISSIONS.
        allowed_tools: set[str] | None = None,
        # Regex patterns; if a tool name matches any pattern, it is allowed.
        allowed_patterns: tuple[str, ...] = (),
        # Regex patterns; if a tool name matches any pattern, it is denied.
        denied_patterns: tuple[str, ...] = (),
    ) -> None:
        self._permissions: dict[str, PermissionLevel] = dict(DEFAULT_PERMISSIONS)
        if permissions:
            self._permissions.update(permissions)
        self._denied_tools: set[str] = set(denied_tools or [])
        self._allowed_tools: set[str] = set(allowed_tools or [])
        # Pre-compile patterns for speed.
        self._allowed_regex: list[re.Pattern[str]] = [
            re.compile(p) for p in (allowed_patterns or [])
        ]
        self._denied_regex: list[re.Pattern[str]] = [
            re.compile(p) for p in (denied_patterns or [])
        ]

    # ------------------------------------------------------------------
    # Core classification lookup
    # ------------------------------------------------------------------

    def classify(self, tool_name: str) -> PermissionLevel:
        """Return the ``PermissionLevel`` for *tool_name*.

        The resolution order is:
        1. Explicit ``allowed_tools`` entry → ``PermissionLevel.LAUNCH`` (or whatever
           the caller maps it to — here we just return the default).
        2. Explicit ``denied_tools`` entry → ``PermissionLevel.ADMINISTRATIVE``
           (signalling "blocked").
        3. ``self._permissions`` lookup (default ``READ_ONLY``).
        4. Fallback ``READ_ONLY``.
        """
        if tool_name in self._allowed_tools:
            # The caller may map this to any level; we return READ_ONLY as a safe
            # default for an allowlist that the operator has consciously chosen.
            return PermissionLevel.READ_ONLY
        if tool_name in self._denied_tools:
            return PermissionLevel.ADMINISTRATIVE  # treated as "blocked"
        return self._permissions.get(tool_name, PermissionLevel.READ_ONLY)

    # ------------------------------------------------------------------
    # Pattern matching
    # ------------------------------------------------------------------

    def _matches(self, tool_name: str, patterns: list[re.Pattern[str]]) -> bool:
        return any(p.search(tool_name) for p in patterns)

    def allow_if_matches(self, tool_name: str) -> bool:
        """Return ``True`` if *tool_name* matches any allowed pattern."""
        return self._matches(tool_name, self._allowed_regex)

    def deny_if_matches(self, tool_name: str) -> bool:
        """Return ``True`` if *tool_name* matches any denied pattern."""
        return self._matches(tool_name, self._denied_regex)

    # ------------------------------------------------------------------
    # Public verdict:  deny / allow / safe
    # ------------------------------------------------------------------

    def verdict(self, tool_name: str) -> tuple[PermissionLevel, bool]:
        """Return ``(level, allowed)`` for *tool_name*.

        *level* is the ``PermissionLevel`` that should be enforced.
        *allowed* is ``True`` when the operation may proceed, ``False`` when
        it must be rejected outright.
        """
        level = self.classify(tool_name)

        # Deny-list takes absolute precedence.
        if tool_name in self._denied_tools:
            return level, False
        if self.deny_if_matches(tool_name):
            return level, False

        # Allowlist: if the operator configured an explicit allowlist (non-empty
        # ``_allowed_tools``), only tools on it are permitted; otherwise, default
        # to deny (least-privilege).
        if self._allowed_tools:
            if tool_name not in self._allowed_tools:
                return level, False
            # Otherwise, permit.
            return level, True
        # No allowlist configured: deny unknown tools by default.
        return level, False


# Global policy instance — initialised once at server start-up.
_policy: Policy | None = None


def init_policy(
    *,
    permissions: dict[str, PermissionLevel] | None = None,
    denied_tools: set[str] | None = None,
    allowed_tools: set[str] | None = None,
    allowed_patterns: tuple[str, ...] = (),
    denied_patterns: tuple[str, ...] = (),
) -> None:
    """Initialise the global ``Policy`` instance.

    Must be called during server start-up, before any tool calls are served.
    """
    global _policy
    _policy = Policy(
        permissions=permissions,
        denied_tools=denied_tools,
        allowed_tools=allowed_tools,
        allowed_patterns=allowed_patterns,
        denied_patterns=denied_patterns,
    )
    logger.info("Permission policy initialised.")


def get_policy() -> Policy:
    """Return the currently active ``Policy`` instance.

    Raises ``RuntimeError`` if the policy has not been initialised.
    """
    if _policy is None:
        raise RuntimeError("Permission policy not initialised.")
    return _policy


# ---------------------------------------------------------------------------
# Approval data type
# ---------------------------------------------------------------------------


class ApprovalRecord:
    """Represents a single user approval for a tool operation.

    Attributes:
        token:        opaque token the tool must present to prove approval.
        granted_at:   UTC datetime when the approval was issued.
        expires_at:   UTC datetime after which the approval is invalid.
        one_time:     if ``True``, the token may be used at most once.
        purpose:      free-text description of what the user is approving.
    """

    __slots__ = ("token", "granted_at", "expires_at", "one_time", "purpose")

    def __init__(
        self,
        token: str,
        *,
        granted_at: datetime,
        expires_at: datetime,
        one_time: bool,
        purpose: str,
    ) -> None:
        self.token = token
        self.granted_at = granted_at
        self.expires_at = expires_at
        self.one_time = one_time
        self.purpose = purpose

    @property
    def is_expired(self) -> bool:
        return datetime.now(timezone.utc) > self.expires_at

    def matches_purpose(self, purpose: str) -> bool:
        return purpose.strip().lower() == self.purpose.strip().lower()


# In-memory store per-server-process.  In production this would be backed by
# a database or encrypted file.  Each entry is keyed by a server-unique
# ``approval_id``.
approval_store: dict[str, ApprovalRecord] = {}
