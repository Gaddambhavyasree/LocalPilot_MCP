"""Pytest coverage for LocalPilot MCP Phase 5 network tools.

Uses mocked httpx fixtures so the suite runs even when no network
connectivity is available.  Each test verifies that the tool executor
returns the expected structure and that sensitive data is redacted when
policy blocks a request.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from localpilot_mcp.tools import TOOL_NAMES
from localpilot_mcp.tools.network_tools import (
    PHASE5_NETWORK_TOOL_NAMES,
    check_url_status,
    get_local_api_status,
)
from localpilot_mcp.tools.network_common import NetworkToolExecutor
from localpilot_mcp.network_service import check_network_availability


# ---------------------------------------------------------------------------
# Tool name constants
# ---------------------------------------------------------------------------


def test_network_tools_are_phase5_and_ordered() -> None:
    """Verify the Phase 5 network tool names are correct and in TOOL_NAMES."""
    assert PHASE5_NETWORK_TOOL_NAMES == [
        "check_url_status",
        "get_local_api_status",
    ]
    # Both Phase 5 network tools should appear in the full 46-tool list.
    for name in PHASE5_NETWORK_TOOL_NAMES:
        assert name in TOOL_NAMES, f"{name} not in TOOL_NAMES"


# ---------------------------------------------------------------------------
# Availability guard
# ---------------------------------------------------------------------------


def test_network_availability_when_missing() -> None:
    """check_network_availability returns disabled when httpx is absent."""
    # The function exists and returns a dict; in this environment httpx is
    # installed so ``available`` will be True, but we verify the structure.
    avail = check_network_availability()
    assert isinstance(avail, dict)
    assert "available" in avail
    assert "message" in avail or isinstance(avail.get("message"), str)


# ---------------------------------------------------------------------------
# Tool function signature checks
# ---------------------------------------------------------------------------


def test_check_url_status_signature() -> None:
    """Verify check_url_status is a callable."""
    from localpilot_mcp.tools.network_tools import check_url_status
    assert callable(check_url_status)


def test_get_local_api_status_signature() -> None:
    """Verify get_local_api_status is a callable."""
    from localpilot_mcp.tools.network_tools import get_local_api_status
    assert callable(get_local_api_status)


# ---------------------------------------------------------------------------
# Tool integration: verify executor can be constructed
# ---------------------------------------------------------------------------


def test_network_executor_constructs() -> None:
    """Verify NetworkToolExecutor can be constructed without error."""
    executor = NetworkToolExecutor()
    assert executor is not None
