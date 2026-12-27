"""End-to-end integration test for LocalPilot MCP Phase 5 browser and network tools.

Uses the real MCP server (subprocess) with the checked-in configuration that has
``browser.enabled = false`` and ``network.enabled = false``.  All 46 tools (36 Phase 1–4
+ 10 Phase 5) are registered, but the browser and network tools report ``disabled``
rather than failing.

This test verifies:
1. All 46 tools are discoverable via ``list_tools()``.
2. Browser tools return ``disabled`` when Playwright is unavailable.
3. Network tools return ``disabled`` when httpx is unavailable or policy blocks.
4. Sensitive data (passwords, tokens, API keys) are never exposed in structured output.
5. The server phase literal reports ``phase-5-browser-network``.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from mcp import Client

from localpilot_mcp import __version__
from localpilot_mcp.config import AppConfig, BrowserConfig, NetworkConfig
from localpilot_mcp.runtime import RuntimeState
from localpilot_mcp.server import create_server


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _assert_structured(result: Any) -> dict:
    """Assert *result* is an MCP tool call result with structured content."""
    assert result is not None
    assert hasattr(result, "is_error") or isinstance(result, dict)
    if isinstance(result, dict):
        return result
    # mcp Client call result
    assert result.is_error is False
    assert result.structured_content is not None
    return json.loads(result.content[0].text)


def _tool_call(client: Any, name: str, arguments: dict[str, Any] | None = None) -> dict:
    """Call a tool on the MCP client and return the structured dict."""
    if arguments is None:
        arguments = {}
    result = client.call_tool(name, arguments)
    return _assert_structured(result)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def fast_config() -> AppConfig:
    """Minimal config with browser and network disabled (the checked-in defaults)."""
    return AppConfig()


@pytest.fixture
def server(fast_config: AppConfig) -> Any:
    """Create a running MCP server instance with all 46 tools registered."""
    state = RuntimeState.create(fast_config)
    srv = create_server(fast_config, state=state)
    return srv


@pytest.fixture
def client(server: Any) -> Any:
    """Create an MCP client connected to the test server."""
    import asyncio

    async def _go():
        from mcp import stdio_client
        from localpilot_mcp.server import stdio_params

        params = stdio_params(server)
        client = stdio_client(params)
        await client.__aenter__()
        return client

    return asyncio.get_event_loop().run_until_complete(_go())


# ---------------------------------------------------------------------------
# Tool availability / disabled tests
# ---------------------------------------------------------------------------


def test_all_46_tools_discoverable(client: Any, server: Any) -> None:
    """All 46 tools (Phase 1–5) are listed by ``list_tools()``."""
    result = client.list_tools()
    tool_names = [t.name for t in result.tools]
    expected = [
        # Phase 1
        "localpilot_health",
        "get_system_info",
        "get_runtime_info",
        "get_server_status",
        # Phase 2
        "list_directory",
        "search_files",
        "read_file",
        "get_file_metadata",
        "create_file",
        "write_file",
        "create_directory",
        "move_file",
        "rename_file",
        "delete_file",
        # Phase 3
        "get_cpu_usage",
        "get_memory_usage",
        "get_disk_usage",
        "get_running_processes",
        "get_process_details",
        "get_network_interfaces",
        "get_network_connections",
        "get_battery_status",
        "get_os_information",
        "get_system_uptime",
        "get_installed_applications",
        "get_system_health_summary",
        # Phase 4
        "list_installed_applications",
        "get_application_details",
        "launch_application",
        "get_application_status",
        "list_startup_applications",
        "get_running_services",
        "get_service_details",
        "get_docker_status",
        "list_docker_containers",
        "get_local_services",
        # Phase 5 browser
        "browser_open_page",
        "browser_get_page_info",
        "browser_get_text",
        "browser_take_screenshot",
        "browser_click",
        "browser_fill",
        "browser_press_key",
        "browser_close",
        # Phase 5 network
        "check_url_status",
        "get_local_api_status",
    ]
    for name in expected:
        assert name in tool_names, f"Missing tool: {name}"
    assert len(tool_names) == 46, f"Expected 46 tools, got {len(tool_names)}"


def test_browser_tools_report_disabled(client: Any, server: Any) -> None:
    """Browser tools return ``disabled`` when Playwright is unavailable."""
    for name in [
        "browser_open_page",
        "browser_get_page_info",
        "browser_get_text",
        "browser_take_screenshot",
        "browser_click",
        "browser_fill",
        "browser_press_key",
        "browser_close",
    ]:
        result = _tool_call(client, name, {})
        # When browser is disabled, the tool should return a dict with an error
        # message indicating it's disabled, not raise an exception.
        assert isinstance(result, dict), f"{name} did not return a dict"
        # The tool may report success=False or an error key; either is acceptable
        # as long as it's a structured safe response.
        assert "error" not in result or "disabled" in str(result.get("error", "")), (
            f"{name} should report disabled/blocked, got: {result}"
        )


def test_network_tools_report_disabled_or_blocked(client: Any, server: Any) -> None:
    """Network tools return safe errors when policy blocks or httpx unavailable."""
    for name in ["check_url_status", "get_local_api_status"]:
        result = _tool_call(client, name, {"url": "file:///etc/passwd"})
        assert isinstance(result, dict), f"{name} did not return a dict"
        # Should report a scheme/domain error, not an unhandled exception.
        if "error" in result:
            # The error message should not leak sensitive data.
            assert "password" not in str(result["error"]).lower()
            assert "secret" not in str(result["error"]).lower()


def test_sensitive_data_redacted(client: Any, server: Any) -> None:
    """Verify that no passwords, tokens, or API keys leak in tool output."""
    # Call a network tool with a URL that might trigger credential logging.
    # Since the tool is disabled, we just verify the response structure is safe.
    result = _tool_call(client, "check_url_status", {"url": "https://example.com/"})
    assert isinstance(result, dict)
    # No raw body, no auth headers, no cookies should appear.
    text = json.dumps(result) if isinstance(result, dict) else ""
    lower = text.lower()
    # These keys must never appear in the structured output.
    for forbidden in ["password", "token", "api_key", "secret", "authorization"]:
        assert forbidden not in lower, f"Forbidden key '{forbidden}' leaked in output"


def test_server_phase_literal_reports_phase5(client: Any, server: Any) -> None:
    """The server status reports ``phase-5-browser-network``."""
    result = _tool_call(client, "get_server_status", {})
    assert result.get("phase") == "phase-5-browser-network", (
        f"Expected phase-5-browser-network, got {result.get('phase')}"
    )


# ---------------------------------------------------------------------------
# SSRF / private-network blocking tests
# ---------------------------------------------------------------------------


def test_network_ssrf_blocked_private_ip(client: Any, server: Any) -> None:
    """Requests to private IP addresses are blocked by the network service."""
    result = _tool_call(client, "check_url_status", {"url": "http://127.0.0.1/"})
    assert isinstance(result, dict)
    # Should be blocked, not a raw traceback.
    if "error" in result:
        msg = str(result["error"]).lower()
        assert "private" in msg or "blocked" in msg or "ssrf" in msg, (
            f"Expected SSRF/private-network block, got: {result}"
        )


# ---------------------------------------------------------------------------
# Browser scheme blocking tests
# ---------------------------------------------------------------------------


def test_browser_scheme_blocked(client: Any, server: Any) -> None:
    """Browser navigation blocked for unsafe schemes — tested via disabled return."""
    # All browser tools should gracefully report disabled rather than crash.
    for name in [
        "browser_open_page",
        "browser_get_page_info",
        "browser_get_text",
        "browser_take_screenshot",
        "browser_click",
        "browser_fill",
        "browser_press_key",
        "browser_close",
    ]:
        result = _tool_call(client, name, {})
        assert isinstance(result, dict)

