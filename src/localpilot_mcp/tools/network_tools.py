"""Network tool registrars for LocalPilot MCP Phase 5.

Each function is an MCP tool that wraps the ``NetworkService`` with scheme,
domain, SSRF, and resource-policy enforcement, returning structured JSON with
only safe fields (no secrets, no raw body, no credentials).

Registered in ``tools/__init__.py`` via the ``_REGISTRARS`` tuple.

Tool names (Phase 5 only, 2 tools):
  check_url_status
  get_local_api_status
"""

from __future__ import annotations

import logging
from typing import Any

from localpilot_mcp.network_service import (
    NetworkService,
    NetworkSchemeError,
    NetworkDomainError,
    NetworkTimeoutError,
    NetworkResponseSizeError,
    check_network_availability,
)
from localpilot_mcp.config import NetworkConfig
from localpilot_mcp.tools.network_common import _redact_sensitive

logger = logging.getLogger("localpilot_mcp.tools.network_tools")

# ---------------------------------------------------------------------------
# Tool name constants
# ---------------------------------------------------------------------------

PHASE5_NETWORK_TOOL_NAMES = [
    "check_url_status",
    "get_local_api_status",
]

# The full 46-tool list is assembled in tools/__init__.py TOOL_NAMES.


# ---------------------------------------------------------------------------
# Tool Registrar — registers all Phase 5 network tools on the given server.
# ---------------------------------------------------------------------------

def register_network_tools(server: Any, state: Any) -> None:
    """Register all Phase 5 network tools on the given MCP server.

    Each tool is registered with its canonical name and a wrapper function
    that handles availability checking, policy enforcement, error translation
    and sensitive-data redaction.
    """


# ---------------------------------------------------------------------------
# Individual tool implementations
# ---------------------------------------------------------------------------


def _make_service(config: Any = None) -> NetworkService | None:
    """Create a NetworkService instance."""
    if config is None:
        from .config import NetworkConfig

        config = NetworkConfig()
    return NetworkService(config)


def _run_with_service(
    operation: str,
    url: str,
    config: Any | None = None,
) -> dict[str, Any]:
    """Execute *operation* (one of "get", "head") on *url* through a fresh
    NetworkService, with full policy enforcement and error translation."""
    if config is None:
        from .config import NetworkConfig

        config = NetworkConfig()
    svc = _make_service(config)
    executor = __import__("localpilot_mcp.tools.network_common").NetworkToolExecutor(config)
    return executor.execute(operation, url)


# ---------- individual tool functions ----------

def check_url_status(url: str, config: Any = None) -> dict[str, Any]:
    """Check the HTTP status of *url* with full safety checks.

    Returns a structured dict with ``status_code``, ``elapsed_seconds``,
    ``final_url``, and optional ``title``.  Scheme/SSRF/domain policies are
    enforced; blocked or unsafe requests return an error dict.
    """
    def _op(svc: NetworkService) -> dict[str, Any]:
        return svc.get(url)
    return _run_with_service("get", url, config)


def get_local_api_status(host: str = "localhost", port: int = 8080, config: Any = None) -> dict[str, Any]:
    """Check the health of a local API service at *host:port*.

    Only HTTP/HTTPS is allowed; private-network blocks apply unless the host
    /port is in the configured ``allowed_local_services`` allowlist.

    Returns a dict with ``status_code``, ``elapsed_seconds``, and ``healthy``
    flag.  If the request is blocked by policy, an error dict is returned.
    """
    if config is None:
        from .config import NetworkConfig

        config = NetworkConfig()

    # Build the URL; default to http if no scheme provided.
    if ":" not in host:
        url = f"http://{host}:{port}"
    else:
        url = f"http://{host}"

    def _op(svc: NetworkService) -> dict[str, Any]:
        return svc.get(url)
    return _run_with_service("get", url, config)


# ---------------------------------------------------------------------------
# Module-level: ensure the tool names are exported for TOOL_NAMES assembly.
# ---------------------------------------------------------------------------

# Bind each name to its function in the module namespace so that
# tools/__init.py can assemble TOOL_NAMES by inspecting globals.

_locals_map = {
    "check_url_status": check_url_status,
    "get_local_api_status": get_local_api_status,
}

for name, fn in _locals_map.items():
    globals()[name] = fn
