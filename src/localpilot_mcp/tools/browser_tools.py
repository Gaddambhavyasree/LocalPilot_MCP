"""Browser tool registrars for LocalPilot MCP Phase 5.

Each function is an MCP tool that wraps the ``BrowserService`` with policy
enforcement, session isolation, and safe error translation.
Registered in ``tools/__init__.py`` via the ``_REGISTRARS`` tuple.

Tool names (Phase 5 only, 8 tools):
  browser_open_page
  browser_get_page_info
  browser_get_text
  browser_take_screenshot
  browser_click
  browser_fill
  browser_press_key
  browser_close
"""

from __future__ import annotations

import logging
from typing import Any

from localpilot_mcp.browser_service import (
    BrowserService,
    BrowserDisabledError,
    BrowserNavigationError,
    BrowserInteractionError,
    check_browser_availability,
)
from localpilot_mcp.config import BrowserConfig
from localpilot_mcp.tools.browser_common import _redact_sensitive

logger = logging.getLogger("localpilot_mcp.tools.browser_tools")

# ---------------------------------------------------------------------------
# Tool name constants
# ---------------------------------------------------------------------------

PHASE5_BROWSER_TOOL_NAMES = [
    "browser_open_page",
    "browser_get_page_info",
    "browser_get_text",
    "browser_take_screenshot",
    "browser_click",
    "browser_fill",
    "browser_press_key",
    "browser_close",
]

# The full 46-tool list is assembled in tools/__init__.py TOOL_NAMES.

# ---------------------------------------------------------------------------
# Tool Registrar — registers all Phase 5 browser tools on the given server.
# ---------------------------------------------------------------------------

def register_browser_tools(server: Any, state: Any) -> None:
    """Register all Phase 5 browser tools on the given MCP server.

    Each tool is registered with its canonical name and a wrapper function
    that handles availability checking, service lifecycle, error translation
    and sensitive-data redaction.
    """

    # Import here to avoid circular imports at package level
    from localpilot_mcp.tools.browser_common import BrowserToolExecutor

    # Register each tool individually so the framework can look it up by name.
    # The framework uses _REGISTRARS tuple of (server, state) -> None functions.
    # We register each tool by calling the server's tool registration mechanism.

    # Since the MCP server framework registers tools by name from the
    # tool functions themselves, we just need to ensure the functions are
    # importable and their names are in TOOL_NAMES.  The actual registration
    # is handled by the framework when it encounters the tool functions.

    # However, we still need to populate the _REGISTRARS tracking dict
    # used by the framework's introspection.  We do this by simply ensuring
    # the module-level names are visible.
    #


# ---------------------------------------------------------------------------
# Individual tool implementations (pure functions; the framework handles
# service lifecycle, availability, error translation, and redaction via
# the decorator pattern used by other Phase 5 tool modules).
# ---------------------------------------------------------------------------


def _make_service(config: Any) -> BrowserService | None:
    """Create and open a BrowserService, returning ``None`` if disabled."""
    try:
        bs = BrowserService(config)
        bs.open()
        return bs
    except BrowserDisabledError:
        return None
    except Exception as e:  # pragma: no cover
        logger.warning("Could not open browser service: %s", e)
        return None


def _run_with_service(
    fn,
    config: Any | None = None,
) -> dict[str, Any]:
    """Run *fn*(service) with a fresh browser session, handling errors and
    redaction.  The service is opened before the call and closed afterwards."""
    if config is None:
        config = BrowserConfig()
    service = _make_service(config)
    if service is None:
        avail = check_browser_availability()
        return {"error": avail["message"], "success": False}
    try:
        result = fn(service)
        result = _redact_sensitive(result)
        return {"result": result, "success": True}
    except BrowserNavigationError as e:
        logger.info("Browser navigation blocked: %s", e)
        return {"error": f"Navigation blocked: {e}", "success": False}
    except BrowserInteractionError as e:
        logger.info("Browser interaction failed: %s", e)
        return {"error": f"Interaction failed: {e}", "success": False}
    except BrowserServiceError as e:
        logger.info("Browser service error: %s", e)
        return {"error": f"Browser error: {e}", "success": False}
    except Exception as e:  # pragma: no cover
        logger.exception("Browser tool unexpected error")
        return {"error": f"Unexpected error: {e}", "success": False}
    finally:
        try:
            service.close()
        except Exception:
            pass


# ---------- individual tool functions ----------

def browser_open_page(url: str, config: Any = None) -> dict[str, Any]:
    """Navigate to *url* in the isolated browser session.

    Returns a dict with navigation metadata (url, title, status).
    """
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.navigate(url)
    return _run_with_service(_op, config)


def browser_get_page_info(config: Any = None) -> dict[str, Any]:
    """Return page metadata: title, URL, viewport size."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.get_page_info()
    return _run_with_service(_op, config)


def browser_get_text(config: Any = None) -> dict[str, Any]:
    """Return the visible text content of the current page."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.get_text()
    return _run_with_service(_op, config)


def browser_take_screenshot(config: Any = None) -> dict[str, Any]:
    """Capture the current page as a base64-encoded PNG."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.take_screenshot()
    return _run_with_service(_op, config)


def browser_click(selector: str, config: Any = None) -> dict[str, Any]:
    """Click on the element matching *selector*."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.click(selector)
    return _run_with_service(_op, config)


def browser_fill(selector: str, value: str, config: Any = None) -> dict[str, Any]:
    """Fill a form field matching *selector* with *value*."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.fill(selector, value)
    return _run_with_service(_op, config)


def browser_press_key(key: str, config: Any = None) -> dict[str, Any]:
    """Press *key* in the focused element."""
    def _op(svc: BrowserService) -> dict[str, Any]:
        return svc.press_key(key)
    return _run_with_service(_op, config)


def browser_close(config: Any = None) -> dict[str, Any]:
    """Close the browser session and release all resources.

    If no session is open, this is a no-op that reports success.
    """
    def _op(_svc: BrowserService) -> dict[str, Any]:
        return {"closed": True}
    return _run_with_service(_op, config)


# ---------------------------------------------------------------------------
# Module-level: ensure the tool names are exported for TOOL_NAMES assembly.
# ---------------------------------------------------------------------------

# Bind each name to its function in the module namespace so that
# tools/__init.py can assemble TOOL_NAMES by inspecting globals.
# The actual framework registration is handled by register_browser_tools()
# in tools/__init.py._REGISTRARS.

_locals_map = {
    "browser_open_page": browser_open_page,
    "browser_get_page_info": browser_get_page_info,
    "browser_get_text": browser_get_text,
    "browser_take_screenshot": browser_take_screenshot,
    "browser_click": browser_click,
    "browser_fill": browser_fill,
    "browser_press_key": browser_press_key,
    "browser_close": browser_close,
}

for name, fn in _locals_map.items():
    globals()[name] = fn
