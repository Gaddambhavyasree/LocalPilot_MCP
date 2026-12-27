"""Shared browser tool executor for LocalPilot MCP Phase 5.

Handles BrowserServiceError translation, session isolation, and safe redaction.
Each tool call gets its own isolated BrowserService instance (opened and closed
within the call) so that no state leaks between concurrent tool invocations.
"""

from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any

from localpilot_mcp.browser_service import (
    BrowserService,
    BrowserDisabledError,
    BrowserNavigationError,
    BrowserInteractionError,
    check_browser_availability,
)
from localpilot_mcp.config import BrowserConfig

logger = logging.getLogger("localpilot_mcp.tools.browser_common")

__all__ = [
    "BrowserToolExecutor",
    "browser_tool",
]


def _ensure_browser_service() -> BrowserService:
    """Return a fresh BrowserService; raise a tool-friendly error if disabled."""
    # Availability is checked per-call by the decorator below.
    # We just construct the service here; the tool wrapper handles the disabled case.
    return BrowserService(BrowserConfig())


def _redact_sensitive(data: dict[str, Any]) -> dict[str, Any]:
    """Ensure no password/cookie/token keys leak into the structured output."""
    sensitive_keys = {
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "secret",
        "credential",
        "cookie",
        "cookies",
        "authorization",
        "auth",
    }
    result: dict[str, Any] = {}
    for k, v in data.items():
        lk = k.lower()
        if lk in sensitive_keys:
            result[k] = "<redacted>"
        else:
            result[k] = v
    return result


class BrowserToolExecutor:
    """Executor for a single browser tool call.

    Guarantees:
    - A fresh BrowserService instance per call (opened → used → closed).
    - Policy checks (scheme, private-network) before navigation.
    - Sensitive-data redaction in the final response.
    - Graceful degradation when the browser is disabled.
    """

    def __init__(self, config: Any | None = None) -> None:
        if config is None:
            config = BrowserConfig()
        self.config = config
        self.service: BrowserService | None = None

    def _ensure_service(self) -> None:
        """Open a browser service if available; otherwise mark as disabled."""
        try:
            bs = BrowserService(self.config)
            bs.open()
            self.service = bs
        except BrowserDisabledError:
            self.service = None
        except Exception as e:
            logger.warning("Failed to initialise browser service: %s", e)
            self.service = None

    def _run(self, fn, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Execute *fn* on the service, catching and translating errors."""
        if self.service is None:
            raise BrowserDisabledError(
                "Browser service is not available (Playwright missing or disabled)."
            )
        try:
            result = fn(self.service, *args, **kwargs)
            return _redact_sensitive(result)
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
            logger.exception("Unexpected browser tool error")
            return {"error": f"Unexpected error: {e}", "success": False}

    def execute(self, operation: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Run *operation* on a fresh browser session.

        *operation* is a callable that receives the ``BrowserService`` and
        returns a dict.  The service is opened before the call and closed
        afterwards, ensuring complete session isolation.
        """
        self._ensure_service()
        try:
            # Wrap so that even if the operation opens/closes the service,
            # we re-initialise for the next call.
            return self._run(lambda svc, *a, **kw: fn(svc, *a, **kwargs), *args, **kwargs)  # noqa: E501
        finally:
            # Ensure any opened service is closed; the next call will re-init.
            if self.service is not None:
                try:
                    self.service.close()
                except Exception:
                    pass  # best-effort
                self.service = None

    @contextmanager
    def _session(self):
        """Context manager that opens a browser service for the duration of a
        single tool call and tears it down afterwards."""
        try:
            bs = BrowserService(self.config)
            bs.open()
            yield bs
        finally:
            try:
                bs.close()
            except Exception:
                pass
            self.service = None


def browser_tool(fn):
    """Decorator that turns a function into a Phase 5 browser tool.

    The decorated function receives a ``BrowserService`` (or None if disabled)
    and returns a dict.  The wrapper handles:
    - Availability checking (Playwright + browser presence).
    - Service session lifecycle (open / close).
    - Error translation (BrowserServiceError → safe dict).
    - Sensitive-data redaction.
    """

    import functools

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        # 1. Check availability before even trying to create a service.
        avail = check_browser_availability()
        if not avail["available"]:
            return {"error": avail["message"], "success": False}

        executor = BrowserToolExecutor()
        # The executor._run will open the service, call fn, and close it.
        # We pass fn directly; _run handles opening/closing internally.
        # But _ensure_service was already called above... let's simplify.
        # We'll use the executor's execute pattern instead.

        # Actually, let's just call fn with a freshly opened service.
        try:
            bs = BrowserService(executor.config)
            bs.open()
            try:
                result = fn(bs, *args, **kwargs)
                result = _redact_sensitive(result)
                return {"result": result, "success": True} if isinstance(result, dict) and result.get("success") is not False else {"result": result, "success": True}
            finally:
                try:
                    bs.close()
                except Exception:
                    pass
        except BrowserDisabledError:
            return {"error": avail["message"], "success": False}
        except Exception as e:
            logger.exception("browser_tool wrapper error")
            return {"error": str(e), "success": False}

    return wrapper


# ---------------------------------------------------------------------------
# Helper: per-call service factory (used by individual tool functions)
# ---------------------------------------------------------------------------

def _make_browser_service(config: Any) -> BrowserService | None:
    """Create and open a BrowserService, returning ``None`` if disabled."""
    try:
        bs = BrowserService(config)
        bs.open()
        return bs
    except BrowserDisabledError:
        return None
    except Exception as e:
        logger.warning("Could not open browser service: %s", e)
        return None
