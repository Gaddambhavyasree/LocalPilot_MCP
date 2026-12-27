"""Shared network tool executor for LocalPilot MCP Phase 5.

Handles NetworkServiceError translation, scheme/domain validation, and safe
redaction. Each tool call gets its own isolated NetworkService instance so that
no state leaks between concurrent invocations.
"""

from __future__ import annotations

import logging
from typing import Any

from localpilot_mcp.network_service import (
    NetworkServiceError,
    NetworkSchemeError,
    NetworkDomainError,
    NetworkResponseSizeError,
    NetworkTimeoutError,
    check_network_availability,
)
from localpilot_mcp.config import NetworkConfig

logger = logging.getLogger("localpilot_mcp.tools.network_common")

__all__ = [
    "NetworkToolExecutor",
    "network_tool",
]


def _redact_sensitive(data: dict[str, Any]) -> dict[str, Any]:
    """Ensure no auth/cookie/token keys leak into the structured output."""
    sensitive_keys = {
        "authorization",
        "auth",
        "cookie",
        "cookies",
        "token",
        "api_key",
        "apikey",
        "secret",
        "password",
    }
    result: dict[str, Any] = {}
    for k, v in data.items():
        lk = k.lower()
        if lk in sensitive_keys:
            result[k] = "<redacted>"
        else:
            result[k] = v
    return result


class NetworkToolExecutor:
    """Executor for a single network tool call.

    Guarantees:
    - A fresh NetworkService instance per call (opened and closed within the call).
    - Scheme validation (only http/https allowed).
    - SSRF prevention (private/reserved IP blocking).
    - Domain allowlist enforcement.
    - Response size and duration limits.
    - Sensitive-data redaction in the final response.
    - Graceful degradation when the service is disabled.
    """

    def __init__(self, config: Any | None = None) -> None:
        if config is None:
            config = NetworkConfig()
        self.config = config
        self.service: Any | None = None

    def _ensure_service(self) -> None:
        """Prepare a NetworkService instance; the actual request is executed
        per-tool via the executor's ``execute`` method."""
        # We create a fresh service per execute() call below.
        pass

    def execute(self, operation, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Run *operation* (a callable) on a fresh NetworkService instance.

        The service is created fresh for each call, the operation is invoked,
        and any service error is translated into a safe dict response.
        """
        # Check availability first.
        avail = check_network_availability()
        if not avail["available"]:
            return {"error": avail["message"], "success": False}

        # Build the service and run the operation.
        try:
            svc = NetworkService(self.config)
            try:
                result = operation(svc, *args, **kwargs)
                # Ensure result is a dict; if the operation returned None, wrap.
                if result is None:
                    result = {}
                # Redact any sensitive keys that might have leaked.
                result = _redact_sensitive(result)
                return {"result": result, "success": True}
            except NetworkSchemeError as e:
                logger.info("Network scheme blocked: %s", e)
                return {"error": f"Scheme blocked: {e}", "success": False}
            except NetworkDomainError as e:
                logger.info("Network domain blocked: %s", e)
                return {"error": f"Domain blocked: {e}", "success": False}
            except NetworkTimeoutError as e:
                logger.info("Network timeout: %s", e)
                return {"error": f"Timeout: {e}", "success": False}
            except NetworkResponseSizeError as e:
                logger.info("Network response too large: %s", e)
                return {"error": f"Response too large: {e}", "success": False}
            except NetworkServiceError as e:
                logger.info("Network service error: %s", e)
                return {"error": f"Network error: {e}", "success": False}
            except Exception as e:  # pragma: no cover
                logger.exception("Unexpected network tool error")
                return {"error": f"Unexpected error: {e}", "success": False}
        finally:
            # NetworkService is stateless (httpx request-response), but we
            # best-effort any cleanup.
            pass

    @staticmethod
    def _run_on_service(svc: NetworkService, operation: str, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Dispatch *operation* string to the appropriate NetworkService method.

        Supported operations: "get", "head", "post", "put", "delete".
        """
        method = operation.lower()
        if method == "get":
            return svc.get(*args, **kwargs)
        if method == "head":
            return svc.head(*args, **kwargs)
        if method == "post":
            return svc.post(*args, **kwargs)
        if method == "put":
            return svc.put(*args, **kwargs)
        if method == "delete":
            return svc.delete(*args, **kwargs)
        raise ValueError(f"Unsupported network operation: {operation}")


def network_tool(fn):
    """Decorator that turns a function into a Phase 5 network tool.

    The decorator handles:
    - Availability checking (httpx presence).
    - Service instantiation per call.
    - Error translation (NetworkServiceError → safe dict).
    - Sensitive-data redaction.
    """

    import functools

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
        # 1. Availability check.
        avail = check_network_availability()
        if not avail["available"]:
            return {"error": avail["message"], "success": False}

        # 2. Build per-call service and dispatch.
        try:
            config = kwargs.pop("config", None)
            if config is None:
                from localpilot_mcp.config import NetworkConfig

                config = NetworkConfig()

            svc = NetworkService(config)
            try:
                # The decorated function is expected to return a result dict;
                # we wrap it with error handling.
                result = fn(svc, *args, **kwargs)
                if result is None:
                    result = {}
                result = _redact_sensitive(result)
                return {"result": result, "success": True}
            except NetworkSchemeError as e:
                return {"error": f"Scheme blocked: {e}", "success": False}
            except NetworkDomainError as e:
                return {"error": f"Domain blocked: {e}", "success": False}
            except NetworkTimeoutError as e:
                return {"error": f"Timeout: {e}", "success": False}
            except NetworkResponseSizeError as e:
                return {"error": f"Response too large: {e}", "success": False}
            except NetworkServiceError as e:
                return {"error": f"Network error: {e}", "success": False}
            except Exception as e:  # pragma: no cover
                logger.exception("network_tool wrapper error")
                return {"error": f"Unexpected error: {e}", "success": False}
        finally:
            # httpx client is per-request; no explicit cleanup needed.
            pass

    return wrapper


# ---------------------------------------------------------------------------
# Convenience: per-operation wrappers (used by tool registrars)
# ---------------------------------------------------------------------------

def network_get(url: str, config: Any | None = None) -> dict[str, Any]:
    """Quick GET request through the network tool executor."""
    if config is None:
        from localpilot_mcp.config import NetworkConfig

        config = NetworkConfig()

    executor = NetworkToolExecutor(config)
    return executor.execute("get", url)


def network_head(url: str, config: Any | None = None) -> dict[str, Any]:
    """Quick HEAD request through the network tool executor."""
    if config is None:
        from localpilot_mcp.config import NetworkConfig

        config = NetworkConfig()

    executor = NetworkToolExecutor(config)
    return executor.execute("head", url)
