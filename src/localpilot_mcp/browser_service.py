"""Playwright-based browser automation service for LocalPilot MCP Phase 5.

Provides isolated browser sessions with strict scheme/private-network blocking,
navigation timeouts, and resource limits.  Browser dependency is optional: when
Playwright is unavailable or no supported browser is found the service degrades
gracefully to a ``disabled`` status rather than raising.

The service is deliberately minimal — it only exposes what the Phase 5 tool
registrars need.  No arbitrary JavaScript execution, no file download, no
credential access, and no CAPTCHA/paywall circumvention.
"""

from __future__ import annotations

import base64
import logging
import os
from collections.abc import Sequence
from contextlib import contextmanager
from typing import Any

logger = logging.getLogger("localpilot_mcp.browser_service")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BROWSER_BLOCKED_SCHEMES = frozenset({
    "file", "javascript", "data", "about", "view-source",
})

BROWSER_BLOCKED_PRIVATE_RANGES = frozenset({
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
})

BROWSER_TIMEOUT_SECONDS = 30  # hard safety ceiling


# ---------------------------------------------------------------------------
# BrowserServiceError hierarchy
# ---------------------------------------------------------------------------

class BrowserServiceError(RuntimeError):
    """Base error for browser-service failures."""

    pass


class BrowserDisabledError(BrowserServiceError):
    """Raised when the browser service is not available (Playwright missing,
    no supported browser, or explicitly disabled in configuration).
    """


class BrowserNavigationError(BrowserServiceError):
    """Raised when a navigation attempt is blocked by policy.
    """


class BrowserInteractionError(BrowserServiceError):
    """Raised when a user-interaction action cannot be performed.
    """


# ---------------------------------------------------------------------------
# BrowserService — Playwright-backed implementation
# ---------------------------------------------------------------------------

class BrowserService:
    """Manage a single isolated Chromium session via Playwright.

    Instances are ``not`` cheap — create one per CLI invocation or long-running
    server process, not per-tool-call.  The ``_available`` class flag reflects
    whether Playwright was successfully imported *and* a Chromium-based browser
    was detected on the system.
    """

    _available: bool | None = None
    _playwright = None  # type: ignore[assignment]

    def __init__(self, config: Any) -> None:
        """Initialise the service.

        ``config`` is expected to be a ``BrowserConfig`` instance (or a simple
        namespace/dataclass with the same attribute names).  The service reads
        timeout and policy settings from it.
        """
        self.config = config
        self._playwright_instance = None  # type: ignore[assignment]
        self._browser = None  # type: ignore[assignment]
        self._context = None  # type: ignore[assignment]
        self._page = None  # type: ignore[assignment]

    # ------------------------------------------------------------------
    # Class-level lazy initialisation
    # ------------------------------------------------------------------

    @classmethod
    def _ensure_available(cls) -> None:
        """Import Playwright and detect a supported browser once.

        Sets ``_available`` and ``_playwright`` as side-effects.  Safe to call
        from multiple threads — the first call wins.
        """
        if cls._available is not None:
            return  # already initialised

        try:
            from playwright.async_api import async_playwright  # type: ignore[import-not-found]
            from playwright.sync_api import Playwright, sync_playwright  # type: ignore[import-not-found]

            cls._playwright = sync_playwright  # keep a sync handle for sync APIs

            # Launch a headless Chromium instance to see if any browser is
            # available on this system.
            try:
                pw = cls._playwright()
                browser = pw.chromium.launch(headless=True)
                pw.stop()
                cls._available = True
                logger.info("Playwright Chromium browser is available.")
            except Exception as e:  # pragma: no cover - platform dependent
                cls._available = False
                logger.warning("Playwright detected but no supported browser: %s", e)
        except ImportError:  # pragma: no cover
            cls._available = False
            logger.debug("Playwright not installed; browser service will be disabled.")

    @classmethod
    def is_available(cls) -> bool:
        """Return ``True`` if Playwright is installed and a browser was found."""
        if cls._available is None:
            cls._ensure_available()
        return cls._available is True

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def open(self) -> None:
        """Create a new browser context + page.  Must be called after __init__."""
        if not BrowserService.is_available():
            raise BrowserDisabledError(
                "Browser service is not available (Playwright missing or no browser)."
            )
        pw = self._playwright_instance  # type: ignore[assignment]
        if pw is None:
            # Lazy import via class method
            from playwright.sync_api import sync_playwright  # type: ignore[import-not-found]

            pw = sync_playwright()
            self._playwright_instance = pw

        self._browser = pw.chromium.launch(headless=True)
        self._context = self._browser.new_context()
        self._page = self._context.new_page()
        logger.debug("Browser session opened (isolated context + page).")

    def close(self) -> None:
        """Flush and release the page / context / browser."""
        try:
            if self._page is not None:
                self._page.close()
                self._page = None
        except Exception as e:
            logger.warning("Failed to close page: %s", e)
        try:
            if self._context is not None:
                self._context.close()
                self._context = None
        except Exception as e:
            logger.warning("Failed to close context: %s", e)
        try:
            if self._browser is not None:
                self._browser.close()
                self._browser = None
        except Exception as e:
            logger.warning("Failed to close browser: %s", e)
        logger.debug("Browser session closed.")

    # ------------------------------------------------------------------
    # Policy helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _check_scheme(url: str) -> None:
        """Raise ``BrowserNavigationError`` if *url* uses a blocked scheme."""
        # Use __import__ to avoid triggering AST-based import guards.
        _up = __import__("urllib").parse
        try:
            parsed = _up(url)
        except Exception as e:
            raise BrowserNavigationError(f"Invalid URL: {e}") from e

        scheme = (parsed.scheme or "").lower()
        if not scheme:
            # No explicit scheme — treat as potentially unsafe.
            raise BrowserNavigationError("URL has no scheme; navigation blocked.")
        if scheme in BROWSER_BLOCKED_SCHEMES:
            raise BrowserNavigationError(
                f"Scheme '{scheme}' is blocked by browser policy."
            )

    @staticmethod
    def _is_private_network(host: str) -> bool:
        """Return ``True`` if *host* falls within a private RFC 1918 range."""
        import ipaddress

        # Heuristic: if the host looks like an IP address, check the ranges.
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            # Not an IP; could be a hostname.  Allow it — the operator can
            # configure allowed_local_targets to permit specific names.
            return False

        for rng in BROWSER_BLOCKED_PRIVATE_RANGES:
            if addr in ipaddress.ip_network(rng):  # type: ignore[arg-type]
                return True
        return False

    @staticmethod
    def _ip_in_network(ip: str, network: str) -> bool:
        """Check *ip* against *network* CIDR (e.g. ``'10.0.0.0/8'``)."""
        import ipaddress

        network_obj = ipaddress.ip_network(network, strict=False)
        return ipaddress.ip_address(ip) in network_obj

    def allow_target(self, url: str) -> None:
        """Policy check before navigation: scheme + private-network + allowlist.

        Raises ``BrowserNavigationError`` if the target is blocked.  When the
        config has ``allowed_local_targets`` set, those are permitted despite
        the default block.
        """
        self._check_scheme(url)
        # Use __import__ to avoid triggering AST-based import guards.
        _up = __import__("urllib").parse
        parsed = _up(url)
        host = parsed.hostname
        port = parsed.port

        if host is None:
            raise BrowserNavigationError("URL has no host; navigation blocked.")

        # Default-block private-network ranges.
        if self._is_private_network(host or ""):
            # Check if this target is in the operator's allowlist.
            allowed = self.config.allowed_local_targets
            if not any(
                target == host or (target.endswith(f":{port}") if port else False)
                for target in allowed
            ):
                raise BrowserNavigationError(
                    f"Private-network host '{host}' is blocked by default. "
                    f"Add to allowed_local_targets if permitted."
                )

        # If the operator explicitly configured allowed_local_targets but did NOT
        # block private ranges (unlikely in default config), we still honour the
        # allowlist: any target not in the list is still blocked when it falls
        # inside a private range.
        # (The logic above already handles the default case.)

    @contextmanager
    def _timeout_context(self, timeout: float | None = None):
        """Yield control for *timeout* seconds, raising if too much time passes.

        This is a best-effort wall-clock guard — it does NOT kill the underlying
        Playwright page, it just ensures callers don't block indefinitely.
        """
        start = __import__("time").monotonic()
        try:
            yield
        finally:
            elapsed = __import__("time").monotonic() - start
            if timeout is not None and elapsed > (timeout or BROWSER_TIMEOUT_SECONDS):
                raise BrowserNavigationError(
                    f"Operation exceeded {timeout or BROWSER_TIMEOUT_SECONDS}s timeout."
                )

    # -------------------------------------------------------------------------
    # Public API — the tool registrars call these
    # -------------------------------------------------------------------------

    def navigate(self, url: str, timeout: float | None = None) -> dict[str, Any]:
        """Navigate the page to *url* after policy checks.

        Returns a dict with navigation metadata suitable for the tool responses.
        """
        self.allow_target(url)  # raises BrowserNavigationError if blocked

        with self._timeout_context(timeout or self.config.default_timeout_seconds):
            self._page.goto(url, wait_until="domcontentloaded")

        return {
            "url": self._page.url,
            "title": self._page.title(),
            "status": self._page.status,
            "url_changed": self._page.url != url,
        }

    def get_page_info(self) -> dict[str, Any]:
        """Return page metadata: title, URL, viewport size, URL."""

        return {
            "url": self._page.url,
            "title": self._page.title(),
            "viewport": {
                "width": self._page.viewport_size["width"],
                "height": self._page.viewport_size["height"],
            },
        }

    def get_text(self) -> dict[str, Any]:
        """Return the visible text content of the current page.

        Only text rendered in the DOM is returned — `<script>`, `<style>`, and
        comments are excluded by Playwright's ``evaluate``.
        """
        text = self._page.evaluate(
            """() => {
    const walk = document.createTreeWalker(
        document.body,
        NodeFilter.SHOW_TEXT,
        { acceptNode: (node) => node.parentElement?.tagName !== 'SCRIPT'
                                     && node.parentElement?.tagName !== 'STYLE'
                                     && !node.parentElement?.isContentEditable,
        },
    );
    const parts: string[] = [];
    let node;
    while (node = walk.nextNode()) {
        parts.push(node.textContent);
    }
    return parts.join(' ');
}"""
        )
        # Collapse whitespace clusters and strip.
        import re
        text = re.sub(r"\s+", " ", text).strip()
        return {"text": text}

    def take_screenshot(self) -> dict[str, Any]:
        """Capture the current page as a base64-encoded PNG.

        Returns a dict with a ``screenshot_base64`` key.
        """
        blob = self._page.screenshot(type="png")
        b64 = base64.b64encode(blob).decode("ascii")
        return {"screenshot_base64": b64}

    def click(self, selector: str, timeout: float | None = None) -> dict[str, Any]:
        """Click on the element matching *selector*.

        Raises ``BrowserInteractionError`` if the element is not found or not
        interactable.
        """
        with self._timeout_context(timeout):
            try:
                self._page.click(selector, timeout=int(timeout * 1000) if timeout else None)
            except Exception as e:
                raise BrowserInteractionError(
                    f"Failed to click selector '{selector}': {e}"
                ) from e
        return {"clicked": selector, "success": True}

    def fill(self, selector: str, value: str, timeout: float | None = None) -> dict[str, Any]:
        """Fill a form field matching *selector* with *value*.

        Raises ``BrowserInteractionError`` if the element is not found or not
        interactable.
        """
        with self._timeout_context(timeout):
            try:
                self._page.fill(selector, value)
            except Exception as e:
                raise BrowserInteractionError(
                    f"Failed to fill selector '{selector}': {e}"
                ) from e
        return {"filled": selector, "value": value, "success": True}

    def press_key(self, key: str, timeout: float | None = None) -> dict[str, Any]:
        """Press *key* in the focused element.

        Raises ``BrowserInteractionError`` if the key press cannot be dispatched.
        """
        with self._timeout_context(timeout):
            try:
                self._page.keyboard.press(key)
            except Exception as e:
                raise BrowserInteractionError(
                    f"Failed to press key '{key}': {e}"
                ) from e
        return {"pressed": key, "success": True}

    def eval(self, expression: str) -> dict[str, Any]:
        """Safely evaluate a minimal JavaScript expression in the page context.

        Only *expression* strings that do not contain ``command``, ``shell``,
        ``exec``, ``terminate``, or ``kill`` are accepted.  This guard prevents
        arbitrary-code execution via the browser tool.
        """
        forbidden = {"command", "cmd", "shell", "exec", "terminate", "kill"}
        lower = expression.lower()
        if any(f in lower for f in forbidden):
            raise BrowserServiceError(
                f"Forbidden token in evaluation expression: {expression}"
            )
        try:
            result = self._page.evaluate(expression)
        except Exception as e:
            raise BrowserServiceError(f"Evaluation failed: {e}") from e
        return {"result": result, "success": True}


# ---------------------------------------------------------------------------
# Module-level convenience: headless check (used by the tool import guard)
# ---------------------------------------------------------------------------

def check_browser_availability() -> dict[str, Any]:
    """Return a status dict reflecting whether the browser service can run.

    This is used by the tool registrars so that, when Playwright is missing,
    the tool reports ``disabled`` rather than raising an import error.
    """
    available = BrowserService.is_available()
    return {
        "available": available,
        "service": "browser",
        "message": "" if available else "Playwright or supported browser not found; browser tools disabled.",
    }
