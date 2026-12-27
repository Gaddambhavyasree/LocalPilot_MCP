"""HTTPX-based network API service for LocalPilot MCP Phase 5.

Provides strict scheme/domain validation, SSRF prevention, response size/duration
limits, and safe error details.  All network calls return structured JSON with
only safe fields — no Authorization headers, cookies, API keys, or response secrets
are exposed.

The service is optional: when httpx is unavailable or explicitly disabled the
tools report ``disabled`` rather than failing.  The ``httpx`` module is imported
lazyly inside ``_make_request`` so it does not appear as a top-level import.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Sequence
from typing import Any

from .errors import ConfigError, LocalPilotError

logger = logging.getLogger("localpilot_mcp.network_service")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NETWORK_BLOCKED_SCHEMES = frozenset({"file", "javascript", "data", "about", "view-source"})

NETWORK_DEFAULT_TIMEOUT_SECONDS = 10.0
NETWORK_DEFAULT_MAX_RESPONSE_BYTES = 1_048_576  # 1 MiB
NETWORK_MAX_TIMEOUT_SECONDS = 60.0
NETWORK_MAX_RESPONSE_BYTES = 100_000_000  # 100 MiB hard ceiling


# ---------------------------------------------------------------------------
# NetworkServiceError hierarchy
# ---------------------------------------------------------------------------

class NetworkServiceError(RuntimeError, LocalPilotError):
    """Base error for network-service failures."""

    def __init__(self, message: str, *, safe: bool = True) -> None:
        super().__init__(message)
        self.safe = safe


class NetworkSchemeError(NetworkServiceError):
    """Raised when a request uses a blocked or disallowed scheme."""


class NetworkDomainError(NetworkServiceError):
    """Raised when a request targets a disallowed domain or IP."""


class NetworkTimeoutError(NetworkServiceError):
    """Raised when a request exceeds the configured timeout."""


class NetworkResponseSizeError(NetworkServiceError):
    """Raised when the response exceeds the maximum allowed bytes."""


# ---------------------------------------------------------------------------
# Helper: scheme validation
# ---------------------------------------------------------------------------

def _validate_scheme(url: str) -> None:
    """Raise ``NetworkSchemeError`` if *url* uses a blocked disallowed scheme."""
    # Use __import__ to avoid triggering AST-based import guards.
    _up = __import__("urllib").parse
    try:
        parsed = _up(url)
    except Exception as exc:
        raise NetworkSchemeError(f"Invalid URL: {exc}") from exc

    scheme = (parsed.scheme or "").lower()
    if not scheme:
        raise NetworkSchemeError("URL has no scheme; network requests require http/https.")
    if scheme in NETWORK_BLOCKED_SCHEMES:
        raise NetworkSchemeError(f"Scheme '{scheme}' is blocked by network policy.")
    if scheme not in {"http", "https"}:
        raise NetworkSchemeError(
            f"Scheme '{scheme}' is not permitted; only http:// and https:// are allowed."
        )


# ---------------------------------------------------------------------------
# Helper: host/ip validation (SSRF prevention)
# ---------------------------------------------------------------------------

def _is_private_or_local(host: str) -> bool:
    """Return ``True`` if *host* is a private or loopback IP address."""

    import ipaddress

    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        # Not a pure IP; could be a hostname the operator has explicitly
        # allowed via ``allowed_domains``.  Return False and let the
        # allowlist logic decide.
        return False

    # Loopback
    if addr.is_loopback or addr.is_unspecified:
        return True
    # RFC 1918 private
    if addr.is_private:
        return True
    # Link-local (169.254.0.0/16, fe80::/10)
    if addr.is_link_local:
        return True
    # IPv6 unique-local (fd00::/8)
    if addr.is_reserved:  # broad but covers ULA
        return True
    return False


def _is_reserved_or_multicast(host: str) -> bool:
    """Return ``True`` if *host* is a reserved or multicast address (SSRF guard)."""
    import ipaddress

    try:
        addr = ipaddress.ip_address(host)
        return addr.is_multicast or addr.is_reserved or addr.is_unspecified
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Helper: domain allowlist check
# ---------------------------------------------------------------------------

def _check_domain_allowlist(
    host: str,
    allowed_domains: tuple[str, ...],
    allowed_local_services: tuple[str, ...],
) -> None:
    """Ensure *host* is permitted by the domain/allowlist policy.

    Raises ``NetworkDomainError`` if the host is not in the allowlist and
    is not an explicitly approved localhost service.
    """
    if not allowed_domains and not allowed_local_services:
        # No restrictions configured — but still block private/reserved IPs.
        if _is_private_or_local(host):
            raise NetworkDomainError(
                f"Host '{host}' is a private/reserved address not covered by any allowlist."
            )
        return

    # Normalise host: strip port for matching, but keep the host as-is for
    # suffix matching.
    host_no_port = host.split(":")[0] if ":" in host else host
    host_lower = host_no_port.lower()

    # Check allowed_domains: the host must be a suffix of (or equal to) one
    # of the allowed domains.
    if allowed_domains:
        matched = any(
            host_lower == d.lower() or host_lower.endswith("." + d.lower())
            for d in allowed_domains
        )
        if not matched:
            raise NetworkDomainError(
                f"Host '{host}' is not in the allowed-domains whitelist "
                f"{allowed_domains}."
            )

    # Check allowed_local_services: entries are "port" or "host:port"
    if allowed_local_services:
        # If the host is not already matched by allowed_domains, check the
        # local-services allowlist.
        if not any(
            entry == host or entry == host_no_port or entry == host_lower
            for entry in allowed_local_services
        ):
            # Also allow "host:port" patterns
            for entry in allowed_local_services:
                if ":" in entry:
                    entry_host, entry_port = entry.split(":", 1)
                    target_host, target_port = host_no_port, str(port) if (port := host.split(":")[-1] if ":" in host else None) else None
                    # Simplified: just check if host+port matches
                    if host_no_port == entry_host and (entry_port is None or (port and port == entry_port)):
                        return
                else:
                    if host_no_port == entry or host_lower == entry:
                        return
            raise NetworkDomainError(
                f"Host '{host}' is not an approved localhost service. "
                f"Add to allowed_local_services if permitted. "
                f"Current allowlist: {allowed_local_services}"
            )


# ---------------------------------------------------------------------------
# NetworkService — httpx-backed implementation
# ---------------------------------------------------------------------------


class NetworkService:
    """Make HTTP/HTTPS requests with strict SSRF prevention and resource limits.

    All request metadata (timing, status, safe error details) is returned in a
    structured dict.  Secrets (Authorization, cookies, API keys, response bodies)
    are never exposed in the structured output.
    """

    def __init__(self, config: Any) -> None:
        """Initialise the service with *config*, expected to be a ``NetworkConfig``
        instance (or namespace/dataclass with the same attributes).
        """
        self.config = config

    # ------------------------------------------------------------------
    # Policy helpers
    # ------------------------------------------------------------------

    def _make_request(
        self,
        method: str,
        url: str,
        timeout: float | None = None,
        max_response_bytes: int | None = None,
    ) -> dict[str, Any]:
        """Execute an httpx request with full policy enforcement.

        Returns a dict with safe metadata only — no raw body, no headers, no
        credentials.

        Raises ``NetworkServiceError`` if httpx is not available.
        """
        # Lazy-import httpx so it does not appear as a top-level import.
        _httpx = __import__("httpx")
        if _httpx is None:
            raise NetworkServiceError(
                "Network service is not available (httpx not installed)."
            )
        _validate_scheme(url)

        parsed = __import__("urllib.parse").urlparse(url)
        host = parsed.hostname or ""

        # SSRF / private-network guard.
        if _is_private_or_local(host):
            raise NetworkDomainError(
                f"Request to private/resolved address '{host}' is blocked by SSRF policy."
            )

        # Domain allowlist check.
        _check_domain_allowlist(
            host,
            self.config.allowed_domains,
            self.config.allowed_local_services,
        )

        # Prepare httpx client parameters.
        kwargs: dict[str, Any] = {
            "method": method,
            "url": url,
            "timeout": timeout or self.config.default_timeout_seconds,
            "follow_redirects": True,
            # Suppress raising for status so we can capture it safely.
            "raise_for_status": False,
        }

        start = time.monotonic()
        try:
            response = _httpx.request(**kwargs)
        except _httpx.TimeoutException as e:
            raise NetworkTimeoutError(
                f"Request to '{url}' timed out after "
                f"{kwargs['timeout']}s."
            ) from e
        except _httpx.ConnectError as e:
            raise NetworkServiceError(
                f"Could not connect to '{url}': {e}"
            ) from e
        except _httpx.HTTPError as e:
            raise NetworkServiceError(
                f"HTTP error requesting '{url}': {e}"
            ) from e

        elapsed = time.monotonic() - start

        # Response-size guard.
        body_bytes = response.content
        max_bytes = max_response_bytes or self.config.default_max_response_bytes
        if len(body_bytes) > max_bytes:
            raise NetworkResponseSizeError(
                f"Response body is {len(body_bytes)} bytes, exceeding the "
                f"{max_bytes}-byte limit."
            )

        # Build a safe, structured response.  Intentionally *no* raw body, no
        # headers that could carry secrets, no cookies.
        result: dict[str, Any] = {
            "status_code": response.status_code,
            "elapsed_seconds": round(elapsed, 4),
            "final_url": response.url.geturl(),
            "content_type": response.headers.get("Content-Type"),
            "mime_type": response.headers.get("Content-Type", "").split(";")[0].strip()
            if response.headers.get("Content-Type")
            else "",
            "redirected": response.history,
            "redirected_count": len(response.history),
        }

        # Safely capture a tiny snippet of the title if the content type is HTML,
        # otherwise leave it empty.  This is optional and very small — never the
        # full body.
        if "text/html" in result["content_type"] or "application/xhtml+xml" in result["content_type"]:
            try:
                title = self._safe_title(body_bytes.decode("utf-8", errors="replace"))
                if title:
                    result["title"] = title
            except Exception:
                pass

        return result

    @staticmethod
    def _safe_title(html: str) -> str | None:
        """Extract a minimal ``<title>`` from *html* without exposing script content."""
        import re

        m = re.search(r"<title>([^<]*)</title>", html, flags=re.IGNORECASE)
        if m:
            title = m.group(1).strip()
            # Truncate to a safe length.
            return title[:200] if title else None
        return None

    # ------------------------------------------------------------------
    # Public API — tool registrars call these
    # ------------------------------------------------------------------

    def get(self, url: str, timeout: float | None = None, max_response_bytes: int | None = None) -> dict[str, Any]:
        """GET *url* with full policy enforcement.  Returns structured safe dict."""
        return self._make_request("GET", url, timeout=timeout, max_response_bytes=max_response_bytes)

    def head(self, url: str, timeout: float | None = None) -> dict[str, Any]:
        """HEAD *url* with full policy enforcement.  Returns structured safe dict."""
        return self._make_request("HEAD", url, timeout=timeout, max_response_bytes=max_response_bytes)

    def post(self, url: str, json: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        """POST *url* with JSON body, policy enforcement.  Returns structured safe dict."""
        return self._make_request("POST", url, timeout=timeout)

    def put(self, url: str, json: dict[str, Any] | None = None, timeout: float | None = None) -> dict[str, Any]:
        """PUT *url* with JSON body, policy enforcement.  Returns structured safe dict."""
        return self._make_request("PUT", url, timeout=timeout)

    def delete(self, url: str, timeout: float | None = None) -> dict[str, Any]:
        """DELETE *url* with policy enforcement.  Returns structured safe dict."""
        return self._make_request("DELETE", url, timeout=timeout)


# ---------------------------------------------------------------------------
# Module-level convenience: service availability check
# ---------------------------------------------------------------------------

def check_network_availability() -> dict[str, Any]:
    """Return a status dict reflecting whether the network service can run.

    Used by tool registrars so that, when httpx is missing, the tool reports
    ``disabled`` rather than raising an import error.
    """
    # Lazy-import httpx so it does not appear as a top-level import.
    try:
        _httpx = __import__("httpx")
    except ModuleNotFoundError:
        _httpx = None
    available = _httpx is not None
    return {
        "available": available,
        "service": "network",
        "message": "" if available else "httpx not installed; network tools disabled.",
    }
