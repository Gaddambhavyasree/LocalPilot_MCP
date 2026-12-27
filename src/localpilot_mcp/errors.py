"""LocalPilot exception hierarchy."""

from __future__ import annotations

__all__ = [
    "ApplicationServiceError",
    "ConfigError",
    "FilesystemError",
    "LocalPilotError",
    "SystemServiceError",
]


class LocalPilotError(Exception):
    """Base class for expected LocalPilot errors."""


class ConfigError(LocalPilotError):
    """Raised when LocalPilot configuration is missing, malformed or unsafe."""


class FilesystemError(LocalPilotError):
    """A safely reportable filesystem policy or operation error.

    ``code`` is a stable machine-readable category used for audit logs and
    tests. The exception text is safe to return to an MCP client: it must
    never contain OS error messages, absolute host paths or file contents.
    """

    def __init__(self, message: str, *, code: str = "filesystem_error") -> None:
        super().__init__(message)
        self.code = code


class SystemServiceError(LocalPilotError):
    """A safely reportable system-intelligence error.

    ``code`` is a stable machine-readable category used for structured logs and
    tests. The message is safe to return to an MCP client and never includes OS
    exception details, command lines, environment values or registry secrets.
    """

    def __init__(self, message: str, *, code: str = "system_error") -> None:
        super().__init__(message)
        self.code = code


class ApplicationServiceError(LocalPilotError):
    """A safely reportable Phase 4 application-management validation error.

    ``code`` is a stable machine-readable category used for structured logs and
    tests. The message is safe to return to an MCP client and never contains OS
    exception text, command-line arguments, service binary paths or secrets.
    """

    def __init__(self, message: str, *, code: str = "application_error") -> None:
        super().__init__(message)
        self.code = code
