"""Small helpers shared by tool modules."""

from __future__ import annotations

import importlib.metadata
import logging
import time
from datetime import datetime, timezone

from mcp.types import ToolAnnotations

__all__ = [
    "READ_ONLY_ANNOTATIONS",
    "elapsed_ms",
    "package_version",
    "utc_now",
]

# Every Phase 1 tool is a read-only, non-destructive, idempotent, local probe.
READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def elapsed_ms(started: float) -> float:
    """Return elapsed wall time in milliseconds, rounded for logs."""

    return round((time.perf_counter() - started) * 1000.0, 3)


def package_version(distribution: str) -> str:
    """Return an installed distribution version without importing it."""

    try:
        return importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        return "unknown"


def log_failure(
    logger: logging.Logger,
    tool_name: str,
    started: float,
    exc: Exception,
) -> None:
    """Log an unexpected tool failure with traceback and safe structured fields."""

    logger.error(
        "tool.failed",
        extra={
            "tool": tool_name,
            "duration_ms": elapsed_ms(started),
            "outcome": "error",
            "error_type": type(exc).__name__,
        },
        exc_info=exc,
    )


def log_success(
    logger: logging.Logger,
    tool_name: str,
    started: float,
) -> None:
    """Log a successful tool completion with duration."""

    logger.info(
        "tool.completed",
        extra={
            "tool": tool_name,
            "duration_ms": elapsed_ms(started),
            "outcome": "ok",
        },
    )
