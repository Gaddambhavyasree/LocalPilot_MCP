"""Shared executor for the Phase 3 read-only system-intelligence tools."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import TypeVar

from mcp.server.mcpserver.exceptions import ToolError

from ..errors import SystemServiceError
from ..runtime import RuntimeState
from .common import elapsed_ms, log_failure, log_success

__all__ = ["run_system_tool"]

T = TypeVar("T")


def run_system_tool(
    tool_name: str,
    state: RuntimeState,
    logger: logging.Logger,
    action: Callable[[], T],
) -> T:
    """Execute a read-only system tool with safe errors and optional counters."""

    started = time.perf_counter()
    try:
        result = action()
    except SystemServiceError as exc:
        logger.warning(
            "tool.rejected",
            extra={
                "tool": tool_name,
                "duration_ms": elapsed_ms(started),
                "outcome": "denied",
                "error_code": exc.code,
            },
        )
        raise ToolError(str(exc)) from None
    except Exception as exc:
        log_failure(logger, tool_name, started, exc)
        raise ToolError(
            "System information operation failed due to an internal error."
        ) from None
    else:
        log_success(logger, tool_name, started)
        return result
    finally:
        state.record_tool_call(tool_name)
