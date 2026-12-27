"""Shared executor for the Phase 4 application-management tools."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import TypeVar

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..errors import ApplicationServiceError
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS, elapsed_ms, log_failure, log_success

__all__ = [
    "LAUNCH_ANNOTATIONS",
    "READ_ONLY_ANNOTATIONS",
    "run_application_tool",
]

T = TypeVar("T")

# Launching changes local process state: not read-only, not destructive (no
# arguments, no shell, allowlisted executable only), not idempotent, local only.
LAUNCH_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)


def run_application_tool(
    tool_name: str,
    state: RuntimeState,
    logger: logging.Logger,
    action: Callable[[], T],
) -> T:
    """Execute a Phase 4 tool with safe errors and optional counters."""

    started = time.perf_counter()
    try:
        result = action()
    except ApplicationServiceError as exc:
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
            "Application management operation failed due to an internal error."
        ) from None
    else:
        log_success(logger, tool_name, started)
        return result
    finally:
        state.record_tool_call(tool_name)
