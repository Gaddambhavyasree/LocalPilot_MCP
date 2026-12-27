"""Shared helpers and annotations for the Phase 2 filesystem tools."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import TypeVar

from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from ..errors import FilesystemError
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS, elapsed_ms, log_failure, log_success

__all__ = [
    "CREATE_DIRECTORY_ANNOTATIONS",
    "CREATE_FILE_ANNOTATIONS",
    "DELETE_FILE_ANNOTATIONS",
    "MOVE_FILE_ANNOTATIONS",
    "READ_ONLY_ANNOTATIONS",
    "RENAME_FILE_ANNOTATIONS",
    "WRITE_FILE_ANNOTATIONS",
    "run_filesystem_tool",
]

T = TypeVar("T")

# Read-only operations: list_directory, search_files, read_file, get_file_metadata.
# They never modify the filesystem and never reach outside approved roots.

# Creating a new file never overwrites; destructive_hint is False because a
# collision is rejected instead of replacing existing data.
CREATE_FILE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=False,
    open_world_hint=False,
)

# write_file can replace an existing file, but only with overwrite=true and
# confirm=true; delete/move/rename require confirm=true as well.
WRITE_FILE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

CREATE_DIRECTORY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=False,
    idempotent_hint=True,
    open_world_hint=False,
)

MOVE_FILE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

RENAME_FILE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)

DELETE_FILE_ANNOTATIONS = ToolAnnotations(
    read_only_hint=False,
    destructive_hint=True,
    idempotent_hint=False,
    open_world_hint=False,
)


def run_filesystem_tool(
    tool_name: str,
    state: RuntimeState,
    logger: logging.Logger,
    action: Callable[[], T],
) -> T:
    """Execute a filesystem tool with stable errors, audit logging and counters."""

    started = time.perf_counter()
    try:
        result = action()
    except FilesystemError as exc:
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
            "Filesystem operation failed due to an internal error."
        ) from None
    else:
        log_success(logger, tool_name, started)
        return result
    finally:
        state.record_tool_call(tool_name)
