"""Phase 3 process tools: filtered/paginated process listing and safe details."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..runtime import RuntimeState
from ..system_models import ProcessDetailsReport, ProcessListReport
from ..system_service import (
    DEFAULT_PROCESS_LIMIT,
    MAX_FILTER_LENGTH,
    MAX_OFFSET,
    MAX_PID,
    MAX_PROCESS_LIMIT,
    MAX_STATUS_FILTER_LENGTH,
)
from .common import READ_ONLY_ANNOTATIONS
from .system_common import run_system_tool

__all__ = [
    "GET_PROCESS_DETAILS_TOOL",
    "GET_RUNNING_PROCESSES_TOOL",
    "register_system_process_tools",
]

GET_RUNNING_PROCESSES_TOOL = "get_running_processes"
GET_PROCESS_DETAILS_TOOL = "get_process_details"
logger = logging.getLogger(__name__)


def register_system_process_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the read-only process listing and process details tools."""

    @server.tool(
        name=GET_RUNNING_PROCESSES_TOOL,
        title="List running processes",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_running_processes(
        name_contains: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_FILTER_LENGTH,
                description="Case-insensitive substring match on process name.",
            ),
        ] = None,
        user_contains: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_FILTER_LENGTH,
                description="Case-insensitive substring match on owning username.",
            ),
        ] = None,
        status: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_STATUS_FILTER_LENGTH,
                description="Case-insensitive exact process state, e.g. running or sleeping.",
            ),
        ] = None,
        pid: Annotated[
            int | None,
            Field(
                default=None,
                ge=1,
                le=MAX_PID,
                description="Exact process ID filter.",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_PROCESS_LIMIT,
                description="Maximum process summaries to return in one page.",
            ),
        ] = DEFAULT_PROCESS_LIMIT,
        offset: Annotated[
            int,
            Field(
                ge=0,
                le=MAX_OFFSET,
                description="Number of matching processes to skip before returning results.",
            ),
        ] = 0,
    ) -> ProcessListReport:
        """List running processes with filtering and pagination; command lines are excluded."""
        return run_system_tool(
            GET_RUNNING_PROCESSES_TOOL,
            state,
            logger,
            lambda: state.system.get_running_processes(
                name_contains=name_contains,
                user_contains=user_contains,
                status=status,
                pid=pid,
                limit=limit,
                offset=offset,
            ),
        )

    @server.tool(
        name=GET_PROCESS_DETAILS_TOOL,
        title="Get process details",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_process_details(
        pid: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_PID,
                description="Process ID to inspect (read-only).",
            ),
        ],
    ) -> ProcessDetailsReport:
        """Inspect one process; environments are never read and command-line secrets are redacted."""
        return run_system_tool(
            GET_PROCESS_DETAILS_TOOL,
            state,
            logger,
            lambda: state.system.get_process_details(pid),
        )
