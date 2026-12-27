"""get_server_status tool: server state, registered tools and safety summary."""

from __future__ import annotations

import logging
import os
import time

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .. import __version__
from ..models import LoggingStatus, SafetyStatus, ServerStatusReport
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS, log_failure, log_success, utc_now

__all__ = ["TOOL_NAME", "register_server_status_tools"]

TOOL_NAME = "get_server_status"
logger = logging.getLogger(__name__)


def _collect_server_status(state: RuntimeState) -> ServerStatusReport:
    registered_tools = list(state.registered_tools)
    return ServerStatusReport(
        status="running",
        server_name=state.config.server.name,
        version=__version__,
        phase="phase-4-application-management",
        transport="stdio",
        process_id=os.getpid(),
        started_at=state.started_at,
        checked_at=utc_now(),
        uptime_seconds=state.uptime_seconds,
        registered_tools=registered_tools,
        tool_count=len(registered_tools),
        tool_call_counts=state.call_counts_snapshot(),
        logging=LoggingStatus(
            level=state.config.logging.level,
            file_enabled=state.config.logging.file is not None,
        ),
        safety=SafetyStatus(),
    )


def register_server_status_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the server status tool."""

    @server.tool(
        name=TOOL_NAME,
        title="Get LocalPilot server status",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_server_status() -> ServerStatusReport:
        """Return server uptime, registered tools, call counts, logging mode and enforced safety properties."""
        started = time.perf_counter()
        try:
            report = _collect_server_status(state)
        except Exception as exc:
            log_failure(logger, TOOL_NAME, started, exc)
            raise ToolError(
                "Unable to collect server status due to an internal error."
            ) from None
        else:
            log_success(logger, TOOL_NAME, started)
            return report
        finally:
            state.record_tool_call(TOOL_NAME)
