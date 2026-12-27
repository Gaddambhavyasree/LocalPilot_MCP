"""localpilot_health tool."""

from __future__ import annotations

import logging
import time

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .. import __version__
from ..models import HealthReport
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS, log_failure, log_success, utc_now

__all__ = ["TOOL_NAME", "register_health_tools"]

TOOL_NAME = "localpilot_health"
logger = logging.getLogger(__name__)


def register_health_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the lightweight LocalPilot health check tool."""

    @server.tool(
        name=TOOL_NAME,
        title="LocalPilot health check",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def localpilot_health() -> HealthReport:
        """Check that LocalPilot is alive and return basic liveness metadata."""
        started = time.perf_counter()
        try:
            report = HealthReport(
                status="healthy",
                server_name=state.config.server.name,
                version=__version__,
                checked_at=utc_now(),
                uptime_seconds=state.uptime_seconds,
                transport="stdio",
            )
        except Exception as exc:  # pragma: no cover - defensive boundary
            log_failure(logger, TOOL_NAME, started, exc)
            raise ToolError("LocalPilot health check failed.") from None
        else:
            log_success(logger, TOOL_NAME, started)
            return report
        finally:
            state.record_tool_call(TOOL_NAME)
