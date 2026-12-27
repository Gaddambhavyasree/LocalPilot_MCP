"""Phase 3 health tool: aggregated read-only system health summary."""

from __future__ import annotations

import logging

from mcp.server import MCPServer

from ..runtime import RuntimeState
from ..system_models import SystemHealthSummaryReport
from .common import READ_ONLY_ANNOTATIONS
from .system_common import run_system_tool

__all__ = ["GET_SYSTEM_HEALTH_SUMMARY_TOOL", "register_system_health_tools"]

GET_SYSTEM_HEALTH_SUMMARY_TOOL = "get_system_health_summary"
logger = logging.getLogger(__name__)


def register_system_health_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the aggregated system health summary tool."""

    @server.tool(
        name=GET_SYSTEM_HEALTH_SUMMARY_TOOL,
        title="Get system health summary",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_system_health_summary() -> SystemHealthSummaryReport:
        """Aggregate threshold-based CPU, memory, disk, battery and inventory health."""
        return run_system_tool(
            GET_SYSTEM_HEALTH_SUMMARY_TOOL,
            state,
            logger,
            lambda: state.system.get_system_health_summary(),
        )
