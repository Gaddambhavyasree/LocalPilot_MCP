"""Phase 3 metrics tools: CPU usage, memory usage and local disk usage."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..runtime import RuntimeState
from ..system_models import CpuUsageReport, DiskUsageReport, MemoryUsageReport
from .common import READ_ONLY_ANNOTATIONS
from .system_common import run_system_tool

__all__ = [
    "CPU_USAGE_TOOL",
    "DISK_USAGE_TOOL",
    "MEMORY_USAGE_TOOL",
    "register_system_metric_tools",
]

CPU_USAGE_TOOL = "get_cpu_usage"
MEMORY_USAGE_TOOL = "get_memory_usage"
DISK_USAGE_TOOL = "get_disk_usage"
logger = logging.getLogger(__name__)


def register_system_metric_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the read-only CPU, memory and disk usage tools."""

    @server.tool(
        name=CPU_USAGE_TOOL,
        title="Get CPU usage",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_cpu_usage(
        per_cpu: Annotated[
            bool,
            Field(
                description="Include a utilization percentage for each logical CPU.",
            ),
        ] = False,
    ) -> CpuUsageReport:
        """Return sampled CPU utilization, core counts and optional per-core readings."""
        return run_system_tool(
            CPU_USAGE_TOOL,
            state,
            logger,
            lambda: state.system.get_cpu_usage(per_cpu=per_cpu),
        )

    @server.tool(
        name=MEMORY_USAGE_TOOL,
        title="Get memory usage",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_memory_usage() -> MemoryUsageReport:
        """Return physical and swap memory totals and utilization without page contents."""
        return run_system_tool(
            MEMORY_USAGE_TOOL,
            state,
            logger,
            lambda: state.system.get_memory_usage(),
        )

    @server.tool(
        name=DISK_USAGE_TOOL,
        title="Get disk usage",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_disk_usage() -> DiskUsageReport:
        """Return local fixed-disk usage; remote, optical and disabled disks are excluded."""
        return run_system_tool(
            DISK_USAGE_TOOL,
            state,
            logger,
            lambda: state.system.get_disk_usage(),
        )
