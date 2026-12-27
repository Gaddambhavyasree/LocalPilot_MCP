"""get_runtime_info tool: Python, process and dependency details."""

from __future__ import annotations

import logging
import os
import platform
import time

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from .. import __version__
from ..models import DependencyVersions, RuntimeInfoReport
from ..runtime import RuntimeState
from .common import (
    READ_ONLY_ANNOTATIONS,
    log_failure,
    log_success,
    package_version,
    utc_now,
)

__all__ = ["TOOL_NAME", "register_runtime_info_tools"]

TOOL_NAME = "get_runtime_info"
logger = logging.getLogger(__name__)


def _collect_runtime_info(state: RuntimeState) -> RuntimeInfoReport:
    dependencies = DependencyVersions(
        mcp_sdk=package_version("mcp"),
        mcp_types=package_version("mcp-types"),
        pydantic=package_version("pydantic"),
        psutil=package_version("psutil"),
    )
    return RuntimeInfoReport(
        collected_at=utc_now(),
        server_name=state.config.server.name,
        server_version=__version__,
        phase="phase-4-application-management",
        transport="stdio",
        python_version=platform.python_version(),
        python_implementation=platform.python_implementation(),
        platform_system=platform.system(),
        platform_release=platform.release(),
        platform_machine=platform.machine(),
        process_id=os.getpid(),
        process_started_at=state.started_at,
        uptime_seconds=state.uptime_seconds,
        config_loaded=state.config.source_path is not None,
        log_level=state.config.logging.level,
        dependencies=dependencies,
    )


def register_runtime_info_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the runtime information tool."""

    @server.tool(
        name=TOOL_NAME,
        title="Get LocalPilot runtime information",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_runtime_info() -> RuntimeInfoReport:
        """Return Python, process, transport and dependency versions for the running LocalPilot server."""
        started = time.perf_counter()
        try:
            report = _collect_runtime_info(state)
        except Exception as exc:
            log_failure(logger, TOOL_NAME, started, exc)
            raise ToolError(
                "Unable to collect runtime information due to an internal error."
            ) from None
        else:
            log_success(logger, TOOL_NAME, started)
            return report
        finally:
            state.record_tool_call(TOOL_NAME)
