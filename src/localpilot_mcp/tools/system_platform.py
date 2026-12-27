"""Phase 3 platform tools: battery, OS information, uptime and installed applications."""

from __future__ import annotations

import logging

from mcp.server import MCPServer

from ..runtime import RuntimeState
from ..system_models import (
    BatteryStatusReport,
    InstalledApplicationsReport,
    OsInformationReport,
    SystemUptimeReport,
)
from .common import READ_ONLY_ANNOTATIONS
from .system_common import run_system_tool

__all__ = [
    "GET_BATTERY_STATUS_TOOL",
    "GET_INSTALLED_APPLICATIONS_TOOL",
    "GET_OS_INFORMATION_TOOL",
    "GET_SYSTEM_UPTIME_TOOL",
    "register_system_platform_tools",
]

GET_BATTERY_STATUS_TOOL = "get_battery_status"
GET_OS_INFORMATION_TOOL = "get_os_information"
GET_SYSTEM_UPTIME_TOOL = "get_system_uptime"
GET_INSTALLED_APPLICATIONS_TOOL = "get_installed_applications"
logger = logging.getLogger(__name__)


def register_system_platform_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register battery, OS, uptime and installed-application tools in phase order."""

    @server.tool(
        name=GET_BATTERY_STATUS_TOOL,
        title="Get battery status",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_battery_status() -> BatteryStatusReport:
        """Return battery charge and power-source status; desktops without a battery are explicit."""
        return run_system_tool(
            GET_BATTERY_STATUS_TOOL,
            state,
            logger,
            lambda: state.system.get_battery_status(),
        )

    @server.tool(
        name=GET_OS_INFORMATION_TOOL,
        title="Get OS information",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_os_information() -> OsInformationReport:
        """Return OS identity and whitelisted read-only Windows version metadata."""
        return run_system_tool(
            GET_OS_INFORMATION_TOOL,
            state,
            logger,
            lambda: state.system.get_os_information(),
        )

    @server.tool(
        name=GET_SYSTEM_UPTIME_TOOL,
        title="Get system uptime",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_system_uptime() -> SystemUptimeReport:
        """Return system boot time and uptime derived from the OS boot timestamp."""
        return run_system_tool(
            GET_SYSTEM_UPTIME_TOOL,
            state,
            logger,
            lambda: state.system.get_system_uptime(),
        )

    @server.tool(
        name=GET_INSTALLED_APPLICATIONS_TOOL,
        title="List installed applications",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_installed_applications() -> InstalledApplicationsReport:
        """Return deduplicated applications from standard Windows uninstall registry keys."""
        return run_system_tool(
            GET_INSTALLED_APPLICATIONS_TOOL,
            state,
            logger,
            lambda: state.system.get_installed_applications(),
        )
