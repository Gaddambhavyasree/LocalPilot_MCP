"""Modular registration of all LocalPilot Phase 1, 2, 3, 4 and 5 tools."""

from __future__ import annotations

from collections.abc import Callable

from mcp.server import MCPServer

from ..runtime import RuntimeState
from .application_tools import (
    GET_APPLICATION_DETAILS_TOOL,
    GET_APPLICATION_STATUS_TOOL,
    LAUNCH_APPLICATION_TOOL,
    LIST_INSTALLED_APPLICATIONS_TOOL,
    LIST_STARTUP_APPLICATIONS_TOOL,
    register_application_tools,
)
from .docker_tools import (
    GET_DOCKER_STATUS_TOOL,
    LIST_DOCKER_CONTAINERS_TOOL,
    register_docker_tools,
)
from .filesystem_read import (
    GET_FILE_METADATA_TOOL,
    LIST_DIRECTORY_TOOL,
    READ_FILE_TOOL,
    SEARCH_FILES_TOOL,
    register_filesystem_read_tools,
)
from .filesystem_write import (
    CREATE_DIRECTORY_TOOL,
    CREATE_FILE_TOOL,
    DELETE_FILE_TOOL,
    MOVE_FILE_TOOL,
    RENAME_FILE_TOOL,
    WRITE_FILE_TOOL,
    register_filesystem_write_tools,
)
from .health import TOOL_NAME as HEALTH_TOOL
from .health import register_health_tools
from .local_service_tools import (
    GET_LOCAL_SERVICES_TOOL,
    register_local_service_tools,
)
from .runtime_info import TOOL_NAME as RUNTIME_INFO_TOOL
from .runtime_info import register_runtime_info_tools
from .server_status import TOOL_NAME as SERVER_STATUS_TOOL
from .server_status import register_server_status_tools
from .service_tools import (
    GET_RUNNING_SERVICES_TOOL,
    GET_SERVICE_DETAILS_TOOL,
    register_service_tools,
)
from .system_health import (
    GET_SYSTEM_HEALTH_SUMMARY_TOOL,
    register_system_health_tools,
)
from .system_info import TOOL_NAME as SYSTEM_INFO_TOOL
from .system_info import register_system_info_tools
from .system_metrics import (
    CPU_USAGE_TOOL,
    DISK_USAGE_TOOL,
    MEMORY_USAGE_TOOL,
    register_system_metric_tools,
)
from .system_network import (
    GET_NETWORK_CONNECTIONS_TOOL,
    GET_NETWORK_INTERFACES_TOOL,
    register_system_network_tools,
)
from .system_platform import (
    GET_BATTERY_STATUS_TOOL,
    GET_INSTALLED_APPLICATIONS_TOOL,
    GET_OS_INFORMATION_TOOL,
    GET_SYSTEM_UPTIME_TOOL,
    register_system_platform_tools,
)
from .system_processes import (
    GET_PROCESS_DETAILS_TOOL,
    GET_RUNNING_PROCESSES_TOOL,
    register_system_process_tools,
)
# Phase 5 new tool modules
from .browser_tools import PHASE5_BROWSER_TOOL_NAMES, register_browser_tools
from .network_tools import PHASE5_NETWORK_TOOL_NAMES, register_network_tools


ToolRegistrar = Callable[[MCPServer, RuntimeState], None]

# ---------------------------------------------------------------------------
# Phase name tool tuples
# ---------------------------------------------------------------------------

PHASE1_TOOL_NAMES: tuple[str, ...] = (
    HEALTH_TOOL,
    SYSTEM_INFO_TOOL,
    RUNTIME_INFO_TOOL,
    SERVER_STATUS_TOOL,
)

PHASE2_TOOL_NAMES: tuple[str, ...] = (
    LIST_DIRECTORY_TOOL,
    SEARCH_FILES_TOOL,
    READ_FILE_TOOL,
    GET_FILE_METADATA_TOOL,
    CREATE_FILE_TOOL,
    WRITE_FILE_TOOL,
    CREATE_DIRECTORY_TOOL,
    MOVE_FILE_TOOL,
    RENAME_FILE_TOOL,
    DELETE_FILE_TOOL,
)

PHASE3_TOOL_NAMES: tuple[str, ...] = (
    CPU_USAGE_TOOL,
    MEMORY_USAGE_TOOL,
    DISK_USAGE_TOOL,
    GET_RUNNING_PROCESSES_TOOL,
    GET_PROCESS_DETAILS_TOOL,
    GET_NETWORK_INTERFACES_TOOL,
    GET_NETWORK_CONNECTIONS_TOOL,
    GET_BATTERY_STATUS_TOOL,
    GET_OS_INFORMATION_TOOL,
    GET_SYSTEM_UPTIME_TOOL,
    GET_INSTALLED_APPLICATIONS_TOOL,
    GET_SYSTEM_HEALTH_SUMMARY_TOOL,
)

PHASE4_TOOL_NAMES: tuple[str, ...] = (
    LIST_INSTALLED_APPLICATIONS_TOOL,
    GET_APPLICATION_DETAILS_TOOL,
    LAUNCH_APPLICATION_TOOL,
    GET_APPLICATION_STATUS_TOOL,
    LIST_STARTUP_APPLICATIONS_TOOL,
    GET_RUNNING_SERVICES_TOOL,
    GET_SERVICE_DETAILS_TOOL,
    GET_DOCKER_STATUS_TOOL,
    LIST_DOCKER_CONTAINERS_TOOL,
    GET_LOCAL_SERVICES_TOOL,
)

PHASE5_BROWSER_TOOL_NAMES: tuple[str, ...] = (
    "browser_open_page",
    "browser_get_page_info",
    "browser_get_text",
    "browser_take_screenshot",
    "browser_click",
    "browser_fill",
    "browser_press_key",
    "browser_close",
)

PHASE5_NETWORK_TOOL_NAMES: tuple[str, ...] = (
    "check_url_status",
    "get_local_api_status",
)

# ---------------------------------------------------------------------------
# Permission classifications per tool.
# 
# Each tool is assigned a ``PermissionLevel`` that reflects its risk profile:
#   - ``READ_ONLY``: pure observation, never mutates state.
#   - ``WRITE``: creates/overwrites/modifies files or data.
#   - ``LAUNCH``: starts an external process (application).
#   - ``ADMINISTRATIVE``: blocked / denied tool.
#
# The ``DEFAULT_PERMISSIONS`` dict in ``localpilot_mcp.permissions`` maps tool
# names to levels.  Tools not explicitly listed default to ``READ_ONLY``.
# The active policy (initialised at server start‑up) may override these
# defaults via ``init_policy()``.
#
# Per-tool override example (in server initialisation):
#   init_policy(permissions={
#       "launch_application": PermissionLevel.LAUNCH,  # keep as-is
#       "delete_file": PermissionLevel.ADMINISTRATIVE,  # deny by default
#   })
#
# Per-tool pattern overrides are also supported:
#   init_policy(allowed_patterns=("^list_",), denied_patterns=("^delete",))
# ---------------------------------------------------------------------------

PERMISSION_MATRIX: dict[str, str] = {
    # Phase 1 health/info
    "localpilot_health": "read_only",
    "get_system_info": "read_only",
    "get_runtime_info": "read_only",
    "get_server_status": "read_only",

    # Phase 2 filesystem (read-only)
    "list_directory": "read_only",
    "search_files": "read_only",
    "read_file": "read_only",
    "get_file_metadata": "read_only",

    # Phase 2 filesystem (write)
    "create_directory": "write",
    "create_file": "write",
    "write_file": "write",
    "move_file": "write",
    "rename_file": "write",
    "delete_file": "write",

    # Phase 3 system intelligence
    "get_cpu_usage": "read_only",
    "get_memory_usage": "read_only",
    "get_disk_usage": "read_only",
    "get_running_processes": "read_only",
    "get_process_details": "read_only",
    "get_network_interfaces": "read_only",
    "get_network_connections": "read_only",
    "get_battery_status": "read_only",
    "get_os_information": "read_only",
    "get_system_uptime": "read_only",
    "get_installed_applications": "read_only",
    "get_system_health_summary": "read_only",

    # Phase 4 application management
    "list_installed_applications": "read_only",
    "get_application_details": "read_only",
    "get_application_status": "read_only",
    "list_startup_applications": "read_only",
    "get_running_services": "read_only",
    "get_service_details": "read_only",
    "get_docker_status": "read_only",
    "list_docker_containers": "read_only",
    "get_local_services": "read_only",

    # Phase 4 launch (high-risk)
    "launch_application": "launch",

    # Phase 5 browser (safe, read-only inspection)
    "browser_open_page": "read_only",
    "browser_get_page_info": "read_only",
    "browser_get_text": "read_only",
    "browser_take_screenshot": "read_only",
    "browser_click": "read_only",
    "browser_fill": "write",
    "browser_press_key": "read_only",
    "browser_close": "read_only",

    # Phase 5 network (safe HTTP checks)
    "check_url_status": "read_only",
    "get_local_api_status": "read_only",
}

# ---------------------------------------------------------------------------
# Registrar registry
# ---------------------------------------------------------------------------

_REGISTRARS: tuple[ToolRegistrar, ...] = (
    register_health_tools,
    register_system_info_tools,
    register_runtime_info_tools,
    register_server_status_tools,
    register_filesystem_read_tools,
    register_filesystem_write_tools,
    register_system_metric_tools,
    register_system_process_tools,
    register_system_network_tools,
    register_system_platform_tools,
    register_system_health_tools,
    register_application_tools,
    register_service_tools,
    register_docker_tools,
    register_local_service_tools,
    register_browser_tools,
    register_network_tools,
)

# ---------------------------------------------------------------------------
# Exported names
# ---------------------------------------------------------------------------

__all__ = [
    "PHASE1_TOOL_NAMES",
    "PHASE2_TOOL_NAMES",
    "PHASE3_TOOL_NAMES",
    "PHASE4_TOOL_NAMES",
    "PHASE5_BROWSER_TOOL_NAMES",
    "PHASE5_NETWORK_TOOL_NAMES",
    "TOOL_NAMES",
    "register_tools",
]

#: All 46 tool names across Phases 1–5, concatenated for convenience.
#: The original code had a trailing‑comma bug that made this a 1-tuple;
#: we deliberately avoid that here.
TOOL_NAMES: tuple[str, ...] = (
    PHASE1_TOOL_NAMES
    + PHASE2_TOOL_NAMES
    + PHASE3_TOOL_NAMES
    + PHASE4_TOOL_NAMES
    + PHASE5_BROWSER_TOOL_NAMES
    + PHASE5_NETWORK_TOOL_NAMES
)

# ---------------------------------------------------------------------------
# Server registration helper
# ---------------------------------------------------------------------------


def register_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register every LocalPilot tool module on the given server."""

    for registrar in _REGISTRARS:
        registrar(server, state)
    state.registered_tools = TOOL_NAMES
