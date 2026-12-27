"""Phase 4 local service tool: configured-port localhost discovery only."""

from __future__ import annotations

import logging

from mcp.server import MCPServer

from ..application_models import LocalServicesReport
from ..runtime import RuntimeState
from .application_common import READ_ONLY_ANNOTATIONS, run_application_tool

__all__ = ["GET_LOCAL_SERVICES_TOOL", "register_local_service_tools"]

GET_LOCAL_SERVICES_TOOL = "get_local_services"
logger = logging.getLogger(__name__)


def register_local_service_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the passive configured-port local service discovery tool."""

    @server.tool(
        name=GET_LOCAL_SERVICES_TOOL,
        title="Get local services",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_local_services() -> LocalServicesReport:
        """Report listening state for configured localhost ports from the OS socket table; no network scanning."""
        return run_application_tool(
            GET_LOCAL_SERVICES_TOOL,
            state,
            logger,
            lambda: state.services.get_local_services(),
        )
