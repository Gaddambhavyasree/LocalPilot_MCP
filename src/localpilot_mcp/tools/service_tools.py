"""Phase 4 service tools: read-only Windows service listing and details."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..application_models import RunningServicesReport, ServiceDetailsReport
from ..runtime import RuntimeState
from ..service_inspector import (
    DEFAULT_SERVICE_LIMIT,
    MAX_FILTER_LENGTH,
    MAX_OFFSET,
    MAX_SERVICE_LIMIT,
    MAX_SERVICE_NAME_LENGTH,
    MAX_STATUS_FILTER_LENGTH,
)
from .application_common import READ_ONLY_ANNOTATIONS, run_application_tool

__all__ = [
    "GET_RUNNING_SERVICES_TOOL",
    "GET_SERVICE_DETAILS_TOOL",
    "register_service_tools",
]

GET_RUNNING_SERVICES_TOOL = "get_running_services"
GET_SERVICE_DETAILS_TOOL = "get_service_details"
logger = logging.getLogger(__name__)


def register_service_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register read-only Windows service inspection tools."""

    @server.tool(
        name=GET_RUNNING_SERVICES_TOOL,
        title="List Windows services",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_running_services(
        name_contains: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_FILTER_LENGTH,
                description="Case-insensitive substring match on service name or display name.",
            ),
        ] = None,
        status: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_STATUS_FILTER_LENGTH,
                description="Case-insensitive exact service state, e.g. running or stopped.",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_SERVICE_LIMIT,
                description="Maximum service summaries to return in one page.",
            ),
        ] = DEFAULT_SERVICE_LIMIT,
        offset: Annotated[
            int,
            Field(
                ge=0,
                le=MAX_OFFSET,
                description="Number of matching services to skip before this page.",
            ),
        ] = 0,
    ) -> RunningServicesReport:
        """List Windows services with filters and pagination; strictly read-only and no binary paths."""
        return run_application_tool(
            GET_RUNNING_SERVICES_TOOL,
            state,
            logger,
            lambda: state.services.get_running_services(
                name_contains=name_contains,
                status=status,
                limit=limit,
                offset=offset,
            ),
        )

    @server.tool(
        name=GET_SERVICE_DETAILS_TOOL,
        title="Get Windows service details",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_service_details(
        name: Annotated[
            str,
            Field(
                min_length=1,
                max_length=MAX_SERVICE_NAME_LENGTH,
                description="Exact Windows service name (case-insensitive).",
            ),
        ],
    ) -> ServiceDetailsReport:
        """Inspect one Windows service read-only; command arguments and raw binary paths are withheld."""
        return run_application_tool(
            GET_SERVICE_DETAILS_TOOL,
            state,
            logger,
            lambda: state.services.get_service_details(name),
        )
