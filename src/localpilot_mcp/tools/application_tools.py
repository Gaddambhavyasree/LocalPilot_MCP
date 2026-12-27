"""Phase 4 application tools: inventory, details, launch, status and startup."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..application_models import (
    ApplicationDetailsReport,
    ApplicationLaunchReport,
    ApplicationStatusReport,
    InstalledApplicationsListReport,
    StartupApplicationsReport,
)
from ..application_service import (
    DEFAULT_APPLICATION_LIMIT,
    MAX_APPLICATION_LIMIT,
    MAX_FILTER_LENGTH,
    MAX_NAME_LOOKUP_LENGTH,
    MAX_OFFSET,
)
from ..config import MAX_EXECUTABLE_PATH_LENGTH
from ..runtime import RuntimeState
from .application_common import (
    LAUNCH_ANNOTATIONS,
    READ_ONLY_ANNOTATIONS,
    run_application_tool,
)

__all__ = [
    "GET_APPLICATION_DETAILS_TOOL",
    "GET_APPLICATION_STATUS_TOOL",
    "LAUNCH_APPLICATION_TOOL",
    "LIST_INSTALLED_APPLICATIONS_TOOL",
    "LIST_STARTUP_APPLICATIONS_TOOL",
    "register_application_tools",
]

LIST_INSTALLED_APPLICATIONS_TOOL = "list_installed_applications"
GET_APPLICATION_DETAILS_TOOL = "get_application_details"
LAUNCH_APPLICATION_TOOL = "launch_application"
GET_APPLICATION_STATUS_TOOL = "get_application_status"
LIST_STARTUP_APPLICATIONS_TOOL = "list_startup_applications"
logger = logging.getLogger(__name__)


def register_application_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register application inventory, lookup, launch, status and startup tools."""

    @server.tool(
        name=LIST_INSTALLED_APPLICATIONS_TOOL,
        title="List installed applications",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def list_installed_applications(
        name_contains: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_FILTER_LENGTH,
                description="Case-insensitive substring match on application name.",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_APPLICATION_LIMIT,
                description="Maximum application entries to return in one page.",
            ),
        ] = DEFAULT_APPLICATION_LIMIT,
        offset: Annotated[
            int,
            Field(
                ge=0,
                le=MAX_OFFSET,
                description="Number of matching applications to skip before this page.",
            ),
        ] = 0,
    ) -> InstalledApplicationsListReport:
        """List installed and approved applications from safe registry data with filtering and pagination."""
        return run_application_tool(
            LIST_INSTALLED_APPLICATIONS_TOOL,
            state,
            logger,
            lambda: state.applications.list_installed_applications(
                name_contains=name_contains,
                limit=limit,
                offset=offset,
            ),
        )

    @server.tool(
        name=GET_APPLICATION_DETAILS_TOOL,
        title="Get application details",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_application_details(
        name: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_NAME_LOOKUP_LENGTH,
                description=(
                    "Exact case-insensitive application name or executable file name; "
                    "provide name or executable_path."
                ),
            ),
        ] = None,
        executable_path: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_EXECUTABLE_PATH_LENGTH,
                description=(
                    "Absolute local Windows .exe path to look up; provide name or "
                    "executable_path."
                ),
            ),
        ] = None,
    ) -> ApplicationDetailsReport:
        """Return read-only details for one application resolved by name or executable path."""
        return run_application_tool(
            GET_APPLICATION_DETAILS_TOOL,
            state,
            logger,
            lambda: state.applications.get_application_details(
                name=name,
                executable_path=executable_path,
            ),
        )

    @server.tool(
        name=LAUNCH_APPLICATION_TOOL,
        title="Launch approved application",
        annotations=LAUNCH_ANNOTATIONS,
    )
    def launch_application(
        name: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_NAME_LOOKUP_LENGTH,
                description=(
                    "Exact case-insensitive application name or executable file name; "
                    "provide name or executable_path."
                ),
            ),
        ] = None,
        executable_path: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_EXECUTABLE_PATH_LENGTH,
                description=(
                    "Absolute local Windows .exe path; launches only when it exactly "
                    "matches the configured allowlist."
                ),
            ),
        ] = None,
    ) -> ApplicationLaunchReport:
        """Launch an explicitly allowlisted application with no arguments or shell; the default allowlist denies all launches."""
        return run_application_tool(
            LAUNCH_APPLICATION_TOOL,
            state,
            logger,
            lambda: state.applications.launch_application(
                name=name,
                executable_path=executable_path,
            ),
        )

    @server.tool(
        name=GET_APPLICATION_STATUS_TOOL,
        title="Get application status",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_application_status(
        name: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_NAME_LOOKUP_LENGTH,
                description=(
                    "Exact case-insensitive application name or executable file name; "
                    "provide name or executable_path."
                ),
            ),
        ] = None,
        executable_path: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_EXECUTABLE_PATH_LENGTH,
                description=(
                    "Absolute local Windows .exe path; provide name or executable_path."
                ),
            ),
        ] = None,
    ) -> ApplicationStatusReport:
        """Report whether a resolved application is running using PID, name and executable path only."""
        return run_application_tool(
            GET_APPLICATION_STATUS_TOOL,
            state,
            logger,
            lambda: state.applications.get_application_status(
                name=name,
                executable_path=executable_path,
            ),
        )

    @server.tool(
        name=LIST_STARTUP_APPLICATIONS_TOOL,
        title="List startup applications",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def list_startup_applications() -> StartupApplicationsReport:
        """List registry and startup-folder entries without exposing raw startup commands or arguments."""
        return run_application_tool(
            LIST_STARTUP_APPLICATIONS_TOOL,
            state,
            logger,
            lambda: state.applications.list_startup_applications(),
        )
