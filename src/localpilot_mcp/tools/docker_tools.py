"""Phase 4 Docker tools: optional read-only Docker status and container listing."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..application_models import DockerContainersReport, DockerStatusReport
from ..docker_service import (
    DEFAULT_CONTAINER_LIMIT,
    MAX_CONTAINER_LIMIT,
    MAX_OFFSET,
    MAX_STATUS_FILTER_LENGTH,
)
from ..runtime import RuntimeState
from .application_common import READ_ONLY_ANNOTATIONS, run_application_tool

__all__ = [
    "GET_DOCKER_STATUS_TOOL",
    "LIST_DOCKER_CONTAINERS_TOOL",
    "register_docker_tools",
]

GET_DOCKER_STATUS_TOOL = "get_docker_status"
LIST_DOCKER_CONTAINERS_TOOL = "list_docker_containers"
logger = logging.getLogger(__name__)


def register_docker_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register optional read-only Docker inspection tools."""

    @server.tool(
        name=GET_DOCKER_STATUS_TOOL,
        title="Get Docker status",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_docker_status() -> DockerStatusReport:
        """Report optional Docker availability and safe daemon metadata; disabled or missing SDK is a structured status."""
        return run_application_tool(
            GET_DOCKER_STATUS_TOOL,
            state,
            logger,
            lambda: state.docker.get_docker_status(),
        )

    @server.tool(
        name=LIST_DOCKER_CONTAINERS_TOOL,
        title="List Docker containers",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def list_docker_containers(
        include_all: Annotated[
            bool,
            Field(
                default=False,
                description="When true, include non-running containers (Docker list all=true).",
            ),
        ] = False,
        status: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_STATUS_FILTER_LENGTH,
                description="Case-insensitive exact container state, e.g. running or exited.",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_CONTAINER_LIMIT,
                description="Maximum container summaries to return in one page.",
            ),
        ] = DEFAULT_CONTAINER_LIMIT,
        offset: Annotated[
            int,
            Field(
                ge=0,
                le=MAX_OFFSET,
                description="Number of matching containers to skip before this page.",
            ),
        ] = 0,
    ) -> DockerContainersReport:
        """List Docker container IDs, names and states only; environments, labels and commands are never exposed."""
        return run_application_tool(
            LIST_DOCKER_CONTAINERS_TOOL,
            state,
            logger,
            lambda: state.docker.list_docker_containers(
                include_all=include_all,
                status=status,
                limit=limit,
                offset=offset,
            ),
        )
