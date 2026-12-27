"""Phase 3 network tools: interface inventory and filtered/paginated connections."""

from __future__ import annotations

import logging
from typing import Annotated, Literal

from mcp.server import MCPServer
from pydantic import Field

from ..runtime import RuntimeState
from ..system_models import NetworkConnectionsReport, NetworkInterfacesReport
from ..system_service import (
    DEFAULT_CONNECTION_LIMIT,
    MAX_CONNECTION_LIMIT,
    MAX_OFFSET,
    MAX_PID,
    MAX_STATUS_FILTER_LENGTH,
)
from .common import READ_ONLY_ANNOTATIONS
from .system_common import run_system_tool

__all__ = [
    "GET_NETWORK_CONNECTIONS_TOOL",
    "GET_NETWORK_INTERFACES_TOOL",
    "register_system_network_tools",
]

GET_NETWORK_INTERFACES_TOOL = "get_network_interfaces"
GET_NETWORK_CONNECTIONS_TOOL = "get_network_connections"
logger = logging.getLogger(__name__)


def register_system_network_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the read-only network interface and connection tools."""

    @server.tool(
        name=GET_NETWORK_INTERFACES_TOOL,
        title="List network interfaces",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_network_interfaces() -> NetworkInterfacesReport:
        """Return network interfaces, link status and addresses without sending traffic."""
        return run_system_tool(
            GET_NETWORK_INTERFACES_TOOL,
            state,
            logger,
            lambda: state.system.get_network_interfaces(),
        )

    @server.tool(
        name=GET_NETWORK_CONNECTIONS_TOOL,
        title="List network connections",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_network_connections(
        kind: Annotated[
            Literal["inet", "tcp", "udp", "all"],
            Field(
                description="Socket family/type to query: inet (IPv4+IPv6), tcp, udp or all.",
            ),
        ] = "inet",
        status: Annotated[
            str | None,
            Field(
                default=None,
                min_length=1,
                max_length=MAX_STATUS_FILTER_LENGTH,
                description="Case-insensitive exact socket state, e.g. LISTEN or ESTABLISHED.",
            ),
        ] = None,
        pid: Annotated[
            int | None,
            Field(
                default=None,
                ge=1,
                le=MAX_PID,
                description="Exact owning process ID filter.",
            ),
        ] = None,
        local_port: Annotated[
            int | None,
            Field(
                default=None,
                ge=0,
                le=65535,
                description="Exact local port filter.",
            ),
        ] = None,
        limit: Annotated[
            int,
            Field(
                ge=1,
                le=MAX_CONNECTION_LIMIT,
                description="Maximum connection entries to return in one page.",
            ),
        ] = DEFAULT_CONNECTION_LIMIT,
        offset: Annotated[
            int,
            Field(
                ge=0,
                le=MAX_OFFSET,
                description="Number of matching connections to skip before this page.",
            ),
        ] = 0,
    ) -> NetworkConnectionsReport:
        """List OS socket-table connections with filters and pagination; permission errors are structured."""
        return run_system_tool(
            GET_NETWORK_CONNECTIONS_TOOL,
            state,
            logger,
            lambda: state.system.get_network_connections(
                kind=kind,
                status=status,
                pid=pid,
                local_port=local_port,
                limit=limit,
                offset=offset,
            ),
        )
