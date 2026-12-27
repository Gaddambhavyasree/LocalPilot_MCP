"""Typed output models for LocalPilot Phase 1 tools."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

__all__ = [
    "CpuInfo",
    "DependencyVersions",
    "DiskInfo",
    "HealthReport",
    "LoggingStatus",
    "MemoryInfo",
    "RuntimeInfoReport",
    "SafetyStatus",
    "ServerStatusReport",
    "SystemInfoReport",
]


class HealthReport(BaseModel):
    """Result of the lightweight LocalPilot health check."""

    status: Literal["healthy"] = Field(description="Overall server health.")
    server_name: str = Field(description="Configured server name.")
    version: str = Field(description="LocalPilot server version.")
    checked_at: datetime = Field(description="UTC time of this health check.")
    uptime_seconds: float = Field(ge=0, description="Server process uptime in seconds.")
    transport: Literal["stdio"] = Field(description="Active MCP transport (always stdio).")


class CpuInfo(BaseModel):
    """CPU summary from psutil."""

    physical_cores: int | None = Field(
        default=None, description="Physical CPU cores, when reported by the OS."
    )
    logical_cores: int | None = Field(
        default=None, description="Logical CPU cores, when reported by the OS."
    )
    utilization_percent: float = Field(
        ge=0, le=100, description="CPU utilization during the sample window."
    )
    frequency_mhz: float | None = Field(
        default=None, description="Current CPU frequency in MHz, when available."
    )


class MemoryInfo(BaseModel):
    """Physical and swap memory summary from psutil."""

    total_bytes: int = Field(ge=0, description="Total physical memory in bytes.")
    available_bytes: int = Field(ge=0, description="Memory available to new processes.")
    used_bytes: int = Field(ge=0, description="Memory in use (total minus available).")
    percent_used: float = Field(ge=0, le=100, description="Physical memory used, percent.")
    swap_total_bytes: int = Field(ge=0, description="Total swap space in bytes.")
    swap_used_bytes: int = Field(ge=0, description="Swap space in use, in bytes.")
    swap_percent_used: float = Field(ge=0, le=100, description="Swap used, percent.")


class DiskInfo(BaseModel):
    """Usage for one local fixed disk mountpoint."""

    device: str = Field(description="Device or drive identifier.")
    mountpoint: str = Field(description="Local mountpoint path.")
    filesystem: str = Field(description="Filesystem type reported by the OS.")
    total_bytes: int = Field(ge=0, description="Total capacity in bytes.")
    used_bytes: int = Field(ge=0, description="Used capacity in bytes.")
    free_bytes: int = Field(ge=0, description="Free capacity in bytes.")
    percent_used: float = Field(ge=0, le=100, description="Disk space used, percent.")


class SystemInfoReport(BaseModel):
    """Read-only host system information collected with psutil."""

    collected_at: datetime = Field(description="UTC time of collection.")
    hostname: str = Field(description="Windows computer name.")
    os_name: str = Field(description="Operating system name.")
    os_release: str = Field(description="Operating system release.")
    os_version: str = Field(description="Operating system version.")
    architecture: str = Field(description="Machine architecture.")
    boot_time: datetime = Field(description="UTC system boot time.")
    uptime_seconds: float = Field(ge=0, description="System uptime in seconds.")
    cpu: CpuInfo = Field(description="CPU metrics.")
    memory: MemoryInfo = Field(description="Memory metrics.")
    disks: list[DiskInfo] = Field(
        description="Usage for local fixed disks; empty when disk collection is disabled."
    )


class DependencyVersions(BaseModel):
    """Versions of key runtime dependencies."""

    mcp_sdk: str = Field(description="Installed official MCP Python SDK version.")
    mcp_types: str = Field(description="Installed mcp-types version.")
    pydantic: str = Field(description="Installed Pydantic version.")
    psutil: str = Field(description="Installed psutil version.")


class RuntimeInfoReport(BaseModel):
    """Details about the Python process and server runtime."""

    collected_at: datetime = Field(description="UTC time of collection.")
    server_name: str = Field(description="Configured server name.")
    server_version: str = Field(description="LocalPilot server version.")
    phase: Literal["phase-5-browser-network"] = Field(
        description="Implementation phase."
    )
    transport: Literal["stdio"] = Field(description="Active MCP transport (always stdio).")
    python_version: str = Field(description="Running Python version.")
    python_implementation: str = Field(description="Python implementation, e.g. CPython.")
    platform_system: str = Field(description="Operating system family.")
    platform_release: str = Field(description="Operating system release.")
    platform_machine: str = Field(description="Machine architecture.")
    process_id: int = Field(gt=0, description="Server process ID.")
    process_started_at: datetime = Field(
        description="UTC time the LocalPilot runtime was created."
    )
    uptime_seconds: float = Field(ge=0, description="LocalPilot runtime uptime in seconds.")
    config_loaded: bool = Field(description="Whether a TOML configuration file was loaded.")
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        description="Configured logging level."
    )
    dependencies: DependencyVersions = Field(description="Dependency versions.")


class LoggingStatus(BaseModel):
    """Current logging configuration, without filesystem paths."""

    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        description="Configured logging level."
    )
    file_enabled: bool = Field(description="Whether rotating file logging is enabled.")
    stderr_enabled: Literal[True] = Field(
        default=True, description="JSON logs always go to stderr, never stdout."
    )


class SafetyStatus(BaseModel):
    """Non-negotiable safety properties of the LocalPilot server."""

    stdio_only: Literal[True] = Field(default=True, description="Only STDIO transport is used.")
    admin_required: Literal[False] = Field(
        default=False, description="No administrator privileges are required."
    )
    arbitrary_shell_execution: Literal[False] = Field(
        default=False, description="No arbitrary shell execution is exposed."
    )
    unrestricted_filesystem_access: Literal[False] = Field(
        default=False, description="No unrestricted filesystem access is exposed."
    )
    network_listeners: Literal[False] = Field(
        default=False, description="No network listeners are opened."
    )


class ServerStatusReport(BaseModel):
    """Current status and configuration summary for the LocalPilot server."""

    status: Literal["running"] = Field(description="Server status.")
    server_name: str = Field(description="Configured server name.")
    version: str = Field(description="LocalPilot server version.")
    phase: Literal["phase-5-browser-network"] = Field(
        description="Implementation phase."
    )
    transport: Literal["stdio"] = Field(description="Active MCP transport (always stdio).")
    process_id: int = Field(gt=0, description="Server process ID.")
    started_at: datetime = Field(description="UTC time the server was created.")
    checked_at: datetime = Field(description="UTC time of this status check.")
    uptime_seconds: float = Field(ge=0, description="Server uptime in seconds.")
    registered_tools: list[str] = Field(description="Tools registered on this server.")
    tool_count: int = Field(ge=0, description="Number of registered tools.")
    tool_call_counts: dict[str, int] = Field(
        description="Completed or failed call attempts per tool before this call."
    )
    logging: LoggingStatus = Field(description="Logging configuration summary.")
    safety: SafetyStatus = Field(description="Safety invariants enforced by LocalPilot.")
