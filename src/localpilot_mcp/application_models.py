"""Typed input/output models for the Phase 4 application-management tools."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field

__all__ = [
    "ApplicationCandidate",
    "ApplicationDetailsReport",
    "ApplicationLaunchReport",
    "ApplicationListFilters",
    "ApplicationLookup",
    "ApplicationStatusReport",
    "ApplicationSummary",
    "DockerContainer",
    "DockerContainerFilters",
    "DockerContainersReport",
    "DockerStatusReport",
    "InstalledApplicationsListReport",
    "LocalServiceEndpoint",
    "LocalServicesReport",
    "RunningServicesReport",
    "ServiceDetailsReport",
    "ServiceFilters",
    "ServiceSummary",
    "StartupApplication",
    "StartupApplicationsReport",
]

ApplicationSource = Literal[
    "uninstall_registry",
    "app_paths",
    "approved_config",
    "executable_path",
]


class ApplicationSummary(BaseModel):
    """Safe metadata for one installed or configured application."""

    name: str = Field(description="Display name.")
    version: str | None = Field(default=None, description="Display version, when known.")
    publisher: str | None = Field(default=None, description="Publisher, when known.")
    installed_date: date | None = Field(
        default=None, description="Install date parsed from YYYYMMDD, when valid."
    )
    estimated_size_bytes: int | None = Field(
        default=None, ge=0, description="Estimated installed size in bytes, when known."
    )
    install_location: str | None = Field(
        default=None, description="Local install directory, when registered."
    )
    executable_path: str | None = Field(
        default=None,
        description="Local executable path derived from whitelisted registry data, when known.",
    )
    approved_for_launch: bool = Field(
        default=False,
        description="True only when executable_path exactly matches the configured launch allowlist.",
    )
    source: ApplicationSource = Field(description="Where this application record came from.")


class ApplicationListFilters(BaseModel):
    """Normalized filters applied to the installed-application listing."""

    name_contains: str | None = Field(
        default=None, description="Case-insensitive application-name substring filter."
    )


class InstalledApplicationsListReport(BaseModel):
    """Filtered and paginated application inventory without uninstall commands."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Inventory outcome; partial means some registry entries were inaccessible."
    )
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    filters: ApplicationListFilters = Field(description="Normalized filters used.")
    total_applications: int = Field(
        ge=0, description="Unique application records discovered in the registry inventory."
    )
    total_matches: int = Field(ge=0, description="Applications matching the name filter.")
    offset: int = Field(ge=0, description="Offset applied to the matching list.")
    limit: int = Field(ge=1, description="Maximum entries requested.")
    returned_count: int = Field(ge=0, description="Number of entries returned in this page.")
    has_more: bool = Field(description="True when more matching applications exist after this page.")
    next_offset: int | None = Field(
        default=None, ge=0, description="Offset for the next page, when has_more is true."
    )
    inventory_truncated: bool = Field(
        description="True when the registry scan hit an internal safety cap."
    )
    applications: list[ApplicationSummary] = Field(description="Application entries for this page.")


class ApplicationLookup(BaseModel):
    """Normalized lookup identifiers supplied by the caller."""

    name: str | None = Field(default=None, description="Requested application name lookup.")
    executable_path: str | None = Field(
        default=None, description="Requested local executable path lookup."
    )


class ApplicationCandidate(BaseModel):
    """Bounded candidate shown when a lookup is ambiguous."""

    name: str = Field(description="Display name.")
    executable_path: str | None = Field(
        default=None, description="Local executable path, when known."
    )
    approved_for_launch: bool = Field(
        description="Whether this candidate exactly matches the launch allowlist."
    )


class ApplicationDetailsReport(BaseModel):
    """Read-only application details for a name or executable-path lookup."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal[
        "ok", "not_found", "ambiguous", "invalid_path", "unavailable"
    ] = Field(description="Lookup outcome.")
    found: bool = Field(description="True when exactly one application matched.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    query: ApplicationLookup = Field(description="Lookup identifiers that were evaluated.")
    name: str | None = Field(default=None, description="Matched display name.")
    version: str | None = Field(default=None, description="Display version, when known.")
    publisher: str | None = Field(default=None, description="Publisher, when known.")
    installed_date: date | None = Field(
        default=None, description="Install date, when known."
    )
    estimated_size_bytes: int | None = Field(
        default=None, ge=0, description="Estimated installed size in bytes, when known."
    )
    install_location: str | None = Field(
        default=None, description="Local install directory, when registered."
    )
    executable_path: str | None = Field(
        default=None, description="Local executable path, when known."
    )
    executable_exists: bool | None = Field(
        default=None, description="Whether executable_path currently exists as a file."
    )
    approved_for_launch: bool = Field(
        default=False,
        description="True only when executable_path exactly matches the configured launch allowlist.",
    )
    source: ApplicationSource | None = Field(
        default=None, description="Origin of the matched application record."
    )
    candidates: list[ApplicationCandidate] = Field(
        default_factory=list,
        description="Bounded matching candidates when status is ambiguous.",
    )


class ApplicationLaunchReport(BaseModel):
    """Outcome of a validated, allowlisted application launch with no arguments."""

    collected_at: datetime = Field(description="UTC time of the operation.")
    status: Literal[
        "launched",
        "denied",
        "not_found",
        "ambiguous",
        "invalid_path",
        "unavailable",
        "launch_failed",
    ] = Field(description="Launch outcome.")
    launched: bool = Field(description="True only when an approved executable was started.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    name: str | None = Field(default=None, description="Matched application name, when known.")
    executable_path: str | None = Field(
        default=None, description="Validated local executable path, when known."
    )
    approved: bool = Field(
        description="Whether the resolved executable exactly matches the launch allowlist."
    )
    pid: int | None = Field(
        default=None, ge=1, description="PID of the launched process, when reported."
    )
    candidates: list[ApplicationCandidate] = Field(
        default_factory=list,
        description="Bounded matching candidates when status is ambiguous.",
    )


class ApplicationStatusReport(BaseModel):
    """Read-only running status for an application resolved by name or path."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal[
        "running", "not_running", "not_found", "ambiguous", "invalid_path", "unavailable"
    ] = Field(description="Application running-state outcome.")
    running: bool = Field(description="True when at least one matching process is running.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    query: ApplicationLookup = Field(description="Lookup identifiers that were evaluated.")
    name: str | None = Field(default=None, description="Matched application name, when known.")
    executable_path: str | None = Field(
        default=None, description="Matched local executable path, when known."
    )
    approved_for_launch: bool = Field(
        default=False,
        description="Whether the executable exactly matches the configured launch allowlist.",
    )
    pids: list[int] = Field(default_factory=list, description="Matching process IDs.")
    process_count: int = Field(ge=0, description="Number of matching processes.")
    scan_status: Literal["ok", "partial", "unavailable"] = Field(
        description="Process-table scan outcome; no command lines or environments are read."
    )
    candidates: list[ApplicationCandidate] = Field(
        default_factory=list,
        description="Bounded matching candidates when status is ambiguous.",
    )


class StartupApplication(BaseModel):
    """One startup entry without its raw command line or arguments."""

    name: str = Field(description="Startup entry or shortcut name.")
    location: Literal["registry_run", "registry_run_once", "startup_folder"] = Field(
        description="Startup registration location."
    )
    scope: Literal["machine", "user"] = Field(description="Machine or per-user scope.")
    view: Literal["64-bit", "32-bit", "default"] = Field(
        description="Registry view or default filesystem view."
    )
    entry_type: Literal["registry_command", "shortcut", "executable", "file"] = Field(
        description="Kind of startup entry."
    )
    executable_path: str | None = Field(
        default=None,
        description="Executable path only when safely extractable and validated; never arguments.",
    )
    approved_for_launch: bool = Field(
        default=False,
        description="True only when executable_path exactly matches the configured launch allowlist.",
    )
    arguments_present: bool = Field(
        default=False,
        description="True when the startup command had trailing arguments that are not exposed.",
    )


class StartupApplicationsReport(BaseModel):
    """Read-only Windows startup inventory with raw commands withheld."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Inventory outcome; partial means some startup sources were inaccessible."
    )
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    entries: list[StartupApplication] = Field(description="Startup entries sorted by name and scope.")
    entry_count: int = Field(ge=0, description="Number of returned startup entries.")
    truncated: bool = Field(description="True when safety caps omitted additional entries.")
    sources_checked: int = Field(ge=0, description="Number of startup sources examined.")
    sources_available: int = Field(ge=0, description="Number of startup sources that could be read.")


class ServiceSummary(BaseModel):
    """Non-sensitive summary of one Windows service."""

    name: str = Field(description="Service name.")
    display_name: str | None = Field(default=None, description="Service display name.")
    status: str | None = Field(default=None, description="Reported service state.")
    start_type: str | None = Field(default=None, description="Configured start type.")
    pid: int | None = Field(default=None, ge=0, description="Owning process ID, when running.")


class ServiceFilters(BaseModel):
    """Normalized filters applied to the Windows service listing."""

    name_contains: str | None = Field(
        default=None, description="Case-insensitive service name/display-name substring."
    )
    status: str | None = Field(default=None, description="Case-insensitive exact service state.")


class RunningServicesReport(BaseModel):
    """Filtered and paginated Windows service inventory; never exposes binary paths."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Inventory outcome; partial means some services were inaccessible."
    )
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    filters: ServiceFilters = Field(description="Normalized filters used.")
    total_services: int = Field(ge=0, description="Services successfully inspected before filtering.")
    total_matches: int = Field(ge=0, description="Services matching the filters.")
    offset: int = Field(ge=0, description="Offset applied to the matching list.")
    limit: int = Field(ge=1, description="Maximum entries requested.")
    returned_count: int = Field(ge=0, description="Number of entries returned in this page.")
    has_more: bool = Field(description="True when more matching services exist after this page.")
    next_offset: int | None = Field(
        default=None, ge=0, description="Offset for the next page, when has_more is true."
    )
    truncated: bool = Field(description="True when the service enumeration hit an internal safety cap.")
    services: list[ServiceSummary] = Field(description="Service summaries for this page.")


class ServiceDetailsReport(BaseModel):
    """Read-only details for one Windows service with raw binary paths withheld."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "not_found", "unavailable"] = Field(description="Inspection outcome.")
    found: bool = Field(description="Whether a service with the requested name was found.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    name: str | None = Field(default=None, description="Requested/observed service name.")
    display_name: str | None = Field(default=None, description="Service display name.")
    status: str | None = Field(default=None, description="Reported service state.")
    start_type: str | None = Field(default=None, description="Configured start type.")
    pid: int | None = Field(default=None, ge=0, description="Owning process ID, when running.")
    description: str | None = Field(default=None, description="Bounded service description.")
    account: str | None = Field(default=None, description="Service logon account name, when reported.")
    executable_path: str | None = Field(
        default=None,
        description="Validated executable path only; service command arguments are never returned.",
    )
    arguments_present: bool = Field(
        default=False,
        description="True when the service binary path had trailing arguments that are withheld.",
    )


class DockerStatusReport(BaseModel):
    """Optional read-only Docker daemon status with safe availability fields."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "disabled", "unavailable"] = Field(description="Docker integration outcome.")
    available: bool = Field(description="True only when the local Docker daemon answered.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    docker_version: str | None = Field(default=None, description="Docker engine version, when available.")
    api_version: str | None = Field(default=None, description="Docker API version, when available.")
    operating_system: str | None = Field(default=None, description="Docker host OS, when available.")
    os_type: str | None = Field(default=None, description="Docker daemon OS type, when available.")
    architecture: str | None = Field(default=None, description="Docker daemon architecture, when available.")
    cpu_count: int | None = Field(default=None, ge=0, description="Docker daemon CPU count, when available.")
    memory_total_bytes: int | None = Field(
        default=None, ge=0, description="Docker daemon memory in bytes, when available."
    )
    containers_total: int | None = Field(default=None, ge=0, description="Total containers reported.")
    containers_running: int | None = Field(default=None, ge=0, description="Running containers reported.")
    containers_paused: int | None = Field(default=None, ge=0, description="Paused containers reported.")
    containers_stopped: int | None = Field(default=None, ge=0, description="Stopped containers reported.")
    images_total: int | None = Field(default=None, ge=0, description="Images reported by Docker.")


class DockerContainerFilters(BaseModel):
    """Normalized filters applied to the Docker container listing."""

    all: bool = Field(description="Whether Docker was asked to include non-running containers.")
    status: str | None = Field(default=None, description="Case-insensitive exact container state.")


class DockerContainer(BaseModel):
    """Minimal, non-sensitive Docker container summary."""

    id: str = Field(description="Short container ID (first 12 characters).")
    name: str = Field(description="Container name.")
    status: str = Field(description="Container state reported by Docker.")


class DockerContainersReport(BaseModel):
    """Filtered and paginated Docker container summaries without env, labels or commands."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "disabled", "unavailable"] = Field(
        description="Container listing outcome; partial means some entries were malformed."
    )
    available: bool = Field(description="True when the local Docker daemon answered.")
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    filters: DockerContainerFilters = Field(description="Normalized filters used.")
    total_containers: int = Field(ge=0, description="Valid containers enumerated before filtering.")
    total_matches: int = Field(ge=0, description="Containers matching the status filter.")
    offset: int = Field(ge=0, description="Offset applied to the matching list.")
    limit: int = Field(ge=1, description="Maximum entries requested.")
    returned_count: int = Field(ge=0, description="Number of entries returned in this page.")
    has_more: bool = Field(description="True when more matching containers exist after this page.")
    next_offset: int | None = Field(
        default=None, ge=0, description="Offset for the next page, when has_more is true."
    )
    containers: list[DockerContainer] = Field(description="Container summaries for this page.")


class LocalServiceEndpoint(BaseModel):
    """Read-only listening status for one configured localhost port."""

    port: int = Field(ge=1, le=65535, description="Configured local port.")
    status: Literal["listening", "not_listening", "unknown"] = Field(
        description="Observed OS socket-table state."
    )
    bind_addresses: list[str] = Field(
        default_factory=list, description="Local bind addresses observed for this configured port."
    )
    pids: list[int] = Field(
        default_factory=list, description="Process IDs owning listeners on this configured port."
    )
    process_names: list[str] = Field(
        default_factory=list, description="Process names owning listeners, when accessible."
    )
    loopback_only: bool | None = Field(
        default=None,
        description="True when every listener on the port is bound only to loopback; None when unknown.",
    )


class LocalServicesReport(BaseModel):
    """Configured-port localhost service discovery without network probing or scanning."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "access_denied", "unavailable"] = Field(
        description="Socket-table inspection outcome."
    )
    error_code: str | None = Field(
        default=None, description="Stable machine-readable error category, when applicable."
    )
    error_message: str | None = Field(
        default=None, description="Safe human-readable error summary, when applicable."
    )
    configured_ports: list[int] = Field(description="Configured ports that were inspected.")
    configured_port_count: int = Field(ge=0, description="Number of configured ports.")
    listening_count: int = Field(ge=0, description="Configured ports observed listening.")
    services: list[LocalServiceEndpoint] = Field(
        description="One entry per configured port, in ascending port order."
    )
    scope: Literal["localhost_configured_ports"] = Field(
        default="localhost_configured_ports", description="Fixed inspection scope."
    )
    inspection_method: Literal["os_socket_table"] = Field(
        default="os_socket_table", description="Passive OS socket-table inspection only."
    )
    network_scan_performed: Literal[False] = Field(
        default=False, description="No active network connections or scanning are performed."
    )
