"""Typed input/output models for the Phase 3 system-intelligence tools."""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, Field

__all__ = [
    "BatteryHealth",
    "BatteryStatusReport",
    "CpuHealth",
    "CpuUsageReport",
    "DiskHealth",
    "DiskUsageEntry",
    "DiskUsageReport",
    "InstalledApplication",
    "InstalledApplicationsReport",
    "MemoryHealth",
    "MemoryUsageReport",
    "NetworkAddress",
    "NetworkConnection",
    "NetworkConnectionFilters",
    "NetworkConnectionsReport",
    "NetworkInterface",
    "NetworkInterfacesReport",
    "OsInformationReport",
    "ProcessDetailsReport",
    "ProcessFilters",
    "ProcessListReport",
    "ProcessSummary",
    "SystemHealthSummaryReport",
    "SystemUptimeReport",
]


class CpuUsageReport(BaseModel):
    """CPU core counts, optional per-core utilization and frequency."""

    collected_at: datetime = Field(description="UTC time of collection.")
    logical_cores: int | None = Field(
        default=None, ge=1, description="Logical CPU cores, when reported by the OS."
    )
    physical_cores: int | None = Field(
        default=None, ge=1, description="Physical CPU cores, when reported by the OS."
    )
    utilization_percent: float = Field(
        ge=0, le=100, description="Total CPU utilization during the sample window."
    )
    per_cpu_percent: list[float] = Field(
        default_factory=list,
        description="Per-logical-core utilization percentages, when requested.",
    )
    frequency_mhz: float | None = Field(
        default=None, gt=0, description="Current CPU frequency in MHz, when available."
    )
    sample_seconds: float = Field(
        ge=0, description="Sample interval in seconds used for this reading."
    )


class MemoryUsageReport(BaseModel):
    """Physical and swap memory usage without operating-system caches secrets."""

    collected_at: datetime = Field(description="UTC time of collection.")
    total_bytes: int = Field(ge=0, description="Total physical memory in bytes.")
    available_bytes: int = Field(ge=0, description="Memory available to new processes.")
    used_bytes: int = Field(ge=0, description="Physical memory in use (total minus available).")
    free_bytes: int = Field(ge=0, description="Memory reported free by the OS.")
    percent_used: float = Field(ge=0, le=100, description="Physical memory used, percent.")
    swap_total_bytes: int = Field(ge=0, description="Total swap/commit space in bytes.")
    swap_used_bytes: int = Field(ge=0, description="Swap/commit space in use, in bytes.")
    swap_free_bytes: int = Field(ge=0, description="Swap/commit space free, in bytes.")
    swap_percent_used: float = Field(ge=0, le=100, description="Swap used, percent.")


class DiskUsageEntry(BaseModel):
    """Usage for one local fixed-disk mountpoint."""

    device: str = Field(description="Device or drive identifier.")
    mountpoint: str = Field(description="Local mountpoint path.")
    filesystem: str = Field(description="Filesystem type reported by the OS.")
    total_bytes: int = Field(ge=0, description="Total capacity in bytes.")
    used_bytes: int = Field(ge=0, description="Used capacity in bytes.")
    free_bytes: int = Field(ge=0, description="Free capacity in bytes.")
    percent_used: float = Field(ge=0, le=100, description="Disk space used, percent.")


class DiskUsageReport(BaseModel):
    """Local fixed-disk usage, respecting the configured include_disks setting."""

    collected_at: datetime = Field(description="UTC time of collection.")
    collection_enabled: bool = Field(description="Whether disk collection is enabled in config.")
    status: Literal["ok", "partial", "disabled", "unavailable"] = Field(
        description="Collection outcome; failures are reported without OS error text."
    )
    disks: list[DiskUsageEntry] = Field(description="Local fixed-disk usage entries.")
    disk_count: int = Field(ge=0, description="Number of returned disk entries.")


class ProcessFilters(BaseModel):
    """Validated filters applied to the process list."""

    name_contains: str | None = Field(
        default=None, description="Case-insensitive process-name substring."
    )
    user_contains: str | None = Field(
        default=None, description="Case-insensitive username substring."
    )
    status: str | None = Field(default=None, description="Case-insensitive process state.")
    pid: int | None = Field(default=None, ge=1, description="Exact process ID filter.")


class ProcessSummary(BaseModel):
    """Non-sensitive summary of one running process."""

    pid: int = Field(ge=0, description="Process ID.")
    name: str | None = Field(default=None, description="Process name, when accessible.")
    username: str | None = Field(default=None, description="Owning username, when accessible.")
    status: str | None = Field(default=None, description="Process state, when accessible.")
    cpu_percent: float | None = Field(
        default=None, ge=0, description="Process CPU utilization (may exceed 100 on multi-core)."
    )
    memory_percent: float | None = Field(
        default=None, ge=0, le=100, description="Process physical-memory percentage."
    )
    rss_bytes: int | None = Field(
        default=None, ge=0, description="Resident memory in bytes, when accessible."
    )
    num_threads: int | None = Field(
        default=None, ge=0, description="Thread count, when accessible."
    )
    create_time: datetime | None = Field(
        default=None, description="UTC process creation time, when accessible."
    )


class ProcessListReport(BaseModel):
    """Filtered and paginated process listing that never includes command lines."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Enumeration outcome; partial means some process details were inaccessible."
    )
    filters: ProcessFilters = Field(description="Normalized filters used for this listing.")
    total_processes_scanned: int = Field(
        ge=0, description="Number of process records examined before filtering."
    )
    total_matches: int = Field(ge=0, description="Number of processes matching the filters.")
    offset: int = Field(ge=0, description="Offset applied to the matching list.")
    limit: int = Field(ge=1, description="Maximum entries requested.")
    returned_count: int = Field(ge=0, description="Number of entries returned in this page.")
    has_more: bool = Field(description="True when more matching processes exist after this page.")
    next_offset: int | None = Field(
        default=None, ge=0, description="Offset for the next page, when has_more is true."
    )
    processes: list[ProcessSummary] = Field(description="Process summaries for this page.")


class ProcessDetailsReport(BaseModel):
    """Read-only process details with redacted command line and no environment data."""

    collected_at: datetime = Field(description="UTC time of collection.")
    pid: int = Field(ge=1, description="Requested process ID.")
    found: bool = Field(description="Whether the process currently exists.")
    accessible: bool = Field(description="Whether at least one detail could be inspected.")
    inspection_status: Literal["ok", "partial", "access_denied", "not_found"] = Field(
        description="Overall inspection outcome."
    )
    name: str | None = Field(default=None, description="Process name, when accessible.")
    username: str | None = Field(default=None, description="Owning username, when accessible.")
    state: str | None = Field(default=None, description="Process state, when accessible.")
    executable: str | None = Field(default=None, description="Executable path, when accessible.")
    cwd: str | None = Field(default=None, description="Working directory, when accessible.")
    command_line: list[str] = Field(
        default_factory=list,
        description="Command-line tokens with sensitive values redacted; never environment data.",
    )
    command_line_redacted: bool = Field(
        description="True when any sensitive command-line value was redacted."
    )
    command_line_truncated: bool = Field(
        description="True when the sanitized command line was shortened for safe output."
    )
    create_time: datetime | None = Field(
        default=None, description="UTC process creation time, when accessible."
    )
    cpu_percent: float | None = Field(
        default=None, ge=0, description="Process CPU utilization, when accessible."
    )
    cpu_user_seconds: float | None = Field(
        default=None, ge=0, description="User-mode CPU time in seconds."
    )
    cpu_system_seconds: float | None = Field(
        default=None, ge=0, description="Kernel-mode CPU time in seconds."
    )
    memory_rss_bytes: int | None = Field(
        default=None, ge=0, description="Resident memory in bytes."
    )
    memory_vms_bytes: int | None = Field(
        default=None, ge=0, description="Virtual memory in bytes."
    )
    memory_percent: float | None = Field(
        default=None, ge=0, le=100, description="Physical-memory percentage."
    )
    num_threads: int | None = Field(default=None, ge=0, description="Thread count.")
    num_handles: int | None = Field(
        default=None, ge=0, description="Windows handle count, when available."
    )
    nice: int | None = Field(default=None, description="Process priority value, when available.")
    io_read_bytes: int | None = Field(
        default=None, ge=0, description="Bytes read by the process, when available."
    )
    io_write_bytes: int | None = Field(
        default=None, ge=0, description="Bytes written by the process, when available."
    )


class NetworkAddress(BaseModel):
    """One address assigned to a network interface."""

    family: str = Field(description="Address family name, e.g. IPv4, IPv6 or MAC.")
    address: str = Field(description="Address value.")
    netmask: str | None = Field(default=None, description="Netmask, when reported.")
    broadcast: str | None = Field(default=None, description="Broadcast address, when reported.")


class NetworkInterface(BaseModel):
    """One network interface with link status and bounded addresses."""

    name: str = Field(description="Interface name.")
    is_up: bool = Field(description="Whether the interface is up.")
    status: Literal["up", "down", "unknown"] = Field(description="Link status summary.")
    speed_mbps: float | None = Field(
        default=None, ge=0, description="Link speed in Mbps, when reported."
    )
    mtu: int | None = Field(default=None, ge=0, description="Interface MTU, when reported.")
    addresses: list[NetworkAddress] = Field(description="Addresses assigned to the interface.")


class NetworkInterfacesReport(BaseModel):
    """Network interface inventory without active probing or socket creation."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Collection outcome; partial means some interface details were unavailable."
    )
    interface_count: int = Field(ge=0, description="Number of returned interfaces.")
    interfaces: list[NetworkInterface] = Field(description="Interfaces sorted by name.")


class NetworkConnectionFilters(BaseModel):
    """Validated filters applied to the connection list."""

    status: str | None = Field(default=None, description="Normalized connection state filter.")
    pid: int | None = Field(default=None, ge=1, description="Exact process ID filter.")
    local_port: int | None = Field(
        default=None, ge=0, le=65535, description="Exact local port filter."
    )


class NetworkConnection(BaseModel):
    """Non-sensitive summary of one socket table entry."""

    family: Literal["IPv4", "IPv6", "other"] = Field(description="Address family.")
    type: Literal["tcp", "udp", "other"] = Field(description="Socket type.")
    local_address: str = Field(description="Local address, or empty when unbound.")
    local_port: int | None = Field(
        default=None, ge=0, le=65535, description="Local port, when present."
    )
    remote_address: str = Field(description="Remote address, or empty when not connected.")
    remote_port: int | None = Field(
        default=None, ge=0, le=65535, description="Remote port, when present."
    )
    status: str = Field(description="Connection state reported by the OS.")
    pid: int | None = Field(
        default=None, ge=0, description="Owning process ID, when reported by the OS."
    )


class NetworkConnectionsReport(BaseModel):
    """Filtered and paginated socket table with graceful permission failures."""

    collected_at: datetime = Field(description="UTC time of collection.")
    kind: Literal["inet", "tcp", "udp", "all"] = Field(description="Socket family/type queried.")
    status: Literal["ok", "access_denied", "unavailable"] = Field(
        description="Enumeration outcome; access_denied is returned without OS error details."
    )
    filters: NetworkConnectionFilters = Field(description="Normalized filters used.")
    total_connections: int = Field(
        ge=0, description="Total socket entries enumerated before filtering."
    )
    total_matches: int = Field(ge=0, description="Socket entries matching the filters.")
    offset: int = Field(ge=0, description="Offset applied to the matching list.")
    limit: int = Field(ge=1, description="Maximum entries requested.")
    returned_count: int = Field(ge=0, description="Number of entries returned in this page.")
    has_more: bool = Field(description="True when more matching entries exist after this page.")
    next_offset: int | None = Field(
        default=None, ge=0, description="Offset for the next page, when has_more is true."
    )
    connections: list[NetworkConnection] = Field(description="Connections for this page.")


class BatteryStatusReport(BaseModel):
    """Battery or UPS status, with clear not-present and unavailable outcomes."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "not_present", "unavailable"] = Field(
        description="Battery sensor outcome."
    )
    available: bool = Field(description="True when battery details are available.")
    percent: float | None = Field(
        default=None, ge=0, le=100, description="Battery charge percentage, when available."
    )
    plugged_in: bool | None = Field(
        default=None, description="Whether external power is connected, when available."
    )
    power_source: Literal["ac", "battery", "unknown"] = Field(
        description="Power source inferred from the battery sensor."
    )
    seconds_left: int | None = Field(
        default=None, ge=0, description="Estimated seconds remaining on battery, when known."
    )


class OsInformationReport(BaseModel):
    """Operating-system identity with optional read-only Windows registry metadata."""

    collected_at: datetime = Field(description="UTC time of collection.")
    hostname: str = Field(description="Computer hostname.")
    os_name: str = Field(description="Operating system family name.")
    os_release: str = Field(description="Operating system release.")
    os_version: str = Field(description="Operating system version string.")
    architecture: str = Field(description="Machine architecture.")
    is_windows: bool = Field(description="Whether the host reports Windows.")
    registry_status: Literal["ok", "unavailable", "not_applicable"] = Field(
        description="Windows version registry lookup outcome."
    )
    windows_product_name: str | None = Field(
        default=None, description="Windows product name from CurrentVersion."
    )
    windows_display_version: str | None = Field(
        default=None, description="Windows display version (for example 23H2)."
    )
    windows_build: str | None = Field(
        default=None, description="Windows build number, when available."
    )
    windows_ubr: int | None = Field(
        default=None, ge=0, description="Windows update build revision (UBR), when available."
    )
    windows_edition_id: str | None = Field(
        default=None, description="Windows edition identifier, when available."
    )
    windows_installation_type: str | None = Field(
        default=None, description="Windows installation type (for example Client)."
    )


class SystemUptimeReport(BaseModel):
    """System boot time and uptime derived from the OS boot timestamp."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "unavailable"] = Field(description="Uptime lookup outcome.")
    boot_time: datetime | None = Field(
        default=None, description="UTC system boot time, when available."
    )
    uptime_seconds: float | None = Field(
        default=None, ge=0, description="System uptime in seconds, when available."
    )
    uptime_hours: float | None = Field(
        default=None, ge=0, description="System uptime in hours, when available."
    )
    uptime_days: float | None = Field(
        default=None, ge=0, description="System uptime in days, when available."
    )


class InstalledApplication(BaseModel):
    """One application discovered from standard Windows uninstall registry keys."""

    name: str = Field(description="Display name.")
    version: str | None = Field(default=None, description="Display version, when present.")
    publisher: str | None = Field(default=None, description="Publisher, when present.")
    installed_date: date | None = Field(
        default=None, description="Install date parsed from YYYYMMDD, when valid."
    )
    estimated_size_bytes: int | None = Field(
        default=None, ge=0, description="Estimated installed size in bytes, when present."
    )


class InstalledApplicationsReport(BaseModel):
    """Deduplicated and bounded installed-application inventory."""

    collected_at: datetime = Field(description="UTC time of collection.")
    status: Literal["ok", "partial", "unavailable"] = Field(
        description="Registry collection outcome; no uninstall strings are read."
    )
    applications: list[InstalledApplication] = Field(
        description="Installed applications sorted by name."
    )
    application_count: int = Field(ge=0, description="Number of returned applications.")
    truncated: bool = Field(
        description="True when more unique applications existed than the output limit."
    )


class CpuHealth(BaseModel):
    """CPU contribution to the system health summary."""

    status: Literal["healthy", "warning", "critical", "unknown"] = Field(
        description="Threshold-based CPU health."
    )
    utilization_percent: float | None = Field(
        default=None, ge=0, le=100, description="Sampled CPU utilization, when available."
    )


class MemoryHealth(BaseModel):
    """Memory contribution to the system health summary."""

    status: Literal["healthy", "warning", "critical", "unknown"] = Field(
        description="Threshold-based memory health."
    )
    percent_used: float | None = Field(
        default=None, ge=0, le=100, description="Physical memory used, when available."
    )
    swap_percent_used: float | None = Field(
        default=None, ge=0, le=100, description="Swap used, when available."
    )


class DiskHealth(BaseModel):
    """Disk capacity contribution to the system health summary."""

    status: Literal["healthy", "warning", "critical", "unknown"] = Field(
        description="Threshold-based worst local fixed-disk health."
    )
    collection_enabled: bool = Field(description="Whether disk collection is enabled in config.")
    disk_count: int = Field(ge=0, description="Number of local fixed disks assessed.")
    max_percent_used: float | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Highest disk utilization percentage, when disks were assessed.",
    )


class BatteryHealth(BaseModel):
    """Battery contribution to the system health summary."""

    status: Literal["healthy", "warning", "critical", "unknown"] = Field(
        description="Battery health; unknown when no battery sensor is present."
    )
    available: bool = Field(description="Whether a battery sensor was available.")
    percent: float | None = Field(
        default=None, ge=0, le=100, description="Battery percentage, when available."
    )
    plugged_in: bool | None = Field(
        default=None, description="Whether external power is connected, when available."
    )


class SystemHealthSummaryReport(BaseModel):
    """Aggregated read-only system health snapshot with threshold-based statuses."""

    collected_at: datetime = Field(description="UTC time of collection.")
    overall_status: Literal["healthy", "warning", "critical", "unknown"] = Field(
        description="Worst component status, ignoring optional unknown components."
    )
    issues: list[str] = Field(description="Generic human-readable health issue descriptions.")
    cpu: CpuHealth = Field(description="CPU health.")
    memory: MemoryHealth = Field(description="Memory health.")
    disks: DiskHealth = Field(description="Disk health.")
    battery: BatteryHealth = Field(description="Battery health.")
    uptime_seconds: float | None = Field(
        default=None, ge=0, description="System uptime in seconds, when available."
    )
    process_count: int | None = Field(
        default=None, ge=0, description="Number of OS processes, when available."
    )
    network_interface_count: int | None = Field(
        default=None, ge=0, description="Number of network interfaces, when available."
    )
    network_interfaces_up: int | None = Field(
        default=None, ge=0, description="Number of network interfaces that are up, when available."
    )
