"""get_system_info tool: read-only CPU, memory, disk and OS metrics via psutil."""

from __future__ import annotations

import logging
import platform
import time
from datetime import datetime, timezone
from typing import Any

import psutil
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from ..config import SystemConfig
from ..models import CpuInfo, DiskInfo, MemoryInfo, SystemInfoReport
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS, log_failure, log_success, utc_now

__all__ = ["TOOL_NAME", "register_system_info_tools"]

TOOL_NAME = "get_system_info"
logger = logging.getLogger(__name__)

# Network/removable mounts are deliberately excluded so collecting disk metrics
# never touches a remote share or optical drive.
_SKIPPED_OPTIONS = frozenset({"remote", "cdrom"})


def _should_skip_partition(partition: Any) -> bool:
    device = str(getattr(partition, "device", "") or "")
    filesystem = str(getattr(partition, "fstype", "") or "").strip()
    raw_options = str(getattr(partition, "opts", "") or "")
    options = {item.strip().lower() for item in raw_options.split(",") if item.strip()}

    if not device or not filesystem:
        return True
    if device.startswith("\\\\"):
        return True
    return bool(options & _SKIPPED_OPTIONS)


def _collect_disks() -> list[DiskInfo]:
    disks: list[DiskInfo] = []
    try:
        partitions = psutil.disk_partitions(all=False)
    except Exception as exc:
        logger.warning(
            "system_info.disks_unavailable",
            extra={"error_type": type(exc).__name__},
        )
        return disks

    for partition in partitions:
        if _should_skip_partition(partition):
            continue
        try:
            usage = psutil.disk_usage(partition.mountpoint)
            disks.append(
                DiskInfo(
                    device=str(partition.device),
                    mountpoint=str(partition.mountpoint),
                    filesystem=str(partition.fstype),
                    total_bytes=int(usage.total),
                    used_bytes=int(usage.used),
                    free_bytes=int(usage.free),
                    percent_used=round(float(usage.percent), 1),
                )
            )
        except (OSError, psutil.Error) as exc:
            logger.warning(
                "system_info.disk_skipped",
                extra={"error_type": type(exc).__name__},
            )
    return disks


def _collect_cpu(config: SystemConfig) -> CpuInfo:
    try:
        frequency = psutil.cpu_freq()
    except (AttributeError, NotImplementedError, OSError):
        frequency = None
    frequency_mhz = (
        round(float(frequency.current), 1)
        if frequency is not None and getattr(frequency, "current", None) is not None
        else None
    )
    return CpuInfo(
        physical_cores=psutil.cpu_count(logical=False),
        logical_cores=psutil.cpu_count(logical=True),
        utilization_percent=round(
            float(psutil.cpu_percent(interval=config.cpu_sample_seconds)), 1
        ),
        frequency_mhz=frequency_mhz,
    )


def _collect_memory() -> MemoryInfo:
    virtual = psutil.virtual_memory()
    swap = psutil.swap_memory()
    total = int(virtual.total)
    available = int(virtual.available)
    return MemoryInfo(
        total_bytes=total,
        available_bytes=available,
        used_bytes=max(0, total - available),
        percent_used=round(float(virtual.percent), 1),
        swap_total_bytes=int(swap.total),
        swap_used_bytes=int(swap.used),
        swap_percent_used=round(float(swap.percent), 1),
    )


def _collect_system_info(config: SystemConfig) -> SystemInfoReport:
    boot_timestamp = float(psutil.boot_time())
    now_timestamp = time.time()
    boot_time = datetime.fromtimestamp(boot_timestamp, tz=timezone.utc)
    disks = _collect_disks() if config.include_disks else []

    return SystemInfoReport(
        collected_at=utc_now(),
        hostname=platform.node(),
        os_name=platform.system(),
        os_release=platform.release(),
        os_version=platform.version(),
        architecture=platform.machine(),
        boot_time=boot_time,
        uptime_seconds=round(max(0.0, now_timestamp - boot_timestamp), 3),
        cpu=_collect_cpu(config),
        memory=_collect_memory(),
        disks=disks,
    )


def register_system_info_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the read-only system information tool."""

    @server.tool(
        name=TOOL_NAME,
        title="Get Windows system information",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_system_info() -> SystemInfoReport:
        """Return read-only CPU, RAM, local fixed-disk and operating-system metrics from psutil."""
        started = time.perf_counter()
        try:
            report = _collect_system_info(state.config.system)
        except Exception as exc:
            log_failure(logger, TOOL_NAME, started, exc)
            raise ToolError(
                "Unable to collect system information due to an internal error."
            ) from None
        else:
            log_success(logger, TOOL_NAME, started)
            return report
        finally:
            state.record_tool_call(TOOL_NAME)
