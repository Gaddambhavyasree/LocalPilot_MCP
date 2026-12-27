"""Read-only system-intelligence service for the Phase 3 LocalPilot tools.

The service is intentionally passive and local:

* it only reads metrics exposed by psutil and whitelisted Windows registry
  values; it never runs commands, terminates processes or changes settings;
* process environments are never read or returned;
* process command lines are redacted conservatively before being returned;
* permissions, unsupported sensors and missing hardware are represented as
  structured outcomes or safe ``SystemServiceError`` messages;
* no raw OS exception text, command line or registry value is logged.
"""

from __future__ import annotations

import logging
import math
import os
import platform
import re
import time
from collections.abc import Callable
from datetime import date, datetime, timezone
from typing import Any

import psutil

from .config import SystemConfig
from .errors import SystemServiceError
from .system_models import (
    BatteryHealth,
    BatteryStatusReport,
    CpuHealth,
    CpuUsageReport,
    DiskHealth,
    DiskUsageEntry,
    DiskUsageReport,
    InstalledApplication,
    InstalledApplicationsReport,
    MemoryHealth,
    MemoryUsageReport,
    NetworkAddress,
    NetworkConnection,
    NetworkConnectionFilters,
    NetworkConnectionsReport,
    NetworkInterface,
    NetworkInterfacesReport,
    OsInformationReport,
    ProcessDetailsReport,
    ProcessFilters,
    ProcessListReport,
    ProcessSummary,
    SystemHealthSummaryReport,
    SystemUptimeReport,
)

try:  # pragma: no cover - exercised through mocks on non-Windows hosts
    import winreg
except ImportError:  # pragma: no cover - non-Windows hosts
    winreg = None  # type: ignore[assignment]

__all__ = [
    "BATTERY_CRITICAL_PERCENT",
    "BATTERY_WARNING_PERCENT",
    "CPU_CRITICAL_PERCENT",
    "CPU_WARNING_PERCENT",
    "DEFAULT_CONNECTION_LIMIT",
    "DEFAULT_PROCESS_LIMIT",
    "DISK_CRITICAL_PERCENT",
    "DISK_WARNING_PERCENT",
    "MAX_CONNECTION_LIMIT",
    "MAX_INSTALLED_APPLICATIONS",
    "MAX_OFFSET",
    "MAX_PROCESS_LIMIT",
    "MEMORY_CRITICAL_PERCENT",
    "MEMORY_WARNING_PERCENT",
    "SystemService",
    "sanitize_command_line",
]

logger = logging.getLogger(__name__)

MAX_PROCESS_LIMIT = 200
DEFAULT_PROCESS_LIMIT = 50
MAX_CONNECTION_LIMIT = 200
DEFAULT_CONNECTION_LIMIT = 100
MAX_OFFSET = 1_000_000
MAX_PID = 4_294_967_295
MAX_FILTER_LENGTH = 128
MAX_STATUS_FILTER_LENGTH = 32
MAX_INSTALLED_APPLICATIONS = 1_000
MAX_REGISTRY_SUBKEYS_PER_ROOT = 4_000
MAX_COMMAND_LINE_ARGS = 64
MAX_COMMAND_LINE_ARG_LENGTH = 512

# Thresholds are inclusive lower bounds: >= critical is critical, else >= warning.
CPU_WARNING_PERCENT = 85.0
CPU_CRITICAL_PERCENT = 95.0
MEMORY_WARNING_PERCENT = 80.0
MEMORY_CRITICAL_PERCENT = 90.0
DISK_WARNING_PERCENT = 85.0
DISK_CRITICAL_PERCENT = 95.0
BATTERY_WARNING_PERCENT = 20.0
BATTERY_CRITICAL_PERCENT = 10.0

_SKIPPED_PARTITION_OPTIONS = frozenset({"remote", "cdrom"})
_NETWORK_KINDS = frozenset({"inet", "tcp", "udp", "all"})
_STATUS_FILTER_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")

# Windows registry paths/values are fixed allowlists. Uninstall strings, icons,
# installation paths, product keys and owner fields are deliberately never read.
_WINDOWS_VERSION_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
_WINDOWS_VERSION_VALUES = (
    "ProductName",
    "DisplayVersion",
    "ReleaseId",
    "CurrentBuild",
    "CurrentBuildNumber",
    "UBR",
    "EditionID",
    "InstallationType",
)
_UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
_APPLICATION_VALUES = (
    "DisplayName",
    "DisplayVersion",
    "Publisher",
    "InstallDate",
    "EstimatedSize",
    "SystemComponent",
    "ParentKeyName",
)

# Command-line redaction. The patterns cover common secret-bearing forms and
# over-redact rather than risk echoing credentials.
_FLAG_WITH_VALUE_RE = re.compile(r"^([-/]{1,2})([^=:]+)([=:])(.*)$", re.DOTALL)
_STANDALONE_FLAG_RE = re.compile(r"^([-/]{1,2})([A-Za-z][A-Za-z0-9_.-]*)$")
_ENV_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)=(.*)$", re.DOTALL)
_CAMEL_BOUNDARY_RE = re.compile(r"([a-z0-9])([A-Z])")
_URL_CREDENTIALS_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s@]+@")
_URL_QUERY_SECRET_RE = re.compile(
    r"(?i)([?&](?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|"
    r"access[_-]?key|private[_-]?key|auth|authorization|key|sig|signature|"
    r"session|cookie)=)[^&#\s\"']+"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{4,}")
_KNOWN_TOKEN_RE = re.compile(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b"
)
_SECRET_KEY_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "secret",
    "token",
    "credential",
    "authorization",
    "authentication",
    "signature",
    "bearer",
    "cookie",
    "session",
)
_SECRET_KEY_PARTS = frozenset({"pwd", "pass", "auth", "sig", "key"})
_REDACTED = "[REDACTED]"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _utc_from_timestamp(timestamp: Any) -> datetime | None:
    if isinstance(timestamp, bool):
        return None
    try:
        value = float(timestamp)
        if not math.isfinite(value):
            return None
        return datetime.fromtimestamp(value, tz=timezone.utc)
    except (OSError, OverflowError, TypeError, ValueError):
        return None


def _non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (OverflowError, TypeError, ValueError):
        return None
    return max(0, number)


def _non_negative_float(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return max(0.0, number)


def _percent(value: Any, *, default: float = 0.0) -> float:
    number = _non_negative_float(value)
    if number is None:
        return default
    return round(min(100.0, number), 1)


def _clean_text(value: Any, *, max_length: int) -> str | None:
    """Normalize untrusted display text and remove control characters."""

    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        return None
    cleaned = "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in value
    ).strip()
    if not cleaned:
        return None
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


def _log_warning(event: str, exc: BaseException | None = None) -> None:
    """Log a sanitized warning: only the exception type name is recorded."""

    extra = {"error_type": type(exc).__name__} if exc is not None else None
    logger.warning(event, extra=extra)


def _validate_text_filter(
    value: str | None, *, field_name: str, max_length: int = MAX_FILTER_LENGTH
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise SystemServiceError(
            f"{field_name} must be a string.", code="invalid_filter"
        )
    if not value or len(value) > max_length:
        raise SystemServiceError(
            f"{field_name} must be between 1 and {max_length} characters.",
            code="invalid_filter",
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise SystemServiceError(
            f"{field_name} must not contain control characters.",
            code="invalid_filter",
        )
    stripped = value.strip()
    if not stripped:
        raise SystemServiceError(
            f"{field_name} must not be empty.", code="invalid_filter"
        )
    return stripped


def _validate_bool(value: Any, *, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise SystemServiceError(
            f"{field_name} must be a boolean.", code="invalid_argument"
        )
    return value


def _validate_limit(value: Any, *, maximum: int, field_name: str = "limit") -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemServiceError(
            f"{field_name} must be an integer.", code="invalid_limit"
        )
    if not 1 <= value <= maximum:
        raise SystemServiceError(
            f"{field_name} must be between 1 and {maximum}.", code="invalid_limit"
        )
    return value


def _validate_offset(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemServiceError("offset must be an integer.", code="invalid_offset")
    if not 0 <= value <= MAX_OFFSET:
        raise SystemServiceError(
            f"offset must be between 0 and {MAX_OFFSET}.", code="invalid_offset"
        )
    return value


def _validate_optional_pid(value: Any, *, required: bool = False) -> int | None:
    if value is None and not required:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemServiceError("pid must be an integer.", code="invalid_pid")
    if not 1 <= value <= MAX_PID:
        raise SystemServiceError(
            f"pid must be between 1 and {MAX_PID}.", code="invalid_pid"
        )
    return value


def _validate_optional_port(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise SystemServiceError(
            "local_port must be an integer.", code="invalid_port"
        )
    if not 0 <= value <= 65535:
        raise SystemServiceError(
            "local_port must be between 0 and 65535.", code="invalid_port"
        )
    return value


def _is_sensitive_key(key: str) -> bool:
    """Return True when a flag, assignment or URL key likely carries a secret."""

    normalized = _CAMEL_BOUNDARY_RE.sub(r"\1_\2", key).lower()
    parts = [part for part in re.split(r"[^a-z0-9]+", normalized) if part]
    if not parts:
        return False
    joined = "_".join(parts)
    if any(fragment in joined for fragment in _SECRET_KEY_SUBSTRINGS):
        return True
    return any(part in _SECRET_KEY_PARTS for part in parts)


def _sanitize_secret_patterns(value: str) -> str:
    cleaned = _URL_CREDENTIALS_RE.sub(r"\1" + _REDACTED + "@", value)
    cleaned = _URL_QUERY_SECRET_RE.sub(r"\1" + _REDACTED, cleaned)
    cleaned = _AUTH_SCHEME_RE.sub(r"\1 " + _REDACTED, cleaned)
    cleaned = _KNOWN_TOKEN_RE.sub(_REDACTED, cleaned)
    return cleaned


def sanitize_command_line(tokens: Any) -> tuple[list[str], bool, bool]:
    """Return ``(sanitized_tokens, redacted, truncated)`` for a command line.

    Sensitive flags consume and redact the following token; ``--flag=value``,
    ``/flag:value`` and ``KEY=VALUE`` forms redact the value in place. Known
    URL-credential, query-secret, auth-header and token formats are redacted in
    every token. The result is bounded to prevent oversized responses.
    """

    if isinstance(tokens, (str, bytes)) or not isinstance(tokens, (list, tuple)):
        return [], False, False
    raw_tokens = list(tokens)
    truncated = len(raw_tokens) > MAX_COMMAND_LINE_ARGS
    redacted = False
    output: list[str] = []
    redact_next = False

    for raw in raw_tokens[:MAX_COMMAND_LINE_ARGS]:
        token = raw if isinstance(raw, str) else str(raw)
        if redact_next:
            token = _REDACTED
            redacted = True
            redact_next = False
        else:
            flag_match = _FLAG_WITH_VALUE_RE.match(token)
            env_match = _ENV_ASSIGNMENT_RE.match(token) if flag_match is None else None
            standalone_match = (
                _STANDALONE_FLAG_RE.match(token)
                if flag_match is None and env_match is None
                else None
            )
            if flag_match is not None:
                prefix, key, separator, value = flag_match.groups()
                if _is_sensitive_key(key):
                    token = f"{prefix}{key}{separator}{_REDACTED}"
                    redacted = True
                else:
                    token = f"{prefix}{key}{separator}{_sanitize_secret_patterns(value)}"
            elif env_match is not None:
                key, value = env_match.groups()
                if _is_sensitive_key(key):
                    token = f"{key}={_REDACTED}"
                    redacted = True
                else:
                    token = f"{key}={_sanitize_secret_patterns(value)}"
            elif standalone_match is not None:
                prefix, key = standalone_match.groups()
                if _is_sensitive_key(key):
                    token = f"{prefix}{key}"
                    redact_next = True
                    redacted = True
            else:
                token = _sanitize_secret_patterns(token)

        if token != raw:
            redacted = True
        if len(token) > MAX_COMMAND_LINE_ARG_LENGTH:
            token = token[:MAX_COMMAND_LINE_ARG_LENGTH]
            truncated = True
        output.append(token)

    if redact_next:
        # A sensitive trailing flag had no value; no further token can leak.
        redacted = True
    return output, redacted, truncated


def _interface_family_name(family: Any) -> str:
    """Return a readable address-family name without importing socket."""

    name = getattr(family, "name", None)
    text = str(name if name is not None else family)
    upper = text.upper()
    if "INET6" in upper or "IPV6" in upper:
        return "IPv6"
    if "INET" in upper or "IPV4" in upper:
        return "IPv4"
    if "LINK" in upper or "PACKET" in upper or "MAC" in upper:
        return "MAC"
    if "BTH" in upper or "BLUETOOTH" in upper:
        return "Bluetooth"
    raw = getattr(family, "value", family)
    if raw == 2:
        return "IPv4"
    if raw in {10, 23, 24, 28, 30}:
        return "IPv6"
    return "other"


def _socket_family_name(family: Any) -> str:
    name = _interface_family_name(family)
    return name if name in {"IPv4", "IPv6"} else "other"


def _socket_type_name(socket_type: Any) -> str:
    name = getattr(socket_type, "name", None)
    text = str(name if name is not None else socket_type).upper()
    if "STREAM" in text or getattr(socket_type, "value", socket_type) == 1:
        return "tcp"
    if "DGRAM" in text or getattr(socket_type, "value", socket_type) == 2:
        return "udp"
    return "other"


def _split_socket_address(value: Any) -> tuple[str, int | None]:
    if value is None:
        return "", None
    if hasattr(value, "ip") or hasattr(value, "port"):
        raw_ip = getattr(value, "ip", "")
        raw_port = getattr(value, "port", None)
    elif isinstance(value, (tuple, list)) and len(value) >= 2:
        raw_ip, raw_port = value[0], value[1]
    else:
        return "", None
    address = raw_ip if isinstance(raw_ip, str) else str(raw_ip) if raw_ip else ""
    address = address.strip()
    if len(address) > 256:
        address = address[:256]
    port: int | None = None
    if isinstance(raw_port, int) and not isinstance(raw_port, bool):
        if 0 <= raw_port <= 65535:
            port = raw_port
    return address, port


def _parse_install_date(value: Any) -> date | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if len(text) != 8 or not text.isdigit():
        return None
    try:
        return date(int(text[:4]), int(text[4:6]), int(text[6:8]))
    except ValueError:
        return None


def _application_identity(application: InstalledApplication) -> tuple[str, str, str]:
    return (
        application.name.casefold(),
        (application.version or "").casefold(),
        (application.publisher or "").casefold(),
    )


class SystemService:
    """Read-only, non-privileged system telemetry provider."""

    def __init__(self, config: SystemConfig) -> None:
        self._config = config

    @property
    def config(self) -> SystemConfig:
        return self._config

    # ------------------------------------------------------------------ CPU
    def get_cpu_usage(self, *, per_cpu: bool = False) -> CpuUsageReport:
        per_cpu = _validate_bool(per_cpu, field_name="per_cpu")
        sample_seconds = float(self._config.cpu_sample_seconds)
        try:
            if per_cpu:
                raw_per_cpu = psutil.cpu_percent(
                    interval=sample_seconds, percpu=True
                )
                values = [
                    _percent(value)
                    for value in (raw_per_cpu if isinstance(raw_per_cpu, (list, tuple)) else [])
                ]
                total = (
                    round(sum(values) / len(values), 1) if values else 0.0
                )
            else:
                values = []
                total = _percent(
                    psutil.cpu_percent(interval=sample_seconds)
                )
        except (psutil.Error, OSError, NotImplementedError, TypeError, ValueError) as exc:
            _log_warning("system.cpu_unavailable", exc)
            raise SystemServiceError(
                "CPU usage is unavailable on this system.", code="system_unavailable"
            ) from exc

        logical_cores: int | None = None
        physical_cores: int | None = None
        try:
            logical = psutil.cpu_count(logical=True)
            logical_cores = _non_negative_int(logical) or None
        except (AttributeError, NotImplementedError, OSError, psutil.Error):
            logical_cores = None
        try:
            physical = psutil.cpu_count(logical=False)
            physical_cores = _non_negative_int(physical) or None
        except (AttributeError, NotImplementedError, OSError, psutil.Error):
            physical_cores = None

        frequency_mhz: float | None = None
        try:
            frequency = psutil.cpu_freq()
            current = getattr(frequency, "current", None)
            if current is not None:
                current_value = _non_negative_float(current)
                if current_value is not None and current_value > 0:
                    frequency_mhz = round(current_value, 1)
        except (AttributeError, NotImplementedError, OSError, psutil.Error):
            frequency_mhz = None

        return CpuUsageReport(
            collected_at=utc_now(),
            logical_cores=logical_cores,
            physical_cores=physical_cores,
            utilization_percent=total,
            per_cpu_percent=values,
            frequency_mhz=frequency_mhz,
            sample_seconds=round(max(0.0, sample_seconds), 3),
        )

    # --------------------------------------------------------------- Memory
    def get_memory_usage(self) -> MemoryUsageReport:
        try:
            virtual = psutil.virtual_memory()
            swap = psutil.swap_memory()
        except (psutil.Error, OSError, NotImplementedError, TypeError, ValueError) as exc:
            _log_warning("system.memory_unavailable", exc)
            raise SystemServiceError(
                "Memory usage is unavailable on this system.", code="system_unavailable"
            ) from exc

        total = _non_negative_int(getattr(virtual, "total", 0)) or 0
        available = _non_negative_int(getattr(virtual, "available", 0)) or 0
        available = min(total, available) if total else available
        used = max(0, total - available)
        free_raw = _non_negative_int(getattr(virtual, "free", available))
        free = free_raw if free_raw is not None else available

        swap_total = _non_negative_int(getattr(swap, "total", 0)) or 0
        swap_used_raw = _non_negative_int(getattr(swap, "used", 0)) or 0
        swap_used = min(swap_total, swap_used_raw) if swap_total else swap_used_raw
        swap_free_raw = _non_negative_int(
            getattr(swap, "free", max(0, swap_total - swap_used))
        )
        swap_free = (
            swap_free_raw
            if swap_free_raw is not None
            else max(0, swap_total - swap_used)
        )

        return MemoryUsageReport(
            collected_at=utc_now(),
            total_bytes=total,
            available_bytes=available,
            used_bytes=used,
            free_bytes=free,
            percent_used=_percent(getattr(virtual, "percent", None)),
            swap_total_bytes=swap_total,
            swap_used_bytes=swap_used,
            swap_free_bytes=swap_free,
            swap_percent_used=_percent(getattr(swap, "percent", None)),
        )

    # ---------------------------------------------------------------- Disks
    @staticmethod
    def _should_skip_partition(partition: Any) -> bool:
        device = str(getattr(partition, "device", "") or "")
        filesystem = str(getattr(partition, "fstype", "") or "").strip()
        raw_options = str(getattr(partition, "opts", "") or "")
        options = {
            item.strip().lower() for item in raw_options.split(",") if item.strip()
        }
        if not device or not filesystem:
            return True
        if device.startswith("\\\\"):
            return True
        return bool(options & _SKIPPED_PARTITION_OPTIONS)

    def get_disk_usage(self) -> DiskUsageReport:
        if not self._config.include_disks:
            return DiskUsageReport(
                collected_at=utc_now(),
                collection_enabled=False,
                status="disabled",
                disks=[],
                disk_count=0,
            )

        try:
            partitions = psutil.disk_partitions(all=False)
        except (psutil.Error, OSError, NotImplementedError) as exc:
            _log_warning("system.disks_unavailable", exc)
            return DiskUsageReport(
                collected_at=utc_now(),
                collection_enabled=True,
                status="unavailable",
                disks=[],
                disk_count=0,
            )

        disks: list[DiskUsageEntry] = []
        failures = 0
        for partition in partitions:
            if self._should_skip_partition(partition):
                continue
            mountpoint = str(getattr(partition, "mountpoint", "") or "")
            if not mountpoint:
                failures += 1
                continue
            try:
                usage = psutil.disk_usage(mountpoint)
            except (psutil.Error, OSError) as exc:
                failures += 1
                _log_warning("system.disk_skipped", exc)
                continue
            disks.append(
                DiskUsageEntry(
                    device=str(getattr(partition, "device", "") or ""),
                    mountpoint=mountpoint,
                    filesystem=str(getattr(partition, "fstype", "") or ""),
                    total_bytes=_non_negative_int(getattr(usage, "total", 0)) or 0,
                    used_bytes=_non_negative_int(getattr(usage, "used", 0)) or 0,
                    free_bytes=_non_negative_int(getattr(usage, "free", 0)) or 0,
                    percent_used=_percent(getattr(usage, "percent", None)),
                )
            )

        if failures and not disks:
            status = "unavailable"
        elif failures:
            status = "partial"
        else:
            status = "ok"
        return DiskUsageReport(
            collected_at=utc_now(),
            collection_enabled=True,
            status=status,
            disks=disks,
            disk_count=len(disks),
        )

    # ------------------------------------------------------------ Processes
    _PROCESS_ATTRS = (
        "pid",
        "name",
        "username",
        "status",
        "cpu_percent",
        "memory_percent",
        "memory_info",
        "num_threads",
        "create_time",
    )

    def get_running_processes(
        self,
        *,
        name_contains: str | None = None,
        user_contains: str | None = None,
        status: str | None = None,
        pid: int | None = None,
        limit: int = DEFAULT_PROCESS_LIMIT,
        offset: int = 0,
    ) -> ProcessListReport:
        name_filter = _validate_text_filter(name_contains, field_name="name_contains")
        user_filter = _validate_text_filter(user_contains, field_name="user_contains")
        status_filter = _validate_text_filter(
            status, field_name="status", max_length=MAX_STATUS_FILTER_LENGTH
        )
        pid_filter = _validate_optional_pid(pid)
        validated_limit = _validate_limit(limit, maximum=MAX_PROCESS_LIMIT)
        validated_offset = _validate_offset(offset)

        normalized_name = name_filter.casefold() if name_filter else None
        normalized_user = user_filter.casefold() if user_filter else None
        normalized_status = status_filter.casefold() if status_filter else None

        summaries: list[ProcessSummary] = []
        scanned = 0
        enumeration_failed = False
        try:
            iterator = psutil.process_iter(
                attrs=list(self._PROCESS_ATTRS), ad_value=None
            )
            for process in iterator:
                info = getattr(process, "info", None)
                if not isinstance(info, dict):
                    continue
                raw_pid = info.get("pid")
                if isinstance(raw_pid, bool) or not isinstance(raw_pid, int):
                    continue
                if raw_pid < 0:
                    continue
                scanned += 1
                memory_info = info.get("memory_info")
                rss = (
                    _non_negative_int(getattr(memory_info, "rss", None))
                    if memory_info is not None
                    else None
                )
                cpu_value = _non_negative_float(info.get("cpu_percent"))
                memory_percent = info.get("memory_percent")
                summary = ProcessSummary(
                    pid=raw_pid,
                    name=_clean_text(info.get("name"), max_length=256),
                    username=_clean_text(info.get("username"), max_length=256),
                    status=_clean_text(info.get("status"), max_length=64),
                    cpu_percent=(
                        round(cpu_value, 1) if cpu_value is not None else None
                    ),
                    memory_percent=(
                        _percent(memory_percent)
                        if memory_percent is not None
                        else None
                    ),
                    rss_bytes=rss,
                    num_threads=_non_negative_int(info.get("num_threads")),
                    create_time=_utc_from_timestamp(info.get("create_time")),
                )
                summaries.append(summary)
        except (psutil.Error, OSError) as exc:
            enumeration_failed = True
            _log_warning("system.processes_partial", exc)

        matched: list[ProcessSummary] = []
        for summary in summaries:
            if pid_filter is not None and summary.pid != pid_filter:
                continue
            if normalized_name is not None and (
                summary.name is None
                or normalized_name not in summary.name.casefold()
            ):
                continue
            if normalized_user is not None and (
                summary.username is None
                or normalized_user not in summary.username.casefold()
            ):
                continue
            if normalized_status is not None and (
                summary.status is None
                or summary.status.casefold() != normalized_status
            ):
                continue
            matched.append(summary)

        matched.sort(key=lambda item: item.pid)
        total_matches = len(matched)
        page = matched[validated_offset : validated_offset + validated_limit]
        returned = len(page)
        has_more = validated_offset + returned < total_matches
        next_offset = validated_offset + returned if has_more else None
        if enumeration_failed and not scanned:
            enumeration_status = "unavailable"
        elif enumeration_failed:
            enumeration_status = "partial"
        else:
            enumeration_status = "ok"
        return ProcessListReport(
            collected_at=utc_now(),
            status=enumeration_status,
            filters=ProcessFilters(
                name_contains=name_filter,
                user_contains=user_filter,
                status=status_filter,
                pid=pid_filter,
            ),
            total_processes_scanned=scanned,
            total_matches=total_matches,
            offset=validated_offset,
            limit=validated_limit,
            returned_count=returned,
            has_more=has_more,
            next_offset=next_offset,
            processes=page,
        )

    @staticmethod
    def _not_found_process(pid: int) -> ProcessDetailsReport:
        return ProcessDetailsReport(
            collected_at=utc_now(),
            pid=pid,
            found=False,
            accessible=False,
            inspection_status="not_found",
            command_line_redacted=False,
            command_line_truncated=False,
        )

    def get_process_details(self, pid: int) -> ProcessDetailsReport:
        validated_pid = _validate_optional_pid(pid, required=True)
        assert validated_pid is not None  # required=True guarantees an int

        try:
            process = psutil.Process(validated_pid)
        except psutil.NoSuchProcess:
            return self._not_found_process(validated_pid)
        except psutil.AccessDenied as exc:
            _log_warning("system.process_access_denied", exc)
            return ProcessDetailsReport(
                collected_at=utc_now(),
                pid=validated_pid,
                found=True,
                accessible=False,
                inspection_status="access_denied",
                command_line_redacted=False,
                command_line_truncated=False,
            )
        except (psutil.ZombieProcess, psutil.Error):
            return self._not_found_process(validated_pid)

        any_denied = False
        any_ok = False
        vanished = False

        def attempt(call: Callable[[], Any]) -> Any:
            nonlocal any_denied, any_ok, vanished
            try:
                value = call()
            except psutil.AccessDenied:
                any_denied = True
                return None
            except psutil.NoSuchProcess:
                vanished = True
                return None
            except (NotImplementedError, OSError, AttributeError, psutil.Error):
                return None
            any_ok = True
            return value

        name = _clean_text(attempt(process.name), max_length=256)
        username = _clean_text(attempt(process.username), max_length=256)
        state = _clean_text(attempt(process.status), max_length=64)
        executable = _clean_text(
            attempt(lambda: process.exe()), max_length=1024
        )
        cwd = _clean_text(attempt(lambda: process.cwd()), max_length=1024)

        raw_command_line = attempt(lambda: process.cmdline())
        command_line, command_redacted, command_truncated = sanitize_command_line(
            raw_command_line
        )

        create_time = _utc_from_timestamp(attempt(lambda: process.create_time()))
        cpu_percent_raw = _non_negative_float(
            attempt(lambda: process.cpu_percent(interval=None))
        )
        cpu_percent = (
            round(cpu_percent_raw, 1) if cpu_percent_raw is not None else None
        )

        cpu_times = attempt(lambda: process.cpu_times())
        cpu_user = (
            _non_negative_float(getattr(cpu_times, "user", None))
            if cpu_times is not None
            else None
        )
        cpu_system = (
            _non_negative_float(getattr(cpu_times, "system", None))
            if cpu_times is not None
            else None
        )
        cpu_user_seconds = round(cpu_user, 3) if cpu_user is not None else None
        cpu_system_seconds = round(cpu_system, 3) if cpu_system is not None else None

        memory_info = attempt(lambda: process.memory_info())
        rss = (
            _non_negative_int(getattr(memory_info, "rss", None))
            if memory_info is not None
            else None
        )
        vms = (
            _non_negative_int(getattr(memory_info, "vms", None))
            if memory_info is not None
            else None
        )
        memory_percent_raw = _non_negative_float(
            attempt(lambda: process.memory_percent())
        )
        memory_percent = (
            _percent(memory_percent_raw) if memory_percent_raw is not None else None
        )
        num_threads = _non_negative_int(attempt(lambda: process.num_threads()))
        num_handles = _non_negative_int(attempt(lambda: process.num_handles()))
        nice_raw = attempt(lambda: process.nice())
        nice = (
            int(nice_raw)
            if isinstance(nice_raw, int) and not isinstance(nice_raw, bool)
            else None
        )
        io_counters = attempt(lambda: process.io_counters())
        io_read = (
            _non_negative_int(getattr(io_counters, "read_bytes", None))
            if io_counters is not None
            else None
        )
        io_write = (
            _non_negative_int(getattr(io_counters, "write_bytes", None))
            if io_counters is not None
            else None
        )

        if vanished and not any_ok:
            return self._not_found_process(validated_pid)
        if any_denied:
            inspection_status = "partial" if any_ok else "access_denied"
        elif vanished:
            inspection_status = "partial" if any_ok else "not_found"
        else:
            inspection_status = "ok"
        accessible = inspection_status in {"ok", "partial"} and any_ok
        return ProcessDetailsReport(
            collected_at=utc_now(),
            pid=validated_pid,
            found=inspection_status != "not_found",
            accessible=accessible,
            inspection_status=inspection_status,
            name=name,
            username=username,
            state=state,
            executable=executable,
            cwd=cwd,
            command_line=command_line,
            command_line_redacted=command_redacted,
            command_line_truncated=command_truncated,
            create_time=create_time,
            cpu_percent=cpu_percent,
            cpu_user_seconds=cpu_user_seconds,
            cpu_system_seconds=cpu_system_seconds,
            memory_rss_bytes=rss,
            memory_vms_bytes=vms,
            memory_percent=memory_percent,
            num_threads=num_threads,
            num_handles=num_handles,
            nice=nice,
            io_read_bytes=io_read,
            io_write_bytes=io_write,
        )

    # -------------------------------------------------------------- Network
    def get_network_interfaces(self) -> NetworkInterfacesReport:
        addresses_map: dict[str, Any] = {}
        stats_map: dict[str, Any] = {}
        addresses_failed = False
        stats_failed = False

        try:
            raw_addresses = psutil.net_if_addrs()
            if isinstance(raw_addresses, dict):
                addresses_map = raw_addresses
            else:
                addresses_failed = True
        except (psutil.Error, OSError, NotImplementedError) as exc:
            addresses_failed = True
            _log_warning("system.network_addresses_unavailable", exc)

        try:
            raw_stats = psutil.net_if_stats()
            if isinstance(raw_stats, dict):
                stats_map = raw_stats
            else:
                stats_failed = True
        except (psutil.Error, OSError, NotImplementedError) as exc:
            stats_failed = True
            _log_warning("system.network_stats_unavailable", exc)

        if addresses_failed and stats_failed:
            return NetworkInterfacesReport(
                collected_at=utc_now(),
                status="unavailable",
                interface_count=0,
                interfaces=[],
            )

        interfaces: list[NetworkInterface] = []
        partial = addresses_failed or stats_failed
        names = sorted(
            {str(name) for name in addresses_map} | {str(name) for name in stats_map}
        )
        for name in names:
            if name not in addresses_map or name not in stats_map:
                partial = True
            raw_entries = addresses_map.get(name, [])
            entries = raw_entries if isinstance(raw_entries, (list, tuple)) else []
            addresses: list[NetworkAddress] = []
            for entry in entries:
                raw_address = _clean_text(
                    getattr(entry, "address", None), max_length=256
                )
                if raw_address is None:
                    continue
                addresses.append(
                    NetworkAddress(
                        family=_interface_family_name(getattr(entry, "family", None)),
                        address=raw_address,
                        netmask=_clean_text(
                            getattr(entry, "netmask", None), max_length=256
                        ),
                        broadcast=_clean_text(
                            getattr(entry, "broadcast", None), max_length=256
                        ),
                    )
                )

            stats = stats_map.get(name)
            is_up = bool(getattr(stats, "isup", False)) if stats is not None else False
            if stats is None:
                interface_status = "unknown"
            else:
                interface_status = "up" if is_up else "down"
            speed_raw = (
                _non_negative_float(getattr(stats, "speed", None))
                if stats is not None
                else None
            )
            speed_mbps = (
                round(speed_raw, 1) if speed_raw is not None and speed_raw > 0 else None
            )
            mtu_raw = (
                _non_negative_int(getattr(stats, "mtu", None))
                if stats is not None
                else None
            )
            mtu = mtu_raw if mtu_raw is not None and mtu_raw > 0 else None
            interfaces.append(
                NetworkInterface(
                    name=name,
                    is_up=is_up,
                    status=interface_status,
                    speed_mbps=speed_mbps,
                    mtu=mtu,
                    addresses=addresses,
                )
            )

        return NetworkInterfacesReport(
            collected_at=utc_now(),
            status="partial" if partial else "ok",
            interface_count=len(interfaces),
            interfaces=interfaces,
        )

    def get_network_connections(
        self,
        *,
        kind: str = "inet",
        status: str | None = None,
        pid: int | None = None,
        local_port: int | None = None,
        limit: int = DEFAULT_CONNECTION_LIMIT,
        offset: int = 0,
    ) -> NetworkConnectionsReport:
        if not isinstance(kind, str) or kind not in _NETWORK_KINDS:
            raise SystemServiceError(
                "kind must be one of: inet, tcp, udp, all.", code="invalid_filter"
            )
        status_filter = _validate_text_filter(
            status, field_name="status", max_length=MAX_STATUS_FILTER_LENGTH
        )
        if status_filter is not None and not _STATUS_FILTER_RE.fullmatch(status_filter):
            raise SystemServiceError(
                "status must contain only letters, digits, underscores or hyphens.",
                code="invalid_filter",
            )
        pid_filter = _validate_optional_pid(pid)
        port_filter = _validate_optional_port(local_port)
        validated_limit = _validate_limit(limit, maximum=MAX_CONNECTION_LIMIT)
        validated_offset = _validate_offset(offset)
        normalized_status = status_filter.upper() if status_filter else None

        def empty_report(
            collection_status: str, total_connections: int = 0, total_matches: int = 0
        ) -> NetworkConnectionsReport:
            return NetworkConnectionsReport(
                collected_at=utc_now(),
                kind=kind,  # type: ignore[arg-type]
                status=collection_status,  # type: ignore[arg-type]
                filters=NetworkConnectionFilters(
                    status=normalized_status, pid=pid_filter, local_port=port_filter
                ),
                total_connections=total_connections,
                total_matches=total_matches,
                offset=validated_offset,
                limit=validated_limit,
                returned_count=0,
                has_more=False,
                next_offset=None,
                connections=[],
            )

        try:
            raw_connections = psutil.net_connections(kind=kind)
        except (psutil.AccessDenied, PermissionError) as exc:
            _log_warning("system.connections_access_denied", exc)
            return empty_report("access_denied")
        except (psutil.Error, OSError, NotImplementedError) as exc:
            _log_warning("system.connections_unavailable", exc)
            return empty_report("unavailable")

        entries: list[NetworkConnection] = []
        try:
            raw_iterable = list(raw_connections or [])
        except (psutil.Error, OSError, TypeError):
            raw_iterable = []
        for raw in raw_iterable:
            local_address, local_socket_port = _split_socket_address(
                getattr(raw, "laddr", None)
            )
            remote_address, remote_socket_port = _split_socket_address(
                getattr(raw, "raddr", None)
            )
            raw_status = _clean_text(getattr(raw, "status", None), max_length=64)
            connection_status = raw_status.upper() if raw_status else "NONE"
            raw_pid = getattr(raw, "pid", None)
            connection_pid = (
                raw_pid
                if isinstance(raw_pid, int)
                and not isinstance(raw_pid, bool)
                and raw_pid >= 0
                else None
            )
            entries.append(
                NetworkConnection(
                    family=_socket_family_name(getattr(raw, "family", None)),  # type: ignore[arg-type]
                    type=_socket_type_name(getattr(raw, "type", None)),  # type: ignore[arg-type]
                    local_address=local_address,
                    local_port=local_socket_port,
                    remote_address=remote_address,
                    remote_port=remote_socket_port,
                    status=connection_status,
                    pid=connection_pid,
                )
            )

        matched = [
            entry
            for entry in entries
            if (normalized_status is None or entry.status == normalized_status)
            and (pid_filter is None or entry.pid == pid_filter)
            and (port_filter is None or entry.local_port == port_filter)
        ]
        matched.sort(
            key=lambda item: (
                item.pid if item.pid is not None else -1,
                item.local_address,
                item.local_port if item.local_port is not None else -1,
                item.remote_address,
                item.remote_port if item.remote_port is not None else -1,
                item.family,
                item.type,
                item.status,
            )
        )
        total_matches = len(matched)
        page = matched[validated_offset : validated_offset + validated_limit]
        returned = len(page)
        has_more = validated_offset + returned < total_matches
        next_offset = validated_offset + returned if has_more else None
        return NetworkConnectionsReport(
            collected_at=utc_now(),
            kind=kind,  # type: ignore[arg-type]
            status="ok",
            filters=NetworkConnectionFilters(
                status=normalized_status, pid=pid_filter, local_port=port_filter
            ),
            total_connections=len(entries),
            total_matches=total_matches,
            offset=validated_offset,
            limit=validated_limit,
            returned_count=returned,
            has_more=has_more,
            next_offset=next_offset,
            connections=page,
        )

    # -------------------------------------------------------------- Battery
    def get_battery_status(self) -> BatteryStatusReport:
        try:
            battery = psutil.sensors_battery()
        except (AttributeError, NotImplementedError, OSError, psutil.Error) as exc:
            _log_warning("system.battery_unavailable", exc)
            return BatteryStatusReport(
                collected_at=utc_now(),
                status="unavailable",
                available=False,
                power_source="unknown",
            )

        if battery is None:
            return BatteryStatusReport(
                collected_at=utc_now(),
                status="not_present",
                available=False,
                power_source="unknown",
            )

        percent_raw = getattr(battery, "percent", None)
        percent = (
            _percent(percent_raw) if _non_negative_float(percent_raw) is not None else None
        )
        secsleft_raw = getattr(battery, "secsleft", None)
        secsleft = (
            int(secsleft_raw)
            if isinstance(secsleft_raw, int) and not isinstance(secsleft_raw, bool)
            else None
        )
        plugged_raw = getattr(battery, "power_plugged", None)
        plugged_in = plugged_raw if isinstance(plugged_raw, bool) else None
        if plugged_in is None and secsleft == getattr(psutil, "POWER_TIME_UNLIMITED", -2):
            plugged_in = True
        if plugged_in is True:
            power_source = "ac"
        elif plugged_in is False:
            power_source = "battery"
        else:
            power_source = "unknown"
        seconds_left = (
            secsleft if secsleft is not None and secsleft >= 0 else None
        )
        if plugged_in is True:
            seconds_left = None
        return BatteryStatusReport(
            collected_at=utc_now(),
            status="ok",
            available=True,
            percent=percent,
            plugged_in=plugged_in,
            power_source=power_source,
            seconds_left=seconds_left,
        )

    # ------------------------------------------------------------------ OS
    @staticmethod
    def _close_registry_key(key: Any) -> None:
        if winreg is None:
            return
        try:
            winreg.CloseKey(key)
        except Exception:
            pass

    def _read_windows_version_info(self) -> tuple[dict[str, Any], str]:
        if os.name != "nt" or winreg is None:
            return {}, "not_applicable"
        access = getattr(winreg, "KEY_READ", 0x20019) | getattr(
            winreg, "KEY_WOW64_64KEY", 0
        )
        try:
            key = winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, _WINDOWS_VERSION_KEY, 0, access
            )
        except (OSError, PermissionError) as exc:
            _log_warning("system.windows_version_registry_unavailable", exc)
            return {}, "unavailable"

        data: dict[str, Any] = {}
        try:
            for value_name in _WINDOWS_VERSION_VALUES:
                try:
                    value, _value_type = winreg.QueryValueEx(key, value_name)
                except (OSError, ValueError):
                    continue
                if isinstance(value, (str, int)) and not isinstance(value, bool):
                    data[value_name] = value
        finally:
            self._close_registry_key(key)
        return data, "ok"

    def get_os_information(self) -> OsInformationReport:
        registry_data, registry_status = self._read_windows_version_info()
        os_name = platform.system() or ""
        display_version = registry_data.get("DisplayVersion") or registry_data.get(
            "ReleaseId"
        )
        build = registry_data.get("CurrentBuild") or registry_data.get(
            "CurrentBuildNumber"
        )
        ubr_raw = registry_data.get("UBR")
        ubr = (
            ubr_raw
            if isinstance(ubr_raw, int) and not isinstance(ubr_raw, bool) and ubr_raw >= 0
            else None
        )
        return OsInformationReport(
            collected_at=utc_now(),
            hostname=platform.node() or "",
            os_name=os_name,
            os_release=platform.release() or "",
            os_version=platform.version() or "",
            architecture=platform.machine() or "",
            is_windows=os_name == "Windows" or os.name == "nt",
            registry_status=registry_status,  # type: ignore[arg-type]
            windows_product_name=_clean_text(
                registry_data.get("ProductName"), max_length=128
            ),
            windows_display_version=_clean_text(display_version, max_length=64),
            windows_build=_clean_text(build, max_length=64),
            windows_ubr=ubr,
            windows_edition_id=_clean_text(
                registry_data.get("EditionID"), max_length=64
            ),
            windows_installation_type=_clean_text(
                registry_data.get("InstallationType"), max_length=64
            ),
        )

    # -------------------------------------------------------------- Uptime
    def get_system_uptime(self) -> SystemUptimeReport:
        try:
            boot_timestamp = float(psutil.boot_time())
            if not math.isfinite(boot_timestamp):
                raise ValueError("non-finite boot time")
        except (psutil.Error, OSError, NotImplementedError, TypeError, ValueError) as exc:
            _log_warning("system.uptime_unavailable", exc)
            return SystemUptimeReport(
                collected_at=utc_now(), status="unavailable"
            )
        boot_time = _utc_from_timestamp(boot_timestamp)
        if boot_time is None:
            return SystemUptimeReport(collected_at=utc_now(), status="unavailable")
        uptime = max(0.0, time.time() - boot_timestamp)
        return SystemUptimeReport(
            collected_at=utc_now(),
            status="ok",
            boot_time=boot_time,
            uptime_seconds=round(uptime, 3),
            uptime_hours=round(uptime / 3600.0, 3),
            uptime_days=round(uptime / 86400.0, 3),
        )

    # ------------------------------------------------- Installed applications
    @staticmethod
    def _query_registry_value(key: Any, value_name: str) -> Any:
        if winreg is None:
            return None
        try:
            value, _value_type = winreg.QueryValueEx(key, value_name)
        except (OSError, ValueError):
            return None
        return value

    def _read_application_key(self, key: Any) -> InstalledApplication | None:
        values = {
            name: self._query_registry_value(key, name)
            for name in _APPLICATION_VALUES
        }
        display_name = _clean_text(values.get("DisplayName"), max_length=256)
        if display_name is None:
            return None
        system_component = values.get("SystemComponent")
        if system_component in (1, "1", True):
            return None
        if _clean_text(values.get("ParentKeyName"), max_length=256) is not None:
            return None
        version = _clean_text(values.get("DisplayVersion"), max_length=128)
        publisher = _clean_text(values.get("Publisher"), max_length=256)
        installed_date = _parse_install_date(values.get("InstallDate"))
        raw_size = values.get("EstimatedSize")
        size_bytes: int | None = None
        if (
            isinstance(raw_size, int)
            and not isinstance(raw_size, bool)
            and raw_size >= 0
        ):
            size_bytes = raw_size * 1024
        return InstalledApplication(
            name=display_name,
            version=version,
            publisher=publisher,
            installed_date=installed_date,
            estimated_size_bytes=size_bytes,
        )

    def _collect_installed_applications(self) -> InstalledApplicationsReport:
        if os.name != "nt" or winreg is None:
            return InstalledApplicationsReport(
                collected_at=utc_now(),
                status="unavailable",
                applications=[],
                application_count=0,
                truncated=False,
            )

        key_read = getattr(winreg, "KEY_READ", 0x20019)
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
        specs = (
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL_KEY, wow64),
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL_KEY, wow32),
            (winreg.HKEY_CURRENT_USER, _UNINSTALL_KEY, 0),
        )

        unique: dict[tuple[str, str, str], InstalledApplication] = {}
        roots_opened = 0
        had_error = False

        for root, path, view_flag in specs:
            try:
                root_key = winreg.OpenKey(root, path, 0, key_read | view_flag)
            except (OSError, PermissionError) as exc:
                had_error = True
                _log_warning("system.applications_registry_root_skipped", exc)
                continue
            roots_opened += 1
            try:
                index = 0
                while index < MAX_REGISTRY_SUBKEYS_PER_ROOT:
                    try:
                        subkey_name = winreg.EnumKey(root_key, index)
                    except OSError:
                        break
                    index += 1
                    if not isinstance(subkey_name, str) or not subkey_name:
                        continue
                    try:
                        subkey = winreg.OpenKey(root_key, subkey_name)
                    except (OSError, PermissionError) as exc:
                        had_error = True
                        _log_warning("system.applications_registry_key_skipped", exc)
                        continue
                    try:
                        application = self._read_application_key(subkey)
                    finally:
                        self._close_registry_key(subkey)
                    if application is not None:
                        unique.setdefault(_application_identity(application), application)
                if index >= MAX_REGISTRY_SUBKEYS_PER_ROOT:
                    had_error = True
                    _log_warning("system.applications_scan_limit_reached")
            finally:
                self._close_registry_key(root_key)

        if roots_opened == 0:
            return InstalledApplicationsReport(
                collected_at=utc_now(),
                status="unavailable",
                applications=[],
                application_count=0,
                truncated=False,
            )
        ordered = sorted(
            unique.values(),
            key=lambda item: (
                item.name.casefold(),
                item.version or "",
                item.publisher or "",
            ),
        )
        truncated = len(ordered) > MAX_INSTALLED_APPLICATIONS
        page = ordered[:MAX_INSTALLED_APPLICATIONS]
        return InstalledApplicationsReport(
            collected_at=utc_now(),
            status="partial" if had_error else "ok",
            applications=page,
            application_count=len(page),
            truncated=truncated,
        )

    def get_installed_applications(self) -> InstalledApplicationsReport:
        return self._collect_installed_applications()

    # -------------------------------------------------------------- Health
    @staticmethod
    def _threshold_status(
        percent: float | None, warning: float, critical: float
    ) -> str:
        if percent is None:
            return "unknown"
        if percent >= critical:
            return "critical"
        if percent >= warning:
            return "warning"
        return "healthy"

    @staticmethod
    def _overall_status(statuses: list[str]) -> str:
        if "critical" in statuses:
            return "critical"
        if "warning" in statuses:
            return "warning"
        if any(status == "healthy" for status in statuses):
            return "healthy"
        return "unknown"

    def get_system_health_summary(self) -> SystemHealthSummaryReport:
        issues: list[str] = []

        # CPU
        try:
            cpu_report = self.get_cpu_usage(per_cpu=False)
            cpu_status = self._threshold_status(
                cpu_report.utilization_percent,
                CPU_WARNING_PERCENT,
                CPU_CRITICAL_PERCENT,
            )
            cpu_health = CpuHealth(
                status=cpu_status,  # type: ignore[arg-type]
                utilization_percent=cpu_report.utilization_percent,
            )
            if cpu_status == "warning":
                issues.append("CPU utilization is high.")
            elif cpu_status == "critical":
                issues.append("CPU utilization is critically high.")
        except Exception as exc:
            _log_warning("system.health_cpu_unavailable", exc)
            cpu_health = CpuHealth(status="unknown")
            issues.append("CPU health could not be determined.")

        # Memory
        try:
            memory_report = self.get_memory_usage()
            memory_status = self._threshold_status(
                memory_report.percent_used,
                MEMORY_WARNING_PERCENT,
                MEMORY_CRITICAL_PERCENT,
            )
            memory_health = MemoryHealth(
                status=memory_status,  # type: ignore[arg-type]
                percent_used=memory_report.percent_used,
                swap_percent_used=memory_report.swap_percent_used,
            )
            if memory_status == "warning":
                issues.append("Memory utilization is high.")
            elif memory_status == "critical":
                issues.append("Memory utilization is critically high.")
        except Exception as exc:
            _log_warning("system.health_memory_unavailable", exc)
            memory_health = MemoryHealth(status="unknown")
            issues.append("Memory health could not be determined.")

        # Disks
        try:
            disk_report = self.get_disk_usage()
            if not disk_report.collection_enabled or disk_report.status == "disabled":
                disk_health = DiskHealth(
                    status="unknown", collection_enabled=False, disk_count=0
                )
            elif disk_report.status == "unavailable":
                disk_health = DiskHealth(
                    status="unknown", collection_enabled=True, disk_count=0
                )
                issues.append("Disk health could not be determined.")
            else:
                max_disk = (
                    max(disk.percent_used for disk in disk_report.disks)
                    if disk_report.disks
                    else None
                )
                disk_status = self._threshold_status(
                    max_disk, DISK_WARNING_PERCENT, DISK_CRITICAL_PERCENT
                )
                if max_disk is None:
                    disk_status = "healthy"
                disk_health = DiskHealth(
                    status=disk_status,  # type: ignore[arg-type]
                    collection_enabled=True,
                    disk_count=disk_report.disk_count,
                    max_percent_used=max_disk,
                )
                if disk_status == "warning":
                    issues.append("One or more local disks are nearly full.")
                elif disk_status == "critical":
                    issues.append("One or more local disks are critically full.")
                if disk_report.status == "partial":
                    issues.append("Some local disks could not be inspected.")
        except Exception as exc:
            _log_warning("system.health_disks_unavailable", exc)
            disk_health = DiskHealth(
                status="unknown", collection_enabled=self._config.include_disks, disk_count=0
            )
            issues.append("Disk health could not be determined.")

        # Battery (optional; desktops without a battery are not unhealthy)
        try:
            battery_report = self.get_battery_status()
            if not battery_report.available or battery_report.percent is None:
                battery_health = BatteryHealth(
                    status="unknown",
                    available=battery_report.available,
                    percent=battery_report.percent,
                    plugged_in=battery_report.plugged_in,
                )
            else:
                battery_status = "healthy"
                if battery_report.plugged_in is not True:
                    if battery_report.percent <= BATTERY_CRITICAL_PERCENT:
                        battery_status = "critical"
                        issues.append("Battery charge is critically low and not charging.")
                    elif battery_report.percent <= BATTERY_WARNING_PERCENT:
                        battery_status = "warning"
                        issues.append("Battery charge is low and not charging.")
                battery_health = BatteryHealth(
                    status=battery_status,  # type: ignore[arg-type]
                    available=True,
                    percent=battery_report.percent,
                    plugged_in=battery_report.plugged_in,
                )
        except Exception as exc:
            _log_warning("system.health_battery_unavailable", exc)
            battery_health = BatteryHealth(status="unknown", available=False)

        try:
            uptime_seconds: float | None = self.get_system_uptime().uptime_seconds
        except Exception as exc:
            _log_warning("system.health_uptime_unavailable", exc)
            uptime_seconds = None

        try:
            process_count: int | None = len(psutil.pids())
        except Exception as exc:
            _log_warning("system.health_processes_unavailable", exc)
            process_count = None

        try:
            interfaces_report = self.get_network_interfaces()
            if interfaces_report.status == "unavailable":
                interface_count = None
                interfaces_up = None
            else:
                interface_count = interfaces_report.interface_count
                interfaces_up = sum(
                    1 for item in interfaces_report.interfaces if item.is_up
                )
        except Exception as exc:
            _log_warning("system.health_network_unavailable", exc)
            interface_count = None
            interfaces_up = None

        overall = self._overall_status(
            [
                cpu_health.status,
                memory_health.status,
                disk_health.status,
                battery_health.status,
            ]
        )
        return SystemHealthSummaryReport(
            collected_at=utc_now(),
            overall_status=overall,  # type: ignore[arg-type]
            issues=issues,
            cpu=cpu_health,
            memory=memory_health,
            disks=disk_health,
            battery=battery_health,
            uptime_seconds=uptime_seconds,
            process_count=process_count,
            network_interface_count=interface_count,
            network_interfaces_up=interfaces_up,
        )
