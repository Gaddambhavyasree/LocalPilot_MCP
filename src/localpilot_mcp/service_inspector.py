"""Read-only Windows service inspection and configured-port local service discovery.

Security properties:

* Windows services are only read through ``psutil.win_service_iter``. No
  start, stop, restart, pause, delete or configuration API is ever called.
* Service listings expose no binary paths. Service details return only a
  validated executable path and an ``arguments_present`` flag; raw binary paths,
  command arguments and service descriptions are never logged.
* Local service discovery inspects only the passive OS socket table returned by
  ``psutil.net_connections`` and filters to configured ports. No sockets are
  opened, no packets are sent and no remote hosts or unconfigured ports are
  returned.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from datetime import datetime, timezone
from typing import Any, Literal

import psutil

from .application_models import (
    LocalServiceEndpoint,
    LocalServicesReport,
    RunningServicesReport,
    ServiceDetailsReport,
    ServiceFilters,
    ServiceSummary,
)
from .application_service import parse_executable_command
from .config import LocalServicesConfig
from .errors import ApplicationServiceError

__all__ = [
    "DEFAULT_SERVICE_LIMIT",
    "MAX_OFFSET",
    "MAX_SERVICE_LIMIT",
    "ServiceInspector",
]

logger = logging.getLogger(__name__)

MAX_SERVICE_LIMIT = 500
DEFAULT_SERVICE_LIMIT = 100
MAX_OFFSET = 1_000_000
MAX_FILTER_LENGTH = 128
MAX_STATUS_FILTER_LENGTH = 32
MAX_SERVICE_NAME_LENGTH = 256
MAX_SERVICES_ENUMERATED = 5_000
MAX_DESCRIPTION_LENGTH = 1_024
MAX_ACCOUNT_LENGTH = 256

_STATUS_FILTER_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _log_warning(event: str, exc: BaseException | None = None) -> None:
    """Log a sanitized warning: only the exception type name is recorded."""

    extra = {"error_type": type(exc).__name__} if exc is not None else None
    logger.warning(event, extra=extra)


def _has_control_characters(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _clean_text(value: Any, *, max_length: int) -> str | None:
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
    return cleaned[:max_length]


def _non_negative_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0:
        return None
    return value


def _validate_text_filter(
    value: str | None, *, field_name: str, max_length: int = MAX_FILTER_LENGTH
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApplicationServiceError(
            f"{field_name} must be a string.", code="invalid_filter"
        )
    if not value or len(value) > max_length:
        raise ApplicationServiceError(
            f"{field_name} must be between 1 and {max_length} characters.",
            code="invalid_filter",
        )
    if _has_control_characters(value):
        raise ApplicationServiceError(
            f"{field_name} must not contain control characters.",
            code="invalid_filter",
        )
    stripped = value.strip()
    if not stripped:
        raise ApplicationServiceError(
            f"{field_name} must not be empty.", code="invalid_filter"
        )
    return stripped


def _validate_limit(value: Any, *, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApplicationServiceError("limit must be an integer.", code="invalid_limit")
    if not 1 <= value <= maximum:
        raise ApplicationServiceError(
            f"limit must be between 1 and {maximum}.", code="invalid_limit"
        )
    return value


def _validate_offset(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ApplicationServiceError("offset must be an integer.", code="invalid_offset")
    if not 0 <= value <= MAX_OFFSET:
        raise ApplicationServiceError(
            f"offset must be between 0 and {MAX_OFFSET}.", code="invalid_offset"
        )
    return value


def _validate_service_name(value: Any) -> str:
    if not isinstance(value, str):
        raise ApplicationServiceError("name must be a string.", code="invalid_name")
    if not value or len(value) > MAX_SERVICE_NAME_LENGTH:
        raise ApplicationServiceError(
            f"name must be between 1 and {MAX_SERVICE_NAME_LENGTH} characters.",
            code="invalid_name",
        )
    if _has_control_characters(value):
        raise ApplicationServiceError(
            "name must not contain control characters.", code="invalid_name"
        )
    stripped = value.strip()
    if not stripped:
        raise ApplicationServiceError("name must not be empty.", code="invalid_name")
    return stripped


def _service_dict(service: Any) -> dict[str, Any] | None:
    try:
        raw = service.as_dict()
    except (psutil.Error, OSError, PermissionError, AttributeError, TypeError, ValueError) as exc:
        _log_warning("services.service_entry_skipped", exc)
        return None
    if not isinstance(raw, dict):
        return None
    return raw


def _summary_from_raw(raw: dict[str, Any]) -> ServiceSummary | None:
    name = _clean_text(raw.get("name"), max_length=MAX_SERVICE_NAME_LENGTH)
    if name is None:
        return None
    return ServiceSummary(
        name=name,
        display_name=_clean_text(raw.get("display_name"), max_length=MAX_SERVICE_NAME_LENGTH),
        status=_clean_text(raw.get("status"), max_length=64),
        start_type=_clean_text(raw.get("start_type"), max_length=64),
        pid=_non_negative_int(raw.get("pid")),
    )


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


def _socket_type_name(socket_type: Any) -> str:
    name = getattr(socket_type, "name", None)
    text = str(name if name is not None else socket_type).upper()
    if "STREAM" in text or getattr(socket_type, "value", socket_type) == 1:
        return "tcp"
    if "DGRAM" in text or getattr(socket_type, "value", socket_type) == 2:
        return "udp"
    return "other"


def _is_loopback_address(address: str) -> bool:
    text = address.strip()
    if "%" in text:
        text = text.split("%", 1)[0]
    if not text:
        return False
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return False
    if parsed.is_loopback:
        return True
    mapped = getattr(parsed, "ipv4_mapped", None)
    return bool(mapped is not None and mapped.is_loopback)


class ServiceInspector:
    """Read-only Windows service and local configured-port inspector."""

    def __init__(self, config: LocalServicesConfig) -> None:
        self._config = config

    @property
    def config(self) -> LocalServicesConfig:
        return self._config

    # -------------------------------------------------------- Windows services
    def _list_services(
        self,
    ) -> tuple[list[ServiceSummary], Literal["ok", "partial", "unavailable"], bool]:
        try:
            iterator = psutil.win_service_iter()
        except (AttributeError, NotImplementedError, psutil.Error, OSError) as exc:
            _log_warning("services.enumeration_unavailable", exc)
            return [], "unavailable", False

        summaries: list[ServiceSummary] = []
        enumeration_failed = False
        truncated = False
        attempted = 0
        try:
            for service in iterator:
                if attempted >= MAX_SERVICES_ENUMERATED:
                    truncated = True
                    break
                attempted += 1
                raw = _service_dict(service)
                if raw is None:
                    enumeration_failed = True
                    continue
                summary = _summary_from_raw(raw)
                if summary is None:
                    enumeration_failed = True
                    continue
                summaries.append(summary)
        except (psutil.Error, OSError, PermissionError) as exc:
            enumeration_failed = True
            _log_warning("services.enumeration_partial", exc)

        if not summaries and enumeration_failed:
            return [], "unavailable", False
        if enumeration_failed or truncated:
            return summaries, "partial", truncated
        return summaries, "ok", truncated

    def get_running_services(
        self,
        *,
        name_contains: str | None = None,
        status: str | None = None,
        limit: int = DEFAULT_SERVICE_LIMIT,
        offset: int = 0,
    ) -> RunningServicesReport:
        name_filter = _validate_text_filter(name_contains, field_name="name_contains")
        status_filter = _validate_text_filter(
            status, field_name="status", max_length=MAX_STATUS_FILTER_LENGTH
        )
        if status_filter is not None and not _STATUS_FILTER_RE.fullmatch(status_filter):
            raise ApplicationServiceError(
                "status must contain only letters, digits, underscores or hyphens.",
                code="invalid_filter",
            )
        validated_limit = _validate_limit(limit, maximum=MAX_SERVICE_LIMIT)
        validated_offset = _validate_offset(offset)
        normalized_name = name_filter.casefold() if name_filter else None
        normalized_status = status_filter.casefold() if status_filter else None

        summaries, collection_status, truncated = self._list_services()

        def build(
            page: list[ServiceSummary],
            *,
            total_matches: int,
            has_more: bool,
            next_offset: int | None,
        ) -> RunningServicesReport:
            error_code: str | None = None
            error_message: str | None = None
            if collection_status == "unavailable":
                error_code = "service_inspection_unavailable"
                error_message = "Windows service inspection is unavailable on this system."
            elif collection_status == "partial":
                error_code = "service_inspection_partial"
                error_message = (
                    "Some Windows services were inaccessible or enumeration was "
                    "truncated; results may be incomplete."
                )
            return RunningServicesReport(
                collected_at=utc_now(),
                status=collection_status,
                error_code=error_code,
                error_message=error_message,
                filters=ServiceFilters(
                    name_contains=name_filter, status=status_filter
                ),
                total_services=len(summaries),
                total_matches=total_matches,
                offset=validated_offset,
                limit=validated_limit,
                returned_count=len(page),
                has_more=has_more,
                next_offset=next_offset,
                truncated=truncated,
                services=page,
            )

        if collection_status == "unavailable":
            return build([], total_matches=0, has_more=False, next_offset=None)

        matched = [
            item
            for item in summaries
            if (
                normalized_name is None
                or normalized_name in item.name.casefold()
                or (
                    item.display_name is not None
                    and normalized_name in item.display_name.casefold()
                )
            )
            and (
                normalized_status is None
                or (
                    item.status is not None
                    and item.status.casefold() == normalized_status
                )
            )
        ]
        matched.sort(key=lambda item: (item.name.casefold(), item.name))
        total_matches = len(matched)
        page = matched[validated_offset : validated_offset + validated_limit]
        has_more = validated_offset + len(page) < total_matches
        next_offset = validated_offset + len(page) if has_more else None
        return build(
            page,
            total_matches=total_matches,
            has_more=has_more,
            next_offset=next_offset,
        )

    def get_service_details(self, name: str) -> ServiceDetailsReport:
        requested = _validate_service_name(name)
        try:
            iterator = psutil.win_service_iter()
        except (AttributeError, NotImplementedError, psutil.Error, OSError) as exc:
            _log_warning("services.enumeration_unavailable", exc)
            return ServiceDetailsReport(
                collected_at=utc_now(),
                status="unavailable",
                found=False,
                error_code="service_inspection_unavailable",
                error_message="Windows service inspection is unavailable on this system.",
                name=requested,
            )

        target = requested.casefold()
        found_raw: dict[str, Any] | None = None
        any_error = False
        checked = 0
        try:
            for service in iterator:
                if checked >= MAX_SERVICES_ENUMERATED:
                    any_error = True
                    _log_warning("services.details_scan_limit_reached")
                    break
                checked += 1
                raw = _service_dict(service)
                if raw is None:
                    any_error = True
                    continue
                service_name = _clean_text(raw.get("name"), max_length=MAX_SERVICE_NAME_LENGTH)
                if service_name is None:
                    any_error = True
                    continue
                if service_name.casefold() == target:
                    found_raw = raw
                    break
        except (psutil.Error, OSError, PermissionError) as exc:
            any_error = True
            _log_warning("services.details_scan_partial", exc)

        if found_raw is None:
            if any_error:
                return ServiceDetailsReport(
                    collected_at=utc_now(),
                    status="unavailable",
                    found=False,
                    error_code="service_inspection_incomplete",
                    error_message=(
                        "Windows service inspection did not complete; the requested "
                        "service could not be confirmed."
                    ),
                    name=requested,
                )
            return ServiceDetailsReport(
                collected_at=utc_now(),
                status="not_found",
                found=False,
                error_code="service_not_found",
                error_message="No Windows service with that name was found.",
                name=requested,
            )

        service_name = _clean_text(found_raw.get("name"), max_length=MAX_SERVICE_NAME_LENGTH)
        assert service_name is not None
        executable_path, arguments_present = parse_executable_command(
            found_raw.get("binpath")
        )
        return self._service_details_ok(
            found_raw, service_name, executable_path, arguments_present
        )

    @staticmethod
    def _service_details_ok(
        raw: dict[str, Any],
        service_name: str,
        executable_path: str | None,
        arguments_present: bool,
    ) -> ServiceDetailsReport:
        return ServiceDetailsReport(
            collected_at=utc_now(),
            found=True,
            name=service_name,
            display_name=_clean_text(raw.get("display_name"), max_length=MAX_SERVICE_NAME_LENGTH),
            status=_clean_text(raw.get("status"), max_length=64),
            pid=_non_negative_int(raw.get("pid")),
            description=_clean_text(raw.get("description"), max_length=MAX_DESCRIPTION_LENGTH),
            account=_clean_text(raw.get("username"), max_length=MAX_ACCOUNT_LENGTH),
            executable_path=executable_path,
            arguments_present=arguments_present,
        )

    # --------------------------------------------------------- Local services
    def _empty_local_report(
        self,
        ports: list[int],
        *,
        status: Literal["access_denied", "unavailable"],
        error_code: str,
        error_message: str,
    ) -> LocalServicesReport:
        return LocalServicesReport(
            collected_at=utc_now(),
            status=status,
            error_code=error_code,
            error_message=error_message,
            configured_ports=ports,
            configured_port_count=len(ports),
            listening_count=0,
            services=[
                LocalServiceEndpoint(port=port, status="unknown") for port in ports
            ],
        )

    def get_local_services(self) -> LocalServicesReport:
        ports = sorted({int(port) for port in self._config.ports if 1 <= int(port) <= 65535})
        try:
            raw_connections = psutil.net_connections(kind="inet")
        except (psutil.AccessDenied, PermissionError) as exc:
            _log_warning("local_services.access_denied", exc)
            return self._empty_local_report(
                ports,
                status="access_denied",
                error_code="local_services_access_denied",
                error_message=(
                    "Access to the OS socket table was denied; local service state "
                    "is unknown."
                ),
            )
        except (AttributeError, psutil.Error, OSError, NotImplementedError) as exc:
            _log_warning("local_services.unavailable", exc)
            return self._empty_local_report(
                ports,
                status="unavailable",
                error_code="local_services_unavailable",
                error_message="Local service inspection is unavailable on this system.",
            )

        try:
            connection_list = list(raw_connections or [])
        except (psutil.Error, OSError, TypeError):
            connection_list = []

        configured = set(ports)
        listeners: dict[int, list[tuple[str, int | None]]] = {
            port: [] for port in ports
        }
        for raw in connection_list:
            try:
                local_address, local_port = _split_socket_address(
                    getattr(raw, "laddr", None)
                )
            except Exception:  # noqa: BLE001 - malformed socket entries are skipped
                continue
            if local_port is None or local_port not in configured:
                continue
            raw_status = _clean_text(getattr(raw, "status", None), max_length=64)
            status_upper = raw_status.upper() if raw_status else ""
            socket_type = _socket_type_name(getattr(raw, "type", None))
            listening = False
            if socket_type == "tcp":
                listening = status_upper == "LISTEN"
            elif socket_type == "udp":
                remote_address, remote_port = _split_socket_address(
                    getattr(raw, "raddr", None)
                )
                listening = status_upper == "LISTEN" or (
                    status_upper in {"", "NONE"}
                    and not remote_address
                    and remote_port in (None, 0)
                )
            if not listening:
                continue
            raw_pid = getattr(raw, "pid", None)
            pid = (
                raw_pid
                if isinstance(raw_pid, int)
                and not isinstance(raw_pid, bool)
                and raw_pid > 0
                else None
            )
            listeners[local_port].append((local_address, pid))

        endpoints: list[LocalServiceEndpoint] = []
        listening_count = 0
        for port in ports:
            entries = listeners.get(port, [])
            if not entries:
                endpoints.append(LocalServiceEndpoint(port=port, status="not_listening"))
                continue
            addresses = sorted({address for address, _pid in entries if address})
            pids = sorted({pid for _address, pid in entries if pid is not None})
            process_names: list[str] = []
            for pid in pids:
                try:
                    process_name = _clean_text(
                        psutil.Process(pid).name(), max_length=256
                    )
                except (psutil.Error, OSError, ValueError, TypeError):
                    process_name = None
                if process_name is not None and process_name not in process_names:
                    process_names.append(process_name)
            process_names.sort(key=str.casefold)
            loopback_only: bool | None
            if not addresses:
                loopback_only = None
            else:
                loopback_only = all(_is_loopback_address(address) for address in addresses)
            endpoints.append(
                LocalServiceEndpoint(
                    port=port,
                    status="listening",
                    bind_addresses=addresses,
                    pids=pids,
                    process_names=process_names,
                    loopback_only=loopback_only,
                )
            )
            listening_count += 1

        return LocalServicesReport(
            collected_at=utc_now(),
            status="ok",
            error_code=None,
            error_message=None,
            configured_ports=ports,
            configured_port_count=len(ports),
            listening_count=listening_count,
            services=endpoints,
        )
