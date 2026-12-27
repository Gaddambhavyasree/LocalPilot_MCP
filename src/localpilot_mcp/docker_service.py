"""Optional, read-only Docker inspection service for Phase 4.

Docker support is optional and never required for other tools:

* if ``[docker].enabled`` is false the service reports a structured
  ``disabled`` result without importing or contacting Docker;
* if the optional Docker Python SDK is not installed it reports a structured
  ``unavailable`` result;
* clients connect only to the fixed local daemon endpoint (named pipe on
  Windows, local Unix socket elsewhere) with a bounded timeout; ``DOCKER_HOST``
  and other environment overrides are never consulted;
* only a small whitelist of daemon and container metadata is extracted, so
  container environments, labels, commands, mounts and credentials are never
  read for output or logged;
* malformed SDK responses become structured errors, never raw exception text.
"""

from __future__ import annotations

import logging
import os
import re
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Literal

from .application_models import (
    DockerContainer,
    DockerContainerFilters,
    DockerContainersReport,
    DockerStatusReport,
)
from .config import DockerConfig
from .errors import ApplicationServiceError

try:  # optional dependency: Docker integration degrades gracefully without it
    import docker  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - exercised when the optional SDK is absent
    docker = None  # type: ignore[assignment]

__all__ = [
    "DEFAULT_CONTAINER_LIMIT",
    "DockerService",
    "MAX_CONTAINER_LIMIT",
    "MAX_OFFSET",
]

logger = logging.getLogger(__name__)

MAX_CONTAINER_LIMIT = 500
DEFAULT_CONTAINER_LIMIT = 100
MAX_OFFSET = 1_000_000
MAX_STATUS_FILTER_LENGTH = 32
MAX_DOCKER_TEXT_LENGTH = 128
MAX_CONTAINER_ID_LENGTH = 128
CONTAINER_ID_LENGTH = 12
MAX_CONTAINER_NAME_LENGTH = 256

_STATUS_FILTER_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}\Z")
_CONTAINER_ID_RE = re.compile(r"^[0-9a-fA-F]{12,128}\Z")
_LOCAL_WINDOWS_DOCKER_URL = "npipe:////./pipe/docker_engine"
_LOCAL_POSIX_DOCKER_URL = "unix:///var/run/docker.sock"


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _log_warning(event: str, exc: BaseException | None = None) -> None:
    """Log a sanitized warning: only the exception type name is recorded."""

    extra = {"error_type": type(exc).__name__} if exc is not None else None
    logger.warning(event, extra=extra)


def _clean_text(value: Any, *, max_length: int) -> str | None:
    if not isinstance(value, str):
        return None
    cleaned = "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in value
    ).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]


def _text_field(mapping: Mapping[str, Any], key: str) -> str | None:
    return _clean_text(mapping.get(key), max_length=MAX_DOCKER_TEXT_LENGTH)


def _int_field(mapping: Mapping[str, Any], key: str) -> int | None:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _local_docker_base_url() -> str:
    if os.name == "nt":
        return _LOCAL_WINDOWS_DOCKER_URL
    return _LOCAL_POSIX_DOCKER_URL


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


def _validate_status_filter(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ApplicationServiceError("status must be a string.", code="invalid_filter")
    if not value or len(value) > MAX_STATUS_FILTER_LENGTH:
        raise ApplicationServiceError(
            "status must be between 1 and "
            f"{MAX_STATUS_FILTER_LENGTH} characters.",
            code="invalid_filter",
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ApplicationServiceError(
            "status must not contain control characters.", code="invalid_filter"
        )
    stripped = value.strip()
    if not stripped or not _STATUS_FILTER_RE.fullmatch(stripped):
        raise ApplicationServiceError(
            "status must contain only letters, digits, underscores or hyphens.",
            code="invalid_filter",
        )
    return stripped


def _extract_version_info(
    version_raw: Mapping[str, Any], info_raw: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        "docker_version": _text_field(version_raw, "Version")
        or _text_field(info_raw, "ServerVersion"),
        "api_version": _text_field(version_raw, "ApiVersion"),
        "operating_system": _text_field(info_raw, "OperatingSystem"),
        "os_type": _text_field(info_raw, "OSType"),
        "architecture": _text_field(version_raw, "Arch")
        or _text_field(info_raw, "Architecture"),
        "cpu_count": _int_field(info_raw, "NCPU"),
        "memory_total_bytes": _int_field(info_raw, "MemTotal"),
        "containers_total": _int_field(info_raw, "Containers"),
        "containers_running": _int_field(info_raw, "ContainersRunning"),
        "containers_paused": _int_field(info_raw, "ContainersPaused"),
        "containers_stopped": _int_field(info_raw, "ContainersStopped"),
        "images_total": _int_field(info_raw, "Images"),
    }


def _extract_container(item: Any) -> DockerContainer | None:
    """Extract only ID, name and state from a Docker SDK container object."""

    if isinstance(item, Mapping):
        attrs = item.get("attrs")
    else:
        attrs = getattr(item, "attrs", None)
    if not isinstance(attrs, Mapping):
        return None
    raw_id = attrs.get("Id")
    if (
        not isinstance(raw_id, str)
        or len(raw_id) > MAX_CONTAINER_ID_LENGTH
        or not _CONTAINER_ID_RE.fullmatch(raw_id)
    ):
        return None
    raw_name = attrs.get("Name")
    if not isinstance(raw_name, str):
        return None
    name = _clean_text(raw_name.lstrip("/"), max_length=MAX_CONTAINER_NAME_LENGTH)
    if name is None:
        return None
    raw_state = attrs.get("State")
    if not isinstance(raw_state, str):
        raw_state = attrs.get("Status")
    state = _clean_text(raw_state, max_length=64)
    if state is None:
        return None
    return DockerContainer(id=raw_id[:CONTAINER_ID_LENGTH].lower(), name=name, status=state.lower())


class DockerService:
    """Read-only Docker status and container listing with optional dependency."""

    def __init__(self, config: DockerConfig) -> None:
        self._config = config

    @property
    def config(self) -> DockerConfig:
        return self._config

    @staticmethod
    def _close_client(client: Any) -> None:
        try:
            client.close()
        except Exception:  # noqa: BLE001 - best-effort cleanup
            pass

    def _open_client(self) -> tuple[Any | None, str | None, str | None]:
        """Return ``(client, error_code, error_message)`` for the local daemon."""

        if not self._config.enabled:
            return (
                None,
                "docker_disabled",
                "Docker integration is disabled in configuration.",
            )
        sdk = docker
        if sdk is None:
            return (
                None,
                "docker_sdk_unavailable",
                "The optional Docker Python SDK is not installed; Docker integration is unavailable.",
            )
        try:
            client = sdk.DockerClient(
                base_url=_local_docker_base_url(),
                timeout=float(self._config.timeout_seconds),
            )
        except Exception as exc:  # noqa: BLE001 - sanitized structured failure
            _log_warning("docker.client_unavailable", exc)
            return (
                None,
                "docker_unavailable",
                "The local Docker daemon is not available.",
            )
        try:
            pong = client.ping()
        except Exception as exc:  # noqa: BLE001 - sanitized structured failure
            _log_warning("docker.daemon_unavailable", exc)
            self._close_client(client)
            return (
                None,
                "docker_unavailable",
                "The local Docker daemon is not available.",
            )
        if not pong:
            self._close_client(client)
            return (
                None,
                "docker_unavailable",
                "The local Docker daemon did not respond to a ping.",
            )
        return client, None, None

    def get_docker_status(self) -> DockerStatusReport:
        client, error_code, error_message = self._open_client()
        if client is None:
            disabled = error_code == "docker_disabled"
            return DockerStatusReport(
                collected_at=utc_now(),
                status="disabled" if disabled else "unavailable",
                available=False,
                error_code=error_code,
                error_message=error_message,
            )
        try:
            try:
                version_raw = client.version()
                info_raw = client.info()
            except Exception as exc:  # noqa: BLE001 - sanitized structured failure
                _log_warning("docker.status_unavailable", exc)
                return DockerStatusReport(
                    collected_at=utc_now(),
                    status="unavailable",
                    available=True,
                    error_code="docker_status_unavailable",
                    error_message=(
                        "Docker status could not be retrieved from the local daemon."
                    ),
                )
            if not isinstance(version_raw, Mapping) or not isinstance(info_raw, Mapping):
                return DockerStatusReport(
                    collected_at=utc_now(),
                    status="unavailable",
                    available=True,
                    error_code="docker_malformed_response",
                    error_message="Docker returned an unexpected status response.",
                )
            return DockerStatusReport(
                collected_at=utc_now(),
                status="ok",
                available=True,
                error_code=None,
                error_message=None,
                **_extract_version_info(version_raw, info_raw),
            )
        finally:
            self._close_client(client)

    def list_docker_containers(
        self,
        *,
        include_all: bool = False,
        status: str | None = None,
        limit: int = DEFAULT_CONTAINER_LIMIT,
        offset: int = 0,
    ) -> DockerContainersReport:
        if not isinstance(include_all, bool):
            raise ApplicationServiceError(
                "include_all must be a boolean.", code="invalid_argument"
            )
        status_filter = _validate_status_filter(status)
        validated_limit = _validate_limit(limit, maximum=MAX_CONTAINER_LIMIT)
        validated_offset = _validate_offset(offset)
        filters = DockerContainerFilters(
            all=include_all,
            status=status_filter,
        )

        def empty_report(
            report_status: Literal["disabled", "unavailable"],
            *,
            available: bool,
            error_code: str,
            error_message: str,
        ) -> DockerContainersReport:
            return DockerContainersReport(
                collected_at=utc_now(),
                status=report_status,
                available=available,
                error_code=error_code,
                error_message=error_message,
                filters=filters,
                total_containers=0,
                total_matches=0,
                offset=validated_offset,
                limit=validated_limit,
                returned_count=0,
                has_more=False,
                next_offset=None,
                containers=[],
            )

        client, error_code, error_message = self._open_client()
        if client is None:
            if error_code == "docker_disabled":
                return empty_report(
                    "disabled",
                    available=False,
                    error_code=error_code,
                    error_message=error_message or "Docker integration is disabled.",
                )
            return empty_report(
                "unavailable",
                available=False,
                error_code=error_code or "docker_unavailable",
                error_message=error_message or "The local Docker daemon is not available.",
            )

        try:
            try:
                raw_containers = client.containers.list(all=include_all)
            except Exception as exc:  # noqa: BLE001 - sanitized structured failure
                _log_warning("docker.containers_unavailable", exc)
                return empty_report(
                    "unavailable",
                    available=True,
                    error_code="docker_containers_unavailable",
                    error_message=(
                        "Docker containers could not be listed from the local daemon."
                    ),
                )
            if raw_containers is None or isinstance(
                raw_containers, (str, bytes, Mapping)
            ):
                return empty_report(
                    "unavailable",
                    available=True,
                    error_code="docker_malformed_response",
                    error_message="Docker returned an unexpected container response.",
                )
            try:
                container_items = list(raw_containers)
            except (TypeError, ValueError, RuntimeError):
                return empty_report(
                    "unavailable",
                    available=True,
                    error_code="docker_malformed_response",
                    error_message="Docker returned an unexpected container response.",
                )

            extracted: list[DockerContainer] = []
            malformed = 0
            for item in container_items:
                container = _extract_container(item)
                if container is None:
                    malformed += 1
                    continue
                extracted.append(container)

            if malformed and not extracted:
                return empty_report(
                    "unavailable",
                    available=True,
                    error_code="docker_malformed_response",
                    error_message="Docker returned malformed container data.",
                )

            normalized_status = status_filter.casefold() if status_filter else None
            matched = [
                container
                for container in extracted
                if normalized_status is None
                or container.status.casefold() == normalized_status
            ]
            matched.sort(key=lambda item: (item.name.casefold(), item.id))
            total_matches = len(matched)
            page = matched[validated_offset : validated_offset + validated_limit]
            has_more = validated_offset + len(page) < total_matches
            next_offset = validated_offset + len(page) if has_more else None
            if malformed:
                report_status: Literal["ok", "partial"] = "partial"
                response_code = "docker_partial_response"
                response_message = (
                    "Some Docker containers returned malformed data and were omitted."
                )
            else:
                report_status = "ok"
                response_code = None
                response_message = None
            return DockerContainersReport(
                collected_at=utc_now(),
                status=report_status,
                available=True,
                error_code=response_code,
                error_message=response_message,
                filters=filters,
                total_containers=len(extracted),
                total_matches=total_matches,
                offset=validated_offset,
                limit=validated_limit,
                returned_count=len(page),
                has_more=has_more,
                next_offset=next_offset,
                containers=page,
            )
        finally:
            self._close_client(client)
