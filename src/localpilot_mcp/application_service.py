"""Read-only application inventory and allowlisted-launch service for Phase 4.

The service is deliberately conservative:

* installed applications come only from whitelisted Windows uninstall registry
  values, App Paths entries and explicitly approved configuration entries; raw
  uninstall strings, product keys, icons and other registry values are never
  returned or logged;
* launching is denied unless an application resolves to an absolute local
  ``.exe`` path that was explicitly approved in configuration, passes path and
  blocked-name validation again at launch time, and exists as a file;
* launching never uses a shell, never accepts arguments and never reads
  environment variables for the child process;
* process status inspection reads only PID, process name and executable path;
  command lines and environments are never requested;
* startup inspection parses registry commands only to extract a validated
  executable path and an ``arguments_present`` flag; raw commands and
  arguments are never returned or logged.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any, Literal

import psutil

from .application_models import (
    ApplicationCandidate,
    ApplicationDetailsReport,
    ApplicationLaunchReport,
    ApplicationListFilters,
    ApplicationLookup,
    ApplicationStatusReport,
    ApplicationSummary,
    InstalledApplicationsListReport,
    StartupApplication,
    StartupApplicationsReport,
)
from .config import (
    BLOCKED_EXECUTABLE_NAMES,
    MAX_EXECUTABLE_PATH_LENGTH,
    ApplicationsConfig,
)
from .errors import ApplicationServiceError

try:  # pragma: no cover - exercised through mocks on non-Windows hosts
    import winreg
except ImportError:  # pragma: no cover - non-Windows hosts
    winreg = None  # type: ignore[assignment]

__all__ = [
    "ApplicationService",
    "DEFAULT_APPLICATION_LIMIT",
    "MAX_APPLICATION_LIMIT",
    "MAX_CANDIDATES",
    "MAX_FILTER_LENGTH",
    "MAX_NAME_LOOKUP_LENGTH",
    "MAX_OFFSET",
    "MAX_STARTUP_ENTRIES",
    "parse_executable_command",
    "validate_executable_path",
]

logger = logging.getLogger(__name__)

MAX_APPLICATION_LIMIT = 200
DEFAULT_APPLICATION_LIMIT = 50
MAX_OFFSET = 1_000_000
MAX_FILTER_LENGTH = 128
MAX_NAME_LOOKUP_LENGTH = 256
MAX_CANDIDATES = 10
MAX_INSTALLED_APPLICATIONS = 1_000
MAX_REGISTRY_SUBKEYS_PER_ROOT = 4_000
MAX_STARTUP_ENTRIES = 500
MAX_STARTUP_REGISTRY_VALUES = 1_000
MAX_STARTUP_COMMAND_LENGTH = 4_096
MAX_DISPLAY_ICON_LENGTH = 1_024

_WINDOWS_ABSOLUTE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_INVALID_PATH_CHARS = frozenset('<>"|?*%')
_COMMAND_EXE_RE = re.compile(r"(?i)^(.+?\.exe)(?=\s|$)")

_UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
_APP_PATHS_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths"
_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_ONCE_KEY = r"Software\Microsoft\Windows\CurrentVersion\RunOnce"
_UNINSTALL_VALUES = (
    "DisplayName",
    "DisplayVersion",
    "Publisher",
    "InstallDate",
    "EstimatedSize",
    "SystemComponent",
    "ParentKeyName",
    "InstallLocation",
    "DisplayIcon",
)
_SKIPPED_STARTUP_NAMES = frozenset({"desktop.ini"})


def utc_now() -> datetime:
    """Return the current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _log_warning(event: str, exc: BaseException | None = None) -> None:
    """Log a sanitized warning: only the exception type name is recorded."""

    extra = {"error_type": type(exc).__name__} if exc is not None else None
    logger.warning(event, extra=extra)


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


def _has_control_characters(value: str) -> bool:
    return any(ord(char) < 32 or ord(char) == 127 for char in value)


def _path_key(value: Path | str) -> str:
    return os.path.normcase(os.path.normpath(str(value)))


def validate_executable_path(
    raw: Any,
    *,
    field_name: str = "executable_path",
    allow_blocked: bool = False,
) -> Path:
    """Validate and resolve an absolute local Windows ``.exe`` path.

    Raises ``ApplicationServiceError`` with the stable code ``invalid_path`` or
    ``blocked_executable``. Existence is checked separately, only for launch.
    """

    if not isinstance(raw, str):
        raise ApplicationServiceError(
            f"{field_name} must be a string.", code="invalid_path"
        )
    value = raw.strip()
    if not value:
        raise ApplicationServiceError(
            f"{field_name} must not be empty.", code="invalid_path"
        )
    if len(value) > MAX_EXECUTABLE_PATH_LENGTH:
        raise ApplicationServiceError(
            f"{field_name} must be at most {MAX_EXECUTABLE_PATH_LENGTH} characters.",
            code="invalid_path",
        )
    if _has_control_characters(value):
        raise ApplicationServiceError(
            f"{field_name} must not contain control characters.", code="invalid_path"
        )
    if value.startswith(("\\\\", "//")):
        raise ApplicationServiceError(
            f"{field_name} must be a local path, not a UNC or device path.",
            code="invalid_path",
        )
    if not _WINDOWS_ABSOLUTE_PATH_RE.match(value):
        raise ApplicationServiceError(
            f"{field_name} must be an absolute local Windows path.",
            code="invalid_path",
        )
    if ":" in value[2:]:
        raise ApplicationServiceError(
            f"{field_name} must not contain alternate data streams.",
            code="invalid_path",
        )
    if any(char in _INVALID_PATH_CHARS for char in value):
        raise ApplicationServiceError(
            f"{field_name} contains unsupported path characters.",
            code="invalid_path",
        )
    components = [part for part in re.split(r"[\\/]+", value[3:]) if part]
    if not components or any(part == ".." for part in components):
        raise ApplicationServiceError(
            f"{field_name} must not contain parent-directory traversal.",
            code="invalid_path",
        )
    windows_path = PureWindowsPath(value)
    if windows_path.suffix.lower() != ".exe":
        raise ApplicationServiceError(
            f"{field_name} must name a Windows .exe executable; scripts, shortcuts "
            "and other file types are not allowed.",
            code="invalid_path",
        )
    if not allow_blocked and windows_path.name.lower() in BLOCKED_EXECUTABLE_NAMES:
        raise ApplicationServiceError(
            f"{field_name} names a blocked command interpreter, script host or "
            "loader that LocalPilot never launches.",
            code="blocked_executable",
        )
    try:
        resolved = Path(value).resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ApplicationServiceError(
            f"{field_name} could not be resolved.", code="invalid_path"
        ) from exc
    if resolved.parent == resolved:
        raise ApplicationServiceError(
            f"{field_name} must not be a filesystem or drive root.",
            code="invalid_path",
        )
    return resolved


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


def _sanitize_install_location(value: Any) -> str | None:
    """Return a validated local install directory, without creating it."""

    raw = _clean_text(value, max_length=MAX_EXECUTABLE_PATH_LENGTH)
    if raw is None:
        return None
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        raw = raw[1:-1].strip()
    if not raw or len(raw) > MAX_EXECUTABLE_PATH_LENGTH:
        return None
    if _has_control_characters(raw) or raw.startswith(("\\\\", "//")):
        return None
    if not _WINDOWS_ABSOLUTE_PATH_RE.match(raw):
        return None
    if ":" in raw[2:]:
        return None
    if any(char in _INVALID_PATH_CHARS for char in raw):
        return None
    components = [part for part in re.split(r"[\\/]+", raw[3:]) if part]
    if not components or any(part == ".." for part in components):
        return None
    try:
        resolved = Path(raw).resolve(strict=False)
    except (OSError, RuntimeError):
        return None
    return str(resolved)


def _extract_display_icon_executable(value: Any) -> str | None:
    """Extract a clean ``.exe`` path from a DisplayIcon value, if present."""

    raw = _clean_text(value, max_length=MAX_DISPLAY_ICON_LENGTH)
    if raw is None:
        return None
    candidate = raw
    if candidate.startswith('"'):
        end = candidate.find('"', 1)
        if end == -1:
            return None
        candidate = candidate[1:end]
    elif "," in candidate:
        candidate = candidate.rsplit(",", 1)[0]
    candidate = candidate.strip()
    if not candidate:
        return None
    try:
        resolved = validate_executable_path(candidate, allow_blocked=True)
    except ApplicationServiceError:
        return None
    return str(resolved)


def parse_executable_command(command: Any) -> tuple[str | None, bool]:
    """Return ``(validated_executable_path_or_none, arguments_present)``.

    The raw command is never returned or logged. Only a validated absolute local
    ``.exe`` path and a boolean indicating withheld trailing arguments survive.
    """

    if not isinstance(command, str):
        return None, False
    text = command.strip()
    if not text:
        return None, False
    if len(text) > MAX_STARTUP_COMMAND_LENGTH or _has_control_characters(text):
        return None, True
    if text.startswith('"'):
        end = text.find('"', 1)
        if end == -1:
            return None, False
        token = text[1:end]
        remainder = text[end + 1 :].strip()
        args_present = bool(remainder)
    else:
        match = _COMMAND_EXE_RE.match(text)
        if match is not None:
            token = match.group(1).strip()
            remainder = text[match.end() :].strip()
            args_present = bool(remainder)
        else:
            parts = text.split(None, 1)
            token = parts[0] if parts else ""
            args_present = len(parts) > 1
    try:
        resolved = validate_executable_path(token, allow_blocked=True)
    except ApplicationServiceError:
        return None, args_present or bool(re.search(r"\s", text))
    return str(resolved), args_present


@dataclass(slots=True)
class _Inventory:
    entries: list[ApplicationSummary] = field(default_factory=list)
    status: Literal["ok", "partial", "unavailable"] = "ok"
    truncated: bool = False


@dataclass(slots=True)
class _LookupResult:
    status: Literal["ok", "not_found", "ambiguous", "invalid_path", "unavailable"]
    query: ApplicationLookup
    matched: ApplicationSummary | None = None
    candidates: list[ApplicationCandidate] = field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None


class ApplicationService:
    """Application inventory, lookup, status and approved-only launch provider."""

    def __init__(self, config: ApplicationsConfig) -> None:
        self._config = config
        self._approved: tuple[Path, ...] = tuple(config.approved_applications)
        self._approved_keys: frozenset[str] = frozenset(
            _path_key(path) for path in self._approved
        )

    @property
    def config(self) -> ApplicationsConfig:
        return self._config

    # ----------------------------------------------------------- Allowlist
    def _is_approved(self, executable: Path | str | None) -> bool:
        if executable is None:
            return False
        try:
            resolved = validate_executable_path(str(executable))
        except ApplicationServiceError:
            return False
        return _path_key(resolved) in self._approved_keys

    # ----------------------------------------------------------- Registry
    @staticmethod
    def _close_registry_key(key: Any) -> None:
        if winreg is None:
            return
        try:
            winreg.CloseKey(key)
        except Exception:
            pass

    @staticmethod
    def _query_registry_value(key: Any, value_name: str) -> Any:
        if winreg is None:
            return None
        try:
            value, _value_type = winreg.QueryValueEx(key, value_name)
        except (OSError, ValueError):
            return None
        return value

    def _read_uninstall_key(self, key: Any) -> ApplicationSummary | None:
        values = {
            name: self._query_registry_value(key, name) for name in _UNINSTALL_VALUES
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
        install_location = _sanitize_install_location(values.get("InstallLocation"))
        executable_path = _extract_display_icon_executable(values.get("DisplayIcon"))
        return ApplicationSummary(
            name=display_name,
            version=version,
            publisher=publisher,
            installed_date=installed_date,
            estimated_size_bytes=size_bytes,
            install_location=install_location,
            executable_path=executable_path,
            approved_for_launch=self._is_approved(executable_path),
            source="uninstall_registry",
        )

    def _collect_uninstall_entries(
        self, *, errors: list[bool], stats: dict[str, int]
    ) -> list[ApplicationSummary]:
        assert winreg is not None
        key_read = getattr(winreg, "KEY_READ", 0x20019)
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
        specs = (
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL_KEY, wow64),
            (winreg.HKEY_LOCAL_MACHINE, _UNINSTALL_KEY, wow32),
            (winreg.HKEY_CURRENT_USER, _UNINSTALL_KEY, 0),
        )
        unique: dict[tuple[str, str, str], ApplicationSummary] = {}
        for root, path, view_flag in specs:
            try:
                root_key = winreg.OpenKey(root, path, 0, key_read | view_flag)
            except FileNotFoundError:
                continue
            except (OSError, PermissionError) as exc:
                errors[0] = True
                _log_warning("application.uninstall_registry_root_skipped", exc)
                continue
            stats["roots_opened"] += 1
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
                        errors[0] = True
                        _log_warning("application.uninstall_registry_key_skipped", exc)
                        continue
                    try:
                        application = self._read_uninstall_key(subkey)
                    finally:
                        self._close_registry_key(subkey)
                    if application is not None:
                        identity = (
                            application.name.casefold(),
                            (application.version or "").casefold(),
                            (application.publisher or "").casefold(),
                        )
                        unique.setdefault(identity, application)
                if index >= MAX_REGISTRY_SUBKEYS_PER_ROOT:
                    errors[0] = True
                    _log_warning("application.uninstall_scan_limit_reached")
            finally:
                self._close_registry_key(root_key)
        return list(unique.values())

    def _collect_app_path_entries(
        self, *, errors: list[bool], stats: dict[str, int]
    ) -> list[ApplicationSummary]:
        assert winreg is not None
        key_read = getattr(winreg, "KEY_READ", 0x20019)
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
        specs = (
            (winreg.HKEY_LOCAL_MACHINE, _APP_PATHS_KEY, wow64),
            (winreg.HKEY_LOCAL_MACHINE, _APP_PATHS_KEY, wow32),
            (winreg.HKEY_CURRENT_USER, _APP_PATHS_KEY, 0),
        )
        entries: list[ApplicationSummary] = []
        seen_paths: set[str] = set()
        for root, path, view_flag in specs:
            try:
                root_key = winreg.OpenKey(root, path, 0, key_read | view_flag)
            except FileNotFoundError:
                continue
            except (OSError, PermissionError) as exc:
                errors[0] = True
                _log_warning("application.app_paths_registry_root_skipped", exc)
                continue
            stats["roots_opened"] += 1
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
                        errors[0] = True
                        _log_warning("application.app_paths_registry_key_skipped", exc)
                        continue
                    try:
                        raw_executable = self._query_registry_value(subkey, "")
                    finally:
                        self._close_registry_key(subkey)
                    if not isinstance(raw_executable, str):
                        continue
                    try:
                        resolved = validate_executable_path(
                            raw_executable.strip(), allow_blocked=True
                        )
                    except ApplicationServiceError:
                        continue
                    key = _path_key(resolved)
                    if key in seen_paths:
                        continue
                    seen_paths.add(key)
                    name = _clean_text(resolved.stem, max_length=256)
                    if name is None:
                        name = _clean_text(PureWindowsPath(subkey_name).stem, max_length=256)
                    if name is None:
                        continue
                    entries.append(
                        ApplicationSummary(
                            name=name,
                            executable_path=str(resolved),
                            approved_for_launch=self._is_approved(resolved),
                            source="app_paths",
                        )
                    )
                if index >= MAX_REGISTRY_SUBKEYS_PER_ROOT:
                    errors[0] = True
                    _log_warning("application.app_paths_scan_limit_reached")
            finally:
                self._close_registry_key(root_key)
        return entries

    def _collect_inventory(self) -> _Inventory:
        errors = [False]
        entries: list[ApplicationSummary] = []
        stats = {"roots_opened": 0}

        if os.name == "nt" and winreg is not None:
            entries.extend(
                self._collect_uninstall_entries(errors=errors, stats=stats)
            )
            app_paths = self._collect_app_path_entries(errors=errors, stats=stats)

            # Merge App Paths metadata into same-named uninstall entries that
            # lack an executable path, and skip duplicates by executable path.
            without_path: dict[str, int] = {}
            names_with_path: set[str] = set()
            for index, entry in enumerate(entries):
                name_cf = entry.name.casefold()
                if entry.executable_path is None:
                    without_path.setdefault(name_cf, index)
                else:
                    names_with_path.add(name_cf)
            existing_paths = {
                _path_key(entry.executable_path)
                for entry in entries
                if entry.executable_path is not None
            }
            for app_path in app_paths:
                assert app_path.executable_path is not None
                key = _path_key(app_path.executable_path)
                if key in existing_paths:
                    continue
                name_cf = app_path.name.casefold()
                if name_cf in without_path and name_cf not in names_with_path:
                    index = without_path[name_cf]
                    target = entries[index]
                    entries[index] = target.model_copy(
                        update={
                            "executable_path": app_path.executable_path,
                            "approved_for_launch": app_path.approved_for_launch,
                        }
                    )
                    existing_paths.add(key)
                    names_with_path.add(name_cf)
                    continue
                existing_paths.add(key)
                names_with_path.add(name_cf)
                entries.append(app_path)
        elif self._approved:
            errors[0] = True

        for approved_path in self._approved:
            try:
                resolved = validate_executable_path(str(approved_path))
            except ApplicationServiceError:
                continue
            key = _path_key(resolved)
            if any(
                entry.executable_path is not None
                and _path_key(entry.executable_path) == key
                for entry in entries
            ):
                continue
            entries.append(
                ApplicationSummary(
                    name=resolved.stem or resolved.name,
                    executable_path=str(resolved),
                    approved_for_launch=True,
                    source="approved_config",
                )
            )

        sources = stats["roots_opened"] + (1 if self._approved else 0)
        entries.sort(
            key=lambda item: (
                item.name.casefold(),
                (item.executable_path or "").casefold(),
                item.source,
            )
        )
        truncated = len(entries) > MAX_INSTALLED_APPLICATIONS
        entries = entries[:MAX_INSTALLED_APPLICATIONS]

        if sources == 0 and not entries:
            status: Literal["ok", "partial", "unavailable"] = "unavailable"
        elif errors[0]:
            status = "partial"
        else:
            status = "ok"
        return _Inventory(entries=entries, status=status, truncated=truncated)

    # ------------------------------------------------------------- Listing
    def list_installed_applications(
        self,
        *,
        name_contains: str | None = None,
        limit: int = DEFAULT_APPLICATION_LIMIT,
        offset: int = 0,
    ) -> InstalledApplicationsListReport:
        name_filter = _validate_text_filter(name_contains, field_name="name_contains")
        validated_limit = _validate_limit(limit, maximum=MAX_APPLICATION_LIMIT)
        validated_offset = _validate_offset(offset)
        normalized = name_filter.casefold() if name_filter else None

        inventory = self._collect_inventory()
        matched = [
            entry
            for entry in inventory.entries
            if normalized is None or normalized in entry.name.casefold()
        ]
        total_matches = len(matched)
        page = matched[validated_offset : validated_offset + validated_limit]
        returned = len(page)
        has_more = validated_offset + returned < total_matches
        next_offset = validated_offset + returned if has_more else None

        error_code: str | None = None
        error_message: str | None = None
        if inventory.status == "unavailable":
            error_code = "application_inventory_unavailable"
            error_message = "Installed-application inventory is unavailable on this system."
        elif inventory.status == "partial":
            error_code = "application_inventory_partial"
            error_message = (
                "Some application registry sources could not be inspected; "
                "results may be incomplete."
            )
        return InstalledApplicationsListReport(
            collected_at=utc_now(),
            status=inventory.status,
            error_code=error_code,
            error_message=error_message,
            filters=ApplicationListFilters(name_contains=name_filter),
            total_applications=len(inventory.entries),
            total_matches=total_matches,
            offset=validated_offset,
            limit=validated_limit,
            returned_count=returned,
            has_more=has_more,
            next_offset=next_offset,
            inventory_truncated=inventory.truncated,
            applications=page,
        )

    # -------------------------------------------------------------- Lookup
    @staticmethod
    def _name_matches(entry: ApplicationSummary, query: str) -> bool:
        if entry.name.casefold() == query:
            return True
        if entry.executable_path:
            windows_path = PureWindowsPath(entry.executable_path)
            if query in {windows_path.name.casefold(), windows_path.stem.casefold()}:
                return True
        return False

    def _candidates(
        self, entries: list[ApplicationSummary]
    ) -> list[ApplicationCandidate]:
        seen: set[tuple[str, str]] = set()
        candidates: list[ApplicationCandidate] = []
        for entry in sorted(
            entries,
            key=lambda item: (
                item.name.casefold(),
                (item.executable_path or "").casefold(),
            ),
        ):
            key = (entry.name.casefold(), (entry.executable_path or "").casefold())
            if key in seen:
                continue
            seen.add(key)
            candidates.append(
                ApplicationCandidate(
                    name=entry.name,
                    executable_path=entry.executable_path,
                    approved_for_launch=entry.approved_for_launch,
                )
            )
            if len(candidates) >= MAX_CANDIDATES:
                break
        return candidates

    def _resolve_application(
        self, name: str | None, executable_path: str | None
    ) -> _LookupResult:
        if name is None and executable_path is None:
            raise ApplicationServiceError(
                "Provide either name or executable_path.", code="invalid_lookup"
            )

        query_name: str | None = None
        if name is not None:
            if not isinstance(name, str):
                raise ApplicationServiceError(
                    "name must be a string.", code="invalid_name"
                )
            if not name or len(name) > MAX_NAME_LOOKUP_LENGTH:
                raise ApplicationServiceError(
                    f"name must be between 1 and {MAX_NAME_LOOKUP_LENGTH} characters.",
                    code="invalid_name",
                )
            if _has_control_characters(name):
                raise ApplicationServiceError(
                    "name must not contain control characters.", code="invalid_name"
                )
            query_name = name.strip()
            if not query_name:
                raise ApplicationServiceError(
                    "name must not be empty.", code="invalid_name"
                )

        query_path_text: str | None = None
        if executable_path is not None:
            if isinstance(executable_path, str):
                candidate = executable_path.strip()
                if candidate and not _has_control_characters(candidate):
                    query_path_text = candidate[:MAX_EXECUTABLE_PATH_LENGTH]

        query = ApplicationLookup(name=query_name, executable_path=query_path_text)
        resolved_path: Path | None = None
        if executable_path is not None:
            try:
                resolved_path = validate_executable_path(
                    executable_path, field_name="executable_path"
                )
            except ApplicationServiceError as exc:
                return _LookupResult(
                    status="invalid_path",
                    query=query,
                    error_code=exc.code,
                    error_message=str(exc),
                )

        inventory = self._collect_inventory()
        name_cf = query_name.casefold() if query_name else None
        path_key = _path_key(resolved_path) if resolved_path is not None else None
        matched: list[ApplicationSummary] = []
        for entry in inventory.entries:
            if name_cf is not None and not self._name_matches(entry, name_cf):
                continue
            if path_key is not None:
                if entry.executable_path is None or _path_key(entry.executable_path) != path_key:
                    continue
            matched.append(entry)

        if not matched:
            if inventory.status == "unavailable":
                return _LookupResult(
                    status="unavailable",
                    query=query,
                    error_code="application_inventory_unavailable",
                    error_message="Installed-application inventory is unavailable on this system.",
                )
            return _LookupResult(
                status="not_found",
                query=query,
                error_code="application_not_found",
                error_message="No installed or approved application matched the lookup.",
            )
        if len(matched) > 1:
            return _LookupResult(
                status="ambiguous",
                query=query,
                candidates=self._candidates(matched),
                error_code="ambiguous_application",
                error_message=(
                    "Multiple applications matched the lookup; specify the executable path."
                ),
            )
        return _LookupResult(status="ok", query=query, matched=matched[0])

    def get_application_details(
        self, *, name: str | None = None, executable_path: str | None = None
    ) -> ApplicationDetailsReport:
        result = self._resolve_application(name, executable_path)
        base: dict[str, Any] = {
            "collected_at": utc_now(),
            "status": result.status,
            "found": result.status == "ok",
            "error_code": result.error_code,
            "error_message": result.error_message,
            "query": result.query,
            "approved_for_launch": False,
            "candidates": result.candidates,
        }
        if result.matched is None:
            return ApplicationDetailsReport(**base)
        entry = result.matched
        executable_exists: bool | None = None
        if entry.executable_path is not None:
            try:
                executable_exists = Path(entry.executable_path).is_file()
            except OSError:
                executable_exists = None
        base.update(
            {
                "name": entry.name,
                "version": entry.version,
                "publisher": entry.publisher,
                "installed_date": entry.installed_date,
                "estimated_size_bytes": entry.estimated_size_bytes,
                "install_location": entry.install_location,
                "executable_path": entry.executable_path,
                "executable_exists": executable_exists,
                "approved_for_launch": entry.approved_for_launch,
                "source": entry.source,
            }
        )
        return ApplicationDetailsReport(**base)

    # -------------------------------------------------------------- Launch
    def _spawn_approved_executable(self, executable: Path) -> int:
        """Start one validated executable with no arguments and no shell."""

        with open(os.devnull, "rb") as devnull_in, open(os.devnull, "ab") as devnull_out:
            process = psutil.Popen(
                [str(executable)],
                stdin=devnull_in,
                stdout=devnull_out,
                stderr=devnull_out,
                close_fds=True,
            )
        pid = getattr(process, "pid", None)
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("launched process did not report a valid PID")
        return pid

    def launch_application(
        self, *, name: str | None = None, executable_path: str | None = None
    ) -> ApplicationLaunchReport:
        result = self._resolve_application(name, executable_path)
        base: dict[str, Any] = {
            "collected_at": utc_now(),
            "status": result.status,
            "launched": False,
            "error_code": result.error_code,
            "error_message": result.error_message,
            "name": None,
            "executable_path": None,
            "approved": False,
            "pid": None,
            "candidates": result.candidates,
        }
        if result.status != "ok":
            return ApplicationLaunchReport(**base)
        entry = result.matched
        assert entry is not None
        base["name"] = entry.name
        if entry.executable_path is None:
            base.update(
                {
                    "status": "denied",
                    "error_code": "executable_unknown",
                    "error_message": (
                        "No executable path is known for this application, so it "
                        "cannot be launched."
                    ),
                }
            )
            return ApplicationLaunchReport(**base)
        try:
            resolved = validate_executable_path(entry.executable_path)
        except ApplicationServiceError as exc:
            base.update(
                {
                    "status": "denied",
                    "executable_path": entry.executable_path,
                    "error_code": exc.code,
                    "error_message": str(exc),
                }
            )
            return ApplicationLaunchReport(**base)

        base["executable_path"] = str(resolved)
        if _path_key(resolved) not in self._approved_keys:
            base.update(
                {
                    "status": "denied",
                    "error_code": "launch_not_approved",
                    "error_message": (
                        "Application is not in the configured launch allowlist."
                    ),
                }
            )
            return ApplicationLaunchReport(**base)

        base["approved"] = True
        try:
            is_file = resolved.is_file()
        except OSError:
            is_file = False
        if not is_file:
            base.update(
                {
                    "status": "denied",
                    "error_code": "executable_unavailable",
                    "error_message": (
                        "The approved executable was not found as a local file."
                    ),
                }
            )
            return ApplicationLaunchReport(**base)

        try:
            pid = self._spawn_approved_executable(resolved)
        except Exception as exc:  # noqa: BLE001 - sanitized structured failure
            _log_warning("application.launch_failed", exc)
            base.update(
                {
                    "status": "launch_failed",
                    "error_code": "launch_failed",
                    "error_message": "The approved application could not be started.",
                }
            )
            return ApplicationLaunchReport(**base)

        base.update({"status": "launched", "launched": True, "pid": pid})
        return ApplicationLaunchReport(**base)

    # -------------------------------------------------------------- Status
    def get_application_status(
        self, *, name: str | None = None, executable_path: str | None = None
    ) -> ApplicationStatusReport:
        result = self._resolve_application(name, executable_path)
        base: dict[str, Any] = {
            "collected_at": utc_now(),
            "status": result.status,
            "running": False,
            "error_code": result.error_code,
            "error_message": result.error_message,
            "query": result.query,
            "name": None,
            "executable_path": None,
            "approved_for_launch": False,
            "pids": [],
            "process_count": 0,
            "scan_status": "unavailable",
            "candidates": result.candidates,
        }
        if result.status != "ok":
            return ApplicationStatusReport(**base)
        entry = result.matched
        assert entry is not None
        base.update(
            {
                "name": entry.name,
                "executable_path": entry.executable_path,
                "approved_for_launch": entry.approved_for_launch,
            }
        )
        if entry.executable_path is None:
            base["scan_status"] = "ok"
            base["status"] = "not_running"
            base["error_code"] = None
            base["error_message"] = None
            return ApplicationStatusReport(**base)

        target_key = _path_key(entry.executable_path)
        target_name = PureWindowsPath(entry.executable_path).name.casefold()
        pids: list[int] = []
        scanned = 0
        scan_failed = False
        try:
            iterator = psutil.process_iter(attrs=["pid", "name", "exe"])
            for process in iterator:
                info = getattr(process, "info", None)
                if not isinstance(info, dict):
                    continue
                raw_pid = info.get("pid")
                if (
                    isinstance(raw_pid, bool)
                    or not isinstance(raw_pid, int)
                    or raw_pid <= 0
                ):
                    continue
                scanned += 1
                raw_exe = info.get("exe")
                proc_exe = (
                    raw_exe
                    if isinstance(raw_exe, str) and raw_exe.strip()
                    else None
                )
                matched = False
                if proc_exe is not None:
                    try:
                        matched = _path_key(proc_exe) == target_key
                    except (OSError, ValueError):
                        matched = False
                else:
                    raw_name = info.get("name")
                    if isinstance(raw_name, str):
                        matched = raw_name.strip().casefold() == target_name
                if matched:
                    pids.append(raw_pid)
        except (psutil.Error, OSError) as exc:
            scan_failed = True
            _log_warning("application.status_scan_partial", exc)

        if scan_failed and scanned == 0:
            base.update(
                {
                    "status": "unavailable",
                    "scan_status": "unavailable",
                    "error_code": "process_scan_unavailable",
                    "error_message": (
                        "Running-process status could not be inspected on this system."
                    ),
                }
            )
            return ApplicationStatusReport(**base)

        base["scan_status"] = "partial" if scan_failed else "ok"
        base["error_code"] = None
        base["error_message"] = None
        unique_pids = sorted(set(pids))
        base["pids"] = unique_pids
        base["process_count"] = len(unique_pids)
        base["running"] = bool(unique_pids)
        base["status"] = "running" if unique_pids else "not_running"
        return ApplicationStatusReport(**base)

    # ------------------------------------------------------------- Startup
    @staticmethod
    def _startup_folder_specs() -> tuple[tuple[Path, Literal["machine", "user"]], ...]:
        specs: list[tuple[Path, Literal["machine", "user"]]] = []
        program_data = os.environ.get("PROGRAMDATA")
        if program_data:
            specs.append(
                (
                    Path(program_data)
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup",
                    "machine",
                )
            )
        app_data = os.environ.get("APPDATA")
        if app_data:
            specs.append(
                (
                    Path(app_data)
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / "Startup",
                    "user",
                )
            )
        return tuple(specs)

    def list_startup_applications(self) -> StartupApplicationsReport:
        if os.name != "nt" or winreg is None:
            return StartupApplicationsReport(
                collected_at=utc_now(),
                status="unavailable",
                error_code="startup_inspection_unavailable",
                error_message="Windows startup inspection is unavailable on this system.",
                entries=[],
                entry_count=0,
                truncated=False,
                sources_checked=0,
                sources_available=0,
            )

        entries: list[StartupApplication] = []
        seen_registry: set[tuple[str, str, str]] = set()
        sources_checked = 0
        sources_available = 0
        had_error = False
        truncated = False

        key_read = getattr(winreg, "KEY_READ", 0x20019)
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
        registry_specs = (
            (
                winreg.HKEY_LOCAL_MACHINE,
                _RUN_KEY,
                "registry_run",
                "machine",
                "64-bit",
                wow64,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                _RUN_ONCE_KEY,
                "registry_run_once",
                "machine",
                "64-bit",
                wow64,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                _RUN_KEY,
                "registry_run",
                "machine",
                "32-bit",
                wow32,
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                _RUN_ONCE_KEY,
                "registry_run_once",
                "machine",
                "32-bit",
                wow32,
            ),
            (
                winreg.HKEY_CURRENT_USER,
                _RUN_KEY,
                "registry_run",
                "user",
                "default",
                0,
            ),
            (
                winreg.HKEY_CURRENT_USER,
                _RUN_ONCE_KEY,
                "registry_run_once",
                "user",
                "default",
                0,
            ),
        )

        for hive, subkey, location, scope, view, view_flag in registry_specs:
            if len(entries) >= MAX_STARTUP_ENTRIES:
                truncated = True
                break
            sources_checked += 1
            try:
                key = winreg.OpenKey(hive, subkey, 0, key_read | view_flag)
            except FileNotFoundError:
                continue
            except (OSError, PermissionError) as exc:
                had_error = True
                _log_warning("application.startup_registry_skipped", exc)
                continue
            sources_available += 1
            try:
                index = 0
                while index < MAX_STARTUP_REGISTRY_VALUES:
                    try:
                        raw_name, raw_value, _value_type = winreg.EnumValue(key, index)
                    except OSError:
                        break
                    index += 1
                    if not isinstance(raw_name, str):
                        continue
                    clean_name = _clean_text(raw_name, max_length=256)
                    if clean_name is None:
                        continue
                    dedupe_key = (location, scope, clean_name.casefold())
                    if dedupe_key in seen_registry:
                        continue
                    seen_registry.add(dedupe_key)
                    exe_path, args_present = parse_executable_command(raw_value)
                    entries.append(
                        StartupApplication(
                            name=clean_name,
                            location=location,  # type: ignore[arg-type]
                            scope=scope,  # type: ignore[arg-type]
                            view=view,  # type: ignore[arg-type]
                            entry_type="registry_command",
                            executable_path=exe_path,
                            approved_for_launch=self._is_approved(exe_path),
                            arguments_present=args_present,
                        )
                    )
                    if len(entries) >= MAX_STARTUP_ENTRIES:
                        truncated = True
                        break
                if not truncated and index >= MAX_STARTUP_REGISTRY_VALUES:
                    truncated = True
            finally:
                self._close_registry_key(key)

        for folder, scope in self._startup_folder_specs():
            if len(entries) >= MAX_STARTUP_ENTRIES:
                truncated = True
                break
            sources_checked += 1
            try:
                with os.scandir(folder) as iterator:
                    folder_entries = sorted(
                        list(iterator), key=lambda item: item.name.casefold()
                    )
            except FileNotFoundError:
                continue
            except (PermissionError, OSError) as exc:
                had_error = True
                _log_warning("application.startup_folder_skipped", exc)
                continue
            sources_available += 1
            for item in folder_entries:
                if len(entries) >= MAX_STARTUP_ENTRIES:
                    truncated = True
                    break
                name = _clean_text(item.name, max_length=256)
                if name is None or name.casefold() in _SKIPPED_STARTUP_NAMES:
                    continue
                try:
                    is_file = item.is_file()
                except OSError as exc:
                    had_error = True
                    _log_warning("application.startup_entry_skipped", exc)
                    continue
                if not is_file:
                    continue
                suffix = PureWindowsPath(name).suffix.lower()
                if suffix == ".lnk":
                    entry_type: Literal["shortcut", "executable", "file"] = "shortcut"
                elif suffix == ".exe":
                    entry_type = "executable"
                else:
                    entry_type = "file"
                executable_path: str | None = None
                approved = False
                if entry_type == "executable":
                    try:
                        resolved = validate_executable_path(
                            str(Path(item.path)), allow_blocked=True
                        )
                    except ApplicationServiceError:
                        resolved = None
                    if resolved is not None:
                        executable_path = str(resolved)
                        approved = self._is_approved(resolved)
                entries.append(
                    StartupApplication(
                        name=name,
                        location="startup_folder",
                        scope=scope,
                        view="default",
                        entry_type=entry_type,
                        executable_path=executable_path,
                        approved_for_launch=approved,
                        arguments_present=False,
                    )
                )

        entries.sort(
            key=lambda item: (
                item.name.casefold(),
                item.scope,
                item.location,
                item.view,
                (item.executable_path or "").casefold(),
            )
        )
        if sources_available == 0 and not entries:
            status: Literal["ok", "partial", "unavailable"] = "unavailable"
            error_code: str | None = "startup_inspection_unavailable"
            error_message: str | None = (
                "Windows startup sources could not be inspected on this system."
            )
        elif had_error or truncated:
            status = "partial"
            error_code = "startup_inspection_partial"
            error_message = (
                "Some startup sources were inaccessible or truncated; results may "
                "be incomplete."
            )
        else:
            status = "ok"
            error_code = None
            error_message = None
        return StartupApplicationsReport(
            collected_at=utc_now(),
            status=status,
            error_code=error_code,
            error_message=error_message,
            entries=entries[:MAX_STARTUP_ENTRIES],
            entry_count=len(entries[:MAX_STARTUP_ENTRIES]),
            truncated=truncated or len(entries) > MAX_STARTUP_ENTRIES,
            sources_checked=sources_checked,
            sources_available=sources_available,
        )
