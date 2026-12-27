"""TOML-backed, strictly validated LocalPilot configuration."""

from __future__ import annotations

import math
import os
import re
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import Any

from .errors import ConfigError

__all__ = [
    "DEFAULT_ALLOWED_EXTENSIONS",
    "AppConfig",
    "ApplicationsConfig",
    "BrowserConfig",
    "DockerConfig",
    "FilesystemConfig",
    "LocalServicesConfig",
    "NetworkConfig",
    "LoggingConfig",
    "ServerConfig",
    "SystemConfig",
    "load_config",
]

VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})
CONFIG_ENV_VAR = "LOCALPILOT_CONFIG"
MAX_CONFIG_BYTES = 64 * 1024
MAX_LOG_BYTES = 100 * 1024 * 1024
MAX_BACKUP_COUNT = 20
MAX_CPU_SAMPLE_SECONDS = 5.0
MAX_NAME_LENGTH = 64
MAX_LOG_PATH_LENGTH = 1024

# Phase 2 filesystem limits. The upper bounds are hard safety ceilings; the
# defaults are deliberately small because this is a text workspace, not a
# general-purpose file service.
MAX_FILESYSTEM_PATH_LENGTH = 1024
MAX_FILESYSTEM_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB
MAX_FILESYSTEM_ENTRIES = 1000
MAX_APPROVED_ROOTS = 32
MAX_ALLOWED_EXTENSIONS = 64
MAX_EXTENSION_LENGTH = 16
_EXTENSION_RE = re.compile(r"\.[a-z0-9][a-z0-9_-]*\Z")

DEFAULT_ALLOWED_EXTENSIONS: tuple[str, ...] = (
    ".txt",
    ".md",
    ".markdown",
    ".json",
    ".jsonl",
    ".toml",
    ".yaml",
    ".yml",
    ".csv",
    ".tsv",
    ".log",
    ".ini",
    ".cfg",
    ".conf",
    ".xml",
    ".html",
    ".htm",
    ".css",
)

# Phase 4 application-management limits. Launching is denied by default and
# only explicitly approved local .exe paths can ever be started.
MAX_APPROVED_APPLICATIONS = 32
MAX_EXECUTABLE_PATH_LENGTH = 1024
MAX_LOCAL_SERVICE_PORTS = 32
MAX_DOCKER_TIMEOUT_SECONDS = 30.0
DEFAULT_DOCKER_TIMEOUT_SECONDS = 2.0
DEFAULT_LOCAL_SERVICE_PORTS: tuple[int, ...] = (3000, 5000, 8000, 8080)
# Command interpreters, script hosts and installer/lolbin loaders are never
# approved for launch even if listed in configuration.
BLOCKED_EXECUTABLE_NAMES: frozenset[str] = frozenset(
    {
        "bash.exe",
        "bitsadmin.exe",
        "certutil.exe",
        "cmd.exe",
        "cscript.exe",
        "explorer.exe",
        "forfiles.exe",
        "installutil.exe",
        "mshta.exe",
        "msiexec.exe",
        "powershell.exe",
        "pwsh.exe",
        "regasm.exe",
        "regsvcs.exe",
        "regsvr32.exe",
        "rundll32.exe",
        "sh.exe",
        "wscript.exe",
        "wsl.exe",
    }
)

_TOP_LEVEL_KEYS = frozenset(
    {
        "server",
        "logging",
        "system",
        "filesystem",
        "applications",
        "docker",
        "local_services",
        "browser",
        "network",
    }
)
_SERVER_KEYS = frozenset({"name"})
_LOGGING_KEYS = frozenset({"level", "file", "max_bytes", "backup_count"})
_SYSTEM_KEYS = frozenset({"cpu_sample_seconds", "include_disks"})
_FILESYSTEM_KEYS = frozenset(
    {"workspace", "approved_roots", "max_file_bytes", "max_entries", "allowed_extensions"}
)
_APPLICATIONS_KEYS = frozenset({"approved_applications"})
_DOCKER_KEYS = frozenset({"enabled", "timeout_seconds"})
_LOCAL_SERVICES_KEYS = frozenset({"ports"})
_WINDOWS_ABSOLUTE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_INVALID_EXECUTABLE_PATH_CHARS = frozenset('<>"|?*%')


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Identity settings for the MCP server."""

    name: str = "LocalPilot"


@dataclass(frozen=True, slots=True)
class LoggingConfig:
    """Structured logging settings. Logs always go to stderr, never stdout."""

    level: str = "INFO"
    file: Path | None = None
    max_bytes: int = 1_048_576
    backup_count: int = 3


@dataclass(frozen=True, slots=True)
class SystemConfig:
    """Settings for read-only system metric collection."""

    cpu_sample_seconds: float = 0.1
    include_disks: bool = True


def _builtin_workspace() -> Path:
    """Return the dedicated default workspace directory.

    In a source checkout this is ``<project>/workspace``. When installed as a
    regular wheel (no pyproject.toml next to the package) it falls back to a
    ``workspace`` directory in the current working directory.
    """

    project_root = Path(__file__).resolve().parents[2]
    if (project_root / "pyproject.toml").is_file():
        return (project_root / "workspace").resolve(strict=False)
    return (Path.cwd() / "workspace").resolve(strict=False)


@dataclass(frozen=True, slots=True)
class FilesystemConfig:
    """Policy for the Phase 2 workspace-scoped filesystem tools."""

    workspace: Path = field(default_factory=_builtin_workspace)
    approved_roots: tuple[Path, ...] = ()
    max_file_bytes: int = 1_048_576
    max_entries: int = 200
    allowed_extensions: tuple[str, ...] = DEFAULT_ALLOWED_EXTENSIONS

    @property
    def effective_approved_roots(self) -> tuple[Path, ...]:
        """Approved roots, defaulting to the dedicated workspace."""

        return self.approved_roots or (self.workspace,)


@dataclass(frozen=True, slots=True)
class ApplicationsConfig:
    """Launch policy for Phase 4 application management.

    ``approved_applications`` is an explicit allowlist of local Windows .exe
    paths. It is empty by default so no application is launchable until the
    operator opts in.
    """

    approved_applications: tuple[Path, ...] = ()


@dataclass(frozen=True, slots=True)
class DockerConfig:
    """Optional read-only Docker integration settings."""

    enabled: bool = False
    timeout_seconds: float = DEFAULT_DOCKER_TIMEOUT_SECONDS


@dataclass(frozen=True, slots=True)
class LocalServicesConfig:
    """Configured localhost ports inspected read-only from the OS socket table."""

    ports: tuple[int, ...] = DEFAULT_LOCAL_SERVICE_PORTS


@dataclass(frozen=True, slots=True)
class BrowserConfig:
    """Browser automation settings.

    ``enabled`` defaults to ``false`` so no browser is launched until the operator
    opts in.  When enabled, only Chromium-based browsers are supported; if Playwright
    cannot find a supported browser the tool reports ``disabled``.
    """

    enabled: bool = False
    default_timeout_seconds: float = 10.0
    default_max_pages: int = 5
    # Schemes that are never allowed in browser navigation.
    blocked_schemes: tuple[str, ...] = (
        "file",
        "javascript",
        "data",
        "about",
        "view-source",
    )
    # Private-network address ranges that are blocked by default.
    blocked_private_ranges: tuple[str, ...] = (
        "127.0.0.0/8",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    )
    # Configurable localhost targets that are allowed despite the default block.
    # Entries are plain port numbers or ``host:port`` strings.
    allowed_local_targets: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class NetworkConfig:
    """Optional network API settings.

    Only ``http`` and ``https`` schemes are allowed.  Requests may be restricted
    to a whitelist of configured domains and explicitly approved localhost services.
    """

    enabled: bool = False
    default_timeout_seconds: float = 10.0
    default_max_response_bytes: int = 1_048_576  # 1 MiB
    # Schemes that are never allowed in network requests.
    blocked_schemes: tuple[str, ...] = (
        "file",
        "javascript",
        "data",
        "about",
        "view-source",
    )
    # Domains/IPs that are always allowed (in addition to scheme checks).
    # Entries are plain hostnames or ``host:port`` strings.
    allowed_domains: tuple[str, ...] = ()
    # Approved localhost services (port numbers or ``host:port``) that are allowed
    # even when not listed in ``allowed_domains``.
    allowed_local_services: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class AppConfig:
    """Validated application configuration."""

    server: ServerConfig = field(default_factory=ServerConfig)
    logging: LoggingConfig = field(default_factory=LoggingConfig)
    system: SystemConfig = field(default_factory=SystemConfig)
    filesystem: FilesystemConfig = field(default_factory=FilesystemConfig)
    applications: ApplicationsConfig = field(default_factory=ApplicationsConfig)
    docker: DockerConfig = field(default_factory=DockerConfig)
    local_services: LocalServicesConfig = field(default_factory=LocalServicesConfig)
    browser: BrowserConfig = field(default_factory=BrowserConfig)
    network: NetworkConfig = field(default_factory=NetworkConfig)
    source_path: Path | None = None


def _default_config_path() -> Path | None:
    """Return the project config when running from a source checkout."""

    candidate = Path(__file__).resolve().parents[2] / "config" / "localpilot.toml"
    return candidate if candidate.is_file() else None


def _reject_unknown_keys(
    table: Mapping[str, Any], allowed: frozenset[str], table_name: str
) -> None:
    unknown = sorted(set(table) - allowed)
    if unknown:
        joined = ", ".join(unknown)
        raise ConfigError(
            f"Unknown configuration key(s) in [{table_name}]: {joined}."
        )


def _expect_table(data: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    value = data.get(name, {})
    if not isinstance(value, dict):
        raise ConfigError(f"[{name}] must be a TOML table.")
    return value


def _parse_server(table: Mapping[str, Any]) -> ServerConfig:
    _reject_unknown_keys(table, _SERVER_KEYS, "server")
    if "name" not in table:
        return ServerConfig()

    name = table["name"]
    if not isinstance(name, str):
        raise ConfigError("[server].name must be a string.")
    name = name.strip()
    if not name:
        raise ConfigError("[server].name must not be empty.")
    if len(name) > MAX_NAME_LENGTH:
        raise ConfigError(
            f"[server].name must be at most {MAX_NAME_LENGTH} characters."
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise ConfigError("[server].name must not contain control characters.")
    return ServerConfig(name=name)


def _parse_logging(
    table: Mapping[str, Any], config_dir: Path | None
) -> LoggingConfig:
    _reject_unknown_keys(table, _LOGGING_KEYS, "logging")

    level = table.get("level", "INFO")
    if not isinstance(level, str):
        raise ConfigError("[logging].level must be a string.")
    level = level.strip().upper()
    if level not in VALID_LOG_LEVELS:
        allowed = ", ".join(sorted(VALID_LOG_LEVELS))
        raise ConfigError(f"[logging].level must be one of: {allowed}.")

    raw_file = table.get("file", "")
    if not isinstance(raw_file, str):
        raise ConfigError("[logging].file must be a string.")
    raw_file = raw_file.strip()
    if len(raw_file) > MAX_LOG_PATH_LENGTH:
        raise ConfigError(
            f"[logging].file must be at most {MAX_LOG_PATH_LENGTH} characters."
        )

    log_file: Path | None = None
    if raw_file:
        candidate = Path(raw_file).expanduser()
        if not candidate.is_absolute():
            base = config_dir if config_dir is not None else Path.cwd()
            candidate = base / candidate
        log_file = candidate.resolve(strict=False)

    max_bytes = table.get("max_bytes", 1_048_576)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise ConfigError("[logging].max_bytes must be an integer.")
    if not 1024 <= max_bytes <= MAX_LOG_BYTES:
        raise ConfigError(
            f"[logging].max_bytes must be between 1024 and {MAX_LOG_BYTES}."
        )

    backup_count = table.get("backup_count", 3)
    if isinstance(backup_count, bool) or not isinstance(backup_count, int):
        raise ConfigError("[logging].backup_count must be an integer.")
    if not 0 <= backup_count <= MAX_BACKUP_COUNT:
        raise ConfigError(
            f"[logging].backup_count must be between 0 and {MAX_BACKUP_COUNT}."
        )

    return LoggingConfig(
        level=level,
        file=log_file,
        max_bytes=max_bytes,
        backup_count=backup_count,
    )


def _parse_system(table: Mapping[str, Any]) -> SystemConfig:
    _reject_unknown_keys(table, _SYSTEM_KEYS, "system")

    raw_interval = table.get("cpu_sample_seconds", 0.1)
    if isinstance(raw_interval, bool) or not isinstance(raw_interval, (int, float)):
        raise ConfigError("[system].cpu_sample_seconds must be a number.")
    interval = float(raw_interval)
    if not math.isfinite(interval) or not 0.0 <= interval <= MAX_CPU_SAMPLE_SECONDS:
        raise ConfigError(
            "[system].cpu_sample_seconds must be between "
            f"0.0 and {MAX_CPU_SAMPLE_SECONDS}."
        )

    include_disks = table.get("include_disks", True)
    if not isinstance(include_disks, bool):
        raise ConfigError("[system].include_disks must be a boolean.")

    return SystemConfig(
        cpu_sample_seconds=interval,
        include_disks=include_disks,
    )


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        common = os.path.commonpath([os.fspath(root), os.fspath(candidate)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(os.fspath(root))


def _resolve_filesystem_path(
    raw: Any, *, field_name: str, base: Path
) -> Path:
    """Validate and resolve a workspace/approved-root configuration path."""

    if not isinstance(raw, str):
        raise ConfigError(f"[filesystem].{field_name} must be a string.")
    value = raw.strip()
    if not value:
        raise ConfigError(f"[filesystem].{field_name} must not be empty.")
    if len(value) > MAX_FILESYSTEM_PATH_LENGTH:
        raise ConfigError(
            f"[filesystem].{field_name} must be at most "
            f"{MAX_FILESYSTEM_PATH_LENGTH} characters."
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise ConfigError(
            f"[filesystem].{field_name} must not contain control characters."
        )
    if value.startswith(("\\\\", "//")):
        raise ConfigError(
            f"[filesystem].{field_name} must be a local path, not a UNC or device path."
        )

    candidate_input = Path(value).expanduser()
    if os.name == "nt":
        drive = candidate_input.drive
        if drive.startswith(("\\\\", "//")):
            raise ConfigError(
                f"[filesystem].{field_name} must be a local path, not a UNC or device path."
            )
        if not candidate_input.is_absolute() and (drive or candidate_input.root):
            raise ConfigError(
                f"[filesystem].{field_name} must be an absolute path or a plain relative path."
            )

    candidate = (
        candidate_input
        if candidate_input.is_absolute()
        else base / candidate_input
    )
    try:
        resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError) as exc:
        raise ConfigError(
            f"[filesystem].{field_name} could not be resolved: {value}"
        ) from exc
    if resolved.parent == resolved:
        raise ConfigError(
            f"[filesystem].{field_name} must not be a filesystem or drive root."
        )
    return resolved


def _parse_filesystem(
    table: Mapping[str, Any], config_dir: Path | None
) -> FilesystemConfig:
    _reject_unknown_keys(table, _FILESYSTEM_KEYS, "filesystem")
    base = config_dir if config_dir is not None else _builtin_workspace().parent

    if "workspace" in table:
        workspace = _resolve_filesystem_path(
            table["workspace"], field_name="workspace", base=base
        )
    elif config_dir is not None:
        workspace = (config_dir / "workspace").resolve(strict=False)
        if workspace.parent == workspace:  # pragma: no cover - defensive
            workspace = _builtin_workspace()
    else:
        workspace = _builtin_workspace()

    raw_roots = table.get("approved_roots")
    if raw_roots is None:
        roots = (workspace,)
    else:
        if not isinstance(raw_roots, list) or not raw_roots:
            raise ConfigError(
                "[filesystem].approved_roots must be a non-empty array of paths."
            )
        if len(raw_roots) > MAX_APPROVED_ROOTS:
            raise ConfigError(
                f"[filesystem].approved_roots must contain at most "
                f"{MAX_APPROVED_ROOTS} entries."
            )
        parsed: list[Path] = []
        for index, raw_root in enumerate(raw_roots):
            root = _resolve_filesystem_path(
                raw_root, field_name=f"approved_roots[{index}]", base=base
            )
            if root not in parsed:
                parsed.append(root)
        roots = tuple(parsed)

    if not any(_is_within_root(root, workspace) for root in roots):
        raise ConfigError(
            "[filesystem].workspace must be inside at least one approved root."
        )

    max_file_bytes = table.get("max_file_bytes", 1_048_576)
    if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int):
        raise ConfigError("[filesystem].max_file_bytes must be an integer.")
    if not 1 <= max_file_bytes <= MAX_FILESYSTEM_FILE_BYTES:
        raise ConfigError(
            "[filesystem].max_file_bytes must be between 1 and "
            f"{MAX_FILESYSTEM_FILE_BYTES}."
        )

    max_entries = table.get("max_entries", 200)
    if isinstance(max_entries, bool) or not isinstance(max_entries, int):
        raise ConfigError("[filesystem].max_entries must be an integer.")
    if not 1 <= max_entries <= MAX_FILESYSTEM_ENTRIES:
        raise ConfigError(
            f"[filesystem].max_entries must be between 1 and {MAX_FILESYSTEM_ENTRIES}."
        )

    raw_extensions = table.get("allowed_extensions")
    if raw_extensions is None:
        extensions = DEFAULT_ALLOWED_EXTENSIONS
    else:
        if not isinstance(raw_extensions, list) or not raw_extensions:
            raise ConfigError(
                "[filesystem].allowed_extensions must be a non-empty array of strings."
            )
        if len(raw_extensions) > MAX_ALLOWED_EXTENSIONS:
            raise ConfigError(
                f"[filesystem].allowed_extensions must contain at most "
                f"{MAX_ALLOWED_EXTENSIONS} entries."
            )
        normalized: list[str] = []
        for raw_extension in raw_extensions:
            if not isinstance(raw_extension, str):
                raise ConfigError(
                    "[filesystem].allowed_extensions entries must be strings."
                )
            extension = raw_extension.strip().lower()
            if (
                len(extension) > MAX_EXTENSION_LENGTH
                or not _EXTENSION_RE.fullmatch(extension)
            ):
                raise ConfigError(
                    "[filesystem].allowed_extensions entries must look like "
                    '".txt" (1-16 characters after validation, letters, digits, '
                    "underscore or hyphen)."
                )
            if extension not in normalized:
                normalized.append(extension)
        extensions = tuple(normalized)

    return FilesystemConfig(
        workspace=workspace,
        approved_roots=roots,
        max_file_bytes=max_file_bytes,
        max_entries=max_entries,
        allowed_extensions=extensions,
    )


def _parse_applications(table: Mapping[str, Any]) -> ApplicationsConfig:
    _reject_unknown_keys(table, _APPLICATIONS_KEYS, "applications")
    raw_apps = table.get("approved_applications", [])
    if not isinstance(raw_apps, list):
        raise ConfigError(
            "[applications].approved_applications must be an array of absolute "
            "Windows .exe paths."
        )
    if len(raw_apps) > MAX_APPROVED_APPLICATIONS:
        raise ConfigError(
            "[applications].approved_applications must contain at most "
            f"{MAX_APPROVED_APPLICATIONS} entries."
        )
    approved: list[Path] = []
    for index, raw_value in enumerate(raw_apps):
        field_name = f"[applications].approved_applications[{index}]"
        if not isinstance(raw_value, str):
            raise ConfigError(f"{field_name} must be a string.")
        value = raw_value.strip()
        if not value:
            raise ConfigError(f"{field_name} must not be empty.")
        if len(value) > MAX_EXECUTABLE_PATH_LENGTH:
            raise ConfigError(
                f"{field_name} must be at most {MAX_EXECUTABLE_PATH_LENGTH} characters."
            )
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ConfigError(f"{field_name} must not contain control characters.")
        if value.startswith(("\\\\", "//")):
            raise ConfigError(f"{field_name} must be a local path, not a UNC or device path.")
        if not _WINDOWS_ABSOLUTE_PATH_RE.match(value):
            raise ConfigError(f"{field_name} must be an absolute local Windows path.")
        if ":" in value[2:]:
            raise ConfigError(f"{field_name} must not contain alternate data streams.")
        if any(char in _INVALID_EXECUTABLE_PATH_CHARS for char in value):
            raise ConfigError(f"{field_name} contains unsupported path characters.")
        components = [part for part in re.split(r"[\\/]+", value[3:]) if part]
        if not components or any(part == ".." for part in components):
            raise ConfigError(f"{field_name} must not contain parent-directory traversal.")
        windows_path = PureWindowsPath(value)
        if windows_path.suffix.lower() != ".exe":
            raise ConfigError(
                f"{field_name} must be a Windows .exe executable; scripts, shortcuts, "
                "installers and other file types are not allowed."
            )
        if windows_path.name.lower() in BLOCKED_EXECUTABLE_NAMES:
            raise ConfigError(
                f"{field_name} names a blocked command interpreter, script host or "
                "loader that LocalPilot never launches."
            )
        try:
            resolved = Path(value).resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ConfigError(f"{field_name} could not be resolved.") from exc
        if resolved.parent == resolved:
            raise ConfigError(f"{field_name} must not be a filesystem root.")
        if resolved not in approved:
            approved.append(resolved)
    return ApplicationsConfig(approved_applications=tuple(approved))


def _parse_docker(table: Mapping[str, Any]) -> DockerConfig:
    _reject_unknown_keys(table, _DOCKER_KEYS, "docker")
    enabled = table.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("[docker].enabled must be a boolean.")
    raw_timeout = table.get("timeout_seconds", DEFAULT_DOCKER_TIMEOUT_SECONDS)
    if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
        raise ConfigError("[docker].timeout_seconds must be a number.")
    timeout = float(raw_timeout)
    if not math.isfinite(timeout) or not 0.1 <= timeout <= MAX_DOCKER_TIMEOUT_SECONDS:
        raise ConfigError(
            "[docker].timeout_seconds must be between 0.1 and "
            f"{MAX_DOCKER_TIMEOUT_SECONDS}."
        )
    return DockerConfig(enabled=enabled, timeout_seconds=timeout)


def _parse_local_services(table: Mapping[str, Any]) -> LocalServicesConfig:
    _reject_unknown_keys(table, _LOCAL_SERVICES_KEYS, "local_services")
    raw_ports = table.get("ports", list(DEFAULT_LOCAL_SERVICE_PORTS))
    if not isinstance(raw_ports, list):
        raise ConfigError("[local_services].ports must be an array of ports.")
    if len(raw_ports) > MAX_LOCAL_SERVICE_PORTS:
        raise ConfigError(
            f"[local_services].ports must contain at most {MAX_LOCAL_SERVICE_PORTS} entries."
        )
    ports: list[int] = []
    for index, raw_port in enumerate(raw_ports):
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise ConfigError(
                f"[local_services].ports[{index}] must be an integer port number."
            )
        if not 1 <= raw_port <= 65535:
            raise ConfigError(
                f"[local_services].ports[{index}] must be between 1 and 65535."
            )
        if raw_port not in ports:
            ports.append(raw_port)
    return LocalServicesConfig(ports=tuple(sorted(ports)))


def _parse_browser(table: Mapping[str, Any]) -> BrowserConfig:
    _reject_unknown_keys(table, frozenset({"enabled", "default_timeout_seconds", "default_max_pages", "blocked_schemes", "blocked_private_ranges", "allowed_local_targets"}), "browser")
    enabled = table.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("[browser].enabled must be a boolean.")
    default_timeout = table.get("default_timeout_seconds", 10.0)
    if isinstance(default_timeout, bool) or not isinstance(default_timeout, (int, float)):
        raise ConfigError("[browser].default_timeout_seconds must be a number.")
    default_timeout = float(default_timeout)
    if not math.isfinite(default_timeout) or default_timeout <= 0:
        raise ConfigError("[browser].default_timeout_seconds must be a positive number.")
    default_max_pages = table.get("default_max_pages", 5)
    if isinstance(default_max_pages, bool) or not isinstance(default_max_pages, int) or default_max_pages <= 0:
        raise ConfigError("[browser].default_max_pages must be a positive integer.")
    blocked_schemes = table.get("blocked_schemes", ["file", "javascript", "data", "about", "view-source"])
    if not isinstance(blocked_schemes, list):
        raise ConfigError("[browser].blocked_schemes must be an array of strings.")
    for s in blocked_schemes:
        if not isinstance(s, str) or not s:
            raise ConfigError("[browser].blocked_schemes entries must be non-empty strings.")
    blocked_private_ranges = table.get("blocked_private_ranges", ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])
    if not isinstance(blocked_private_ranges, list):
        raise ConfigError("[browser].blocked_private_ranges must be an array of strings.")
    for r in blocked_private_ranges:
        if not isinstance(r, str) or not r:
            raise ConfigError("[browser].blocked_private_ranges entries must be non-empty strings.")
    allowed_local_targets = table.get("allowed_local_targets", [])
    if not isinstance(allowed_local_targets, list):
        raise ConfigError("[browser].allowed_local_targets must be an array of strings.")
    for t in allowed_local_targets:
        if not isinstance(t, str):
            raise ConfigError("[browser].allowed_local_targets entries must be strings.")
    return BrowserConfig(
        enabled=enabled,
        default_timeout_seconds=default_timeout,
        default_max_pages=default_max_pages,
        blocked_schemes=tuple(blocked_schemes),
        blocked_private_ranges=tuple(blocked_private_ranges),
        allowed_local_targets=tuple(allowed_local_targets),
    )


def _parse_network(table: Mapping[str, Any]) -> NetworkConfig:
    _reject_unknown_keys(table, frozenset({"enabled", "default_timeout_seconds", "default_max_response_bytes", "blocked_schemes", "allowed_domains", "allowed_local_services"}), "network")
    enabled = table.get("enabled", False)
    if not isinstance(enabled, bool):
        raise ConfigError("[network].enabled must be a boolean.")
    default_timeout = table.get("default_timeout_seconds", 10.0)
    if isinstance(default_timeout, bool) or not isinstance(default_timeout, (int, float)):
        raise ConfigError("[network].default_timeout_seconds must be a number.")
    default_timeout = float(default_timeout)
    if not math.isfinite(default_timeout) or default_timeout <= 0:
        raise ConfigError("[network].default_timeout_seconds must be a positive number.")
    default_max_response = table.get("default_max_response_bytes", 1_048_576)
    if isinstance(default_max_response, bool) or not isinstance(default_max_response, int) or default_max_response <= 0:
        raise ConfigError("[network].default_max_response_bytes must be a positive integer.")
    blocked_schemes = table.get("blocked_schemes", ["file", "javascript", "data", "about", "view-source"])
    if not isinstance(blocked_schemes, list):
        raise ConfigError("[network].blocked_schemes must be an array of strings.")
    for s in blocked_schemes:
        if not isinstance(s, str) or not s:
            raise ConfigError("[network].blocked_schemes entries must be non-empty strings.")
    allowed_domains = table.get("allowed_domains", [])
    if not isinstance(allowed_domains, list):
        raise ConfigError("[network].allowed_domains must be an array of strings.")
    for d in allowed_domains:
        if not isinstance(d, str) or not d:
            raise ConfigError("[network].allowed_domains entries must be non-empty strings.")
    allowed_local_services = table.get("allowed_local_services", [])
    if not isinstance(allowed_local_services, list):
        raise ConfigError("[network].allowed_local_services must be an array of strings.")
    for s in allowed_local_services:
        if not isinstance(s, str):
            raise ConfigError("[network].allowed_local_services entries must be strings.")
    return NetworkConfig(
        enabled=enabled,
        default_timeout_seconds=default_timeout,
        default_max_response_bytes=default_max_response,
        blocked_schemes=tuple(blocked_schemes),
        allowed_domains=tuple(allowed_domains),
        allowed_local_services=tuple(allowed_local_services),
    )


def load_config(
    path: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> AppConfig:
    """Load and validate configuration.

    Precedence: explicit ``path``, then ``LOCALPILOT_CONFIG``, then the project
    config when running from a source checkout, then built-in defaults.
    """

    environment = os.environ if env is None else env
    selected: Path | None

    if path is not None:
        selected = Path(path).expanduser()
    elif environment.get(CONFIG_ENV_VAR, "").strip():
        selected = Path(environment[CONFIG_ENV_VAR].strip()).expanduser()
    else:
        selected = _default_config_path()

    if selected is None:
        return AppConfig()

    selected = selected.resolve(strict=False)
    if not selected.is_file():
        raise ConfigError(f"Configuration file not found: {selected}")

    try:
        raw = selected.read_bytes()
    except OSError as exc:
        raise ConfigError(
            f"Unable to read configuration file: {selected}"
        ) from exc

    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(
            f"Configuration file exceeds the {MAX_CONFIG_BYTES}-byte limit."
        )

    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError("Configuration file must be UTF-8 encoded.") from exc
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"Invalid TOML in configuration file: {exc}") from exc

    _reject_unknown_keys(data, _TOP_LEVEL_KEYS, "localpilot")

    server = _parse_server(_expect_table(data, "server"))
    logging_config = _parse_logging(_expect_table(data, "logging"), selected.parent)
    system = _parse_system(_expect_table(data, "system"))
    filesystem = _parse_filesystem(_expect_table(data, "filesystem"), selected.parent)
    applications = _parse_applications(_expect_table(data, "applications"))
    docker = _parse_docker(_expect_table(data, "docker"))
    local_services = _parse_local_services(_expect_table(data, "local_services"))
    browser = _parse_browser(_expect_table(data, "browser"))
    network = _parse_network(_expect_table(data, "network"))

    return AppConfig(
        server=server,
        logging=logging_config,
        system=system,
        filesystem=filesystem,
        applications=applications,
        docker=docker,
        local_services=local_services,
        browser=browser,
        network=network,
        source_path=selected,
    )
