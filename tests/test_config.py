"""Configuration loading and validation tests."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from localpilot_mcp import config as config_module
from localpilot_mcp.config import (
    CONFIG_ENV_VAR,
    DEFAULT_ALLOWED_EXTENSIONS,
    MAX_ALLOWED_EXTENSIONS,
    MAX_APPROVED_ROOTS,
    MAX_CONFIG_BYTES,
    MAX_FILESYSTEM_ENTRIES,
    MAX_FILESYSTEM_FILE_BYTES,
    AppConfig,
    FilesystemConfig,
    LoggingConfig,
    ServerConfig,
    SystemConfig,
    load_config,
)
from localpilot_mcp.errors import ConfigError

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "localpilot.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_builtin_defaults_are_safe() -> None:
    config = AppConfig()
    default_workspace = (PROJECT_ROOT / "workspace").resolve()
    assert config.server == ServerConfig(name="LocalPilot")
    assert config.logging == LoggingConfig(
        level="INFO", file=None, max_bytes=1_048_576, backup_count=3
    )
    assert config.system == SystemConfig(cpu_sample_seconds=0.1, include_disks=True)
    assert config.filesystem == FilesystemConfig(
        workspace=default_workspace,
        approved_roots=(),
        max_file_bytes=1_048_576,
        max_entries=200,
        allowed_extensions=DEFAULT_ALLOWED_EXTENSIONS,
    )
    assert config.filesystem.effective_approved_roots == (default_workspace,)
    assert config.source_path is None


def test_checked_in_config_is_valid() -> None:
    config = load_config(PROJECT_ROOT / "config" / "localpilot.toml", env={})
    expected_workspace = (PROJECT_ROOT / "workspace").resolve()
    assert config.server.name == "LocalPilot"
    assert config.logging.level == "INFO"
    assert config.logging.file == (PROJECT_ROOT / "logs" / "localpilot.log").resolve()
    assert config.system.cpu_sample_seconds == 0.1
    assert config.system.include_disks is True
    assert config.filesystem.workspace == expected_workspace
    assert config.filesystem.approved_roots == (expected_workspace,)
    assert config.filesystem.max_file_bytes == 1_048_576
    assert config.filesystem.max_entries == 200
    assert config.filesystem.allowed_extensions == DEFAULT_ALLOWED_EXTENSIONS
    assert config.source_path == (PROJECT_ROOT / "config" / "localpilot.toml").resolve()


def test_loads_all_supported_fields(tmp_path: Path) -> None:
    path = write_config(
        tmp_path,
        """
        [server]
        name = "  Pilot Test  "

        [logging]
        level = "debug"
        file = "var/pilot.log"
        max_bytes = 4096
        backup_count = 0

        [system]
        cpu_sample_seconds = 0
        include_disks = false

        [filesystem]
        workspace = "work"
        approved_roots = ["work", "shared"]
        max_file_bytes = 2048
        max_entries = 5
        allowed_extensions = [".TXT", ".md", ".txt"]
        """,
    )
    config = load_config(path, env={})
    assert config.server.name == "Pilot Test"
    assert config.logging.level == "DEBUG"
    assert config.logging.file == (tmp_path / "var" / "pilot.log").resolve()
    assert config.logging.max_bytes == 4096
    assert config.logging.backup_count == 0
    assert config.system.cpu_sample_seconds == 0.0
    assert config.system.include_disks is False
    assert config.filesystem.workspace == (tmp_path / "work").resolve()
    assert config.filesystem.approved_roots == (
        (tmp_path / "work").resolve(),
        (tmp_path / "shared").resolve(),
    )
    assert config.filesystem.max_file_bytes == 2048
    assert config.filesystem.max_entries == 5
    assert config.filesystem.allowed_extensions == (".txt", ".md")
    assert config.source_path == path.resolve()


def test_empty_file_log_path_disables_file_logging(tmp_path: Path) -> None:
    path = write_config(tmp_path, '[logging]\nfile = ""\n')
    config = load_config(path, env={})
    assert config.logging.file is None


def test_absolute_log_path_is_preserved(tmp_path: Path) -> None:
    absolute = (tmp_path / "absolute.log").resolve()
    path = write_config(tmp_path, f'[logging]\nfile = "{absolute.as_posix()}"\n')
    config = load_config(path, env={})
    assert config.logging.file == absolute


def test_explicit_path_takes_precedence_over_environment(tmp_path: Path) -> None:
    env_path = write_config(tmp_path, '[server]\nname = "FromEnv"\n')
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    explicit_path = other_dir / "explicit.toml"
    explicit_path.write_text('[server]\nname = "Explicit"\n', encoding="utf-8")

    config = load_config(explicit_path, env={CONFIG_ENV_VAR: str(env_path)})
    assert config.server.name == "Explicit"


def test_environment_path_is_used(tmp_path: Path) -> None:
    path = write_config(tmp_path, '[server]\nname = "FromEnv"\n')
    config = load_config(env={CONFIG_ENV_VAR: str(path)})
    assert config.server.name == "FromEnv"
    assert config.source_path == path.resolve()


def test_environment_whitespace_is_ignored(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(config_module, "_default_config_path", lambda: None)
    config = load_config(env={CONFIG_ENV_VAR: "   "})
    assert config == AppConfig()


def test_missing_explicit_path_is_reported(tmp_path: Path) -> None:
    missing = tmp_path / "missing.toml"
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(missing, env={})


def test_missing_environment_path_is_reported(tmp_path: Path) -> None:
    missing = tmp_path / "missing.toml"
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(env={CONFIG_ENV_VAR: str(missing)})


def test_directory_path_is_not_a_config_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="Configuration file not found"):
        load_config(tmp_path, env={})


def test_falls_back_to_builtin_defaults_without_default_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_module, "_default_config_path", lambda: None)
    assert load_config(env={}) == AppConfig()


def test_oversized_config_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "huge.toml"
    path.write_text("#" * (MAX_CONFIG_BYTES + 1), encoding="utf-8")
    with pytest.raises(ConfigError, match="exceeds"):
        load_config(path, env={})


def test_invalid_utf8_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.toml"
    path.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ConfigError, match="UTF-8"):
        load_config(path, env={})


def test_invalid_toml_is_rejected(tmp_path: Path) -> None:
    path = write_config(tmp_path, "[server\nname = 'broken'\n")
    with pytest.raises(ConfigError, match="Invalid TOML"):
        load_config(path, env={})


@pytest.mark.parametrize(
    ("toml_text", "message"),
    [
        ('[server]\nname = ""\n', "must not be empty"),
        ('[server]\nname = "   "\n', "must not be empty"),
        ("[server]\nname = 42\n", "must be a string"),
        (f'[server]\nname = "{"a" * 65}"\n', "at most 64"),
        ('[server]\nname = "bad\\u0001name"\n', "control characters"),
        ('[server]\ntransport = "streamable-http"\n', "Unknown configuration key.*transport"),
        ('[logging]\nlevel = "TRACE"\n', "must be one of"),
        ("[logging]\nlevel = 10\n", "must be a string"),
        ("[logging]\nfile = 5\n", "must be a string"),
        (f'[logging]\nfile = "{"x" * 1025}"\n', "at most 1024"),
        ("[logging]\nmax_bytes = 1023\n", "between 1024"),
        ("[logging]\nmax_bytes = 104857601\n", "between 1024"),
        ("[logging]\nmax_bytes = true\n", "must be an integer"),
        ('[logging]\nmax_bytes = "4096"\n', "must be an integer"),
        ("[logging]\nbackup_count = -1\n", "between 0 and 20"),
        ("[logging]\nbackup_count = 21\n", "between 0 and 20"),
        ("[logging]\nbackup_count = false\n", "must be an integer"),
        ("[system]\ncpu_sample_seconds = -0.1\n", "must be between"),
        ("[system]\ncpu_sample_seconds = 5.1\n", "must be between"),
        ("[system]\ncpu_sample_seconds = true\n", "must be a number"),
        ('[system]\ncpu_sample_seconds = "0.1"\n', "must be a number"),
        ('[system]\ninclude_disks = "yes"\n', "must be a boolean"),
        ("[other]\nvalue = 1\n", "Unknown configuration key"),
        ("[logging]\nunknown = 1\n", "Unknown configuration key"),
        ("[system]\nunknown = 1\n", "Unknown configuration key"),
        ('server = "not-a-table"\n', r"\[server\] must be a TOML table"),
        ('logging = "not-a-table"\n', r"\[logging\] must be a TOML table"),
        ('system = "not-a-table"\n', r"\[system\] must be a TOML table"),
        ('filesystem = "not-a-table"\n', r"\[filesystem\] must be a TOML table"),
        ("[filesystem]\nworkspace = 5\n", r"\[filesystem\]\.workspace must be a string"),
        ('[filesystem]\nworkspace = ""\n', "must not be empty"),
        ('[filesystem]\nworkspace = "   "\n', "must not be empty"),
        (f'[filesystem]\nworkspace = "{"x" * 1025}"\n', "at most 1024"),
        ('[filesystem]\nworkspace = "bad\\u0001name"\n', "control characters"),
        ('[filesystem]\nworkspace = "//server/share/work"\n', "local path"),
        ('[filesystem]\napproved_roots = "work"\n', "non-empty array"),
        ("[filesystem]\napproved_roots = []\n", "non-empty array"),
        ("[filesystem]\napproved_roots = [1]\n", "must be a string"),
        (
            '[filesystem]\nworkspace = "work"\napproved_roots = ["other"]\n',
            "must be inside at least one approved root",
        ),
        ("[filesystem]\nallowed_extensions = []\n", "non-empty array"),
        ('[filesystem]\nallowed_extensions = "txt"\n', "non-empty array"),
        ("[filesystem]\nallowed_extensions = [1]\n", "must be strings"),
        ('[filesystem]\nallowed_extensions = ["txt"]\n', "must look like"),
        ('[filesystem]\nallowed_extensions = [".exe!"]\n', "must look like"),
        ("[filesystem]\nmax_file_bytes = 0\n", "between 1 and"),
        (f"[filesystem]\nmax_file_bytes = {MAX_FILESYSTEM_FILE_BYTES + 1}\n", "between 1 and"),
        ("[filesystem]\nmax_file_bytes = true\n", "must be an integer"),
        ('[filesystem]\nmax_file_bytes = "1024"\n', "must be an integer"),
        ("[filesystem]\nmax_entries = 0\n", "between 1 and 1000"),
        (f"[filesystem]\nmax_entries = {MAX_FILESYSTEM_ENTRIES + 1}\n", "between 1 and 1000"),
        ("[filesystem]\nmax_entries = false\n", "must be an integer"),
        ('[filesystem]\nmax_entries = "10"\n', "must be an integer"),
        ("[filesystem]\nunknown = 1\n", "Unknown configuration key"),
    ],
)
def test_invalid_settings_are_rejected(
    tmp_path: Path, toml_text: str, message: str
) -> None:
    path = write_config(tmp_path, toml_text)
    with pytest.raises(ConfigError, match=message):
        load_config(path, env={})


def test_float_limits_are_inclusive(tmp_path: Path) -> None:
    low = write_config(tmp_path, "[system]\ncpu_sample_seconds = 0.0\n")
    assert load_config(low, env={}).system.cpu_sample_seconds == 0.0
    high = write_config(tmp_path, "[system]\ncpu_sample_seconds = 5.0\n")
    assert load_config(high, env={}).system.cpu_sample_seconds == 5.0


def test_filesystem_defaults_to_workspace_next_to_config(tmp_path: Path) -> None:
    path = write_config(tmp_path, '[server]\nname = "No FS Section"\n')
    config = load_config(path, env={})
    workspace = (tmp_path / "workspace").resolve()
    assert config.filesystem.workspace == workspace
    assert config.filesystem.approved_roots == (workspace,)
    assert config.filesystem.effective_approved_roots == (workspace,)
    assert config.filesystem.max_file_bytes == 1_048_576
    assert config.filesystem.max_entries == 200
    assert config.filesystem.allowed_extensions == DEFAULT_ALLOWED_EXTENSIONS


def test_filesystem_workspace_and_roots_resolve_relative_to_config(
    tmp_path: Path,
) -> None:
    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    path = config_dir / "localpilot.toml"
    path.write_text(
        """
        [filesystem]
        workspace = "../work"
        approved_roots = ["../work", "../shared"]
        """,
        encoding="utf-8",
    )
    config = load_config(path, env={})
    assert config.filesystem.workspace == (tmp_path / "work").resolve()
    assert config.filesystem.approved_roots == (
        (tmp_path / "work").resolve(),
        (tmp_path / "shared").resolve(),
    )


def test_filesystem_absolute_paths_and_duplicate_roots(tmp_path: Path) -> None:
    work = (tmp_path / "work").resolve()
    shared = (tmp_path / "shared").resolve()
    path = write_config(
        tmp_path,
        f"""
        [filesystem]
        workspace = "{work.as_posix()}"
        approved_roots = ["{work.as_posix()}", "{shared.as_posix()}", "{work.as_posix()}"]
        """,
    )
    config = load_config(path, env={})
    assert config.filesystem.workspace == work
    assert config.filesystem.approved_roots == (work, shared)


def test_filesystem_rejects_drive_or_filesystem_root(tmp_path: Path) -> None:
    root = Path(tmp_path.anchor).as_posix()
    path = write_config(
        tmp_path,
        f'[filesystem]\nworkspace = "{root}"\napproved_roots = ["{root}"]\n',
    )
    with pytest.raises(ConfigError, match="must not be a filesystem or drive root"):
        load_config(path, env={})


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific path forms")
@pytest.mark.parametrize(
    "value",
    ["C:relative", "\\rooted"],
)
def test_filesystem_rejects_drive_relative_and_root_relative_paths(
    tmp_path: Path, value: str
) -> None:
    escaped = value.replace("\\", "\\\\")
    path = write_config(tmp_path, f'[filesystem]\nworkspace = "{escaped}"\n')
    with pytest.raises(ConfigError, match="absolute path or a plain relative path"):
        load_config(path, env={})


def test_filesystem_rejects_too_many_roots_and_extensions(tmp_path: Path) -> None:
    roots = ", ".join(f'"r{index}"' for index in range(MAX_APPROVED_ROOTS + 1))
    path = write_config(
        tmp_path,
        f'[filesystem]\nworkspace = "r0"\napproved_roots = [{roots}]\n',
    )
    with pytest.raises(ConfigError, match="approved_roots must contain at most"):
        load_config(path, env={})

    extensions = ", ".join(f'".e{index}"' for index in range(MAX_ALLOWED_EXTENSIONS + 1))
    path = write_config(tmp_path, f"[filesystem]\nallowed_extensions = [{extensions}]\n")
    with pytest.raises(ConfigError, match="allowed_extensions must contain at most"):
        load_config(path, env={})


def test_filesystem_numeric_and_extension_limits_are_inclusive(tmp_path: Path) -> None:
    extensions = ", ".join(f'".e{index}"' for index in range(MAX_ALLOWED_EXTENSIONS))
    path = write_config(
        tmp_path,
        f"""
        [filesystem]
        max_file_bytes = {MAX_FILESYSTEM_FILE_BYTES}
        max_entries = {MAX_FILESYSTEM_ENTRIES}
        allowed_extensions = [{extensions}]
        """,
    )
    config = load_config(path, env={})
    assert config.filesystem.max_file_bytes == MAX_FILESYSTEM_FILE_BYTES
    assert config.filesystem.max_entries == MAX_FILESYSTEM_ENTRIES
    assert len(config.filesystem.allowed_extensions) == MAX_ALLOWED_EXTENSIONS

    path = write_config(
        tmp_path,
        '[filesystem]\nmax_file_bytes = 1\nmax_entries = 1\nallowed_extensions = [".e0"]\n',
    )
    config = load_config(path, env={})
    assert config.filesystem.max_file_bytes == 1
    assert config.filesystem.max_entries == 1
    assert config.filesystem.allowed_extensions == (".e0",)
