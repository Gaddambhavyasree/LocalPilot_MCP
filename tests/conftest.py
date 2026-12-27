"""Shared pytest fixtures."""

from __future__ import annotations

from pathlib import Path

import pytest

from localpilot_mcp.config import (
    AppConfig,
    FilesystemConfig,
    LoggingConfig,
    ServerConfig,
    SystemConfig,
)
from localpilot_mcp.server import create_server

PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


@pytest.fixture
def fast_config(tmp_path: Path) -> AppConfig:
    """Configuration with no log file, no CPU sampling delay and a temp workspace."""

    return AppConfig(
        server=ServerConfig(name="LocalPilot"),
        logging=LoggingConfig(level="INFO", file=None),
        system=SystemConfig(cpu_sample_seconds=0.0, include_disks=True),
        filesystem=FilesystemConfig(workspace=tmp_path / "workspace"),
    )


@pytest.fixture
def server(fast_config: AppConfig):
    return create_server(fast_config)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    """Temporary isolated workspace used by filesystem tests."""

    path = tmp_path / "workspace"
    path.mkdir()
    return path


@pytest.fixture
def fs_config(workspace: Path) -> AppConfig:
    """Filesystem-enabled config scoped to a temporary workspace."""

    return AppConfig(
        server=ServerConfig(name="LocalPilot"),
        logging=LoggingConfig(level="INFO", file=None),
        system=SystemConfig(cpu_sample_seconds=0.0, include_disks=False),
        filesystem=FilesystemConfig(
            workspace=workspace,
            approved_roots=(workspace,),
            max_file_bytes=1024,
            max_entries=50,
        ),
    )


@pytest.fixture
def fs_server(fs_config: AppConfig):
    return create_server(fs_config)
