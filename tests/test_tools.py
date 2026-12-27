"""In-memory MCP tool contract and behavior tests."""

from __future__ import annotations

import importlib.metadata
import json
import logging
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

import psutil
import pytest
from mcp import Client

from localpilot_mcp import __version__
from localpilot_mcp.config import AppConfig, LoggingConfig, ServerConfig, SystemConfig
from localpilot_mcp.runtime import RuntimeState
from localpilot_mcp.tools import (
    PHASE1_TOOL_NAMES,
    PHASE2_TOOL_NAMES,
    PHASE3_TOOL_NAMES,
    PHASE4_TOOL_NAMES,
    TOOL_NAMES,
)
from localpilot_mcp.tools import runtime_info, server_status, system_info
from localpilot_mcp.server import create_server

EXPECTED_TOOLS = [
    "localpilot_health",
    "get_system_info",
    "get_runtime_info",
    "get_server_status",
    "list_directory",
    "search_files",
    "read_file",
    "get_file_metadata",
    "create_file",
    "write_file",
    "create_directory",
    "move_file",
    "rename_file",
    "delete_file",
    "get_cpu_usage",
    "get_memory_usage",
    "get_disk_usage",
    "get_running_processes",
    "get_process_details",
    "get_network_interfaces",
    "get_network_connections",
    "get_battery_status",
    "get_os_information",
    "get_system_uptime",
    "get_installed_applications",
    "get_system_health_summary",
    "list_installed_applications",
    "get_application_details",
    "launch_application",
    "get_application_status",
    "list_startup_applications",
    "get_running_services",
    "get_service_details",
    "get_docker_status",
    "list_docker_containers",
    "get_local_services",
    "browser_open_page",
    "browser_get_page_info",
    "browser_get_text",
    "browser_take_screenshot",
    "browser_click",
    "browser_fill",
    "browser_press_key",
    "browser_close",
    "check_url_status",
    "get_local_api_status",
]


def assert_success(result) -> dict:
    assert result.is_error is False
    assert result.structured_content is not None
    text_payload = json.loads(result.content[0].text)
    assert text_payload == result.structured_content
    return result.structured_content


def test_tool_names_are_phase1_phase2_phase3_phase4_and_ordered() -> None:
    assert list(PHASE1_TOOL_NAMES) == EXPECTED_TOOLS[:4]
    assert list(PHASE2_TOOL_NAMES) == EXPECTED_TOOLS[4:14]
    assert list(PHASE3_TOOL_NAMES) == EXPECTED_TOOLS[14:26]
    assert list(PHASE4_TOOL_NAMES) == EXPECTED_TOOLS[26:36]
    assert list(TOOL_NAMES) == EXPECTED_TOOLS


@pytest.mark.anyio
async def test_lists_all_36_tools_with_schemas_and_annotations(server) -> None:
    async with Client(server, raise_exceptions=True) as client:
        result = await client.list_tools()

    assert [tool.name for tool in result.tools] == EXPECTED_TOOLS
    tools = {tool.name: tool for tool in result.tools}
    for tool in result.tools:
        assert tool.title
        assert tool.description
        assert tool.output_schema is not None
        assert tool.output_schema["type"] == "object"
        annotations = tool.annotations
        assert annotations is not None
        assert annotations.open_world_hint is False

    for name in PHASE1_TOOL_NAMES:
        tool = tools[name]
        assert tool.input_schema.get("properties", {}) == {}
        annotations = tool.annotations
        assert annotations.read_only_hint is True
        assert annotations.destructive_hint is False
        assert annotations.idempotent_hint is True

    read_only_phase2 = {
        "list_directory",
        "search_files",
        "read_file",
        "get_file_metadata",
    }
    for name in PHASE2_TOOL_NAMES:
        tool = tools[name]
        properties = tool.input_schema.get("properties", {})
        assert properties, f"{name} must accept validated arguments"
        if name in read_only_phase2:
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.destructive_hint is False
            assert tool.annotations.idempotent_hint is True
        else:
            assert tool.annotations.read_only_hint is False
            if name == "create_directory":
                assert tool.annotations.idempotent_hint is True
            else:
                assert tool.annotations.idempotent_hint is False

    assert tools["write_file"].input_schema["properties"]["overwrite"]["default"] is False
    assert tools["write_file"].input_schema["properties"]["confirm"]["default"] is False
    for name in ("move_file", "rename_file", "delete_file"):
        confirm = tools[name].input_schema["properties"]["confirm"]
        assert confirm["default"] is False
        assert confirm["type"] == "boolean"
        assert tools[name].annotations.destructive_hint is True

    for name in PHASE3_TOOL_NAMES:
        tool = tools[name]
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.idempotent_hint is True
        assert tool.annotations.open_world_hint is False
        properties = tool.input_schema.get("properties", {})
        assert set(properties) == allowed_phase3_arguments[name]
        assert not (set(properties) & {"command", "cmd", "shell", "exec", "terminate", "kill"})

    for name in PHASE4_TOOL_NAMES:
        tool = tools[name]
        assert tool.annotations is not None
        # Phase 4: most are read-only (except launch_application)
        if name == "launch_application":
            assert tool.annotations.read_only_hint is False
            assert tool.annotations.destructive_hint is False
            assert tool.annotations.idempotent_hint is False
            assert tool.annotations.open_world_hint is False
        else:
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.destructive_hint is False
            assert tool.annotations.idempotent_hint is True
            assert tool.annotations.open_world_hint is False
        properties = tool.input_schema.get("properties", {})
        # Phase 4 tools have varied arguments; verify no forbidden fields
        forbidden = {"command", "cmd", "shell", "exec", "terminate", "kill"}
        assert not (set(properties) & forbidden)


allowed_phase3_arguments = {
    "get_cpu_usage": {"per_cpu"},
    "get_memory_usage": set(),
    "get_disk_usage": set(),
    "get_running_processes": {
        "name_contains",
        "user_contains",
        "status",
        "pid",
        "limit",
        "offset",
    },
    "get_process_details": {"pid"},
    "get_network_interfaces": set(),
    "get_network_connections": {
        "kind",
        "status",
        "pid",
        "local_port",
        "limit",
        "offset",
    },
    "get_battery_status": set(),
    "get_os_information": set(),
    "get_system_uptime": set(),
    "get_installed_applications": set(),
    "get_system_health_summary": set(),
}


@pytest.mark.anyio
async def test_localpilot_health_returns_liveness_metadata(server) -> None:
    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("localpilot_health", {})

    data = assert_success(result)
    assert data["status"] == "healthy"
    assert data["server_name"] == "LocalPilot"
    assert data["version"] == __version__
    assert data["transport"] == "stdio"
    assert data["uptime_seconds"] >= 0
    checked_at = datetime.fromisoformat(data["checked_at"])
    assert checked_at.tzinfo is not None


@pytest.mark.anyio
async def test_get_system_info_returns_live_psutil_metrics(server) -> None:
    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert data["hostname"]
    assert data["os_name"] == "Windows"
    assert data["architecture"]
    assert datetime.fromisoformat(data["boot_time"]).tzinfo is not None
    assert data["uptime_seconds"] >= 0

    cpu = data["cpu"]
    assert cpu["logical_cores"] >= 1
    assert 0 <= cpu["utilization_percent"] <= 100
    assert cpu["frequency_mhz"] is None or cpu["frequency_mhz"] > 0

    memory = data["memory"]
    assert memory["total_bytes"] > 0
    assert memory["available_bytes"] >= 0
    assert memory["used_bytes"] == memory["total_bytes"] - memory["available_bytes"]
    assert memory["swap_total_bytes"] >= 0
    assert 0 <= memory["percent_used"] <= 100
    assert 0 <= memory["swap_percent_used"] <= 100

    assert isinstance(data["disks"], list)
    for disk in data["disks"]:
        assert disk["device"]
        assert disk["mountpoint"]
        assert disk["total_bytes"] > 0
        assert disk["used_bytes"] >= 0
        assert disk["free_bytes"] >= 0
        assert 0 <= disk["percent_used"] <= 100


@pytest.mark.anyio
async def test_get_runtime_info_returns_python_and_dependency_versions(server) -> None:
    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_runtime_info", {})

    data = assert_success(result)
    assert data["server_name"] == "LocalPilot"
    assert data["server_version"] == __version__
    assert data["phase"] == "phase-4-application-management"
    assert data["transport"] == "stdio"
    assert data["python_version"]
    assert data["python_implementation"]
    assert data["platform_system"] == "Windows"
    assert data["process_id"] > 0
    assert data["uptime_seconds"] >= 0
    assert data["config_loaded"] is False
    assert data["log_level"] == "INFO"
    assert data["dependencies"] == {
        "mcp_sdk": importlib.metadata.version("mcp"),
        "mcp_types": importlib.metadata.version("mcp-types"),
        "pydantic": importlib.metadata.version("pydantic"),
        "psutil": psutil.__version__,
    }


@pytest.mark.anyio
async def test_get_server_status_reports_tools_counts_and_safety(fast_config) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)

    async with Client(server, raise_exceptions=True) as client:
        await client.call_tool("localpilot_health", {})
        await client.call_tool("localpilot_health", {})
        await client.call_tool("get_runtime_info", {})
        result = await client.call_tool("get_server_status", {})

    data = assert_success(result)
    assert data["status"] == "running"
    assert data["server_name"] == "LocalPilot"
    assert data["version"] == __version__
    assert data["phase"] == "phase-4-application-management"
    assert data["transport"] == "stdio"
    assert data["process_id"] > 0
    assert data["uptime_seconds"] >= 0
    assert data["registered_tools"] == EXPECTED_TOOLS
    assert data["tool_count"] == 36
    expected_counts = {name: 0 for name in EXPECTED_TOOLS}
    expected_counts["localpilot_health"] = 2
    expected_counts["get_runtime_info"] = 1
    assert data["tool_call_counts"] == expected_counts
    assert data["logging"] == {
        "level": "INFO",
        "file_enabled": False,
        "stderr_enabled": True,
    }
    assert data["safety"] == {
        "stdio_only": True,
        "admin_required": False,
        "arbitrary_shell_execution": False,
        "unrestricted_filesystem_access": False,
        "network_listeners": False,
    }
    # The status call is recorded after its own snapshot is taken.
    assert state.tool_call_count("get_server_status") == 1


@pytest.mark.anyio
async def test_get_server_status_reports_file_logging_enabled(tmp_path: Path) -> None:
    config = AppConfig(
        server=ServerConfig(name="StatusTest"),
        logging=LoggingConfig(level="WARNING", file=tmp_path / "pilot.log"),
        system=SystemConfig(cpu_sample_seconds=0.0),
    )
    server = create_server(config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_server_status", {})

    data = assert_success(result)
    assert data["server_name"] == "StatusTest"
    assert data["logging"] == {
        "level": "WARNING",
        "file_enabled": True,
        "stderr_enabled": True,
    }


@pytest.mark.anyio
async def test_get_system_info_with_mocked_psutil_values(
    monkeypatch: pytest.MonkeyPatch, fast_config: AppConfig
) -> None:
    partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="D:\\", mountpoint="D:\\", fstype="NTFS", opts="rw,fixed"),
    ]
    usages = {
        "C:\\": SimpleNamespace(total=1000, used=600, free=400, percent=60.04),
        "D:\\": SimpleNamespace(total=2000, used=500, free=1500, percent=25.06),
    }
    monkeypatch.setattr(
        system_info.psutil, "cpu_count", lambda logical=True: 8 if logical else 4
    )
    monkeypatch.setattr(system_info.psutil, "cpu_percent", lambda interval=None: 37.26)
    monkeypatch.setattr(
        system_info.psutil, "cpu_freq", lambda: SimpleNamespace(current=2400.04)
    )
    monkeypatch.setattr(
        system_info.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(total=16_000_000_000, available=6_000_000_000, percent=62.5),
    )
    monkeypatch.setattr(
        system_info.psutil,
        "swap_memory",
        lambda: SimpleNamespace(total=4_000_000_000, used=1_000_000_000, percent=25.0),
    )
    monkeypatch.setattr(system_info.psutil, "boot_time", lambda: 1_700_000_000.0)
    monkeypatch.setattr(
        system_info.psutil, "disk_partitions", lambda all=False: partitions
    )
    monkeypatch.setattr(system_info.psutil, "disk_usage", lambda mount: usages[mount])
    server = create_server(fast_config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert data["cpu"] == {
        "physical_cores": 4,
        "logical_cores": 8,
        "utilization_percent": 37.3,
        "frequency_mhz": 2400.0,
    }
    assert data["memory"] == {
        "total_bytes": 16_000_000_000,
        "available_bytes": 6_000_000_000,
        "used_bytes": 10_000_000_000,
        "percent_used": 62.5,
        "swap_total_bytes": 4_000_000_000,
        "swap_used_bytes": 1_000_000_000,
        "swap_percent_used": 25.0,
    }
    assert data["disks"] == [
        {
            "device": "C:\\",
            "mountpoint": "C:\\",
            "filesystem": "NTFS",
            "total_bytes": 1000,
            "used_bytes": 600,
            "free_bytes": 400,
            "percent_used": 60.0,
        },
        {
            "device": "D:\\",
            "mountpoint": "D:\\",
            "filesystem": "NTFS",
            "total_bytes": 2000,
            "used_bytes": 500,
            "free_bytes": 1500,
            "percent_used": 25.1,
        },
    ]
    assert data["boot_time"].startswith("2023-11-14T22:13:20")


@pytest.mark.anyio
async def test_disk_collection_skips_remote_unc_optical_and_blank_mounts(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="D:\\", mountpoint="D:\\", fstype="NTFS", opts="rw,cdrom"),
        SimpleNamespace(device="Z:\\", mountpoint="Z:\\", fstype="NTFS", opts="rw,remote"),
        SimpleNamespace(
            device="\\\\server\\share", mountpoint="X:\\", fstype="NTFS", opts="rw,fixed"
        ),
        SimpleNamespace(device="E:\\", mountpoint="E:\\", fstype="", opts="rw,fixed"),
    ]
    consulted: list[str] = []

    def fake_disk_usage(mount: str):
        consulted.append(mount)
        if mount == "C:\\":
            return SimpleNamespace(total=100, used=40, free=60, percent=40.0)
        raise PermissionError("not accessible")

    monkeypatch.setattr(
        system_info.psutil, "disk_partitions", lambda all=False: partitions
    )
    monkeypatch.setattr(system_info.psutil, "disk_usage", fake_disk_usage)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.tools.system_info")
    server = create_server(fast_config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert [disk["device"] for disk in data["disks"]] == ["C:\\"]
    assert consulted == ["C:\\"]

    warnings = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.system_info"
    ]
    assert [record.getMessage() for record in warnings] == ["system_info.disk_skipped"]
    assert warnings[0].error_type == "PermissionError"


@pytest.mark.anyio
async def test_inaccessible_disk_is_skipped_with_warning(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="D:\\", mountpoint="D:\\", fstype="NTFS", opts="rw,fixed"),
    ]

    def fake_disk_usage(mount: str):
        if mount == "C:\\":
            return SimpleNamespace(total=100, used=40, free=60, percent=40.0)
        raise PermissionError("device is not ready")

    monkeypatch.setattr(
        system_info.psutil, "disk_partitions", lambda all=False: partitions
    )
    monkeypatch.setattr(system_info.psutil, "disk_usage", fake_disk_usage)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.tools.system_info")
    server = create_server(fast_config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert [disk["device"] for disk in data["disks"]] == ["C:\\"]
    warnings = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.system_info"
    ]
    assert [record.getMessage() for record in warnings] == ["system_info.disk_skipped"]
    assert warnings[0].error_type == "PermissionError"


@pytest.mark.anyio
async def test_disk_enumeration_failure_degrades_gracefully(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def fail_partitions(all=False):
        raise OSError("storage subsystem unavailable: internal-secret")

    monkeypatch.setattr(system_info.psutil, "disk_partitions", fail_partitions)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.tools.system_info")
    server = create_server(fast_config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert data["disks"] == []
    assert "internal-secret" not in json.dumps(data)
    warnings = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.system_info"
    ]
    assert [record.getMessage() for record in warnings] == ["system_info.disks_unavailable"]
    assert warnings[0].error_type == "OSError"


@pytest.mark.anyio
async def test_include_disks_false_skips_enumeration(monkeypatch: pytest.MonkeyPatch) -> None:
    config = AppConfig(
        logging=LoggingConfig(file=None),
        system=SystemConfig(cpu_sample_seconds=0.0, include_disks=False),
    )
    called: list[bool] = []

    def unexpected_partitions(all=False):
        called.append(True)
        return []

    monkeypatch.setattr(system_info.psutil, "disk_partitions", unexpected_partitions)
    server = create_server(config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert data["disks"] == []
    assert called == []


@pytest.mark.anyio
async def test_unavailable_cpu_frequency_is_reported_as_null(
    monkeypatch: pytest.MonkeyPatch, fast_config: AppConfig
) -> None:
    def unavailable():
        raise NotImplementedError("frequency not available")

    monkeypatch.setattr(system_info.psutil, "cpu_freq", unavailable)
    server = create_server(fast_config)

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    data = assert_success(result)
    assert data["cpu"]["frequency_mhz"] is None


@pytest.mark.anyio
async def test_system_info_failure_is_a_safe_tool_error(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken_memory():
        raise RuntimeError("super-secret-memory-detail")

    monkeypatch.setattr(system_info.psutil, "virtual_memory", broken_memory)
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.ERROR, logger="localpilot_mcp.tools.system_info")

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_system_info", {})

    assert result.is_error is True
    assert result.structured_content is None
    text = result.content[0].text
    assert "Unable to collect system information due to an internal error." in text
    assert "super-secret-memory-detail" not in text
    assert "RuntimeError" not in text
    assert state.tool_call_count("get_system_info") == 1

    failures = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.system_info"
        and record.getMessage() == "tool.failed"
    ]
    assert len(failures) == 1
    assert failures[0].tool == "get_system_info"
    assert failures[0].error_type == "RuntimeError"
    assert failures[0].outcome == "error"
    assert failures[0].exc_info is not None


@pytest.mark.anyio
async def test_runtime_info_failure_is_a_safe_tool_error(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken_version(distribution: str) -> str:
        raise RuntimeError("runtime-secret-detail")

    monkeypatch.setattr(runtime_info, "package_version", broken_version)
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.ERROR, logger="localpilot_mcp.tools.runtime_info")

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_runtime_info", {})

    assert result.is_error is True
    assert result.structured_content is None
    text = result.content[0].text
    assert "Unable to collect runtime information due to an internal error." in text
    assert "runtime-secret-detail" not in text
    assert state.tool_call_count("get_runtime_info") == 1
    failures = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.runtime_info"
        and record.getMessage() == "tool.failed"
    ]
    assert len(failures) == 1
    assert failures[0].error_type == "RuntimeError"


@pytest.mark.anyio
async def test_server_status_failure_is_a_safe_tool_error(
    monkeypatch: pytest.MonkeyPatch,
    fast_config: AppConfig,
    caplog: pytest.LogCaptureFixture,
) -> None:
    def broken_status(state: RuntimeState):
        raise RuntimeError("status-secret-detail")

    monkeypatch.setattr(server_status, "_collect_server_status", broken_status)
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.ERROR, logger="localpilot_mcp.tools.server_status")

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_server_status", {})

    assert result.is_error is True
    assert result.structured_content is None
    text = result.content[0].text
    assert "Unable to collect server status due to an internal error." in text
    assert "status-secret-detail" not in text
    assert state.tool_call_count("get_server_status") == 1
    failures = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.server_status"
        and record.getMessage() == "tool.failed"
    ]
    assert len(failures) == 1
    assert failures[0].error_type == "RuntimeError"


@pytest.mark.anyio
async def test_all_ten_filesystem_tools_work_through_mcp(
    fs_config, workspace: Path
) -> None:
    state = RuntimeState.create(fs_config)
    server = create_server(fs_config, state=state)

    async with Client(server, raise_exceptions=True) as client:
        created_dir = payload(
            await client.call_tool("create_directory", {"path": "notes"})
        )
        assert created_dir["created"] is True
        assert created_dir["path"] == str((workspace / "notes").resolve())

        created = payload(
            await client.call_tool(
                "create_file",
                {"path": "notes/draft.txt", "content": "first version"},
            )
        )
        assert created["created"] is True
        assert created["overwritten"] is False

        read = payload(await client.call_tool("read_file", {"path": "notes/draft.txt"}))
        assert read["content"] == "first version"
        assert read["encoding"] == "utf-8"

        metadata = payload(
            await client.call_tool("get_file_metadata", {"path": "notes/draft.txt"})
        )
        assert metadata["kind"] == "file"
        assert metadata["supported_file_type"] is True

        listed = payload(await client.call_tool("list_directory", {"path": "notes"}))
        assert [entry["name"] for entry in listed["entries"]] == ["draft.txt"]

        found = payload(
            await client.call_tool(
                "search_files", {"query": "*.txt", "path": "notes", "recursive": False}
            )
        )
        assert [match["name"] for match in found["matches"]] == ["draft.txt"]

        written = payload(
            await client.call_tool(
                "write_file",
                {
                    "path": "notes/draft.txt",
                    "content": "second version",
                    "overwrite": True,
                    "confirm": True,
                },
            )
        )
        assert written["created"] is False
        assert written["overwritten"] is True

        moved = payload(
            await client.call_tool(
                "move_file",
                {
                    "source_path": "notes/draft.txt",
                    "destination_path": "notes/moved.txt",
                    "confirm": True,
                },
            )
        )
        assert moved["moved"] is True
        assert moved["destination_path"].endswith("moved.txt")

        renamed = payload(
            await client.call_tool(
                "rename_file",
                {
                    "path": "notes/moved.txt",
                    "new_name": "final.txt",
                    "confirm": True,
                },
            )
        )
        assert renamed["renamed"] is True
        assert renamed["destination_path"].endswith("final.txt")

        deleted = payload(
            await client.call_tool(
                "delete_file", {"path": "notes/final.txt", "confirm": True}
            )
        )
        assert deleted["deleted"] is True
        assert deleted["size_bytes"] == len("second version")

        status = payload(await client.call_tool("get_server_status", {}))

    assert not (workspace / "notes" / "final.txt").exists()
    assert status["tool_count"] == 36
    for name in (
        "list_directory",
        "search_files",
        "read_file",
        "get_file_metadata",
        "create_file",
        "write_file",
        "create_directory",
        "move_file",
        "rename_file",
        "delete_file",
    ):
        assert status["tool_call_counts"][name] == 1
    assert status["tool_call_counts"]["get_server_status"] == 0
    assert state.tool_call_count("get_server_status") == 1


@pytest.mark.anyio
async def test_filesystem_tool_rejections_are_safe_and_do_not_mutate(
    fs_config, workspace: Path, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    state = RuntimeState.create(fs_config)
    server = create_server(fs_config, state=state)
    (workspace / "existing.txt").write_text("original", encoding="utf-8")
    outside = tmp_path / "outside.txt"
    outside.write_text("outside-secret", encoding="utf-8")
    caplog.set_level(logging.WARNING, logger="localpilot_mcp")

    cases: list[tuple[str, dict, str]] = [
        (
            "create_file",
            {"path": "../escaped.txt", "content": "content-secret"},
            "invalid_path",
        ),
        ("read_file", {"path": "../outside.txt"}, "invalid_path"),
        (
            "read_file",
            {"path": str(outside.resolve())},
            "path_outside_roots",
        ),
        (
            "create_file",
            {"path": "existing.txt", "content": "content-secret"},
            "already_exists",
        ),
        (
            "write_file",
            {"path": "existing.txt", "content": "content-secret", "overwrite": True},
            "overwrite_not_confirmed",
        ),
        (
            "write_file",
            {"path": "existing.txt", "content": "content-secret", "confirm": True},
            "overwrite_not_confirmed",
        ),
        (
            "create_file",
            {"path": "malware.exe", "content": "content-secret"},
            "unsupported_file_type",
        ),
        (
            "create_file",
            {"path": "too-large.txt", "content": "x" * 1025},
            "file_too_large",
        ),
        (
            "delete_file",
            {"path": "existing.txt", "confirm": False},
            "confirmation_required",
        ),
        (
            "move_file",
            {
                "source_path": "existing.txt",
                "destination_path": "moved.txt",
                "confirm": False,
            },
            "confirmation_required",
        ),
        (
            "rename_file",
            {
                "path": "existing.txt",
                "new_name": "renamed.txt",
                "confirm": False,
            },
            "confirmation_required",
        ),
    ]

    async with Client(server, raise_exceptions=True) as client:
        for tool_name, arguments, _expected_code in cases:
            result = await client.call_tool(tool_name, arguments)
            text = rejected_text(result)
            assert "content-secret" not in text
            assert "outside-secret" not in text
            assert str(workspace) not in text
            assert str(tmp_path) not in text
            assert "Traceback" not in text

    # No rejected operation changed the workspace or created an outside file.
    assert (workspace / "existing.txt").read_text(encoding="utf-8") == "original"
    assert sorted(path.name for path in workspace.iterdir()) == ["existing.txt"]
    assert outside.read_text(encoding="utf-8") == "outside-secret"
    assert not (tmp_path / "escaped.txt").exists()
    assert not (workspace / "moved.txt").exists()
    assert not (workspace / "renamed.txt").exists()

    tool_rejections = [
        record
        for record in caplog.records
        if record.name.startswith("localpilot_mcp.tools.")
        and record.getMessage() == "tool.rejected"
    ]
    assert [record.tool for record in tool_rejections] == [
        tool_name for tool_name, _, _ in cases
    ]
    assert [record.error_code for record in tool_rejections] == [
        expected for _, _, expected in cases
    ]
    assert all(record.outcome == "denied" for record in tool_rejections)
    assert all(record.duration_ms >= 0 for record in tool_rejections)
    for record in tool_rejections:
        assert not hasattr(record, "content")

    for tool_name in {name for name, _, _ in cases}:
        assert state.tool_call_count(tool_name) >= 1


@pytest.mark.anyio
async def test_unexpected_filesystem_tool_failure_is_sanitized(
    fs_config,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    state = RuntimeState.create(fs_config)
    server = create_server(fs_config, state=state)
    secret_detail = "backend-secret-detail-C:\\private\\path"

    def broken_read_file(path: str):
        raise RuntimeError(secret_detail)

    monkeypatch.setattr(state.filesystem, "read_file", broken_read_file)
    caplog.set_level(logging.ERROR, logger="localpilot_mcp.tools.filesystem_read")

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("read_file", {"path": "anything.txt"})

    text = rejected_text(result)
    assert "Filesystem operation failed due to an internal error." in text
    assert "backend-secret-detail" not in text
    assert "RuntimeError" not in text
    assert "private" not in text
    assert state.tool_call_count("read_file") == 1

    failures = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.tools.filesystem_read"
        and record.getMessage() == "tool.failed"
    ]
    assert len(failures) == 1
    assert failures[0].tool == "read_file"
    assert failures[0].error_type == "RuntimeError"
    assert failures[0].outcome == "error"
    assert failures[0].exc_info is not None


@pytest.mark.anyio
async def test_system_security_guardrails() -> None:
    """Static guardrails: source must not import forbidden modules."""


    import ast
    from pathlib import Path

    SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "localpilot_mcp"

    FORBIDDEN_TOP_LEVEL_IMPORTS = frozenset(
        {
            "anyio",
            "asyncio",
            "ftplib",
            "http",
            "httpx",
            "httpx2",
            "requests",
            "smtplib",
            "socket",
            "socketserver",
            "subprocess",
            "telnetlib",
            "urllib",
            "webbrowser",
        }
    )

    def _imported_roots(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        roots: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                roots.add(node.module.split(".")[0])
        return roots

    def test_server_source_never_directly_imports_network_or_shell_modules() -> None:
        offenders: dict[str, list[str]] = {}
        source_files = sorted(SOURCE_ROOT.rglob("*.py"))
        assert source_files, "expected LocalPilot source files"
        for source_file in source_files:
            bad = sorted(_imported_roots(source_file) & FORBIDDEN_TOP_LEVEL_IMPORTS)
            if bad:
                offenders[str(source_file.relative_to(SOURCE_ROOT))] = bad
        assert offenders == {}

    def test_server_source_never_calls_print_except_for_cli_startup_errors() -> None:
        offenders: list[str] = []
        source_files = sorted(SOURCE_ROOT.rglob("*.py"))
        for source_file in source_files:
            tree = ast.parse(source_file.read_text(encoding="utf-8"), filename=str(source_file))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Name)
                    and node.func.id == "print"
                ):
                    relative = source_file.relative_to(SOURCE_ROOT).as_posix()
                    if relative != "server.py":
                        offenders.append(f"{relative}:{node.lineno}")
                    elif not node.keywords or not any(
                        keyword.arg == "file"
                        and isinstance(keyword.value, ast.Attribute)
                        and keyword.value.attr == "stderr"
                        for keyword in node.keywords
                    ):
                        offenders.append(f"{relative}:{node.lineno}:non-stderr-print")
        assert offenders == []


def payload(result) -> dict:
    assert result.is_error is False
    assert result.structured_content is not None
    assert json.loads(result.content[0].text) == result.structured_content
    return result.structured_content


def rejected_text(result) -> str:
    assert result.is_error is True
    assert result.structured_content is None
    assert result.content and result.content[0].text
    return result.content[0].text