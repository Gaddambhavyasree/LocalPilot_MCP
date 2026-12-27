"""In-memory MCP tool contract and behavior tests for the Phase 3 tools."""

from __future__ import annotations

import json
import logging
from types import SimpleNamespace

import psutil
import pytest
from mcp import Client

from localpilot_mcp import system_service
from localpilot_mcp.config import SystemConfig
from localpilot_mcp.errors import SystemServiceError
from localpilot_mcp.runtime import RuntimeState
from localpilot_mcp.server import create_server
from localpilot_mcp.system_models import (
    BatteryStatusReport,
    CpuUsageReport,
    DiskUsageEntry,
    DiskUsageReport,
    InstalledApplication,
    InstalledApplicationsReport,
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
from localpilot_mcp.tools import PHASE3_TOOL_NAMES
from localpilot_mcp.tools.common import utc_now

PHASE3_TOOLS = list(PHASE3_TOOL_NAMES)
MAX_PROCESS_LIMIT = system_service.MAX_PROCESS_LIMIT
MAX_CONNECTION_LIMIT = system_service.MAX_CONNECTION_LIMIT
MAX_OFFSET = system_service.MAX_OFFSET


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


def make_state(**overrides) -> RuntimeState:
    config = dict(cpu_sample_seconds=0.0, include_disks=True)
    config.update(overrides)
    return RuntimeState.create(
        __import__("localpilot_mcp.config", fromlist=["AppConfig"]).AppConfig(
            system=SystemConfig(**config)
        )
    )


# ----------------------------------------------------------------- Schema
@pytest.mark.anyio
async def test_phase3_tool_schemas_expose_defaults_and_bounds(fast_config) -> None:
    server = create_server(fast_config)
    async with Client(server, raise_exceptions=True) as client:
        listed = await client.list_tools()
    by_name = {tool.name: tool for tool in listed.tools}
    assert PHASE3_TOOLS == [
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
    ]
    schemas = {name: by_name[name].input_schema for name in PHASE3_TOOLS}

    cpu = schemas["get_cpu_usage"]["properties"]["per_cpu"]
    assert cpu["default"] is False
    assert cpu["type"] == "boolean"

    for name in (
        "get_memory_usage",
        "get_disk_usage",
        "get_network_interfaces",
        "get_battery_status",
        "get_os_information",
        "get_system_uptime",
        "get_installed_applications",
        "get_system_health_summary",
    ):
        assert schemas[name].get("properties", {}) == {}

    processes = schemas["get_running_processes"]["properties"]
    assert set(processes) == {
        "name_contains",
        "user_contains",
        "status",
        "pid",
        "limit",
        "offset",
    }
    assert processes["limit"]["default"] == system_service.DEFAULT_PROCESS_LIMIT
    assert processes["limit"]["minimum"] == 1
    assert processes["limit"]["maximum"] == MAX_PROCESS_LIMIT
    assert processes["offset"]["default"] == 0
    assert processes["offset"]["minimum"] == 0
    assert processes["offset"]["maximum"] == MAX_OFFSET
    assert processes["pid"]["default"] is None
    assert processes["pid"]["anyOf"][0]["minimum"] == 1
    assert processes["pid"]["anyOf"][0]["maximum"] == system_service.MAX_PID
    assert processes["name_contains"]["default"] is None
    assert processes["name_contains"]["anyOf"][0]["minLength"] == 1
    assert processes["name_contains"]["anyOf"][0]["maxLength"] == (
        system_service.MAX_FILTER_LENGTH
    )
    assert schemas["get_running_processes"].get("required", []) == []

    details = schemas["get_process_details"]
    assert list(details["properties"]) == ["pid"]
    assert details["required"] == ["pid"]
    assert details["properties"]["pid"]["minimum"] == 1
    assert details["properties"]["pid"]["maximum"] == system_service.MAX_PID

    connections = schemas["get_network_connections"]["properties"]
    assert set(connections) == {"kind", "status", "pid", "local_port", "limit", "offset"}
    assert connections["kind"]["default"] == "inet"
    assert connections["kind"]["enum"] == ["inet", "tcp", "udp", "all"]
    assert connections["limit"]["default"] == system_service.DEFAULT_CONNECTION_LIMIT
    assert connections["limit"]["minimum"] == 1
    assert connections["limit"]["maximum"] == MAX_CONNECTION_LIMIT
    assert connections["offset"]["default"] == 0
    assert connections["offset"]["minimum"] == 0
    assert connections["offset"]["maximum"] == MAX_OFFSET
    assert connections["pid"]["default"] is None
    assert connections["pid"]["anyOf"][0]["minimum"] == 1
    assert connections["pid"]["anyOf"][0]["maximum"] == system_service.MAX_PID
    assert connections["local_port"]["anyOf"][0]["minimum"] == 0
    assert connections["local_port"]["anyOf"][0]["maximum"] == 65535
    assert connections["status"]["anyOf"][0]["minLength"] == 1
    assert connections["status"]["anyOf"][0]["maxLength"] == (
        system_service.MAX_STATUS_FILTER_LENGTH
    )
    assert schemas["get_network_connections"].get("required", []) == []


# ------------------------------------------------------- Tool -> service map
@pytest.mark.anyio
async def test_phase3_tools_forward_arguments_and_return_structured_json(
    fast_config, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    calls: list[tuple[str, dict]] = []

    cpu_report = CpuUsageReport(
        collected_at=utc_now(),
        logical_cores=8,
        physical_cores=4,
        utilization_percent=12.5,
        per_cpu_percent=[10.0, 15.0],
        frequency_mhz=2400.0,
        sample_seconds=0.0,
    )
    memory_report = MemoryUsageReport(
        collected_at=utc_now(),
        total_bytes=1000,
        available_bytes=400,
        used_bytes=600,
        free_bytes=400,
        percent_used=60.0,
        swap_total_bytes=100,
        swap_used_bytes=10,
        swap_free_bytes=90,
        swap_percent_used=10.0,
    )
    disk_report = DiskUsageReport(
        collected_at=utc_now(),
        collection_enabled=True,
        status="ok",
        disks=[
            DiskUsageEntry(
                device="C:\\",
                mountpoint="C:\\",
                filesystem="NTFS",
                total_bytes=100,
                used_bytes=50,
                free_bytes=50,
                percent_used=50.0,
            )
        ],
        disk_count=1,
    )
    process_report = ProcessListReport(
        collected_at=utc_now(),
        status="ok",
        filters=ProcessFilters(name_contains="py", user_contains="bhav", status="running", pid=None),
        total_processes_scanned=5,
        total_matches=2,
        offset=1,
        limit=1,
        returned_count=1,
        has_more=False,
        processes=[
            ProcessSummary(
                pid=42,
                name="python.exe",
                username="BHAV",
                status="running",
                cpu_percent=1.2,
                memory_percent=3.4,
                rss_bytes=1000,
                num_threads=2,
            )
        ],
    )
    details_report = ProcessDetailsReport(
        collected_at=utc_now(),
        pid=42,
        found=True,
        accessible=True,
        inspection_status="ok",
        name="python.exe",
        command_line=["python.exe", "--token=[REDACTED]"],
        command_line_redacted=True,
        command_line_truncated=False,
    )
    interfaces_report = NetworkInterfacesReport(
        collected_at=utc_now(),
        status="ok",
        interface_count=1,
        interfaces=[
            NetworkInterface(
                name="Ethernet",
                is_up=True,
                status="up",
                speed_mbps=1000.0,
                mtu=1500,
                addresses=[
                    NetworkAddress(
                        family="IPv4",
                        address="192.168.1.2",
                        netmask="255.255.255.0",
                        broadcast="192.168.1.255",
                    )
                ],
            )
        ],
    )
    connections_report = NetworkConnectionsReport(
        collected_at=utc_now(),
        kind="tcp",
        status="ok",
        filters=NetworkConnectionFilters(status="LISTEN", pid=42, local_port=8080),
        total_connections=3,
        total_matches=1,
        offset=0,
        limit=5,
        returned_count=1,
        has_more=False,
        connections=[
            NetworkConnection(
                family="IPv4",
                type="tcp",
                local_address="127.0.0.1",
                local_port=8080,
                remote_address="",
                remote_port=None,
                status="LISTEN",
                pid=42,
            )
        ],
    )
    battery_report = BatteryStatusReport(
        collected_at=utc_now(),
        status="ok",
        available=True,
        percent=77.0,
        plugged_in=False,
        power_source="battery",
        seconds_left=3600,
    )
    os_report = OsInformationReport(
        collected_at=utc_now(),
        hostname="host",
        os_name="Windows",
        os_release="11",
        os_version="10.0.26100",
        architecture="AMD64",
        is_windows=True,
        registry_status="ok",
        windows_product_name="Windows 11 Pro",
        windows_display_version="24H2",
        windows_build="26100",
        windows_ubr=1742,
        windows_edition_id="Professional",
        windows_installation_type="Client",
    )
    uptime_report = SystemUptimeReport(
        collected_at=utc_now(),
        status="ok",
        boot_time=utc_now(),
        uptime_seconds=90.0,
        uptime_hours=0.025,
        uptime_days=0.001,
    )
    apps_report = InstalledApplicationsReport(
        collected_at=utc_now(),
        status="ok",
        applications=[InstalledApplication(name="App", version="1.0")],
        application_count=1,
        truncated=False,
    )
    health_report = SystemHealthSummaryReport(
        collected_at=utc_now(),
        overall_status="healthy",
        issues=[],
        cpu={"status": "healthy", "utilization_percent": 12.5},
        memory={"status": "healthy", "percent_used": 60.0, "swap_percent_used": 10.0},
        disks={
            "status": "healthy",
            "collection_enabled": True,
            "disk_count": 1,
            "max_percent_used": 50.0,
        },
        battery={
            "status": "healthy",
            "available": True,
            "percent": 77.0,
            "plugged_in": False,
        },
        uptime_seconds=90.0,
        process_count=5,
        network_interface_count=1,
        network_interfaces_up=1,
    )

    def recorder(name, result):
        def fake(*args, **kwargs):
            recorded = dict(kwargs)
            if args:
                recorded["_positional"] = list(args)
            calls.append((name, recorded))
            return result

        return fake

    monkeypatch.setattr(state.system, "get_cpu_usage", recorder("get_cpu_usage", cpu_report))
    monkeypatch.setattr(
        state.system, "get_memory_usage", recorder("get_memory_usage", memory_report)
    )
    monkeypatch.setattr(
        state.system, "get_disk_usage", recorder("get_disk_usage", disk_report)
    )
    monkeypatch.setattr(
        state.system,
        "get_running_processes",
        recorder("get_running_processes", process_report),
    )
    monkeypatch.setattr(
        state.system, "get_process_details", recorder("get_process_details", details_report)
    )
    monkeypatch.setattr(
        state.system,
        "get_network_interfaces",
        recorder("get_network_interfaces", interfaces_report),
    )
    monkeypatch.setattr(
        state.system,
        "get_network_connections",
        recorder("get_network_connections", connections_report),
    )
    monkeypatch.setattr(
        state.system, "get_battery_status", recorder("get_battery_status", battery_report)
    )
    monkeypatch.setattr(
        state.system, "get_os_information", recorder("get_os_information", os_report)
    )
    monkeypatch.setattr(
        state.system, "get_system_uptime", recorder("get_system_uptime", uptime_report)
    )
    monkeypatch.setattr(
        state.system,
        "get_installed_applications",
        recorder("get_installed_applications", apps_report),
    )
    monkeypatch.setattr(
        state.system,
        "get_system_health_summary",
        recorder("get_system_health_summary", health_report),
    )

    caplog.set_level(logging.INFO, logger="localpilot_mcp")
    async with Client(server, raise_exceptions=True) as client:
        results = {}
        for name in PHASE3_TOOLS:
            arguments: dict = {}
            if name == "get_cpu_usage":
                arguments = {"per_cpu": True}
            elif name == "get_running_processes":
                arguments = {
                    "name_contains": "py",
                    "user_contains": "bhav",
                    "status": "running",
                    "limit": 1,
                    "offset": 1,
                }
            elif name == "get_process_details":
                arguments = {"pid": 42}
            elif name == "get_network_connections":
                arguments = {
                    "kind": "tcp",
                    "status": "listen",
                    "pid": 42,
                    "local_port": 8080,
                    "limit": 5,
                    "offset": 0,
                }
            results[name] = await client.call_tool(name, arguments)

    assert [name for name, _ in calls] == PHASE3_TOOLS
    forwarded = dict(calls)
    assert forwarded["get_cpu_usage"] == {"per_cpu": True}
    assert forwarded["get_memory_usage"] == {}
    assert forwarded["get_disk_usage"] == {}
    assert forwarded["get_running_processes"] == {
        "name_contains": "py",
        "user_contains": "bhav",
        "status": "running",
        "pid": None,
        "limit": 1,
        "offset": 1,
    }
    assert forwarded["get_process_details"] == {"_positional": [42]}
    assert forwarded["get_network_interfaces"] == {}
    assert forwarded["get_network_connections"] == {
        "kind": "tcp",
        "status": "listen",
        "pid": 42,
        "local_port": 8080,
        "limit": 5,
        "offset": 0,
    }
    for name in (
        "get_battery_status",
        "get_os_information",
        "get_system_uptime",
        "get_installed_applications",
        "get_system_health_summary",
    ):
        assert forwarded[name] == {}

    assert payload(results["get_cpu_usage"])["per_cpu_percent"] == [10.0, 15.0]
    assert payload(results["get_memory_usage"])["percent_used"] == 60.0
    assert payload(results["get_disk_usage"])["disk_count"] == 1
    assert payload(results["get_running_processes"])["returned_count"] == 1
    assert payload(results["get_process_details"])["command_line"] == [
        "python.exe",
        "--token=[REDACTED]",
    ]
    assert payload(results["get_network_interfaces"])["interface_count"] == 1
    assert payload(results["get_network_connections"])["kind"] == "tcp"
    assert payload(results["get_battery_status"])["power_source"] == "battery"
    assert payload(results["get_os_information"])["windows_build"] == "26100"
    assert payload(results["get_system_uptime"])["uptime_seconds"] == 90.0
    assert payload(results["get_installed_applications"])["application_count"] == 1
    assert payload(results["get_system_health_summary"])["overall_status"] == "healthy"

    # Every success is counted and logged with safe structured fields.
    for name in PHASE3_TOOLS:
        assert state.tool_call_count(name) == 1
    completed = [
        record
        for record in caplog.records
        if record.name.startswith("localpilot_mcp.tools.")
        and record.getMessage() == "tool.completed"
    ]
    assert [record.tool for record in completed] == PHASE3_TOOLS
    assert all(record.outcome == "ok" for record in completed)
    assert all(record.duration_ms >= 0 for record in completed)


# --------------------------------------------- Real behavior through tools
@pytest.mark.anyio
async def test_process_tools_filter_paginate_and_redact_through_mcp(
    fast_config, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    attrs_seen: list = []

    infos = [
        {
            "pid": 20,
            "name": "beta.exe",
            "username": "CORP\\Beta",
            "status": "running",
            "cpu_percent": 2.0,
            "memory_percent": 3.0,
            "memory_info": SimpleNamespace(rss=200),
            "num_threads": 2,
            "create_time": 1_700_000_000.0,
        },
        {
            "pid": 10,
            "name": "alpha.exe",
            "username": "CORP\\Alpha",
            "status": "sleeping",
            "cpu_percent": 0.0,
            "memory_percent": 1.0,
            "memory_info": SimpleNamespace(rss=100),
            "num_threads": 1,
            "create_time": 1_700_000_000.0,
        },
        {
            "pid": 30,
            "name": "alpha-helper.exe",
            "username": "CORP\\Alpha",
            "status": "running",
            "cpu_percent": 4.0,
            "memory_percent": 2.0,
            "memory_info": SimpleNamespace(rss=300),
            "num_threads": 3,
            "create_time": 1_700_000_000.0,
        },
    ]

    def fake_iter(attrs=None, ad_value=None):
        attrs_seen.append((attrs, ad_value))
        return [SimpleNamespace(info=info) for info in infos]

    monkeypatch.setattr(system_service.psutil, "process_iter", fake_iter)

    class FakeProcess:
        def name(self):
            return "alpha.exe"

        def username(self):
            return "CORP\\Alpha"

        def status(self):
            return "running"

        def exe(self):
            return "C:\\Apps\\alpha.exe"

        def cwd(self):
            return "C:\\Work"

        def cmdline(self):
            return [
                "alpha.exe",
                "--password",
                "tool-secret-password",
                "--api-key=tool-secret-key",
                "TOKEN=tool-secret-token",
                "https://user:tool-secret-url@example.test/a?token=tool-secret-query",
            ]

        def create_time(self):
            return 1_700_000_000.0

        def cpu_percent(self, interval=None):
            return 1.5

        def cpu_times(self):
            return SimpleNamespace(user=1.0, system=0.5)

        def memory_info(self):
            return SimpleNamespace(rss=100, vms=200)

        def memory_percent(self):
            return 1.0

        def num_threads(self):
            return 2

        def num_handles(self):
            return 10

        def nice(self):
            return 0

        def io_counters(self):
            return SimpleNamespace(read_bytes=10, write_bytes=20)

        def environ(self):
            raise AssertionError("environ must never be accessed")

        def open_files(self):
            raise AssertionError("open_files must never be accessed")

        def connections(self, kind=None):
            raise AssertionError("connections must never be accessed")

    monkeypatch.setattr(
        system_service.psutil,
        "Process",
        lambda pid: FakeProcess()
        if pid == 10
        else (_ for _ in ()).throw(psutil.NoSuchProcess(pid)),
    )

    async with Client(server, raise_exceptions=True) as client:
        first = payload(
            await client.call_tool(
                "get_running_processes",
                {"name_contains": "alpha", "limit": 1, "offset": 0},
            )
        )
        second = payload(
            await client.call_tool(
                "get_running_processes",
                {"name_contains": "alpha", "limit": 1, "offset": 1},
            )
        )
        running_alpha = payload(
            await client.call_tool(
                "get_running_processes",
                {"name_contains": "alpha", "status": "RUNNING", "limit": 10},
            )
        )
        by_user = payload(
            await client.call_tool(
                "get_running_processes", {"user_contains": "alpha", "limit": 10}
            )
        )
        by_pid = payload(
            await client.call_tool("get_running_processes", {"pid": 20})
        )
        details = payload(await client.call_tool("get_process_details", {"pid": 10}))

        missing = payload(await client.call_tool("get_process_details", {"pid": 999}))
        monkeypatch.setattr(
            system_service.psutil,
            "Process",
            lambda pid: (_ for _ in ()).throw(psutil.AccessDenied(pid)),
        )
        denied = payload(await client.call_tool("get_process_details", {"pid": 4}))

    assert attrs_seen
    for attrs, ad_value in attrs_seen:
        assert ad_value is None
        assert set(attrs) == {
            "pid",
            "name",
            "username",
            "status",
            "cpu_percent",
            "memory_percent",
            "memory_info",
            "num_threads",
            "create_time",
        }
        assert not (set(attrs) & {"cmdline", "environ", "connections"})

    assert first["status"] == "ok"
    assert first["total_matches"] == 2
    assert first["returned_count"] == 1
    assert first["has_more"] is True
    assert first["next_offset"] == 1
    assert [item["pid"] for item in first["processes"]] == [10]
    assert first["filters"]["name_contains"] == "alpha"
    assert first["processes"][0]["name"] == "alpha.exe"
    assert "command_line" not in first["processes"][0]
    assert "environ" not in first["processes"][0]

    assert second["offset"] == 1
    assert [item["pid"] for item in second["processes"]] == [30]
    assert second["has_more"] is False
    assert second["next_offset"] is None
    assert second["returned_count"] == 1

    assert [item["pid"] for item in running_alpha["processes"]] == [30]
    assert running_alpha["filters"]["status"] == "RUNNING"
    assert running_alpha["total_processes_scanned"] == 3
    assert by_user["total_matches"] == 2
    assert {item["pid"] for item in by_user["processes"]} == {10, 30}
    assert [item["pid"] for item in by_pid["processes"]] == [20]
    assert by_pid["filters"]["pid"] == 20

    assert details["pid"] == 10
    assert details["found"] is True
    assert details["accessible"] is True
    assert details["inspection_status"] == "ok"
    assert details["command_line_redacted"] is True
    assert details["command_line_truncated"] is False
    assert details["command_line"][0:3] == ["alpha.exe", "--password", "[REDACTED]"]
    assert details["command_line"][3] == "--api-key=[REDACTED]"
    assert details["command_line"][4] == "TOKEN=[REDACTED]"
    assert details["command_line"][5] == (
        "https://[REDACTED]@example.test/a?token=[REDACTED]"
    )
    serialized = json.dumps(details)
    for secret in (
        "tool-secret-password",
        "tool-secret-key",
        "tool-secret-token",
        "tool-secret-url",
        "tool-secret-query",
    ):
        assert secret not in serialized
    assert "environ" not in details

    assert missing["found"] is False
    assert missing["accessible"] is False
    assert missing["inspection_status"] == "not_found"
    assert missing["command_line"] == []
    assert denied["found"] is True
    assert denied["accessible"] is False
    assert denied["inspection_status"] == "access_denied"
    assert denied["name"] is None
    assert denied["command_line"] == []


@pytest.mark.anyio
async def test_network_connection_tool_filters_paginates_and_hides_fd_through_mcp(
    fast_config, monkeypatch: pytest.MonkeyPatch
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    seen: list[str] = []

    def connection(family, kind, laddr, raddr, status, pid, fd):
        return SimpleNamespace(
            family=SimpleNamespace(name=family),
            type=SimpleNamespace(name=kind),
            laddr=laddr,
            raddr=raddr,
            status=status,
            pid=pid,
            fd=fd,
        )

    raw_connections = [
        connection(
            "AF_INET",
            "SOCK_STREAM",
            SimpleNamespace(ip="127.0.0.1", port=8080),
            (),
            "LISTEN",
            200,
            4242,
        ),
        connection(
            "AF_INET6",
            "SOCK_STREAM",
            SimpleNamespace(ip="::1", port=8080),
            SimpleNamespace(ip="::1", port=50000),
            "ESTABLISHED",
            100,
            4243,
        ),
        connection(
            "AF_INET",
            "SOCK_DGRAM",
            SimpleNamespace(ip="0.0.0.0", port=5353),
            SimpleNamespace(ip="", port=0),
            "NONE",
            None,
            4244,
        ),
    ]

    def fake_connections(kind="inet"):
        seen.append(kind)
        return raw_connections

    monkeypatch.setattr(system_service.psutil, "net_connections", fake_connections)

    async with Client(server, raise_exceptions=True) as client:
        page_one = payload(
            await client.call_tool("get_network_connections", {"limit": 2, "offset": 0})
        )
        page_two = payload(
            await client.call_tool("get_network_connections", {"limit": 2, "offset": 2})
        )
        listen = payload(
            await client.call_tool(
                "get_network_connections", {"kind": "tcp", "status": "listen"}
            )
        )
        by_pid = payload(
            await client.call_tool(
                "get_network_connections", {"kind": "udp", "pid": 100, "limit": 10}
            )
        )
        by_port = payload(
            await client.call_tool("get_network_connections", {"local_port": 8080})
        )
        empty = payload(
            await client.call_tool(
                "get_network_connections", {"status": "CLOSE_WAIT"}
            )
        )
        monkeypatch.setattr(
            system_service.psutil,
            "net_connections",
            lambda kind="inet": (_ for _ in ()).throw(psutil.AccessDenied(0)),
        )
        denied = payload(await client.call_tool("get_network_connections", {}))

    assert seen == ["inet", "inet", "tcp", "udp", "inet", "inet"]
    assert page_one["kind"] == "inet"
    assert page_one["status"] == "ok"
    assert page_one["total_connections"] == 3
    assert page_one["total_matches"] == 3
    assert page_one["limit"] == 2
    assert page_one["offset"] == 0
    assert page_one["returned_count"] == 2
    assert page_one["has_more"] is True
    assert page_one["next_offset"] == 2
    assert page_two["returned_count"] == 1
    assert page_two["has_more"] is False
    assert page_two["next_offset"] is None
    combined = page_one["connections"] + page_two["connections"]
    assert [item["pid"] for item in combined] == [None, 100, 200]
    assert combined[0]["remote_port"] == 0
    assert combined[0]["local_port"] == 5353
    assert combined[0]["type"] == "udp"
    assert combined[1]["family"] == "IPv6"
    assert combined[1]["status"] == "ESTABLISHED"
    assert combined[2]["status"] == "LISTEN"
    serialized = json.dumps({"one": page_one, "two": page_two})
    assert '"fd"' not in serialized
    assert "4242" not in serialized
    assert "4243" not in serialized

    assert listen["kind"] == "tcp"
    assert listen["filters"]["status"] == "LISTEN"
    assert [item["pid"] for item in listen["connections"]] == [200]
    assert by_pid["filters"] == {"status": None, "pid": 100, "local_port": None}
    assert len(by_pid["connections"]) == 1
    assert by_pid["connections"][0]["pid"] == 100
    assert by_pid["connections"][0]["type"] == "tcp"
    assert by_port["total_matches"] == 2
    assert {item["local_port"] for item in by_port["connections"]} == {8080}
    assert empty["connections"] == []
    assert empty["returned_count"] == 0
    assert denied["status"] == "access_denied"
    assert denied["connections"] == []
    assert denied["total_connections"] == 0


# --------------------------------------------------- Safe error handling
@pytest.mark.anyio
async def test_phase3_tool_rejections_and_service_settings_are_safe(
    fast_config, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp")

    def broken_memory():
        raise SystemServiceError(
            "Memory usage is unavailable on this system.", code="system_unavailable"
        )

    monkeypatch.setattr(state.system, "get_memory_usage", broken_memory)

    async with Client(server, raise_exceptions=True) as client:
        text = rejected_text(await client.call_tool("get_memory_usage", {}))
        schema_errors = {}
        for tool_name, arguments in [
            ("get_running_processes", {"limit": 0}),
            ("get_running_processes", {"limit": MAX_PROCESS_LIMIT + 1}),
            ("get_running_processes", {"offset": -1}),
            ("get_running_processes", {"offset": MAX_OFFSET + 1}),
            ("get_running_processes", {"name_contains": ""}),
            ("get_running_processes", {"pid": 0}),
            ("get_process_details", {"pid": 0}),
            ("get_process_details", {}),
            ("get_network_connections", {"kind": "unix"}),
            ("get_network_connections", {"pid": 0}),
            ("get_network_connections", {"local_port": -1}),
            ("get_network_connections", {"local_port": 65536}),
            ("get_network_connections", {"limit": MAX_CONNECTION_LIMIT + 1}),
            ("get_cpu_usage", {"per_cpu": {"bad": 1}}),
        ]:
            result = await client.call_tool(tool_name, arguments)
            schema_errors[(tool_name, json.dumps(arguments, sort_keys=True))] = rejected_text(
                result
            )

        # Arguments that satisfy the schema but fail service-level validation
        # are rejected safely by the tool executor.
        bad_status = rejected_text(
            await client.call_tool(
                "get_network_connections", {"status": "bad state!"}
            )
        )
        blank_filter = rejected_text(
            await client.call_tool("get_running_processes", {"name_contains": " "})
        )

    assert text.endswith(": Memory usage is unavailable on this system.")
    assert "Traceback" not in text
    assert bad_status.endswith(
        ": status must contain only letters, digits, underscores or hyphens."
    )
    assert blank_filter.endswith(": name_contains must not be empty.")
    assert state.tool_call_count("get_memory_usage") == 1
    assert state.tool_call_count("get_network_connections") == 1
    assert state.tool_call_count("get_running_processes") == 1
    service_rejections = [
        record
        for record in caplog.records
        if record.getMessage() == "tool.rejected"
    ]
    assert [(record.tool, record.error_code) for record in service_rejections] == [
        ("get_memory_usage", "system_unavailable"),
        ("get_network_connections", "invalid_filter"),
        ("get_running_processes", "invalid_filter"),
    ]
    assert all(record.outcome == "denied" for record in service_rejections)

    # Schema validation stops invalid arguments before any handler runs.
    assert all("validation error" in message for message in schema_errors.values())
    assert state.tool_call_count("get_process_details") == 0
    assert state.tool_call_count("get_cpu_usage") == 0
    assert state.tool_call_count("get_running_processes") == 1
    assert state.tool_call_count("get_network_connections") == 1


@pytest.mark.anyio
async def test_phase3_service_validation_reaches_tool_as_safe_error(
    fast_config, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A SystemServiceError raised below the tool layer is reported without details."""

    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp")

    def invalid_call(**kwargs):
        # Bypass the service's own validator to prove the tool layer sanitizes it.
        raise SystemServiceError(
            "name_contains must be between 1 and 128 characters.", code="invalid_filter"
        )

    monkeypatch.setattr(state.system, "get_running_processes", invalid_call)

    async with Client(server, raise_exceptions=True) as client:
        text = rejected_text(
            await client.call_tool("get_running_processes", {"name_contains": " "})
        )

    assert text.endswith(
        ": name_contains must be between 1 and 128 characters."
    )
    assert state.tool_call_count("get_running_processes") == 1
    rejections = [
        record
        for record in caplog.records
        if record.getMessage() == "tool.rejected"
    ]
    assert len(rejections) == 1
    assert rejections[0].tool == "get_running_processes"
    assert rejections[0].error_code == "invalid_filter"


@pytest.mark.anyio
@pytest.mark.parametrize("tool_name", PHASE3_TOOLS)
async def test_unexpected_phase3_tool_failure_is_sanitized(
    fast_config,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    tool_name: str,
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    secret_detail = "internal-secret-detail-C:\\private\\path"

    def explode(*args, **kwargs):
        raise RuntimeError(secret_detail)

    service_attr = {
        "get_cpu_usage": "get_cpu_usage",
        "get_memory_usage": "get_memory_usage",
        "get_disk_usage": "get_disk_usage",
        "get_running_processes": "get_running_processes",
        "get_process_details": "get_process_details",
        "get_network_interfaces": "get_network_interfaces",
        "get_network_connections": "get_network_connections",
        "get_battery_status": "get_battery_status",
        "get_os_information": "get_os_information",
        "get_system_uptime": "get_system_uptime",
        "get_installed_applications": "get_installed_applications",
        "get_system_health_summary": "get_system_health_summary",
    }[tool_name]
    monkeypatch.setattr(state.system, service_attr, explode)
    caplog.set_level(logging.ERROR, logger="localpilot_mcp.tools")

    arguments = {"pid": 10} if tool_name == "get_process_details" else {}
    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool(tool_name, arguments)

    text = rejected_text(result)
    assert text.endswith(
        ": System information operation failed due to an internal error."
    )
    assert "internal-secret" not in text
    assert "private" not in text
    assert "RuntimeError" not in text
    assert state.tool_call_count(tool_name) == 1

    failures = [
        record
        for record in caplog.records
        if record.name.startswith("localpilot_mcp.tools.")
        and record.getMessage() == "tool.failed"
    ]
    assert len(failures) == 1
    assert failures[0].tool == tool_name
    assert failures[0].error_type == "RuntimeError"
    assert failures[0].outcome == "error"


# -------------------------------------------- End-to-end secret exposure
@pytest.mark.anyio
async def test_phase3_tools_never_expose_secrets_or_raw_os_errors(
    fast_config,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    caplog.set_level(logging.DEBUG, logger="localpilot_mcp")

    def denied(kind="inet"):
        raise psutil.AccessDenied(0)

    def broken_apps_registry(*args, **kwargs):
        raise PermissionError("raw-registry-uninstall-secret")

    class EmptyRegistry:
        HKEY_LOCAL_MACHINE = "HKLM"
        HKEY_CURRENT_USER = "HKCU"

        def OpenKey(self, *args, **kwargs):
            raise PermissionError("raw-registry-uninstall-secret")

        def CloseKey(self, key):
            pass

    monkeypatch.setattr(system_service.psutil, "net_connections", denied)
    monkeypatch.setattr(system_service, "winreg", EmptyRegistry())
    monkeypatch.setattr(
        system_service.psutil,
        "sensors_battery",
        lambda: (_ for _ in ()).throw(OSError("raw-battery-hardware-secret")),
    )

    async with Client(server, raise_exceptions=True) as client:
        result = await client.call_tool("get_network_connections", {})
        apps = await client.call_tool("get_installed_applications", {})
        battery = await client.call_tool("get_battery_status", {})

    connections = payload(result)
    apps_payload = payload(apps)
    battery_payload = payload(battery)
    assert connections["status"] == "access_denied"
    assert connections["connections"] == []
    assert apps_payload["status"] == "unavailable"
    assert apps_payload["applications"] == []
    assert battery_payload["status"] == "unavailable"
    assert battery_payload["available"] is False
    combined = json.dumps(
        {"connections": connections, "apps": apps_payload, "battery": battery_payload}
    )
    for secret in (
        "raw-registry-uninstall-secret",
        "raw-battery-hardware-secret",
        "AccessDenied",
        "PermissionError",
        "Traceback",
    ):
        assert secret not in combined

    # Service warnings record event names and exception types only.
    service_logs = [
        record for record in caplog.records if record.name == "localpilot_mcp.system_service"
    ]
    assert service_logs
    expected_error_types = {"PermissionError", "AccessDenied", "OSError"}
    for record in service_logs:
        rendered = record.getMessage()
        assert "raw-registry-uninstall-secret" not in rendered
        assert "raw-battery-hardware-secret" not in rendered
        assert record.error_type in expected_error_types
    # The registry-unavailable test replaces winreg after the skip checks.
    assert state.tool_call_count("get_network_connections") == 1
    assert state.tool_call_count("get_installed_applications") == 1
    assert state.tool_call_count("get_battery_status") == 1
