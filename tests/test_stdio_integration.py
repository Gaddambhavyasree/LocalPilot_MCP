"""End-to-end STDIO transport integration test using a real subprocess."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import psutil
import pytest
from mcp import Client, StdioServerParameters, stdio_client

PROJECT_ROOT = Path(__file__).resolve().parents[1]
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
]


def parse_json_lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


@pytest.mark.anyio
async def test_stdio_server_end_to_end(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    config_path = tmp_path / "e2e.toml"
    config_path.write_text(
        """
        [server]
        name = "LocalPilot E2E"

        [logging]
        level = "INFO"
        file = ""

        [system]
        cpu_sample_seconds = 0.0
        include_disks = false

        [filesystem]
        workspace = "workspace"
        approved_roots = ["workspace"]
        max_file_bytes = 1024
        max_entries = 20
        """,
        encoding="utf-8",
    )
    errlog_path = tmp_path / "server-stderr.log"
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "localpilot_mcp", "--config", str(config_path)],
        env={
            "PYTHONUTF8": "1",
            "LOCALPILOT_TEST_SECRET": "sk-test-never-log-this-value",
        },
        cwd=str(PROJECT_ROOT),
    )

    draft_content = "draft-content-never-logged"
    updated_content = "updated-content-never-logged"
    phase1_calls = ["localpilot_health", "get_system_info", "get_runtime_info"]
    phase3_calls: list[tuple[str, dict]] = [
        ("get_cpu_usage", {"per_cpu": True}),
        ("get_memory_usage", {}),
        ("get_disk_usage", {}),
        ("get_running_processes", {"limit": 10, "offset": 0}),
        ("get_process_details", {"pid": os.getpid()}),
        ("get_network_interfaces", {}),
        ("get_network_connections", {"limit": 10, "offset": 0}),
        ("get_battery_status", {}),
        ("get_os_information", {}),
        ("get_system_uptime", {}),
        ("get_installed_applications", {}),
        ("get_system_health_summary", {}),
    ]
    phase4_calls: list[tuple[str, dict]] = [
        ("list_installed_applications", {}),
        ("get_application_details", {"name": "Calculator"}),
        ("launch_application", {"name": "Calc.exe"}),
        ("get_application_status", {"name": "Calculator"}),
        ("list_startup_applications", {}),
        ("get_running_services", {}),
        ("get_service_details", {"name": "AppIDSvc"}),
        ("get_docker_status", {}),
        ("list_docker_containers", {"include_all": False}),
        ("get_local_services", {}),
    ]
    fs_calls: list[tuple[str, dict]] = [
        ("create_directory", {"path": "notes"}),
        ("create_file", {"path": "notes/draft.txt", "content": draft_content}),
        (
            "write_file",
            {
                "path": "notes/draft.txt",
                "content": updated_content,
                "overwrite": True,
                "confirm": True,
            },
        ),
        ("read_file", {"path": "notes/draft.txt"}),
        ("list_directory", {"path": "notes"}),
        ("search_files", {"query": "*.txt", "path": "."}),
        ("get_file_metadata", {"path": "notes/draft.txt"}),
        (
            "move_file",
            {
                "source_path": "notes/draft.txt",
                "destination_path": "notes/moved.txt",
                "confirm": True,
            },
        ),
        (
            "rename_file",
            {
                "path": "notes/moved.txt",
                "new_name": "final.txt",
                "confirm": True,
            },
        ),
        ("delete_file", {"path": "notes/final.txt", "confirm": True}),
    ]

    with errlog_path.open("w+", encoding="utf-8") as errlog:
        async with Client(stdio_client(params, errlog=errlog), raise_exceptions=True) as client:
            listed = await client.list_tools()
            assert [tool.name for tool in listed.tools] == EXPECTED_TOOLS

            results = {}
            for name in phase1_calls:
                results[name] = await client.call_tool(name, {})
            for name, arguments in phase3_calls:
                results[name] = await client.call_tool(name, arguments)
            for name, arguments in fs_calls:
                results[name] = await client.call_tool(name, arguments)
            results["get_server_status"] = await client.call_tool("get_server_status", {})

            assert set(results) == set(EXPECTED_TOOLS)
            for name, result in results.items():
                assert result.is_error is False, f"{name} failed: {result.content}"
                assert result.structured_content is not None
                assert json.loads(result.content[0].text) == result.structured_content

            health = results["localpilot_health"].structured_content
            assert health["status"] == "healthy"
            assert health["server_name"] == "LocalPilot E2E"
            assert health["transport"] == "stdio"

            system_info = results["get_system_info"].structured_content
            assert system_info["os_name"] == "Windows"
            assert system_info["disks"] == []
            assert system_info["memory"]["total_bytes"] > 0
            assert system_info["cpu"]["logical_cores"] >= 1

            runtime_info = results["get_runtime_info"].structured_content
            assert runtime_info["server_name"] == "LocalPilot E2E"
            assert runtime_info["transport"] == "stdio"
            assert runtime_info["phase"] == "phase-3-system-intelligence"
            assert runtime_info["dependencies"]["mcp_sdk"] != "unknown"

            cpu_usage = results["get_cpu_usage"].structured_content
            assert cpu_usage["logical_cores"] >= 1
            assert 0 <= cpu_usage["utilization_percent"] <= 100
            assert len(cpu_usage["per_cpu_percent"]) == cpu_usage["logical_cores"]
            assert all(0 <= value <= 100 for value in cpu_usage["per_cpu_percent"])
            assert cpu_usage["sample_seconds"] == 0.0

            memory_usage = results["get_memory_usage"].structured_content
            assert memory_usage["total_bytes"] > 0
            assert memory_usage["used_bytes"] == (
                memory_usage["total_bytes"] - memory_usage["available_bytes"]
            )
            assert 0 <= memory_usage["percent_used"] <= 100
            assert 0 <= memory_usage["swap_percent_used"] <= 100

            disk_usage = results["get_disk_usage"].structured_content
            assert disk_usage["collection_enabled"] is False
            assert disk_usage["status"] == "disabled"
            assert disk_usage["disks"] == []
            assert disk_usage["disk_count"] == 0

            processes = results["get_running_processes"].structured_content
            assert processes["status"] in {"ok", "partial"}
            assert processes["total_processes_scanned"] >= 1
            assert processes["total_matches"] >= 1
            assert processes["limit"] == 10
            assert processes["offset"] == 0
            assert processes["returned_count"] == len(processes["processes"]) <= 10
            assert processes["has_more"] == (
                processes["returned_count"] < processes["total_matches"]
            )
            if processes["has_more"]:
                assert processes["next_offset"] == processes["returned_count"]
            else:
                assert processes["next_offset"] is None
            assert all("command_line" not in item for item in processes["processes"])
            assert all("environ" not in item for item in processes["processes"])

            process_details = results["get_process_details"].structured_content
            assert process_details["pid"] == os.getpid()
            assert process_details["found"] is True
            assert process_details["accessible"] is True
            assert process_details["inspection_status"] == "ok"
            assert isinstance(process_details["command_line"], list)
            assert "environ" not in process_details

            interfaces = results["get_network_interfaces"].structured_content
            assert interfaces["status"] in {"ok", "partial"}
            assert interfaces["interface_count"] == len(interfaces["interfaces"])
            assert interfaces["interface_count"] >= 1
            assert all(item["status"] in {"up", "down", "unknown"} for item in interfaces["interfaces"])

            connections = results["get_network_connections"].structured_content
            assert connections["status"] in {"ok", "access_denied", "unavailable"}
            assert connections["limit"] == 10
            assert connections["offset"] == 0
            assert connections["returned_count"] == len(connections["connections"]) <= 10
            assert connections["has_more"] == (
                connections["returned_count"] < connections["total_matches"]
            )
            assert all("fd" not in item for item in connections["connections"])

            battery = results["get_battery_status"].structured_content
            assert battery["status"] in {"ok", "not_present", "unavailable"}
            assert battery["power_source"] in {"ac", "battery", "unknown"}
            if battery["status"] == "ok":
                assert battery["available"] is True
                assert 0 <= battery["percent"] <= 100

            os_information = results["get_os_information"].structured_content
            assert os_information["os_name"] == "Windows"
            assert os_information["is_windows"] is True
            assert os_information["hostname"]
            assert os_information["registry_status"] in {"ok", "unavailable"}

            uptime = results["get_system_uptime"].structured_content
            assert uptime["status"] == "ok"
            assert uptime["uptime_seconds"] >= 0
            assert uptime["uptime_days"] >= 0
            assert uptime["boot_time"]

            applications = results["get_installed_applications"].structured_content
            assert applications["status"] in {"ok", "partial"}
            assert applications["application_count"] == len(applications["applications"])
            assert applications["application_count"] >= 1
            names = [item["name"].casefold() for item in applications["applications"]]
            assert names == sorted(names)

            health = results["get_system_health_summary"].structured_content
            assert health["overall_status"] in {"healthy", "warning", "critical", "unknown"}
            assert isinstance(health["issues"], list)
            assert health["cpu"]["status"] in {"healthy", "warning", "critical", "unknown"}
            assert health["memory"]["status"] in {"healthy", "warning", "critical", "unknown"}
            assert health["disks"]["status"] in {"healthy", "warning", "critical", "unknown"}
            assert health["battery"]["status"] in {"healthy", "warning", "critical", "unknown"}
            assert health["process_count"] >= 1
            assert health["network_interface_count"] >= 1
            assert health["uptime_seconds"] >= 0

            assert results["create_directory"].structured_content["created"] is True
            created = results["create_file"].structured_content
            assert created["created"] is True
            assert created["overwritten"] is False
            assert created["size_bytes"] == len(draft_content.encode("utf-8"))
            written = results["write_file"].structured_content
            assert written["created"] is False
            assert written["overwritten"] is True
            assert written["size_bytes"] == len(updated_content.encode("utf-8"))
            read = results["read_file"].structured_content
            assert read["content"] == updated_content
            assert read["encoding"] == "utf-8"
            listed_notes = results["list_directory"].structured_content
            assert listed_notes["entry_count"] == 1
            assert [entry["name"] for entry in listed_notes["entries"]] == ["draft.txt"]
            search = results["search_files"].structured_content
            assert search["match_count"] == 1
            assert search["matches"][0]["name"] == "draft.txt"
            metadata = results["get_file_metadata"].structured_content
            assert metadata["name"] == "draft.txt"
            assert metadata["kind"] == "file"
            assert metadata["supported_file_type"] is True
            moved = results["move_file"].structured_content
            assert moved["destination_path"].endswith("moved.txt")
            assert not (workspace / "notes" / "draft.txt").exists()
            renamed = results["rename_file"].structured_content
            assert renamed["destination_path"].endswith("final.txt")
            deleted = results["delete_file"].structured_content
            assert deleted["deleted"] is True
            assert not (workspace / "notes" / "final.txt").exists()

            status = results["get_server_status"].structured_content
            assert status["status"] == "running"
            assert status["phase"] == "phase-4-application-management"
            assert status["registered_tools"] == EXPECTED_TOOLS
            assert status["tool_count"] == 36
            expected_counts = {name: 1 for name in EXPECTED_TOOLS}
            expected_counts["get_server_status"] = 0
            assert status["tool_call_counts"] == expected_counts
            assert status["logging"]["file_enabled"] is False
            assert status["safety"]["stdio_only"] is True

            # Verify the live server process owns no TCP/UDP listening sockets.
            server_process = psutil.Process(status["process_id"])
            inet_connections = server_process.net_connections(kind="inet")
            listening = [
                connection
                for connection in inet_connections
                if connection.status == psutil.CONN_LISTEN
            ]
            assert listening == []

        errlog.flush()

    raw_errlog = errlog_path.read_text(encoding="utf-8")
    logs = parse_json_lines(raw_errlog)
    events = [payload["event"] for payload in logs]
    assert events[0] == "server.starting"
    assert events[-1] == "server.exiting"

    completed = [payload for payload in logs if payload["event"] == "tool.completed"]
    expected_call_order = (
        phase1_calls
        + [name for name, _ in phase3_calls]
        + [name for name, _ in phase4_calls]
        + ["get_server_status"]
    )
    assert [payload["tool"] for payload in completed] == expected_call_order
    assert all(payload["level"] != "ERROR" for payload in logs)
    assert all(
        payload["transport"] == "stdio" for payload in logs if "transport" in payload
    )

    modified = [payload for payload in logs if payload["event"] == "filesystem.modified"]
    assert [payload["operation"] for payload in modified] == [
        "create_directory",
        "create_file",
        "write_file",
        "move_file",
        "rename_file",
        "delete_file",
    ]
    assert all(payload["outcome"] == "ok" for payload in modified)
    move_log = next(payload for payload in modified if payload["operation"] == "move_file")
    assert move_log["path"] == "notes/draft.txt"
    assert move_log["destination"] == "notes/moved.txt"
    assert not any(payload["event"].startswith("filesystem.modification_") for payload in logs)

    # File contents and environment values must never reach logs.
    assert draft_content not in raw_errlog
    assert updated_content not in raw_errlog
    assert "sk-test-never-log-this-value" not in raw_errlog
    assert "LOCALPILOT_TEST_SECRET" not in raw_errlog
    assert "sk-test-never-log-this-value" not in json.dumps(results, default=str)
