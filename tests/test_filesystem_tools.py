"""In-memory MCP tool tests for the Phase 2 filesystem tools."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from mcp import Client

from localpilot_mcp.runtime import RuntimeState
from localpilot_mcp.server import create_server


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
    assert status["tool_count"] == 26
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
