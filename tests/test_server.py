"""Server assembly, CLI entry point and error handling tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from localpilot_mcp import server as server_module
from localpilot_mcp.runtime import RuntimeState
from localpilot_mcp.server import build_parser, create_server, main
from localpilot_mcp.tools import TOOL_NAMES


def write_minimal_config(tmp_path: Path, extra: str = "") -> Path:
    path = tmp_path / "config.toml"
    path.write_text(
        '[server]\nname = "CLI Test"\n\n[logging]\nlevel = "INFO"\nfile = ""\n'
        + extra,
        encoding="utf-8",
    )
    return path


def parse_json_lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def test_create_server_registers_all_tools(fast_config) -> None:
    state = RuntimeState.create(fast_config)
    server = create_server(fast_config, state=state)
    assert server is not None
    assert state.registered_tools == TOOL_NAMES


def test_parser_accepts_optional_config_path(tmp_path: Path) -> None:
    parser = build_parser()
    assert parser.parse_args([]).config is None
    config_path = tmp_path / "custom.toml"
    assert parser.parse_args(["--config", str(config_path)]).config == config_path


def test_main_config_error_is_stderr_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    missing = tmp_path / "missing.toml"
    exit_code = main(["--config", str(missing)])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "LocalPilot configuration error: Configuration file not found" in captured.err
    assert "Traceback" not in captured.err


def test_main_rejects_invalid_config_before_starting(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config_path = tmp_path / "bad.toml"
    config_path.write_text('[server]\ntransport = "http"\n', encoding="utf-8")
    exit_code = main(["--config", str(config_path)])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "transport" in captured.err
    assert "Unknown configuration key" in captured.err


def test_main_logging_setup_error_is_stderr_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # "." resolves relative to the config directory, which is an existing directory.
    config_path = tmp_path / "config.toml"
    config_path.write_text(
        '[server]\nname = "Broken Log"\n\n[logging]\nfile = "."\n',
        encoding="utf-8",
    )
    exit_code = main(["--config", str(config_path)])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "LocalPilot logging setup error" in captured.err


def test_main_runs_stdio_transport_only_and_logs_to_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    calls: list[dict] = []

    class FakeServer:
        def run(self, transport: str = "stdio", **kwargs) -> None:
            calls.append({"transport": transport, "kwargs": kwargs})

    monkeypatch.setattr(server_module, "create_server", lambda config: FakeServer())
    exit_code = main(["--config", str(write_minimal_config(tmp_path))])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert calls == [{"transport": "stdio", "kwargs": {}}]
    assert captured.out == ""
    payloads = parse_json_lines(captured.err)
    assert [payload["event"] for payload in payloads] == [
        "server.starting",
        "server.exiting",
    ]
    assert all(payload["transport"] == "stdio" for payload in payloads)


def test_main_reports_server_failure_and_returns_nonzero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class FailingServer:
        def run(self, transport: str = "stdio", **kwargs) -> None:
            raise RuntimeError("simulated server failure")

    monkeypatch.setattr(server_module, "create_server", lambda config: FailingServer())
    exit_code = main(["--config", str(write_minimal_config(tmp_path))])
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    payloads = parse_json_lines(captured.err)
    assert [payload["event"] for payload in payloads] == [
        "server.starting",
        "server.failed",
        "server.exiting",
    ]
    failure = payloads[1]
    assert failure["level"] == "ERROR"
    assert failure["error_type"] == "RuntimeError"
    assert failure["outcome"] == "error"
    assert failure["transport"] == "stdio"
    assert "Traceback" in failure["exception"]


def test_main_handles_keyboard_interrupt_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    class InterruptedServer:
        def run(self, transport: str = "stdio", **kwargs) -> None:
            raise KeyboardInterrupt

    monkeypatch.setattr(
        server_module, "create_server", lambda config: InterruptedServer()
    )
    exit_code = main(["--config", str(write_minimal_config(tmp_path))])
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out == ""
    payloads = parse_json_lines(captured.err)
    assert [payload["event"] for payload in payloads] == [
        "server.starting",
        "server.stopped",
        "server.exiting",
    ]
