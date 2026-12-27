"""Structured logging tests: JSON format, stderr-only, rotation, handler cleanup."""

from __future__ import annotations

import io
import json
import logging
from pathlib import Path

import pytest

from localpilot_mcp.config import LoggingConfig
from localpilot_mcp.logging_config import configure_logging, shutdown_logging


def parse_lines(text: str) -> list[dict]:
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def test_json_log_line_contains_structured_fields() -> None:
    buffer = io.StringIO()
    try:
        configure_logging(LoggingConfig(level="DEBUG"), stream=buffer)
        logger = logging.getLogger("localpilot_mcp.test")
        logger.debug(
            "tool.completed",
            extra={
                "tool": "localpilot_health",
                "duration_ms": 1.25,
                "outcome": "ok",
                "transport": "stdio",
                "error_type": None,
                "operation": "write_file",
                "path": "notes/example.txt",
                "destination": "notes/renamed.txt",
                "byte_count": 12,
                "error_code": "overwrite_not_confirmed",
                "unexpected_secret": "must-not-appear",
            },
        )
    finally:
        shutdown_logging()

    lines = buffer.getvalue().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["level"] == "DEBUG"
    assert payload["logger"] == "localpilot_mcp.test"
    assert payload["event"] == "tool.completed"
    assert payload["tool"] == "localpilot_health"
    assert payload["duration_ms"] == 1.25
    assert payload["outcome"] == "ok"
    assert payload["transport"] == "stdio"
    assert payload["operation"] == "write_file"
    assert payload["path"] == "notes/example.txt"
    assert payload["destination"] == "notes/renamed.txt"
    assert payload["byte_count"] == 12
    assert payload["error_code"] == "overwrite_not_confirmed"
    assert "error_type" not in payload
    assert "unexpected_secret" not in payload
    assert "must-not-appear" not in lines[0]
    assert payload["timestamp"].endswith("Z")
    assert "T" in payload["timestamp"]


def test_exception_is_serialized_into_one_json_line() -> None:
    buffer = io.StringIO()
    try:
        configure_logging(LoggingConfig(level="INFO"), stream=buffer)
        logger = logging.getLogger("localpilot_mcp.test")
        try:
            raise ValueError("sample failure")
        except ValueError as exc:
            logger.error(
                "tool.failed",
                extra={"tool": "get_system_info", "error_type": type(exc).__name__},
                exc_info=exc,
            )
    finally:
        shutdown_logging()

    lines = buffer.getvalue().splitlines()
    assert len(lines) == 1
    payload = json.loads(lines[0])
    assert payload["event"] == "tool.failed"
    assert payload["error_type"] == "ValueError"
    assert "Traceback" in payload["exception"]
    assert "ValueError: sample failure" in payload["exception"]


def test_reconfiguring_replaces_only_our_previous_handlers() -> None:
    first = io.StringIO()
    second = io.StringIO()
    try:
        configure_logging(LoggingConfig(level="INFO"), stream=first)
        configure_logging(LoggingConfig(level="INFO"), stream=second)
        logging.getLogger("localpilot_mcp.test").info("only.once")
    finally:
        shutdown_logging()

    assert first.getvalue() == ""
    payloads = parse_lines(second.getvalue())
    assert [payload["event"] for payload in payloads] == ["only.once"]


def test_logging_never_writes_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    try:
        configure_logging(LoggingConfig(level="INFO"))
        logging.getLogger("localpilot_mcp.test").warning("stderr.only")
    finally:
        shutdown_logging()

    captured = capsys.readouterr()
    assert captured.out == ""
    payloads = parse_lines(captured.err)
    assert [payload["event"] for payload in payloads] == ["stderr.only"]


def test_file_logging_writes_json_and_rotates(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "localpilot.log"
    stderr_buffer = io.StringIO()
    try:
        configure_logging(
            LoggingConfig(
                level="INFO",
                file=log_path,
                max_bytes=1024,
                backup_count=1,
            ),
            stream=stderr_buffer,
        )
        logger = logging.getLogger("localpilot_mcp.test")
        for index in range(30):
            logger.info("rotation.entry", extra={"tool": f"tool-{index}", "outcome": "ok"})
    finally:
        shutdown_logging()

    assert log_path.is_file()
    rotated = log_path.with_name(log_path.name + ".1")
    assert rotated.is_file()
    assert not log_path.with_name(log_path.name + ".2").exists()

    for path in (log_path, rotated):
        text = path.read_text(encoding="utf-8")
        assert text.strip()
        payloads = parse_lines(text)
        assert all(payload["event"] == "rotation.entry" for payload in payloads)

    stderr_payloads = parse_lines(stderr_buffer.getvalue())
    assert len(stderr_payloads) == 30
    assert all(payload["event"] == "rotation.entry" for payload in stderr_payloads)


def test_shutdown_removes_only_owned_handlers() -> None:
    root = logging.getLogger()
    foreign = logging.NullHandler()
    root.addHandler(foreign)
    try:
        configure_logging(LoggingConfig(level="INFO"), stream=io.StringIO())
        assert any(getattr(handler, "_localpilot_owned_handler", False) for handler in root.handlers)
        shutdown_logging()
        assert foreign in root.handlers
        assert not any(
            getattr(handler, "_localpilot_owned_handler", False)
            for handler in root.handlers
        )
        shutdown_logging()  # idempotent
        assert foreign in root.handlers
    finally:
        shutdown_logging()
        root.removeHandler(foreign)


def test_file_handler_failure_does_not_leave_partial_handlers(tmp_path: Path) -> None:
    directory_as_file = tmp_path / "not-a-file"
    directory_as_file.mkdir()
    with pytest.raises(OSError):
        configure_logging(
            LoggingConfig(level="INFO", file=directory_as_file),
            stream=io.StringIO(),
        )
    root = logging.getLogger()
    assert not any(
        getattr(handler, "_localpilot_owned_handler", False)
        for handler in root.handlers
    )
