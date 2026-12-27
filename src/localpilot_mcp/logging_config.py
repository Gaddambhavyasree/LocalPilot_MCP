"""Structured JSON logging for LocalPilot.

All handlers write to stderr and/or files. Nothing in this module ever writes
to stdout because stdout is reserved for the MCP STDIO protocol stream.
"""

from __future__ import annotations

import json
import logging
import logging.handlers
import sys
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .config import LoggingConfig

__all__ = ["JsonFormatter", "configure_logging", "shutdown_logging"]

# Only these application-defined fields are copied from LogRecord into JSON.
# This prevents accidental leakage of arbitrary values passed via `extra`.
_EXTRA_FIELDS = (
    "tool",
    "duration_ms",
    "outcome",
    "transport",
    "error_type",
    "dependency",
    "operation",
    "path",
    "destination",
    "byte_count",
    "error_code",
)

_HANDLER_MARKER = "_localpilot_owned_handler"
_CONFIG_LOCK = threading.RLock()


class JsonFormatter(logging.Formatter):
    """Render log records as single-line JSON with stable top-level fields."""

    def format(self, record: logging.LogRecord) -> str:
        timestamp = datetime.fromtimestamp(record.created, tz=timezone.utc)
        payload: dict[str, Any] = {
            "timestamp": timestamp.isoformat(timespec="milliseconds").replace(
                "+00:00", "Z"
            ),
            "level": record.levelname,
            "logger": record.name,
            "event": record.getMessage(),
        }
        for field in _EXTRA_FIELDS:
            value = getattr(record, field, None)
            if value is not None and isinstance(value, (str, int, float, bool)):
                payload[field] = value

        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=True, separators=(",", ":"))


def _new_handler(handler: logging.Handler, formatter: logging.Formatter) -> logging.Handler:
    setattr(handler, _HANDLER_MARKER, True)
    handler.setFormatter(formatter)
    return handler


def shutdown_logging() -> None:
    """Close and remove handlers installed by :func:`configure_logging`."""

    with _CONFIG_LOCK:
        root = logging.getLogger()
        for handler in list(root.handlers):
            if getattr(handler, _HANDLER_MARKER, False):
                root.removeHandler(handler)
                try:
                    handler.close()
                except Exception:  # pragma: no cover - defensive cleanup
                    pass


def configure_logging(
    config: LoggingConfig, *, stream: TextIO | None = None
) -> None:
    """Configure root logging with JSON formatters.

    ``stream`` defaults to the current ``sys.stderr`` and exists mainly so tests
    can capture log output without touching stdout. Logging setup errors (for
    example, an unwritable log directory) are allowed to propagate as OSError so
    the entry point can report them before starting the STDIO transport.
    """

    with _CONFIG_LOCK:
        shutdown_logging()

        root = logging.getLogger()
        root.setLevel(config.level)

        formatter = JsonFormatter()

        stderr_handler = _new_handler(
            logging.StreamHandler(stream if stream is not None else sys.stderr),
            formatter,
        )
        root.addHandler(stderr_handler)

        try:
            if config.file is not None:
                log_path: Path = config.file
                log_path.parent.mkdir(parents=True, exist_ok=True)
                # Open eagerly so an unwritable path fails before STDIO starts.
                file_handler = logging.handlers.RotatingFileHandler(
                    log_path,
                    maxBytes=config.max_bytes,
                    backupCount=config.backup_count,
                    encoding="utf-8",
                )
                root.addHandler(_new_handler(file_handler, formatter))
        except Exception:
            shutdown_logging()
            raise

        # Keep third-party HTTP/network libraries quiet even when SDK logging is
        # verbose. LocalPilot never opens network listeners or makes requests.
        for noisy_logger in ("httpx", "httpx2", "httpcore", "httpcore2", "urllib3"):
            logging.getLogger(noisy_logger).setLevel(logging.WARNING)
