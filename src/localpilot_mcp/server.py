"""LocalPilot MCP server assembly and STDIO entry point."""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from mcp.server import MCPServer

from . import __version__
from .config import AppConfig, load_config
from .errors import ConfigError
from .logging_config import configure_logging, shutdown_logging
from .permissions import init_policy, PermissionLevel
from .runtime import RuntimeState
from .tools import register_tools, TOOL_NAMES
from .audit import init_audit_logging, record_event, AuditEventType

__all__ = ["SERVER_INSTRUCTIONS", "build_parser", "create_server", "main"]

logger = logging.getLogger("localpilot_mcp.server")

SERVER_INSTRUCTIONS = (
    "LocalPilot Phase 5 extends the server with browser automation and network "
    "API tools over the secure STDIO foundation of Phases 1–4.  Browser tools "
    "(8 items) support isolated Chromium sessions with strict scheme blocking "
    "(`file://`, `javascript:`, `data:`, `about:`, `view-source`), private-network "
    "defence, navigation timeouts, page screenshots, and basic interaction (click, "
    "fill, keypress).  Network tools (2 items) restrict requests to `http:`/`https:` "
    "only, enforce domain allowlists, prevent SSRF/DNS-rebinding, limit response size "
    "and request duration, and redact authorisation/cookie/token headers.  All browser "
    "and network operations are disabled by default (`browser.enabled = false, "
    "network.enabled = false` in the checked-in configuration); they are only activated "
    "when the operator explicitly opts in.  No arbitrary shell or command execution is "
    "introduced at any point.  The server speaks MCP over STDIO only; logs go to stderr."
    " LocalPilot Phase 4 is a local Windows diagnostics, system-intelligence, "
    "application-management and workspace filesystem server over local STDIO. It "
    "requires no administrator privileges, exposes no shell execution or process "
    "termination, and opens no network listeners. Phase 1 tools: localpilot_health, "
    "get_system_info, get_runtime_info, get_server_status. Phase 2 filesystem tools "
    "operate only inside configured approved roots (default: the dedicated "
    "workspace): list_directory, search_files, read_file, get_file_metadata are "
    "read-only; create_file, write_file, create_directory, move_file, rename_file, "
    "delete_file modify files with bounded file types and sizes, and overwrite, "
    "move, rename and delete require explicit confirmation flags. Phase 3 read-only "
    "system tools: get_cpu_usage, get_memory_usage, get_disk_usage, "
    "get_running_processes, get_process_details, get_network_interfaces, "
    "get_network_connections, get_battery_status, get_os_information, "
    "get_system_uptime, get_installed_applications, get_system_health_summary. "
    "Process and network connection listings support filtering and pagination; "
    "process environments are never exposed and sensitive command-line values are "
    "redacted. Phase 4 application-management tools: list_installed_applications, "
    "get_application_details, launch_application, get_application_status, "
    "list_startup_applications, get_running_services, get_service_details, "
    "get_docker_status, list_docker_containers, get_local_services. Application "
    "launching is denied by default and only runs explicitly allowlisted local "
    ".exe files with no arguments or shell. Service inspection is strictly "
    "read-only. Docker integration is optional and local-only. get_local_services "
    "inspects only configured ports from the passive OS socket table and performs "
    "no network scanning."
)


def create_server(
    config: AppConfig, *, state: RuntimeState | None = None
) -> MCPServer:
    """Build a configured MCPServer with all Phase 1–5 tools registered.

    Logging must already be configured by the caller (the CLI entry point does
    this). Passing ``log_level=None`` prevents the SDK from replacing our JSON
    logging configuration with its default stderr formatter.

    Phase 6 security additions:
      • Permission policy is initialised from ``DEFAULT_PERMISSIONS`` (see
        ``localpilot_mcp.permissions``).
      • Audit logging is started under ``audit_logs/`` (daily-rotating JSONL).
      • Enforcement helpers (:func:`enforce_before_call` /
        ``enforce_after_call``) are available to tool wrappers.
    """

    runtime_state = state or RuntimeState.create(config)
    server = MCPServer(
        name=config.server.name,
        version=__version__,
        instructions=SERVER_INSTRUCTIONS,
        log_level=None,
    )
    register_tools(server, runtime_state)

    # --- initialise Phase 6 security ---
    init_policy()  # uses DEFAULT_PERMISSIONS; operator may override via config later
    init_audit_logging()  # creates audit_logs/ directory

    logger.info("permission_policy_initialised", extra={"transport": "stdio"})
    logger.info("audit_logging_initialised", extra={"transport": "stdio"})

    return server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="localpilot-mcp",
        description=(
            "LocalPilot MCP Phase 5: Browser & Network Integrations. "
            "Provides browser automation and network API tools on top of the Phase 1–4 "
            "foundation (diagnostics, workspace filesystem, system intelligence and "
            "application-management).  All 46 tools (36 Phase 1–4 + 10 Phase 5) speak "
            "MCP over STDIO only; logs go to stderr.  Browser and network tools are "
            "disabled by default; opt in via ``browser.enabled = true`` and/or "
            "`network.enabled = true`` in the TOML configuration."
        ),
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="PATH",
        help=(
            "Path to a TOML configuration file. Overrides the LOCALPILOT_CONFIG "
            "environment variable and the project default."
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code after the STDIO server stops."""

    args = build_parser().parse_args(argv)

    try:
        config = load_config(args.config)
        configure_logging(config.logging)
    except ConfigError as exc:
        print(f"LocalPilot configuration error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"LocalPilot logging setup error: {exc}", file=sys.stderr)
        return 2

    logger.info("server.starting", extra={"transport": "stdio"})
    exit_code = 0
    try:
        server = create_server(config)
        # Security invariant: transport is hard-coded. Never expose HTTP/SSE here.
        server.run(transport="stdio")
    except KeyboardInterrupt:  # pragma: no cover - interactive Ctrl+C
        logger.info("server.stopped", extra={"transport": "stdio"})
    except Exception as exc:
        logger.error(
            "server.failed",
            extra={
                "transport": "stdio",
                "outcome": "error",
                "error_type": type(exc).__name__,
            },
            exc_info=exc,
        )
        exit_code = 1
    finally:
        logger.info("server.exiting", extra={"transport": "stdio"})
        shutdown_logging()
    return exit_code


if __name__ == "__main__":  # pragma: no cover - exercised through __main__
    raise SystemExit(main())
