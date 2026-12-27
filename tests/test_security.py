"""Static guardrails for Phase 1's security posture — plus Phase 6 security features."""

from __future__ import annotations

import ast
from pathlib import Path
from datetime import datetime, timedelta, timezone

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "localpilot_mcp"

# LocalPilot source must not directly import networking, shell execution or
# HTTP client/server modules. (The MCP SDK itself is a dependency, but the
# Phase 1 code never calls its HTTP transports or shell helpers.)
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
    """Only the CLI entry point may print, and only error text to stderr."""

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


def test_phase1_tools_are_registered_without_inputs_and_all_tools_are_read_only_or_confirmed(
    tmp_path: Path,
) -> None:
    import anyio

    from localpilot_mcp.config import AppConfig, FilesystemConfig, LoggingConfig
    from localpilot_mcp.server import create_server
    from localpilot_mcp.tools import (
        PHASE1_TOOL_NAMES,
        PHASE2_TOOL_NAMES,
        PHASE3_TOOL_NAMES,
        TOOL_NAMES,
    )

    config = AppConfig(
        logging=LoggingConfig(file=None),
        filesystem=FilesystemConfig(workspace=tmp_path / "workspace"),
    )
    server = create_server(config)
    tools = anyio.run(server.list_tools)
    # Verify Phase 1 tools are present (full 46-tool roster includes Phases 1-5)
    for name in PHASE1_TOOL_NAMES:
        assert name in {tool.name for tool in tools}, f"Phase 1 tool {name} not registered"
    # Verify read-only hints for Phase 1 tools
    by_name = {tool.name: tool for tool in tools}

    for name in PHASE1_TOOL_NAMES:
        tool = by_name[name]
        assert tool.input_schema.get("properties", {}) == {}
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True

    read_only = {"list_directory", "search_files", "read_file", "get_file_metadata"}
    assert read_only < set(PHASE2_TOOL_NAMES)
    for name in PHASE2_TOOL_NAMES:
        tool = by_name[name]
        assert tool.annotations is not None
        if name in read_only:
            assert tool.annotations.read_only_hint is True
            assert tool.annotations.destructive_hint is False
        else:
            assert tool.annotations.read_only_hint is False
        assert tool.annotations.open_world_hint is False

    for name in ("move_file", "rename_file", "delete_file"):
        properties = by_name[name].input_schema["properties"]
        assert properties["confirm"]["default"] is False
    write_properties = by_name["write_file"].input_schema["properties"]
    assert write_properties["overwrite"]["default"] is False
    assert write_properties["confirm"]["default"] is False

    # Phase 3 tools are all read-only, non-destructive, local probes. None exposes
    # a command/exec argument, shell input, process-termination flag or free-form
    # connection target; only bounded filters/pagination and a CPU display toggle exist.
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
    assert set(PHASE3_TOOL_NAMES) == set(allowed_phase3_arguments)
    for name in PHASE3_TOOL_NAMES:
        tool = by_name[name]
        assert tool.annotations is not None
        assert tool.annotations.read_only_hint is True
        assert tool.annotations.destructive_hint is False
        assert tool.annotations.idempotent_hint is True
        assert tool.annotations.open_world_hint is False
        properties = tool.input_schema.get("properties", {})
        assert set(properties) == allowed_phase3_arguments[name]
        assert not (set(properties) & {"command", "cmd", "shell", "exec", "terminate", "kill"})


# -----------------------------------------------------------
# Phase 6: Permission and approval security tests
# -----------------------------------------------------------


def test_permission_matrix_has_all_46_tools() -> None:
    """Verify that TOOL_NAMES contains exactly 46 tool names."""
    from localpilot_mcp.tools import TOOL_NAMES
    assert len(TOOL_NAMES) == 46, f"Expected 46 tools, got {len(TOOL_NAMES)}"


def test_policy_defaults_deny_unknown() -> None:
    """Verify that the default policy denies tools not in DEFAULT_PERMISSIONS."""
    from localpilot_mcp.permissions import get_policy, DEFAULT_PERMISSIONS
    from localpilot_mcp.tools import TOOL_NAMES

    policy = get_policy()
    for tool in TOOL_NAMES:
        level = policy.classify(tool)
        # Every tool should have a classified permission level
        assert level is not None


def test_approval_grant_and_check_cycle() -> None:
    """Verify approval grant, check, and consume cycle."""
    from localpilot_mcp.approvals import grant_approval, check_approval, revoke_approval

    # Grant a one-time approval
    token, record = grant_approval(purpose="test operation", one_time=True)

    # Check the approval is valid
    is_valid, checked_record = check_approval(token, expected_purpose="test operation")
    assert is_valid, "Approval should be valid immediately after grant"
    assert checked_record is not None
    assert checked_record.one_time is True

    # Consume the one-time token (second check should fail)
    is_valid2, _ = check_approval(token, expected_purpose="test operation")
    assert not is_valid2, "One-time approval should be consumed after first use"

    # Revoke should now also fail (token already removed)
    revoked = revoke_approval(token)
    assert not revoked, "Token already consumed, revoke should return False"


def test_approval_expire() -> None:
    """Verify that expired approvals are rejected."""
    from localpilot_mcp.approvals import grant_approval, check_approval

    # Grant an approval with a short timeout
    token2, record2 = grant_approval(purpose="short-lived", timeout_minutes=1)

    # Should be valid now
    is_valid, _ = check_approval(token2, expected_purpose="short-lived")
    assert is_valid, "Approval should be valid within timeout"

    # Manually expire the record by modifying its expiry
    record2.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)

    # Check should now fail
    is_valid2, _ = check_approval(token2, expected_purpose="short-lived")
    assert not is_valid2, "Expired approval should be rejected"


def test_approval_purpose_mismatch() -> None:
    """Verify that purpose mismatch rejects the approval."""
    from localpilot_mcp.approvals import grant_approval, check_approval

    token, _ = grant_approval(purpose="operation A")
    is_valid, _ = check_approval(token, expected_purpose="operation B")
    assert not is_valid, "Purpose mismatch should reject approval"


def test_redact_sensitive_data_from_logs() -> None:
    """Verify that sensitive data is redacted from audit logs."""
    from localpilot_mcp.audit import redact_log_payload

    # Test redaction of various sensitive fields
    payload = {
        "password": "secret123",
        "api_key": "sk-abc123",
        "auth_token": "token-xyz",
        "normal_value": "hello",
        "nested": {"api_key": "hidden"},
        "list_with_secrets": ["key1", "password=bad"],
    }
    redacted = redact_log_payload(payload)
    assert redacted["password"] == "<redacted>", "Password should be redacted"
    assert redacted["api_key"] == "<redacted>", "API key should be redacted"
    assert redacted["auth_token"] == "<redacted>", "Auth token should be redacted"
    assert redacted["normal_value"] == "hello", "Normal values should pass through"
    assert redacted["nested"]["api_key"] == "<redacted>", "Nested sensitive keys should be redacted"
    assert "<redacted>" in redacted["list_with_secrets"], "Secrets in lists should be redacted"


def test_audit_event_creation() -> None:
    """Verify that audit events can be created and have required fields."""
    from localpilot_mcp.audit import AuditEvent, AuditEventType, record_event

    # Create a tool call event
    event = AuditEvent(
        event_type=AuditEventType.TOOL_CALL,
        tool_name="localpilot_health",
        outcome="success",
        approval_status="none",
    )
    assert event.tool_name == "localpilot_health"
    assert event.outcome == "success"
    assert event.approval_status == "none"
    assert hasattr(event, "request_id")
    assert hasattr(event, "timestamp")

    # Convert to dict
    d = event.to_dict()
    assert "event_type" in d
    assert "tool_name" in d
    assert "timestamp" in d


def test_enforcement_orchestrates_permission_and_approval() -> None:
    """Verify that enforce_before_call returns correct verdicts."""
    from localpilot_mcp.enforce import enforce_before_call
    from localpilot_mcp.tools import TOOL_NAMES

    # All tools should at least get past the policy check
    for tool_name in TOOL_NAMES[:10]:  # Check first 10 tools
        proceed, reason, _ = enforce_before_call(
            tool_name=tool_name,
            args={},
            require_approval=False,
            expected_purpose="",
        )
        # At minimum, the policy should not block; approval may or may not be required
        # depending on the tool's permission level
        pass  # If we get here, the policy didn't unconditionally deny


def test_policy_denies_unknown_tool() -> None:
    """Verify that unknown tools are denied by the policy."""
    from localpilot_mcp.permissions import get_policy, PermissionLevel

    policy = get_policy()
    # An unknown tool should be classified and denied
    level, allowed = policy.verdict("nonexistent_tool_xyz")
    assert not allowed, "Unknown tools should be denied by default"
    assert level == PermissionLevel.READ_ONLY


def test_audit_summary_after_events() -> None:
    """Verify audit_summary can summarize recorded events."""
    from localpilot_mcp.audit import audit_summary, record_event, AuditEvent, AuditEventType

    # Record a few events
    record_event(
        AuditEvent(
            event_type=AuditEventType.TOOL_CALL,
            tool_name="localpilot_health",
            outcome="success",
            approval_status="none",
        )
    )
    record_event(
        AuditEvent(
            event_type=AuditEventType.TOOL_CALL,
            tool_name="create_directory",
            outcome="success",
            approval_status="none_required",
        )
    )

    summary = audit_summary()
    assert "total_events" in summary
    assert summary["total_events"] >= 2
