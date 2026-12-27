"""Unit tests for the Phase 3 read-only SystemService."""

from __future__ import annotations

import json
import logging
from datetime import date
from types import SimpleNamespace

import psutil
import pytest

from localpilot_mcp.config import SystemConfig
from localpilot_mcp.errors import SystemServiceError
from localpilot_mcp.system_models import (
    BatteryStatusReport,
    CpuUsageReport,
    DiskUsageEntry,
    DiskUsageReport,
    MemoryUsageReport,
    NetworkInterfacesReport,
    NetworkInterface,
    SystemUptimeReport,
)
from localpilot_mcp import system_service
from localpilot_mcp.system_service import (
    MAX_OFFSET,
    MAX_PROCESS_LIMIT,
    SystemService,
    sanitize_command_line,
)


def make_service(*, include_disks: bool = True, sample: float = 0.0) -> SystemService:
    return SystemService(
        SystemConfig(cpu_sample_seconds=sample, include_disks=include_disks)
    )


def utc_now():
    return system_service.utc_now()


# --------------------------------------------------------------------- CPU
def test_cpu_usage_uses_configured_sample_and_reports_optional_per_cpu(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[float | None, bool]] = []

    def fake_cpu_percent(interval=None, percpu=False):
        calls.append((interval, percpu))
        return [10.0, 20.0] if percpu else 37.26

    monkeypatch.setattr(system_service.psutil, "cpu_percent", fake_cpu_percent)
    monkeypatch.setattr(
        system_service.psutil, "cpu_count", lambda logical=True: 8 if logical else 4
    )
    monkeypatch.setattr(
        system_service.psutil, "cpu_freq", lambda: SimpleNamespace(current=2400.04)
    )
    service = make_service(sample=0.5)

    per_cpu_report = service.get_cpu_usage(per_cpu=True)
    assert calls == [(0.5, True)]
    assert per_cpu_report.logical_cores == 8
    assert per_cpu_report.physical_cores == 4
    assert per_cpu_report.utilization_percent == 15.0
    assert per_cpu_report.per_cpu_percent == [10.0, 20.0]
    assert per_cpu_report.frequency_mhz == 2400.0
    assert per_cpu_report.sample_seconds == 0.5
    assert per_cpu_report.collected_at.tzinfo is not None

    total_report = service.get_cpu_usage()
    assert calls[-1] == (0.5, False)
    assert total_report.utilization_percent == 37.3
    assert total_report.per_cpu_percent == []


def test_cpu_usage_handles_unavailable_frequency_and_clamps_percentages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        system_service.psutil, "cpu_percent", lambda interval=None, percpu=False: 120.7
    )
    monkeypatch.setattr(system_service.psutil, "cpu_count", lambda logical=True: -1)
    monkeypatch.setattr(
        system_service.psutil,
        "cpu_freq",
        lambda: (_ for _ in ()).throw(NotImplementedError("raw-frequency-detail")),
    )
    report = make_service().get_cpu_usage()
    assert report.utilization_percent == 100.0
    assert report.logical_cores is None
    assert report.physical_cores is None
    assert report.frequency_mhz is None


def test_cpu_usage_unavailable_is_a_safe_service_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken_cpu(interval=None, percpu=False):
        raise NotImplementedError("raw-cpu-error-secret")

    monkeypatch.setattr(system_service.psutil, "cpu_percent", broken_cpu)
    with pytest.raises(SystemServiceError) as exc_info:
        make_service().get_cpu_usage()
    assert exc_info.value.code == "system_unavailable"
    assert "raw-cpu-error-secret" not in str(exc_info.value)
    with pytest.raises(SystemServiceError) as invalid:
        make_service().get_cpu_usage(per_cpu="yes")  # type: ignore[arg-type]
    assert invalid.value.code == "invalid_argument"


# ------------------------------------------------------------------ Memory
def test_memory_usage_reports_virtual_and_swap_with_derived_used(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        system_service.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(
            total=16_000_000_000,
            available=6_000_000_000,
            free=5_000_000_000,
            percent=62.54,
        ),
    )
    monkeypatch.setattr(
        system_service.psutil,
        "swap_memory",
        lambda: SimpleNamespace(
            total=4_000_000_000, used=1_000_000_000, free=3_000_000_000, percent=25.04
        ),
    )
    report = make_service().get_memory_usage()
    assert report.total_bytes == 16_000_000_000
    assert report.available_bytes == 6_000_000_000
    assert report.used_bytes == 10_000_000_000
    assert report.free_bytes == 5_000_000_000
    assert report.percent_used == 62.5
    assert report.swap_total_bytes == 4_000_000_000
    assert report.swap_used_bytes == 1_000_000_000
    assert report.swap_free_bytes == 3_000_000_000
    assert report.swap_percent_used == 25.0


def test_memory_usage_clamps_inconsistent_values_and_sanitizes_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        system_service.psutil,
        "virtual_memory",
        lambda: SimpleNamespace(total=100, available=150, free=-4, percent=140.0),
    )
    monkeypatch.setattr(
        system_service.psutil,
        "swap_memory",
        lambda: SimpleNamespace(total=100, used=250, free=-1, percent=-5),
    )
    report = make_service().get_memory_usage()
    assert report.available_bytes == 100
    assert report.used_bytes == 0
    assert report.free_bytes == 0
    assert report.percent_used == 100.0
    assert report.swap_used_bytes == 100
    assert report.swap_free_bytes == 0
    assert report.swap_percent_used == 0.0

    def broken_memory():
        raise OSError("raw-memory-secret")

    monkeypatch.setattr(system_service.psutil, "virtual_memory", broken_memory)
    with pytest.raises(SystemServiceError) as exc_info:
        make_service().get_memory_usage()
    assert exc_info.value.code == "system_unavailable"
    assert "raw-memory-secret" not in str(exc_info.value)


# ------------------------------------------------------------------- Disks
def test_disk_usage_respects_disabled_collection_without_enumeration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def unexpected_partitions(all=False):
        raise AssertionError("disk enumeration must not run when disabled")

    monkeypatch.setattr(
        system_service.psutil, "disk_partitions", unexpected_partitions
    )
    report = make_service(include_disks=False).get_disk_usage()
    assert report.collection_enabled is False
    assert report.status == "disabled"
    assert report.disks == []
    assert report.disk_count == 0


def test_disk_usage_skips_remote_optical_unc_and_blank_partitions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="D:\\", mountpoint="D:\\", fstype="NTFS", opts="rw,remote"),
        SimpleNamespace(device="E:\\", mountpoint="E:\\", fstype="NTFS", opts="rw,cdrom"),
        SimpleNamespace(
            device="\\\\server\\share",
            mountpoint="X:\\",
            fstype="NTFS",
            opts="rw,fixed",
        ),
        SimpleNamespace(device="Y:\\", mountpoint="Y:\\", fstype="", opts="rw,fixed"),
    ]
    consulted: list[str] = []

    def fake_disk_usage(mount: str):
        consulted.append(mount)
        return SimpleNamespace(total=1000, used=400, free=600, percent=40.04)

    monkeypatch.setattr(
        system_service.psutil, "disk_partitions", lambda all=False: partitions
    )
    monkeypatch.setattr(system_service.psutil, "disk_usage", fake_disk_usage)
    report = make_service().get_disk_usage()
    assert consulted == ["C:\\"]
    assert report.status == "ok"
    assert report.collection_enabled is True
    assert report.disk_count == 1
    assert report.disks[0].model_dump() == {
        "device": "C:\\",
        "mountpoint": "C:\\",
        "filesystem": "NTFS",
        "total_bytes": 1000,
        "used_bytes": 400,
        "free_bytes": 600,
        "percent_used": 40.0,
    }


def test_disk_usage_reports_partial_unavailable_and_enumeration_failure(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    partitions = [
        SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS", opts="rw,fixed"),
        SimpleNamespace(device="F:\\", mountpoint="F:\\", fstype="NTFS", opts="rw,fixed"),
    ]

    def flaky_disk_usage(mount: str):
        if mount == "F:\\":
            raise PermissionError("raw-disk-secret")
        return SimpleNamespace(total=100, used=40, free=60, percent=40.0)

    monkeypatch.setattr(
        system_service.psutil, "disk_partitions", lambda all=False: partitions
    )
    monkeypatch.setattr(system_service.psutil, "disk_usage", flaky_disk_usage)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    partial = make_service().get_disk_usage()
    assert partial.status == "partial"
    assert [disk.device for disk in partial.disks] == ["C:\\"]
    assert "raw-disk-secret" not in caplog.text
    skipped = [
        record for record in caplog.records if record.getMessage() == "system.disk_skipped"
    ]
    assert len(skipped) == 1
    assert skipped[0].error_type == "PermissionError"

    def all_fail(mount: str):
        raise OSError("raw-disk-secret")

    monkeypatch.setattr(system_service.psutil, "disk_usage", all_fail)
    unavailable = make_service().get_disk_usage()
    assert unavailable.status == "unavailable"
    assert unavailable.disks == []
    assert unavailable.disk_count == 0

    def broken_partitions(all=False):
        raise OSError("raw-enumeration-secret")

    monkeypatch.setattr(system_service.psutil, "disk_partitions", broken_partitions)
    failed = make_service().get_disk_usage()
    assert failed.status == "unavailable"
    assert failed.collection_enabled is True
    assert "raw-enumeration-secret" not in caplog.text


# --------------------------------------------------------------- Processes
def _process_info(
    pid: int,
    name: str,
    username: str,
    status: str,
    *,
    cpu: float | None = 1.0,
    memory_percent: float | None = 2.0,
    rss: int | None = 100,
    threads: int | None = 3,
    created: float | None = 1_700_000_000.0,
):
    return {
        "pid": pid,
        "name": name,
        "username": username,
        "status": status,
        "cpu_percent": cpu,
        "memory_percent": memory_percent,
        "memory_info": SimpleNamespace(rss=rss) if rss is not None else None,
        "num_threads": threads,
        "create_time": created,
    }


def _fake_process_iterator(
    infos: list[dict], captured: dict | None = None
):
    def fake_iter(attrs=None, ad_value=None):
        if captured is not None:
            captured["attrs"] = attrs
            captured["ad_value"] = ad_value
        return [SimpleNamespace(info=info) for info in infos]

    return fake_iter


def test_running_processes_filters_sorts_and_paginates_without_command_lines(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict = {}
    infos = [
        _process_info(
            300,
            "Gamma.exe",
            "CORP\\Carol",
            "sleeping",
            cpu=0.5,
            memory_percent=2.54,
            rss=300,
            threads=2,
        ),
        _process_info(
            100,
            "Alpha.exe",
            "CORP\\Alice",
            "running",
            cpu=150.04,
            memory_percent=120.0,
            rss=100,
            threads=5,
        ),
        _process_info(
            200,
            "alpha-helper.exe",
            "CORP\\Alice",
            "running",
            cpu=-4.0,
            memory_percent=50.06,
            rss=500,
            threads=None,
            created=None,
        ),
        SimpleNamespace(info=None),  # malformed records are skipped safely
        SimpleNamespace(info={"pid": True, "name": "bad-pid"}),
    ]
    monkeypatch.setattr(
        system_service.psutil,
        "process_iter",
        _fake_process_iterator(infos, captured),
    )
    service = make_service()

    report = service.get_running_processes()
    assert captured["attrs"] == [
        "pid",
        "name",
        "username",
        "status",
        "cpu_percent",
        "memory_percent",
        "memory_info",
        "num_threads",
        "create_time",
    ]
    assert captured["ad_value"] is None
    assert not (set(captured["attrs"]) & {"cmdline", "environ", "connections"})
    assert report.status == "ok"
    assert report.total_processes_scanned == 3
    assert report.total_matches == 3
    assert report.offset == 0
    assert report.limit == 50
    assert [item.pid for item in report.processes] == [100, 200, 300]
    assert report.has_more is False
    assert report.next_offset is None
    assert report.filters.model_dump() == {
        "name_contains": None,
        "user_contains": None,
        "status": None,
        "pid": None,
    }

    first = report.processes[0]
    assert first.name == "Alpha.exe"
    assert first.username == "CORP\\Alice"
    assert first.status == "running"
    assert first.cpu_percent == 150.0
    assert first.memory_percent == 100.0
    assert first.rss_bytes == 100
    assert first.num_threads == 5
    assert first.create_time is not None
    second = report.processes[1]
    assert second.cpu_percent == 0.0
    assert second.memory_percent == 50.1
    assert second.create_time is None
    assert second.num_threads is None

    filtered = service.get_running_processes(
        name_contains="ALPHA",
        user_contains="alice",
        status="RUNNING",
    )
    assert filtered.total_matches == 2
    assert [item.pid for item in filtered.processes] == [100, 200]
    assert filtered.filters.name_contains == "ALPHA"
    assert filtered.filters.status == "RUNNING"

    by_pid = service.get_running_processes(pid=200)
    assert [item.pid for item in by_pid.processes] == [200]
    assert by_pid.filters.pid == 200
    assert service.get_running_processes(name_contains="missing").total_matches == 0
    assert service.get_running_processes(user_contains="nobody").processes == []
    assert service.get_running_processes(status="sleeping").processes[0].pid == 300

    page_one = service.get_running_processes(limit=1, offset=0)
    assert [item.pid for item in page_one.processes] == [100]
    assert page_one.returned_count == 1
    assert page_one.has_more is True
    assert page_one.next_offset == 1
    page_two = service.get_running_processes(limit=1, offset=1)
    assert [item.pid for item in page_two.processes] == [200]
    assert page_two.has_more is True
    page_three = service.get_running_processes(limit=1, offset=2)
    assert [item.pid for item in page_three.processes] == [300]
    assert page_three.has_more is False
    assert page_three.next_offset is None
    beyond = service.get_running_processes(offset=99)
    assert beyond.processes == []
    assert beyond.returned_count == 0
    assert beyond.has_more is False


def test_running_processes_partial_and_unavailable_enumeration_are_safe(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(
        system_service.psutil,
        "process_iter",
        lambda attrs=None, ad_value=None: [],
    )
    assert make_service().get_running_processes().status == "ok"

    monkeypatch.setattr(
        system_service.psutil,
        "process_iter",
        lambda attrs=None, ad_value=None: (_ for _ in ()).throw(
            OSError("raw-process-secret")
        ),
    )
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    unavailable = make_service().get_running_processes()
    assert unavailable.status == "unavailable"
    assert unavailable.total_processes_scanned == 0
    assert "raw-process-secret" not in caplog.text
    assert any(
        record.getMessage() == "system.processes_partial"
        and record.error_type == "OSError"
        for record in caplog.records
    )

    one = _process_info(42, "one.exe", "CORP\\User", "running")

    def generator_then_fail(attrs=None, ad_value=None):
        yield SimpleNamespace(info=one)
        raise OSError("raw-generator-secret")

    monkeypatch.setattr(system_service.psutil, "process_iter", generator_then_fail)
    partial = make_service().get_running_processes()
    assert partial.status == "partial"
    assert partial.total_processes_scanned == 1
    assert [item.pid for item in partial.processes] == [42]
    assert "raw-generator-secret" not in caplog.text


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"limit": 0}, "invalid_limit"),
        ({"limit": MAX_PROCESS_LIMIT + 1}, "invalid_limit"),
        ({"limit": True}, "invalid_limit"),
        ({"offset": -1}, "invalid_offset"),
        ({"offset": MAX_OFFSET + 1}, "invalid_offset"),
        ({"offset": False}, "invalid_offset"),
        ({"name_contains": ""}, "invalid_filter"),
        ({"name_contains": "   "}, "invalid_filter"),
        ({"name_contains": "x" * 129}, "invalid_filter"),
        ({"user_contains": "bad\x00value"}, "invalid_filter"),
        ({"status": "x" * 33}, "invalid_filter"),
        ({"pid": 0}, "invalid_pid"),
        ({"pid": True}, "invalid_pid"),
    ],
)
def test_running_processes_rejects_invalid_inputs(
    kwargs: dict, code: str
) -> None:
    with pytest.raises(SystemServiceError) as exc_info:
        make_service().get_running_processes(**kwargs)
    assert exc_info.value.code == code


class FullFakeProcess:
    def __init__(self, pid: int = 1234) -> None:
        self.pid = pid
        self.forbidden_accesses: list[str] = []

    def name(self):
        return "demo.exe"

    def username(self):
        return "CORP\\Demo"

    def status(self):
        return "running"

    def exe(self):
        return "C:\\Apps\\demo.exe"

    def cwd(self):
        return "C:\\Work"

    def cmdline(self):
        return [
            "demo.exe",
            "--password",
            "hunter2-secret",
            "--token=abc123-secret",
            "API_KEY=topsecret-api",
            "https://alice:pa55-secret@example.test/path?token=query-secret&x=1",
            "--host",
            "example.test",
        ]

    def create_time(self):
        return 1_700_000_000.0

    def cpu_percent(self, interval=None):
        return 12.34

    def cpu_times(self):
        return SimpleNamespace(user=1.2349, system=0.5)

    def memory_info(self):
        return SimpleNamespace(rss=1_000, vms=2_000)

    def memory_percent(self):
        return 3.26

    def num_threads(self):
        return 4

    def num_handles(self):
        return 50

    def nice(self):
        return 0

    def io_counters(self):
        return SimpleNamespace(read_bytes=1_000_000, write_bytes=2_000_000)

    def environ(self):
        self.forbidden_accesses.append("environ")
        raise AssertionError("process environment must never be read")

    def open_files(self):
        self.forbidden_accesses.append("open_files")
        raise AssertionError("open files must never be read")

    def connections(self, kind=None):
        self.forbidden_accesses.append("connections")
        raise AssertionError("process connections must never be read")

    def threads(self):
        self.forbidden_accesses.append("threads")
        raise AssertionError("threads must never be read")


def test_process_details_redacts_command_line_and_never_reads_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FullFakeProcess()
    monkeypatch.setattr(system_service.psutil, "Process", lambda pid: fake)
    report = make_service().get_process_details(1234)
    assert fake.forbidden_accesses == []
    assert report.pid == 1234
    assert report.found is True
    assert report.accessible is True
    assert report.inspection_status == "ok"
    assert report.name == "demo.exe"
    assert report.username == "CORP\\Demo"
    assert report.state == "running"
    assert report.executable == "C:\\Apps\\demo.exe"
    assert report.cwd == "C:\\Work"
    assert report.create_time is not None
    assert report.cpu_percent == 12.3
    assert report.cpu_user_seconds == 1.235
    assert report.cpu_system_seconds == 0.5
    assert report.memory_rss_bytes == 1000
    assert report.memory_vms_bytes == 2000
    assert report.memory_percent == 3.3
    assert report.num_threads == 4
    assert report.num_handles == 50
    assert report.nice == 0
    assert report.io_read_bytes == 1_000_000
    assert report.io_write_bytes == 2_000_000
    assert report.command_line_redacted is True
    assert report.command_line_truncated is False
    assert report.command_line[0] == "demo.exe"
    assert report.command_line[1:3] == ["--password", "[REDACTED]"]
    assert report.command_line[3] == "--token=[REDACTED]"
    assert report.command_line[4] == "API_KEY=[REDACTED]"
    assert report.command_line[5] == (
        "https://[REDACTED]@example.test/path?token=[REDACTED]&x=1"
    )
    assert report.command_line[6:] == ["--host", "example.test"]

    serialized = json.dumps(report.model_dump(mode="json"))
    for secret in (
        "hunter2-secret",
        "abc123-secret",
        "topsecret-api",
        "pa55-secret",
        "query-secret",
    ):
        assert secret not in serialized
    assert "environ" not in report.model_dump()


def test_process_details_not_found_and_access_denied_are_structured(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def missing(pid: int):
        raise psutil.NoSuchProcess(pid)

    monkeypatch.setattr(system_service.psutil, "Process", missing)
    not_found = make_service().get_process_details(999_999)
    assert not_found.pid == 999_999
    assert not_found.found is False
    assert not_found.accessible is False
    assert not_found.inspection_status == "not_found"
    assert not_found.command_line == []

    def denied(pid: int):
        raise psutil.AccessDenied(pid)

    monkeypatch.setattr(system_service.psutil, "Process", denied)
    access_denied = make_service().get_process_details(4)
    assert access_denied.found is True
    assert access_denied.accessible is False
    assert access_denied.inspection_status == "access_denied"
    assert access_denied.name is None


def test_process_details_handles_partial_and_total_field_access_denial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class PartiallyDenied(FullFakeProcess):
        def exe(self):
            raise psutil.AccessDenied(self.pid)

        def cmdline(self):
            raise psutil.AccessDenied(self.pid)

    partial_fake = PartiallyDenied()
    monkeypatch.setattr(system_service.psutil, "Process", lambda pid: partial_fake)
    partial = make_service().get_process_details(1234)
    assert partial.found is True
    assert partial.accessible is True
    assert partial.inspection_status == "partial"
    assert partial.name == "demo.exe"
    assert partial.executable is None
    assert partial.command_line == []
    assert partial.command_line_redacted is False

    class AllDenied:
        def __getattr__(self, name: str):
            def denied(*args, **kwargs):
                raise psutil.AccessDenied(4)

            return denied

    monkeypatch.setattr(system_service.psutil, "Process", lambda pid: AllDenied())
    denied = make_service().get_process_details(4)
    assert denied.found is True
    assert denied.accessible is False
    assert denied.inspection_status == "access_denied"
    assert denied.name is None
    assert denied.cpu_percent is None
    assert denied.command_line == []


def test_process_details_optional_unsupported_fields_and_vanished_process(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class OptionalMissing(FullFakeProcess):
        def num_handles(self):
            raise NotImplementedError("not on this OS")

        def io_counters(self):
            raise NotImplementedError("no IO counters")

        def nice(self):
            raise psutil.AccessDenied(self.pid)

    optional_fake = OptionalMissing()
    monkeypatch.setattr(system_service.psutil, "Process", lambda pid: optional_fake)
    optional = make_service().get_process_details(1234)
    assert optional.inspection_status == "partial"
    assert optional.accessible is True
    assert optional.num_handles is None
    assert optional.io_read_bytes is None
    assert optional.io_write_bytes is None
    assert optional.nice is None

    class Vanished:
        def __getattr__(self, name: str):
            def gone(*args, **kwargs):
                raise psutil.NoSuchProcess(1234)

            return gone

    monkeypatch.setattr(system_service.psutil, "Process", lambda pid: Vanished())
    vanished = make_service().get_process_details(1234)
    assert vanished.found is False
    assert vanished.inspection_status == "not_found"
    assert vanished.accessible is False


@pytest.mark.parametrize("pid", [0, -1, True, "123", 4_294_967_296])
def test_process_details_rejects_invalid_pid(pid) -> None:
    with pytest.raises(SystemServiceError) as exc_info:
        make_service().get_process_details(pid)
    assert exc_info.value.code == "invalid_pid"


def test_command_line_sanitizer_redacts_sensitive_forms_and_bounds_output() -> None:
    tokens = [
        "app.exe",
        "--password",
        "hunter2",
        "--token=abc123",
        "/api-key:xyz789",
        "DB_PASSWORD=topsecret",
        "NORMAL=visible",
        "--host",
        "example.com",
        "https://alice:s3cr3t@example.com/path?token=abc123&x=1",
        "Authorization: Bearer bearer-secret-value",
        "AKIAABCDEFGHIJKLMNOP",
        "ghp_" + "A" * 24,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart12",
    ]
    sanitized, redacted, truncated = sanitize_command_line(tokens)
    assert redacted is True
    assert truncated is False
    assert sanitized[0:5] == [
        "app.exe",
        "--password",
        "[REDACTED]",
        "--token=[REDACTED]",
        "/api-key:[REDACTED]",
    ]
    assert sanitized[5:7] == ["DB_PASSWORD=[REDACTED]", "NORMAL=visible"]
    assert sanitized[7:9] == ["--host", "example.com"]
    joined = " ".join(sanitized)
    for secret in (
        "hunter2",
        "abc123",
        "xyz789",
        "topsecret",
        "s3cr3t",
        "bearer-secret-value",
        "AKIAABCDEFGHIJKLMNOP",
        "ghp_",
        "eyJhbGciOiJIUzI1NiJ9",
    ):
        assert secret not in joined
    assert sanitized[9] == "https://[REDACTED]@example.com/path?token=[REDACTED]&x=1"
    assert sanitized[10] == "Authorization: Bearer [REDACTED]"
    assert sanitized[11:14] == ["[REDACTED]", "[REDACTED]", "[REDACTED]"]

    tail = sanitize_command_line(["app", "--password"])
    assert tail[0] == ["app", "--password"]
    assert tail[1] is True
    assert tail[2] is False

    bounded, bounded_redacted, bounded_truncated = sanitize_command_line(
        ["app"] + [str(index) for index in range(100)]
    )
    assert len(bounded) == 64
    assert bounded_redacted is False
    assert bounded_truncated is True

    long_token, _, long_truncated = sanitize_command_line(["x" * 600])
    assert len(long_token[0]) == 512
    assert long_truncated is True

    assert sanitize_command_line("not-a-list") == ([], False, False)
    assert sanitize_command_line(None) == ([], False, False)
    no_redaction, redacted_flag, truncated_flag = sanitize_command_line(
        ["app.exe", "--host", "example.com", "plain-argument"]
    )
    assert no_redaction == ["app.exe", "--host", "example.com", "plain-argument"]
    assert redacted_flag is False
    assert truncated_flag is False


# ---------------------------------------------------------------- Network
def test_network_interfaces_maps_families_statuses_and_skips_blank_addresses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    addresses = {
        "Ethernet": [
            SimpleNamespace(
                family=SimpleNamespace(name="AF_INET"),
                address="192.168.1.10",
                netmask="255.255.255.0",
                broadcast="192.168.1.255",
            ),
            SimpleNamespace(
                family=SimpleNamespace(name="AF_INET6"),
                address="fe80::1",
                netmask=None,
                broadcast=None,
            ),
            SimpleNamespace(
                family=SimpleNamespace(name="AF_LINK"),
                address="AA-BB-CC-DD-EE-FF",
                netmask=None,
                broadcast=None,
            ),
            SimpleNamespace(
                family=SimpleNamespace(name="AF_UNSPEC"), address="", netmask=None, broadcast=None
            ),
        ],
        "Loopback": [
            SimpleNamespace(
                family=2, address="127.0.0.1", netmask="255.0.0.0", broadcast=None
            )
        ],
    }
    stats = {
        "Ethernet": SimpleNamespace(isup=True, speed=1000.0, mtu=1500),
        "Loopback": SimpleNamespace(isup=False, speed=0, mtu=65536),
    }
    monkeypatch.setattr(system_service.psutil, "net_if_addrs", lambda: addresses)
    monkeypatch.setattr(system_service.psutil, "net_if_stats", lambda: stats)
    report = make_service().get_network_interfaces()
    assert report.status == "ok"
    assert report.interface_count == 2
    assert [item.name for item in report.interfaces] == ["Ethernet", "Loopback"]
    ethernet, loopback = report.interfaces
    assert ethernet.is_up is True
    assert ethernet.status == "up"
    assert ethernet.speed_mbps == 1000.0
    assert ethernet.mtu == 1500
    assert [address.family for address in ethernet.addresses] == [
        "IPv4",
        "IPv6",
        "MAC",
    ]
    assert ethernet.addresses[0].model_dump() == {
        "family": "IPv4",
        "address": "192.168.1.10",
        "netmask": "255.255.255.0",
        "broadcast": "192.168.1.255",
    }
    assert loopback.is_up is False
    assert loopback.status == "down"
    assert loopback.speed_mbps is None
    assert loopback.mtu == 65536
    assert loopback.addresses[0].family == "IPv4"


def test_network_interfaces_partial_and_unavailable_paths(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    monkeypatch.setattr(
        system_service.psutil,
        "net_if_addrs",
        lambda: {
            "Ethernet": [
                SimpleNamespace(
                    family=2, address="10.0.0.2", netmask=None, broadcast=None
                )
            ]
        },
    )

    def broken_stats():
        raise OSError("raw-stats-secret")

    monkeypatch.setattr(system_service.psutil, "net_if_stats", broken_stats)
    partial = make_service().get_network_interfaces()
    assert partial.status == "partial"
    assert partial.interface_count == 1
    assert partial.interfaces[0].status == "unknown"
    assert partial.interfaces[0].is_up is False
    assert partial.interfaces[0].speed_mbps is None
    assert "raw-stats-secret" not in caplog.text

    monkeypatch.setattr(
        system_service.psutil,
        "net_if_addrs",
        lambda: {"Ethernet": [], "Wi-Fi": []},
    )
    monkeypatch.setattr(
        system_service.psutil,
        "net_if_stats",
        lambda: {"Ethernet": SimpleNamespace(isup=True, speed=100, mtu=1500)},
    )
    missing_stats = make_service().get_network_interfaces()
    assert missing_stats.status == "partial"
    by_name = {item.name: item for item in missing_stats.interfaces}
    assert by_name["Ethernet"].status == "up"
    assert by_name["Wi-Fi"].status == "unknown"

    def both_broken():
        raise psutil.Error("raw-both-secret")

    monkeypatch.setattr(system_service.psutil, "net_if_addrs", both_broken)
    monkeypatch.setattr(system_service.psutil, "net_if_stats", both_broken)
    unavailable = make_service().get_network_interfaces()
    assert unavailable.status == "unavailable"
    assert unavailable.interface_count == 0
    assert unavailable.interfaces == []
    assert "raw-both-secret" not in caplog.text


def _connection(
    family,
    socket_type,
    local,
    remote,
    state: str,
    pid: int | None,
    *,
    secret_fd: int = 999,
):
    local_address = (
        SimpleNamespace(ip=local[0], port=local[1]) if isinstance(local, tuple) else local
    )
    remote_address = (
        SimpleNamespace(ip=remote[0], port=remote[1]) if isinstance(remote, tuple) and remote else remote
    )
    return SimpleNamespace(
        family=family,
        type=socket_type,
        laddr=local_address,
        raddr=remote_address,
        status=state,
        pid=pid,
        fd=secret_fd,
    )


def test_network_connections_filters_paginates_and_never_exposes_fd(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_connections = [
        _connection(
            SimpleNamespace(name="AF_INET"),
            SimpleNamespace(name="SOCK_STREAM"),
            SimpleNamespace(ip="127.0.0.1", port=8080),
            (),
            "LISTEN",
            200,
        ),
        _connection(
            SimpleNamespace(name="AF_INET6"),
            SimpleNamespace(name="SOCK_STREAM"),
            ("::1", 8080),
            SimpleNamespace(ip="::1", port=50000),
            "ESTABLISHED",
            100,
        ),
        _connection(
            2,
            1,
            SimpleNamespace(ip="0.0.0.0", port=5353),
            SimpleNamespace(ip="", port=0),
            "NONE",
            None,
        ),
        _connection(
            SimpleNamespace(name="AF_INET"),
            SimpleNamespace(name="SOCK_DGRAM"),
            ("127.0.0.1", 5000),
            ("8.8.8.8", 53),
            "ESTABLISHED",
            100,
        ),
    ]
    seen_kinds: list[str] = []

    def fake_net_connections(kind="inet"):
        seen_kinds.append(kind)
        return raw_connections

    monkeypatch.setattr(system_service.psutil, "net_connections", fake_net_connections)
    service = make_service()
    report = service.get_network_connections(limit=2)
    assert seen_kinds == ["inet"]
    assert report.kind == "inet"
    assert report.status == "ok"
    assert report.total_connections == 4
    assert report.total_matches == 4
    assert report.limit == 2
    assert report.offset == 0
    assert report.returned_count == 2
    assert report.has_more is True
    assert report.next_offset == 2
    assert report.filters.model_dump() == {
        "status": None,
        "pid": None,
        "local_port": None,
    }

    second_page = service.get_network_connections(limit=2, offset=2)
    assert second_page.returned_count == 2
    assert second_page.has_more is False
    assert second_page.next_offset is None
    all_items = report.connections + second_page.connections
    assert [item.pid for item in all_items] == [None, 100, 100, 200]
    assert [item.family for item in all_items] == ["IPv4", "IPv4", "IPv6", "IPv4"]
    assert [item.type for item in all_items] == ["tcp", "udp", "tcp", "tcp"]
    assert all_items[0].local_address == "0.0.0.0"
    assert all_items[0].remote_port == 0
    assert all_items[1].remote_address == "8.8.8.8"
    assert all_items[2].remote_port == 50000
    assert all_items[3].status == "LISTEN"
    serialized = json.dumps(report.model_dump(mode="json"))
    assert '"fd"' not in serialized
    assert "secret_fd" not in serialized

    monkeypatch.setattr(
        system_service.psutil, "net_connections", lambda kind="inet": raw_connections
    )
    listen = service.get_network_connections(status="listen")
    assert listen.filters.status == "LISTEN"
    assert [item.pid for item in listen.connections] == [200]
    established = service.get_network_connections(status="ESTABLISHED")
    assert [item.pid for item in established.connections] == [100, 100]
    by_pid = service.get_network_connections(pid=100)
    assert by_pid.total_matches == 2
    by_port = service.get_network_connections(local_port=5000)
    assert [item.local_port for item in by_port.connections] == [5000]
    no_match = service.get_network_connections(status="CLOSE_WAIT")
    assert no_match.connections == []
    beyond = service.get_network_connections(offset=50)
    assert beyond.connections == []
    assert beyond.has_more is False

    tcp_only = service.get_network_connections(kind="tcp")
    assert tcp_only.kind == "tcp"


def test_network_connections_permission_denied_and_unavailable_are_structured(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")

    def denied(kind="inet"):
        raise psutil.AccessDenied(0)

    monkeypatch.setattr(system_service.psutil, "net_connections", denied)
    access_denied = make_service().get_network_connections(
        kind="tcp", status="LISTEN", pid=10, local_port=80, limit=5, offset=2
    )
    assert access_denied.status == "access_denied"
    assert access_denied.connections == []
    assert access_denied.returned_count == 0
    assert access_denied.total_connections == 0
    assert access_denied.has_more is False
    assert access_denied.next_offset is None
    assert access_denied.kind == "tcp"
    assert access_denied.limit == 5
    assert access_denied.offset == 2
    assert access_denied.filters.model_dump() == {
        "status": "LISTEN",
        "pid": 10,
        "local_port": 80,
    }
    assert any(
        record.getMessage() == "system.connections_access_denied"
        for record in caplog.records
    )

    def broken(kind="inet"):
        raise OSError("raw-connections-secret")

    monkeypatch.setattr(system_service.psutil, "net_connections", broken)
    unavailable = make_service().get_network_connections()
    assert unavailable.status == "unavailable"
    assert unavailable.connections == []
    assert "raw-connections-secret" not in caplog.text


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"kind": "unix"}, "invalid_filter"),
        ({"kind": 5}, "invalid_filter"),
        ({"status": "bad status!"}, "invalid_filter"),
        ({"status": ""}, "invalid_filter"),
        ({"status": "x" * 33}, "invalid_filter"),
        ({"pid": 0}, "invalid_pid"),
        ({"pid": True}, "invalid_pid"),
        ({"local_port": -1}, "invalid_port"),
        ({"local_port": 65536}, "invalid_port"),
        ({"local_port": False}, "invalid_port"),
        ({"limit": 0}, "invalid_limit"),
        ({"limit": 201}, "invalid_limit"),
        ({"offset": -1}, "invalid_offset"),
        ({"offset": True}, "invalid_offset"),
    ],
)
def test_network_connections_rejects_invalid_inputs(kwargs: dict, code: str) -> None:
    with pytest.raises(SystemServiceError) as exc_info:
        make_service().get_network_connections(**kwargs)
    assert exc_info.value.code == code


# ---------------------------------------------------------------- Battery
def test_battery_status_present_absent_and_unavailable(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(
        system_service.psutil,
        "sensors_battery",
        lambda: SimpleNamespace(percent=63.44, secsleft=-2, power_plugged=True),
    )
    on_ac = make_service().get_battery_status()
    assert on_ac.status == "ok"
    assert on_ac.available is True
    assert on_ac.percent == 63.4
    assert on_ac.plugged_in is True
    assert on_ac.power_source == "ac"
    assert on_ac.seconds_left is None

    monkeypatch.setattr(
        system_service.psutil,
        "sensors_battery",
        lambda: SimpleNamespace(percent=42.94, secsleft=3600, power_plugged=False),
    )
    on_battery = make_service().get_battery_status()
    assert on_battery.status == "ok"
    assert on_battery.percent == 42.9
    assert on_battery.plugged_in is False
    assert on_battery.power_source == "battery"
    assert on_battery.seconds_left == 3600

    monkeypatch.setattr(
        system_service.psutil,
        "sensors_battery",
        lambda: SimpleNamespace(percent=150.0, secsleft=-1, power_plugged=None),
    )
    unknown_plug = make_service().get_battery_status()
    assert unknown_plug.status == "ok"
    assert unknown_plug.percent == 100.0
    assert unknown_plug.plugged_in is None
    assert unknown_plug.power_source == "unknown"
    assert unknown_plug.seconds_left is None

    monkeypatch.setattr(
        system_service.psutil,
        "sensors_battery",
        lambda: SimpleNamespace(percent=88.0, secsleft=-2, power_plugged=None),
    )
    inferred_ac = make_service().get_battery_status()
    assert inferred_ac.plugged_in is True
    assert inferred_ac.power_source == "ac"

    monkeypatch.setattr(system_service.psutil, "sensors_battery", lambda: None)
    absent = make_service().get_battery_status()
    assert absent.status == "not_present"
    assert absent.available is False
    assert absent.percent is None
    assert absent.power_source == "unknown"

    def unsupported():
        raise NotImplementedError("raw-battery-secret")

    monkeypatch.setattr(system_service.psutil, "sensors_battery", unsupported)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    unavailable = make_service().get_battery_status()
    assert unavailable.status == "unavailable"
    assert unavailable.available is False
    assert unavailable.power_source == "unknown"
    assert "raw-battery-secret" not in caplog.text


# --------------------------------------------------------------- Windows registry
class FakeOsRegistry:
    HKEY_LOCAL_MACHINE = "HKLM"

    def __init__(self, values: dict, *, fail_open: bool = False) -> None:
        self.values = values
        self.fail_open = fail_open
        self.queried: list[str] = []
        self.closed = 0
        self.open_access: int | None = None

    def OpenKey(self, root, path, reserved=0, access=0):
        assert root == self.HKEY_LOCAL_MACHINE
        assert path == system_service._WINDOWS_VERSION_KEY
        self.open_access = access
        if self.fail_open:
            raise PermissionError("raw-registry-secret")
        return "version-key"

    def QueryValueEx(self, key, name):
        assert key == "version-key"
        self.queried.append(name)
        if name not in self.values:
            raise FileNotFoundError(name)
        value = self.values[name]
        return value, 1

    def CloseKey(self, key):
        assert key == "version-key"
        self.closed += 1


@pytest.mark.skipif(system_service.os.name != "nt", reason="Windows registry behavior")
def test_os_information_reads_whitelisted_windows_version_values(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake = FakeOsRegistry(
        {
            "ProductName": "Windows 11 Pro",
            "DisplayVersion": "24H2",
            "CurrentBuild": "26100",
            "CurrentBuildNumber": "26100",
            "UBR": 1742,
            "EditionID": "Professional",
            "InstallationType": "Client",
            "ReleaseId": "2009",
            "DigitalProductId": b"must-never-be-read",
            "ProductKey": "must-never-be-read",
            "RegisteredOwner": "must-never-be-read",
        }
    )
    monkeypatch.setattr(system_service, "winreg", fake)
    report = make_service().get_os_information()
    assert report.os_name == "Windows"
    assert report.is_windows is True
    assert report.hostname
    assert report.architecture
    assert report.registry_status == "ok"
    assert report.windows_product_name == "Windows 11 Pro"
    assert report.windows_display_version == "24H2"
    assert report.windows_build == "26100"
    assert report.windows_ubr == 1742
    assert report.windows_edition_id == "Professional"
    assert report.windows_installation_type == "Client"
    assert set(fake.queried) <= set(system_service._WINDOWS_VERSION_VALUES)
    assert not (
        set(fake.queried)
        & {"DigitalProductId", "ProductKey", "RegisteredOwner", "InstallDate"}
    )
    assert fake.closed == 1
    assert fake.open_access is not None
    assert "must-never-be-read" not in json.dumps(report.model_dump(mode="json"))


@pytest.mark.skipif(system_service.os.name != "nt", reason="Windows registry behavior")
def test_os_information_registry_fallback_and_failure_are_safe(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeOsRegistry(
        {
            "ProductName": "Windows Test",
            "ReleaseId": "22H2",
            "CurrentBuildNumber": "19045",
            "UBR": -5,
        }
    )
    monkeypatch.setattr(system_service, "winreg", fake)
    fallback = make_service().get_os_information()
    assert fallback.registry_status == "ok"
    assert fallback.windows_display_version == "22H2"
    assert fallback.windows_build == "19045"
    assert fallback.windows_ubr is None
    assert fallback.windows_edition_id is None

    failing = FakeOsRegistry({}, fail_open=True)
    monkeypatch.setattr(system_service, "winreg", failing)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    unavailable = make_service().get_os_information()
    assert unavailable.registry_status == "unavailable"
    assert unavailable.windows_product_name is None
    assert unavailable.os_name == "Windows"
    assert "raw-registry-secret" not in caplog.text
    assert failing.closed == 0


# ------------------------------------------------------ Installed applications
class FakeRegistryKey:
    def __init__(self, label: str, values: dict | None = None, children: dict | None = None):
        self.label = label
        self.values = values or {}
        self.children = children or {}


class FakeUninstallWinreg:
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_CURRENT_USER = "HKCU"
    KEY_READ = 0x20019
    KEY_WOW64_64KEY = 0x0100
    KEY_WOW64_32KEY = 0x0200

    def __init__(self, roots: dict) -> None:
        self.roots = roots
        self.queried: list[str] = []
        self.closed: list[str] = []
        self.opened_roots: list[tuple] = []

    def OpenKey(self, key, subkey, reserved=0, access=0):
        if isinstance(key, str):
            view = access & (self.KEY_WOW64_64KEY | self.KEY_WOW64_32KEY)
            value = self.roots.get((key, subkey, view))
            if value is None:
                raise FileNotFoundError(subkey)
            if isinstance(value, Exception):
                raise value
            self.opened_roots.append((key, subkey, view))
            return value
        if isinstance(key, FakeRegistryKey):
            child = key.children.get(subkey)
            if child is None:
                raise FileNotFoundError(subkey)
            if isinstance(child, Exception):
                raise child
            return child
        raise AssertionError(f"unexpected registry key {key!r}")

    def EnumKey(self, key, index):
        names = list(key.children)
        if index >= len(names):
            raise OSError("no more registry entries")
        return names[index]

    def QueryValueEx(self, key, name):
        self.queried.append(name)
        if name not in key.values:
            raise FileNotFoundError(name)
        return key.values[name], 1

    def CloseKey(self, key):
        self.closed.append(key.label)


def _uninstall_roots() -> dict:
    key64 = FakeRegistryKey(
        "hklm64",
        children={
            "Alpha": FakeRegistryKey(
                "hklm64-alpha",
                {
                    "DisplayName": " Alpha App ",
                    "DisplayVersion": "1.2",
                    "Publisher": "Acme",
                    "InstallDate": "20240131",
                    "EstimatedSize": 1024,
                    "SystemComponent": 0,
                    "UninstallString": "msiexec /x SECRET_UNINSTALL_STRING",
                    "DisplayIcon": "C:\\secret\\icon.ico",
                    "InstallLocation": "C:\\secret\\location",
                    "ProductKey": "SECRET_PRODUCT_KEY",
                },
            ),
            "AlphaDuplicate": FakeRegistryKey(
                "hklm64-alpha-dup",
                {
                    "DisplayName": "alpha app",
                    "DisplayVersion": "1.2",
                    "Publisher": "ACME",
                },
            ),
            "SystemComponent": FakeRegistryKey(
                "hklm64-system",
                {"DisplayName": "Hidden System Component", "SystemComponent": 1},
            ),
            "Patch": FakeRegistryKey(
                "hklm64-patch",
                {"DisplayName": "Alpha Patch", "ParentKeyName": "Alpha App"},
            ),
            "Blank": FakeRegistryKey("hklm64-blank", {"DisplayVersion": "9.9"}),
            "Beta": FakeRegistryKey(
                "hklm64-beta",
                {
                    "DisplayName": "Beta\x1fApp",
                    "DisplayVersion": 2,
                    "InstallDate": "2024-99-99",
                    "EstimatedSize": "not-an-integer",
                    "UninstallString": "SECRET_UNINSTALL_STRING_TWO",
                },
            ),
        },
    )
    key32 = FakeRegistryKey(
        "hklm32",
        children={
            "Alpha32": FakeRegistryKey(
                "hklm32-alpha",
                {
                    "DisplayName": "Alpha App",
                    "DisplayVersion": "1.2",
                    "Publisher": "Acme",
                },
            ),
            "Gamma": FakeRegistryKey(
                "hklm32-gamma",
                {
                    "DisplayName": "Gamma",
                    "DisplayVersion": "3.0",
                    "Publisher": "Gamma Corp",
                    "InstallDate": "20231201",
                    "EstimatedSize": 2048,
                },
            ),
        },
    )
    key_user = FakeRegistryKey(
        "hkcu",
        children={
            "UserApp": FakeRegistryKey(
                "hkcu-user",
                {"DisplayName": "User Tool", "DisplayVersion": "0.1"},
            )
        },
    )
    return {
        ("HKLM", system_service._UNINSTALL_KEY, 0x0100): key64,
        ("HKLM", system_service._UNINSTALL_KEY, 0x0200): key32,
        ("HKCU", system_service._UNINSTALL_KEY, 0): key_user,
    }


@pytest.mark.skipif(system_service.os.name != "nt", reason="Windows registry behavior")
def test_installed_applications_merges_deduplicates_and_never_reads_secret_values(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    fake = FakeUninstallWinreg(_uninstall_roots())
    monkeypatch.setattr(system_service, "winreg", fake)
    caplog.set_level(logging.INFO, logger="localpilot_mcp.system_service")
    report = make_service().get_installed_applications()
    assert report.status == "ok"
    assert report.truncated is False
    assert report.application_count == 4
    assert [item.name for item in report.applications] == [
        "Alpha App",
        "Beta App",
        "Gamma",
        "User Tool",
    ]
    alpha, beta, gamma, user_tool = report.applications
    assert alpha.model_dump(mode="json") == {
        "name": "Alpha App",
        "version": "1.2",
        "publisher": "Acme",
        "installed_date": "2024-01-31",
        "estimated_size_bytes": 1_048_576,
    }
    assert alpha.installed_date == date(2024, 1, 31)
    assert beta.version == "2"
    assert beta.publisher is None
    assert beta.installed_date is None
    assert beta.estimated_size_bytes is None
    assert gamma.publisher == "Gamma Corp"
    assert gamma.installed_date == date(2023, 12, 1)
    assert gamma.estimated_size_bytes == 2_097_152
    assert user_tool.version == "0.1"
    assert user_tool.publisher is None

    assert set(fake.queried) <= set(system_service._APPLICATION_VALUES)
    assert not (
        set(fake.queried)
        & {
            "UninstallString",
            "DisplayIcon",
            "InstallLocation",
            "ProductKey",
            "QuietUninstallString",
        }
    )
    serialized = json.dumps(report.model_dump(mode="json"))
    logs = caplog.text
    for secret in (
        "SECRET_UNINSTALL_STRING",
        "C:\\secret\\icon.ico",
        "C:\\secret\\location",
        "SECRET_PRODUCT_KEY",
    ):
        assert secret not in serialized
        assert secret not in logs
    assert "hklm64" in fake.closed
    assert "hklm32" in fake.closed
    assert "hkcu" in fake.closed
    assert len(fake.closed) >= 12


@pytest.mark.skipif(system_service.os.name != "nt", reason="Windows registry behavior")
def test_installed_applications_partial_unavailable_and_truncated(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    roots = _uninstall_roots()
    roots[("HKCU", system_service._UNINSTALL_KEY, 0)] = PermissionError(
        "raw-hkcu-secret"
    )
    roots[("HKLM", system_service._UNINSTALL_KEY, 0x0200)] = FakeRegistryKey(
        "hklm32",
        children={
            "Good": FakeRegistryKey("good", {"DisplayName": "Good App"}),
            "Broken": PermissionError("raw-child-secret"),
        },
    )
    fake = FakeUninstallWinreg(roots)
    monkeypatch.setattr(system_service, "winreg", fake)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    partial = make_service().get_installed_applications()
    assert partial.status == "partial"
    assert "Good App" in [item.name for item in partial.applications]
    assert "raw-hkcu-secret" not in caplog.text
    assert "raw-child-secret" not in caplog.text
    warnings = [record for record in caplog.records if record.levelname == "WARNING"]
    assert any(
        record.getMessage() == "system.applications_registry_root_skipped"
        and record.error_type == "PermissionError"
        for record in warnings
    )
    assert any(
        record.getMessage() == "system.applications_registry_key_skipped"
        and record.error_type == "PermissionError"
        for record in warnings
    )

    all_failed = FakeUninstallWinreg(
        {
            ("HKLM", system_service._UNINSTALL_KEY, 0x0100): PermissionError("raw"),
            ("HKLM", system_service._UNINSTALL_KEY, 0x0200): FileNotFoundError("raw"),
            ("HKCU", system_service._UNINSTALL_KEY, 0): OSError("raw"),
        }
    )
    monkeypatch.setattr(system_service, "winreg", all_failed)
    unavailable = make_service().get_installed_applications()
    assert unavailable.status == "unavailable"
    assert unavailable.applications == []
    assert unavailable.application_count == 0
    assert unavailable.truncated is False

    roots = _uninstall_roots()
    roots[("HKLM", system_service._UNINSTALL_KEY, 0x0100)] = FakeRegistryKey(
        "hklm64",
        children={
            "A": FakeRegistryKey("a", {"DisplayName": "A App"}),
            "B": FakeRegistryKey("b", {"DisplayName": "B App"}),
            "C": FakeRegistryKey("c", {"DisplayName": "C App"}),
        },
    )
    monkeypatch.setattr(system_service, "winreg", FakeUninstallWinreg(roots))
    monkeypatch.setattr(system_service, "MAX_INSTALLED_APPLICATIONS", 2)
    truncated = make_service().get_installed_applications()
    assert truncated.status == "ok"
    assert truncated.truncated is True
    assert truncated.application_count == 2
    assert [item.name for item in truncated.applications] == ["A App", "Alpha App"]


@pytest.mark.skipif(system_service.os.name != "nt", reason="Windows registry behavior")
def test_installed_applications_unavailable_without_winreg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(system_service, "winreg", None)
    report = make_service().get_installed_applications()
    assert report.status == "unavailable"
    assert report.applications == []
    assert report.application_count == 0
    assert report.truncated is False


# ------------------------------------------------------------------ Uptime
def test_system_uptime_computes_boot_time_and_units(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        system_service.psutil, "boot_time", lambda: 1_700_000_000.0
    )
    monkeypatch.setattr(system_service.time, "time", lambda: 1_700_090_000.0)
    report = make_service().get_system_uptime()
    assert report.status == "ok"
    assert report.boot_time is not None
    assert report.boot_time.timestamp() == pytest.approx(1_700_000_000.0)
    assert report.uptime_seconds == 90_000.0
    assert report.uptime_hours == 25.0
    assert report.uptime_days == pytest.approx(1.042)


def test_system_uptime_unavailable_and_clock_skew_are_safe(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def broken_boot():
        raise OSError("raw-boot-secret")

    monkeypatch.setattr(system_service.psutil, "boot_time", broken_boot)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    failed = make_service().get_system_uptime()
    assert failed.status == "unavailable"
    assert failed.boot_time is None
    assert failed.uptime_seconds is None
    assert "raw-boot-secret" not in caplog.text

    monkeypatch.setattr(
        system_service.psutil, "boot_time", lambda: 1_700_000_000.0
    )
    monkeypatch.setattr(system_service.time, "time", lambda: 1_699_999_000.0)
    skewed = make_service().get_system_uptime()
    assert skewed.status == "ok"
    assert skewed.uptime_seconds == 0.0
    assert skewed.uptime_hours == 0.0
    assert skewed.uptime_days == 0.0


# ------------------------------------------------------------------ Health
def _cpu_report(percent: float) -> CpuUsageReport:
    return CpuUsageReport(
        collected_at=utc_now(),
        logical_cores=8,
        physical_cores=4,
        utilization_percent=percent,
        per_cpu_percent=[],
        frequency_mhz=None,
        sample_seconds=0.0,
    )


def _memory_report(percent: float, swap_percent: float = 5.0) -> MemoryUsageReport:
    return MemoryUsageReport(
        collected_at=utc_now(),
        total_bytes=1000,
        available_bytes=int(1000 * (1 - percent / 100)),
        used_bytes=int(1000 * percent / 100),
        free_bytes=0,
        percent_used=percent,
        swap_total_bytes=100,
        swap_used_bytes=int(swap_percent),
        swap_free_bytes=100 - int(swap_percent),
        swap_percent_used=swap_percent,
    )


def _disk_report(*percentages: float) -> DiskUsageReport:
    disks = [
        DiskUsageEntry(
            device=f"{chr(ord('C') + index)}:\\",
            mountpoint=f"{chr(ord('C') + index)}:\\",
            filesystem="NTFS",
            total_bytes=100,
            used_bytes=int(percent),
            free_bytes=100 - int(percent),
            percent_used=percent,
        )
        for index, percent in enumerate(percentages)
    ]
    return DiskUsageReport(
        collected_at=utc_now(),
        collection_enabled=True,
        status="ok",
        disks=disks,
        disk_count=len(disks),
    )


def _battery_report(
    percent: float | None, plugged: bool | None, status: str = "ok"
) -> BatteryStatusReport:
    available = status == "ok"
    return BatteryStatusReport(
        collected_at=utc_now(),
        status=status,  # type: ignore[arg-type]
        available=available,
        percent=percent if available else None,
        plugged_in=plugged if available else None,
        power_source=("ac" if plugged else "battery") if plugged is not None else "unknown",
        seconds_left=None,
    )


def _uptime_report(seconds: float = 3600.0) -> SystemUptimeReport:
    return SystemUptimeReport(
        collected_at=utc_now(),
        status="ok",
        boot_time=None,
        uptime_seconds=seconds,
        uptime_hours=seconds / 3600,
        uptime_days=seconds / 86400,
    )


def _interfaces_report(status: str = "ok") -> NetworkInterfacesReport:
    return NetworkInterfacesReport(
        collected_at=utc_now(),
        status=status,  # type: ignore[arg-type]
        interface_count=0 if status == "unavailable" else 2,
        interfaces=[]
        if status == "unavailable"
        else [
            NetworkInterface(
                name="Ethernet", is_up=True, status="up", addresses=[]
            ),
            NetworkInterface(name="Wi-Fi", is_up=False, status="down", addresses=[]),
        ],
    )


def _patch_health_components(
    monkeypatch: pytest.MonkeyPatch,
    service: SystemService,
    *,
    cpu=12.5,
    memory=40.0,
    swap=5.0,
    disks: tuple[float, ...] = (50.0, 60.0),
    battery=(80.0, True),
    uptime=3600.0,
    pids=(1, 2, 3),
    interfaces_status: str = "ok",
) -> None:
    monkeypatch.setattr(service, "get_cpu_usage", lambda **kwargs: _cpu_report(cpu))
    monkeypatch.setattr(
        service, "get_memory_usage", lambda: _memory_report(memory, swap)
    )
    monkeypatch.setattr(service, "get_disk_usage", lambda: _disk_report(*disks))
    monkeypatch.setattr(
        service,
        "get_battery_status",
        lambda: _battery_report(battery[0], battery[1]),
    )
    monkeypatch.setattr(service, "get_system_uptime", lambda: _uptime_report(uptime))
    monkeypatch.setattr(system_service.psutil, "pids", lambda: list(pids))
    monkeypatch.setattr(
        service, "get_network_interfaces", lambda: _interfaces_report(interfaces_status)
    )


def test_health_summary_healthy_baseline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = make_service()
    _patch_health_components(monkeypatch, service)
    report = service.get_system_health_summary()
    assert report.overall_status == "healthy"
    assert report.issues == []
    assert report.cpu.model_dump() == {
        "status": "healthy",
        "utilization_percent": 12.5,
    }
    assert report.memory.model_dump() == {
        "status": "healthy",
        "percent_used": 40.0,
        "swap_percent_used": 5.0,
    }
    assert report.disks.model_dump() == {
        "status": "healthy",
        "collection_enabled": True,
        "disk_count": 2,
        "max_percent_used": 60.0,
    }
    assert report.battery.model_dump() == {
        "status": "healthy",
        "available": True,
        "percent": 80.0,
        "plugged_in": True,
    }
    assert report.uptime_seconds == 3600.0
    assert report.process_count == 3
    assert report.network_interface_count == 2
    assert report.network_interfaces_up == 1


def test_health_summary_thresholds_and_worst_status(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    service = make_service()
    _patch_health_components(
        monkeypatch,
        service,
        cpu=95.0,
        memory=80.0,
        disks=(85.0, 20.0),
        battery=(20.0, False),
        uptime=0.0,
        pids=(),
        interfaces_status="unavailable",
    )
    report = service.get_system_health_summary()
    assert report.overall_status == "critical"
    assert report.cpu.status == "critical"
    assert report.memory.status == "warning"
    assert report.disks.status == "warning"
    assert report.disks.max_percent_used == 85.0
    assert report.battery.status == "warning"
    assert report.issues == [
        "CPU utilization is critically high.",
        "Memory utilization is high.",
        "One or more local disks are nearly full.",
        "Battery charge is low and not charging.",
    ]
    assert report.uptime_seconds == 0.0
    assert report.process_count == 0
    assert report.network_interface_count is None
    assert report.network_interfaces_up is None

    _patch_health_components(
        monkeypatch,
        service,
        cpu=84.9,
        memory=79.9,
        swap=99.0,
        disks=(84.9,),
        battery=(20.1, False),
    )
    just_below = service.get_system_health_summary()
    assert just_below.overall_status == "healthy"
    assert just_below.issues == []
    assert just_below.cpu.status == "healthy"
    assert just_below.memory.status == "healthy"
    assert just_below.disks.status == "healthy"
    assert just_below.battery.status == "healthy"

    _patch_health_components(
        monkeypatch,
        service,
        cpu=12.0,
        memory=90.0,
        disks=(95.0,),
        battery=(5.0, True),
    )
    critical = service.get_system_health_summary()
    assert critical.overall_status == "critical"
    assert critical.memory.status == "critical"
    assert critical.disks.status == "critical"
    assert critical.battery.status == "healthy"
    assert critical.issues == [
        "Memory utilization is critically high.",
        "One or more local disks are critically full.",
    ]

    _patch_health_components(
        monkeypatch,
        service,
        cpu=12.0,
        memory=40.0,
        disks=(50.0,),
        battery=(10.0, False),
    )
    battery_critical = service.get_system_health_summary()
    assert battery_critical.battery.status == "critical"
    assert battery_critical.overall_status == "critical"
    assert battery_critical.issues == ["Battery charge is critically low and not charging."]

    _patch_health_components(
        monkeypatch,
        service,
        battery=(5.0, True),
    )
    plugged_low = service.get_system_health_summary()
    assert plugged_low.battery.status == "healthy"
    assert plugged_low.overall_status == "healthy"
    assert plugged_low.issues == []


def test_health_summary_degrades_gracefully_and_never_leaks_error_text(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    service = make_service(include_disks=False)
    _patch_health_components(monkeypatch, service)
    monkeypatch.setattr(
        service,
        "get_disk_usage",
        lambda: DiskUsageReport(
            collected_at=utc_now(),
            collection_enabled=False,
            status="disabled",
            disks=[],
            disk_count=0,
        ),
    )

    def broken_cpu(**kwargs):
        raise RuntimeError("cpu-health-secret")

    def broken_uptime():
        raise RuntimeError("uptime-health-secret")

    def broken_pids():
        raise OSError("pid-health-secret")

    monkeypatch.setattr(service, "get_cpu_usage", broken_cpu)
    monkeypatch.setattr(service, "get_system_uptime", broken_uptime)
    monkeypatch.setattr(system_service.psutil, "pids", broken_pids)
    monkeypatch.setattr(
        service,
        "get_battery_status",
        lambda: _battery_report(None, None, status="not_present"),
    )
    monkeypatch.setattr(
        service, "get_network_interfaces", lambda: _interfaces_report("unavailable")
    )
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.system_service")
    report = service.get_system_health_summary()
    assert report.overall_status == "healthy"
    assert report.cpu.status == "unknown"
    assert report.cpu.utilization_percent is None
    assert report.memory.status == "healthy"
    assert report.disks.status == "unknown"
    assert report.disks.collection_enabled is False
    assert report.battery.status == "unknown"
    assert report.uptime_seconds is None
    assert report.process_count is None
    assert report.network_interface_count is None
    assert report.network_interfaces_up is None
    assert report.issues == ["CPU health could not be determined."]
    for secret in ("cpu-health-secret", "uptime-health-secret", "pid-health-secret"):
        assert secret not in caplog.text
        assert secret not in json.dumps(report.model_dump(mode="json"))
    warning_events = [record.getMessage() for record in caplog.records]
    assert "system.health_cpu_unavailable" in warning_events
    assert "system.health_uptime_unavailable" in warning_events
    assert "system.health_processes_unavailable" in warning_events

    def broken_memory():
        raise RuntimeError("memory-health-secret")

    def broken_disks():
        raise RuntimeError("disk-health-secret")

    monkeypatch.setattr(service, "get_memory_usage", broken_memory)
    monkeypatch.setattr(service, "get_disk_usage", broken_disks)
    all_unknown = service.get_system_health_summary()
    assert all_unknown.overall_status == "unknown"
    assert all_unknown.cpu.status == "unknown"
    assert all_unknown.memory.status == "unknown"
    assert all_unknown.disks.status == "unknown"
    assert all_unknown.battery.status == "unknown"
    for expected in (
        "CPU health could not be determined.",
        "Memory health could not be determined.",
        "Disk health could not be determined.",
    ):
        assert expected in all_unknown.issues
    for secret in ("memory-health-secret", "disk-health-secret"):
        assert secret not in caplog.text
        assert secret not in json.dumps(all_unknown.model_dump(mode="json"))
