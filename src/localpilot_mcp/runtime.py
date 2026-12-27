"""Process-local runtime state shared by the LocalPilot tools."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .application_service import ApplicationService
from .browser_service import BrowserService
from .config import AppConfig
from .docker_service import DockerService
from .filesystem_service import FilesystemService
from .network_service import NetworkService
from .service_inspector import ServiceInspector
from .system_service import SystemService

__all__ = ["RuntimeState"]


@dataclass(slots=True)
class RuntimeState:
    """Tracks immutable configuration, startup time and tool call counters."""

    config: AppConfig
    started_at: datetime
    started_monotonic: float
    filesystem: FilesystemService
    system: SystemService
    applications: ApplicationService
    services: ServiceInspector
    docker: DockerService
    browser: BrowserService | None = None
    network: NetworkService | None = None
    registered_tools: tuple[str, ...] = ()
    _tool_call_counts: dict[str, int] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @classmethod
    def create(
        cls,
        config: AppConfig,
        *,
        now: datetime | None = None,
        monotonic: float | None = None,
    ) -> "RuntimeState":
        return cls(
            config=config,
            started_at=now or datetime.now(timezone.utc),
            started_monotonic=time.monotonic() if monotonic is None else monotonic,
            filesystem=FilesystemService(config.filesystem),
            system=SystemService(config.system),
            applications=ApplicationService(config.applications),
            services=ServiceInspector(config.local_services),
            docker=DockerService(config.docker),
            browser=BrowserService(config.browser) if config.browser.enabled else None,
            network=NetworkService(config.network) if config.network.enabled else None,
        )

    @property
    def uptime_seconds(self) -> float:
        return round(max(0.0, time.monotonic() - self.started_monotonic), 3)

    def record_tool_call(self, tool_name: str) -> None:
        with self._lock:
            self._tool_call_counts[tool_name] = (
                self._tool_call_counts.get(tool_name, 0) + 1
            )

    def tool_call_count(self, tool_name: str) -> int:
        with self._lock:
            return self._tool_call_counts.get(tool_name, 0)

    def call_counts_snapshot(self) -> dict[str, int]:
        with self._lock:
            return {
                name: self._tool_call_counts.get(name, 0)
                for name in self.registered_tools
            }
