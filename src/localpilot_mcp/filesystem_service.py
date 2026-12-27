"""Workspace-scoped filesystem service for the Phase 2 LocalPilot tools.

This module is the single enforcement point for filesystem policy:

* every input path is validated, canonicalized and checked against the
  configured approved roots before it is used;
* symlink and junction inputs are rejected, and Microsoft reparse points are
  never followed while listing or searching;
* file content operations are limited to configured extensions and byte sizes;
* overwrite, move, rename and delete operations require explicit confirmation;
* every successful modification, and every rejected/failed modification
  attempt, is written to the structured audit log without file contents.
"""

from __future__ import annotations

import errno
import fnmatch
import logging
import os
import shutil
import stat
import tempfile
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypeVar

from .config import FilesystemConfig
from .errors import FilesystemError
from .filesystem_models import (
    DeleteFileReport,
    DirectoryCreateReport,
    DirectoryEntry,
    FileMetadataReport,
    FileWriteReport,
    ListDirectoryReport,
    MoveFileReport,
    ReadFileReport,
    RenameFileReport,
    SearchFilesReport,
    SearchMatch,
)

__all__ = ["FilesystemService", "MAX_SEARCH_SCAN_ENTRIES"]

logger = logging.getLogger(__name__)

MAX_PATH_LENGTH = 1024
MAX_QUERY_LENGTH = 256
MAX_COMPONENT_LENGTH = 255
MAX_SEARCH_SCAN_ENTRIES = 10_000
_READ_CHUNK_LIMIT_PADDING = 1

_WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')
_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }
)
_DENIED_ERROR_CODES = frozenset(
    {
        "confirmation_required",
        "overwrite_not_confirmed",
        "path_outside_roots",
        "invalid_path",
        "symlink_not_allowed",
        "unsupported_file_type",
        "unsupported_encoding",
        "file_too_large",
        "permission_denied",
        "already_exists",
    }
)

T = TypeVar("T")


def _utc_from_timestamp(timestamp: float) -> datetime:
    return datetime.fromtimestamp(timestamp, tz=timezone.utc)


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        common = os.path.commonpath([os.fspath(root), os.fspath(candidate)])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(os.fspath(root))


def _is_link(path: Path) -> bool:
    """Return True for symbolic links and Windows junctions even if dangling."""

    try:
        if path.is_symlink():
            return True
        is_junction = getattr(path, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
    except OSError:
        return False
    return False


def _entry_is_link(entry: os.DirEntry[str]) -> bool:
    try:
        if entry.is_symlink():
            return True
        is_junction = getattr(entry, "is_junction", None)
        if is_junction is not None and is_junction():
            return True
    except OSError:
        return True  # be conservative when metadata cannot be read
    return False


def _validate_component(component: str) -> None:
    if not component:
        raise FilesystemError("Path contains an empty component.", code="invalid_path")
    if len(component) > MAX_COMPONENT_LENGTH:
        raise FilesystemError("A path component is too long.", code="invalid_path")
    if os.name != "nt":
        return
    if component[-1] in " .":
        raise FilesystemError(
            "Path components must not end with a dot or space.", code="invalid_path"
        )
    if any(char in _WINDOWS_FORBIDDEN_CHARS for char in component):
        raise FilesystemError(
            "Path contains characters that are not allowed on Windows.",
            code="invalid_path",
        )
    stem = component.split(".", 1)[0].rstrip(" ").upper()
    if stem in _WINDOWS_RESERVED_NAMES:
        raise FilesystemError(
            "Path uses a reserved Windows device name.", code="invalid_path"
        )


def _validate_path_input(raw: str) -> None:
    """Reject malformed, ambiguous, traversal and device paths before resolving."""

    if not isinstance(raw, str):
        raise FilesystemError("Path must be a string.", code="invalid_path")
    if not raw:
        raise FilesystemError("Path must not be empty.", code="invalid_path")
    if len(raw) > MAX_PATH_LENGTH:
        raise FilesystemError(
            f"Path must be at most {MAX_PATH_LENGTH} characters.", code="invalid_path"
        )
    if raw != raw.strip():
        raise FilesystemError(
            "Path must not have leading or trailing whitespace.", code="invalid_path"
        )
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise FilesystemError(
            "Path must not contain control characters.", code="invalid_path"
        )
    if raw.startswith(("\\\\", "//")):
        raise FilesystemError(
            "UNC paths, device paths and network paths are not allowed.",
            code="invalid_path",
        )

    parsed = Path(raw)
    if os.name == "nt":
        if parsed.drive.startswith(("\\\\", "//")):
            raise FilesystemError(
                "UNC paths, device paths and network paths are not allowed.",
                code="invalid_path",
            )
        if not parsed.is_absolute() and (parsed.drive or parsed.root):
            raise FilesystemError(
                "Drive-relative and root-relative paths are not allowed; use a path "
                "relative to the workspace or an absolute path inside an approved root.",
                code="invalid_path",
            )

    components = parsed.parts[1:] if parsed.anchor else parsed.parts
    if ".." in components:
        raise FilesystemError(
            "Path traversal ('..') is not allowed.", code="invalid_path"
        )
    for component in components:
        _validate_component(component)


def _translate_os_error(exc: OSError) -> FilesystemError:
    """Convert an OS error into a safe, stable LocalPilot error."""

    if isinstance(exc, FileNotFoundError):
        return FilesystemError("Path does not exist.", code="not_found")
    if isinstance(exc, IsADirectoryError):
        return FilesystemError("Path is a directory, not a file.", code="not_a_file")
    if isinstance(exc, NotADirectoryError):
        return FilesystemError(
            "A path component is not a directory.", code="not_a_directory"
        )
    if isinstance(exc, FileExistsError):
        return FilesystemError("Path already exists.", code="already_exists")
    if isinstance(exc, PermissionError):
        return FilesystemError(
            "Permission denied by the operating system.", code="permission_denied"
        )
    return FilesystemError("Filesystem operation failed.", code="os_error")


def _safe_log_text(value: Any, *, limit: int = 256) -> str:
    """Make an untrusted path/query safe for a bounded audit log field."""

    text = value if isinstance(value, str) else str(value)
    cleaned = "".join(
        " " if ord(char) < 32 or ord(char) == 127 else char for char in text
    )
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned


def _matches_query(name: str, query: str) -> bool:
    name_folded = name.casefold()
    query_folded = query.casefold()
    if any(char in query_folded for char in "*?["):
        return fnmatch.fnmatchcase(name_folded, query_folded)
    return query_folded in name_folded


def _is_read_only(path: Path, info: os.stat_result) -> bool:
    if os.name == "nt":
        attributes = getattr(info, "st_file_attributes", 0)
        readonly_flag = getattr(stat, "FILE_ATTRIBUTE_READONLY", 0)
        return bool(attributes & readonly_flag)
    return not os.access(path, os.W_OK)


class FilesystemService:
    """Approved-root filesystem operations with audit logging."""

    def __init__(self, config: FilesystemConfig) -> None:
        self._config = config
        self._max_file_bytes = int(config.max_file_bytes)
        self._max_entries = int(config.max_entries)
        if self._max_file_bytes < 1 or self._max_entries < 1:
            raise ValueError("filesystem limits must be positive")

        extensions: list[str] = []
        for raw_extension in config.allowed_extensions:
            extension = raw_extension.strip().lower()
            if not extension.startswith("."):
                extension = "." + extension
            if extension not in extensions:
                extensions.append(extension)
        if not extensions:
            raise ValueError("at least one allowed file extension is required")
        self._allowed_extensions = frozenset(extensions)
        self.allowed_extensions: tuple[str, ...] = tuple(extensions)

        roots: list[Path] = []
        for configured_root in config.effective_approved_roots:
            root = self._canonicalize_root(Path(configured_root))
            if root not in roots:
                roots.append(root)
        if not roots:
            raise ValueError("at least one approved root is required")
        self._roots = tuple(roots)

        workspace = self._canonicalize_root(Path(config.workspace))
        if self._matching_root(workspace) is None:
            raise ValueError("filesystem workspace must be inside an approved root")
        self._workspace = workspace

    @staticmethod
    def _canonicalize_root(path: Path) -> Path:
        try:
            resolved = path.expanduser().resolve(strict=False)
        except (OSError, RuntimeError) as exc:
            raise ValueError("approved root could not be resolved") from exc
        if resolved.parent == resolved:
            raise ValueError("a filesystem or drive root cannot be an approved root")
        return resolved

    @property
    def workspace(self) -> Path:
        return self._workspace

    @property
    def approved_roots(self) -> tuple[Path, ...]:
        return self._roots

    def _matching_root(self, resolved: Path) -> Path | None:
        matches = [root for root in self._roots if _is_within_root(root, resolved)]
        if not matches:
            return None
        # The most specific root wins when roots are nested.
        return max(matches, key=lambda root: len(os.fspath(root)))

    def _relative_log_path(self, resolved: Path) -> str:
        root = self._matching_root(resolved)
        if root is not None:
            try:
                relative = resolved.relative_to(root).as_posix()
                return relative or "."
            except ValueError:
                pass
        return resolved.name or "."

    def _resolve_input(self, raw: str) -> Path:
        _validate_path_input(raw)
        parsed = Path(raw)
        candidate = parsed if parsed.is_absolute() else self._workspace / parsed

        # A link as the final component is never operated on directly: resolved
        # paths could otherwise silently target the link destination.
        if _is_link(candidate):
            raise FilesystemError(
                "Symbolic link and junction paths are not allowed.",
                code="symlink_not_allowed",
            )

        try:
            resolved = candidate.resolve(strict=False)
        except (OSError, RuntimeError):
            raise FilesystemError(
                "Path could not be resolved safely.", code="invalid_path"
            ) from None

        if self._matching_root(resolved) is None:
            raise FilesystemError(
                "Path is outside the approved root directories.",
                code="path_outside_roots",
            )
        return resolved

    def _require_supported_extension(self, path: Path) -> str:
        extension = path.suffix.lower()
        if extension not in self._allowed_extensions:
            shown = extension or "(no extension)"
            raise FilesystemError(
                f"Unsupported file type '{shown}'.", code="unsupported_file_type"
            )
        return extension

    def _require_regular_file(self, path: Path) -> os.stat_result:
        try:
            info = path.stat()
        except OSError as exc:
            raise _translate_os_error(exc) from None
        if stat.S_ISDIR(info.st_mode):
            raise FilesystemError("Path is a directory, not a file.", code="not_a_file")
        if not stat.S_ISREG(info.st_mode):
            raise FilesystemError("Path is not a regular file.", code="not_a_file")
        return info

    def _require_directory(self, path: Path) -> os.stat_result:
        try:
            info = path.stat()
        except OSError as exc:
            raise _translate_os_error(exc) from None
        if not stat.S_ISDIR(info.st_mode):
            raise FilesystemError("Path is not a directory.", code="not_a_directory")
        return info

    def _ensure_parent_directory(self, target: Path) -> None:
        try:
            info = target.parent.stat()
        except FileNotFoundError:
            raise FilesystemError(
                "Parent directory does not exist.", code="not_found"
            ) from None
        except OSError as exc:
            raise _translate_os_error(exc) from None
        if not stat.S_ISDIR(info.st_mode):
            raise FilesystemError(
                "Parent path is not a directory.", code="not_a_directory"
            )

    def _path_exists(self, path: Path) -> bool:
        try:
            path.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise _translate_os_error(exc) from None
        return True

    def _encode_content(self, content: Any) -> bytes:
        if not isinstance(content, str):
            raise FilesystemError("File content must be text.", code="invalid_content")
        try:
            data = content.encode("utf-8")
        except UnicodeEncodeError:
            raise FilesystemError(
                "File content is not valid UTF-8 text.", code="invalid_content"
            ) from None
        if len(data) > self._max_file_bytes:
            raise FilesystemError(
                f"File content exceeds the {self._max_file_bytes}-byte limit.",
                code="file_too_large",
            )
        return data

    def _create_exclusive(self, target: Path, data: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_NOFOLLOW", 0)
        flags |= getattr(os, "O_BINARY", 0)
        descriptor = os.open(os.fspath(target), flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(data)
                handle.flush()
        except Exception:
            # Only clean up the file this call created exclusively.
            try:
                target.unlink()
            except OSError:
                pass
            raise
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass

    def _atomic_replace(self, target: Path, data: bytes) -> None:
        parent = target.parent
        descriptor = -1
        temporary_name: str | None = None
        try:
            descriptor, temporary_name = tempfile.mkstemp(
                prefix=".localpilot-", suffix=".tmp", dir=os.fspath(parent)
            )
            with os.fdopen(descriptor, "wb") as handle:
                descriptor = -1
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, os.fspath(target))
            temporary_name = None
        finally:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            if temporary_name is not None:
                try:
                    os.unlink(temporary_name)
                except OSError:
                    pass

    def _log_modified(
        self,
        operation: str,
        path: Path,
        *,
        destination: Path | None = None,
        byte_count: int | None = None,
    ) -> None:
        extra: dict[str, Any] = {
            "operation": operation,
            "path": self._relative_log_path(path),
            "outcome": "ok",
        }
        if destination is not None:
            extra["destination"] = self._relative_log_path(destination)
        if byte_count is not None:
            extra["byte_count"] = int(byte_count)
        logger.info("filesystem.modified", extra=extra)

    def _log_modification_failure(
        self,
        operation: str,
        path: Any,
        code: str,
        *,
        destination: Any = None,
        error_type: str | None = None,
    ) -> None:
        denied = code in _DENIED_ERROR_CODES
        extra: dict[str, Any] = {
            "operation": operation,
            "path": _safe_log_text(path),
            "outcome": "denied" if denied else "error",
            "error_code": code,
        }
        if destination is not None:
            extra["destination"] = _safe_log_text(destination)
        if error_type is not None:
            extra["error_type"] = error_type
        logger.warning(
            "filesystem.modification_denied"
            if denied
            else "filesystem.modification_failed",
            extra=extra,
        )

    def _run_modification(
        self,
        operation: str,
        *,
        path: Any,
        destination: Any = None,
        action: Callable[[], T],
    ) -> T:
        try:
            return action()
        except FilesystemError as exc:
            self._log_modification_failure(
                operation,
                path,
                exc.code,
                destination=destination,
            )
            raise
        except OSError as exc:
            safe = _translate_os_error(exc)
            self._log_modification_failure(
                operation,
                path,
                safe.code,
                destination=destination,
                error_type=type(exc).__name__,
            )
            raise safe from None
        except Exception as exc:
            self._log_modification_failure(
                operation,
                path,
                "internal_error",
                destination=destination,
                error_type=type(exc).__name__,
            )
            raise

    # ------------------------------------------------------------------
    # Read-only operations
    # ------------------------------------------------------------------
    def list_directory(self, path: str = ".") -> ListDirectoryReport:
        resolved = self._resolve_input(path)
        self._require_directory(resolved)

        entries: list[DirectoryEntry] = []
        truncated = False
        try:
            with os.scandir(os.fspath(resolved)) as iterator:
                for entry in iterator:
                    if len(entries) >= self._max_entries:
                        truncated = True
                        break
                    entries.append(self._describe_entry(entry))
        except OSError as exc:
            raise _translate_os_error(exc) from None

        entries.sort(key=lambda item: (item.name.casefold(), item.name))
        return ListDirectoryReport(
            path=str(resolved),
            entries=entries,
            entry_count=len(entries),
            truncated=truncated,
        )

    @staticmethod
    def _describe_entry(entry: os.DirEntry[str]) -> DirectoryEntry:
        entry_path = Path(entry.path)
        extension = Path(entry.name).suffix.lower()
        if _entry_is_link(entry):
            return DirectoryEntry(
                name=entry.name,
                path=str(entry_path),
                kind="symlink",
                size_bytes=0,
                extension=extension,
            )
        try:
            if entry.is_dir(follow_symlinks=False):
                return DirectoryEntry(
                    name=entry.name,
                    path=str(entry_path),
                    kind="directory",
                    size_bytes=0,
                    extension=extension,
                )
            if entry.is_file(follow_symlinks=False):
                info = entry.stat(follow_symlinks=False)
                return DirectoryEntry(
                    name=entry.name,
                    path=str(entry_path),
                    kind="file",
                    size_bytes=max(0, int(info.st_size)),
                    extension=extension,
                )
        except OSError:
            pass
        return DirectoryEntry(
            name=entry.name,
            path=str(entry_path),
            kind="other",
            size_bytes=0,
            extension=extension,
        )

    def search_files(
        self,
        query: str,
        path: str = ".",
        recursive: bool = True,
    ) -> SearchFilesReport:
        if (
            not isinstance(query, str)
            or not query
            or len(query) > MAX_QUERY_LENGTH
            or query != query.strip()
            or any(ord(char) < 32 or ord(char) == 127 for char in query)
        ):
            raise FilesystemError(
                "Search query must be a non-empty string of at most "
                f"{MAX_QUERY_LENGTH} characters without leading/trailing whitespace.",
                code="invalid_query",
            )

        resolved = self._resolve_input(path)
        self._require_directory(resolved)

        matches: list[SearchMatch] = []
        scanned = 0
        truncated = False
        pending = [resolved]

        while pending and not truncated:
            current = pending.pop()
            current_is_root = current == resolved
            try:
                with os.scandir(os.fspath(current)) as iterator:
                    for entry in iterator:
                        if scanned >= MAX_SEARCH_SCAN_ENTRIES:
                            truncated = True
                            break
                        scanned += 1
                        if _entry_is_link(entry):
                            continue
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if recursive:
                                    pending.append(Path(entry.path))
                                continue
                            if not entry.is_file(follow_symlinks=False):
                                continue
                        except OSError:
                            continue

                        entry_path = Path(entry.path)
                        extension = entry_path.suffix.lower()
                        if extension not in self._allowed_extensions:
                            continue
                        if not _matches_query(entry.name, query):
                            continue
                        if len(matches) >= self._max_entries:
                            truncated = True
                            break
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        matches.append(
                            SearchMatch(
                                name=entry.name,
                                path=str(entry_path),
                                size_bytes=max(0, int(info.st_size)),
                                modified_at=_utc_from_timestamp(info.st_mtime),
                            )
                        )
            except OSError as exc:
                if current_is_root:
                    raise _translate_os_error(exc) from None
                logger.warning(
                    "filesystem.search_skipped",
                    extra={
                        "operation": "search_files",
                        "path": self._relative_log_path(current),
                        "outcome": "skipped",
                        "error_type": type(exc).__name__,
                    },
                )

        matches.sort(key=lambda item: (item.path.casefold(), item.path))
        return SearchFilesReport(
            path=str(resolved),
            query=query,
            matches=matches,
            match_count=len(matches),
            scanned_entries=scanned,
            truncated=truncated,
        )

    def read_file(self, path: str) -> ReadFileReport:
        resolved = self._resolve_input(path)
        extension = self._require_supported_extension(resolved)
        info = self._require_regular_file(resolved)
        if info.st_size > self._max_file_bytes:
            raise FilesystemError(
                f"File exceeds the maximum readable size of "
                f"{self._max_file_bytes} bytes.",
                code="file_too_large",
            )
        try:
            with resolved.open("rb") as handle:
                opened_info = os.fstat(handle.fileno())
                if not stat.S_ISREG(opened_info.st_mode):
                    raise FilesystemError(
                        "Path is not a regular file.", code="not_a_file"
                    )
                data = handle.read(self._max_file_bytes + _READ_CHUNK_LIMIT_PADDING)
        except FilesystemError:
            raise
        except OSError as exc:
            raise _translate_os_error(exc) from None
        if len(data) > self._max_file_bytes:
            raise FilesystemError(
                f"File exceeds the maximum readable size of "
                f"{self._max_file_bytes} bytes.",
                code="file_too_large",
            )
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            raise FilesystemError(
                "File is not valid UTF-8 text.", code="unsupported_encoding"
            ) from None
        return ReadFileReport(
            path=str(resolved),
            name=resolved.name,
            extension=extension,
            size_bytes=len(data),
            encoding="utf-8",
            content=text,
            modified_at=_utc_from_timestamp(opened_info.st_mtime),
        )

    def get_file_metadata(self, path: str) -> FileMetadataReport:
        resolved = self._resolve_input(path)
        try:
            info = resolved.stat()
        except OSError as exc:
            raise _translate_os_error(exc) from None
        if stat.S_ISDIR(info.st_mode):
            kind = "directory"
            size_bytes = 0
        elif stat.S_ISREG(info.st_mode):
            kind = "file"
            size_bytes = max(0, int(info.st_size))
        else:
            raise FilesystemError(
                "Path is not a regular file or directory.",
                code="unsupported_file_type",
            )

        extension = resolved.suffix.lower()
        if hasattr(info, "st_birthtime"):
            created_timestamp = info.st_birthtime
        elif os.name == "nt":
            created_timestamp = info.st_ctime
        else:
            created_timestamp = info.st_mtime
        return FileMetadataReport(
            path=str(resolved),
            name=resolved.name,
            kind=kind,
            extension=extension,
            supported_file_type=extension in self._allowed_extensions,
            size_bytes=size_bytes,
            created_at=_utc_from_timestamp(created_timestamp),
            modified_at=_utc_from_timestamp(info.st_mtime),
            accessed_at=_utc_from_timestamp(info.st_atime),
            read_only=_is_read_only(resolved, info),
        )

    # ------------------------------------------------------------------
    # Mutating operations (all audited)
    # ------------------------------------------------------------------
    def create_file(self, path: str, content: str) -> FileWriteReport:
        def action() -> FileWriteReport:
            data = self._encode_content(content)
            target = self._resolve_input(path)
            self._require_supported_extension(target)
            self._ensure_parent_directory(target)
            if self._path_exists(target):
                raise FilesystemError(
                    "Path already exists. Use write_file with overwrite=true and "
                    "confirm=true to replace an existing file.",
                    code="already_exists",
                )
            self._create_exclusive(target, data)
            report = FileWriteReport(
                path=str(target),
                name=target.name,
                size_bytes=len(data),
                created=True,
                overwritten=False,
            )
            self._log_modified("create_file", target, byte_count=len(data))
            return report

        return self._run_modification("create_file", path=path, action=action)

    def write_file(
        self,
        path: str,
        content: str,
        *,
        overwrite: bool = False,
        confirm: bool = False,
    ) -> FileWriteReport:
        def action() -> FileWriteReport:
            data = self._encode_content(content)
            target = self._resolve_input(path)
            self._require_supported_extension(target)
            self._ensure_parent_directory(target)

            if self._path_exists(target):
                self._require_regular_file(target)
                if not (overwrite and confirm):
                    raise FilesystemError(
                        "File already exists. Set overwrite=true and confirm=true "
                        "to replace it.",
                        code="overwrite_not_confirmed",
                    )
                self._atomic_replace(target, data)
                report = FileWriteReport(
                    path=str(target),
                    name=target.name,
                    size_bytes=len(data),
                    created=False,
                    overwritten=True,
                )
            else:
                self._create_exclusive(target, data)
                report = FileWriteReport(
                    path=str(target),
                    name=target.name,
                    size_bytes=len(data),
                    created=True,
                    overwritten=False,
                )
            self._log_modified("write_file", target, byte_count=len(data))
            return report

        return self._run_modification("write_file", path=path, action=action)

    def create_directory(self, path: str) -> DirectoryCreateReport:
        def action() -> DirectoryCreateReport:
            target = self._resolve_input(path)
            if self._path_exists(target):
                self._require_directory(target)
                return DirectoryCreateReport(path=str(target), created=False)
            target.mkdir(parents=True, exist_ok=False)
            report = DirectoryCreateReport(path=str(target), created=True)
            self._log_modified("create_directory", target)
            return report

        return self._run_modification("create_directory", path=path, action=action)

    def move_file(
        self,
        source_path: str,
        destination_path: str,
        *,
        confirm: bool = False,
    ) -> MoveFileReport:
        def action() -> MoveFileReport:
            source = self._resolve_input(source_path)
            destination = self._resolve_input(destination_path)
            info = self._require_regular_file(source)
            self._require_supported_extension(source)
            self._require_supported_extension(destination)
            self._ensure_parent_directory(destination)
            if source == destination:
                raise FilesystemError(
                    "Source and destination refer to the same path.",
                    code="invalid_path",
                )
            if self._path_exists(destination):
                raise FilesystemError(
                    "Destination already exists; move never overwrites files.",
                    code="already_exists",
                )
            if not confirm:
                raise FilesystemError(
                    "Moving a file requires explicit confirmation. Set confirm=true.",
                    code="confirmation_required",
                )
            try:
                os.rename(os.fspath(source), os.fspath(destination))
            except OSError as exc:
                if (
                    exc.errno == errno.EXDEV
                    or getattr(exc, "winerror", None) == 17
                ):  # cross-device move between approved roots
                    if self._path_exists(destination):
                        raise FilesystemError(
                            "Destination already exists; move never overwrites files.",
                            code="already_exists",
                        ) from None
                    shutil.move(os.fspath(source), os.fspath(destination))
                else:
                    raise
            report = MoveFileReport(
                source_path=str(source),
                destination_path=str(destination),
                size_bytes=max(0, int(info.st_size)),
                moved=True,
            )
            self._log_modified(
                "move_file",
                source,
                destination=destination,
                byte_count=report.size_bytes,
            )
            return report

        return self._run_modification(
            "move_file",
            path=source_path,
            destination=destination_path,
            action=action,
        )

    def _validate_new_name(self, new_name: Any) -> str:
        if not isinstance(new_name, str):
            raise FilesystemError("New name must be a string.", code="invalid_path")
        if not new_name:
            raise FilesystemError("New name must not be empty.", code="invalid_path")
        if len(new_name) > MAX_COMPONENT_LENGTH:
            raise FilesystemError("New name is too long.", code="invalid_path")
        if new_name != new_name.strip():
            raise FilesystemError(
                "New name must not have leading or trailing whitespace.",
                code="invalid_path",
            )
        if any(ord(char) < 32 or ord(char) == 127 for char in new_name):
            raise FilesystemError(
                "New name must not contain control characters.", code="invalid_path"
            )
        if "/" in new_name or "\\" in new_name:
            raise FilesystemError(
                "New name must be a file name, not a path.", code="invalid_path"
            )
        if new_name in (".", ".."):
            raise FilesystemError(
                "New name must not be '.' or '..'.", code="invalid_path"
            )
        _validate_component(new_name)
        return new_name

    def rename_file(
        self,
        path: str,
        new_name: str,
        *,
        confirm: bool = False,
    ) -> RenameFileReport:
        def action() -> RenameFileReport:
            source = self._resolve_input(path)
            info = self._require_regular_file(source)
            self._require_supported_extension(source)
            validated_name = self._validate_new_name(new_name)
            self._require_supported_extension(Path(validated_name))
            destination = source.parent / validated_name
            if self._path_exists(destination):
                raise FilesystemError(
                    "Destination already exists; rename never overwrites files.",
                    code="already_exists",
                )
            if not confirm:
                raise FilesystemError(
                    "Renaming a file requires explicit confirmation. Set confirm=true.",
                    code="confirmation_required",
                )
            os.rename(os.fspath(source), os.fspath(destination))
            report = RenameFileReport(
                source_path=str(source),
                destination_path=str(destination),
                size_bytes=max(0, int(info.st_size)),
                renamed=True,
            )
            self._log_modified(
                "rename_file",
                source,
                destination=destination,
                byte_count=report.size_bytes,
            )
            return report

        return self._run_modification("rename_file", path=path, action=action)

    def delete_file(self, path: str, *, confirm: bool = False) -> DeleteFileReport:
        def action() -> DeleteFileReport:
            target = self._resolve_input(path)
            info = self._require_regular_file(target)
            self._require_supported_extension(target)
            if not confirm:
                raise FilesystemError(
                    "Deleting a file requires explicit confirmation. Set confirm=true.",
                    code="confirmation_required",
                )
            target.unlink()
            report = DeleteFileReport(
                path=str(target),
                size_bytes=max(0, int(info.st_size)),
                deleted=True,
            )
            self._log_modified("delete_file", target, byte_count=report.size_bytes)
            return report

        return self._run_modification("delete_file", path=path, action=action)
