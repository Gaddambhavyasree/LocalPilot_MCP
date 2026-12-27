"""Comprehensive tests for the workspace-scoped FilesystemService.

Every test uses pytest's temporary directories; no real user files are touched.
"""

from __future__ import annotations

import logging
import os
import sys
from pathlib import Path

import pytest

from localpilot_mcp.config import FilesystemConfig
from localpilot_mcp.errors import FilesystemError
from localpilot_mcp.filesystem_service import FilesystemService

OUTSIDE_SENTINEL = "outside-secret-content"


def make_service(
    workspace: Path,
    *,
    approved_roots: tuple[Path, ...] | None = None,
    max_file_bytes: int = 1024,
    max_entries: int = 50,
    allowed_extensions: tuple[str, ...] | None = None,
) -> FilesystemService:
    kwargs: dict = {
        "workspace": workspace,
        "approved_roots": approved_roots if approved_roots is not None else (workspace,),
        "max_file_bytes": max_file_bytes,
        "max_entries": max_entries,
    }
    if allowed_extensions is not None:
        kwargs["allowed_extensions"] = allowed_extensions
    return FilesystemService(FilesystemConfig(**kwargs))


def expect_error(service: FilesystemService, operation: str, *args, **kwargs) -> FilesystemError:
    with pytest.raises(FilesystemError) as caught:
        getattr(service, operation)(*args, **kwargs)
    return caught.value


def make_directory_link(link: Path, target: Path) -> None:
    """Create a directory symlink (or Windows junction) or skip if unsupported."""

    try:
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(target), str(link))
        else:
            os.symlink(target, link, target_is_directory=True)
    except (OSError, ImportError) as exc:  # pragma: no cover - platform fallback
        pytest.skip(f"cannot create directory symlink/junction: {exc}")


@pytest.fixture
def service(workspace: Path) -> FilesystemService:
    return make_service(workspace)


# ---------------------------------------------------------------------------
# Listing and searching
# ---------------------------------------------------------------------------
def test_list_directory_reports_sorted_entries(
    service: FilesystemService, workspace: Path
) -> None:
    (workspace / "b.txt").write_text("bb", encoding="utf-8")
    (workspace / "a.md").write_text("# a", encoding="utf-8")
    (workspace / "sub").mkdir()
    (workspace / "unknown.bin").write_bytes(b"\x00\x01\x02")

    report = service.list_directory(".")
    assert report.path == str(workspace.resolve())
    assert report.entry_count == 4
    assert report.truncated is False
    assert [entry.name for entry in report.entries] == [
        "a.md",
        "b.txt",
        "sub",
        "unknown.bin",
    ]
    by_name = {entry.name: entry for entry in report.entries}
    assert by_name["a.md"].kind == "file"
    assert by_name["a.md"].size_bytes == 3
    assert by_name["a.md"].extension == ".md"
    assert by_name["b.txt"].size_bytes == 2
    assert by_name["sub"].kind == "directory"
    assert by_name["sub"].size_bytes == 0
    assert by_name["unknown.bin"].extension == ".bin"

    # Absolute paths inside approved roots are accepted too.
    absolute = service.list_directory(str((workspace / "sub").resolve()))
    assert absolute.entries == []
    assert absolute.entry_count == 0


def test_list_directory_respects_entry_limit_and_truncation(
    workspace: Path,
) -> None:
    service = make_service(workspace, max_entries=2)
    for name in ("a.txt", "b.txt", "c.txt"):
        (workspace / name).write_text(name, encoding="utf-8")

    report = service.list_directory(".")
    assert report.entry_count == 2
    assert report.truncated is True
    assert [entry.name for entry in report.entries] == ["a.txt", "b.txt"]

    (workspace / "c.txt").unlink()
    report = service.list_directory(".")
    assert report.entry_count == 2
    assert report.truncated is False


def test_list_directory_rejects_missing_and_non_directories(
    service: FilesystemService, workspace: Path
) -> None:
    assert expect_error(service, "list_directory", "missing").code == "not_found"
    (workspace / "file.txt").write_text("x", encoding="utf-8")
    assert expect_error(service, "list_directory", "file.txt").code == "not_a_directory"


def test_search_files_substring_glob_and_recursion(
    service: FilesystemService, workspace: Path
) -> None:
    (workspace / "notes").mkdir()
    (workspace / "notes" / "alpha.md").write_text("a", encoding="utf-8")
    (workspace / "notes" / "beta.txt").write_text("bb", encoding="utf-8")
    (workspace / "notes" / "hidden.bin").write_bytes(b"bin")
    (workspace / "top-alpha.txt").write_text("top", encoding="utf-8")

    substring = service.search_files("alpha")
    assert [match.name for match in substring.matches] == ["alpha.md", "top-alpha.txt"]
    assert [match.name for match in substring.matches] == sorted(
        match.name for match in substring.matches
    )
    assert substring.match_count == 2
    assert substring.scanned_entries >= 4
    assert substring.truncated is False

    glob = service.search_files("*.md", path="notes", recursive=False)
    assert [match.name for match in glob.matches] == ["alpha.md"]

    non_recursive = service.search_files("alpha", recursive=False)
    assert [match.name for match in non_recursive.matches] == ["top-alpha.txt"]

    unsupported = service.search_files("hidden")
    assert unsupported.matches == []
    assert unsupported.match_count == 0


def test_search_files_bounds_results_and_reports_truncation(workspace: Path) -> None:
    service = make_service(workspace, max_entries=2)
    for index in range(4):
        (workspace / f"match-{index}.txt").write_text(str(index), encoding="utf-8")

    report = service.search_files("match")
    assert report.match_count == 2
    assert report.truncated is True
    assert all(match.path.endswith(".txt") for match in report.matches)


def test_search_files_rejects_invalid_query_and_path(
    service: FilesystemService,
) -> None:
    for query in ("", "   ", " x", "x ", "x" * 257, "bad\x00query", "bad\nquery"):
        assert expect_error(service, "search_files", query).code == "invalid_query"
    assert expect_error(service, "search_files", "x", "../outside").code == "invalid_path"
    assert expect_error(service, "search_files", "x", "missing").code == "not_found"


# ---------------------------------------------------------------------------
# Path validation and traversal
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        " notes.txt",
        "notes.txt ",
        "bad\x00name.txt",
        "bad\nname.txt",
        "x" * 1025,
        "../outside.txt",
        "..",
        "sub/../../outside.txt",
        "sub/../inside.txt",
        "sub\\..\\..\\outside.txt",
        "\\\\server\\share\\file.txt",
        "//server/share/file.txt",
    ],
)
def test_malformed_and_traversal_paths_are_rejected(
    service: FilesystemService, workspace: Path, bad_path: str
) -> None:
    (workspace / "inside.txt").write_text("inside", encoding="utf-8")
    error = expect_error(service, "read_file", bad_path)
    assert error.code == "invalid_path"
    assert ".." not in str(error) or "traversal" in str(error)


def test_absolute_paths_outside_approved_roots_are_rejected(
    service: FilesystemService, workspace: Path, tmp_path: Path
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text(OUTSIDE_SENTINEL, encoding="utf-8")
    sibling = tmp_path / "workspace-evil"
    sibling.mkdir()
    sibling_file = sibling / "secret.txt"
    sibling_file.write_text(OUTSIDE_SENTINEL, encoding="utf-8")

    for path in (str(outside), str(outside.resolve()), str(sibling_file)):
        assert expect_error(service, "read_file", path).code == "path_outside_roots"
    assert expect_error(service, "list_directory", str(tmp_path)).code == "path_outside_roots"
    assert (
        expect_error(
            service, "create_file", str(sibling / "new.txt"), "x"
        ).code
        == "path_outside_roots"
    )
    assert not (sibling / "new.txt").exists()

    (workspace / "inside.txt").write_text("inside", encoding="utf-8")
    assert (
        expect_error(service, "move_file", "inside.txt", str(outside), confirm=True).code
        == "path_outside_roots"
    )
    assert outside.read_text(encoding="utf-8") == OUTSIDE_SENTINEL
    assert (workspace / "inside.txt").exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific path rules")
@pytest.mark.parametrize(
    ("bad_path", "expected_code"),
    [
        ("C:relative.txt", "invalid_path"),
        ("\\rooted.txt", "invalid_path"),
        ("CON.txt", "invalid_path"),
        ("aux", "invalid_path"),
        ("NUL.md", "invalid_path"),
        ("COM1.txt", "invalid_path"),
        ("LPT9.log", "invalid_path"),
        ("trailing-dot.txt.", "invalid_path"),
        ("name?.txt", "invalid_path"),
        ("notes.txt:stream", "invalid_path"),
    ],
)
def test_windows_ambiguous_and_device_names_are_rejected(
    service: FilesystemService, bad_path: str, expected_code: str
) -> None:
    assert expect_error(service, "get_file_metadata", bad_path).code == expected_code


def test_absolute_path_inside_approved_root_is_allowed(
    service: FilesystemService, workspace: Path
) -> None:
    target = workspace / "nested" / "file.txt"
    target.parent.mkdir()
    target.write_text("absolute ok", encoding="utf-8")

    report = service.read_file(str(target.resolve()))
    assert report.content == "absolute ok"
    assert report.path == str(target.resolve())


def test_configured_additional_approved_root_can_be_used_by_absolute_path(
    workspace: Path, tmp_path: Path
) -> None:
    second = tmp_path / "second-root"
    second.mkdir()
    (second / "notes.txt").write_text("second root", encoding="utf-8")
    (tmp_path / "unapproved.txt").write_text("no", encoding="utf-8")
    service = make_service(workspace, approved_roots=(workspace, second))

    report = service.read_file(str(second / "notes.txt"))
    assert report.content == "second root"
    with pytest.raises(FilesystemError) as caught:
        service.read_file(str(tmp_path / "unapproved.txt"))
    assert caught.value.code == "path_outside_roots"
    # Relative paths always resolve against the workspace, never the other root.
    assert expect_error(service, "read_file", "notes.txt").code == "not_found"


def test_service_rejects_workspace_outside_approved_roots(
    workspace: Path, tmp_path: Path
) -> None:
    other = tmp_path / "other"
    other.mkdir()
    with pytest.raises(ValueError, match="inside an approved root"):
        make_service(workspace, approved_roots=(other,))


# ---------------------------------------------------------------------------
# Symlink / junction escape prevention
# ---------------------------------------------------------------------------
def test_junction_escape_is_denied_for_reads_listing_and_search(
    service: FilesystemService, workspace: Path, tmp_path: Path
) -> None:
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text(OUTSIDE_SENTINEL, encoding="utf-8")
    make_directory_link(workspace / "escape", outside_dir)

    # Traversing through the link resolves outside the approved root.
    error = expect_error(service, "read_file", "escape/secret.txt")
    assert error.code == "path_outside_roots"
    assert OUTSIDE_SENTINEL not in str(error)

    # The link itself is rejected rather than followed.
    assert expect_error(service, "list_directory", "escape").code == "symlink_not_allowed"
    assert expect_error(service, "get_file_metadata", "escape").code == "symlink_not_allowed"

    listing = service.list_directory(".")
    assert [(entry.name, entry.kind) for entry in listing.entries] == [
        ("escape", "symlink")
    ]
    # Search and listing never follow the link into the outside directory.
    assert service.search_files("secret").matches == []


def test_junction_escape_is_denied_for_all_modifications(
    service: FilesystemService, workspace: Path, tmp_path: Path
) -> None:
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text(OUTSIDE_SENTINEL, encoding="utf-8")
    (workspace / "inside.txt").write_text("inside", encoding="utf-8")
    make_directory_link(workspace / "escape", outside_dir)

    assert expect_error(service, "create_file", "escape/new.txt", "bad").code == "path_outside_roots"
    assert (
        expect_error(
            service,
            "write_file",
            "escape/secret.txt",
            "overwritten",
            overwrite=True,
            confirm=True,
        ).code
        == "path_outside_roots"
    )
    assert (
        expect_error(service, "create_directory", "escape/newdir").code
        == "path_outside_roots"
    )
    assert (
        expect_error(
            service,
            "move_file",
            "inside.txt",
            "escape/moved.txt",
            confirm=True,
        ).code
        == "path_outside_roots"
    )
    assert (
        expect_error(service, "delete_file", "escape/secret.txt", confirm=True).code
        == "path_outside_roots"
    )
    # Deleting/renaming the link itself is also refused.
    assert (
        expect_error(service, "delete_file", "escape", confirm=True).code
        == "symlink_not_allowed"
    )
    assert (
        expect_error(service, "rename_file", "escape", "renamed", confirm=True).code
        == "symlink_not_allowed"
    )

    assert outside_file.read_text(encoding="utf-8") == OUTSIDE_SENTINEL
    assert not (outside_dir / "new.txt").exists()
    assert not (outside_dir / "newdir").exists()
    assert not (outside_dir / "moved.txt").exists()
    assert (workspace / "inside.txt").read_text(encoding="utf-8") == "inside"


def test_file_symlink_escape_is_rejected_when_symlinks_are_available(
    service: FilesystemService, workspace: Path, tmp_path: Path
) -> None:
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text(OUTSIDE_SENTINEL, encoding="utf-8")
    link = workspace / "link.txt"
    try:
        os.symlink(outside_file, link)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"file symlink creation is not permitted here: {exc}")

    # The final component is a link, so it is rejected directly; the outside
    # file is never read or modified.
    error = expect_error(service, "read_file", "link.txt")
    assert error.code == "symlink_not_allowed"
    assert outside_file.read_text(encoding="utf-8") == OUTSIDE_SENTINEL
    assert (
        expect_error(
            service, "write_file", "link.txt", "changed", overwrite=True, confirm=True
        ).code
        == "symlink_not_allowed"
    )
    assert outside_file.read_text(encoding="utf-8") == OUTSIDE_SENTINEL


# ---------------------------------------------------------------------------
# File reading, creation and writing
# ---------------------------------------------------------------------------
def test_create_and_read_utf8_text_roundtrip(
    service: FilesystemService, workspace: Path
) -> None:
    content = "Line one\r\nLine two — café ✓\n"
    created = service.create_file("notes.txt", content)
    target = (workspace / "notes.txt").resolve()
    assert created.path == str(target)
    assert created.name == "notes.txt"
    assert created.size_bytes == len(content.encode("utf-8"))
    assert created.created is True
    assert created.overwritten is False
    assert target.read_bytes() == content.encode("utf-8")

    report = service.read_file("notes.txt")
    assert report.path == str(target)
    assert report.name == "notes.txt"
    assert report.extension == ".txt"
    assert report.encoding == "utf-8"
    assert report.size_bytes == len(content.encode("utf-8"))
    assert report.content == content
    assert report.modified_at.tzinfo is not None

    empty = service.create_file("empty.txt", "")
    assert empty.size_bytes == 0
    assert service.read_file("empty.txt").content == ""


def test_create_file_never_overwrites_and_requires_existing_parent(
    service: FilesystemService, workspace: Path
) -> None:
    service.create_file("a.txt", "original")
    error = expect_error(service, "create_file", "a.txt", "replacement")
    assert error.code == "already_exists"
    assert (workspace / "a.txt").read_text(encoding="utf-8") == "original"

    assert expect_error(service, "create_file", "missing/b.txt", "x").code == "not_found"
    assert not (workspace / "missing").exists()

    (workspace / "afile").write_text("x", encoding="utf-8")
    assert expect_error(service, "create_file", "afile/b.txt", "x").code == "not_a_directory"


def test_write_file_overwrite_requires_both_flags(
    service: FilesystemService, workspace: Path
) -> None:
    first = service.write_file("doc.txt", "original")
    assert (first.created, first.overwritten) == (True, False)
    assert (workspace / "doc.txt").read_text(encoding="utf-8") == "original"

    for overwrite, confirm in [(False, False), (True, False), (False, True)]:
        error = expect_error(
            service,
            "write_file",
            "doc.txt",
            "changed",
            overwrite=overwrite,
            confirm=confirm,
        )
        assert error.code == "overwrite_not_confirmed"
        assert (workspace / "doc.txt").read_text(encoding="utf-8") == "original"

    replaced = service.write_file("doc.txt", "changed", overwrite=True, confirm=True)
    assert (replaced.created, replaced.overwritten) == (False, True)
    assert replaced.size_bytes == len("changed")
    assert (workspace / "doc.txt").read_text(encoding="utf-8") == "changed"
    assert service.read_file("doc.txt").content == "changed"
    # No temporary replacement files are left behind.
    assert list(workspace.glob(".localpilot-*.tmp")) == []


def test_write_file_cannot_replace_a_directory(
    service: FilesystemService, workspace: Path
) -> None:
    (workspace / "folder.txt").mkdir()
    error = expect_error(
        service, "write_file", "folder.txt", "x", overwrite=True, confirm=True
    )
    assert error.code == "not_a_file"
    assert (workspace / "folder.txt").is_dir()


def test_read_file_errors_are_safe_and_distinct(
    service: FilesystemService, workspace: Path
) -> None:
    assert expect_error(service, "read_file", "missing.txt").code == "not_found"
    (workspace / "folder.txt").mkdir()
    assert expect_error(service, "read_file", "folder.txt").code == "not_a_file"
    (workspace / "binary.txt").write_bytes(b"\xff\xfe\x00\x01")
    assert expect_error(service, "read_file", "binary.txt").code == "unsupported_encoding"
    (workspace / "program.exe").write_bytes(b"MZ")
    assert expect_error(service, "read_file", "program.exe").code == "unsupported_file_type"
    assert expect_error(service, "read_file", "noext").code == "unsupported_file_type"


def test_uppercase_allowed_extension_is_supported(
    service: FilesystemService, workspace: Path
) -> None:
    created = service.create_file("NOTES.TXT", "upper")
    assert created.created is True
    report = service.read_file("NOTES.TXT")
    assert report.extension == ".txt"
    assert report.content == "upper"


# ---------------------------------------------------------------------------
# File type and size restrictions
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "filename",
    [
        "program.exe",
        "script.bat",
        "script.cmd",
        "script.ps1",
        "library.dll",
        "data.bin",
        "noextension",
    ],
)
def test_unsupported_file_types_are_rejected_for_content_operations(
    service: FilesystemService, workspace: Path, filename: str
) -> None:
    error = expect_error(service, "create_file", filename, "content")
    assert error.code == "unsupported_file_type"
    assert not (workspace / filename).exists()

    # Even if the unsupported file already exists, content operations reject it.
    (workspace / filename).write_bytes(b"existing")
    assert expect_error(service, "read_file", filename).code == "unsupported_file_type"
    assert (
        expect_error(
            service, "write_file", filename, "x", overwrite=True, confirm=True
        ).code
        == "unsupported_file_type"
    )
    assert (
        expect_error(service, "delete_file", filename, confirm=True).code
        == "unsupported_file_type"
    )
    assert (workspace / filename).read_bytes() == b"existing"


def test_custom_allowed_extensions_are_enforced(workspace: Path) -> None:
    service = make_service(workspace, allowed_extensions=(".md",))
    assert service.create_file("note.md", "ok").created is True
    assert expect_error(service, "create_file", "note.txt", "no").code == "unsupported_file_type"


def test_file_size_limits_apply_to_create_write_and_read(workspace: Path) -> None:
    service = make_service(workspace, max_file_bytes=16)
    at_limit = "a" * 16
    assert service.create_file("at-limit.txt", at_limit).size_bytes == 16
    assert service.read_file("at-limit.txt").content == at_limit

    too_large = "a" * 17
    error = expect_error(service, "create_file", "too-large.txt", too_large)
    assert error.code == "file_too_large"
    assert "17" not in str(error)  # no content details or sizes from payload
    assert not (workspace / "too-large.txt").exists()

    # UTF-8 bytes, not character count, are the limit: 'é' is two bytes.
    error = expect_error(service, "create_file", "unicode.txt", "é" * 9)
    assert error.code == "file_too_large"
    assert not (workspace / "unicode.txt").exists()

    service.write_file("existing.txt", "original")
    error = expect_error(
        service,
        "write_file",
        "existing.txt",
        "b" * 17,
        overwrite=True,
        confirm=True,
    )
    assert error.code == "file_too_large"
    assert (workspace / "existing.txt").read_text(encoding="utf-8") == "original"

    (workspace / "large.txt").write_text("c" * 17, encoding="utf-8")
    assert expect_error(service, "read_file", "large.txt").code == "file_too_large"
    # Metadata and bounded listing still work for oversized files.
    metadata = service.get_file_metadata("large.txt")
    assert metadata.size_bytes == 17
    assert service.list_directory(".").entry_count >= 1


# ---------------------------------------------------------------------------
# Metadata
# ---------------------------------------------------------------------------
def test_get_file_metadata_for_file_and_directory(
    service: FilesystemService, workspace: Path
) -> None:
    target = workspace / "nested" / "info.md"
    target.parent.mkdir()
    target.write_text("metadata", encoding="utf-8")

    file_report = service.get_file_metadata("nested/info.md")
    assert file_report.path == str(target.resolve())
    assert file_report.name == "info.md"
    assert file_report.kind == "file"
    assert file_report.extension == ".md"
    assert file_report.supported_file_type is True
    assert file_report.size_bytes == len("metadata")
    assert file_report.read_only is False
    for timestamp in (
        file_report.created_at,
        file_report.modified_at,
        file_report.accessed_at,
    ):
        assert timestamp.tzinfo is not None

    directory_report = service.get_file_metadata("nested")
    assert directory_report.kind == "directory"
    assert directory_report.size_bytes == 0
    assert directory_report.extension == ""
    assert directory_report.supported_file_type is False

    unsupported = workspace / "archive.zip"
    unsupported.write_bytes(b"PK")
    unsupported_report = service.get_file_metadata("archive.zip")
    assert unsupported_report.kind == "file"
    assert unsupported_report.supported_file_type is False
    assert unsupported_report.size_bytes == 2

    assert expect_error(service, "get_file_metadata", "missing").code == "not_found"


# ---------------------------------------------------------------------------
# Directories, move, rename, delete
# ---------------------------------------------------------------------------
def test_create_directory_creates_parents_and_is_idempotent(
    service: FilesystemService, workspace: Path
) -> None:
    created = service.create_directory("a/b/c")
    assert created.created is True
    assert created.path == str((workspace / "a" / "b" / "c").resolve())
    assert (workspace / "a" / "b" / "c").is_dir()

    again = service.create_directory("a/b")
    assert again.created is False

    (workspace / "existing.txt").write_text("x", encoding="utf-8")
    assert expect_error(service, "create_directory", "existing.txt").code == "not_a_directory"


def test_move_file_requires_confirmation_and_never_overwrites(
    service: FilesystemService, workspace: Path
) -> None:
    service.create_file("source.txt", "move me")
    (workspace / "dest").mkdir()

    error = expect_error(service, "move_file", "source.txt", "dest/moved.txt")
    assert error.code == "confirmation_required"
    assert (workspace / "source.txt").exists()
    assert not (workspace / "dest" / "moved.txt").exists()

    service.create_file("dest/existing.txt", "keep me")
    error = expect_error(
        service, "move_file", "source.txt", "dest/existing.txt", confirm=True
    )
    assert error.code == "already_exists"
    assert (workspace / "source.txt").exists()
    assert (workspace / "dest" / "existing.txt").read_text(encoding="utf-8") == "keep me"

    moved = service.move_file("source.txt", "dest/moved.txt", confirm=True)
    assert moved.moved is True
    assert moved.size_bytes == len("move me")
    assert moved.source_path == str((workspace / "source.txt").resolve())
    assert moved.destination_path == str((workspace / "dest" / "moved.txt").resolve())
    assert not (workspace / "source.txt").exists()
    assert (workspace / "dest" / "moved.txt").read_text(encoding="utf-8") == "move me"


def test_move_file_validates_source_destination_and_parent(
    service: FilesystemService, workspace: Path
) -> None:
    service.create_file("source.txt", "content")
    (workspace / "folder").mkdir()
    assert (
        expect_error(
            service, "move_file", "missing.txt", "dest.txt", confirm=True
        ).code
        == "not_found"
    )
    assert (
        expect_error(
            service, "move_file", "folder", "dest", confirm=True
        ).code
        == "not_a_file"
    )
    assert (
        expect_error(
            service, "move_file", "source.txt", "missing/moved.txt", confirm=True
        ).code
        == "not_found"
    )
    assert (
        expect_error(
            service, "move_file", "source.txt", "source.exe", confirm=True
        ).code
        == "unsupported_file_type"
    )
    assert (
        expect_error(
            service, "move_file", "source.txt", "source.txt", confirm=True
        ).code
        == "invalid_path"
    )
    assert (workspace / "source.txt").exists()


def test_move_file_between_approved_roots(workspace: Path, tmp_path: Path) -> None:
    second = tmp_path / "second-root"
    second.mkdir()
    service = make_service(workspace, approved_roots=(workspace, second))
    service.create_file("from-first.txt", "cross-root")
    destination = second / "from-second.txt"

    moved = service.move_file("from-first.txt", str(destination), confirm=True)
    assert moved.destination_path == str(destination.resolve())
    assert not (workspace / "from-first.txt").exists()
    assert destination.read_text(encoding="utf-8") == "cross-root"


def test_rename_file_requires_confirmation_and_stays_in_same_directory(
    service: FilesystemService, workspace: Path
) -> None:
    (workspace / "dir").mkdir()
    service.create_file("dir/original.txt", "rename me")

    error = expect_error(service, "rename_file", "dir/original.txt", "renamed.txt")
    assert error.code == "confirmation_required"
    assert (workspace / "dir" / "original.txt").exists()

    renamed = service.rename_file("dir/original.txt", "renamed.txt", confirm=True)
    assert renamed.renamed is True
    assert renamed.size_bytes == len("rename me")
    assert not (workspace / "dir" / "original.txt").exists()
    assert (workspace / "dir" / "renamed.txt").read_text(encoding="utf-8") == "rename me"
    assert not (workspace / "renamed.txt").exists()

    service.create_file("dir/taken.txt", "existing")
    error = expect_error(
        service, "rename_file", "dir/renamed.txt", "taken.txt", confirm=True
    )
    assert error.code == "already_exists"
    assert (workspace / "dir" / "renamed.txt").exists()

    assert expect_error(service, "rename_file", "missing.txt", "new.txt").code == "not_found"
    (workspace / "folder").mkdir()
    assert (
        expect_error(service, "rename_file", "folder", "new.txt", confirm=True).code
        == "not_a_file"
    )


@pytest.mark.parametrize(
    ("new_name", "expected_code"),
    [
        ("", "invalid_path"),
        (" ", "invalid_path"),
        (" new.txt", "invalid_path"),
        ("new.txt ", "invalid_path"),
        ("../escape.txt", "invalid_path"),
        ("sub/new.txt", "invalid_path"),
        ("sub\\new.txt", "invalid_path"),
        ("..", "invalid_path"),
        (".", "invalid_path"),
        ("bad\x00.txt", "invalid_path"),
        ("CON.txt", "invalid_path"),
        ("new.exe", "unsupported_file_type"),
        ("new", "unsupported_file_type"),
    ],
)
def test_rename_file_rejects_bad_new_names(
    service: FilesystemService, workspace: Path, new_name: str, expected_code: str
) -> None:
    service.create_file("source.txt", "content")
    error = expect_error(service, "rename_file", "source.txt", new_name, confirm=True)
    assert error.code == expected_code
    assert (workspace / "source.txt").read_text(encoding="utf-8") == "content"
    assert not (workspace.parent / "escape.txt").exists()


def test_delete_file_requires_confirmation_and_only_deletes_files(
    service: FilesystemService, workspace: Path
) -> None:
    service.create_file("delete-me.txt", "bye")
    error = expect_error(service, "delete_file", "delete-me.txt")
    assert error.code == "confirmation_required"
    assert (workspace / "delete-me.txt").exists()

    error = expect_error(service, "delete_file", "delete-me.txt", confirm=False)
    assert error.code == "confirmation_required"
    assert (workspace / "delete-me.txt").exists()

    deleted = service.delete_file("delete-me.txt", confirm=True)
    assert deleted.deleted is True
    assert deleted.size_bytes == len("bye")
    assert not (workspace / "delete-me.txt").exists()

    assert expect_error(service, "delete_file", "delete-me.txt", confirm=True).code == "not_found"
    (workspace / "keep-dir").mkdir()
    assert (
        expect_error(service, "delete_file", "keep-dir", confirm=True).code
        == "not_a_file"
    )
    assert (workspace / "keep-dir").is_dir()


# ---------------------------------------------------------------------------
# Permission enforcement and safe OS error mapping
# ---------------------------------------------------------------------------
def test_permission_error_is_mapped_to_safe_message(
    service: FilesystemService,
    workspace: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    service.create_file("locked.txt", "content")
    secret_detail = "C:\\internal\\secret-location\\locked.txt"

    def deny(self, *args, **kwargs):
        raise PermissionError(secret_detail)

    monkeypatch.setattr(Path, "unlink", deny)
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.filesystem_service")
    error = expect_error(service, "delete_file", "locked.txt", confirm=True)
    assert error.code == "permission_denied"
    assert str(error) == "Permission denied by the operating system."
    assert "secret-location" not in str(error)
    assert (workspace / "locked.txt").exists()

    failures = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.filesystem_service"
        and record.getMessage() == "filesystem.modification_denied"
    ]
    assert len(failures) == 1
    assert failures[0].error_code == "permission_denied"
    assert failures[0].error_type == "PermissionError"
    assert failures[0].operation == "delete_file"


# ---------------------------------------------------------------------------
# Audit logging for every modification
# ---------------------------------------------------------------------------
def test_every_successful_modification_is_audited_without_content(
    service: FilesystemService, workspace: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="localpilot_mcp.filesystem_service")
    secret_content = "AUDIT-SECRET-CONTENT"
    service.create_directory("audit")
    service.create_file("audit/a.txt", secret_content)
    service.write_file(
        "audit/a.txt", secret_content + "-2", overwrite=True, confirm=True
    )
    service.move_file("audit/a.txt", "audit/b.txt", confirm=True)
    service.rename_file("audit/b.txt", "c.txt", confirm=True)
    service.delete_file("audit/c.txt", confirm=True)

    modified = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.filesystem_service"
        and record.getMessage() == "filesystem.modified"
    ]
    assert [record.operation for record in modified] == [
        "create_directory",
        "create_file",
        "write_file",
        "move_file",
        "rename_file",
        "delete_file",
    ]
    assert all(record.outcome == "ok" for record in modified)
    move_record = modified[3]
    assert move_record.path == "audit/a.txt"
    assert move_record.destination == "audit/b.txt"
    assert modified[1].byte_count == len(secret_content.encode("utf-8"))
    assert modified[2].byte_count == len((secret_content + "-2").encode("utf-8"))
    assert modified[4].destination == "audit/c.txt"
    assert modified[5].byte_count == len((secret_content + "-2").encode("utf-8"))
    for record in caplog.records:
        assert secret_content not in record.getMessage()
        assert secret_content not in str(getattr(record, "path", ""))
        assert not hasattr(record, "content")


def test_failed_modification_attempts_are_audited_as_denied(
    service: FilesystemService, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger="localpilot_mcp.filesystem_service")
    service.create_file("exists.txt", "original")

    expect_error(service, "create_file", "exists.txt", "overwrite attempt")
    expect_error(service, "write_file", "exists.txt", "no confirmation")
    expect_error(service, "write_file", "bad.exe", "unsupported")
    expect_error(service, "delete_file", "exists.txt")
    expect_error(service, "move_file", "exists.txt", "moved.txt")
    expect_error(service, "read_file", "../outside.txt")

    denied = [
        record
        for record in caplog.records
        if record.name == "localpilot_mcp.filesystem_service"
        and record.getMessage() == "filesystem.modification_denied"
    ]
    assert [(record.operation, record.error_code) for record in denied] == [
        ("create_file", "already_exists"),
        ("write_file", "overwrite_not_confirmed"),
        ("write_file", "unsupported_file_type"),
        ("delete_file", "confirmation_required"),
        ("move_file", "confirmation_required"),
    ]
    assert all(record.outcome == "denied" for record in denied)
    # Read-only operations do not emit modification audit entries.
    assert (workspace := Path(service.workspace)).exists()
    assert (workspace / "exists.txt").read_text(encoding="utf-8") == "original"


def test_noop_create_directory_does_not_claim_a_modification(
    service: FilesystemService, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="localpilot_mcp.filesystem_service")
    service.create_directory("existing")
    caplog.clear()
    report = service.create_directory("existing")
    assert report.created is False
    assert [
        record
        for record in caplog.records
        if record.getMessage() == "filesystem.modified"
    ] == []
