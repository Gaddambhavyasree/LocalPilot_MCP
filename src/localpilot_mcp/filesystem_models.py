"""Typed input/output models for the Phase 2 filesystem tools."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

__all__ = [
    "DeleteFileReport",
    "DirectoryCreateReport",
    "DirectoryEntry",
    "FileMetadataReport",
    "FileWriteReport",
    "ListDirectoryReport",
    "MoveFileReport",
    "ReadFileReport",
    "RenameFileReport",
    "SearchFilesReport",
    "SearchMatch",
]


class DirectoryEntry(BaseModel):
    """One direct child of a listed directory."""

    name: str = Field(description="Entry name.")
    path: str = Field(description="Canonical absolute path of the entry.")
    kind: Literal["file", "directory", "symlink", "other"] = Field(
        description="Entry kind. Symlinks and junctions are never followed."
    )
    size_bytes: int = Field(ge=0, description="File size in bytes; 0 for non-files.")
    extension: str = Field(description="Lowercase file extension, or empty string.")


class ListDirectoryReport(BaseModel):
    """Directory listing with a bounded number of entries."""

    path: str = Field(description="Canonical absolute path of the listed directory.")
    entries: list[DirectoryEntry] = Field(description="Entries sorted by name.")
    entry_count: int = Field(ge=0, description="Number of returned entries.")
    truncated: bool = Field(description="True when more entries exist than allowed.")


class SearchMatch(BaseModel):
    """One matching supported regular file."""

    name: str = Field(description="File name.")
    path: str = Field(description="Canonical absolute path of the file.")
    size_bytes: int = Field(ge=0, description="File size in bytes.")
    modified_at: datetime = Field(description="UTC last-modified time.")


class SearchFilesReport(BaseModel):
    """Bounded filename search result inside an approved directory."""

    path: str = Field(description="Canonical absolute path of the search root.")
    query: str = Field(description="Query used for the search.")
    matches: list[SearchMatch] = Field(description="Matching files, sorted by path.")
    match_count: int = Field(ge=0, description="Number of returned matches.")
    scanned_entries: int = Field(ge=0, description="Directory entries examined.")
    truncated: bool = Field(
        description="True when a result or traversal limit was reached."
    )


class ReadFileReport(BaseModel):
    """UTF-8 text read from a supported file."""

    path: str = Field(description="Canonical absolute path of the file.")
    name: str = Field(description="File name.")
    extension: str = Field(description="Lowercase file extension.")
    size_bytes: int = Field(ge=0, description="File size in bytes.")
    encoding: Literal["utf-8"] = Field(description="Text encoding used to decode the file.")
    content: str = Field(description="Complete UTF-8 file content.")
    modified_at: datetime = Field(description="UTC last-modified time.")


class FileMetadataReport(BaseModel):
    """Read-only metadata for a file or directory inside an approved root."""

    path: str = Field(description="Canonical absolute path of the entry.")
    name: str = Field(description="Entry name.")
    kind: Literal["file", "directory"] = Field(description="Entry kind.")
    extension: str = Field(description="Lowercase file extension, or empty string.")
    supported_file_type: bool = Field(
        description="Whether the extension is allowed for file content operations."
    )
    size_bytes: int = Field(ge=0, description="File size in bytes; 0 for directories.")
    created_at: datetime = Field(description="UTC creation time (best effort).")
    modified_at: datetime = Field(description="UTC last-modified time.")
    accessed_at: datetime = Field(description="UTC last-access time.")
    read_only: bool = Field(description="Whether the entry is marked read-only.")


class FileWriteReport(BaseModel):
    """Result of create_file or write_file."""

    path: str = Field(description="Canonical absolute path of the written file.")
    name: str = Field(description="File name.")
    size_bytes: int = Field(ge=0, description="Number of UTF-8 bytes written.")
    created: bool = Field(description="True when the file did not exist before.")
    overwritten: bool = Field(description="True when an existing file was replaced.")


class DirectoryCreateReport(BaseModel):
    """Result of create_directory."""

    path: str = Field(description="Canonical absolute path of the directory.")
    created: bool = Field(description="True when this call created the directory.")


class MoveFileReport(BaseModel):
    """Result of move_file."""

    source_path: str = Field(description="Canonical absolute path before the move.")
    destination_path: str = Field(description="Canonical absolute path after the move.")
    size_bytes: int = Field(ge=0, description="File size in bytes.")
    moved: Literal[True] = Field(description="Always true on success.")


class RenameFileReport(BaseModel):
    """Result of rename_file."""

    source_path: str = Field(description="Canonical absolute path before the rename.")
    destination_path: str = Field(description="Canonical absolute path after the rename.")
    size_bytes: int = Field(ge=0, description="File size in bytes.")
    renamed: Literal[True] = Field(description="Always true on success.")


class DeleteFileReport(BaseModel):
    """Result of delete_file."""

    path: str = Field(description="Canonical absolute path of the deleted file.")
    size_bytes: int = Field(ge=0, description="Size in bytes of the file before deletion.")
    deleted: Literal[True] = Field(description="Always true on success.")
