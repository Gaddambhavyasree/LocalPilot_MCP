"""Read-only Phase 2 tools: list_directory, search_files, read_file, get_file_metadata."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..filesystem_models import (
    FileMetadataReport,
    ListDirectoryReport,
    ReadFileReport,
    SearchFilesReport,
)
from ..runtime import RuntimeState
from .common import READ_ONLY_ANNOTATIONS
from .filesystem_common import run_filesystem_tool

__all__ = [
    "GET_FILE_METADATA_TOOL",
    "LIST_DIRECTORY_TOOL",
    "READ_FILE_TOOL",
    "SEARCH_FILES_TOOL",
    "register_filesystem_read_tools",
]

LIST_DIRECTORY_TOOL = "list_directory"
SEARCH_FILES_TOOL = "search_files"
READ_FILE_TOOL = "read_file"
GET_FILE_METADATA_TOOL = "get_file_metadata"

logger = logging.getLogger(__name__)

_PATH_DESCRIPTION = (
    "Path relative to the configured workspace, or an absolute path inside an "
    "approved root. '..' traversal, symlinks, junctions and device paths are rejected."
)


def register_filesystem_read_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the four read-only workspace filesystem tools."""

    @server.tool(
        name=LIST_DIRECTORY_TOOL,
        title="List directory",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def list_directory(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ] = ".",
    ) -> ListDirectoryReport:
        """List direct children of a directory inside an approved root.

        Entries are sorted by name and bounded by the configured max_entries
        limit. Symlinks and junctions are reported but never followed.
        """
        return run_filesystem_tool(
            LIST_DIRECTORY_TOOL,
            state,
            logger,
            lambda: state.filesystem.list_directory(path),
        )

    @server.tool(
        name=SEARCH_FILES_TOOL,
        title="Search files",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def search_files(
        query: Annotated[
            str,
            Field(
                min_length=1,
                max_length=256,
                description=(
                    "Case-insensitive file-name substring, or a glob pattern "
                    "using * ? [ ] (for example '*.md')."
                ),
            ),
        ],
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ] = ".",
        recursive: Annotated[
            bool,
            Field(description="Descend into subdirectories when true."),
        ] = True,
    ) -> SearchFilesReport:
        """Search supported regular files by name inside an approved directory.

        Links and junctions are never followed. Results and traversal are
        bounded; 'truncated' indicates that a limit was reached.
        """
        return run_filesystem_tool(
            SEARCH_FILES_TOOL,
            state,
            logger,
            lambda: state.filesystem.search_files(query, path, recursive),
        )

    @server.tool(
        name=READ_FILE_TOOL,
        title="Read file",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def read_file(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
    ) -> ReadFileReport:
        """Read a UTF-8 text file with a supported extension and bounded size."""
        return run_filesystem_tool(
            READ_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.read_file(path),
        )

    @server.tool(
        name=GET_FILE_METADATA_TOOL,
        title="Get file metadata",
        annotations=READ_ONLY_ANNOTATIONS,
    )
    def get_file_metadata(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
    ) -> FileMetadataReport:
        """Return size, type, supported-extension and timestamp metadata for a path."""
        return run_filesystem_tool(
            GET_FILE_METADATA_TOOL,
            state,
            logger,
            lambda: state.filesystem.get_file_metadata(path),
        )
