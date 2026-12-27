"""Mutating Phase 2 tools: create, write, mkdir, move, rename and delete."""

from __future__ import annotations

import logging
from typing import Annotated

from mcp.server import MCPServer
from pydantic import Field

from ..filesystem_models import (
    DeleteFileReport,
    DirectoryCreateReport,
    FileWriteReport,
    MoveFileReport,
    RenameFileReport,
)
from ..runtime import RuntimeState
from .filesystem_common import (
    CREATE_DIRECTORY_ANNOTATIONS,
    CREATE_FILE_ANNOTATIONS,
    DELETE_FILE_ANNOTATIONS,
    MOVE_FILE_ANNOTATIONS,
    RENAME_FILE_ANNOTATIONS,
    WRITE_FILE_ANNOTATIONS,
    run_filesystem_tool,
)

__all__ = [
    "CREATE_DIRECTORY_TOOL",
    "CREATE_FILE_TOOL",
    "DELETE_FILE_TOOL",
    "MOVE_FILE_TOOL",
    "RENAME_FILE_TOOL",
    "WRITE_FILE_TOOL",
    "register_filesystem_write_tools",
]

CREATE_FILE_TOOL = "create_file"
WRITE_FILE_TOOL = "write_file"
CREATE_DIRECTORY_TOOL = "create_directory"
MOVE_FILE_TOOL = "move_file"
RENAME_FILE_TOOL = "rename_file"
DELETE_FILE_TOOL = "delete_file"

logger = logging.getLogger(__name__)

_PATH_DESCRIPTION = (
    "Path relative to the configured workspace, or an absolute path inside an "
    "approved root. '..' traversal, symlinks, junctions and device paths are rejected."
)


def register_filesystem_write_tools(server: MCPServer, state: RuntimeState) -> None:
    """Register the six mutating workspace filesystem tools."""

    @server.tool(
        name=CREATE_FILE_TOOL,
        title="Create file",
        annotations=CREATE_FILE_ANNOTATIONS,
    )
    def create_file(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
        content: Annotated[
            str,
            Field(description="UTF-8 text content to write. Size is limited by max_file_bytes."),
        ],
    ) -> FileWriteReport:
        """Create a new UTF-8 text file in an existing directory; never overwrites.

        The extension must be in the configured allowed_extensions list and the
        encoded content must fit max_file_bytes. Parent directories are not
        created implicitly; use create_directory first.
        """
        return run_filesystem_tool(
            CREATE_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.create_file(path, content),
        )

    @server.tool(
        name=WRITE_FILE_TOOL,
        title="Write file",
        annotations=WRITE_FILE_ANNOTATIONS,
    )
    def write_file(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
        content: Annotated[
            str,
            Field(description="UTF-8 text content to write. Size is limited by max_file_bytes."),
        ],
        overwrite: Annotated[
            bool,
            Field(description="Allow replacing an existing file; must be paired with confirm=true."),
        ] = False,
        confirm: Annotated[
            bool,
            Field(description="Explicit confirmation for replacing an existing file."),
        ] = False,
    ) -> FileWriteReport:
        """Create a new file or replace an existing one after explicit confirmation.

        Replacing an existing file requires both overwrite=true and confirm=true.
        Replacement is atomic. Without both flags an existing file is untouched.
        """
        return run_filesystem_tool(
            WRITE_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.write_file(
                path, content, overwrite=overwrite, confirm=confirm
            ),
        )

    @server.tool(
        name=CREATE_DIRECTORY_TOOL,
        title="Create directory",
        annotations=CREATE_DIRECTORY_ANNOTATIONS,
    )
    def create_directory(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
    ) -> DirectoryCreateReport:
        """Create a directory (including missing parents) inside an approved root.

        An existing directory is returned with created=false; an existing file
        at the path is rejected.
        """
        return run_filesystem_tool(
            CREATE_DIRECTORY_TOOL,
            state,
            logger,
            lambda: state.filesystem.create_directory(path),
        )

    @server.tool(
        name=MOVE_FILE_TOOL,
        title="Move file",
        annotations=MOVE_FILE_ANNOTATIONS,
    )
    def move_file(
        source_path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
        destination_path: Annotated[
            str,
            Field(
                min_length=1,
                max_length=1024,
                description=f"Destination file path. {_PATH_DESCRIPTION}",
            ),
        ],
        confirm: Annotated[
            bool,
            Field(description="Explicit confirmation required to move the file."),
        ] = False,
    ) -> MoveFileReport:
        """Move a supported file to a new path after explicit confirmation.

        The source must be an existing regular file and the destination must not
        exist; move never overwrites. The destination's parent must exist.
        """
        return run_filesystem_tool(
            MOVE_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.move_file(
                source_path, destination_path, confirm=confirm
            ),
        )

    @server.tool(
        name=RENAME_FILE_TOOL,
        title="Rename file",
        annotations=RENAME_FILE_ANNOTATIONS,
    )
    def rename_file(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
        new_name: Annotated[
            str,
            Field(
                min_length=1,
                max_length=255,
                description="New file name only (no directory separators), with a supported extension.",
            ),
        ],
        confirm: Annotated[
            bool,
            Field(description="Explicit confirmation required to rename the file."),
        ] = False,
    ) -> RenameFileReport:
        """Rename a file within its current directory after explicit confirmation.

        new_name is a file name, not a path; the destination must not already
        exist. Rename never overwrites.
        """
        return run_filesystem_tool(
            RENAME_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.rename_file(path, new_name, confirm=confirm),
        )

    @server.tool(
        name=DELETE_FILE_TOOL,
        title="Delete file",
        annotations=DELETE_FILE_ANNOTATIONS,
    )
    def delete_file(
        path: Annotated[
            str,
            Field(min_length=1, max_length=1024, description=_PATH_DESCRIPTION),
        ],
        confirm: Annotated[
            bool,
            Field(description="Explicit confirmation required to delete the file."),
        ] = False,
    ) -> DeleteFileReport:
        """Delete a supported regular file after explicit confirmation.

        Directories are never deleted by this tool, and confirm=true is required.
        """
        return run_filesystem_tool(
            DELETE_FILE_TOOL,
            state,
            logger,
            lambda: state.filesystem.delete_file(path, confirm=confirm),
        )
