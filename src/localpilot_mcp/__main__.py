"""Allow ``python -m localpilot_mcp`` to start the STDIO server."""

from .server import main

if __name__ == "__main__":
    raise SystemExit(main())
