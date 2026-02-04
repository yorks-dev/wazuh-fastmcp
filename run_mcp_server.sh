#!/bin/bash
# MCP Server Wrapper Script
# This script runs the MCP server using uv (recommended for this project).

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# Run the MCP server via uv so dependencies are resolved consistently.
exec uv --directory "${SCRIPT_DIR}" run python "${SCRIPT_DIR}/mcp_stdio_server.py"
