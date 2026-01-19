#!/bin/bash
# MCP Server Wrapper Script
# This script activates the virtual environment before running the MCP server

# Get the directory where this script is located
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"

# Activate virtual environment
source "${SCRIPT_DIR}/.venv/bin/activate"

# Run the MCP server with the venv's Python
exec python "${SCRIPT_DIR}/mcp_stdio_server.py"
