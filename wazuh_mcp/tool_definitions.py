"""
DEPRECATED: Tool definitions are now centralized in wazuh_mcp/tool_registry.py.
This wrapper preserves backward compatibility for any imports of TOOL_DEFINITIONS.
"""

from typing import Dict, Any, List

from wazuh_mcp.tool_registry import get_mcp_tool_list

TOOL_DEFINITIONS: List[Dict[str, Any]] = get_mcp_tool_list()


def get_tool_by_name(name: str) -> Dict[str, Any] | None:
    for tool in TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    return None


def get_all_tool_names() -> List[str]:
    return [tool["name"] for tool in TOOL_DEFINITIONS]


TOOL_COUNT = len(TOOL_DEFINITIONS)
