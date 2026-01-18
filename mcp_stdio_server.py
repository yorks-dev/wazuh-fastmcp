#!/usr/bin/env python3
"""
Wazuh MCP Server - stdio Transport

This module implements the MCP (Model Context Protocol) server using stdio transport
for integration with Claude Desktop and other MCP-compatible clients.

Usage:
    python mcp_stdio_server.py

Configuration via environment variables:
    WAZUH_API_HOST, WAZUH_API_PORT, WAZUH_API_USERNAME, WAZUH_API_PASSWORD
"""

import asyncio
import json
import logging
import os
import sys
from typing import Any, Sequence


# MCP imports
from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import (
    Tool,
    TextContent,
    ImageContent,
    EmbeddedResource,
)

# Local imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from app.config import settings
from mcp.tool_definitions import TOOL_DEFINITIONS, get_tool_by_name
from mcp.handlers import MCPHandlers

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    stream=sys.stderr  # Log to stderr, not stdout (stdout is for MCP messages)
)
logger = logging.getLogger("wazuh-mcp")

# ============================================================================
# MCP Server Setup
# ============================================================================

# Create MCP server instance
server = Server("wazuh-mcp")

# Global handlers instance (initialized on startup)
handlers: MCPHandlers | None = None


async def init_handlers():
    """Initialize Wazuh MCP handlers."""
    global handlers
    wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"
    handlers = MCPHandlers(
        wazuh_url=wazuh_url,
        username=settings.WAZUH_API_USERNAME,
        password=settings.WAZUH_API_PASSWORD
    )
    await handlers.client.authenticate()
    logger.info("✓ Wazuh MCP handlers initialized")
    return handlers


# ============================================================================
# MCP Tool Listing
# ============================================================================

@server.list_tools()
async def list_tools() -> list[Tool]:
    """Return list of available tools to MCP client."""
    tools = []
    for tool_def in TOOL_DEFINITIONS:
        tools.append(
            Tool(
                name=tool_def["name"],
                description=tool_def["description"],
                inputSchema=tool_def["inputSchema"]
            )
        )
    logger.info(f"Listed {len(tools)} tools")
    return tools


# ============================================================================
# MCP Tool Execution
# ============================================================================

@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None) -> Sequence[TextContent | ImageContent | EmbeddedResource]:
    """
    Execute a tool and return results.
    
    This routes tool calls to the appropriate handler method.
    """
    global handlers
    
    if not handlers:
        handlers = await init_handlers()
    
    arguments = arguments or {}
    logger.info(f"Calling tool: {name} with args: {arguments}")
    
    try:
        result = await execute_tool(name, arguments)
        
        # Format result as text content
        if isinstance(result, dict):
            result_text = json.dumps(result, indent=2, default=str)
        else:
            result_text = str(result)
        
        return [TextContent(type="text", text=result_text)]
        
    except Exception as e:
        logger.error(f"Tool execution failed: {e}")
        error_response = {"error": str(e), "tool": name}
        return [TextContent(type="text", text=json.dumps(error_response))]


async def execute_tool(name: str, arguments: dict[str, Any]) -> Any:
    """Route tool execution to the appropriate handler."""
    global handlers
    
    # Ensure handlers is initialized (called from call_tool which initializes if needed)
    assert handlers is not None, "Handlers not initialized"
    
    # -------------------------------------------------------------------------
    # ALERT TOOLS
    # -------------------------------------------------------------------------
    if name == "wazuh_get_alerts":
        return await handlers.wazuh_get_alerts(arguments)
    
    elif name == "wazuh_get_alert_summary":
        # Use existing get_alerts and summarize
        hours = arguments.get("hours", 24)
        alerts = await handlers.client.get_alerts(limit=500)
        alerts_list = alerts.get("alerts", [])
        return {
            "total_alerts": alerts.get("total", 0),
            "period_hours": hours,
            "alerts": alerts_list[:50] if isinstance(alerts_list, list) else []  # Return sample
        }
    
    elif name == "wazuh_get_alert_details":
        alert_id = arguments.get("alert_id")
        # Query specific alert from indexer
        return {"alert_id": alert_id, "status": "details_not_implemented_yet"}
    
    elif name == "wazuh_advanced_search":
        return await handlers.wazuh_advanced_search(arguments)
    
    # -------------------------------------------------------------------------
    # AGENT TOOLS
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_agents":
        result = await handlers.wazuh_get_agents(arguments)
        status_filter = arguments.get("status")
        if status_filter and result.get("agents"):
            result["agents"] = [a for a in result["agents"] if a.get("status") == status_filter]
            result["total"] = len(result["agents"])
        return result
    
    elif name == "wazuh_get_agent_details":
        agent_id = str(arguments.get("agent_id", ""))
        return await handlers.client.get_agent_details(agent_id)
    
    elif name == "wazuh_get_agent_processes":
        agent_id = str(arguments.get("agent_id", ""))
        limit = arguments.get("limit", 100)
        return await handlers.client.get_agent_processes(agent_id, limit)
    
    elif name == "wazuh_get_agent_ports":
        agent_id = str(arguments.get("agent_id", ""))
        return await handlers.client.get_agent_ports(agent_id)
    
    elif name == "wazuh_get_agent_hardware":
        agent_id = str(arguments.get("agent_id", ""))
        return await handlers.client.get_agent_hardware(agent_id)
    
    elif name == "wazuh_get_agent_groups":
        return await handlers.client.get_agent_groups()
    
    # -------------------------------------------------------------------------
    # VULNERABILITY TOOLS
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_vulnerabilities":
        agent_id = str(arguments.get("agent_id", ""))
        severity = arguments.get("severity")
        limit = arguments.get("limit", 50)
        return await handlers.client.get_vulnerabilities(agent_id, severity, limit)
    
    elif name == "wazuh_get_critical_vulnerabilities":
        limit = arguments.get("limit", 100)
        return await handlers.client.get_critical_vulnerabilities(limit)
    
    elif name == "wazuh_get_vulnerability_summary":
        return await handlers.client.get_vulnerability_summary()
    
    # -------------------------------------------------------------------------
    # RULES & DECODERS
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_rules_summary":
        level = arguments.get("level")
        limit = arguments.get("limit", 100)
        return await handlers.client.get_rules(level, limit)
    
    elif name == "wazuh_get_rule_details":
        rule_id = str(arguments.get("rule_id", ""))
        return await handlers.client.get_rule_details(rule_id)
    
    elif name == "wazuh_get_decoders":
        limit = arguments.get("limit", 100)
        return await handlers.client.get_decoders(limit)
    
    # -------------------------------------------------------------------------
    # MANAGER STATS
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_manager_stats":
        return await handlers.client.get_manager_stats()
    
    elif name == "wazuh_get_remoted_stats":
        return await handlers.client.get_remoted_stats()
    
    elif name == "wazuh_get_log_collector_stats":
        return await handlers.client.get_log_collector_stats()
    
    elif name == "wazuh_get_weekly_stats":
        return await handlers.client.get_weekly_stats()
    
    elif name == "wazuh_search_manager_logs":
        query = arguments.get("query")
        level = arguments.get("level")
        limit = arguments.get("limit", 100)
        return await handlers.client.search_manager_logs(query, level, limit)
    
    elif name == "wazuh_get_error_logs":
        limit = arguments.get("limit", 50)
        return await handlers.client.get_error_logs(limit)
    
    # -------------------------------------------------------------------------
    # CLUSTER
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_cluster_health":
        return await handlers.client.get_cluster_health()
    
    elif name == "wazuh_get_cluster_nodes":
        return await handlers.client.get_cluster_nodes()
    
    elif name == "wazuh_get_cluster_config":
        return await handlers.client.get_cluster_config()
    
    # -------------------------------------------------------------------------
    # COMPLIANCE/SCA
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_sca_results":
        agent_id = str(arguments.get("agent_id", ""))
        return await handlers.client.get_sca_results(agent_id)
    
    elif name == "wazuh_get_fim_events":
        agent_id = str(arguments.get("agent_id", ""))
        limit = arguments.get("limit", 100)
        return await handlers.client.get_fim_events(agent_id, limit)
    
    # -------------------------------------------------------------------------
    # SYSTEM
    # -------------------------------------------------------------------------
    elif name == "wazuh_restart_manager":
        return await handlers.wazuh_restart_manager(arguments)
    
    elif name == "mcp_health_check":
        return await handlers.mcp_health_check(arguments)
    
    elif name == "wazuh_get_configuration":
        section = arguments.get("section")
        return await handlers.client.get_configuration(section)
    
    else:
        return {"error": f"Unknown tool: {name}"}


# ============================================================================
# Main Entry Point
# ============================================================================

async def main():
    """Run the MCP server with stdio transport."""
    logger.info("Starting Wazuh MCP Server (stdio transport)")
    logger.info(f"Tools available: {len(TOOL_DEFINITIONS)}")
    
    # Initialize handlers
    await init_handlers()
    
    # Run the server using stdio transport
    async with stdio_server() as (read_stream, write_stream):
        logger.info("MCP stdio server started, waiting for commands...")
        await server.run(
            read_stream,
            write_stream,
            server.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())
