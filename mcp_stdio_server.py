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
import os
import sys
from typing import Any, Sequence

from pydantic import ValidationError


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
from app.audit import generate_audit_id, set_current_audit_id
from app.audit_sqlite import audit_store
from app.logging_config import configure_logging, get_logger
from wazuh_mcp.tool_registry import get_mcp_tool_list, get_tool_registry
from wazuh_mcp.handlers import MCPHandlers

configure_logging()
logger = get_logger("wazuh-mcp")

# ============================================================================
# MCP Server Setup
# ============================================================================

# Create MCP server instance
server = Server("wazuh-mcp")

# Global handlers instance (initialized on startup)
handlers: MCPHandlers | None = None
auth_status: str = "not_started"  # not_started, authenticating, authenticated, failed
auth_error: str | None = None


async def init_handlers():
    """Initialize Wazuh MCP handlers with authentication."""
    global handlers, auth_status, auth_error

    try:
        auth_status = "authenticating"
        wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"

        handlers = MCPHandlers(
            wazuh_url=wazuh_url,
            username=settings.WAZUH_API_USERNAME,
            password=settings.WAZUH_API_PASSWORD,
            timeout=15,  # Shorter timeout for better UX
        )

        # Attempt authentication
        success = await handlers.client.authenticate()

        if success and handlers.client.token:
            auth_status = "authenticated"
            auth_error = None
            logger.info("wazuh_auth_ok")
            return handlers
        else:
            auth_status = "failed"
            auth_error = "Authentication returned no token"
            logger.error("wazuh_auth_failed", reason=auth_error)
            return handlers

    except Exception as e:
        auth_status = "failed"
        auth_error = str(e)
        logger.error("wazuh_init_failed", error=str(e))
        return None


# ============================================================================
# MCP Tool Listing
# ============================================================================


@server.list_tools()
async def list_tools() -> list[Tool]:
    """Return list of available tools to MCP client."""
    tools = [
        Tool(
            name=tool_def["name"],
            description=tool_def["description"],
            inputSchema=tool_def["inputSchema"],
        )
        for tool_def in get_mcp_tool_list()
    ]
    logger.info("list_tools", count=len(tools))
    return tools


# ============================================================================
# MCP Tool Execution
# ============================================================================


@server.call_tool()
async def call_tool(
    name: str, arguments: dict[str, Any] | None
) -> Sequence[TextContent | ImageContent | EmbeddedResource]:
    """
    Execute a tool and return results.

    This routes tool calls to the appropriate handler method.
    """
    global handlers

    # Check authentication status first
    if auth_status == "failed":
        error_msg = (
            f"❌ Wazuh authentication failed: {auth_error}\n\n"
            f"Please check your credentials or use the 'wazuh_reconnect' tool to try again."
        )
        logger.error(error_msg)
        return [TextContent(type="text", text=error_msg)]

    if not handlers:
        # Try to initialize if not already done
        handlers = await init_handlers()
        if not handlers or auth_status == "failed":
            error_msg = f"❌ Failed to initialize Wazuh connection: {auth_error or 'Unknown error'}"
            return [TextContent(type="text", text=error_msg)]

    arguments = arguments or {}
    logger.info(
        "tool_called",
        tool_name=name,
        has_args=bool(arguments),
        arg_count=len(arguments),
    )

    registry = get_tool_registry()
    if name not in registry:
        error_response = {"error": f"Unknown tool: {name}", "tool": name}
        return [TextContent(type="text", text=json.dumps(error_response))]

    tool = registry[name]
    audit_id = None
    audit_args = dict(arguments)
    case_id = audit_args.get("case_id")
    correlation_id = audit_args.get("correlation_id")

    if settings.AUDIT_ENABLED and audit_store:
        audit_id = generate_audit_id()
        set_current_audit_id(audit_id)
        audit_store.start_tool_run(audit_id, name, audit_args)

    try:
        validated_args = dict(arguments)
        validated_args.pop("case_id", None)
        validated_args.pop("correlation_id", None)

        if tool.input_model:
            try:
                validated = tool.input_model.model_validate(validated_args)
                validated_args = validated.model_dump(by_alias=True, exclude_none=True)
            except ValidationError as e:
                error_response = {
                    "error": "validation_error",
                    "message": str(e),
                    "tool": name,
                    "audit_id": audit_id,
                }
                if settings.AUDIT_ENABLED and audit_store and audit_id:
                    audit_store.complete_tool_run(
                        audit_id,
                        error_response,
                        error=str(e),
                        summary={
                            "case_id": case_id,
                            "correlation_id": correlation_id,
                        },
                    )
                return [TextContent(type="text", text=json.dumps(error_response))]

        result = await execute_tool(name, validated_args)

        # Format result as text content
        if isinstance(result, dict):
            result["audit_id"] = audit_id
        else:
            result = {"audit_id": audit_id, "result": result}

        if settings.AUDIT_ENABLED and audit_store and audit_id:
            summary = {
                "case_id": case_id,
                "correlation_id": correlation_id,
            }
            if isinstance(result, dict):
                summary.update(
                    {
                        "total_hits": result.get("total_hits"),
                        "returned": result.get("returned"),
                        "has_aggregations": bool(result.get("aggregations")),
                    }
                )
            audit_store.complete_tool_run(audit_id, result, summary=summary)

        result_text = json.dumps(result, indent=2, default=str)

        return [TextContent(type="text", text=result_text)]

    except Exception as e:
        logger.error("tool_execution_failed", tool=name, error=str(e))
        error_response = {"error": str(e), "tool": name, "audit_id": audit_id}
        if settings.AUDIT_ENABLED and audit_store and audit_id:
            audit_store.complete_tool_run(
                audit_id,
                error_response,
                error=str(e),
                summary={"case_id": case_id, "correlation_id": correlation_id},
            )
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
        return await handlers.wazuh_get_quick_summary({})

    elif name == "wazuh_advanced_search":
        return await handlers.wazuh_advanced_search(arguments)

    # -------------------------------------------------------------------------
    # AGENT TOOLS
    # -------------------------------------------------------------------------
    elif name == "wazuh_get_agents":
        result = await handlers.wazuh_get_agents(arguments)
        status_filter = arguments.get("status")
        if status_filter and result.get("agents"):
            result["agents"] = [
                a for a in result["agents"] if a.get("status") == status_filter
            ]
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

    elif name == "wazuh_reconnect":
        return await handlers.wazuh_reconnect(arguments)

    elif name == "mcp_health_check":
        return await handlers.mcp_health_check(arguments)

    elif name == "wazuh_get_configuration":
        section = arguments.get("section")
        return await handlers.client.get_configuration(section)

    elif name == "wazuh_get_capabilities":
        return await handlers.wazuh_get_capabilities(arguments)

    else:
        return {"error": f"Unknown tool: {name}"}


# ============================================================================
# Main Entry Point
# ============================================================================


async def main():
    """Run the MCP server with stdio transport."""
    logger.info("Starting Wazuh MCP Server (stdio transport)")
    logger.info("tools_available", count=len(get_mcp_tool_list()))

    # Pre-authenticate on startup for immediate feedback
    logger.info("Attempting Wazuh authentication...")
    await init_handlers()

    # Log status for user visibility
    if auth_status == "authenticated":
        logger.info("server_ready", auth_status=auth_status)
    else:
        logger.warning("server_starting", auth_status=auth_status)
        if auth_error:
            logger.error("server_auth_error", error=auth_error)

    # Run the server using stdio transport
    async with stdio_server() as (read_stream, write_stream):
        logger.info("MCP stdio server started, waiting for commands...")
        await server.run(
            read_stream, write_stream, server.create_initialization_options()
        )


if __name__ == "__main__":
    asyncio.run(main())
