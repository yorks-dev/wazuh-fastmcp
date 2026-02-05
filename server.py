#!/usr/bin/env python3
"""
⚠️ DEVELOPMENT ONLY - DO NOT USE IN PRODUCTION

This FastMCP server is for local development/testing only.
For production, use mcp_stdio_server.py which is the canonical MCP server.

Wazuh MCP Server - FastMCP Implementation
"""

import sys
import os
import logging
from typing import Optional

# Add current directory to path for local imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastmcp import FastMCP
from app.config import settings
from wazuh_mcp.handlers import MCPHandlers
from wazuh_mcp.models import (
    AgentIdInput,
    RuleIdInput,
    AgentListInput,
    VulnerabilityInput,
    ProcessInput,
    FIMInput,
    LimitInput,
    RulesInput,
    LogSearchInput,
    ConfigSectionInput,
    AdvancedSearchInput,
    CapabilitiesInput,
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    stream=sys.stderr,
)
logger = logging.getLogger("wazuh-mcp-fast")

# Initialize FastMCP server
mcp = FastMCP("Wazuh MCP Server")

# Global handlers instance (lazily initialized on first tool call)
handlers: Optional[MCPHandlers] = None
auth_status: str = "not_started"
auth_error: Optional[str] = None


# ============================================================================
# Helper Functions
# ============================================================================


async def ensure_handlers():
    """
    Ensure handlers are initialized and authenticated.
    Called lazily on the first tool invocation.
    """
    global handlers, auth_status, auth_error

    if handlers and auth_status == "authenticated":
        return  # Already initialized and authenticated

    try:
        auth_status = "authenticating"
        wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"

        handlers = MCPHandlers(
            wazuh_url=wazuh_url,
            username=settings.WAZUH_API_USERNAME,
            password=settings.WAZUH_API_PASSWORD,
            timeout=15,
        )

        # Attempt authentication
        success = await handlers.client.authenticate()

        if success and handlers.client.token:
            auth_status = "authenticated"
            auth_error = None
            logger.info("✅ Wazuh authentication successful")
        else:
            auth_status = "failed"
            auth_error = "Authentication returned no token"
            logger.error(f"❌ Wazuh authentication failed: {auth_error}")

    except Exception as e:
        auth_status = "failed"
        auth_error = str(e)
        logger.error(f"❌ Wazuh initialization failed: {e}")


def check_auth():
    """Check if authentication is valid and return error message if not."""
    if auth_status == "failed":
        return f"❌ Wazuh authentication failed: {auth_error}\n\nPlease check your credentials or use the 'wazuh_reconnect' tool to try again."
    if not handlers:
        return "❌ Wazuh handlers not initialized. Server may still be starting up."
    return None


# ============================================================================
# ALERT TOOLS (3)
# ============================================================================


@mcp.tool()
async def wazuh_get_alerts() -> str:
    """
    Get comprehensive 7-day security alert summary with week-over-week comparison.

    Returns:
        - Total alerts in the last 7 days
        - Severity breakdown (Critical/High/Medium/Low)
        - Top 5 rules triggered
        - Top 5 agents with alerts
        - Trend analysis vs previous week
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.wazuh_get_alerts({})

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_alert_summary() -> str:
    """
    Get a quick 24-hour alert status check.

    Returns:
        - Total alerts in the last 24 hours
        - Severity breakdown (Critical/High/Medium/Low)

    This is faster than wazuh_get_alerts (24h vs 7d) and returns just the essentials.
    Use this for quick status checks. Use wazuh_get_alerts for detailed analysis.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.wazuh_get_quick_summary({})

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_advanced_search(params: AdvancedSearchInput) -> str:
    """
    Execute advanced Wazuh Indexer searches with full control over filters, aggregations, and time ranges.

    Use this when direct tools are insufficient and you need:
    - Aggregations (counts, trends, statistics)
    - Complex time ranges
    - Wildcard/regex patterns
    - Multi-field filtering
    - MITRE ATT&CK analysis
    - IP subnet filtering (CIDR)

    Available indices:
    - wazuh-alerts-* (security alerts)
    - wazuh-archives-* (archived data)

    Available fields (wazuh-alerts-*):
    - @timestamp (datetime)
    - rule.level (integer 1-15, severity)
    - rule.id, rule.description, rule.mitre.id, rule.mitre.tactic
    - agent.id, agent.name, agent.ip
    - data.srcip, data.dstip (IPs)
    - data.srcuser, data.dstuser
    - location (log source)

    Examples:
    1. Brute force from subnet:
       filters=[{field: "rule.mitre.id", op: "eq", value: "T1110"},
                {field: "data.srcip", op: "cidr", value: "10.56.0.0/16"}]

    2. Alerts per agent:
       aggregations=[{name: "by_agent", type: "terms", field: "agent.name"}]

    3. Time trend:
       aggregations=[{name: "over_time", type: "date_histogram", calendar_interval: "1h"}]
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    # Convert Pydantic model to dict for handlers
    params_dict = params.model_dump(by_alias=True, exclude_none=True)
    result = await handlers.wazuh_advanced_search(params_dict)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_capabilities(params: Optional[CapabilitiesInput] = None) -> str:
    """
    Return this MCP server's capabilities and guardrails: allowed indices/fields, limits,
    supported operators/aggregations, and (optionally) the tool catalog.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    params_dict = params.model_dump(by_alias=True, exclude_none=True) if params else {}
    result = await handlers.wazuh_get_capabilities(params_dict)  # type: ignore[union-attr]

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# AGENT TOOLS (6)
# ============================================================================


@mcp.tool()
async def wazuh_get_agents(params: Optional[AgentListInput] = None) -> str:
    """
    Get list of all Wazuh agents with their status and basic information.

    Args:
        status: Optional filter by status (active, disconnected, pending, never_connected)

    Returns:
        List of agents with ID, name, IP, OS, version, and connection status.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    params_dict = params.model_dump() if params else {}
    result = await handlers.wazuh_get_agents(params_dict)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_agent_details(params: AgentIdInput) -> str:
    """
    Get detailed information about a specific Wazuh agent.

    Returns comprehensive agent details including OS info, version, last keep-alive, and more.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_agent_details(params.agent_id)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_agent_processes(params: ProcessInput) -> str:
    """
    Get running processes on a specific agent (syscollector).

    Returns list of processes with PID, name, command line, and resource usage.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_agent_processes(params.agent_id, params.limit)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_agent_ports(params: AgentIdInput) -> str:
    """
    Get open network ports on a specific agent (syscollector).

    Returns list of listening ports with protocol, local IP, and process info.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_agent_ports(params.agent_id)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_agent_hardware(params: AgentIdInput) -> str:
    """
    Get hardware information for a specific agent.

    Returns CPU, RAM, disk, and other hardware details.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_agent_hardware(params.agent_id)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_agent_groups() -> str:
    """
    Get all agent groups and their members.

    Returns list of groups with configuration policies and assigned agents.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_agent_groups()

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# VULNERABILITY TOOLS (3)
# ============================================================================


@mcp.tool()
async def wazuh_get_vulnerabilities(params: VulnerabilityInput) -> str:
    """
    Get vulnerabilities detected on a specific agent.

    Returns CVEs with severity, CVSS scores, and affected packages.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    severity = params.severity.value if params.severity else None
    result = await handlers.client.get_vulnerabilities(
        params.agent_id, severity, params.limit
    )

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_critical_vulnerabilities(
    params: Optional[LimitInput] = None,
) -> str:
    """
    Get only critical vulnerabilities across all agents.

    Returns the most severe CVEs that require immediate attention.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    limit = params.limit if params else 100
    result = await handlers.client.get_critical_vulnerabilities(limit)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_vulnerability_summary() -> str:
    """
    Get vulnerability statistics and summary across all agents.

    Returns total vulnerabilities by severity level and trending data.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_vulnerability_summary()

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# RULES & DECODERS TOOLS (3)
# ============================================================================


@mcp.tool()
async def wazuh_get_rules_summary(params: Optional[RulesInput] = None) -> str:
    """
    Get list of security detection rules with their details.

    Returns rules with descriptions, severity levels, and MITRE ATT&CK mappings.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    level = params.level if params else None
    limit = params.limit if params else 100
    result = await handlers.client.get_rules(level, limit)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_rule_details(params: RuleIdInput) -> str:
    """
    Get detailed information about a specific detection rule.

    Returns rule description, conditions, MITRE mappings, and example events.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_rule_details(params.rule_id)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_decoders(params: Optional[LimitInput] = None) -> str:
    """
    Get list of log decoders.

    Returns decoders that parse and structure incoming log data.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    limit = params.limit if params else 100
    result = await handlers.client.get_decoders(limit)

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# MANAGER STATS TOOLS (6)
# ============================================================================


@mcp.tool()
async def wazuh_get_manager_stats() -> str:
    """
    Get Wazuh manager analysis daemon statistics.

    Returns event processing rates, queue sizes, and performance metrics.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_manager_stats()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_remoted_stats() -> str:
    """
    Get remote daemon statistics (agent connections).

    Returns active connections, message queues, and throughput.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_remoted_stats()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_log_collector_stats() -> str:
    """
    Get log collector daemon statistics.

    Returns log sources, collection rates, and processing status.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_log_collector_stats()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_weekly_stats() -> str:
    """
    Get weekly statistics summary.

    Returns aggregated metrics for the past week.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_weekly_stats()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_search_manager_logs(params: Optional[LogSearchInput] = None) -> str:
    """
    Search Wazuh manager logs.

    Search through manager logs with optional query and severity filtering.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    query = params.query if params else None
    level = params.level.value if params and params.level else None
    limit = params.limit if params else 100
    result = await handlers.client.search_manager_logs(query, level, limit)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_error_logs(params: Optional[LimitInput] = None) -> str:
    """
    Get error and warning logs from Wazuh manager.

    Returns recent errors and warnings for troubleshooting.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    limit = params.limit if params else 50
    result = await handlers.client.get_error_logs(limit)

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# CLUSTER TOOLS (3)
# ============================================================================


@mcp.tool()
async def wazuh_get_cluster_health() -> str:
    """
    Get Wazuh cluster health status.

    Returns cluster mode, node synchronization, and overall health.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_cluster_health()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_cluster_nodes() -> str:
    """
    Get list of nodes in the Wazuh cluster.

    Returns node names, types, IPs, and synchronization status.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_cluster_nodes()

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_cluster_config() -> str:
    """
    Get cluster configuration.

    Returns cluster settings and node roles.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_cluster_config()

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# COMPLIANCE/SCA TOOLS (2)
# ============================================================================


@mcp.tool()
async def wazuh_get_sca_results(params: AgentIdInput) -> str:
    """
    Get Security Configuration Assessment results for an agent.

    Returns compliance checks, policy evaluations, and security posture.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_sca_results(params.agent_id)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_fim_events(params: FIMInput) -> str:
    """
    Get File Integrity Monitoring events for an agent.

    Returns file changes, additions, deletions, and permission modifications.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.client.get_fim_events(params.agent_id, params.limit)

    import json

    return json.dumps(result, indent=2, default=str)


# ============================================================================
# SYSTEM TOOLS (3)
# ============================================================================


@mcp.tool()
async def wazuh_restart_manager() -> str:
    """
    Restart the Wazuh Manager service.

    WARNING: This will briefly interrupt service. Use with caution.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.wazuh_restart_manager({})

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def mcp_health_check() -> str:
    """
    Check health of MCP server and Wazuh connectivity.

    Returns status of MCP server, Wazuh API, and Wazuh Indexer connections.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    result = await handlers.mcp_health_check({})

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_get_configuration(params: Optional[ConfigSectionInput] = None) -> str:
    """
    Get Wazuh manager configuration.

    Returns manager configuration, optionally filtered by section.
    """
    await ensure_handlers()
    error = check_auth()
    if error:
        return error

    section = params.section if params else None
    result = await handlers.client.get_configuration(section)

    import json

    return json.dumps(result, indent=2, default=str)


@mcp.tool()
async def wazuh_reconnect() -> str:
    """
    Re-authenticate to Wazuh server.

    Use this if you get authentication errors or token expiration messages.
    Forces a fresh authentication attempt.
    """
    global handlers, auth_status, auth_error

    # Reset state to force re-authentication
    auth_status = "not_started"
    auth_error = None

    # Re-initialize and authenticate
    await ensure_handlers()

    if auth_status == "authenticated":
        return '{"status": "success", "message": "✅ Successfully re-authenticated to Wazuh server"}'
    else:
        return f'{{"status": "error", "message": "❌ Re-authentication failed: {auth_error}"}}'


# ============================================================================
# Main Entry Point
# ============================================================================


def main():
    """Main entry point for the FastMCP server."""
    logger.info("🚀 Starting Wazuh MCP Server (FastMCP)")
    mcp.run()


if __name__ == "__main__":
    main()
