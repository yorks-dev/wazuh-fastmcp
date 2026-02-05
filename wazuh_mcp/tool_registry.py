"""
Centralized Tool Registry - Single Source of Truth
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Type

from pydantic import BaseModel

from app.schemas import WazuhSearchPlan
from wazuh_mcp.models import (
    AgentIdInput,
    AgentListInput,
    CapabilitiesInput,
    ConfigSectionInput,
    FIMInput,
    LimitInput,
    LogSearchInput,
    ProcessInput,
    RuleIdInput,
    RulesInput,
    VulnerabilityInput,
)


@dataclass
class ToolDefinition:
    name: str
    description: str
    input_model: Optional[Type[BaseModel]] = None
    executor: str = ""

    def get_json_schema(self) -> Dict[str, Any]:
        if self.input_model is None:
            schema: Dict[str, Any] = {"type": "object", "properties": {}}
        else:
            schema = self.input_model.model_json_schema(by_alias=True)

        properties = schema.setdefault("properties", {})
        properties.setdefault(
            "case_id",
            {
                "type": "string",
                "description": "Optional correlation id for audit trail",
            },
        )
        properties.setdefault(
            "correlation_id",
            {
                "type": "string",
                "description": "Optional correlation id for audit trail",
            },
        )
        return schema


TOOLS: List[ToolDefinition] = [
    # ALERT TOOLS (3)
    ToolDefinition(
        name="wazuh_get_alerts",
        description=(
            "Get comprehensive 7-day security alert summary with week-over-week comparison. "
            "Returns total alerts, severity breakdown (Critical/High/Medium/Low), "
            "top rules, top agents, and trends."
        ),
        executor="wazuh_get_alerts",
    ),
    ToolDefinition(
        name="wazuh_get_alert_summary",
        description=(
            "Get a quick 24-hour alert status check with severity breakdown. "
            "Faster than wazuh_get_alerts."
        ),
        executor="wazuh_get_quick_summary",
    ),
    ToolDefinition(
        name="wazuh_advanced_search",
        description=(
            "Execute advanced Wazuh Indexer searches with full DSL control. "
            "Use for aggregations, complex time ranges, wildcard/regex patterns, "
            "multi-field filtering, highlighting, and pagination."
        ),
        input_model=WazuhSearchPlan,
        executor="wazuh_advanced_search",
    ),

    # AGENT TOOLS (6)
    ToolDefinition(
        name="wazuh_get_agents",
        description="Get list of all Wazuh agents with their status and basic info.",
        input_model=AgentListInput,
        executor="wazuh_get_agents",
    ),
    ToolDefinition(
        name="wazuh_get_agent_details",
        description="Get detailed information about a specific agent.",
        input_model=AgentIdInput,
        executor="wazuh_get_agent_details",
    ),
    ToolDefinition(
        name="wazuh_get_agent_processes",
        description="Get running processes on a specific agent.",
        input_model=ProcessInput,
        executor="wazuh_get_agent_processes",
    ),
    ToolDefinition(
        name="wazuh_get_agent_ports",
        description="Get open network ports on a specific agent.",
        input_model=AgentIdInput,
        executor="wazuh_get_agent_ports",
    ),
    ToolDefinition(
        name="wazuh_get_agent_hardware",
        description="Get hardware information for a specific agent.",
        input_model=AgentIdInput,
        executor="wazuh_get_agent_hardware",
    ),
    ToolDefinition(
        name="wazuh_get_agent_groups",
        description="Get all agent groups and their members.",
        executor="wazuh_get_agent_groups",
    ),

    # VULNERABILITY TOOLS (3)
    ToolDefinition(
        name="wazuh_get_vulnerabilities",
        description="Get vulnerabilities detected on a specific agent.",
        input_model=VulnerabilityInput,
        executor="wazuh_get_vulnerabilities",
    ),
    ToolDefinition(
        name="wazuh_get_critical_vulnerabilities",
        description="Get only critical vulnerabilities across all agents.",
        input_model=LimitInput,
        executor="wazuh_get_critical_vulnerabilities",
    ),
    ToolDefinition(
        name="wazuh_get_vulnerability_summary",
        description="Get vulnerability statistics and summary across all agents.",
        executor="wazuh_get_vulnerability_summary",
    ),

    # RULES & DECODERS (3)
    ToolDefinition(
        name="wazuh_get_rules_summary",
        description="Get list of security detection rules with details.",
        input_model=RulesInput,
        executor="wazuh_get_rules_summary",
    ),
    ToolDefinition(
        name="wazuh_get_rule_details",
        description="Get detailed information about a specific rule.",
        input_model=RuleIdInput,
        executor="wazuh_get_rule_details",
    ),
    ToolDefinition(
        name="wazuh_get_decoders",
        description="Get list of log decoders.",
        input_model=LimitInput,
        executor="wazuh_get_decoders",
    ),

    # MANAGER STATS (5)
    ToolDefinition(
        name="wazuh_get_manager_stats",
        description="Get Wazuh manager analysis daemon statistics.",
        executor="wazuh_get_manager_stats",
    ),
    ToolDefinition(
        name="wazuh_get_remoted_stats",
        description="Get remote daemon statistics (agent connections).",
        executor="wazuh_get_remoted_stats",
    ),
    ToolDefinition(
        name="wazuh_get_log_collector_stats",
        description="Get log collector daemon statistics.",
        executor="wazuh_get_log_collector_stats",
    ),
    ToolDefinition(
        name="wazuh_get_weekly_stats",
        description="Get weekly statistics summary.",
        executor="wazuh_get_weekly_stats",
    ),
    ToolDefinition(
        name="wazuh_search_manager_logs",
        description="Search Wazuh manager logs.",
        input_model=LogSearchInput,
        executor="wazuh_search_manager_logs",
    ),
    ToolDefinition(
        name="wazuh_get_error_logs",
        description="Get error logs from Wazuh manager.",
        input_model=LimitInput,
        executor="wazuh_get_error_logs",
    ),

    # CLUSTER TOOLS (3)
    ToolDefinition(
        name="wazuh_get_cluster_health",
        description="Get Wazuh cluster health status.",
        executor="wazuh_get_cluster_health",
    ),
    ToolDefinition(
        name="wazuh_get_cluster_nodes",
        description="Get list of nodes in the Wazuh cluster.",
        executor="wazuh_get_cluster_nodes",
    ),
    ToolDefinition(
        name="wazuh_get_cluster_config",
        description="Get cluster configuration.",
        executor="wazuh_get_cluster_config",
    ),

    # COMPLIANCE TOOLS (2)
    ToolDefinition(
        name="wazuh_get_sca_results",
        description="Get Security Configuration Assessment results for an agent.",
        input_model=AgentIdInput,
        executor="wazuh_get_sca_results",
    ),
    ToolDefinition(
        name="wazuh_get_fim_events",
        description="Get File Integrity Monitoring events for an agent.",
        input_model=FIMInput,
        executor="wazuh_get_fim_events",
    ),

    # SYSTEM TOOLS (4)
    ToolDefinition(
        name="wazuh_restart_manager",
        description="Restart the Wazuh Manager service.",
        executor="wazuh_restart_manager",
    ),
    ToolDefinition(
        name="mcp_health_check",
        description="Check health of MCP server and Wazuh connectivity.",
        executor="mcp_health_check",
    ),
    ToolDefinition(
        name="wazuh_get_configuration",
        description="Get Wazuh manager configuration.",
        input_model=ConfigSectionInput,
        executor="wazuh_get_configuration",
    ),
    ToolDefinition(
        name="wazuh_reconnect",
        description="Re-authenticate to Wazuh server.",
        executor="wazuh_reconnect",
    ),
    ToolDefinition(
        name="wazuh_get_capabilities",
        description=(
            "Return this MCP server's capabilities and guardrails: allowed indices/fields, "
            "limits, supported operators/aggregations, and (optionally) the tool catalog. "
            "Use this to avoid advanced_search failures due to unknown allowlists/schemas."
        ),
        input_model=CapabilitiesInput,
        executor="wazuh_get_capabilities",
    ),
]


def get_tool_registry() -> Dict[str, ToolDefinition]:
    return {tool.name: tool for tool in TOOLS}


def get_mcp_tool_list() -> List[Dict[str, Any]]:
    return [
        {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.get_json_schema(),
        }
        for tool in TOOLS
    ]
