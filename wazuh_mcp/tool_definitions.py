"""
MCP Tool Definitions for Wazuh MCP Server

This module defines all available tools in MCP-compatible format.
Tools are organized by category: Alerts, Agents, Vulnerabilities, etc.
"""

from typing import Dict, Any, List

# ============================================================================
# TOOL DEFINITIONS - All 30+ tools matching gbrigandi's Rust implementation
# ============================================================================

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    # -------------------------------------------------------------------------
    # ALERT TOOLS (4)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_alerts",
        "description": "Get comprehensive 7-day security alert summary with week-over-week comparison. Returns total alerts, severity breakdown (Critical/High/Medium/Low), top 5 rules, top 5 agents, and trend analysis. Same as wazuh_get_alert_summary.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_alert_summary",
        "description": "Get a comprehensive 7-day security alert summary with week-over-week comparison. Shows total alerts, severity breakdown, top rules, top agents, and trends.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_advanced_search",
        "description": """Execute advanced Wazuh Indexer searches with full control.
        
USE THIS WHEN direct tools (wazuh_get_alerts, etc.) are insufficient:
- Need aggregations (counts, trends, stats)
- Complex time ranges
- Wildcard/regex patterns
- Multi-field filtering

AVAILABLE INDICES:
- wazuh-alerts-* (security alerts)
- wazuh-archives-* (archived data)

AVAILABLE FIELDS (wazuh-alerts-*):
- @timestamp (datetime)
- rule.level (integer 1-15, severity)
- rule.id, rule.description
- agent.id, agent.name, agent.ip
- data.srcip, data.dstip (IPs)
- data.srcuser, data.dstuser
- location (log source)

OPERATORS:
- eq: exact match
- neq: not equal
- contains: text search
- gt, gte, lt, lte: comparisons
- wildcard: pattern (e.g., "192.168.*")
- regex: regex pattern
- exists, not_exists: field existence
- in, not_in: value in list

AGGREGATION TYPES:
- terms: group by field (top N)
- date_histogram: time series (use with calendar_interval: "1h", "1d", etc.)
- stats: min/max/avg/sum
- cardinality: unique count

EXAMPLES:
1. Alerts per agent: aggregations=[{name:"by_agent", type:"terms", field:"agent.name"}]
2. Time trend: aggregations=[{name:"over_time", type:"date_histogram", calendar_interval:"1h"}]
3. Wildcard: filters=[{field:"data.srcip", op:"wildcard", value:"192.168.*"}]
""",
        "inputSchema": {
            "type": "object",
            "properties": {
                "time": {
                    "type": "object",
                    "description": "Time range (required)",
                    "properties": {
                        "from": {
                            "type": "string",
                            "description": "Start: ISO 8601 or 'now-1h', 'now-24h', 'now-7d'",
                        },
                        "to": {
                            "type": "string",
                            "description": "End: ISO 8601 or 'now'",
                            "default": "now",
                        },
                    },
                    "required": ["from"],
                },
                "filters": {
                    "type": "array",
                    "description": "Filter conditions (AND logic)",
                    "items": {
                        "type": "object",
                        "properties": {
                            "field": {"type": "string"},
                            "op": {
                                "type": "string",
                                "enum": [
                                    "eq",
                                    "neq",
                                    "contains",
                                    "gt",
                                    "gte",
                                    "lt",
                                    "lte",
                                    "wildcard",
                                    "regex",
                                    "exists",
                                    "not_exists",
                                    "in",
                                    "not_in",
                                    "prefix",
                                ],
                            },
                            "value": {},
                        },
                        "required": ["field", "op"],
                    },
                },
                "must_not": {
                    "type": "array",
                    "description": "Exclusion filters",
                    "items": {
                        "type": "object",
                        "properties": {
                            "field": {"type": "string"},
                            "op": {"type": "string"},
                            "value": {},
                        },
                    },
                },
                "query_string": {
                    "type": "string",
                    "description": "Full-text search (Lucene syntax, e.g., 'failed AND login')",
                },
                "aggregations": {
                    "type": "array",
                    "description": "Aggregation configurations",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {
                                "type": "string",
                                "description": "Name for this aggregation",
                            },
                            "type": {
                                "type": "string",
                                "enum": [
                                    "terms",
                                    "date_histogram",
                                    "stats",
                                    "avg",
                                    "sum",
                                    "min",
                                    "max",
                                    "count",
                                    "cardinality",
                                ],
                            },
                            "field": {"type": "string"},
                            "size": {
                                "type": "integer",
                                "description": "For terms: number of buckets",
                            },
                            "calendar_interval": {
                                "type": "string",
                                "description": "For date_histogram: 1m, 1h, 1d, 1w, 1M",
                            },
                        },
                        "required": ["name", "type"],
                    },
                },
                "sort": {
                    "type": "array",
                    "description": "Sort configuration",
                    "items": {
                        "type": "object",
                        "properties": {
                            "field": {"type": "string"},
                            "order": {"type": "string", "enum": ["asc", "desc"]},
                        },
                    },
                },
                "size": {
                    "type": "integer",
                    "description": "Max results (0 for aggregations only)",
                    "default": 100,
                    "maximum": 500,
                },
                "indices": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["wazuh-alerts-*"],
                },
            },
            "required": ["time"],
        },
    },
    # -------------------------------------------------------------------------
    # AGENT TOOLS (6)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_agents",
        "description": "Get list of all Wazuh agents with their status and basic info.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "Filter by status: active, disconnected, pending, never_connected",
                    "enum": ["active", "disconnected", "pending", "never_connected"],
                }
            },
        },
    },
    {
        "name": "wazuh_get_agent_details",
        "description": "Get detailed information about a specific agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to retrieve details for",
                }
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_agent_processes",
        "description": "Get running processes on a specific agent (syscollector).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query processes for",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum number of processes to return",
                    "default": 100,
                },
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_agent_ports",
        "description": "Get open network ports on a specific agent (syscollector).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query ports for",
                }
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_agent_hardware",
        "description": "Get hardware information for a specific agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query hardware info for",
                }
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_agent_groups",
        "description": "Get all agent groups and their members.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    # -------------------------------------------------------------------------
    # VULNERABILITY TOOLS (3)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_vulnerabilities",
        "description": "Get vulnerabilities detected on a specific agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query vulnerabilities for",
                },
                "severity": {
                    "type": "string",
                    "description": "Filter by severity: Critical, High, Medium, Low",
                    "enum": ["Critical", "High", "Medium", "Low"],
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum vulnerabilities to return",
                    "default": 50,
                },
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_critical_vulnerabilities",
        "description": "Get only critical vulnerabilities across all agents.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum vulnerabilities to return",
                    "default": 100,
                }
            },
        },
    },
    {
        "name": "wazuh_get_vulnerability_summary",
        "description": "Get vulnerability statistics and summary across all agents.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    # -------------------------------------------------------------------------
    # RULES & DECODERS TOOLS (3)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_rules_summary",
        "description": "Get list of security detection rules with their details.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "level": {"type": "integer", "description": "Filter by rule level"},
                "limit": {
                    "type": "integer",
                    "description": "Maximum rules to return",
                    "default": 100,
                },
            },
        },
    },
    {
        "name": "wazuh_get_rule_details",
        "description": "Get detailed information about a specific rule.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "rule_id": {"type": "string", "description": "Rule ID to retrieve"}
            },
            "required": ["rule_id"],
        },
    },
    {
        "name": "wazuh_get_decoders",
        "description": "Get list of log decoders.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum decoders to return",
                    "default": 100,
                }
            },
        },
    },
    # -------------------------------------------------------------------------
    # MANAGER STATS TOOLS (6)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_manager_stats",
        "description": "Get Wazuh manager analysis daemon statistics.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_remoted_stats",
        "description": "Get remote daemon statistics (agent connections).",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_log_collector_stats",
        "description": "Get log collector daemon statistics.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_weekly_stats",
        "description": "Get weekly statistics summary.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_search_manager_logs",
        "description": "Search Wazuh manager logs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query for logs"},
                "level": {
                    "type": "string",
                    "description": "Log level: info, warning, error, debug",
                    "enum": ["info", "warning", "error", "debug"],
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum log entries to return",
                    "default": 100,
                },
            },
        },
    },
    {
        "name": "wazuh_get_error_logs",
        "description": "Get error and warning logs from Wazuh manager.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "description": "Maximum log entries to return",
                    "default": 50,
                }
            },
        },
    },
    # -------------------------------------------------------------------------
    # CLUSTER TOOLS (3)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_cluster_health",
        "description": "Get Wazuh cluster health status.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_cluster_nodes",
        "description": "Get list of nodes in the Wazuh cluster.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_cluster_config",
        "description": "Get cluster configuration.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    # -------------------------------------------------------------------------
    # COMPLIANCE/SCA TOOLS (2)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_get_sca_results",
        "description": "Get Security Configuration Assessment results for an agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query SCA for",
                }
            },
            "required": ["agent_id"],
        },
    },
    {
        "name": "wazuh_get_fim_events",
        "description": "Get File Integrity Monitoring events for an agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {
                    "type": "string",
                    "description": "Agent ID to query FIM for",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum events to return",
                    "default": 100,
                },
            },
            "required": ["agent_id"],
        },
    },
    # -------------------------------------------------------------------------
    # SYSTEM TOOLS (3)
    # -------------------------------------------------------------------------
    {
        "name": "wazuh_restart_manager",
        "description": "Restart the Wazuh Manager service.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "mcp_health_check",
        "description": "Check health of MCP server and Wazuh connectivity.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "wazuh_get_configuration",
        "description": "Get Wazuh manager configuration.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "section": {
                    "type": "string",
                    "description": "Configuration section to retrieve",
                }
            },
        },
    },
    {
        "name": "wazuh_reconnect",
        "description": "Re-authenticate to Wazuh server. Use this if you get authentication errors or token expiration messages.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def get_tool_by_name(name: str) -> Dict[str, Any] | None:
    """Get a tool definition by name."""
    for tool in TOOL_DEFINITIONS:
        if tool["name"] == name:
            return tool
    return None


def get_all_tool_names() -> List[str]:
    """Get list of all tool names."""
    return [tool["name"] for tool in TOOL_DEFINITIONS]


# Total: 30 tools
TOOL_COUNT = len(TOOL_DEFINITIONS)
