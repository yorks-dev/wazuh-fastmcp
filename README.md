# Wazuh MCP Server

**Model Context Protocol (MCP) server for Wazuh SIEM/XDR platform**

Provides 30 tools + advanced DSL search for Claude Desktop to interact with Wazuh.

## Features

- ✅ **30 Direct Tools**: Agents, alerts, vulnerabilities, rules, stats, cluster, compliance
- ✅ **Advanced Search**: 18 operators, all aggregation types, MITRE ATT&CK support
- ✅ **Enhanced DSL Builder**: Full OpenSearch DSL with IP filtering (CIDR), date histograms, nested aggregations
- ✅ **Claude Desktop Ready**: stdio transport for seamless integration

## Quick Start

### 1. Install Dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure Environment

Create `.env` file:

```bash
WAZUH_API_HOST=https://your-wazuh-manager
WAZUH_API_PORT=55000
WAZUH_API_USERNAME=wazuh-wui
WAZUH_API_PASSWORD=your-password

WAZUH_INDEXER_HOST=https://your-wazuh-indexer
WAZUH_INDEXER_PORT=9200
WAZUH_INDEXER_USERNAME=admin
WAZUH_INDEXER_PASSWORD=your-indexer-password

OPENSEARCH_HOST=https://your-wazuh-indexer:9200
OPENSEARCH_USER=admin
OPENSEARCH_PASS=your-indexer-password
```

### 3. Configure Claude Desktop

Add to `~/Library/Application Support/Claude/claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "wazuh": {
      "command": "python",
      "args": ["/absolute/path/to/mcp_server_wazuh_2025/mcp_stdio_server.py"],
      "env": {
        "WAZUH_API_HOST": "https://your-wazuh-manager",
        "WAZUH_API_PORT": "55000",
        "WAZUH_API_USERNAME": "wazuh-wui",
        "WAZUH_API_PASSWORD": "your-password",
        "WAZUH_INDEXER_HOST": "https://your-wazuh-indexer",
        "WAZUH_INDEXER_PORT": "9200",
        "WAZUH_INDEXER_USERNAME": "admin",
        "WAZUH_INDEXER_PASSWORD": "your-indexer-password",
        "OPENSEARCH_HOST": "https://your-wazuh-indexer:9200",
        "OPENSEARCH_USER": "admin",
        "OPENSEARCH_PASS": "your-indexer-password"
      }
    }
  }
}
```

### 4. Test

Restart Claude Desktop and ask:
- "What Wazuh tools do you have?"
- "Show me critical alerts from the last 24 hours"
- "Find brute force attacks from 10.56.x.x subnet"

## Tools

### Alert Tools (4)
- `wazuh_get_alerts` - Get recent alerts
- `wazuh_get_alert_summary` - Alert summary
- `wazuh_get_alert_details` - Detailed alert info
- **`wazuh_advanced_search`** - Complex queries with DSL

### Agent Tools (6)
- `wazuh_get_agents` - List all agents
- `wazuh_get_agent_details` - Agent details
- `wazuh_get_agent_processes` - Running processes
- `wazuh_get_agent_ports` - Open ports
- `wazuh_get_agent_hardware` - Hardware info
- `wazuh_get_agent_groups` - Agent groups

### Vulnerability Tools (3)
- `wazuh_get_vulnerabilities` - Get vulnerabilities
- `wazuh_get_critical_vulnerabilities` - Critical vulns only
- `wazuh_get_vulnerability_summary` - Vuln summary

### Rule Tools (3)
- `wazuh_get_rules` - Detection rules
- `wazuh_get_rule_details` - Rule details
- `wazuh_get_decoders` - Log decoders

### Manager Stats (6)
- `wazuh_get_analysisd_stats` - Analysis daemon stats
- `wazuh_get_remoted_stats` - Remote daemon stats
- `wazuh_get_logcollector_stats` - Log collector stats
- `wazuh_get_manager_stats` - Overall manager stats
- `wazuh_get_weekly_stats` - Weekly statistics
- `wazuh_get_manager_logs` - Manager logs

### Cluster Tools (3)
- `wazuh_get_cluster_health` - Cluster health
- `wazuh_get_cluster_nodes` - Cluster nodes
- `wazuh_get_cluster_config` - Cluster configuration

### Compliance Tools (2)
- `wazuh_get_sca_results` - Security Configuration Assessment
- `wazuh_get_fim_events` - File Integrity Monitoring

### System Tools (3)
- `wazuh_restart_manager` - Restart Wazuh manager
- `wazuh_get_manager_health` - Manager health check
- `wazuh_get_manager_config` - Manager configuration

## Advanced Search

The `wazuh_advanced_search` tool supports:

### 18 Filter Operators
- `eq`, `neq`, `gt`, `gte`, `lt`, `lte`
- `contains`, `in`, `not_in`
- `wildcard`, `regex`, `prefix`
- `exists`, `not_exists`
- `range`, `cidr`, `ip_range`

### Aggregations
- `terms` - Group by field
- `date_histogram` - Time series
- `stats` - avg, min, max, sum
- `cardinality` - Unique count
- `percentiles` - Distribution

### Example Queries

**Brute force from subnet:**
```json
{
  "time": {"from": "now-7d", "to": "now"},
  "filters": [
    {"field": "rule.mitre.id", "op": "eq", "value": "T1110"},
    {"field": "data.srcip", "op": "cidr", "value": "10.56.0.0/16"}
  ],
  "aggregations": [
    {"name": "by_ip", "type": "terms", "field": "data.srcip"}
  ]
}
```

**Privilege escalation:**
```json
{
  "time": {"from": "now-24h", "to": "now"},
  "filters": [
    {"field": "rule.mitre.id", "op": "in", "value": ["T1068", "T1055", "T1548"]},
    {"field": "rule.level", "op": "gte", "value": 10}
  ]
}
```

## Testing

```bash
# Test DSL builder
python test_dsl_builder.py

# Comprehensive tests (30+ test cases)
python test_dsl_comprehensive.py
```

## Architecture

```
mcp_server_wazuh_2025/
├── app/
│   ├── config.py          # Settings & env vars
│   ├── dsl_builder.py     # Enhanced DSL builder (18 operators)
│   ├── es_client.py       # OpenSearch/Indexer client
│   ├── schemas.py         # Pydantic models (operators, aggregations)
│   ├── validators.py      # Input validation
│   └── wazuh_client.py    # Wazuh API client (30 methods)
├── mcp/
│   ├── handlers.py        # 30 tool handlers
│   └── tool_definitions.py # 30 tool schemas
└── mcp_stdio_server.py    # Main MCP server (stdio transport)
```

## License

MIT
