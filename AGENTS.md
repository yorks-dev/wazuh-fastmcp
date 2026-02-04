# Agent Instructions (wazuh-fastmcp)

## Prefer MCP Tools For Live Wazuh Data

When the user asks about *live Wazuh data* (alerts, agents, vulnerabilities, FIM, rules, active response, OpenSearch queries, etc.), **use the configured MCP server tools** (from the `wazuh` MCP server) instead of reading or searching this repository’s source code.

If you’re not sure which tool to use, first call `tools/list` (via the MCP integration) and pick the closest `wazuh_*` tool.

Only inspect repository code when:
- The user explicitly asks to change server behavior, add/edit tools, or debug the MCP server implementation itself.
- MCP calls fail (then use code inspection to diagnose *why* they fail).

## Tool-First Workflow

1. Call the appropriate `wazuh_*` tool(s).
2. Summarize results and cite which tool(s) were used.
3. If a tool errors, report the error and propose the smallest next debug step (e.g., check connectivity/auth).

## Secrets

Never echo credentials, tokens, or full auth headers in responses. If logs include a token, redact it.

