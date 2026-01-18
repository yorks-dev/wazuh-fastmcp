import datetime
from typing import Optional, Dict, Any

from mcp.schemas import (
    AlertQuery,
    HealthStatus,
)
from app.wazuh_client import WazuhClient
from app.dsl_builder import build_dsl
from app.schemas import WazuhSearchPlan
from app.es_client import execute_query
from app.validators import is_index_allowed, validate_filters, enforce_time_window

class MCPHandlers:
    """
    Responsible for executing all MCP-visible tools.
    Clean separation between tools.json and implementation logic.
    """
    def __init__(self, wazuh_url: str, username: str, password: str, timeout: int = 60):
        self.client = WazuhClient(wazuh_url, username, password, timeout)
    # -------------------------------------------------------------
    # 🔥 FETCH ALERTS
    # -------------------------------------------------------------
    async def wazuh_get_alerts(self, params: Dict[str, Any]):
        query = AlertQuery(**params)
        raw_alerts = await self.client.get_alerts(
            agent_id=query.agent_id,
            severity=query.severity,
            limit=query.limit,
        )
        return raw_alerts
    # -------------------------------------------------------------
    # 🔥 FETCH AGENTS
    # -------------------------------------------------------------
    async def wazuh_get_agents(self, _params=None):
        raw_agents = await self.client.get_agents()
        return raw_agents
    # -------------------------------------------------------------
    # 🔥 RESTART MANAGER
    # -------------------------------------------------------------
    async def wazuh_restart_manager(self, _params=None):
        success = await self.client.restart_manager()
        return {"status": "ok" if success else "error"}
    # -------------------------------------------------------------
    # 🔥 MCP HEALTH CHECK
    # -------------------------------------------------------------
    async def mcp_health_check(self, _params=None):
        api_ok = await self.client.check_api()
        indexer_ok = await self.client.check_indexer()

        return HealthStatus(
            mcp_server="running",
            wazuh_api=api_ok,
            wazuh_indexer=indexer_ok,
            timestamp=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        ).model_dump()
    
    # -------------------------------------------------------------
    # 🔥 ADVANCED SEARCH (Code-built DSL, no LLM needed)
    # -------------------------------------------------------------
    async def wazuh_advanced_search(self, params: Dict[str, Any]):
        """
        Advanced search with structured parameters → DSL → Indexer.
        
        Claude provides structured params, our code builds the DSL.
        No GPT-4o needed - Claude does the thinking, we do the execution.
        """
        try:
            from app.schemas import WazuhSearchPlan, TimeRange, FilterItem, AggregationConfig, SortItem
            from app.dsl_builder import build_dsl
            from app.es_client import execute_query
            
            # Parse time range
            time_data = params.get("time", {})
            time_from = time_data.get("from")
            if not time_from:
                return {"error": "time.from is required"}
            
            # Build time range dict with required fields
            time_dict = {
                "from": time_from,
                "to": time_data.get("to", "now"),
                "timezone": time_data.get("timezone"),
                "timestamp_field": time_data.get("timestamp_field", "@timestamp")
            }
            time_range = TimeRange(**time_dict)
            
            # Parse filters
            filters = []
            for f in params.get("filters", []):
                filters.append(FilterItem(
                    field=f["field"],
                    op=f["op"],
                    value=f.get("value")
                ))
            
            # Parse must_not filters
            must_not = []
            for f in params.get("must_not", []):
                must_not.append(FilterItem(
                    field=f["field"],
                    op=f.get("op", "eq"),
                    value=f.get("value")
                ))
            
            # Parse aggregations
            aggregations = []
            for a in params.get("aggregations", []):
                aggregations.append(AggregationConfig(
                    name=a["name"],
                    type=a["type"],
                    field=a.get("field"),
                    size=a.get("size"),
                    calendar_interval=a.get("calendar_interval"),
                    fixed_interval=a.get("fixed_interval"),
                    interval=a.get("interval")
                ))
            
            # Parse sort
            sort = None
            if params.get("sort"):
                sort = [
                    SortItem(field=s.get("field", "@timestamp"), order=s.get("order", "desc"))
                    for s in params["sort"]
                ]
            
            # Build search plan
            plan = WazuhSearchPlan(
                indices=params.get("indices", ["wazuh-alerts-*"]),
                time=time_range,
                filters=filters if filters else None,
                must_not=must_not if must_not else None,
                query_string=params.get("query_string"),
                query_string_fields=params.get("query_string_fields"),
                aggregations=aggregations if aggregations else None,
                sort=sort,
                size=params.get("size", 100),
                include_fields=params.get("include_fields"),
                exclude_fields=params.get("exclude_fields"),
                highlight_fields=params.get("highlight_fields"),
                dry_run=params.get("dry_run", False),
                search_after=params.get("search_after")
            )
            
            # Build DSL
            dsl = build_dsl(plan)
            
            # Dry run - return DSL without executing
            if plan.dry_run:
                return {
                    "dry_run": True,
                    "dsl": dsl,
                    "indices": plan.indices
                }
            
            # Execute query
            indices = plan.indices if isinstance(plan.indices, str) else ",".join(plan.indices)
            results = execute_query(indices, dsl)
            
            # Format response
            response = {
                "total_hits": results.get("hits", {}).get("total", {}).get("value", 0),
                "returned": len(results.get("hits", {}).get("hits", [])),
                "hits": results.get("hits", {}).get("hits", [])
            }
            
            # Include aggregations if present
            if results.get("aggregations"):
                response["aggregations"] = results["aggregations"]
            
            return response
            
        except Exception as e:
            return {"error": f"Advanced search failed: {str(e)}"}
    
    # -------------------------------------------------------------
    # 🔥 SIMPLE NATURAL LANGUAGE QUERY (Wazuh API)
    # -------------------------------------------------------------
    async def wazuh_simple_query(self, params: Dict[str, Any]):
        """
        Simple natural language query using Wazuh API directly (no DSL).
        """
        query = params.get("query")
        if not query:
            return {"error": "Query is required"}
        
        query_lower = query.lower()
        
        if "agent" in query_lower:
            raw_data = await self.client.get_agents()
        else:
            limit = 50
            severity = None
            if "critical" in query_lower:
                severity = "12"
            elif "high" in query_lower:
                severity = "8"
            
            raw_data = await self.client.get_alerts(severity=severity, limit=limit)
        
        # Return raw data - formatting can be done by the caller if needed
        return {
            "query": query,
            "data": raw_data
        }
    
    async def close(self):
        """Cleanup resources"""
        await self.client.close()
