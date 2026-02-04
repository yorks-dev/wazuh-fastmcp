import datetime
from typing import Optional, Dict, Any

from wazuh_mcp.schemas import (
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
        """
        Get 7-day security alert summary with week-over-week comparison.
        This replaces the broken alert tool with a comprehensive Indexer-based summary.
        """
        from app.schemas import (
            WazuhSearchPlan,
            TimeRange,
            AggregationConfig,
            AggregationType,
        )
        from app.dsl_builder import build_dsl
        from app.es_client import execute_query

        try:
            # Query last 7 days
            current_week_plan = WazuhSearchPlan(
                indices=["wazuh-alerts-*"],
                time=TimeRange(**{"from": "now-7d", "to": "now"}),
                aggregations=[
                    AggregationConfig(
                        name="by_severity",
                        type=AggregationType.TERMS,
                        field="rule.level",
                        size=20,
                    ),
                    AggregationConfig(
                        name="by_rule",
                        type=AggregationType.TERMS,
                        field="rule.id",
                        size=10,
                    ),
                    AggregationConfig(
                        name="by_agent",
                        type=AggregationType.TERMS,
                        field="agent.name",
                        size=10,
                    ),
                    AggregationConfig(
                        name="daily_trend",
                        type=AggregationType.DATE_HISTOGRAM,
                        calendar_interval="1d",
                    ),
                ],
                size=0,  # Only want aggregations
            )

            # Query previous 7 days for comparison
            previous_week_plan = WazuhSearchPlan(
                indices=["wazuh-alerts-*"],
                time=TimeRange(**{"from": "now-14d", "to": "now-7d"}),
                size=0,
            )

            current_dsl = build_dsl(current_week_plan)
            previous_dsl = build_dsl(previous_week_plan)

            current_results = execute_query("wazuh-alerts-*", current_dsl)
            previous_results = execute_query("wazuh-alerts-*", previous_dsl)

            # Extract metrics
            current_total = (
                current_results.get("hits", {}).get("total", {}).get("value", 0)
            )
            previous_total = (
                previous_results.get("hits", {}).get("total", {}).get("value", 0)
            )

            # Calculate trend
            if previous_total > 0:
                change_pct = ((current_total - previous_total) / previous_total) * 100
                trend = (
                    f"↑{change_pct:.0f}%"
                    if change_pct > 0
                    else f"↓{abs(change_pct):.0f}%"
                )
            else:
                trend = "N/A"

            # Get aggregations
            aggs = current_results.get("aggregations", {})

            # Format severity breakdown
            severity_buckets = aggs.get("by_severity", {}).get("buckets", [])
            critical = sum(b["doc_count"] for b in severity_buckets if b["key"] >= 12)
            high = sum(b["doc_count"] for b in severity_buckets if 8 <= b["key"] < 12)
            medium = sum(b["doc_count"] for b in severity_buckets if 5 <= b["key"] < 8)
            low = sum(b["doc_count"] for b in severity_buckets if b["key"] < 5)

            # Format top rules
            top_rules = aggs.get("by_rule", {}).get("buckets", [])[:5]

            # Format top agents
            top_agents = aggs.get("by_agent", {}).get("buckets", [])[:5]

            # Build summary
            summary = {
                "period": "Last 7 days",
                "total_alerts": current_total,
                "trend": trend,
                "comparison": {
                    "current_week": current_total,
                    "previous_week": previous_total,
                    "change": current_total - previous_total,
                },
                "by_severity": {
                    "critical": critical,
                    "high": high,
                    "medium": medium,
                    "low": low,
                },
                "top_rules": [
                    {"rule_id": str(r["key"]), "count": r["doc_count"]}
                    for r in top_rules
                ],
                "top_agents": [
                    {"agent": r["key"], "count": r["doc_count"]} for r in top_agents
                ],
            }

            return summary

        except Exception as e:
            return {"error": f"Failed to generate alert summary: {str(e)}"}

    async def wazuh_get_quick_summary(self, params: Dict[str, Any]):
        """
        Get a quick 24-hour alert status check (fast, simple counts only).
        Returns just total and severity breakdown for the last 24 hours.
        """
        from app.schemas import (
            WazuhSearchPlan,
            TimeRange,
            AggregationConfig,
            AggregationType,
        )
        from app.dsl_builder import build_dsl
        from app.es_client import execute_query

        try:
            # Query last 24 hours only
            plan = WazuhSearchPlan(
                indices=["wazuh-alerts-*"],
                time=TimeRange(**{"from": "now-24h", "to": "now"}),
                aggregations=[
                    AggregationConfig(
                        name="by_severity",
                        type=AggregationType.TERMS,
                        field="rule.level",
                        size=20,
                    ),
                ],
                size=0,  # Only want aggregations
            )

            dsl = build_dsl(plan)
            results = execute_query("wazuh-alerts-*", dsl)

            # Extract metrics
            total = results.get("hits", {}).get("total", {}).get("value", 0)

            # Get aggregations
            aggs = results.get("aggregations", {})

            # Format severity breakdown
            severity_buckets = aggs.get("by_severity", {}).get("buckets", [])
            critical = sum(b["doc_count"] for b in severity_buckets if b["key"] >= 12)
            high = sum(b["doc_count"] for b in severity_buckets if 8 <= b["key"] < 12)
            medium = sum(b["doc_count"] for b in severity_buckets if 5 <= b["key"] < 8)
            low = sum(b["doc_count"] for b in severity_buckets if b["key"] < 5)

            # Build quick summary
            summary = {
                "period": "Last 24 hours",
                "total_alerts": total,
                "by_severity": {
                    "critical": critical,
                    "high": high,
                    "medium": medium,
                    "low": low,
                },
            }

            return summary

        except Exception as e:
            return {"error": f"Failed to generate quick summary: {str(e)}"}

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
            from app.schemas import (
                WazuhSearchPlan,
                TimeRange,
                FilterItem,
                AggregationConfig,
                SortItem,
            )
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
                "timestamp_field": time_data.get("timestamp_field", "@timestamp"),
            }
            time_range = TimeRange(**time_dict)

            # Parse filters
            filters = []
            for f in params.get("filters", []):
                filters.append(
                    FilterItem(field=f["field"], op=f["op"], value=f.get("value"))
                )

            # Parse must_not filters
            must_not = []
            for f in params.get("must_not", []):
                must_not.append(
                    FilterItem(
                        field=f["field"], op=f.get("op", "eq"), value=f.get("value")
                    )
                )

            # Parse aggregations
            aggregations = []
            for a in params.get("aggregations", []):
                aggregations.append(
                    AggregationConfig(
                        name=a["name"],
                        type=a["type"],
                        field=a.get("field"),
                        size=a.get("size"),
                        calendar_interval=a.get("calendar_interval"),
                        fixed_interval=a.get("fixed_interval"),
                        interval=a.get("interval"),
                    )
                )

            # Parse sort
            sort = None
            if params.get("sort"):
                sort = [
                    SortItem(
                        field=s.get("field", "@timestamp"), order=s.get("order", "desc")
                    )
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
                search_after=params.get("search_after"),
            )

            # Build DSL
            dsl = build_dsl(plan)

            # Dry run - return DSL without executing
            if plan.dry_run:
                return {"dry_run": True, "dsl": dsl, "indices": plan.indices}

            # Execute query
            indices = (
                plan.indices
                if isinstance(plan.indices, str)
                else ",".join(plan.indices)
            )
            results = execute_query(indices, dsl)

            # Format response
            response = {
                "total_hits": results.get("hits", {}).get("total", {}).get("value", 0),
                "returned": len(results.get("hits", {}).get("hits", [])),
                "hits": results.get("hits", {}).get("hits", []),
            }

            # Include aggregations if present
            if results.get("aggregations"):
                response["aggregations"] = results["aggregations"]

            return response

        except Exception as e:
            return {"error": f"Advanced search failed: {str(e)}"}

    # -------------------------------------------------------------
    # 🔄 RE-AUTHENTICATION
    # -------------------------------------------------------------
    async def wazuh_reconnect(self, params: Dict[str, Any]):
        """
        Force re-authentication to Wazuh server.
        Useful when token expires or authentication fails.
        """
        import sys

        # Clear existing token
        self.client.token = None

        # Attempt re-authentication
        try:
            success = await self.client.authenticate()

            if success:
                print("✅ Re-authentication successful", file=sys.stderr)
                return {
                    "status": "success",
                    "message": "✅ Successfully re-authenticated to Wazuh server",
                }
            else:
                print("❌ Re-authentication failed", file=sys.stderr)
                return {
                    "status": "error",
                    "message": "❌ Re-authentication failed. Check your credentials in .env file.",
                }
        except Exception as e:
            print(f"❌ Re-authentication error: {e}", file=sys.stderr)
            return {
                "status": "error",
                "message": f"❌ Re-authentication failed: {str(e)}",
            }

    async def close(self):
        """Cleanup resources"""
        await self.client.close()
