import datetime
from typing import Dict, Any

from wazuh_mcp.schemas import HealthStatus
from app.config import settings
from app.wazuh_client import WazuhClient
from app.dsl_builder import build_dsl
from app.schemas import WazuhSearchPlan, OpEnum, AggregationType, SortOrder
from app.es_client import execute_query_async
from app.validators import (
    is_index_allowed,
    validate_filters,
    validate_aggregations,
    validate_sort_fields,
    enforce_time_window,
    field_allowed,
)
from app.logging_config import get_logger


class MCPHandlers:
    """
    Responsible for executing all MCP-visible tools.
    Clean separation between tools.json and implementation logic.
    """

    def __init__(self, wazuh_url: str, username: str, password: str, timeout: int = 60):
        self.logger = get_logger("wazuh-handlers")
        self.client = WazuhClient(
            wazuh_url,
            username,
            password,
            timeout,
            verify_ssl=settings.WAZUH_VERIFY_SSL,
            ca_bundle=settings.WAZUH_CA_BUNDLE,
        )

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

            current_results = await execute_query_async("wazuh-alerts-*", current_dsl)
            previous_results = await execute_query_async("wazuh-alerts-*", previous_dsl)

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
            results = await execute_query_async("wazuh-alerts-*", dsl)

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
        indexer_ok = True
        try:
            await execute_query_async(
                "wazuh-alerts-*", {"query": {"match_all": {}}, "size": 0}
            )
        except Exception as e:
            indexer_ok = False
            self.logger.error("wazuh_indexer_health_failed", error=str(e))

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
            plan = (
                params
                if isinstance(params, WazuhSearchPlan)
                else WazuhSearchPlan.model_validate(params)
            )

            if not is_index_allowed(plan.indices):
                return {"error": "index not allowed"}

            enforce_time_window(plan.time.from_, plan.time.to)

            if plan.filters:
                validate_filters(plan.filters)
            if plan.must_not:
                validate_filters(plan.must_not)

            if plan.query_string_fields:
                for field in plan.query_string_fields:
                    if not field_allowed(field):
                        return {"error": f"field {field} not allowed"}

            if plan.include_fields:
                for field in plan.include_fields:
                    if not field_allowed(field):
                        return {"error": f"field {field} not allowed"}
            if plan.exclude_fields:
                for field in plan.exclude_fields:
                    if not field_allowed(field):
                        return {"error": f"field {field} not allowed"}

            if plan.highlight_fields:
                for field in plan.highlight_fields:
                    if not field_allowed(field):
                        return {"error": f"field {field} not allowed"}

            # Prevent allowlist bypass via aggregations/sort/timestamp_field.
            if plan.time and plan.time.timestamp_field and not field_allowed(plan.time.timestamp_field):
                return {"error": f"field {plan.time.timestamp_field} not allowed"}
            if plan.sort:
                validate_sort_fields(plan.sort)
            if plan.aggregations:
                validate_aggregations(plan.aggregations)

            if plan.size and plan.size > settings.MAX_LIMIT:
                plan.size = settings.MAX_LIMIT

            dsl = build_dsl(plan)

            if plan.dry_run:
                return {"dry_run": True, "dsl": dsl, "indices": plan.indices}

            indices = ",".join(plan.indices)
            results = await execute_query_async(indices, dsl)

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
            msg = str(e)
            hint: str | None = None
            if "not allowed" in msg:
                hint = (
                    "Call wazuh_get_capabilities to discover allowed indices/fields "
                    "and supported operators/aggregations."
                )
            elif "too_many_nested_clauses" in msg or "maxClauseCount" in msg:
                hint = (
                    "Your query_string expanded to too many clauses. "
                    "Prefer structured filters, or set query_string_fields "
                    "to a small, curated list (see wazuh_get_capabilities)."
                )
            if hint:
                return {"error": f"Advanced search failed: {msg}", "hint": hint}
            return {"error": f"Advanced search failed: {msg}"}

    # -------------------------------------------------------------
    # 🔥 CAPABILITIES / INTROSPECTION
    # -------------------------------------------------------------
    async def wazuh_get_capabilities(self, params: Dict[str, Any] | None = None):
        """
        Return server-side constraints and discovery info so orchestrators can
        construct valid tool calls without trial-and-error.
        """
        from app.validators import FIELD_TYPES
        from wazuh_mcp.tool_registry import TOOLS, get_mcp_tool_list

        params = params or {}
        include_tools = bool(params.get("include_tools", False))
        include_tool_schemas = bool(params.get("include_tool_schemas", False))
        include_field_types = params.get("include_field_types", True)

        allowed_fields = list(settings.FIELD_ALLOWLIST)
        allowed_indices = list(settings.INDEX_ALLOWLIST)

        field_groups: Dict[str, list[str]] = {
            "rule": sorted([f for f in allowed_fields if f.startswith("rule.")]),
            "agent": sorted([f for f in allowed_fields if f.startswith("agent.")]),
            "data": sorted([f for f in allowed_fields if f.startswith("data.")]),
            "decoder": sorted([f for f in allowed_fields if f.startswith("decoder.")]),
            "vulnerability": sorted(
                [f for f in allowed_fields if f.startswith("vulnerability.")]
            ),
            "other": sorted(
                [
                    f
                    for f in allowed_fields
                    if not (
                        f.startswith("rule.")
                        or f.startswith("agent.")
                        or f.startswith("data.")
                        or f.startswith("decoder.")
                        or f.startswith("vulnerability.")
                    )
                ]
            ),
        }

        out: Dict[str, Any] = {
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "limits": {
                "time_max_days": settings.TIME_MAX_DAYS,
                "max_limit": settings.MAX_LIMIT,
                "max_query_string_fields": settings.MAX_QUERY_STRING_FIELDS,
            },
            "allowlists": {
                "indices": allowed_indices,
                "fields": allowed_fields,
            },
            "advanced_search": {
                "filter_operators": [op.value for op in OpEnum],
                "aggregation_types": [a.value for a in AggregationType],
                "sort_orders": [s.value for s in SortOrder],
                "default_timezone": settings.DEFAULT_TZ,
                "default_timestamp_field": "@timestamp",
                "default_query_string_fields": list(settings.DEFAULT_QUERY_STRING_FIELDS),
                "relative_time_examples": ["now", "now-1h", "now-24h", "now-7d", "now-30d"],
                "notes": [
                    "If a field/index is rejected as 'not allowed', it must be added to the allowlist in app/config.py.",
                    "If query_string_fields is omitted, the server applies a safe default field list to reduce maxClauseCount errors.",
                    "For rule.groups, prefer filters with op 'eq' or 'in' (membership). op 'contains' is accepted but treated as exact membership for keyword fields.",
                ],
            },
            "field_groups": field_groups,
        }

        if include_field_types:
            out["field_types"] = {k: v for k, v in FIELD_TYPES.items() if k in allowed_fields}

        if include_tools:
            if include_tool_schemas:
                out["tools"] = get_mcp_tool_list()
            else:
                out["tools"] = [{"name": t.name, "description": t.description} for t in TOOLS]

        return out

    # -------------------------------------------------------------
    # Re-Authentication
    # -------------------------------------------------------------
    async def wazuh_reconnect(self, params: Dict[str, Any]):
        """
        Force re-authentication to Wazuh server.
        Useful when token expires or authentication fails.
        """
        # Clear existing token
        self.client.token = None

        # Attempt re-authentication
        try:
            success = await self.client.authenticate()

            if success:
                self.logger.info("wazuh_reauth_success")
                return {
                    "status": "success",
                    "message": "Successfully re-authenticated to Wazuh server",
                }
            else:
                self.logger.error("wazuh_reauth_failed")
                return {
                    "status": "error",
                    "message": "Re-authentication failed. Check your credentials in .env file.",
                }
        except Exception as e:
            self.logger.error("wazuh_reauth_error", error=str(e))
            return {
                "status": "error",
                "message": f"Re-authentication failed: {str(e)}",
            }

    async def close(self):
        """Cleanup resources"""
        await self.client.close()
