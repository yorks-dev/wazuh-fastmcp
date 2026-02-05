import os

# Ensure required env vars are set before importing app modules
os.environ.setdefault("OPENSEARCH_HOST", "https://example.com:9200")
os.environ.setdefault("OPENSEARCH_USER", "user")
os.environ.setdefault("OPENSEARCH_PASS", "pass")
os.environ.setdefault("WAZUH_API_HOST", "https://example.com")
os.environ.setdefault("WAZUH_API_PORT", "55000")
os.environ.setdefault("WAZUH_API_USERNAME", "user")
os.environ.setdefault("WAZUH_API_PASSWORD", "pass")
os.environ.setdefault("WAZUH_INDEXER_HOST", "https://example.com")
os.environ.setdefault("WAZUH_INDEXER_PORT", "9200")
os.environ.setdefault("WAZUH_INDEXER_USERNAME", "user")
os.environ.setdefault("WAZUH_INDEXER_PASSWORD", "pass")

from app.dsl_builder import build_dsl
from app.schemas import WazuhSearchPlan, TimeRange, AggregationConfig, AggregationType
from app.validators import enforce_time_window


def test_query_string_fields_guard():
    plan = WazuhSearchPlan(
        time=TimeRange(**{"from": "now-1h", "to": "now"}),
        query_string="failed*",
    )
    dsl = build_dsl(plan)
    qs = dsl["query"]["bool"]["must"][0]["query_string"]
    assert "fields" in qs


def test_query_string_fields_guard_without_wildcards():
    plan = WazuhSearchPlan(
        time=TimeRange(**{"from": "now-1h", "to": "now"}),
        query_string="authentication failure",
    )
    dsl = build_dsl(plan)
    qs = dsl["query"]["bool"]["must"][0]["query_string"]
    assert "fields" in qs


def test_nested_aggregations():
    agg = AggregationConfig(
        name="by_agent",
        type=AggregationType.TERMS,
        field="agent.name",
        sub_aggregations=[
            AggregationConfig(
                name="over_time",
                type=AggregationType.DATE_HISTOGRAM,
                field="@timestamp",
                calendar_interval="1h",
            )
        ],
    )
    plan = WazuhSearchPlan(
        time=TimeRange(**{"from": "now-1h", "to": "now"}),
        aggregations=[agg],
        size=0,
    )
    dsl = build_dsl(plan)
    assert "aggs" in dsl
    assert "by_agent" in dsl["aggs"]
    assert "aggs" in dsl["aggs"]["by_agent"]


def test_time_window_enforcement():
    try:
        enforce_time_window("now-60d", "now")
        assert False, "Expected time window enforcement to raise"
    except ValueError:
        assert True


def test_time_window_allows_exact_limit():
    # Exact TIME_MAX_DAYS window should be allowed (avoid off-by-epsilon).
    enforce_time_window("now-30d", "now")
