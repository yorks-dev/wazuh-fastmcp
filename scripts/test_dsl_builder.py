#!/usr/bin/env python3
"""
Standalone DSL Builder Test Script
Tests DSL building without requiring environment variables.
"""

import json
import logging
from typing import Dict, Any, List, Optional
from enum import Enum
from pydantic import BaseModel, Field

# Setup logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger("dsl-test")

# ============================================================================
# MINIMAL SCHEMA DEFINITIONS (copied for standalone test)
# ============================================================================

class OpEnum(str, Enum):
    EQ = "eq"
    NEQ = "neq"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    CONTAINS = "contains"
    WILDCARD = "wildcard"
    REGEX = "regex"
    EXISTS = "exists"
    IN = "in"

class TimeRange(BaseModel):
    from_: str = Field(..., alias="from")
    to: str = "now"
    timestamp_field: str = "@timestamp"
    model_config = {"populate_by_name": True}

class FilterItem(BaseModel):
    field: str
    op: OpEnum
    value: Any = None

class AggConfig(BaseModel):
    name: str
    type: str
    field: Optional[str] = None
    size: int = 10
    calendar_interval: Optional[str] = None

# ============================================================================
# DSL BUILDER (simplified for test)
# ============================================================================

KEYWORD_FIELDS = {"agent.name", "agent.id", "data.srcip", "data.dstip", "rule.id"}

def field_to_keyword(field: str) -> str:
    if field in KEYWORD_FIELDS:
        return f"{field}.keyword"
    return field

def filter_to_clause(f: FilterItem) -> Dict[str, Any]:
    field = field_to_keyword(f.field)
    
    if f.op == OpEnum.EQ:
        return {"term": {field: f.value}}
    if f.op == OpEnum.GTE:
        return {"range": {f.field: {"gte": f.value}}}
    if f.op == OpEnum.LTE:
        return {"range": {f.field: {"lte": f.value}}}
    if f.op == OpEnum.CONTAINS:
        return {"match": {f.field: {"query": f.value, "operator": "and"}}}
    if f.op == OpEnum.WILDCARD:
        return {"wildcard": {field: {"value": f.value}}}
    if f.op == OpEnum.EXISTS:
        return {"exists": {"field": f.field}}
    if f.op == OpEnum.IN:
        return {"terms": {field: f.value}}
    
    return {"term": {field: f.value}}

def build_dsl(time: TimeRange, filters: List[FilterItem] = None, 
              aggregations: List[AggConfig] = None, size: int = 100) -> Dict[str, Any]:
    """Build OpenSearch DSL from structured params."""
    
    filter_clauses = []
    
    # Time range
    filter_clauses.append({
        "range": {
            time.timestamp_field: {
                "gte": time.from_,
                "lte": time.to
            }
        }
    })
    
    # Filters
    for f in (filters or []):
        filter_clauses.append(filter_to_clause(f))
    
    # Build query
    query = {"bool": {"filter": filter_clauses}}
    body = {"query": query, "size": size}
    
    # Aggregations
    if aggregations:
        body["aggs"] = {}
        for agg in aggregations:
            if agg.type == "terms":
                body["aggs"][agg.name] = {"terms": {"field": field_to_keyword(agg.field), "size": agg.size}}
            elif agg.type == "date_histogram":
                body["aggs"][agg.name] = {"date_histogram": {"field": agg.field or "@timestamp", "calendar_interval": agg.calendar_interval or "1h"}}
            elif agg.type == "stats":
                body["aggs"][agg.name] = {"stats": {"field": agg.field}}
        
        if size == 0:
            body["size"] = 0
    
    # Sort
    body["sort"] = [{time.timestamp_field: {"order": "desc"}}]
    body["track_total_hits"] = True
    
    return body

# ============================================================================
# TEST CASES
# ============================================================================

def test_simple_query():
    """Test: Get critical alerts from last 24 hours"""
    print("\n" + "="*60)
    print("TEST 1: Critical alerts (rule.level >= 12)")
    print("="*60)
    
    time = TimeRange(**{"from": "now-24h", "to": "now"})
    filters = [FilterItem(field="rule.level", op=OpEnum.GTE, value=12)]
    
    dsl = build_dsl(time, filters)
    print(json.dumps(dsl, indent=2))

def test_wildcard_query():
    """Test: Alerts from IP pattern"""
    print("\n" + "="*60)
    print("TEST 2: Wildcard IP filter (192.168.*)")
    print("="*60)
    
    time = TimeRange(**{"from": "now-7d", "to": "now"})
    filters = [FilterItem(field="data.srcip", op=OpEnum.WILDCARD, value="192.168.*")]
    
    dsl = build_dsl(time, filters)
    print(json.dumps(dsl, indent=2))

def test_aggregation_query():
    """Test: Alerts count by agent"""
    print("\n" + "="*60)
    print("TEST 3: Aggregation - Alerts by Agent")
    print("="*60)
    
    time = TimeRange(**{"from": "now-7d", "to": "now"})
    aggs = [AggConfig(name="by_agent", type="terms", field="agent.name", size=20)]
    
    dsl = build_dsl(time, aggregations=aggs, size=0)
    print(json.dumps(dsl, indent=2))

def test_time_histogram():
    """Test: Alerts trend per hour"""
    print("\n" + "="*60)
    print("TEST 4: Date Histogram - Alerts per Hour")
    print("="*60)
    
    time = TimeRange(**{"from": "now-24h", "to": "now"})
    aggs = [AggConfig(name="over_time", type="date_histogram", calendar_interval="1h")]
    
    dsl = build_dsl(time, aggregations=aggs, size=0)
    print(json.dumps(dsl, indent=2))

def test_complex_query():
    """Test: Multiple filters + aggregation"""
    print("\n" + "="*60)
    print("TEST 5: Complex - Critical from 192.168.* grouped by agent")
    print("="*60)
    
    time = TimeRange(**{"from": "now-7d", "to": "now"})
    filters = [
        FilterItem(field="rule.level", op=OpEnum.GTE, value=12),
        FilterItem(field="data.srcip", op=OpEnum.WILDCARD, value="192.168.*")
    ]
    aggs = [AggConfig(name="by_agent", type="terms", field="agent.name")]
    
    dsl = build_dsl(time, filters, aggs, size=0)
    print(json.dumps(dsl, indent=2))

if __name__ == "__main__":
    print("🔧 DSL Builder Test Suite")
    print("=" * 60)
    
    test_simple_query()
    test_wildcard_query()
    test_aggregation_query()
    test_time_histogram()
    test_complex_query()
    
    print("\n✅ All tests completed!")
