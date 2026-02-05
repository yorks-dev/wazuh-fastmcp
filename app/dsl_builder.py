"""
Enhanced DSL Builder - Handles ALL query types

Converts WazuhSearchPlan to OpenSearch DSL with support for:
- All filter operators (eq, neq, contains, wildcard, regex, exists, etc.)
- Full-text query strings (Lucene syntax)
- Date histograms and time series
- Nested aggregations
- Stats, cardinality, percentiles
- Sorting, pagination, source filtering
- Highlighting
"""

from typing import Any, Dict, List

from app.logging_config import get_logger

from .config import settings
from .validators import FIELD_TYPES
from .schemas import (
    AggregationConfig,
    AggregationType,
    FilterItem,
    OpEnum,
    WazuhSearchPlan,
)

logger = get_logger("wazuh-dsl-builder")

# ============================================================================
# FIELD MAPPING HELPERS
# ============================================================================

# Fields that need .keyword suffix for exact matching
# NOTE: Wazuh index mapping shows ALL standard fields (agent.*, rule.*, data.*, etc.)
# are already mapped as keyword type - no .keyword suffix needed!
# Only keep this set for potential custom fields that might be added later
KEYWORD_FIELDS = set()


def field_to_keyword(field: str) -> str:
    """Convert field to keyword version for exact matching."""
    if field in KEYWORD_FIELDS and not field.endswith(".keyword"):
        return f"{field}.keyword"
    return field


def field_for_text(field: str) -> str:
    """Return base field for text search (remove .keyword if present)."""
    return field.replace(".keyword", "")


# ============================================================================
# FILTER TO CLAUSE CONVERTER
# ============================================================================


def filter_to_clause(f: FilterItem) -> Dict[str, Any]:
    """
    Convert a FilterItem to OpenSearch clause.

    Supports all operators:
    - eq, neq: Exact match / not equal
    - gt, gte, lt, lte: Numeric/date comparisons
    - contains: Full-text match
    - in, not_in: Value in list
    - wildcard: Pattern matching (*, ?)
    - regex: Regular expression
    - exists, not_exists: Field existence
    - prefix: Starts with
    - range: Custom range query
    """
    field_exact = field_to_keyword(f.field)
    field_text = field_for_text(f.field)
    op = f.op
    val = f.value

    # Exact match
    if op == OpEnum.EQ:
        return {"term": {field_exact: val}}

    # Not equal (wrapped in must_not)
    if op == OpEnum.NEQ:
        return {"bool": {"must_not": [{"term": {field_exact: val}}]}}

    # Numeric/date comparisons
    if op in (OpEnum.GT, OpEnum.GTE, OpEnum.LT, OpEnum.LTE):
        range_op = op.value  # "gt", "gte", "lt", "lte"
        return {"range": {f.field: {range_op: val}}}

    # Text contains (full-text match)
    if op == OpEnum.CONTAINS:
        # For keyword fields (including keyword arrays like rule.groups), "contains" is most
        # commonly used to express membership, not substring search. Use term for keyword.
        ftype = FIELD_TYPES.get(f.field)
        if ftype == "keyword":
            return {"term": {field_exact: val}}
        return {"match": {field_text: {"query": val, "operator": "and"}}}

    # Value in list
    if op == OpEnum.IN:
        return {"terms": {field_exact: val if isinstance(val, list) else [val]}}

    # Value not in list
    if op == OpEnum.NOT_IN:
        return {
            "bool": {
                "must_not": [
                    {"terms": {field_exact: val if isinstance(val, list) else [val]}}
                ]
            }
        }

    # Wildcard pattern (e.g., "192.168.*.*")
    if op == OpEnum.WILDCARD:
        return {"wildcard": {field_exact: {"value": val, "case_insensitive": True}}}

    # Regex pattern
    if op == OpEnum.REGEX:
        return {"regexp": {field_exact: {"value": val, "case_insensitive": True}}}

    # Field exists
    if op == OpEnum.EXISTS:
        return {"exists": {"field": f.field}}

    # Field does not exist (wrapped in must_not)
    if op == OpEnum.NOT_EXISTS:
        return {"bool": {"must_not": [{"exists": {"field": f.field}}]}}

    # Prefix (starts with)
    if op == OpEnum.PREFIX:
        return {"prefix": {field_exact: {"value": val, "case_insensitive": True}}}

    # Custom range query (value should be dict like {"gte": 10, "lte": 20})
    if op == OpEnum.RANGE:
        if isinstance(val, dict):
            return {"range": {f.field: val}}
        else:
            raise ValueError(f"Range operator requires dict value, got: {type(val)}")

    # -------------------------------------------------------------------------
    # IP-SPECIFIC OPERATORS (Optimized for IP fields)
    # -------------------------------------------------------------------------

    # CIDR notation (e.g., "192.168.0.0/16") - OpenSearch native IP range
    if op == OpEnum.CIDR:
        # OpenSearch 'ip_range' query using CIDR notation
        return {"term": {f.field: val}}  # Works if field is mapped as 'ip' type

    # IP Range (from/to format for IP fields)
    if op == OpEnum.IP_RANGE:
        if isinstance(val, dict) and "from" in val and "to" in val:
            return {"range": {f.field: {"gte": val["from"], "lte": val["to"]}}}
        else:
            raise ValueError(
                f"IP_RANGE operator requires dict with 'from' and 'to', got: {val}"
            )

    raise ValueError(f"Unsupported operator: {op}")


# ============================================================================
# AGGREGATION BUILDER
# ============================================================================


def build_aggregation(agg: AggregationConfig, *, time_zone: str | None = None) -> Dict[str, Any]:
    """Build OpenSearch aggregation from config."""
    result: Dict[str, Any] = {}

    if agg.type == AggregationType.TERMS:
        field = agg.field or "_id"  # Default to _id if no field specified
        result = {"terms": {"field": field_to_keyword(field), "size": agg.size or 10}}

    elif agg.type == AggregationType.DATE_HISTOGRAM:
        hist_config = {"field": agg.field or "@timestamp"}
        if agg.calendar_interval:
            hist_config["calendar_interval"] = agg.calendar_interval
        elif agg.fixed_interval:
            hist_config["fixed_interval"] = agg.fixed_interval
        else:
            hist_config["calendar_interval"] = "1h"  # Default
        if time_zone:
            hist_config["time_zone"] = time_zone
        result = {"date_histogram": hist_config}

    elif agg.type == AggregationType.HISTOGRAM:
        result = {"histogram": {"field": agg.field, "interval": agg.interval or 10}}

    elif agg.type in (
        AggregationType.AVG,
        AggregationType.SUM,
        AggregationType.MIN,
        AggregationType.MAX,
    ):
        result = {agg.type.value: {"field": agg.field}}

    elif agg.type == AggregationType.STATS:
        result = {"stats": {"field": agg.field}}

    elif agg.type == AggregationType.COUNT:
        result = {"value_count": {"field": agg.field or "_id"}}

    elif agg.type == AggregationType.CARDINALITY:
        field = agg.field or "_id"  # Default to _id if no field specified
        result = {"cardinality": {"field": field_to_keyword(field)}}

    elif agg.type == AggregationType.PERCENTILES:
        result = {"percentiles": {"field": agg.field}}
        if agg.percents:
            result["percentiles"]["percents"] = agg.percents

    # Handle nested sub-aggregations
    if agg.sub_aggregations:
        result["aggs"] = {}
        for sub_agg in agg.sub_aggregations:
            result["aggs"][sub_agg.name] = build_aggregation(sub_agg, time_zone=time_zone)

    return result


# ============================================================================
# MAIN DSL BUILDER
# ============================================================================


def build_dsl(plan: WazuhSearchPlan) -> Dict[str, Any]:
    """
    Build complete OpenSearch DSL query from WazuhSearchPlan.

    Handles:
    - Time range filtering
    - Structured filters (must/should/must_not)
    - Full-text query string
    - All aggregation types
    - Sorting
    - Pagination
    - Source filtering
    - Highlighting
    """
    # Initialize bool query components
    must_clauses: List[Dict] = []
    filter_clauses: List[Dict] = []
    must_not_clauses: List[Dict] = []

    # -------------------------------------------------------------------------
    # TIME RANGE
    # -------------------------------------------------------------------------
    timestamp_field = plan.time.timestamp_field or "@timestamp"
    time_clause = {
        "range": {timestamp_field: {"gte": plan.time.from_, "lte": plan.time.to}}
    }
    if plan.time.timezone:
        time_clause["range"][timestamp_field]["time_zone"] = plan.time.timezone
    filter_clauses.append(time_clause)

    # -------------------------------------------------------------------------
    # STRUCTURED FILTERS
    # -------------------------------------------------------------------------
    for f in plan.filters or []:
        clause = filter_to_clause(f)

        # Check if clause is wrapped in must_not (for neq, not_in, not_exists)
        if "bool" in clause and "must_not" in clause["bool"]:
            must_not_clauses.extend(clause["bool"]["must_not"])
        else:
            filter_clauses.append(clause)

    # -------------------------------------------------------------------------
    # EXCLUSION FILTERS
    # -------------------------------------------------------------------------
    for f in plan.must_not or []:
        clause = filter_to_clause(f)
        if "bool" in clause and "must_not" in clause["bool"]:
            must_not_clauses.extend(clause["bool"]["must_not"])
        else:
            must_not_clauses.append(clause)

    # -------------------------------------------------------------------------
    # QUERY STRING (Full-text search)
    # -------------------------------------------------------------------------
    if plan.query_string:
        if plan.query_string_fields and len(plan.query_string_fields) > settings.MAX_QUERY_STRING_FIELDS:
            raise ValueError(
                f"Too many query_string_fields ({len(plan.query_string_fields)}). "
                f"Max allowed: {settings.MAX_QUERY_STRING_FIELDS}"
            )

        # Safety: if query_string_fields is omitted, OpenSearch may apply the query
        # across the index default field(s) (often effectively "all fields"), which
        # can hit maxClauseCount. Prefer a safe, curated field list by default.
        if not plan.query_string_fields:
            plan.query_string_fields = settings.DEFAULT_QUERY_STRING_FIELDS

        qs_config: Dict[str, Any] = {
            "query_string": {"query": plan.query_string, "default_operator": "AND"}
        }
        if plan.query_string_fields:
            qs_config["query_string"]["fields"] = plan.query_string_fields
        must_clauses.append(qs_config)

    # -------------------------------------------------------------------------
    # BUILD BOOL QUERY
    # -------------------------------------------------------------------------
    query = {"bool": {}}

    if must_clauses:
        query["bool"]["must"] = must_clauses
    if filter_clauses:
        query["bool"]["filter"] = filter_clauses
    if must_not_clauses:
        query["bool"]["must_not"] = must_not_clauses

    # If bool is empty, use match_all
    if not query["bool"]:
        query = {"match_all": {}}

    # -------------------------------------------------------------------------
    # BUILD BODY
    # -------------------------------------------------------------------------
    body: Dict[str, Any] = {"query": query}

    # -------------------------------------------------------------------------
    # SIZE / PAGINATION
    # -------------------------------------------------------------------------
    body["size"] = min(plan.size or 100, 500)  # Cap at 500

    if plan.search_after:
        body["search_after"] = plan.search_after

    # -------------------------------------------------------------------------
    # SORTING
    # -------------------------------------------------------------------------
    if plan.sort:
        body["sort"] = [{s.field: {"order": s.order.value}} for s in plan.sort]
    else:
        # Default: sort by timestamp descending
        body["sort"] = [{timestamp_field: {"order": "desc"}}]

    # -------------------------------------------------------------------------
    # AGGREGATIONS
    # -------------------------------------------------------------------------
    if plan.aggregations:
        body["aggs"] = {}
        for agg in plan.aggregations:
            body["aggs"][agg.name] = build_aggregation(agg, time_zone=plan.time.timezone)

        # If only aggregations, set size to 0 to skip hits
        if plan.size == 0:
            body["size"] = 0

    # -------------------------------------------------------------------------
    # SOURCE FILTERING
    # -------------------------------------------------------------------------
    if plan.include_fields or plan.exclude_fields:
        body["_source"] = {}
        if plan.include_fields:
            body["_source"]["includes"] = plan.include_fields
        if plan.exclude_fields:
            body["_source"]["excludes"] = plan.exclude_fields

    # -------------------------------------------------------------------------
    # HIGHLIGHTING
    # -------------------------------------------------------------------------
    if plan.highlight_fields:
        body["highlight"] = {
            "fields": {field: {} for field in plan.highlight_fields},
            "pre_tags": ["<mark>"],
            "post_tags": ["</mark>"],
        }

    # -------------------------------------------------------------------------
    # SAFETY SETTINGS
    # -------------------------------------------------------------------------
    body["track_total_hits"] = True  # Get accurate count

    # -------------------------------------------------------------------------
    # DEBUG LOGGING (disabled by default via LOG_LEVEL=INFO)
    # -------------------------------------------------------------------------
    log_fields: dict[str, Any] = {
        "indices": plan.indices,
        "time_from": plan.time.from_,
        "time_to": plan.time.to,
        "filter_count": len(plan.filters or []),
        "aggregation_count": len(plan.aggregations or []),
        "size": body.get("size", "default"),
    }
    if settings.LOG_DSL_BODY:
        # WARNING: DSL can contain user query strings / PII; keep off in production.
        log_fields["dsl"] = body
    logger.debug("dsl_generated", **log_fields)

    return body


# ============================================================================
# CONVENIENCE FUNCTIONS
# ============================================================================


def build_count_query(plan: WazuhSearchPlan) -> Dict[str, Any]:
    """Build a count-only query (no hits returned)."""
    plan.size = 0
    plan.aggregations = None
    return build_dsl(plan)


def build_aggregation_only(plan: WazuhSearchPlan) -> Dict[str, Any]:
    """Build aggregation query with no hits."""
    plan.size = 0
    return build_dsl(plan)
