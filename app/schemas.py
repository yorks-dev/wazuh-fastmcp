# Pydantic Plan Schema - Enhanced for full DSL support
from pydantic import BaseModel, Field, field_validator
from typing import List, Optional, Any, Union
from enum import Enum

# ============================================================================
# OPERATORS - All supported filter operators
# ============================================================================


class OpEnum(str, Enum):
    EQ = "eq"  # Exact match
    NEQ = "neq"  # Not equal
    GT = "gt"  # Greater than
    GTE = "gte"  # Greater than or equal
    LT = "lt"  # Less than
    LTE = "lte"  # Less than or equal
    CONTAINS = "contains"  # Text contains (match query)
    IN = "in"  # Value in list
    NOT_IN = "not_in"  # Value not in list
    WILDCARD = "wildcard"  # Wildcard pattern (e.g., "192.168.*.*")
    REGEX = "regex"  # Regex pattern
    EXISTS = "exists"  # Field exists
    NOT_EXISTS = "not_exists"  # Field does not exist
    PREFIX = "prefix"  # Starts with
    RANGE = "range"  # Range query (use with value: {"gte": X, "lte": Y})
    # IP-specific operators (optimized for IP fields)
    CIDR = "cidr"  # CIDR notation (e.g., "192.168.0.0/16") - fast for IP fields
    IP_RANGE = (
        "ip_range"  # IP range (value: {"from": "192.168.0.0", "to": "192.168.255.255"})
    )


# ============================================================================
# TIME RANGE
# ============================================================================


class TimeRange(BaseModel):
    from_: str = Field(
        ..., alias="from", description="Start time (ISO 8601 or relative like 'now-1h')"
    )
    to: str = Field(default="now", description="End time (ISO 8601 or relative)")
    timezone: Optional[str] = Field(
        default=None, description="Timezone (e.g., 'UTC', 'America/New_York')"
    )
    timestamp_field: str = Field(
        default="@timestamp", description="Name of timestamp field in index"
    )

    model_config = {"populate_by_name": True}


# ============================================================================
# FILTER ITEM
# ============================================================================


class FilterItem(BaseModel):
    field: str = Field(
        ..., description="Field name to filter on (e.g., 'agent.name', 'rule.level')"
    )
    op: OpEnum = Field(..., description="Filter operator")
    value: Any = Field(
        default=None, description="Filter value (not required for exists/not_exists)"
    )

    @field_validator("value", mode="before")
    @classmethod
    def validate_value(cls, v, info):
        # exists/not_exists don't need value
        if info.data.get("op") in ["exists", "not_exists"]:
            return True  # Placeholder value
        return v


# ============================================================================
# SORT CONFIGURATION
# ============================================================================


class SortOrder(str, Enum):
    ASC = "asc"
    DESC = "desc"


class SortItem(BaseModel):
    field: str = Field(default="@timestamp", description="Field to sort by")
    order: SortOrder = Field(default=SortOrder.DESC, description="Sort order")


# ============================================================================
# AGGREGATION CONFIGURATIONS
# ============================================================================


class AggregationType(str, Enum):
    TERMS = "terms"  # Group by field (top N values)
    DATE_HISTOGRAM = "date_histogram"  # Time series bucket
    HISTOGRAM = "histogram"  # Numeric bucket
    AVG = "avg"  # Average
    SUM = "sum"  # Sum
    MIN = "min"  # Minimum
    MAX = "max"  # Maximum
    COUNT = "count"  # Count documents
    STATS = "stats"  # Full stats (avg, min, max, sum)
    CARDINALITY = "cardinality"  # Unique count
    PERCENTILES = "percentiles"  # Percentile distribution


class AggregationConfig(BaseModel):
    name: str = Field(
        default="result", description="Name for this aggregation in results"
    )
    type: AggregationType = Field(..., description="Type of aggregation")
    field: Optional[str] = Field(default=None, description="Field to aggregate on")

    # Terms aggregation options
    size: Optional[int] = Field(
        default=10, le=1000, description="Number of buckets for terms agg"
    )

    # Date histogram options
    calendar_interval: Optional[str] = Field(
        default=None, description="Interval: 1m, 1h, 1d, 1w, 1M"
    )
    fixed_interval: Optional[str] = Field(
        default=None, description="Fixed interval: 30s, 5m, 1h"
    )

    # Histogram options
    interval: Optional[float] = Field(
        default=None, description="Numeric interval for histogram"
    )

    # Percentiles options
    percents: Optional[List[float]] = Field(
        default=None,
        description="Percentiles to compute (e.g., [25, 50, 75, 95, 99])",
    )

    # Sub-aggregations (nested)
    sub_aggregations: Optional[List["AggregationConfig"]] = Field(
        default=None, description="Nested aggregations"
    )


# Allow recursive definition
AggregationConfig.model_rebuild()

# ============================================================================
# MAIN SEARCH PLAN
# ============================================================================


class WazuhSearchPlan(BaseModel):
    """
    Complete search plan that can handle ANY query.

    Claude provides this structured plan → DSL builder creates OpenSearch DSL.
    """

    # Index selection
    indices: Union[str, List[str]] = Field(
        default="wazuh-alerts-*", description="Index pattern(s) to search"
    )

    # Time range (required for most queries)
    time: TimeRange = Field(..., description="Time range for the search")

    # Structured filters (AND logic)
    filters: Optional[List[FilterItem]] = Field(
        default=[], description="Filter conditions (all must match)"
    )

    # Exclusion filters (must NOT match)
    must_not: Optional[List[FilterItem]] = Field(
        default=[], description="Exclusion filters"
    )

    # Full-text query string (Lucene syntax)
    query_string: Optional[str] = Field(
        default=None,
        description="Full-text search query (Lucene syntax, e.g., 'failed AND login')",
    )

    # Fields to search with query_string
    query_string_fields: Optional[List[str]] = Field(
        default=None, description="Fields to search for query_string (default: all)"
    )

    # Aggregations
    aggregations: Optional[List[AggregationConfig]] = Field(
        default=None, description="Aggregation configurations"
    )

    # Sorting
    sort: Optional[List[SortItem]] = Field(
        default=None, description="Sort configuration (default: by timestamp desc)"
    )

    # Result size
    size: Optional[int] = Field(
        default=100,
        le=500,
        description="Max documents to return (0 for aggregations only)",
    )

    # Source filtering
    include_fields: Optional[List[str]] = Field(
        default=None, description="Only include these fields in results"
    )
    exclude_fields: Optional[List[str]] = Field(
        default=None, description="Exclude these fields from results"
    )

    # Highlighting
    highlight_fields: Optional[List[str]] = Field(
        default=None, description="Fields to highlight matching text in"
    )

    # Debug mode
    dry_run: Optional[bool] = Field(
        default=False, description="If true, return DSL without executing"
    )

    # Pagination
    search_after: Optional[List[Any]] = Field(
        default=None, description="Cursor for pagination (from previous result)"
    )

    model_config = {"populate_by_name": True}

    @field_validator("indices", mode="before")
    @classmethod
    def ensure_list(cls, v):
        if isinstance(v, str):
            return [v]
        return v
