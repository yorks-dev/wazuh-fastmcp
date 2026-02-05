"""
Pydantic models for FastMCP tool inputs.

These models provide automatic validation and schema generation for MCP tools.
"""

from typing import Optional, List, Any
from pydantic import BaseModel, Field
from enum import Enum


# ============================================================================
# Enums for constrained values
# ============================================================================


class AgentStatus(str, Enum):
    """Agent connection status"""

    ACTIVE = "active"
    DISCONNECTED = "disconnected"
    PENDING = "pending"
    NEVER_CONNECTED = "never_connected"


class VulnerabilitySeverity(str, Enum):
    """Vulnerability severity levels"""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


class LogLevel(str, Enum):
    """Log severity levels"""

    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    DEBUG = "debug"


class FilterOperator(str, Enum):
    """Available filter operators for advanced search"""

    EQ = "eq"
    NEQ = "neq"
    CONTAINS = "contains"
    RANGE = "range"
    GT = "gt"
    GTE = "gte"
    LT = "lt"
    LTE = "lte"
    WILDCARD = "wildcard"
    REGEX = "regex"
    EXISTS = "exists"
    NOT_EXISTS = "not_exists"
    IN = "in"
    NOT_IN = "not_in"
    PREFIX = "prefix"
    CIDR = "cidr"
    IP_RANGE = "ip_range"


class AggregationType(str, Enum):
    """Available aggregation types"""

    TERMS = "terms"
    DATE_HISTOGRAM = "date_histogram"
    STATS = "stats"
    AVG = "avg"
    SUM = "sum"
    MIN = "min"
    MAX = "max"
    COUNT = "count"
    CARDINALITY = "cardinality"
    PERCENTILES = "percentiles"
    HISTOGRAM = "histogram"


class SortOrder(str, Enum):
    """Sort order"""

    ASC = "asc"
    DESC = "desc"


# ============================================================================
# Simple input models
# ============================================================================


class AgentIdInput(BaseModel):
    """Input for tools that require an agent ID"""

    agent_id: str = Field(..., description="Agent ID to query")


class RuleIdInput(BaseModel):
    """Input for rule details lookup"""

    rule_id: str = Field(..., description="Rule ID to retrieve details for")


class AgentListInput(BaseModel):
    """Input for listing agents with optional status filter"""

    status: Optional[AgentStatus] = Field(None, description="Filter by status")


class VulnerabilityInput(BaseModel):
    """Input for agent vulnerability queries"""

    agent_id: str = Field(..., description="Agent ID to query vulnerabilities for")
    severity: Optional[VulnerabilitySeverity] = Field(
        None, description="Filter by severity"
    )
    limit: int = Field(
        50, description="Maximum vulnerabilities to return", ge=1, le=500
    )


class ProcessInput(BaseModel):
    """Input for agent process queries"""

    agent_id: str = Field(..., description="Agent ID to query processes for")
    limit: int = Field(100, description="Maximum processes to return", ge=1, le=500)


class FIMInput(BaseModel):
    """Input for File Integrity Monitoring events"""

    agent_id: str = Field(..., description="Agent ID to query FIM for")
    limit: int = Field(100, description="Maximum events to return", ge=1, le=500)


class LimitInput(BaseModel):
    """Input for tools that only need a limit parameter"""

    limit: int = Field(100, description="Maximum items to return", ge=1, le=500)


class RulesInput(BaseModel):
    """Input for rules listing"""

    level: Optional[int] = Field(None, description="Filter by rule level", ge=1, le=15)
    limit: int = Field(100, description="Maximum rules to return", ge=1, le=500)


class LogSearchInput(BaseModel):
    """Input for manager log search"""

    query: Optional[str] = Field(None, description="Search query for logs")
    level: Optional[LogLevel] = Field(None, description="Log level filter")
    limit: int = Field(100, description="Maximum log entries to return", ge=1, le=500)


class ConfigSectionInput(BaseModel):
    """Input for configuration retrieval"""

    section: Optional[str] = Field(
        None, description="Configuration section to retrieve"
    )


# ============================================================================
# Advanced Search Models
# ============================================================================


class TimeRangeInput(BaseModel):
    """Time range for queries"""

    from_: str = Field(
        ...,
        alias="from",
        description="Start time: ISO 8601 or 'now-1h', 'now-24h', 'now-7d'",
    )
    to: str = Field("now", description="End time: ISO 8601 or 'now'")
    timezone: Optional[str] = Field(
        None, description="Timezone for the query (e.g., 'America/New_York')"
    )
    timestamp_field: str = Field(
        "@timestamp", description="Field to use for time filtering"
    )


class FilterItemInput(BaseModel):
    """A single filter condition"""

    field: str = Field(..., description="Field name to filter on")
    op: FilterOperator = Field(..., description="Filter operator")
    value: Optional[Any] = Field(
        None, description="Value to filter by (not needed for exists/not_exists)"
    )


class AggregationInput(BaseModel):
    """Aggregation configuration"""

    name: str = Field(..., description="Name for this aggregation")
    type: AggregationType = Field(..., description="Aggregation type")
    field: Optional[str] = Field(None, description="Field to aggregate on")
    size: Optional[int] = Field(
        None, description="For terms: number of buckets", ge=1, le=1000
    )
    calendar_interval: Optional[str] = Field(
        None, description="For date_histogram: 1m, 1h, 1d, 1w, 1M"
    )
    fixed_interval: Optional[str] = Field(
        None, description="For date_histogram: fixed interval like '30s'"
    )
    interval: Optional[int] = Field(None, description="For histogram: numeric interval")
    percents: Optional[List[float]] = Field(
        None,
        alias="percentiles",
        description="For percentiles: list of percentiles to compute",
    )
    sub_aggregations: Optional[List["AggregationInput"]] = Field(
        None, description="Nested sub-aggregations"
    )

    model_config = {"populate_by_name": True}


AggregationInput.model_rebuild()


class SortItemInput(BaseModel):
    """Sort configuration"""

    field: str = Field("@timestamp", description="Field to sort by")
    order: SortOrder = Field(SortOrder.DESC, description="Sort order")


class AdvancedSearchInput(BaseModel):
    """
    Input model for advanced Wazuh Indexer searches.

    This supports complex queries with filters, aggregations, and time ranges.
    """

    time: TimeRangeInput = Field(..., description="Time range for the query")
    filters: Optional[List[FilterItemInput]] = Field(
        None, description="Filter conditions (AND logic)"
    )
    must_not: Optional[List[FilterItemInput]] = Field(
        None, description="Exclusion filters"
    )
    query_string: Optional[str] = Field(
        None, description="Full-text search (Lucene syntax)"
    )
    query_string_fields: Optional[List[str]] = Field(
        None, description="Fields to search in for query_string"
    )
    aggregations: Optional[List[AggregationInput]] = Field(
        None, description="Aggregation configurations"
    )
    sort: Optional[List[SortItemInput]] = Field(None, description="Sort configuration")
    size: int = Field(
        100, description="Maximum results (0 for aggregations only)", ge=0, le=500
    )
    indices: List[str] = Field(["wazuh-alerts-*"], description="Indices to search")
    include_fields: Optional[List[str]] = Field(
        None, description="Fields to include in response"
    )
    exclude_fields: Optional[List[str]] = Field(
        None, description="Fields to exclude from response"
    )
    highlight_fields: Optional[List[str]] = Field(
        None, description="Fields to highlight in results"
    )
    dry_run: bool = Field(False, description="Return DSL without executing")
    search_after: Optional[List[Any]] = Field(
        None, description="For pagination: values from previous search"
    )


# ============================================================================
# Capability / Introspection Models
# ============================================================================


class CapabilitiesInput(BaseModel):
    """Input for server capability/introspection queries."""

    include_tools: bool = Field(
        False,
        description=(
            "Include the MCP tool catalog (tool names/descriptions). "
            "Useful for orchestrators to discover available tools."
        ),
    )
    include_tool_schemas: bool = Field(
        False,
        description=(
            "When include_tools is true, also include each tool's input schema. "
            "This can be large but helps orchestrators avoid schema mistakes."
        ),
    )
    include_field_types: bool = Field(
        True,
        description=(
            "Include a best-effort mapping of allowed fields to their data types "
            "(used to validate which operators make sense for which fields)."
        ),
    )
