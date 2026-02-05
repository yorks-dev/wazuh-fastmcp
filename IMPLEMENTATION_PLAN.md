# Wazuh MCP Production Hardening + Audit Trail Implementation Plan

> **Target**: Transform the wazuh_fastmcp server into a production-ready, auditable MCP server with accurate tool schemas, full advanced search support, and operator-grade forensic capabilities.

---

## Executive Summary

This plan addresses 8 key areas in priority order:

| Priority | Phase | Description | Est. Effort |
|----------|-------|-------------|-------------|
| P0 | Security Hardening | Remove token leaks, fix TLS config | 2-3 hours |
| P1 | Tool Registry Refactor | Single source of truth for tools | 4-6 hours |
| P2 | Advanced Search Enhancement | Full DSL support with guardrails | 4-6 hours |
| P3 | Audit Trail Implementation | SQLite-based forensic logging | 6-8 hours |
| P4 | Tool Validation & Error Handling | 404 handling, structured errors | 3-4 hours |
| P5 | Async Improvements | Non-blocking Indexer calls | 2-3 hours |
| P6 | Documentation & Cleanup | Update docs, remove obsolete files | 2-3 hours |
| P7 | Testing & CI | pytest, ruff, pyright, GitHub Actions | 4-6 hours |

---

## Priority 0: Security Hardening (CRITICAL - DO FIRST)

### P0.1: Remove Token/Secret Leakage

**Files to modify:**
- [wazuh_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/wazuh_client.py)
- [mcp_stdio_server.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/mcp_stdio_server.py)

**Changes:**

1. **Remove token printing** in `wazuh_client.py`:
```diff
# Line 32-35 - DELETE these lines
-print(
-    f"[+] Authentication successful. Token: {self.token[:20] if self.token else 'None'}...",
-    file=sys.stderr,
-)
+# Token obtained successfully - do not log token value
```

2. **Replace all `print()` statements** with structured logging:
```python
# Add to app/logging_config.py (NEW FILE)
import structlog
import logging
import sys

def configure_logging():
    """Configure structured logging for production."""
    structlog.configure(
        processors=[
            structlog.stdlib.filter_by_level,
            structlog.stdlib.add_logger_name,
            structlog.stdlib.add_log_level,
            structlog.processors.TimeStamper(fmt="iso"),
            structlog.processors.JSONRenderer()
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
        context_class=dict,
        logger_factory=structlog.stdlib.LoggerFactory(),
        cache_logger_on_first_use=True,
    )
    
    # Set log level from env
    logging.basicConfig(
        format="%(message)s",
        stream=sys.stderr,
        level=logging.INFO,
    )

logger = structlog.get_logger()
```

3. **Update all files** to use `logger.info()`, `logger.error()` instead of `print()`:
   - `wazuh_client.py`: ~20 print statements
   - `mcp_stdio_server.py`: ~5 print statements
   - `handlers.py`: any print statements

4. **In `mcp_stdio_server.py`**, stop logging raw tool arguments:
```diff
# In call_tool() function
-print(f"[DEBUG] Tool '{name}' called with args: {arguments}", file=sys.stderr)
+logger.info("tool_called", tool_name=name, has_args=bool(arguments))
```

### P0.2: Fix TLS Configuration

**Files to modify:**
- [config.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/config.py)
- [es_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/es_client.py)
- [wazuh_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/wazuh_client.py)

**Changes:**

1. **Add CA bundle support** to `config.py`:
```python
# Add to Settings class
WAZUH_CA_BUNDLE: Optional[str] = None  # Path to CA certificate bundle
```

2. **Honor `WAZUH_VERIFY_SSL`** in `es_client.py`:
```diff
def get_client():
+    verify_certs = settings.WAZUH_VERIFY_SSL
+    ca_certs = settings.WAZUH_CA_BUNDLE if settings.WAZUH_CA_BUNDLE else None
+    
+    # Only disable warnings if explicitly disabling verification
+    if not verify_certs:
+        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
+    
    client = OpenSearch(
        hosts=[settings.OPENSEARCH_HOST],
        http_auth=auth,
        use_ssl=True,
-        verify_certs=False,
+        verify_certs=verify_certs,
+        ca_certs=ca_certs,
        ssl_show_warn=False,
        timeout=30,
    )
```

3. **Honor `WAZUH_VERIFY_SSL`** in `wazuh_client.py`:
```diff
def __init__(self, wazuh_url, username, password, timeout=30, verify_ssl=False, ca_bundle=None):
    # ...
+    ssl_context = None
+    if ca_bundle:
+        ssl_context = ssl.create_default_context(cafile=ca_bundle)
+    
    self.client = httpx.AsyncClient(
-        verify=False,
+        verify=ssl_context if ca_bundle else verify_ssl,
        timeout=timeout,
        limits=limits,
    )
```

---

## Priority 1: Tool Registry Refactor

### P1.1: Create Centralized Tool Registry

**NEW FILE: [tool_registry.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/wazuh_mcp/tool_registry.py)**

```python
"""
Centralized Tool Registry - Single Source of Truth

Each tool is defined with:
- name: Tool identifier
- description: What it does
- input_model: Pydantic model for validation (or None)
- executor: Method name on MCPHandlers to call
"""

from typing import Callable, Optional, Type, Dict, Any, List
from pydantic import BaseModel
from dataclasses import dataclass, field

from app.schemas import WazuhSearchPlan


@dataclass
class ToolDefinition:
    name: str
    description: str
    input_model: Optional[Type[BaseModel]] = None
    executor: str = ""  # Method name on MCPHandlers
    
    def get_json_schema(self) -> Dict[str, Any]:
        """Generate MCP-compatible JSON schema from Pydantic model."""
        if self.input_model is None:
            return {"type": "object", "properties": {}}
        
        schema = self.input_model.model_json_schema()
        # Convert to MCP format
        return {
            "type": "object",
            "properties": schema.get("properties", {}),
            "required": schema.get("required", []),
        }


# =============================================================================
# TOOL DEFINITIONS - All 30 tools
# =============================================================================

TOOLS: List[ToolDefinition] = [
    # -------------------------------------------------------------------------
    # ALERT TOOLS
    # -------------------------------------------------------------------------
    ToolDefinition(
        name="wazuh_get_alerts",
        description="Get comprehensive 7-day security alert summary with week-over-week comparison.",
        executor="wazuh_get_alerts",
    ),
    ToolDefinition(
        name="wazuh_get_alert_summary",
        description="Alias for wazuh_get_alerts. Get 7-day security alert summary.",
        executor="wazuh_get_alerts",
    ),
    ToolDefinition(
        name="wazuh_get_quick_summary",
        description="Quick 24-hour alert status check with severity breakdown.",
        executor="wazuh_get_quick_summary",
    ),
    ToolDefinition(
        name="wazuh_advanced_search",
        description="""Execute advanced Wazuh Indexer searches with full DSL control.

WHEN TO USE: When direct tools are insufficient - need aggregations, complex time ranges, wildcard/regex patterns, or multi-field filtering.

AVAILABLE INDICES: wazuh-alerts-*, wazuh-archives-*, wazuh-states-vulnerabilities-*

KEY FIELDS: @timestamp, rule.level (1-15), rule.id, rule.description, agent.id, agent.name, data.srcip, data.dstip, data.srcuser, location

OPERATORS: eq, neq, contains, gt/gte/lt/lte, wildcard, regex, exists/not_exists, in/not_in, prefix, cidr, ip_range

AGGREGATION TYPES: terms, date_histogram, histogram, avg, sum, min, max, count, stats, cardinality, percentiles

SUPPORTS: Nested sub-aggregations, source filtering (include_fields, exclude_fields), highlighting, search_after pagination, dry_run mode.""",
        input_model=WazuhSearchPlan,
        executor="wazuh_advanced_search",
    ),
    
    # -------------------------------------------------------------------------
    # AGENT TOOLS
    # -------------------------------------------------------------------------
    # ... (continue for all 30 tools, each with proper input_model reference)
]


def get_tool_registry() -> Dict[str, ToolDefinition]:
    """Return tool registry indexed by name."""
    return {tool.name: tool for tool in TOOLS}


def get_mcp_tool_list() -> List[Dict[str, Any]]:
    """Generate MCP-compatible tool list for list_tools()."""
    return [
        {
            "name": tool.name,
            "description": tool.description,
            "inputSchema": tool.get_json_schema(),
        }
        for tool in TOOLS
    ]
```

### P1.2: Update mcp_stdio_server.py to Use Registry

**Modify [mcp_stdio_server.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/mcp_stdio_server.py):**

```diff
+from wazuh_mcp.tool_registry import get_tool_registry, get_mcp_tool_list

@server.list_tools()
async def list_tools() -> list[types.Tool]:
-    from wazuh_mcp.tool_definitions import TOOL_DEFINITIONS
-    return [
-        types.Tool(
-            name=tool["name"],
-            description=tool["description"],
-            inputSchema=tool["inputSchema"],
-        )
-        for tool in TOOL_DEFINITIONS
-    ]
+    return [
+        types.Tool(
+            name=t["name"],
+            description=t["description"],
+            inputSchema=t["inputSchema"],
+        )
+        for t in get_mcp_tool_list()
+    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
+    registry = get_tool_registry()
+    
+    if name not in registry:
+        raise ValueError(f"Unknown tool: {name}")
+    
+    tool = registry[name]
+    
+    # Validate input with Pydantic model if defined
+    validated_args = arguments or {}
+    if tool.input_model:
+        try:
+            validated = tool.input_model.model_validate(validated_args)
+            validated_args = validated.model_dump(by_alias=True, exclude_none=True)
+        except Exception as e:
+            return [types.TextContent(type="text", text=json.dumps({
+                "error": "validation_error",
+                "message": str(e),
+                "tool": name,
+            }))]
+    
+    # Execute tool
+    result = await execute_tool(name, validated_args)
    # ... rest of function
```

### P1.3: Deprecate Redundant Files

- Mark `tool_definitions.py` as deprecated with comment at top
- Mark `server.py` as dev-only with banner warning
- Delete `tools.json` and `mcp_server_metadata.json` if they exist

---

## Priority 2: Advanced Search Full Feature Support

### P2.1: Add Default Query String Fields Guard

**Modify [config.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/config.py):**

```python
# Add to Settings class
DEFAULT_QUERY_STRING_FIELDS: List[str] = [
    "full_log",
    "rule.description",
    "agent.name",
    "data.srcip",
    "data.dstip",
    "data.srcuser",
    "data.dstuser",
    "location",
]

# Maximum clause count guard - prevent OpenSearch explosion
MAX_QUERY_STRING_FIELDS: int = 20
```

### P2.2: Enhance DSL Builder with Guards

**Modify [dsl_builder.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/dsl_builder.py):**

```python
from app.config import settings

def build_query_string(query_string: str, fields: Optional[List[str]] = None) -> dict:
    """
    Build query_string with maxClauseCount protection.
    
    If no fields specified and query contains wildcards, auto-apply safe defaults.
    """
    # Detect wildcard risk
    has_wildcards = "*" in query_string or "?" in query_string
    
    if fields is None and has_wildcards:
        # Apply safe defaults to prevent maxClauseCount explosion
        fields = settings.DEFAULT_QUERY_STRING_FIELDS
    
    if fields and len(fields) > settings.MAX_QUERY_STRING_FIELDS:
        raise ValueError(
            f"Too many query_string_fields ({len(fields)}). "
            f"Max allowed: {settings.MAX_QUERY_STRING_FIELDS}"
        )
    
    qs = {
        "query_string": {
            "query": query_string,
        }
    }
    
    if fields:
        qs["query_string"]["fields"] = fields
    
    return qs
```

### P2.3: Add Nested Aggregation Support

**Verify/add to `build_aggregation()` in [dsl_builder.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/dsl_builder.py):**

```python
def build_aggregation(agg_config: AggregationConfig) -> dict:
    """Build aggregation with nested sub-aggregation support."""
    agg_name = agg_config.name
    agg_body = {}
    
    # Build main aggregation based on type
    if agg_config.type == AggregationType.TERMS:
        agg_body["terms"] = {
            "field": agg_config.field,
            "size": agg_config.size or 10,
        }
    elif agg_config.type == AggregationType.DATE_HISTOGRAM:
        dh = {"field": agg_config.field}
        if agg_config.calendar_interval:
            dh["calendar_interval"] = agg_config.calendar_interval
        elif agg_config.fixed_interval:
            dh["fixed_interval"] = agg_config.fixed_interval
        agg_body["date_histogram"] = dh
    elif agg_config.type == AggregationType.PERCENTILES:
        agg_body["percentiles"] = {
            "field": agg_config.field,
        }
        if agg_config.percents:
            agg_body["percentiles"]["percents"] = agg_config.percents
    # ... other types
    
    # Handle nested sub-aggregations recursively
    if agg_config.sub_aggregations:
        agg_body["aggs"] = {}
        for sub_agg in agg_config.sub_aggregations:
            sub_name, sub_body = build_aggregation(sub_agg)
            agg_body["aggs"][sub_name] = sub_body
    
    return agg_name, agg_body
```

### P2.4: Add Percentiles Config to Schema

**Modify [schemas.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/schemas.py):**

```diff
class AggregationConfig(BaseModel):
    # ... existing fields ...
    
+    # Percentiles options
+    percents: Optional[List[float]] = Field(
+        default=None,
+        description="Percentiles to compute (e.g., [25, 50, 75, 95, 99])"
+    )
```

### P2.5: Enforce Time Window for Relative Times

**Add to [validators.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/validators.py):**

```python
import re
from datetime import datetime, timedelta
from app.config import settings

RELATIVE_TIME_PATTERN = re.compile(r"^now(-(\d+)([mhdwM]))?$")

def parse_relative_time(time_str: str) -> datetime:
    """Parse relative time string like 'now-7d' to datetime."""
    match = RELATIVE_TIME_PATTERN.match(time_str)
    if not match:
        raise ValueError(f"Invalid relative time format: {time_str}")
    
    if match.group(1) is None:
        return datetime.utcnow()
    
    amount = int(match.group(2))
    unit = match.group(3)
    
    unit_map = {
        "m": timedelta(minutes=1),
        "h": timedelta(hours=1),
        "d": timedelta(days=1),
        "w": timedelta(weeks=1),
        "M": timedelta(days=30),
    }
    
    return datetime.utcnow() - (unit_map[unit] * amount)


def enforce_time_window(from_time: str, to_time: str = "now") -> None:
    """
    Enforce TIME_MAX_DAYS limit even for relative times.
    Raises ValueError if time range exceeds limit.
    """
    from_dt = parse_relative_time(from_time) if from_time.startswith("now") else datetime.fromisoformat(from_time.replace("Z", "+00:00"))
    to_dt = parse_relative_time(to_time) if to_time.startswith("now") else datetime.fromisoformat(to_time.replace("Z", "+00:00"))
    
    delta_days = (to_dt - from_dt).days
    
    if delta_days > settings.TIME_MAX_DAYS:
        raise ValueError(
            f"Time range ({delta_days} days) exceeds maximum allowed ({settings.TIME_MAX_DAYS} days). "
            f"Use a shorter time range or adjust TIME_MAX_DAYS config."
        )
```

---

## Priority 3: Audit Trail Implementation

### P3.1: Create Audit Configuration

**Add to [config.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/config.py):**

```python
# Audit Trail Configuration
AUDIT_ENABLED: bool = True
AUDIT_DB_PATH: str = "audit.sqlite"
AUDIT_MAX_COMPRESSED_BYTES: int = 10_000_000  # 10MB cap per response
AUDIT_RETENTION_DAYS: int = 90
AUDIT_REDACT_FIELDS: List[str] = []  # Additional fields to redact

# Sensitive patterns to always redact
AUDIT_SENSITIVE_PATTERNS: List[str] = [
    "password",
    "token",
    "bearer",
    "authorization",
    "api_key",
    "apikey",
    "secret",
]
```

### P3.2: Create Audit Module

**NEW FILE: [audit.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/audit.py)**

```python
"""
Audit Trail - Operator-grade logging for forensic replay.

Stores:
- Tool calls with arguments (redacted)
- Tool responses (compressed, capped)
- Indexer DSL requests and responses
"""

import uuid
import json
import gzip
import hashlib
import re
from datetime import datetime
from typing import Any, Dict, Optional
from contextvars import ContextVar

from app.config import settings

# Context variable for current audit ID
current_audit_id: ContextVar[Optional[str]] = ContextVar("audit_id", default=None)


def generate_audit_id() -> str:
    """Generate unique audit ID."""
    return str(uuid.uuid4())


def get_current_audit_id() -> Optional[str]:
    """Get the current audit ID from context."""
    return current_audit_id.get()


def set_current_audit_id(audit_id: str) -> None:
    """Set the current audit ID in context."""
    current_audit_id.set(audit_id)


def redact_sensitive_data(data: Any) -> Any:
    """
    Recursively redact sensitive fields from data.
    
    Never stores: passwords, tokens, auth headers, secrets.
    """
    if isinstance(data, dict):
        result = {}
        for key, value in data.items():
            key_lower = key.lower()
            # Check against sensitive patterns
            is_sensitive = any(
                pattern in key_lower 
                for pattern in settings.AUDIT_SENSITIVE_PATTERNS
            )
            if is_sensitive:
                result[key] = "[REDACTED]"
            else:
                result[key] = redact_sensitive_data(value)
        return result
    elif isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    elif isinstance(data, str):
        # Redact bearer tokens in strings
        if re.search(r"bearer\s+\S+", data, re.IGNORECASE):
            return re.sub(r"(bearer\s+)\S+", r"\1[REDACTED]", data, flags=re.IGNORECASE)
        return data
    else:
        return data


def compress_data(data: Any) -> tuple[bytes, str, bool]:
    """
    Compress data with gzip, cap at max size.
    
    Returns: (compressed_bytes, sha256_hash, was_truncated)
    """
    json_str = json.dumps(data, default=str)
    json_bytes = json_str.encode("utf-8")
    
    # Hash before compression for integrity
    sha256 = hashlib.sha256(json_bytes).hexdigest()
    
    # Compress with level 6 (good balance of speed/size)
    compressed = gzip.compress(json_bytes, compresslevel=6)
    
    truncated = False
    if len(compressed) > settings.AUDIT_MAX_COMPRESSED_BYTES:
        # Truncate and add marker
        truncated = True
        truncation_msg = json.dumps({
            "__truncated__": True,
            "__original_size__": len(json_bytes),
            "__sha256__": sha256,
        }).encode("utf-8")
        compressed = gzip.compress(truncation_msg, compresslevel=6)
    
    return compressed, sha256, truncated


def decompress_data(compressed: bytes) -> Any:
    """Decompress gzipped data."""
    return json.loads(gzip.decompress(compressed).decode("utf-8"))
```

### P3.3: Create SQLite Audit Store

**NEW FILE: [audit_sqlite.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/audit_sqlite.py)**

```python
"""
SQLite Audit Store with WAL mode for concurrent reads.
"""

import sqlite3
import json
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List
from pathlib import Path
from contextlib import contextmanager

from app.config import settings
from app.audit import compress_data, decompress_data, redact_sensitive_data


class AuditStore:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or settings.AUDIT_DB_PATH
        self._init_db()
    
    def _init_db(self):
        """Initialize database with schema."""
        with self._get_connection() as conn:
            # Enable WAL mode for concurrent reads
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            
            # Create tables
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS tool_runs (
                    audit_id TEXT PRIMARY KEY,
                    ts_start TEXT NOT NULL,
                    ts_end TEXT,
                    duration_ms INTEGER,
                    tool_name TEXT NOT NULL,
                    args_json TEXT,
                    result_json_gz BLOB,
                    result_sha256 TEXT,
                    result_truncated INTEGER DEFAULT 0,
                    error TEXT,
                    summary_json TEXT
                );
                
                CREATE TABLE IF NOT EXISTS indexer_calls (
                    id TEXT PRIMARY KEY,
                    audit_id TEXT NOT NULL,
                    ts_start TEXT NOT NULL,
                    duration_ms INTEGER,
                    indices TEXT,
                    dsl_json_gz BLOB,
                    response_json_gz BLOB,
                    sha256_dsl TEXT,
                    sha256_response TEXT,
                    truncated_dsl INTEGER DEFAULT 0,
                    truncated_response INTEGER DEFAULT 0,
                    error TEXT,
                    FOREIGN KEY (audit_id) REFERENCES tool_runs(audit_id)
                );
                
                -- Indexes for fast queries
                CREATE INDEX IF NOT EXISTS idx_tool_runs_ts ON tool_runs(ts_start);
                CREATE INDEX IF NOT EXISTS idx_tool_runs_tool ON tool_runs(tool_name);
                CREATE INDEX IF NOT EXISTS idx_indexer_calls_audit ON indexer_calls(audit_id);
            """)
    
    @contextmanager
    def _get_connection(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()
    
    def start_tool_run(
        self,
        audit_id: str,
        tool_name: str,
        args: Dict[str, Any],
    ) -> None:
        """Record start of tool execution."""
        redacted_args = redact_sensitive_data(args)
        
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO tool_runs (audit_id, ts_start, tool_name, args_json)
                VALUES (?, ?, ?, ?)
                """,
                (audit_id, datetime.utcnow().isoformat(), tool_name, json.dumps(redacted_args)),
            )
    
    def complete_tool_run(
        self,
        audit_id: str,
        result: Any,
        error: Optional[str] = None,
        summary: Optional[Dict[str, Any]] = None,
    ) -> None:
        """Record completion of tool execution."""
        ts_end = datetime.utcnow()
        
        # Compress result
        result_gz, result_hash, truncated = compress_data(result)
        
        with self._get_connection() as conn:
            # Get start time for duration
            row = conn.execute(
                "SELECT ts_start FROM tool_runs WHERE audit_id = ?",
                (audit_id,)
            ).fetchone()
            
            duration_ms = None
            if row:
                ts_start = datetime.fromisoformat(row["ts_start"])
                duration_ms = int((ts_end - ts_start).total_seconds() * 1000)
            
            conn.execute(
                """
                UPDATE tool_runs
                SET ts_end = ?, duration_ms = ?, result_json_gz = ?,
                    result_sha256 = ?, result_truncated = ?, error = ?, summary_json = ?
                WHERE audit_id = ?
                """,
                (
                    ts_end.isoformat(),
                    duration_ms,
                    result_gz,
                    result_hash,
                    1 if truncated else 0,
                    error,
                    json.dumps(summary) if summary else None,
                    audit_id,
                ),
            )
    
    def record_indexer_call(
        self,
        audit_id: str,
        indices: str,
        dsl: Dict[str, Any],
        response: Dict[str, Any],
        duration_ms: int,
        error: Optional[str] = None,
    ) -> None:
        """Record an Indexer (OpenSearch) call."""
        import uuid
        
        dsl_gz, dsl_hash, dsl_truncated = compress_data(dsl)
        resp_gz, resp_hash, resp_truncated = compress_data(response)
        
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO indexer_calls (
                    id, audit_id, ts_start, duration_ms, indices,
                    dsl_json_gz, response_json_gz, sha256_dsl, sha256_response,
                    truncated_dsl, truncated_response, error
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    audit_id,
                    datetime.utcnow().isoformat(),
                    duration_ms,
                    indices,
                    dsl_gz,
                    resp_gz,
                    dsl_hash,
                    resp_hash,
                    1 if dsl_truncated else 0,
                    1 if resp_truncated else 0,
                    error,
                ),
            )
    
    def get_tool_run(self, audit_id: str) -> Optional[Dict[str, Any]]:
        """Get a tool run by audit ID with decompressed result."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM tool_runs WHERE audit_id = ?",
                (audit_id,)
            ).fetchone()
            
            if not row:
                return None
            
            result = dict(row)
            if result.get("result_json_gz"):
                result["result"] = decompress_data(result["result_json_gz"])
                del result["result_json_gz"]
            if result.get("args_json"):
                result["args"] = json.loads(result["args_json"])
                del result["args_json"]
            
            return result
    
    def list_tool_runs(
        self,
        since_hours: int = 24,
        tool_name: Optional[str] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        """List recent tool runs."""
        since = (datetime.utcnow() - timedelta(hours=since_hours)).isoformat()
        
        query = "SELECT audit_id, ts_start, ts_end, duration_ms, tool_name, error, summary_json FROM tool_runs WHERE ts_start >= ?"
        params: List[Any] = [since]
        
        if tool_name:
            query += " AND tool_name = ?"
            params.append(tool_name)
        
        query += " ORDER BY ts_start DESC LIMIT ?"
        params.append(limit)
        
        with self._get_connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]
    
    def cleanup_old_records(self) -> int:
        """Delete records older than retention period. Returns count deleted."""
        cutoff = (datetime.utcnow() - timedelta(days=settings.AUDIT_RETENTION_DAYS)).isoformat()
        
        with self._get_connection() as conn:
            # Delete indexer calls first (foreign key)
            conn.execute(
                """
                DELETE FROM indexer_calls
                WHERE audit_id IN (SELECT audit_id FROM tool_runs WHERE ts_start < ?)
                """,
                (cutoff,)
            )
            
            cursor = conn.execute(
                "DELETE FROM tool_runs WHERE ts_start < ?",
                (cutoff,)
            )
            return cursor.rowcount


# Global instance
audit_store = AuditStore() if settings.AUDIT_ENABLED else None
```

### P3.4: Wire Audit into MCP Server

**Modify [mcp_stdio_server.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/mcp_stdio_server.py):**

```python
from app.audit import generate_audit_id, set_current_audit_id, get_current_audit_id
from app.audit_sqlite import audit_store
from app.config import settings

@server.call_tool()
async def call_tool(name: str, arguments: dict[str, Any] | None) -> list[types.TextContent]:
    audit_id = None
    
    if settings.AUDIT_ENABLED and audit_store:
        audit_id = generate_audit_id()
        set_current_audit_id(audit_id)
        audit_store.start_tool_run(audit_id, name, arguments or {})
    
    try:
        result = await execute_tool(name, arguments or {})
        
        # Add audit_id to response
        if isinstance(result, dict):
            result["audit_id"] = audit_id
        else:
            result = {"audit_id": audit_id, "result": result}
        
        if settings.AUDIT_ENABLED and audit_store:
            # Extract summary for quick queries
            summary = {
                "total_hits": result.get("total_hits"),
                "returned": result.get("returned"),
                "has_aggregations": bool(result.get("aggregations")),
            }
            audit_store.complete_tool_run(audit_id, result, summary=summary)
        
        return [types.TextContent(type="text", text=json.dumps(result, default=str))]
    
    except Exception as e:
        error_response = {
            "error": str(e),
            "tool": name,
            "audit_id": audit_id,
        }
        
        if settings.AUDIT_ENABLED and audit_store:
            audit_store.complete_tool_run(audit_id, error_response, error=str(e))
        
        return [types.TextContent(type="text", text=json.dumps(error_response))]
```

### P3.5: Wire Audit into ES Client

**Modify [es_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/es_client.py):**

```python
import time
from app.audit import get_current_audit_id
from app.audit_sqlite import audit_store
from app.config import settings

def execute_query(indices: str, body: dict):
    """Execute query with audit logging."""
    audit_id = get_current_audit_id()
    start_time = time.time()
    error = None
    response = {}
    
    try:
        response = client.search(index=indices, body=body)
        return response
    except Exception as e:
        error = str(e)
        raise
    finally:
        duration_ms = int((time.time() - start_time) * 1000)
        
        if audit_id and settings.AUDIT_ENABLED and audit_store:
            audit_store.record_indexer_call(
                audit_id=audit_id,
                indices=indices,
                dsl=body,
                response=response,
                duration_ms=duration_ms,
                error=error,
            )
```

### P3.6: Create Audit CLI

**NEW FILE: [audit_cli.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/scripts/audit_cli.py)**

```python
#!/usr/bin/env python3
"""
Audit CLI - Query and export audit records.

Usage:
    python audit_cli.py list --since 24h --tool wazuh_advanced_search
    python audit_cli.py show --audit-id <uuid>
    python audit_cli.py export --since 7d --format jsonl > audit.jsonl
    python audit_cli.py cleanup --dry-run
"""

import argparse
import json
import sys
from datetime import datetime

# Add parent to path for imports
sys.path.insert(0, str(__file__).rsplit("/", 2)[0])

from app.audit_sqlite import AuditStore


def parse_duration(s: str) -> int:
    """Parse duration string like '24h' or '7d' to hours."""
    if s.endswith("h"):
        return int(s[:-1])
    elif s.endswith("d"):
        return int(s[:-1]) * 24
    elif s.endswith("w"):
        return int(s[:-1]) * 24 * 7
    else:
        return int(s)


def cmd_list(args):
    store = AuditStore()
    hours = parse_duration(args.since)
    runs = store.list_tool_runs(since_hours=hours, tool_name=args.tool, limit=args.limit)
    
    print(f"Found {len(runs)} tool runs in last {args.since}:\n")
    for run in runs:
        status = "✓" if not run.get("error") else "✗"
        print(f"{status} [{run['ts_start']}] {run['tool_name']} ({run.get('duration_ms', '?')}ms) - {run['audit_id']}")


def cmd_show(args):
    store = AuditStore()
    run = store.get_tool_run(args.audit_id)
    
    if not run:
        print(f"Audit ID not found: {args.audit_id}")
        sys.exit(1)
    
    print(json.dumps(run, indent=2, default=str))


def cmd_export(args):
    store = AuditStore()
    hours = parse_duration(args.since)
    runs = store.list_tool_runs(since_hours=hours, limit=10000)
    
    for run in runs:
        full_run = store.get_tool_run(run["audit_id"])
        print(json.dumps(full_run, default=str))


def cmd_cleanup(args):
    store = AuditStore()
    if args.dry_run:
        print("Dry run - no records will be deleted")
        return
    
    deleted = store.cleanup_old_records()
    print(f"Deleted {deleted} old records")


def main():
    parser = argparse.ArgumentParser(description="Wazuh MCP Audit CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)
    
    # list command
    list_parser = subparsers.add_parser("list", help="List recent tool runs")
    list_parser.add_argument("--since", default="24h", help="Time window (e.g., 24h, 7d)")
    list_parser.add_argument("--tool", help="Filter by tool name")
    list_parser.add_argument("--limit", type=int, default=100)
    
    # show command
    show_parser = subparsers.add_parser("show", help="Show details for an audit ID")
    show_parser.add_argument("--audit-id", required=True)
    
    # export command
    export_parser = subparsers.add_parser("export", help="Export audit records as JSONL")
    export_parser.add_argument("--since", default="7d")
    export_parser.add_argument("--format", choices=["jsonl"], default="jsonl")
    
    # cleanup command
    cleanup_parser = subparsers.add_parser("cleanup", help="Delete old records")
    cleanup_parser.add_argument("--dry-run", action="store_true")
    
    args = parser.parse_args()
    
    if args.command == "list":
        cmd_list(args)
    elif args.command == "show":
        cmd_show(args)
    elif args.command == "export":
        cmd_export(args)
    elif args.command == "cleanup":
        cmd_cleanup(args)


if __name__ == "__main__":
    main()
```

---

## Priority 4: Tool Validation & Error Handling

### P4.1: Standardize Error Responses

**Create [errors.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/errors.py):**

```python
"""Standardized error responses."""

from typing import Optional, Dict, Any
from app.audit import get_current_audit_id


class MCPError(Exception):
    """Base exception for MCP errors."""
    
    def __init__(
        self,
        error_code: str,
        message: str,
        tool: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ):
        self.error_code = error_code
        self.message = message
        self.tool = tool
        self.details = details or {}
        super().__init__(message)
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "error": self.error_code,
            "message": self.message,
            "tool": self.tool,
            "audit_id": get_current_audit_id(),
            **self.details,
        }


class EndpointNotAvailable(MCPError):
    """Endpoint doesn't exist in this Wazuh version."""
    
    def __init__(self, endpoint: str, tool: str, suggestion: Optional[str] = None):
        super().__init__(
            error_code="endpoint_not_available",
            message=f"Endpoint not available in this Wazuh API version",
            tool=tool,
            details={
                "endpoint": endpoint,
                "suggestion": suggestion or "Use wazuh_advanced_search with appropriate index",
            },
        )


class ValidationError(MCPError):
    """Input validation failed."""
    
    def __init__(self, message: str, tool: str, field: Optional[str] = None):
        super().__init__(
            error_code="validation_error",
            message=message,
            tool=tool,
            details={"field": field} if field else {},
        )


class IndexNotAvailable(MCPError):
    """Required index doesn't exist."""
    
    def __init__(self, index: str, tool: str):
        super().__init__(
            error_code="index_not_available",
            message=f"Index '{index}' not found. It may not be configured in this Wazuh deployment.",
            tool=tool,
            details={"index": index},
        )
```

### P4.2: Handle 404s Gracefully in WazuhClient

**Modify [wazuh_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/wazuh_client.py):**

```python
from app.errors import EndpointNotAvailable

async def get_log_collector_stats(self):
    """Get log collector statistics."""
    endpoints = [
        "/manager/stats/logcollector",
        "/manager/logs/stats",  # Alternative path
    ]
    
    for endpoint in endpoints:
        url = f"{self.wazuh_url}{endpoint}"
        try:
            response = await self._request_with_retry("GET", url)
            return response.json().get("data", {})
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                continue  # Try next endpoint
            raise
    
    # All endpoints failed
    raise EndpointNotAvailable(
        endpoint=endpoints[0],
        tool="wazuh_get_log_collector_stats",
        suggestion="Log collector stats may not be available in this Wazuh version",
    )
```

### P4.3: Update Health Check to Verify Indexer

**Modify `mcp_health_check` in [handlers.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/wazuh_mcp/handlers.py):**

```python
def mcp_health_check(self, _params=None):
    """Check health of MCP server, Wazuh API, and Indexer."""
    from app.es_client import client as es_client
    
    result = {
        "mcp_server": "healthy",
        "wazuh_api": "unknown",
        "wazuh_indexer": "unknown",
    }
    
    # Check Wazuh API
    try:
        api_ok = asyncio.get_event_loop().run_until_complete(
            self.client.check_api()
        )
        result["wazuh_api"] = "healthy" if api_ok else "unhealthy"
    except Exception as e:
        result["wazuh_api"] = f"error: {str(e)}"
    
    # Check Indexer with actual query
    try:
        es_client.search(
            index="wazuh-alerts-*",
            body={"query": {"match_all": {}}, "size": 0},
        )
        result["wazuh_indexer"] = "healthy"
    except Exception as e:
        result["wazuh_indexer"] = f"error: {str(e)}"
    
    result["overall"] = "healthy" if all(
        v == "healthy" for v in [result["wazuh_api"], result["wazuh_indexer"]]
    ) else "degraded"
    
    return result
```

---

## Priority 5: Async Improvements

### P5.1: Wrap Sync OpenSearch Calls

**Modify [es_client.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/app/es_client.py):**

```python
import asyncio

async def execute_query_async(indices: str, body: dict):
    """Execute query in thread pool to avoid blocking event loop."""
    return await asyncio.to_thread(execute_query, indices, body)


# Update handlers to use async version
# In handlers.py, change:
#   response = execute_query(indices, dsl)
# To:
#   response = await execute_query_async(indices, dsl)
```

---

## Priority 6: Documentation & Cleanup

### P6.1: Update README.md

Add accurate tool list with all 30 tools and their actual names.

### P6.2: Delete Obsolete Files

```bash
rm -f tools.json mcp_server_metadata.json
```

### P6.3: Create ADVANCED_SEARCH.md

**NEW FILE: [docs/ADVANCED_SEARCH.md](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/docs/ADVANCED_SEARCH.md)**

Document:
- All supported fields and operators
- The `query_string_fields` and maxClauseCount gotcha
- Safe default patterns for SOC use
- Aggregation examples including nested aggs
- `dry_run: true` for DSL preview

### P6.4: Deprecate server.py

Add banner to top of `server.py`:
```python
"""
⚠️ DEVELOPMENT ONLY - DO NOT USE IN PRODUCTION

This FastMCP server is for local development/testing only.
For production, use mcp_stdio_server.py which is the canonical MCP server.
"""
```

---

## Priority 7: Testing & CI

### P7.1: Create Test Suite

**NEW FILE: [tests/test_dsl_builder.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/tests/test_dsl_builder.py)**

```python
import pytest
from app.dsl_builder import build_dsl, build_aggregation
from app.schemas import WazuhSearchPlan, AggregationConfig, AggregationType


def test_query_string_fields_guard():
    """Wildcard query without fields gets safe defaults."""
    plan = WazuhSearchPlan(
        time={"from": "now-1h"},
        query_string="failed*",
    )
    dsl = build_dsl(plan)
    assert "fields" in dsl["query"]["bool"]["must"][1]["query_string"]


def test_nested_aggregations():
    """Nested sub-aggregations work correctly."""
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
        ]
    )
    name, body = build_aggregation(agg)
    assert "aggs" in body
    assert "over_time" in body["aggs"]


def test_time_window_enforcement():
    """Time range > TIME_MAX_DAYS raises error."""
    from app.validators import enforce_time_window
    
    with pytest.raises(ValueError, match="exceeds maximum"):
        enforce_time_window("now-60d", "now")
```

**NEW FILE: [tests/test_audit.py](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/tests/test_audit.py)**

```python
import pytest
from app.audit import redact_sensitive_data, compress_data, decompress_data


def test_redact_passwords():
    data = {"username": "admin", "password": "secret123", "api_key": "xyz"}
    result = redact_sensitive_data(data)
    assert result["password"] == "[REDACTED]"
    assert result["api_key"] == "[REDACTED]"
    assert result["username"] == "admin"


def test_compress_decompress_roundtrip():
    data = {"key": "value", "nested": {"a": 1}}
    compressed, sha, truncated = compress_data(data)
    assert not truncated
    recovered = decompress_data(compressed)
    assert recovered == data


def test_audit_id_in_responses():
    """Every tool response must include audit_id."""
    # Integration test - run actual tool and verify
    pass  # Implement with mock MCP client
```

### P7.2: Create GitHub Actions Workflow

**NEW FILE: [.github/workflows/ci.yml](file:///Users/ayushdutta/dev/Cyster/wazuh_fastmcp/.github/workflows/ci.yml)**

```yaml
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  lint-and-test:
    runs-on: ubuntu-latest
    
    steps:
      - uses: actions/checkout@v4
      
      - name: Install uv
        uses: astral-sh/setup-uv@v4
        with:
          version: "latest"
      
      - name: Set up Python
        run: uv python install 3.11
      
      - name: Install dependencies
        run: uv sync
      
      - name: Lint with ruff
        run: uv run ruff check .
      
      - name: Type check with pyright
        run: uv run basedpyright
      
      - name: Run tests
        run: uv run pytest tests/ -v
```

### P7.3: Add pyproject.toml Dev Dependencies

```toml
[project.optional-dependencies]
dev = [
    "pytest>=7.0",
    "pytest-asyncio>=0.21",
    "ruff>=0.1",
    "basedpyright>=1.0",
]
```

---

## Implementation Checklist

Use this checklist to track progress:

```markdown
## P0: Security Hardening
- [ ] Remove token printing from wazuh_client.py
- [ ] Create logging_config.py with structlog
- [ ] Replace all print() with logger calls
- [ ] Stop logging raw args in mcp_stdio_server.py
- [ ] Add WAZUH_CA_BUNDLE to config.py
- [ ] Honor WAZUH_VERIFY_SSL in es_client.py
- [ ] Honor WAZUH_VERIFY_SSL in wazuh_client.py

## P1: Tool Registry
- [ ] Create tool_registry.py
- [ ] Define all 30 tools with input_models
- [ ] Update mcp_stdio_server.py to use registry
- [ ] Add Pydantic validation in call_tool()
- [ ] Deprecate tool_definitions.py
- [ ] Delete tools.json and mcp_server_metadata.json

## P2: Advanced Search
- [ ] Add DEFAULT_QUERY_STRING_FIELDS to config.py
- [ ] Add maxClauseCount guard to dsl_builder.py
- [ ] Verify nested agg support in build_aggregation()
- [ ] Add percents field to AggregationConfig
- [ ] Add relative time parser to validators.py
- [ ] Add enforce_time_window() function

## P3: Audit Trail
- [ ] Add audit config to config.py
- [ ] Create audit.py with redaction/compression
- [ ] Create audit_sqlite.py with schema
- [ ] Wire audit into mcp_stdio_server.py call_tool()
- [ ] Wire audit into es_client.py execute_query()
- [ ] Create audit_cli.py

## P4: Error Handling
- [ ] Create errors.py with MCPError classes
- [ ] Handle 404s gracefully in WazuhClient
- [ ] Update mcp_health_check to verify Indexer

## P5: Async
- [ ] Add execute_query_async() in es_client.py
- [ ] Update handlers to use async Indexer calls

## P6: Docs
- [ ] Update README.md with accurate tool list
- [ ] Create docs/ADVANCED_SEARCH.md
- [ ] Add deprecation banner to server.py

## P7: CI
- [ ] Create tests/test_dsl_builder.py
- [ ] Create tests/test_audit.py
- [ ] Create .github/workflows/ci.yml
- [ ] Add dev dependencies to pyproject.toml
```

---

## Assumptions & Defaults

| Setting | Default | Notes |
|---------|---------|-------|
| Audit DB | `audit.sqlite` | SQLite with WAL mode |
| Max response size | 10MB compressed | Truncate with SHA-256 proof |
| Retention | 90 days | Configurable |
| Rate limits | 30/min advanced_search, 60/min others | Optional, not required for MVP |
| RBAC | None | Single-operator assumed |

---

## Post-Implementation Verification

After completing all priorities, verify:

1. **Security**: Run `grep -r "print.*token" .` - should return nothing
2. **Audit**: Execute a tool, check `audit.sqlite` has record
3. **Schemas**: Run `list_tools()` and verify `wazuh_advanced_search` shows all fields
4. **Errors**: Call invalid tool, verify structured error with `audit_id`
5. **CI**: Push to branch, verify GitHub Actions passes
