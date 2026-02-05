import re
from typing import List, Sequence

from datetime import datetime, timedelta, timezone

from .config import settings
from .schemas import AggregationConfig, AggregationType, FilterItem, SortItem

# simple field->type mapping (in a real deploy populate using index mappings)
FIELD_TYPES = {
    # Rule fields
    "rule.id": "keyword",
    "rule.level": "integer",
    "rule.description": "text",
    "rule.groups": "keyword",
    "rule.mitre.id": "keyword",
    "rule.mitre.technique": "keyword",
    "rule.mitre.tactic": "keyword",
    # Agent fields
    "agent.name": "keyword",
    "agent.id": "keyword",
    "agent.ip": "ip",
    "agent.os.platform": "keyword",
    # Data fields
    "data.srcip": "ip",
    "data.dstip": "ip",
    "data.srcuser": "keyword",
    "data.dstuser": "keyword",
    "data.srcport": "integer",
    "data.dstport": "integer",
    "data.protocol": "keyword",
    "data.win.eventdata.targetUserName": "keyword",
    "data.win.system.eventID": "keyword",
    "data.win.system.channel": "keyword",
    # Decoder fields
    "decoder.name": "keyword",
    "decoder.parent": "keyword",
    # Other fields
    "@timestamp": "date",
    "timestamp": "date",
    "location": "keyword",
    "full_log": "text",
    "manager.name": "keyword",
    # Vulnerability fields
    "vulnerability.id": "keyword",
    "vulnerability.severity": "keyword",
    "vulnerability.cvss.cvss2.base_score": "float",
    "vulnerability.cvss.cvss3.base_score": "float",
    "vulnerability.package.name": "keyword",
    "vulnerability.package.version": "keyword",
    "vulnerability.package.architecture": "keyword",
    "vulnerability.status": "keyword",
    "vulnerability.detection_time": "date",
    "vulnerability.published": "date",
    "vulnerability.updated": "date",
}

META_FIELDS = {"_id"}


def is_index_allowed(indices: str | Sequence[str]) -> bool:
    # simple wildcard match
    if isinstance(indices, str):
        indices = [indices]
    for index in indices:
        if not any(
            index.startswith(allowed.rstrip("*")) for allowed in settings.INDEX_ALLOWLIST
        ):
            return False
    return True


def field_allowed(field: str) -> bool:
    return field in settings.FIELD_ALLOWLIST


def op_allowed_on_field(op: str, field: str) -> bool:
    ftype = FIELD_TYPES.get(field)
    if not ftype:
        return False
    if op in ("gt", "gte", "lt", "lte") and ftype not in ("integer", "date", "float"):
        return False
    if op in ("eq", "in") and ftype == "text":
        # require .keyword in builder instead
        return False
    return True


RELATIVE_TIME_PATTERN = re.compile(r"^now(-(\d+)([mhdwM]))?$")


def parse_relative_time(time_str: str, *, base: datetime | None = None) -> datetime:
    match = RELATIVE_TIME_PATTERN.match(time_str)
    if not match:
        raise ValueError(f"Invalid relative time format: {time_str}")
    base_dt = base or datetime.now(timezone.utc)
    if match.group(1) is None:
        return base_dt
    amount = int(match.group(2))
    unit = match.group(3)
    unit_map = {
        "m": timedelta(minutes=1),
        "h": timedelta(hours=1),
        "d": timedelta(days=1),
        "w": timedelta(weeks=1),
        "M": timedelta(days=30),
    }
    return base_dt - (unit_map[unit] * amount)


def enforce_time_window(from_s: str, to_s: str = "now") -> None:
    # Use a single reference "now" so `now-30d` .. `now` doesn't become 30d+ε
    # (since `now` is evaluated twice otherwise).
    base_now = datetime.now(timezone.utc)
    from_dt = (
        parse_relative_time(from_s, base=base_now)
        if from_s.startswith("now")
        else datetime.fromisoformat(from_s.replace("Z", "+00:00"))
    )
    to_dt = (
        parse_relative_time(to_s, base=base_now)
        if to_s.startswith("now")
        else datetime.fromisoformat(to_s.replace("Z", "+00:00"))
    )

    delta = to_dt - from_dt
    max_delta = timedelta(days=float(settings.TIME_MAX_DAYS))
    if delta > max_delta:
        delta_days = delta.total_seconds() / 86400
        raise ValueError(
            f"Time range ({delta_days:.2f} days) exceeds maximum allowed ({settings.TIME_MAX_DAYS} days). "
            "Use a shorter time range or adjust TIME_MAX_DAYS config."
        )


def validate_filters(filters: List[FilterItem]):
    for f in filters:
        if not field_allowed(f.field):
            raise ValueError(f"field {f.field} not allowed")
        if not op_allowed_on_field(f.op, f.field):
            raise ValueError(f"op {f.op} not allowed on {f.field}")


def _field_or_meta_allowed(field: str) -> bool:
    return field_allowed(field) or field in META_FIELDS


def validate_sort_fields(sort: list[SortItem] | None) -> None:
    if not sort:
        return
    for s in sort:
        if not _field_or_meta_allowed(s.field):
            raise ValueError(f"field {s.field} not allowed")


def validate_aggregations(aggs: list[AggregationConfig] | None) -> None:
    if not aggs:
        return

    def walk(agg: AggregationConfig) -> None:
        # Resolve implicit defaults to validate what will actually hit OpenSearch.
        if agg.type in (AggregationType.TERMS, AggregationType.CARDINALITY, AggregationType.COUNT):
            field = agg.field or "_id"
        elif agg.type == AggregationType.DATE_HISTOGRAM:
            field = agg.field or "@timestamp"
        else:
            if not agg.field:
                raise ValueError(f"aggregation {agg.name} ({agg.type.value}) requires field")
            field = agg.field

        if not _field_or_meta_allowed(field):
            raise ValueError(f"field {field} not allowed")

        for sub in agg.sub_aggregations or []:
            walk(sub)

    for agg in aggs:
        walk(agg)
