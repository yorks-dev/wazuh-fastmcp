from app.config import settings
from app.validators import FIELD_TYPES, validate_aggregations, validate_sort_fields
from app.schemas import AggregationConfig, AggregationType, SortItem


def test_field_allowlist_has_field_types():
    """
    The advanced_search validator enforces operator compatibility based on FIELD_TYPES.
    If a field is allowlisted but missing a type mapping, filters on that field will fail.
    """
    allow = set(settings.FIELD_ALLOWLIST)
    field_types = set(FIELD_TYPES.keys())
    missing = sorted(allow - field_types)
    assert not missing, f"Missing FIELD_TYPES entries for allowlisted fields: {missing}"


def test_default_query_string_fields_are_allowlisted():
    missing = sorted(set(settings.DEFAULT_QUERY_STRING_FIELDS) - set(settings.FIELD_ALLOWLIST))
    assert not missing, f"DEFAULT_QUERY_STRING_FIELDS contains non-allowlisted fields: {missing}"


def test_validate_aggregations_rejects_non_allowlisted_fields():
    agg = AggregationConfig(name="bad", type=AggregationType.TERMS, field="rule.nope", size=5)
    try:
        validate_aggregations([agg])
        assert False, "expected validation error"
    except ValueError as e:
        assert "not allowed" in str(e)


def test_validate_sort_rejects_non_allowlisted_fields():
    try:
        validate_sort_fields([SortItem(field="agent.nope")])
        assert False, "expected validation error"
    except ValueError as e:
        assert "not allowed" in str(e)
