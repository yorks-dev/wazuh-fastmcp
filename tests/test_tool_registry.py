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

from wazuh_mcp.tool_registry import get_tool_registry


def test_alert_summary_executor_mapping():
    registry = get_tool_registry()
    assert registry["wazuh_get_alert_summary"].executor == "wazuh_get_quick_summary"
