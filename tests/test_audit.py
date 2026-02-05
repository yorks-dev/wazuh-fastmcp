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
