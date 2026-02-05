import os
import sys
from pathlib import Path

# Ensure project root is importable for `import app` and `import wazuh_mcp`.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

# Provide safe defaults so `app.config.settings` can be imported in unit tests
# without requiring a real `.env`.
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
os.environ.setdefault("WAZUH_VERIFY_SSL", "true")
