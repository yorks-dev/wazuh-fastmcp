#!/usr/bin/env python3
"""
Quick diagnostic to check if Claude Desktop can connect to Wazuh
Run this to verify the environment variables Claude Desktop is using
"""
import os
import sys

print("=" * 60)
print("CLAUDE DESKTOP ENVIRONMENT CHECK")
print("=" * 60)

# Check environment variables
env_vars = [
    "WAZUH_API_HOST",
    "WAZUH_API_PORT",
    "WAZUH_API_USERNAME",
    "WAZUH_API_PASSWORD",
    "WAZUH_INDEXER_HOST",
    "WAZUH_INDEXER_PORT",
    "WAZUH_INDEXER_USERNAME",
    "WAZUH_INDEXER_PASSWORD",
    "OPENSEARCH_HOST",
    "OPENSEARCH_USER",
    "OPENSEARCH_PASS",
]

print("\nEnvironment Variables:")
for var in env_vars:
    value = os.getenv(var, "NOT SET")
    # Mask passwords
    if "PASSWORD" in var or "PASS" in var:
        if value != "NOT SET":
            value = value[:3] + "***" + value[-3:] if len(value) > 6 else "***"
    print(f"  {var}: {value}")

print("\n" + "=" * 60)
print("If OPENSEARCH_PASS shows 'Waz***ver', Claude needs restart!")
print("Correct value should be 'Sec***ord'")
print("=" * 60)
