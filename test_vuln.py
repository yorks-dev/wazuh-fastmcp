#!/usr/bin/env python3
import asyncio
import sys

sys.path.insert(0, ".")
from app.config import settings


async def test():
    from app.wazuh_client import WazuhClient

    wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"
    client = WazuhClient(
        wazuh_url, settings.WAZUH_API_USERNAME, settings.WAZUH_API_PASSWORD, timeout=15
    )

    await client.authenticate()
    headers = {"Authorization": f"Bearer {client.token}"}

    # Try different vulnerability endpoints
    endpoints = [
        "/vulnerability/001",
        "/experimental/vulnerability/001",
        "/experimental/syscollector/001/vulnerabilities",
        "/syscollector/001/vulnerabilities",
    ]

    for endpoint in endpoints:
        print(f"\nTrying: {endpoint}")
        try:
            response = await client.client.get(
                f"{wazuh_url}{endpoint}", headers=headers, params={"limit": 5}
            )
            print(f"  Status: {response.status_code}")
            if response.status_code == 200:
                data = response.json()
                print(f"  ✅ SUCCESS")
                print(f"  Data keys: {list(data.keys())}")
                break
        except Exception as e:
            print(f"  ❌ Error: {e}")

    await client.close()


asyncio.run(test())
