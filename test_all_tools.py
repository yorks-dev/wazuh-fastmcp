#!/usr/bin/env python3
"""
Comprehensive test script for all Wazuh MCP tools
"""
import asyncio
import sys

sys.path.insert(0, ".")

from app.config import settings
from app.wazuh_client import WazuhClient


async def test_all_endpoints():
    wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"
    client = WazuhClient(
        wazuh_url, settings.WAZUH_API_USERNAME, settings.WAZUH_API_PASSWORD, timeout=15
    )

    print("=" * 60)
    print("WAZUH MCP SERVER - COMPREHENSIVE ENDPOINT TEST")
    print("=" * 60)

    # Authenticate
    print("\n[1/15] Testing Authentication...")
    auth_success = await client.authenticate()
    print(f"✅ Auth: {auth_success}")

    if not auth_success:
        print("❌ Authentication failed. Stopping tests.")
        return

    # Get agents list
    print("\n[2/15] Testing get_agents...")
    agents = await client.get_agents()
    print(f"✅ Found {agents.get('total', 0)} agents")

    # Get first real agent ID (not 000)
    agent_id = None
    for agent in agents.get("agents", []):
        if agent.get("id") != "000":
            agent_id = agent.get("id")
            break

    if not agent_id:
        print("⚠️  No real agents found, using 000 for tests")
        agent_id = "000"

    print(f"Using agent ID: {agent_id} for tests")

    # Test agent details
    print(f"\n[3/15] Testing get_agent_details({agent_id})...")
    details = await client.get_agent_details(agent_id)
    if "error" not in details:
        print(f"✅ Agent: {details.get('name')}")
    else:
        print(f"❌ Error: {details['error']}")

    # Test agent processes
    print(f"\n[4/15] Testing get_agent_processes({agent_id})...")
    processes = await client.get_agent_processes(agent_id, limit=5)
    if "error" not in processes:
        print(f"✅ Found {processes.get('total', 0)} processes")
    else:
        print(f"⚠️  {processes['error']}")

    # Test agent ports
    print(f"\n[5/15] Testing get_agent_ports({agent_id})...")
    ports = await client.get_agent_ports(agent_id)
    if "error" not in ports:
        print(f"✅ Found {ports.get('total', 0)} open ports")
    else:
        print(f"⚠️  {ports['error']}")

    # Test agent hardware
    print(f"\n[6/15] Testing get_agent_hardware({agent_id})...")
    hardware = await client.get_agent_hardware(agent_id)
    if "error" not in hardware:
        print(f"✅ Hardware info retrieved")
    else:
        print(f"⚠️  {hardware['error']}")

    # Test agent groups
    print("\n[7/15] Testing get_agent_groups...")
    groups = await client.get_agent_groups()
    if "error" not in groups:
        print(f"✅ Found {groups.get('total', 0)} groups")
    else:
        print(f"⚠️  {groups['error']}")

    # Test vulnerabilities
    print(f"\n[8/15] Testing get_vulnerabilities({agent_id})...")
    vulns = await client.get_vulnerabilities(agent_id, limit=5)
    if "error" not in vulns:
        print(f"✅ Found {vulns.get('total', 0)} vulnerabilities")
    else:
        print(f"⚠️  {vulns['error']}")

    # Test rules
    print("\n[9/15] Testing get_rules...")
    rules = await client.get_rules(limit=5)
    if "error" not in rules:
        print(f"✅ Found {rules.get('total', 0)} rules")
    else:
        print(f"❌ {rules['error']}")

    # Test decoders
    print("\n[10/15] Testing get_decoders...")
    decoders = await client.get_decoders(limit=5)
    if "error" not in decoders:
        print(f"✅ Found {decoders.get('total', 0)} decoders")
    else:
        print(f"❌ {decoders['error']}")

    # Test manager stats
    print("\n[11/15] Testing get_manager_stats...")
    stats = await client.get_manager_stats()
    if "error" not in stats:
        print(f"✅ Manager stats retrieved")
    else:
        print(f"⚠️  {stats['error']}")

    # Test cluster health
    print("\n[12/15] Testing get_cluster_health...")
    cluster = await client.get_cluster_health()
    if "error" not in cluster:
        print(f"✅ Cluster health retrieved")
    else:
        print(f"⚠️  {cluster['error']} (cluster may not be enabled)")

    # Test SCA
    print(f"\n[13/15] Testing get_sca_results({agent_id})...")
    sca = await client.get_sca_results(agent_id)
    if "error" not in sca:
        print(f"✅ Found {sca.get('total', 0)} SCA results")
    else:
        print(f"⚠️  {sca['error']}")

    # Test FIM
    print(f"\n[14/15] Testing get_fim_events({agent_id})...")
    fim = await client.get_fim_events(agent_id, limit=5)
    if "error" not in fim:
        print(f"✅ Found {fim.get('total', 0)} FIM events")
    else:
        print(f"⚠️  {fim['error']}")

    # Test configuration
    print("\n[15/15] Testing get_configuration...")
    config = await client.get_configuration()
    if "error" not in config:
        print(f"✅ Configuration retrieved")
    else:
        print(f"❌ {config['error']}")

    await client.close()

    print("\n" + "=" * 60)
    print("TEST COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    asyncio.run(test_all_endpoints())
