#!/usr/bin/env python3
"""
Wazuh MCP Connection Test Suite

Tests authentication and connectivity to Wazuh VM:
1. Wazuh API authentication
2. Wazuh Indexer (OpenSearch) connectivity
3. Basic API calls
4. Index queries
"""

import asyncio
import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from app.wazuh_client import WazuhClient
from app.es_client import execute_query
from app.config import settings
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

async def test_wazuh_api():
    """Test Wazuh API authentication and basic calls"""
    print("\n" + "="*70)
    print("🔐 TEST 1: Wazuh API Authentication")
    print("="*70)
    
    try:
        # Initialize client
        wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"
        print(f"📡 Connecting to: {wazuh_url}")
        print(f"👤 Username: {settings.WAZUH_API_USERNAME}")
        
        client = WazuhClient(
            wazuh_url,
            settings.WAZUH_API_USERNAME,
            settings.WAZUH_API_PASSWORD
        )
        
        # Authenticate
        await client.authenticate()
        
        if client.token:
            print("✅ Authentication successful!")
            print(f"🎫 Token: {client.token[:50]}...")
        else:
            print("❌ Authentication failed - no token received")
            return False
            
    except Exception as e:
        print(f"❌ Authentication failed: {e}")
        return False
    
    # Test basic API calls
    print("\n" + "="*70)
    print("📊 TEST 2: Basic API Calls")
    print("="*70)
    
    try:
        # Get agents
        print("\n🤖 Fetching agents...")
        agents_response = await client.get_agents()
        
        if "data" in agents_response and "affected_items" in agents_response["data"]:
            agents = agents_response["data"]["affected_items"]
            print(f"✅ Found {len(agents)} agent(s)")
            
            for agent in agents[:3]:  # Show first 3
                print(f"   - {agent.get('name', 'Unknown')} (ID: {agent.get('id', 'N/A')}) - Status: {agent.get('status', 'N/A')}")
        else:
            print("⚠️  No agents found (this is normal for new installations)")
        
        # Get manager info
        print("\n🖥️  Fetching manager info...")
        manager_info = await client.get_manager_info()
        
        if manager_info:
            print(f"✅ Manager version: {manager_info.get('version', 'Unknown')}")
            print(f"   Cluster: {manager_info.get('cluster', {}).get('name', 'standalone')}")
        
        # Get rules
        print("\n📜 Fetching rules...")
        rules_response = await client.get_rules()
        
        if "data" in rules_response and "affected_items" in rules_response["data"]:
            rules = rules_response["data"]["affected_items"]
            print(f"✅ Found {len(rules)} rule(s)")
            
            # Show a few rules
            for rule in rules[:3]:
                print(f"   - Rule {rule.get('id', 'N/A')}: {rule.get('description', 'No description')[:60]}...")
        
        print("\n✅ All API tests passed!")
        return True
        
    except Exception as e:
        print(f"❌ API test failed: {e}")
        import traceback
        traceback.print_exc()
        return False
    finally:
        await client.close()

async def test_wazuh_indexer():
    """Test Wazuh Indexer (OpenSearch) connectivity"""
    print("\n" + "="*70)
    print("🔍 TEST 3: Wazuh Indexer (OpenSearch) Connectivity")
    print("="*70)
    
    try:
        print(f"📡 Connecting to: {settings.OPENSEARCH_HOST}")
        print(f"👤 Username: {settings.OPENSEARCH_USER}")
        
        # Test cluster health
        print("\n💚 Checking cluster health...")
        health_query = {
            "query": {"match_all": {}},
            "size": 0
        }
        
        result = await execute_query(["wazuh-alerts-*"], health_query)
        
        if result:
            total_hits = result.get("hits", {}).get("total", {})
            if isinstance(total_hits, dict):
                count = total_hits.get("value", 0)
            else:
                count = total_hits
                
            print(f"✅ Indexer is accessible!")
            print(f"📊 Total alerts in wazuh-alerts-*: {count}")
            
            if count == 0:
                print("ℹ️  No alerts yet (this is normal for new installations)")
                print("   Alerts will appear once agents start sending data")
        else:
            print("⚠️  Indexer responded but no data returned")
        
        # Test index existence
        print("\n📑 Checking indices...")
        indices_query = {
            "query": {"match_all": {}},
            "size": 0
        }
        
        try:
            result = await execute_query(["wazuh-*"], indices_query)
            print("✅ Wazuh indices are accessible")
        except Exception as e:
            print(f"⚠️  Could not query indices: {e}")
        
        print("\n✅ Indexer tests passed!")
        return True
        
    except Exception as e:
        print(f"❌ Indexer test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

async def test_dsl_query():
    """Test DSL query building and execution"""
    print("\n" + "="*70)
    print("🔨 TEST 4: DSL Query Building")
    print("="*70)
    
    try:
        from app.schemas import WazuhSearchPlan, TimeRange, FilterItem, OpEnum
        from app.dsl_builder import build_dsl
        
        print("\n🏗️  Building test DSL query...")
        
        # Create a simple query
        plan = WazuhSearchPlan(
            indices=["wazuh-alerts-*"],
            time=TimeRange(**{"from": "now-24h", "to": "now"}),
            filters=[
                FilterItem(field="rule.level", op=OpEnum.GTE, value=5)
            ],
            size=10
        )
        
        dsl = build_dsl(plan)
        
        print("✅ DSL query built successfully!")
        print(f"   Query structure: {list(dsl.keys())}")
        
        # Try to execute it
        print("\n🚀 Executing DSL query...")
        result = await execute_query(plan.indices, dsl)
        
        if result:
            total_hits = result.get("hits", {}).get("total", {})
            if isinstance(total_hits, dict):
                count = total_hits.get("value", 0)
            else:
                count = total_hits
                
            print(f"✅ Query executed successfully!")
            print(f"   Found {count} alert(s) with level >= 5 in last 24h")
            
            # Show sample hits
            hits = result.get("hits", {}).get("hits", [])
            if hits:
                print(f"\n   Sample alerts:")
                for hit in hits[:3]:
                    source = hit.get("_source", {})
                    rule = source.get("rule", {})
                    print(f"   - Level {rule.get('level', 'N/A')}: {rule.get('description', 'No description')[:60]}...")
        
        print("\n✅ DSL tests passed!")
        return True
        
    except Exception as e:
        print(f"❌ DSL test failed: {e}")
        import traceback
        traceback.print_exc()
        return False

async def main():
    """Run all tests"""
    print("\n" + "🔥"*35)
    print("  WAZUH MCP CONNECTION TEST SUITE")
    print("🔥"*35)
    
    print(f"\n📋 Configuration:")
    print(f"   Wazuh API: {settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}")
    print(f"   Indexer: {settings.OPENSEARCH_HOST}")
    print(f"   SSL Verify: {settings.WAZUH_VERIFY_SSL}")
    
    results = {
        "API Authentication": False,
        "Indexer Connectivity": False,
        "DSL Queries": False
    }
    
    # Run tests
    results["API Authentication"] = await test_wazuh_api()
    results["Indexer Connectivity"] = await test_wazuh_indexer()
    results["DSL Queries"] = await test_dsl_query()
    
    # Summary
    print("\n" + "="*70)
    print("📊 TEST SUMMARY")
    print("="*70)
    
    all_passed = True
    for test_name, passed in results.items():
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{status} - {test_name}")
        if not passed:
            all_passed = False
    
    print("="*70)
    
    if all_passed:
        print("\n🎉 All tests passed! Your Wazuh MCP is ready to use with Claude Desktop!")
        print("\n📝 Next steps:")
        print("   1. Configure Claude Desktop (see claude_desktop_config.example.json)")
        print("   2. Restart Claude Desktop")
        print("   3. Ask Claude: 'What Wazuh tools do you have?'")
        return 0
    else:
        print("\n⚠️  Some tests failed. Please check the errors above.")
        return 1

if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
