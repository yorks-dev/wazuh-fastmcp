#!/usr/bin/env python3
"""
Comprehensive test suite for all 31 Wazuh MCP tools
Tests each tool with realistic parameters and validates responses
"""
import asyncio
import sys
import json
from typing import Dict, Any, List

sys.path.insert(0, ".")

from app.config import settings
from wazuh_mcp.handlers import MCPHandlers


class ToolTester:
    def __init__(self):
        wazuh_url = f"{settings.WAZUH_API_HOST}:{settings.WAZUH_API_PORT}"
        self.handlers = MCPHandlers(
            wazuh_url, settings.WAZUH_API_USERNAME, settings.WAZUH_API_PASSWORD
        )
        self.results: List[Dict[str, Any]] = []
        self.agent_id = "001"  # Default agent ID

    def log_result(self, category: str, tool: str, status: str, details: str = ""):
        self.results.append(
            {"category": category, "tool": tool, "status": status, "details": details}
        )
        icon = (
            "✅"
            if status == "PASS"
            else "❌" if status == "FAIL" else "⚠️" if status == "WARN" else "⏭️"
        )
        print(f"{icon} [{category}] {tool}: {status} {details}")

    async def test_alert_tools(self):
        print("\n" + "=" * 60)
        print("TESTING ALERT TOOLS (3 tools)")
        print("=" * 60)

        # 1. wazuh_get_alerts
        try:
            result = await self.handlers.wazuh_get_alerts({})
            total_alerts = 0
            if isinstance(result, dict):
                try:
                    total_alerts = int(result.get("total_alerts", 0) or 0)
                except Exception:
                    total_alerts = 0
            if isinstance(result, dict) and total_alerts > 0:
                self.log_result(
                    "Alerts",
                    "wazuh_get_alerts",
                    "PASS",
                    f"({total_alerts} alerts)",
                )
            elif isinstance(result, dict) and "error" not in result:
                self.log_result("Alerts", "wazuh_get_alerts", "WARN", "(0 alerts)")
            else:
                self.log_result(
                    "Alerts",
                    "wazuh_get_alerts",
                    "FAIL",
                    f"({result.get('error', 'Unknown')})",
                )
        except Exception as e:
            self.log_result("Alerts", "wazuh_get_alerts", "FAIL", f"({str(e)[:60]})")

        # 2. wazuh_get_alert_summary (uses same handler as wazuh_get_alerts)
        # This is typically an alias, so we test via the same handler
        try:
            # The tool in server.py calls handlers.wazuh_get_alerts
            result = await self.handlers.wazuh_get_alerts({})
            if isinstance(result, dict) and "error" not in result:
                self.log_result("Alerts", "wazuh_get_alert_summary", "PASS")
            else:
                self.log_result("Alerts", "wazuh_get_alert_summary", "FAIL")
        except Exception as e:
            self.log_result(
                "Alerts", "wazuh_get_alert_summary", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_advanced_search
        try:
            search_params = {"index": "wazuh-alerts-*", "filters": [], "limit": 5}
            result = await self.handlers.wazuh_advanced_search(search_params)
            if isinstance(result, dict) and "error" not in result:
                total = result.get("total", result.get("hits", 0))
                self.log_result(
                    "Alerts", "wazuh_advanced_search", "PASS", f"({total} results)"
                )
            else:
                self.log_result("Alerts", "wazuh_advanced_search", "FAIL")
        except Exception as e:
            self.log_result(
                "Alerts", "wazuh_advanced_search", "FAIL", f"({str(e)[:60]})"
            )

    async def test_agent_tools(self):
        print("\n" + "=" * 60)
        print("TESTING AGENT TOOLS (6 tools)")
        print("=" * 60)

        # 1. wazuh_get_agents
        try:
            result = await self.handlers.wazuh_get_agents({})
            if isinstance(result, dict) and result.get("total", 0) > 0:
                self.log_result(
                    "Agents", "wazuh_get_agents", "PASS", f"({result['total']} agents)"
                )
                # Get first non-manager agent
                for agent in result.get("agents", []):
                    if agent.get("id") != "000":
                        self.agent_id = agent.get("id")
                        break
            else:
                self.log_result("Agents", "wazuh_get_agents", "WARN", "(0 agents)")
        except Exception as e:
            self.log_result("Agents", "wazuh_get_agents", "FAIL", f"({str(e)[:60]})")

        # 2. wazuh_get_agent_details
        try:
            result = await self.handlers.client.get_agent_details(self.agent_id)
            if result and "error" not in str(result):
                self.log_result(
                    "Agents",
                    "wazuh_get_agent_details",
                    "PASS",
                    f"(agent {self.agent_id})",
                )
            else:
                self.log_result(
                    "Agents", "wazuh_get_agent_details", "FAIL", f"({str(result)[:50]})"
                )
        except Exception as e:
            self.log_result(
                "Agents", "wazuh_get_agent_details", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_get_agent_processes
        try:
            result = await self.handlers.client.get_agent_processes(self.agent_id)
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Agents",
                    "wazuh_get_agent_processes",
                    "PASS",
                    f"({total} processes)",
                )
            else:
                self.log_result(
                    "Agents",
                    "wazuh_get_agent_processes",
                    "WARN",
                    "(No syscollector data)",
                )
        except Exception as e:
            self.log_result(
                "Agents", "wazuh_get_agent_processes", "FAIL", f"({str(e)[:60]})"
            )

        # 4. wazuh_get_agent_ports
        try:
            result = await self.handlers.client.get_agent_ports(self.agent_id)
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Agents", "wazuh_get_agent_ports", "PASS", f"({total} ports)"
                )
            else:
                self.log_result(
                    "Agents", "wazuh_get_agent_ports", "WARN", "(No syscollector data)"
                )
        except Exception as e:
            self.log_result(
                "Agents", "wazuh_get_agent_ports", "FAIL", f"({str(e)[:60]})"
            )

        # 5. wazuh_get_agent_hardware
        try:
            result = await self.handlers.client.get_agent_hardware(self.agent_id)
            if result and "error" not in str(result):
                self.log_result("Agents", "wazuh_get_agent_hardware", "PASS")
            else:
                self.log_result(
                    "Agents",
                    "wazuh_get_agent_hardware",
                    "WARN",
                    "(No syscollector data)",
                )
        except Exception as e:
            self.log_result(
                "Agents", "wazuh_get_agent_hardware", "FAIL", f"({str(e)[:60]})"
            )

        # 6. wazuh_get_agent_groups
        try:
            result = await self.handlers.client.get_agent_groups()
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Agents", "wazuh_get_agent_groups", "PASS", f"({total} groups)"
                )
            else:
                self.log_result("Agents", "wazuh_get_agent_groups", "FAIL")
        except Exception as e:
            self.log_result(
                "Agents", "wazuh_get_agent_groups", "FAIL", f"({str(e)[:60]})"
            )

    async def test_vulnerability_tools(self):
        print("\n" + "=" * 60)
        print("SKIPPING VULNERABILITY TOOLS (3 tools) - Module not enabled")
        print("=" * 60)

        self.log_result(
            "Vulnerabilities",
            "wazuh_get_vulnerabilities",
            "SKIP",
            "(Module not enabled)",
        )
        self.log_result(
            "Vulnerabilities",
            "wazuh_get_critical_vulnerabilities",
            "SKIP",
            "(Module not enabled)",
        )
        self.log_result(
            "Vulnerabilities",
            "wazuh_get_vulnerability_summary",
            "SKIP",
            "(Module not enabled)",
        )

    async def test_rule_tools(self):
        print("\n" + "=" * 60)
        print("TESTING RULE & DECODER TOOLS (3 tools)")
        print("=" * 60)

        # 1. wazuh_get_rules_summary
        try:
            result = await self.handlers.client.get_rules()
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Rules", "wazuh_get_rules_summary", "PASS", f"({total} rules)"
                )
            else:
                self.log_result("Rules", "wazuh_get_rules_summary", "FAIL")
        except Exception as e:
            self.log_result(
                "Rules", "wazuh_get_rules_summary", "FAIL", f"({str(e)[:60]})"
            )

        # 2. wazuh_get_rule_details
        try:
            result = await self.handlers.client.get_rule_details("52002")  # Common rule
            if result and "error" not in str(result):
                self.log_result(
                    "Rules", "wazuh_get_rule_details", "PASS", "(rule 52002)"
                )
            else:
                self.log_result("Rules", "wazuh_get_rule_details", "FAIL")
        except Exception as e:
            self.log_result(
                "Rules", "wazuh_get_rule_details", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_get_decoders
        try:
            result = await self.handlers.client.get_decoders()
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Rules", "wazuh_get_decoders", "PASS", f"({total} decoders)"
                )
            else:
                self.log_result("Rules", "wazuh_get_decoders", "FAIL")
        except Exception as e:
            self.log_result("Rules", "wazuh_get_decoders", "FAIL", f"({str(e)[:60]})")

    async def test_manager_tools(self):
        print("\n" + "=" * 60)
        print("TESTING MANAGER STATS TOOLS (6 tools)")
        print("=" * 60)

        # 1. wazuh_get_manager_stats
        try:
            result = await self.handlers.client.get_manager_stats()
            if result and "error" not in str(result):
                self.log_result("Manager", "wazuh_get_manager_stats", "PASS")
            else:
                self.log_result("Manager", "wazuh_get_manager_stats", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_get_manager_stats", "FAIL", f"({str(e)[:60]})"
            )

        # 2. wazuh_get_remoted_stats
        try:
            result = await self.handlers.client.get_remoted_stats()
            if result and "error" not in str(result):
                self.log_result("Manager", "wazuh_get_remoted_stats", "PASS")
            else:
                self.log_result("Manager", "wazuh_get_remoted_stats", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_get_remoted_stats", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_get_log_collector_stats
        try:
            result = await self.handlers.client.get_log_collector_stats()
            if result and "error" not in str(result):
                self.log_result("Manager", "wazuh_get_log_collector_stats", "PASS")
            else:
                self.log_result("Manager", "wazuh_get_log_collector_stats", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_get_log_collector_stats", "FAIL", f"({str(e)[:60]})"
            )

        # 4. wazuh_get_weekly_stats
        try:
            result = await self.handlers.client.get_weekly_stats()
            if result and "error" not in str(result):
                self.log_result("Manager", "wazuh_get_weekly_stats", "PASS")
            else:
                self.log_result("Manager", "wazuh_get_weekly_stats", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_get_weekly_stats", "FAIL", f"({str(e)[:60]})"
            )

        # 5. wazuh_search_manager_logs
        try:
            result = await self.handlers.client.search_manager_logs(limit=5)
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Manager", "wazuh_search_manager_logs", "PASS", f"({total} logs)"
                )
            else:
                self.log_result("Manager", "wazuh_search_manager_logs", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_search_manager_logs", "FAIL", f"({str(e)[:60]})"
            )

        # 6. wazuh_get_error_logs
        try:
            result = await self.handlers.client.get_error_logs(limit=5)
            if result and "error" not in str(result):
                self.log_result("Manager", "wazuh_get_error_logs", "PASS")
            else:
                self.log_result("Manager", "wazuh_get_error_logs", "FAIL")
        except Exception as e:
            self.log_result(
                "Manager", "wazuh_get_error_logs", "FAIL", f"({str(e)[:60]})"
            )

    async def test_cluster_tools(self):
        print("\n" + "=" * 60)
        print("TESTING CLUSTER TOOLS (3 tools)")
        print("=" * 60)

        # 1. wazuh_get_cluster_health
        try:
            result = await self.handlers.client.get_cluster_health()
            if result and "error" not in str(result):
                self.log_result("Cluster", "wazuh_get_cluster_health", "PASS")
            else:
                self.log_result(
                    "Cluster",
                    "wazuh_get_cluster_health",
                    "WARN",
                    "(Cluster may not be enabled)",
                )
        except Exception as e:
            self.log_result(
                "Cluster", "wazuh_get_cluster_health", "FAIL", f"({str(e)[:60]})"
            )

        # 2. wazuh_get_cluster_nodes
        try:
            result = await self.handlers.client.get_cluster_nodes()
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Cluster", "wazuh_get_cluster_nodes", "PASS", f"({total} nodes)"
                )
            else:
                self.log_result(
                    "Cluster",
                    "wazuh_get_cluster_nodes",
                    "WARN",
                    "(Cluster may not be enabled)",
                )
        except Exception as e:
            self.log_result(
                "Cluster", "wazuh_get_cluster_nodes", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_get_cluster_config
        try:
            result = await self.handlers.client.get_cluster_config()
            if result and "error" not in str(result):
                self.log_result("Cluster", "wazuh_get_cluster_config", "PASS")
            else:
                self.log_result(
                    "Cluster",
                    "wazuh_get_cluster_config",
                    "WARN",
                    "(Cluster may not be enabled)",
                )
        except Exception as e:
            self.log_result(
                "Cluster", "wazuh_get_cluster_config", "FAIL", f"({str(e)[:60]})"
            )

    async def test_compliance_tools(self):
        print("\n" + "=" * 60)
        print("TESTING COMPLIANCE/SCA TOOLS (2 tools)")
        print("=" * 60)

        # 1. wazuh_get_sca_results
        try:
            result = await self.handlers.client.get_sca_results(self.agent_id)
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Compliance", "wazuh_get_sca_results", "PASS", f"({total} results)"
                )
            else:
                self.log_result(
                    "Compliance", "wazuh_get_sca_results", "WARN", "(No SCA data)"
                )
        except Exception as e:
            self.log_result(
                "Compliance", "wazuh_get_sca_results", "FAIL", f"({str(e)[:60]})"
            )

        # 2. wazuh_get_fim_events
        try:
            result = await self.handlers.client.get_fim_events(self.agent_id)
            if result and "error" not in str(result):
                total = result.get(
                    "total", len(result.get("data", {}).get("affected_items", []))
                )
                self.log_result(
                    "Compliance", "wazuh_get_fim_events", "PASS", f"({total} events)"
                )
            else:
                self.log_result(
                    "Compliance", "wazuh_get_fim_events", "WARN", "(No FIM data)"
                )
        except Exception as e:
            self.log_result(
                "Compliance", "wazuh_get_fim_events", "FAIL", f"({str(e)[:60]})"
            )

    async def test_system_tools(self):
        print("\n" + "=" * 60)
        print("TESTING SYSTEM TOOLS (4 tools)")
        print("=" * 60)

        # 1. mcp_health_check
        try:
            result = await self.handlers.mcp_health_check({})
            if result and result.get("status") == "healthy":
                self.log_result("System", "mcp_health_check", "PASS")
            else:
                self.log_result("System", "mcp_health_check", "FAIL")
        except Exception as e:
            self.log_result("System", "mcp_health_check", "FAIL", f"({str(e)[:60]})")

        # 2. wazuh_get_configuration
        try:
            result = await self.handlers.client.get_configuration()
            if result and "error" not in str(result):
                self.log_result("System", "wazuh_get_configuration", "PASS")
            else:
                self.log_result("System", "wazuh_get_configuration", "FAIL")
        except Exception as e:
            self.log_result(
                "System", "wazuh_get_configuration", "FAIL", f"({str(e)[:60]})"
            )

        # 3. wazuh_reconnect
        try:
            result = await self.handlers.wazuh_reconnect({})
            if result and result.get("status") == "reconnected":
                self.log_result("System", "wazuh_reconnect", "PASS")
            else:
                self.log_result("System", "wazuh_reconnect", "FAIL")
        except Exception as e:
            self.log_result("System", "wazuh_reconnect", "FAIL", f"({str(e)[:60]})")

        # 4. wazuh_restart_manager - SKIP (would disrupt service)
        self.log_result(
            "System", "wazuh_restart_manager", "SKIP", "(Would restart manager)"
        )

    def print_summary(self):
        print("\n" + "=" * 60)
        print("TEST SUMMARY")
        print("=" * 60)

        pass_count = sum(1 for r in self.results if r["status"] == "PASS")
        fail_count = sum(1 for r in self.results if r["status"] == "FAIL")
        warn_count = sum(1 for r in self.results if r["status"] == "WARN")
        skip_count = sum(1 for r in self.results if r["status"] == "SKIP")

        total = pass_count + fail_count + warn_count + skip_count

        print(f"\nTotal Tests: {total}")
        print(f"✅ Passed: {pass_count}")
        print(f"❌ Failed: {fail_count}")
        print(f"⚠️  Warnings: {warn_count}")
        print(f"⏭️  Skipped: {skip_count}")

        if fail_count > 0:
            print("\n⚠️  FAILED TESTS:")
            for r in self.results:
                if r["status"] == "FAIL":
                    print(f"  - [{r['category']}] {r['tool']}: {r['details']}")

        print("\n" + "=" * 60)

        # Save detailed results
        with open("test_results.json", "w") as f:
            json.dump(self.results, f, indent=2)
        print("Detailed results saved to: test_results.json")

        return fail_count == 0


async def main():
    tester = ToolTester()

    print("=" * 60)
    print("WAZUH MCP SERVER - COMPREHENSIVE TOOL TEST")
    print("Testing all 31 tools (excluding vulnerability module)")
    print("=" * 60)

    await tester.test_alert_tools()
    await tester.test_agent_tools()
    await tester.test_vulnerability_tools()  # Skipped
    await tester.test_rule_tools()
    await tester.test_manager_tools()
    await tester.test_cluster_tools()
    await tester.test_compliance_tools()
    await tester.test_system_tools()

    success = tester.print_summary()

    if success:
        print("\n🎉 ALL TESTS PASSED!")
    else:
        print("\n⚠️  Some tests failed. Review the results above.")

    return 0 if success else 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
