import httpx
import ssl
from typing import Any, Dict, List, Optional, cast

from app.logging_config import get_logger


class WazuhClient:
    def __init__(
        self,
        wazuh_url: str,
        username: str,
        password: str,
        timeout: int = 30,
        verify_ssl: bool = False,
        ca_bundle: Optional[str] = None,
    ):
        self.wazuh_url = wazuh_url.rstrip("/")
        self.username = username
        self.password = password
        self.token = None
        self.timeout = timeout
        self.logger = get_logger("wazuh-client")

        # Create client with connection limits to prevent hanging
        limits = httpx.Limits(max_connections=5, max_keepalive_connections=2)
        ssl_context = None
        if ca_bundle:
            ssl_context = ssl.create_default_context(cafile=ca_bundle)
        self.client = httpx.AsyncClient(
            verify=ssl_context if ssl_context else verify_ssl,
            timeout=timeout,
            limits=limits,
            http2=False,  # Disable HTTP/2 which can cause issues with some servers
        )

    async def authenticate(self):
        url = f"{self.wazuh_url}/security/user/authenticate"
        self.logger.info("wazuh_auth_start", url=url)
        try:
            response = await self.client.get(url, auth=(self.username, self.password))
            response.raise_for_status()
            data = response.json()
            self.token = data.get("data", {}).get("token")
            self.logger.info("wazuh_auth_success")
            return True
        except httpx.TimeoutException as e:
            self.logger.error("wazuh_auth_timeout", error=str(e), timeout=self.timeout)
            return False
        except httpx.HTTPError as e:
            self.logger.error("wazuh_auth_failed", error=str(e))
            return False
        except Exception as e:
            self.logger.error("wazuh_auth_error", error=str(e))
            return False

    async def _request_with_retry(self, method: str, url: str, **kwargs):
        """Make HTTP request with automatic re-auth on 401."""
        if not self.token:
            await self.authenticate()

        headers = kwargs.get("headers", {})
        headers["Authorization"] = f"Bearer {self.token}"
        kwargs["headers"] = headers

        try:
            response = await self.client.request(method, url, **kwargs)
            response.raise_for_status()
            return response
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 401:  # Token expired
                self.logger.warning("wazuh_token_expired")
                await self.authenticate()
                headers["Authorization"] = f"Bearer {self.token}"
                response = await self.client.request(method, url, **kwargs)
                response.raise_for_status()
                return response
            else:
                raise

    async def get_agents(self):
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/agents"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            agents = response.json().get("data", {}).get("affected_items", [])
            return {"total": len(agents), "agents": agents}
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agents_failed", error=str(e))
            return {"total": 0, "agents": []}

    async def restart_manager(self):
        """Restart the Wazuh manager"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/restart"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.put(url, headers=headers)
            response.raise_for_status()
            self.logger.info("wazuh_restart_manager_ok")
            return True
        except httpx.HTTPError as e:
            self.logger.error("wazuh_restart_manager_failed", error=str(e))
            return False

    async def check_api(self):
        """Check if Wazuh API is accessible"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/?pretty=true"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return True
        except httpx.HTTPError as e:
            self.logger.error("wazuh_api_check_failed", error=str(e))
            return False

    async def check_indexer(self):
        """Check if Wazuh Indexer is accessible"""
        # Note: This checks the indexer via the Wazuh API
        # The actual indexer health is checked through OpenSearch client in es_client.py
        try:
            if not self.token:
                await self.authenticate()
            # Check if we can reach any indexer-related endpoint
            url = f"{self.wazuh_url}/manager/info"
            headers = {"Authorization": f"Bearer {self.token}"}
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return True
        except Exception as e:
            self.logger.error("wazuh_indexer_check_failed", error=str(e))
            return False

    # =========================================================================
    # AGENT DETAILS (NEW)
    # =========================================================================

    async def get_agent_details(self, agent_id: str):
        """Get detailed info about a specific agent"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/agents"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"agents_list": agent_id}
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            affected_items = data.get("affected_items", [])
            if affected_items:
                return affected_items[0]
            else:
                return {"error": f"Agent {agent_id} not found"}
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agent_details_failed", error=str(e))
            return {"error": str(e)}

    async def get_agent_processes(self, agent_id: str, limit: int = 100):
        """Get running processes on an agent (syscollector)"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/syscollector/{agent_id}/processes"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"limit": limit}
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "processes": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agent_processes_failed", error=str(e))
            return {"total": 0, "processes": [], "error": str(e)}

    async def get_agent_ports(self, agent_id: str):
        """Get open ports on an agent (syscollector)"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/syscollector/{agent_id}/ports"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "ports": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agent_ports_failed", error=str(e))
            return {"total": 0, "ports": [], "error": str(e)}

    async def get_agent_hardware(self, agent_id: str):
        """Get hardware info for an agent (syscollector)"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/syscollector/{agent_id}/hardware"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agent_hardware_failed", error=str(e))
            return {"error": str(e)}

    async def get_agent_groups(self):
        """Get all agent groups"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/groups"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "groups": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_agent_groups_failed", error=str(e))
            return {"total": 0, "groups": [], "error": str(e)}

    # =========================================================================
    # VULNERABILITIES (NEW)
    # =========================================================================

    async def get_vulnerabilities(
        self, agent_id: str, severity: Optional[str] = None, limit: int = 50
    ):
        """Get vulnerabilities for an agent"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/vulnerability/{agent_id}"
        headers = {"Authorization": f"Bearer {self.token}"}
        params: Dict[str, Any] = {"limit": limit}
        if severity:
            params["severity"] = severity
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "vulnerabilities": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_vulnerabilities_failed", error=str(e))
            return {"total": 0, "vulnerabilities": [], "error": str(e)}

    async def get_critical_vulnerabilities(self, limit: int = 100):
        """Get critical vulnerabilities across all agents"""
        if not self.token:
            await self.authenticate()
        # Query all agents first
        agents = await self.get_agents()
        all_vulns: List[Dict[str, Any]] = []
        agents_list = cast(List[Dict[str, Any]], agents.get("agents", []))
        for agent in agents_list[:10]:  # Limit to 10 agents
            agent_id = agent.get("id")
            if agent_id:
                vulns = await self.get_vulnerabilities(
                    agent_id, severity="Critical", limit=20
                )
                vulns_list = cast(
                    List[Dict[str, Any]], vulns.get("vulnerabilities", [])
                )
                for v in vulns_list:
                    v["agent_id"] = agent_id
                    v["agent_name"] = agent.get("name")
                    all_vulns.append(v)
        return {"total": len(all_vulns), "vulnerabilities": all_vulns[:limit]}

    async def get_vulnerability_summary(self):
        """Get vulnerability statistics"""
        if not self.token:
            await self.authenticate()
        agents = await self.get_agents()
        summary = {"total_agents": agents.get("total", 0), "vulnerability_counts": {}}
        # Get sample from first agent
        if agents.get("agents"):
            agent_id = agents["agents"][0].get("id")
            vulns = await self.get_vulnerabilities(agent_id, limit=100)
            summary["sample_agent"] = agent_id
            summary["sample_count"] = vulns.get("total", 0)
        return summary

    # =========================================================================
    # RULES & DECODERS (NEW)
    # =========================================================================

    async def get_rules(self, level: Optional[int] = None, limit: int = 100):
        """Get security detection rules"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/rules"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"limit": limit}
        if level:
            params["level"] = level
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "rules": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_rules_failed", error=str(e))
            return {"total": 0, "rules": [], "error": str(e)}

    async def get_rule_details(self, rule_id: str):
        """Get details for a specific rule"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/rules"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"rule_ids": rule_id}
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            items = data.get("affected_items", [])
            return items[0] if items else {"error": "Rule not found"}
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_rule_details_failed", error=str(e))
            return {"error": str(e)}

    async def get_decoders(self, limit: int = 100):
        """Get log decoders"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/decoders"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"limit": limit}
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "decoders": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_decoders_failed", error=str(e))
            return {"total": 0, "decoders": [], "error": str(e)}

    # =========================================================================
    # MANAGER STATS (NEW)
    # =========================================================================

    async def get_manager_stats(self):
        """Get analysis daemon statistics"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/stats/analysisd"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_manager_stats_failed", error=str(e))
            return {"error": str(e)}

    async def get_remoted_stats(self):
        """Get remote daemon statistics"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/stats/remoted"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_remoted_stats_failed", error=str(e))
            return {"error": str(e)}

    async def get_log_collector_stats(self):
        """Get log collector statistics"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/stats/logcollector"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_log_collector_stats_failed", error=str(e))
            return {"error": str(e)}

    async def get_weekly_stats(self):
        """Get weekly statistics"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/stats/weekly"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_weekly_stats_failed", error=str(e))
            return {"error": str(e)}

    async def search_manager_logs(
        self, query: Optional[str] = None, level: Optional[str] = None, limit: int = 100
    ):
        """Search manager logs"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/logs"
        headers = {"Authorization": f"Bearer {self.token}"}
        params: Dict[str, Any] = {"limit": limit}
        if level:
            params["level"] = level
        if query:
            params["search"] = query
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "logs": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_search_manager_logs_failed", error=str(e))
            return {"total": 0, "logs": [], "error": str(e)}

    async def get_error_logs(self, limit: int = 50):
        """Get error logs"""
        return await self.search_manager_logs(level="error", limit=limit)

    # =========================================================================
    # CLUSTER (NEW)
    # =========================================================================

    async def get_cluster_health(self):
        """Get cluster health status"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/cluster/healthcheck"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_cluster_health_failed", error=str(e))
            return {"error": str(e), "cluster_enabled": False}

    async def get_cluster_nodes(self):
        """Get cluster nodes"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/cluster/nodes"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "nodes": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_cluster_nodes_failed", error=str(e))
            return {"total": 0, "nodes": [], "error": str(e)}

    async def get_cluster_config(self):
        """Get cluster configuration"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/cluster/local/config"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_cluster_config_failed", error=str(e))
            return {"error": str(e)}

    # =========================================================================
    # COMPLIANCE / SCA / FIM (NEW)
    # =========================================================================

    async def get_sca_results(self, agent_id: str):
        """Get Security Configuration Assessment results"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/sca/{agent_id}"
        headers = {"Authorization": f"Bearer {self.token}"}
        try:
            response = await self.client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "sca_results": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_sca_results_failed", error=str(e))
            return {"total": 0, "sca_results": [], "error": str(e)}

    async def get_fim_events(self, agent_id: str, limit: int = 100):
        """Get File Integrity Monitoring events"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/syscheck/{agent_id}"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {"limit": limit}
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json().get("data", {})
            return {
                "total": data.get("total_affected_items", 0),
                "fim_events": data.get("affected_items", []),
            }
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_fim_events_failed", error=str(e))
            return {"total": 0, "fim_events": [], "error": str(e)}

    async def get_configuration(self, section: Optional[str] = None):
        """Get manager configuration"""
        if not self.token:
            await self.authenticate()
        url = f"{self.wazuh_url}/manager/configuration"
        headers = {"Authorization": f"Bearer {self.token}"}
        params = {}
        if section:
            params["section"] = section
        try:
            response = await self.client.get(url, headers=headers, params=params)
            response.raise_for_status()
            return response.json().get("data", {})
        except httpx.HTTPError as e:
            self.logger.error("wazuh_get_configuration_failed", error=str(e))
            return {"error": str(e)}

    async def close(self):
        """Close the httpx client"""
        await self.client.aclose()
