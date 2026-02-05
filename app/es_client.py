import asyncio
import time
import urllib3
from opensearchpy import OpenSearch

from app.audit import get_current_audit_id
from app.audit_sqlite import audit_store
from app.config import settings

def get_client():
    auth = None
    if settings.OPENSEARCH_USER and settings.OPENSEARCH_PASS:
        auth = (settings.OPENSEARCH_USER, settings.OPENSEARCH_PASS)
    verify_certs = settings.WAZUH_VERIFY_SSL
    ca_certs = settings.OPENSEARCH_CA_BUNDLE or settings.WAZUH_CA_BUNDLE

    # Disable warnings only when verification is off
    if not verify_certs:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    client = OpenSearch(
        hosts=[settings.OPENSEARCH_HOST],
        http_auth=auth,
        use_ssl=True,
        verify_certs=verify_certs,
        ca_certs=ca_certs,
        ssl_show_warn=not verify_certs,
        timeout=30,
        max_retries=2,
        retry_on_timeout=True
    )
    return client

client = get_client()

def validate_query(indices: str, body: dict):
    # OpenSearch / Elasticsearch validate API; in OpenSearch use _validate/query with explain
    resp = client.transport.perform_request("GET", f"/{indices}/_validate/query", params={"explain": "true"}, body=body)
    return resp

def execute_query(indices: str, body: dict):
    audit_id = get_current_audit_id()
    start = time.time()
    error = None
    response: dict = {}
    try:
        response = client.search(index=indices, body=body)
        return response
    except Exception as e:
        error = str(e)
        raise
    finally:
        if audit_id and settings.AUDIT_ENABLED and audit_store:
            duration_ms = int((time.time() - start) * 1000)
            audit_store.record_indexer_call(
                audit_id=audit_id,
                indices=indices,
                dsl=body,
                response=response,
                duration_ms=duration_ms,
                error=error,
            )


async def execute_query_async(indices: str, body: dict):
    return await asyncio.to_thread(execute_query, indices, body)


