"""
Audit Trail - Operator-grade logging for forensic replay.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import uuid
from contextvars import ContextVar
from typing import Any, Optional

from app.config import settings

current_audit_id: ContextVar[Optional[str]] = ContextVar("audit_id", default=None)


def generate_audit_id() -> str:
    return str(uuid.uuid4())


def get_current_audit_id() -> Optional[str]:
    return current_audit_id.get()


def set_current_audit_id(audit_id: str) -> None:
    current_audit_id.set(audit_id)


def redact_sensitive_data(data: Any) -> Any:
    if isinstance(data, dict):
        result = {}
        for key, value in data.items():
            key_lower = key.lower()
            is_sensitive = any(
                pattern in key_lower for pattern in settings.AUDIT_SENSITIVE_PATTERNS
            ) or key in settings.AUDIT_REDACT_FIELDS
            if is_sensitive:
                result[key] = "[REDACTED]"
            else:
                result[key] = redact_sensitive_data(value)
        return result
    if isinstance(data, list):
        return [redact_sensitive_data(item) for item in data]
    if isinstance(data, str):
        if re.search(r"bearer\\s+\\S+", data, re.IGNORECASE):
            return re.sub(r"(bearer\\s+)\\S+", r"\\1[REDACTED]", data, flags=re.IGNORECASE)
        return data
    return data


def compress_data(data: Any) -> tuple[bytes, str, bool]:
    json_str = json.dumps(data, default=str)
    json_bytes = json_str.encode("utf-8")
    sha256 = hashlib.sha256(json_bytes).hexdigest()

    compressed = gzip.compress(json_bytes, compresslevel=6)
    truncated = False
    if len(compressed) > settings.AUDIT_MAX_COMPRESSED_BYTES:
        truncated = True
        truncation_msg = json.dumps(
            {
                "__truncated__": True,
                "__original_size__": len(json_bytes),
                "__sha256__": sha256,
            }
        ).encode("utf-8")
        compressed = gzip.compress(truncation_msg, compresslevel=6)

    return compressed, sha256, truncated


def decompress_data(compressed: bytes) -> Any:
    return json.loads(gzip.decompress(compressed).decode("utf-8"))
