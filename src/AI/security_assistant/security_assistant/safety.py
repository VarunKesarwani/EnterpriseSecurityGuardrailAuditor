from __future__ import annotations

import re
import json
from typing import Any

PROMPT_VERSION = "security-advisory-v1"
MAX_FIELD_LENGTH = 4000

_SECRET_PATTERNS = [
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----.*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", re.I | re.S),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|Bearer\s+[A-Za-z0-9._~-]{16,})\b", re.I),
    re.compile(r"(?i)(\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;}]+)"),
    re.compile(r"(?i)(https?://)[^/@\s:]+:[^/@\s]+@"),
]


def redact(value: Any) -> Any:
    """Bound and redact untrusted finding values before they enter model context."""
    if isinstance(value, dict):
        clean = {}
        for key, item in list(value.items())[:80]:
            name = str(key)[:100]
            if re.search(r"(?i)(secret|password|passwd|token|credential|private.?key)", name):
                clean[name] = "[REDACTED]"
            else:
                clean[name] = redact(item)
        return clean
    if isinstance(value, list):
        return [redact(item) for item in value[:80]]
    if isinstance(value, str):
        result = value[:MAX_FIELD_LENGTH]
        for pattern in _SECRET_PATTERNS:
            if pattern.groups:
                result = pattern.sub(lambda match: (match.group(1) or "") + "[REDACTED]", result)
            else:
                result = pattern.sub("[REDACTED]", result)
        return result
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:MAX_FIELD_LENGTH]


def _evidence_at_path(value: Any, pointer: str | None) -> Any:
    if not pointer or not pointer.startswith("/"):
        return None
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return None
    tokens = pointer.split("/")[1:]
    if tokens and tokens[0] == "attributes":
        tokens = tokens[1:]
    for raw in tokens:
        token = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(value, dict) and token in value:
            value = value[token]
        elif isinstance(value, list) and token.isdecimal() and int(token) < len(value):
            value = value[int(token)]
        else:
            return None
    return value


def minimal_finding(payload: dict[str, Any], rule: dict[str, Any] | None) -> dict[str, Any]:
    metadata = (rule or {}).get("metadata") or {}
    remediation = (rule or {}).get("remediation") or {}
    evidence_path = ((rule or {}).get("detection") or {}).get("evidencePath")
    selected_evidence = _evidence_at_path(payload.get("evidence"), evidence_path)
    reduced = {
        "id": payload.get("id"), "ruleId": payload.get("ruleId"),
        "ruleVersion": (rule or {}).get("version", payload.get("ruleVersion")),
        "title": metadata.get("name", "Finding explanation"),
        "severity": metadata.get("severity", "unknown"),
        "description": metadata.get("description", ""),
        "rationale": metadata.get("rationale", ""),
        "remediation": remediation.get("guidance", ""),
        "resourceId": payload.get("resourceId"),
        "evidence": selected_evidence, "evidencePath": evidence_path,
    }
    return redact(reduced)
