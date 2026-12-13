from __future__ import annotations

import os
from dataclasses import dataclass

import jwt
from jwt import InvalidTokenError


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    subject: str


def verify_bearer(value: str | None) -> Principal | None:
    secret = os.getenv("MCP_JWT_SECRET", "")
    if len(secret) < 32:
        return None
    if not value or not value.startswith("Bearer "):
        return None
    try:
        claims = jwt.decode(value[7:], secret, algorithms=["HS256"],
                            issuer=os.environ["MCP_JWT_ISSUER"], audience=os.environ["MCP_JWT_AUDIENCE"],
                            options={"require": ["exp", "iat", "sub", "tenant_id", "iss", "aud"]})
    except (InvalidTokenError, KeyError):
        return None
    tenant_id, subject = claims.get("tenant_id"), claims.get("sub")
    if not isinstance(tenant_id, str) or not tenant_id.strip() or not isinstance(subject, str) or not subject.strip():
        return None
    return Principal(tenant_id=tenant_id, subject=subject)
