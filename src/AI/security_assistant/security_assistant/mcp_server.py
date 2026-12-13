from __future__ import annotations

import os
from typing import Any

from mcp.server.fastmcp import FastMCP

from .auth import verify_bearer
from .catalog import Catalog

mcp = FastMCP("Security Rules", instructions=("Read-only access to the checked-in, versioned AWS security rules and approved CIS mappings. "
                                              "Never execute policies, access repositories, or mutate rules/findings."))


def _catalog() -> Catalog:
    return Catalog.load()


@mcp.tool()
def search_rules(query: str, limit: int = 10) -> dict[str, Any]:
    """Search the active AWS baseline by rule ID, description, rationale, or remediation guidance."""
    if not query.strip() or len(query) > 500:
        raise ValueError("query must contain 1-500 characters")
    limit = max(1, min(limit, 25))
    catalog = _catalog()
    terms = {term.lower() for term in query.split() if len(term) > 1}
    matches = []
    for rule in catalog.rules:
        text = " ".join(str(v) for v in (rule.get("ruleId"), rule.get("metadata"), rule.get("remediation"))).lower()
        score = sum(term in text for term in terms)
        if score:
            matches.append((score, rule))
    matches.sort(key=lambda item: (-item[0], str(item[1].get("ruleId"))))
    return {"baseline": f"{catalog.baseline_id}@{catalog.baseline_version}", "rules": [_public_rule(rule) for _, rule in matches[:limit]]}


@mcp.tool()
def get_rule(rule_id: str, version: str | None = None) -> dict[str, Any] | None:
    """Get one versioned rule with condition, evidence path, source, and approved remediation."""
    if len(rule_id) > 100:
        raise ValueError("rule_id is too long")
    rule = _catalog().rule(rule_id, version)
    return _public_rule(rule) if rule else None


@mcp.tool()
def get_control(control_id: str, framework_id: str = "cis-aws-foundations", version: str = "5.0.0") -> dict[str, Any] | None:
    """Retrieve a control from the checked-in partial CIS AWS Foundations catalog."""
    if len(control_id) > 100:
        raise ValueError("control_id is too long")
    catalog = _catalog()
    control = catalog.control(control_id, framework_id, version)
    return {"control": control, "catalogSource": "compliance/cis/aws-foundations-5.0.0.json",
            "coverageScope": "partial"} if control else None


@mcp.tool()
def get_approved_mappings(rule_id: str | None = None, control_id: str | None = None) -> dict[str, Any]:
    """List reviewed, approved rule-to-control mappings; pending rows are never presented as approved."""
    catalog = _catalog()
    values = [mapping for mapping in catalog.mappings
              if mapping.get("reviewStatus") == "approved"
              and (rule_id is None or mapping.get("ruleId") == rule_id)
              and (control_id is None or mapping.get("controlId") == control_id)]
    return {"mappingSet": f"{catalog.mapping_set_id}@{catalog.mapping_version}",
            "framework": f"{catalog.framework_id}@{catalog.framework_version}", "mappings": values}


@mcp.tool()
def get_risk_model() -> dict[str, Any]:
    """Explain the demo's deterministic risk index; this tool does not calculate or alter scan results."""
    return {"modelVersion": "risk-v1", "semantics": "capped sum of deterministic severity weights; not breach probability",
            "weights": {"critical": 35, "high": 20, "medium": 10, "low": 4, "informational": 1},
            "cap": 100, "source": "src/API/SecurityAuditor.API/DemoWorkflow.cs"}


def _public_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {"ruleId": rule.get("ruleId"), "version": rule.get("version"), "status": rule.get("status"),
            "metadata": rule.get("metadata"), "scope": rule.get("scope"), "detection": rule.get("detection"),
            "complianceMappings": rule.get("complianceMappings"), "remediation": rule.get("remediation"),
            "source": "rules/aws/baseline.v1.0.4.json"}


def run():
    transport = os.getenv("MCP_TRANSPORT", "stdio")
    if transport == "stdio":
        mcp.run(transport="stdio")
    elif transport == "streamable-http":
        # Require an authenticated tenant principal before MCP handles each HTTP request.
        from starlette.middleware.base import BaseHTTPMiddleware
        from starlette.responses import JSONResponse

        class TenantAuthMiddleware(BaseHTTPMiddleware):
            async def dispatch(self, request, call_next):
                principal = verify_bearer(request.headers.get("authorization"))
                if principal is None:
                    return JSONResponse({"error": "valid tenant-scoped bearer token required"}, status_code=401)
                request.state.tenant_id = principal.tenant_id
                request.state.subject = principal.subject
                return await call_next(request)

        from starlette.middleware import Middleware
        app = mcp.streamable_http_app()
        app.add_middleware(TenantAuthMiddleware)
        import uvicorn
        uvicorn.run(app, host=os.getenv("MCP_HOST", "127.0.0.1"), port=int(os.getenv("MCP_PORT", "8092")))
    else:
        raise ValueError("MCP_TRANSPORT must be stdio or streamable-http")
