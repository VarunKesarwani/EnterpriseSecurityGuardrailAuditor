from __future__ import annotations

import asyncio
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from .scanner import GuardrailScanner
from .store import ScanStore


REPOSITORY_ROOT = Path(os.getenv("SECURITY_AUDITOR_REPO_ROOT", Path(__file__).resolve().parents[3])).resolve()
DATABASE_PATH = Path(os.getenv("SECURITY_AUDITOR_DB", REPOSITORY_ROOT / "data" / "security-auditor.db"))
scanner = GuardrailScanner(REPOSITORY_ROOT)
store = ScanStore(DATABASE_PATH)
app = FastAPI(title="Enterprise Security Guardrail Auditor", version="0.1.0")


class ScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    format: str = Field(pattern="^(terraform|cloudformation)$")
    source: str = Field(min_length=1, max_length=100_000)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern="^(Approved|Rejected)$")
    reason: str = Field(min_length=1, max_length=1000)
    reviewer: str = Field(min_length=1, max_length=120)


class ExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: dict[str, Any] = Field(max_length=40)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "database": "sqlite", "baselineVersion": scanner.baseline_version}


@app.get("/api/demo/config")
def demo_config() -> dict[str, Any]:
    return {
        "aiConfigured": bool(os.getenv("AI_ASSISTANT_URL") and os.getenv("AI_ASSISTANT_TOKEN")),
        "model": os.getenv("AI_MODEL", "Configured LangChain provider"),
        "database": "SQLite",
    }


@app.post("/api/demo/scan")
def create_scan(request: ScanRequest) -> dict[str, Any]:
    try:
        scan = scanner.scan(request.format, request.source)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.save_scan(request.format, scan)
    return scan


@app.get("/api/demo/scans")
def list_scans(limit: int = 12) -> list[dict[str, Any]]:
    return store.list_scans(max(1, min(limit, 50)))


@app.get("/api/demo/scans/{scan_id}")
def get_scan(scan_id: str) -> dict[str, Any]:
    result = store.get_scan(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return result


@app.post("/api/demo/findings/{finding_id}/review")
def review_finding(finding_id: str, request: ReviewRequest) -> dict[str, str]:
    if not request.reason.strip() or not request.reviewer.strip():
        raise HTTPException(status_code=422, detail="Reviewer and decision reason are required.")
    review = store.record_review(finding_id, request.decision, request.reviewer.strip(), request.reason.strip())
    if review is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    return review


def _ask_assistant(finding: dict[str, Any]) -> dict[str, Any]:
    base_url = os.getenv("AI_ASSISTANT_URL", "").rstrip("/")
    token = os.getenv("AI_ASSISTANT_TOKEN", "")
    if not base_url or not token:
        raise HTTPException(status_code=503, detail="Configure AI_ASSISTANT_URL and AI_ASSISTANT_TOKEN to enable the LangChain assistant.")
    payload = json.dumps({"finding": finding}).encode("utf-8")
    request = urllib.request.Request(
        base_url + "/v1/explain", data=payload, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 503):
            raise HTTPException(status_code=503, detail="LangChain advisory service is unavailable; deterministic scan results are unchanged.") from exc
        raise HTTPException(status_code=502, detail="LangChain assistant request failed.") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise HTTPException(status_code=503, detail="Could not reach the LangChain advisory service.") from exc


@app.post("/api/demo/ai/explain")
async def explain_finding(request: ExplainRequest) -> dict[str, Any]:
    finding_id = request.finding.get("id")
    if not isinstance(finding_id, str):
        raise HTTPException(status_code=422, detail="A stored finding id is required.")
    finding = store.get_finding(finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found. Run a scan before requesting an explanation.")
    return await asyncio.to_thread(_ask_assistant, finding)


web_root = REPOSITORY_ROOT / "src" / "API" / "SecurityAuditor.API" / "wwwroot"
if web_root.is_dir():
    app.mount("/", StaticFiles(directory=web_root, html=True), name="dashboard")


def run() -> None:
    import uvicorn

    uvicorn.run("security_auditor_api.app:app", host="127.0.0.1", port=int(os.getenv("SECURITY_AUDITOR_API_PORT", "5080")), reload=False)
