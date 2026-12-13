from __future__ import annotations

import hmac
import json
import logging
import os
import secrets
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field, model_validator

from .catalog import Catalog
from .safety import PROMPT_VERSION
from .workflow import explain_finding

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
logger = logging.getLogger("security_auditor.assistant")
app = FastAPI(title="Security Auditor Advisory Assistant", version="0.1.0", docs_url=None, redoc_url=None)


class ExplainRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding: dict[str, Any] = Field(max_length=40)

    @model_validator(mode="after")
    def bound_payload(self):
        if len(json.dumps(self.finding, ensure_ascii=True).encode("utf-8")) > 125_000:
            raise ValueError("finding context exceeds the 125 KB limit")
        return self


@app.get("/health")
def health():
    return {"status": "ok", "promptVersion": PROMPT_VERSION}


@app.post("/v1/explain")
def explain(request: ExplainRequest, authorization: str | None = Header(default=None)):
    expected = os.getenv("AI_ASSISTANT_TOKEN", "")
    supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if not expected or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Invalid service credentials.")
    request_id = secrets.token_hex(8)
    try:
        result = explain_finding(request.finding, Catalog.load())
        logger.info("AI explanation completed request_id=%s model=%s prompt=%s sources=%d", request_id, result["model"], PROMPT_VERSION, len(result["sources"]))
        return result
    except Exception as exc:
        logger.warning("AI explanation unavailable request_id=%s error_type=%s", request_id, type(exc).__name__)
        raise HTTPException(status_code=503, detail="Advisory explanation is unavailable. Deterministic findings are unchanged.") from exc


def run():
    import uvicorn
    uvicorn.run("security_assistant.api:app", host=os.getenv("AI_ASSISTANT_HOST", "127.0.0.1"),
                port=int(os.getenv("AI_ASSISTANT_PORT", "8091")), log_level=os.getenv("LOG_LEVEL", "info"))
