from __future__ import annotations

import json
import mimetypes
import os
import re
import urllib.error
import urllib.request
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from .scanner import GuardrailScanner
from .store import ScanStore


REPOSITORY_ROOT = Path(os.getenv("SECURITY_AUDITOR_REPO_ROOT", Path(__file__).resolve().parents[3])).resolve()
DATABASE_PATH = Path(os.getenv("SECURITY_AUDITOR_DB", REPOSITORY_ROOT / "data" / "security-auditor.db"))
WEB_ROOT = REPOSITORY_ROOT / "src" / "API" / "SecurityAuditor.API" / "wwwroot"
scanner = GuardrailScanner(REPOSITORY_ROOT)
store = ScanStore(DATABASE_PATH)


class ApiHandler(BaseHTTPRequestHandler):
    server_version = "SecurityAuditorAPI/0.1"

    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        if path == "/health":
            return self._json(HTTPStatus.OK, {"status": "ok", "database": "sqlite", "baselineVersion": scanner.baseline_version})
        if path == "/api/demo/config":
            return self._json(HTTPStatus.OK, {
                "aiConfigured": bool(os.getenv("AI_ASSISTANT_URL") and os.getenv("AI_ASSISTANT_TOKEN")),
                "model": os.getenv("AI_MODEL", "Configured LangChain provider"),
                "database": "SQLite",
            })
        if path == "/api/demo/scans":
            return self._json(HTTPStatus.OK, store.list_scans(12))
        match = re.fullmatch(r"/api/demo/scans/([0-9a-fA-F-]{36})", path)
        if match:
            scan = store.get_scan(match.group(1))
            return self._json(HTTPStatus.OK if scan else HTTPStatus.NOT_FOUND,
                              scan or {"detail": "Scan not found."})
        return self._static(path)

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
            path = urlsplit(self.path).path
            if path == "/api/demo/scan":
                source_format = payload.get("format")
                source = payload.get("source")
                if source_format not in {"terraform", "cloudformation"}:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "Format must be terraform or cloudformation."})
                result = scanner.scan(source_format, source)
                store.save_scan(source_format, result)
                return self._json(HTTPStatus.OK, result)
            match = re.fullmatch(r"/api/demo/findings/([0-9a-fA-F-]{36})/review", path)
            if match:
                decision, reason, reviewer = payload.get("decision"), payload.get("reason"), payload.get("reviewer")
                if decision not in {"Approved", "Rejected"}:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "Decision must be Approved or Rejected."})
                if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "A review reason of 1–1000 characters is required."})
                if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 120:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "Reviewer name is required."})
                review = store.record_review(match.group(1), decision, reviewer.strip(), reason.strip())
                return self._json(HTTPStatus.OK if review else HTTPStatus.NOT_FOUND,
                                  review or {"error": "Finding not found."})
            if path == "/api/demo/ai/explain":
                finding_id = (payload.get("finding") or {}).get("id")
                if not isinstance(finding_id, str):
                    return self._json(HTTPStatus.BAD_REQUEST, {"detail": "A stored finding id is required."})
                finding = store.get_finding(finding_id)
                if finding is None:
                    return self._json(HTTPStatus.NOT_FOUND, {"detail": "Finding not found. Run a scan before requesting an explanation."})
                try:
                    explanation = self._ask_assistant(finding)
                    return self._json(HTTPStatus.OK, explanation)
                except (RuntimeError, urllib.error.URLError, TimeoutError) as exc:
                    return self._json(HTTPStatus.SERVICE_UNAVAILABLE, {"detail": str(exc)})
            return self._json(HTTPStatus.NOT_FOUND, {"detail": "Route not found."})
        except ValueError as exc:
            return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "detail": str(exc)})
        except Exception:
            return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"detail": "The request could not be completed."})

    def do_PATCH(self) -> None:
        try:
            payload = self._read_json()
            match = re.fullmatch(r"/api/demo/findings/([0-9a-fA-F-]{36})/remediation", urlsplit(self.path).path)
            if not match:
                return self._json(HTTPStatus.NOT_FOUND, {"detail": "Route not found."})
            status = payload.get("status")
            actor = payload.get("actor")
            reason = payload.get("reason")
            expires_at = payload.get("expiresAt")
            if status not in {"Open", "In Progress", "Resolved", "Accepted Risk", "Suppressed"}:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "Unsupported remediation status."})
            if not isinstance(reason, str) or not reason.strip() or len(reason) > 1000:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "A remediation reason of 1–1000 characters is required."})
            if not isinstance(actor, str) or not actor.strip() or len(actor) > 120:
                return self._json(HTTPStatus.BAD_REQUEST, {"error": "An actor name is required."})
            if expires_at is not None:
                if status not in {"Accepted Risk", "Suppressed"} or not isinstance(expires_at, str):
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "Expiry is supported only for accepted risk or suppressed findings."})
                try:
                    from datetime import date
                    date.fromisoformat(expires_at)
                except ValueError:
                    return self._json(HTTPStatus.BAD_REQUEST, {"error": "Expiry must be an ISO date (YYYY-MM-DD)."})
            workflow = store.set_remediation(match.group(1), status, actor.strip(), reason.strip(), expires_at)
            return self._json(HTTPStatus.OK if workflow else HTTPStatus.NOT_FOUND,
                              workflow or {"error": "Finding not found."})
        except ValueError as exc:
            return self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc), "detail": str(exc)})
        except Exception:
            return self._json(HTTPStatus.INTERNAL_SERVER_ERROR, {"detail": "The request could not be completed."})

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length < 1 or length > 120_000:
            raise ValueError("Request body must contain between 1 and 120,000 bytes.")
        try:
            value = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Request body must be valid JSON.") from exc
        if not isinstance(value, dict):
            raise ValueError("Request JSON must be an object.")
        return value

    def _json(self, status: HTTPStatus, payload: Any) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _static(self, url_path: str) -> None:
        relative = unquote(url_path).lstrip("/") or "index.html"
        target = (WEB_ROOT / relative).resolve()
        try:
            target.relative_to(WEB_ROOT.resolve())
        except ValueError:
            return self._json(HTTPStatus.NOT_FOUND, {"detail": "Not found."})
        if not target.is_file():
            return self._json(HTTPStatus.NOT_FOUND, {"detail": "Not found."})
        content_type, _ = mimetypes.guess_type(target.name)
        if content_type is None:
            content_type = "application/octet-stream"
        if content_type.startswith("text/") or content_type in {"application/javascript", "application/json", "image/svg+xml"}:
            content_type += "; charset=utf-8"
        data = target.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @staticmethod
    def _ask_assistant(finding: dict[str, Any]) -> dict[str, Any]:
        base_url = os.getenv("AI_ASSISTANT_URL", "").rstrip("/")
        token = os.getenv("AI_ASSISTANT_TOKEN", "")
        if not base_url or not token:
            raise RuntimeError("Configure AI_ASSISTANT_URL and AI_ASSISTANT_TOKEN to enable the LangChain assistant.")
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
                raise RuntimeError("LangChain advisory service is unavailable; deterministic findings are unchanged.") from exc
            raise RuntimeError("LangChain assistant request failed.") from exc

    def log_message(self, format: str, *args: Any) -> None:
        # Do not log request bodies, which may contain IaC or user review text.
        print(f"{self.log_date_time_string()} {self.client_address[0]} {format % args}")


def run() -> None:
    host = os.getenv("SECURITY_AUDITOR_API_HOST", "127.0.0.1")
    port = int(os.getenv("SECURITY_AUDITOR_API_PORT", "5080"))
    server = ThreadingHTTPServer((host, port), ApiHandler)
    print(f"Security Auditor Python API listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
