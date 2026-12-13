# Python API and SQLite demo

This is the Python API-first runtime for the Phase 2 challenge. It uses Python's standard-library HTTP server and SQLite, plus Python HCL/YAML parsers and the checked-in AWS baseline. Run the API from this project directory after installing its parser dependencies:

```powershell
python -m pip install -e .
$env:SECURITY_AUDITOR_REPO_ROOT = (Resolve-Path ../../..).Path
$env:SECURITY_AUDITOR_DB = (Join-Path $env:SECURITY_AUDITOR_REPO_ROOT 'data/security-auditor.db')
security-auditor-api
```

The UI is served from the repository's API `wwwroot` at `http://127.0.0.1:5080`. SQLite persists scan summaries, findings, and approve/reject decisions. The API never applies a suggested change.

## Endpoints

- `POST /api/demo/scan` accepts `{ "format": "terraform"|"cloudformation", "source": "..." }` and returns parsed resource count, versioned findings, diagnostics, and a deterministic weighted risk score (Critical 25, High 16, Medium 9, Low 4, Informational 1, capped at 100).
- `GET /api/demo/scans` returns recent saved score history.
- `GET /api/demo/scans/{scanId}` returns a scan with persisted review decisions.
- `POST /api/demo/findings/{findingId}/review` records the reviewer's decision and reason.
- `PATCH /api/demo/findings/{findingId}/remediation` records Open, In Progress, Resolved, Accepted Risk, or Suppressed state with actor, reason, and optional ISO expiry for accepted risk/suppression. Current state and append-only activity are returned with the scan snapshot.
- `POST /api/demo/ai/explain` retrieves a stored finding and calls the separate authenticated LangChain assistant.
- `GET /health` returns API, database, and baseline readiness.

The MVP parser deliberately handles literal AWS patterns for public S3 access and internet-open SSH/RDP. Dynamic expressions are not evaluated; expand diagnostics and parsing coverage before claiming general Terraform or CloudFormation support. Local demo routes are unauthenticated and must not be exposed as a production service.
