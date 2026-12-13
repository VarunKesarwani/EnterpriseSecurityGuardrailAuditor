# Scan API v1

The API provides asynchronous scan creation (`POST /api/v1/scans`, `202 Accepted` plus a stable ID), tenant-scoped listing/status retrieval, and cancellation. Responses use JSON and the shared lower-camel-case contract conventions. Pagination is offset based and capped at 100 rows.

Requests require trusted authentication middleware to populate `tenant_id` (or `org_id`) and `sub` (or NameIdentifier) claims. Never accept tenant IDs from request bodies or query strings. The starter host intentionally has no development identity provider: configure the deployment's OIDC/JWT handler before exposing it. Missing identity claims return 401.

The sample host uses in-memory state and a process-local channel, so its data and jobs are lost at restart and the API and worker cannot be run as separate processes. `IScanStore`, `ScanJobQueue`, and the PostgreSQL outbox schema define the replacement boundary. The default processor fails closed because this phase does not yet wire the scanner adapters, private upload storage, or complete assessment persistence. Thus an unconfigured service reports failure, never a clean result.

Result, finding, compliance-control, suppression, remediation, report, and upload-byte endpoints are reserved for follow-on integration with durable assessment and private object storage. The API currently accepts only a tenant-scoped object key, not arbitrary filesystem paths or upload content.

## Local interview demo

The host additionally serves a local dashboard at `/` and demo-only endpoints: `POST /api/demo/scan` scans IaC text against the checked-in AWS baseline, `POST /api/demo/ai/explain` requests an advisory explanation from the LangChain assistant at `AI_ASSISTANT_URL`, and `POST /api/demo/findings/{id}/review` records an in-memory approve/reject decision with reviewer and reason. Configure `AI_ASSISTANT_URL` and `AI_ASSISTANT_TOKEN` for the API-to-assistant boundary; configure model credentials only in the assistant process.

These endpoints are for a local interview demo. They do not provide authentication, durable results, tenant isolation, or production remediation controls. They never apply a change to infrastructure.
