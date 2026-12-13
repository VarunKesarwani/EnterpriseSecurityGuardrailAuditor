# Scan API v1

The API provides asynchronous scan creation (`POST /api/v1/scans`, `202 Accepted` plus a stable ID), tenant-scoped listing/status retrieval, and cancellation. Responses use JSON and the shared lower-camel-case contract conventions. Pagination is offset based and capped at 100 rows.

Requests require trusted authentication middleware to populate `tenant_id` (or `org_id`) and `sub` (or NameIdentifier) claims. Never accept tenant IDs from request bodies or query strings. The starter host intentionally has no development identity provider: configure the deployment's OIDC/JWT handler before exposing it. Missing identity claims return 401.

The sample host uses in-memory state and a process-local channel, so its data and jobs are lost at restart and the API and worker cannot be run as separate processes. `IScanStore`, `ScanJobQueue`, and the PostgreSQL outbox schema define the replacement boundary. The default processor fails closed because this phase does not yet wire the scanner adapters, private upload storage, or complete assessment persistence. Thus an unconfigured service reports failure, never a clean result.

Result, finding, compliance-control, suppression, remediation, report, and upload-byte endpoints are reserved for follow-on integration with durable assessment and private object storage. The API currently accepts only a tenant-scoped object key, not arbitrary filesystem paths or upload content.
