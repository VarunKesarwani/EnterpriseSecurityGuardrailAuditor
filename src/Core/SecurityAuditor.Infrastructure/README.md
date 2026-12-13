# Persistence boundary

`IScanStore` is the tenant-scoped application persistence contract. The API currently wires `InMemoryScanStore` for local contract development only. It is volatile and single-process; it is not suitable for deployment. The PostgreSQL migration in `migrations/001_phase7.sql` is the durable data model and includes row-level security policies. A production `IScanStore` adapter and PostgreSQL driver must be configured before deploying.

Every tenant-owned row carries `tenant_id`; queries must always include it. PostgreSQL sessions must set `app.tenant_id` from the verified identity claim using transaction-local `set_config`. Runtime roles must not own tables or have `BYPASSRLS`.
