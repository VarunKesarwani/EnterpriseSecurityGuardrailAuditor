-- PostgreSQL Phase 7 schema. Apply with a migration role; application role must not own tables.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE tenants (tenant_id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE users (tenant_id uuid NOT NULL REFERENCES tenants, user_id text NOT NULL, email text, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id,user_id));
CREATE TABLE user_roles (tenant_id uuid NOT NULL, user_id text NOT NULL, role text NOT NULL CHECK (role IN ('Reader','Analyst','Administrator')), PRIMARY KEY (tenant_id,user_id,role), FOREIGN KEY (tenant_id,user_id) REFERENCES users);
CREATE TABLE repositories (tenant_id uuid NOT NULL REFERENCES tenants, repository_id uuid NOT NULL DEFAULT gen_random_uuid(), name text NOT NULL, provider text, external_id text, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (tenant_id,repository_id), UNIQUE (tenant_id,provider,external_id));
CREATE TABLE scan_executions (
 tenant_id uuid NOT NULL REFERENCES tenants, scan_id uuid NOT NULL DEFAULT gen_random_uuid(), repository_id uuid,
 requested_by text NOT NULL, status text NOT NULL CHECK (status IN ('Queued','Running','Completed','Failed','Canceled')),
 input_object_key text NOT NULL, attempt integer NOT NULL DEFAULT 0, progress_percent integer NOT NULL DEFAULT 0 CHECK(progress_percent BETWEEN 0 AND 100),
 version_pins jsonb NOT NULL DEFAULT '{}'::jsonb, failure_code text, failure_message text,
 created_at timestamptz NOT NULL DEFAULT now(), updated_at timestamptz NOT NULL DEFAULT now(), completed_at timestamptz,
 PRIMARY KEY (tenant_id,scan_id), FOREIGN KEY (tenant_id,repository_id) REFERENCES repositories(tenant_id,repository_id));
CREATE INDEX scan_tenant_created_idx ON scan_executions(tenant_id,created_at DESC);
CREATE TABLE scan_files (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, file_id uuid NOT NULL DEFAULT gen_random_uuid(), object_key text NOT NULL, sha256 char(64) NOT NULL, size_bytes bigint NOT NULL CHECK(size_bytes >= 0), media_type text, PRIMARY KEY(tenant_id,scan_id,file_id), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);
CREATE TABLE scan_resources (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, resource_id text NOT NULL, provider text NOT NULL, resource_type text NOT NULL, source jsonb NOT NULL, attributes jsonb NOT NULL, PRIMARY KEY(tenant_id,scan_id,resource_id), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);
CREATE TABLE scan_rules (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, rule_id text NOT NULL, rule_version text NOT NULL, engine text NOT NULL, engine_version text NOT NULL, config jsonb NOT NULL DEFAULT '{}'::jsonb, PRIMARY KEY(tenant_id,scan_id,rule_id,rule_version,engine), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);
CREATE TABLE compliance_frameworks (tenant_id uuid NOT NULL, framework_id text NOT NULL, version text NOT NULL, definition jsonb NOT NULL, PRIMARY KEY(tenant_id,framework_id,version));
CREATE TABLE compliance_controls (tenant_id uuid NOT NULL, framework_id text NOT NULL, version text NOT NULL, control_id text NOT NULL, definition jsonb NOT NULL, PRIMARY KEY(tenant_id,framework_id,version,control_id), FOREIGN KEY(tenant_id,framework_id,version) REFERENCES compliance_frameworks ON DELETE CASCADE);
CREATE TABLE findings (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, finding_id uuid NOT NULL, deduplication_key text NOT NULL, rule_id text NOT NULL, rule_version text NOT NULL, resource_id text, severity text NOT NULL, status text NOT NULL DEFAULT 'Open', finding jsonb NOT NULL, PRIMARY KEY(tenant_id,scan_id,finding_id), UNIQUE(tenant_id,scan_id,deduplication_key), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);
CREATE INDEX findings_scan_severity_idx ON findings(tenant_id,scan_id,severity);
CREATE TABLE remediations (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, remediation_id uuid NOT NULL DEFAULT gen_random_uuid(), finding_id uuid NOT NULL, origin text NOT NULL, status text NOT NULL, guidance text NOT NULL, created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz, reason text, PRIMARY KEY(tenant_id,scan_id,remediation_id), FOREIGN KEY(tenant_id,scan_id,finding_id) REFERENCES findings(tenant_id,scan_id,finding_id));
CREATE TABLE risk_snapshots (tenant_id uuid NOT NULL, scan_id uuid NOT NULL, model_version text NOT NULL, score jsonb NOT NULL, calculated_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,scan_id,model_version), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);
CREATE TABLE audit_logs (tenant_id uuid NOT NULL, audit_id uuid NOT NULL DEFAULT gen_random_uuid(), actor text NOT NULL, action text NOT NULL, resource_id uuid NOT NULL, detail jsonb, created_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY(tenant_id,audit_id));
-- Transactional outbox prevents a committed scan from being lost between DB commit and broker publish.
CREATE TABLE scan_outbox (tenant_id uuid NOT NULL, message_id uuid NOT NULL DEFAULT gen_random_uuid(), scan_id uuid NOT NULL, payload jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT now(), published_at timestamptz, attempts integer NOT NULL DEFAULT 0, PRIMARY KEY(tenant_id,message_id), UNIQUE(tenant_id,scan_id), FOREIGN KEY(tenant_id,scan_id) REFERENCES scan_executions ON DELETE CASCADE);

DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['users','user_roles','repositories','scan_executions','scan_files','scan_resources','scan_rules','compliance_frameworks','compliance_controls','findings','remediations','risk_snapshots','audit_logs','scan_outbox'] LOOP
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON %I USING (tenant_id = nullif(current_setting(''app.tenant_id'',true),'''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''app.tenant_id'',true),'''')::uuid)',t);
 END LOOP;
END $$;
