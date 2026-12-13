# Implementation Roadmap

**Purpose:** Define a sequenced delivery plan from the current architecture scaffold to an enterprise-ready infrastructure security and compliance platform.  
**Planning unit:** A phase contains one or more milestones. A milestone is complete only when its exit criteria are met and the outputs are versioned.  
**Baseline:** AWS first; Terraform and CloudFormation; Angular UI; ASP.NET Core application API; isolated Python scanner workers; Checkov, Trivy, OPA; Python + LangChain for advisory AI; PostgreSQL; RabbitMQ.  
**Status:** Phase 1 artifacts are complete; its validation remains. Phase 2 rule-pack loading/evaluation is implemented; validation remains. Phase 3 catalog loading and control assessment are implemented; mapping review and validation remain. Phase 4 IaC ingestion and Phase 5 scanner adapter artifacts are present. Phase 6 finding normalization, compliance evaluation, risk snapshots, and golden validation are complete. Phase 7 persistence and the later runtime platform remain to be built.

## Delivery principles

1. Deliver a working increment at every phase; avoid building infrastructure for future needs before the preceding milestone works.
2. Keep the scan verdict, compliance status, and risk score deterministic and reproducible. AI is advisory only.
3. Preserve rule, mapping, engine, and scoring-model versions in each scan result.
4. Treat IaC, repositories, scanner output, and model output as untrusted data.
5. Keep the first release AWS-focused while using provider-neutral resource and finding contracts.
6. Do not apply Terraform, deploy CloudFormation, or automatically apply AI remediation.

## Phase map

| Sequence | Phase | Milestone outcome | Depends on |
| --- | --- | --- | --- |
| 1 | Domain, schema, baseline | Versioned rule and resource contracts with an initial AWS rule pack | Architecture baseline |
| 2 | Rule repository and policy evaluation | Rules can be loaded, validated, selected, and evaluated deterministically | Phase 1 |
| 3 | Compliance catalog and mapping | Versioned frameworks and defensible rule-to-control mappings | Phases 1–2 |
| 4 | IaC ingestion and parsing | Terraform and CloudFormation become normalized resources with locations | Phase 1 |
| 5 | Scanner and policy adapters | Checkov, Trivy, OPA, and platform rules produce adapter results | Phases 2, 4 |
| 6 | Findings and risk calculation | Stable findings, deduplication, compliance context, and score snapshots | Phases 3, 5 |
| 7 | Scan service, queue, and API | Secure asynchronous scan lifecycle and persisted results | Phases 2, 4–6 |
| 8 | Dashboard and remediation workflow | Users can run scans and act on findings | Phase 7 |
| 9 | AI explanation and MCP | Safe, contextual explanations and remediation suggestions | Phases 2–3, 6–8 |
| 10 | GitHub and CI/CD integration | Repository and pull-request scanning with configurable gates | Phases 7–8 |
| 11 | Enterprise deployment and operations | Supportable, secure installation and operational controls | Phases 1–10 |
| 12 | Provider and framework expansion | Azure/GCP and additional compliance frameworks | Phases 1–11 |

## Phase 1 — Domain model, rule schema, and AWS baseline

**Milestones**

- **M1.1 — Domain contract:** Define SecurityRule, condition tree, InfrastructureResource, SecurityFinding, ComplianceFramework/Control/Mapping, FindingRemediation, and RiskScore.
- **M1.2 — Schema v1:** Publish JSON Schema for rule and baseline documents; define IDs, versions, severity, owner, scope, normalized attribute paths, and supported operators.
- **M1.3 — AWS baseline v1:** Define approximately 15–20 high-value checks and platform rule ownership.
- **M1.4 — Compatibility contract:** Document canonical resource attributes and the missing-value/evidence semantics required from each parser.
- **M1.5 — Compliance catalog and first mappings:** Pin framework versions and publish only evidence-backed CIS mappings with partial-coverage semantics.

**Functional requirements**

- **FR-001:** Every rule has a stable ID, independent rule version, schema version, scope, deterministic condition, severity, rationale, remediation, owner, and status.
- **FR-002:** Rule conditions use a constrained expression language. No arbitrary code execution or LLM-based verdicts.
- **FR-003:** Rules target normalized resource attributes, not parser-specific source text.
- **FR-004:** A finding refers to the exact rule version and includes evidence, source location, and a stable deduplication key.
- **FR-005:** Framework/control mappings carry framework version and mapping type; empty mappings must not be displayed as coverage.
- **FR-006:** Remediation suggestions have origin, status, and approval history; AI suggestions are never silently applied.
- **FR-007:** Rule packs identify provider, version, and included rule IDs.

**Components / paths**

- `src/Core/SecurityAuditor.Domain/`
- `rules/schema/` (rule schema, baseline schema, AWS source-to-normalized contract)
- `rules/aws/`
- `compliance/` (framework/control catalog schemas and initial versioned catalogs)
- `docs/architecture/`

**Exit criteria**

- Schema and model artifacts define the same versions, names, enums, required fields, and condition semantics; automated compatibility verification remains in the validation checklist.
- The initial AWS baseline has 15–20 unique rules and every rule is attributable to one detector owner.
- Terraform and CloudFormation source fields and normalized attributes are documented for every baseline rule family.
- Compliance mappings cite the pinned CIS AWS Foundations 5.0.0 version and published crosswalk; mappings are partial. Other mappings remain explicitly unmapped until reviewed.

**Implementation status:** Complete. The C# domain records, versioned rule/baseline/control schemas, 20-rule AWS manifest, initial partial CIS mappings, framework catalog, and Terraform/CloudFormation normalization contract are present. CIS 7.1.0, NIST SP 800-53 Rev. 5 Release 5.2.0, and PCI DSS 4.0.1 are recorded as planned catalog versions; they do not have product rule mappings yet.

**Validation status:** Pending. Do not mark Phase 1 closed until the following checks have been completed and recorded:

1. Build `src/Core/SecurityAuditor.Domain/SecurityAuditor.Domain.csproj` with the selected .NET SDK and resolve compiler diagnostics.
2. Validate `rules/aws/baseline.v1.json`, every contained rule, `compliance/catalog.v1.json`, and `compliance/cis/aws-foundations-5.0.0.json` against their Draft 2020-12 schemas, including cross-file references.
3. Deserialize representative rule, baseline, compliance-framework, and control-catalog documents using `SecurityAuditorJson.Options`; confirm JSON property names and enum values round-trip as lower camel case.
4. Check manifest integrity: 20 unique IDs; `ruleIds` exactly equals the rules in the manifest; all mapping framework IDs, versions, and control IDs resolve to catalog entries.
5. Recheck each CIS mapping against the cited AWS control reference and v5.0.0 crosswalk. Confirm the partial mapping statements do not imply that a whole CIS control passes.
6. Review the normalization contract against Terraform and CloudFormation provider schemas. Exercise mapped and unmapped examples for each of the 20 rules, preserving file/resource source locations.
7. Evaluate condition edge cases: missing versus explicit false, null/dynamic values, all four S3 public-access settings, S3 effective ACL/policy context, TLS-policy completeness, IPv4 and IPv6 CIDRs, SSH/RDP port ranges, and protocol `-1`.
8. Obtain security/compliance review of severity, rationales, remediation guidance, control scope, version pins, and unresolved rules before publishing the baseline as production-ready.

These validation tasks have **not** been run as part of this implementation turn.

## Phase 2 — Rule repository and deterministic policy evaluation

**Milestones**

- **M2.1 — Rule loading:** Load versioned rule packs from checked-in JSON; reject malformed or unsupported versions.
- **M2.2 — Rule selection:** Filter by provider, resource type, IaC format, status, and baseline version.
- **M2.3 — Condition evaluator:** Implement the bounded operators defined by schema v1 against normalized resource attributes.
- **M2.4 — Rule lifecycle:** Define draft, review, activation, deprecation, rollback, and immutable release behavior.

**Functional requirements**

- **FR-008:** Invalid rules fail closed and cannot be activated.
- **FR-009:** Missing attributes have explicit unknown/no-match semantics; they are never silently treated as `false`.
- **FR-010:** Evaluation is deterministic for the same resource and rule version.
- **FR-011:** Rule execution returns match/no-match/indeterminate, evidence paths, and a clear evaluation error where relevant.
- **FR-012:** A scan pins the baseline and rule versions it used.

**Components / paths**

- Python rule repository/evaluator under `src/Scanner/` or a dedicated Python package adjacent to `src/Workers/` (settle exact package layout before implementation).
- `rules/schema/`, `rules/aws/`, and `tests/policies/`.
- PostgreSQL rule tables may be added later; versioned files remain exportable and authoritative in the first increment.

**Exit criteria**

- All active baseline rules load and evaluate against representative normalized resource examples.
- Unknown operators, invalid pointers, invalid types, and unsupported schema versions are rejected safely.
- Repeated evaluation yields identical outcomes and evidence.

**Implementation status:** The .NET `SecurityAuditor.PolicyEngine` library now loads and validates checked-in baseline packs, records a SHA-256 content pin, filters rules by baseline version/provider/resource type/IaC format/status, and evaluates v1 conditions with match/no-match/indeterminate outcomes. Lifecycle and immutable release rules are documented in [rules/README.md](../../rules/README.md). The duplicate AWS-S3-006/007/008 entries in the initial baseline were removed so its manifest and rule list contain the same 20 unique rules.

**Validation status:** Pending. The Phase 2 exit criteria have not been run as part of this implementation turn.

## Phase 3 — Compliance catalog and mappings

**Milestones**

- **M3.1 — Catalog format:** Define framework, version, control, hierarchy, source, and effective-date models.
- **M3.2 — Initial frameworks:** Select and record exact versions for the first AWS framework set (for example CIS AWS Foundations, NIST SP 800-53, and PCI DSS where in product scope).
- **M3.3 — Mapping review:** Map supported AWS rules to controls with rationale and reviewer/source provenance.
- **M3.4 — Coverage semantics:** Define control status when checks are absent, not applicable, failed, passed, or indeterminate.

**Functional requirements**

- **FR-013:** Framework and control versions are immutable once referenced by a completed scan.
- **FR-014:** A control can relate to multiple rules and a rule can map to multiple controls.
- **FR-015:** Mappings distinguish direct support from partial support or test coverage.
- **FR-016:** Dashboard coverage excludes unassessed controls and distinguishes not-applicable from passing.
- **FR-017:** Reports can identify the mapping version and evidence behind each control result.

**Components / paths**

- `compliance/cis/`, `compliance/nist/`, `compliance/pci/`
- `src/Core/SecurityAuditor.Domain/`
- Rule repository, persistence, API, and compliance report views in later phases.

**Exit criteria**

- Framework versions and permitted source content are recorded.
- Every published mapping has rationale and review provenance.
- Mapping calculations are reproducible for a pinned scan and catalog version.

**Implementation status:** Framework and control records now support effective dates and hierarchy. Versioned mapping provenance catalogs pin rule versions, framework/control versions, mapping types, rationale, source URI, and human-review state. The compliance engine validates cross-file references and emits deterministic control assessments with explicit coverage semantics and hashes for the mapping set and rule baseline. CIS mapping catalog v1.0.4 records all fifteen human-reviewed mappings as approved; no AWS CIS mapping rows remain pending.

**Validation status:** Complete for the AWS CIS 5.0.0 catalog. The reviewer confirmed all fifteen mapping rows; the catalog records each decision with reviewer and timestamp. The pinned catalog and baseline versions, mapping provenance, and deterministic assessment hashes support reproducible control assessments.

## Phase 4 — IaC ingestion and normalized parsing

**Implementation status:** Static scanner libraries provide bounded file intake, Terraform literal/resource parsing with local module expansion and simple variable propagation, CloudFormation YAML/JSON resource parsing, source identity, and shared AWS normalization for the documented contract fields. The implementation expands security-group rules, static IAM policy statements, and statically linked load-balancer listeners. Representative valid, malformed, and unsupported fixtures are checked in under `tests/scanner/fixtures/phase4/`. Dynamic Terraform constructs, remote modules, unresolved CloudFormation intrinsics, and effective S3 ACL/policy semantics remain indeterminate. Automated assertions over the fixtures and further normalization coverage remain before Phase 4 exit criteria can be closed.

**Milestones**

- **M4.1 — File intake:** Define accepted file types, size/count limits, archive behavior, and validation errors.
- **M4.2 — Terraform:** Parse HCL and supported variable/module patterns into InfrastructureResource objects.
- **M4.3 — CloudFormation:** Parse YAML/JSON templates, intrinsic functions, and resource properties into the same model.
- **M4.4 — Source provenance:** Preserve file path, resource address/type, and line ranges where available.
- **M4.5 — Normalization contract:** Resolve equivalent Terraform and CloudFormation properties to shared attribute names and explicit unknown values.

**Functional requirements**

- **FR-018:** Support Terraform `.tf` and `.tfvars` and CloudFormation YAML/JSON as declared in product configuration.
- **FR-019:** Reject unsupported or malformed inputs with actionable errors and no partial success presented as complete.
- **FR-020:** Preserve source location and resource identity through all downstream stages.
- **FR-021:** Do not evaluate arbitrary template expressions or execute user code.
- **FR-022:** Never invoke `terraform apply`, CloudFormation deployment, or cloud write operations during scanning.
- **FR-023:** Normalize equivalent provider resources consistently across supported formats.

**Components / paths**

- `src/Scanner/TerraformScanner/`
- `src/Scanner/CloudFormationScanner/`
- Shared resource contracts under `src/Core/SecurityAuditor.Domain/`
- `tests/scanner/` fixtures for valid, malformed, and adversarial inputs.

**Exit criteria**

- Representative Terraform and CloudFormation fixtures normalize to equivalent attributes and stable locations.
- Parser resource limits and malformed-input handling are documented.
- Unsupported syntax is reported as unsupported/indeterminate rather than silently omitted.

## Phase 5 — Scanner integrations and policy adapters

**Milestones**

- **M5.1 — Adapter contract:** Define normalized adapter output, engine version, rule ownership, exit state, and error reporting.
- **M5.2 — Checkov adapter:** Run pinned Checkov version and parse supported JSON output.
- **M5.3 — Trivy adapter:** Run pinned Trivy version and parse supported IaC/misconfiguration output.
- **M5.4 — OPA adapter:** Evaluate approved Rego bundles for organization policy.
- **M5.5 — Platform custom checks:** Run Phase 2 rules using normalized resources.
- **M5.6 — Execution controls:** Use disposable containers with time, CPU, memory, filesystem, and network restrictions.

**Functional requirements**

- **FR-024:** Scanner versions and configuration are recorded per scan.
- **FR-025:** Adapter failure is distinct from a clean scan; failures cannot be reported as zero findings.
- **FR-026:** Engine ownership prevents overlapping checks from producing ambiguous authoritative findings.
- **FR-027:** Scanner output is parsed as untrusted input and schema-checked before ingestion.
- **FR-028:** Workers run with least privilege and no cloud credentials unless a separately approved read-only live-context feature is introduced.

**Components / paths**

- `src/Scanner/CheckovAdapter/`
- `src/Scanner/TrivyAdapter/`
- `src/Scanner/OPAAdapter/`
- `src/Scanner/PlatformRuleAdapter/`
- `src/Scanner/SecurityAuditor.Scanner.Common/ContainerExecution.cs`
- `src/Workers/ScanWorker/`
- `deploy/docker/`
- `tests/scanner/` including deterministic Phase 5 adapter fixtures
- `tests/policies/`, `tests/security/`

**Exit criteria**

- Each adapter has deterministic fixtures for success, findings, malformed output, timeout, and tool failure.
- Container images/dependencies are pinned and scanner execution is isolated.
- Findings from external engines retain their original engine/rule identifiers.

## Phase 6 — Finding normalization, deduplication, compliance results, and risk

**Status:** Complete. Outputs include the canonical finding contract, completed-scan assessment pipeline, versioned risk model and snapshots, and executable golden cases.

**Milestones**

- **M6.1 — Normalize and deduplicate findings:** Produce canonical SecurityFinding records with stable identity and provenance.
- **M6.2 — Compute compliance outcomes:** Apply reviewed Phase 3 mappings to normalized findings.
- **M6.3 — Calculate and snapshot risk:** Define the deterministic v1 model and capture its versioned inputs with each completed scan.

**Tasks**

- **M6.1:** Define the canonical finding fields and normalization rules; map platform and scanner observations into the contract; define the stable deduplication key; retain original observations and all contributing engine/rule identifiers; add golden examples for duplicate, malformed, and distinct findings.
- **M6.2:** Define how finding states map to control outcomes; aggregate results using only reviewed Phase 3 mappings; cover suppressed, accepted-risk, false-positive, and indeterminate cases; add golden examples for pass, fail, and not-evaluated outcomes.
- **M6.3:** Specify the risk formula, denominator, severity weights, caps, and exclusions; document worked examples and edge cases; attach model version, score inputs, and severity counts to scan results; verify recalculation under a new model creates a separate snapshot.

**Functional requirements**

- **FR-029:** Finding identity is stable enough for history and remediation tracking while preserving original observations.
- **FR-030:** Suppressed, accepted-risk, false-positive, and resolved findings remain auditable and do not disappear from history.
- **FR-031:** Compliance outcomes are computed by policy, not by AI output.
- **FR-032:** Risk scores are deterministic, explainable, versioned, and not represented as breach probability.
- **FR-033:** Score recalculation under a new model creates a new snapshot; historical scores are not silently rewritten.

**Components / paths**

- Core domain/application services
- `src/Scanner/SecurityAuditor.Scanner.Common/` normalization and completed-scan assessment pipeline
- [Phase 6 finding and risk contract](PHASE6_FINDING_RISK_CONTRACT.md)
- Compliance catalogs and rule mappings
- `tests/scanner/Phase6GoldenTests.cs` and `tests/scanner/fixtures/phase6/`
- PostgreSQL schema in Phase 7
- `tests/integration/`, `tests/policies/`

**Exit criteria**

- Golden scan examples demonstrate finding deduplication and compliance outcomes.
- Risk model specification includes worked examples and edge-case handling.
- Score and control outcomes can be reproduced from stored versioned inputs.

## Phase 7 — API, persistence, asynchronous scan workflow

**Implementation status:** Added the scan execution domain envelope, ASP.NET Core v1 create/list/status/cancel contracts, tenant-claim scoping, audit events, bounded process-local job queue, duplicate-safe claim semantics and bounded worker retries. Added tenant-owned PostgreSQL tables, row-level security policies, composite keys, version pins, and a transactional outbox schema. The API and worker starter currently use an in-memory store/channel and a fail-closed processor; they are local contract scaffolding and must not be deployed as durable production services. PostgreSQL/RabbitMQ adapters, private encrypted object storage, complete scan pipeline integration, persisted findings/risk/control results, suppression/remediation/report endpoints, auth provider configuration, and integration/security validation remain open. This branch is based on `main`, which does not yet contain the Phase 4–6 runtime artifacts required to complete end-to-end scan processing.

**Implementation status:** Added the scan execution domain envelope, ASP.NET Core v1 create/list/status/cancel contracts, tenant-claim scoping, audit events, bounded process-local job queue, duplicate-safe claim semantics and bounded worker retries. Added tenant-owned PostgreSQL tables, row-level security policies, composite keys, version pins, and a transactional outbox schema. The API and worker starter currently use an in-memory store/channel and a fail-closed processor; they are local contract scaffolding and must not be deployed as durable production services. PostgreSQL/RabbitMQ adapters, private encrypted object storage, complete scan pipeline integration, persisted findings/risk/control results, suppression/remediation/report endpoints, auth provider configuration, and integration/security validation remain open.

**Milestones**

- **M7.1 — Persistence model:** Add organizations/tenants, users/roles, repositories, scan executions, files, resources, rules, frameworks, controls, findings, remediations, risk snapshots, and audit logs.
- **M7.2 — API contracts:** Define upload, create scan, status, findings, controls, suppression/remediation, and report endpoints.
- **M7.3 — Job lifecycle:** API creates a queued scan, publishes a message, and reports queued/running/completed/failed/canceled states.
- **M7.4 — Worker processing:** Idempotently claims jobs, records progress, persists outputs, and handles retry/dead-letter behavior.
- **M7.5 — Tenant and authorization boundaries:** Enforce organization scoping and audit state-changing operations.

**Functional requirements**

- **FR-034:** Scan requests are asynchronous and return a stable scan ID.
- **FR-035:** Clients can retrieve state and paginated results without holding an HTTP request open for scan duration.
- **FR-036:** Duplicate message delivery does not create duplicate scan results.
- **FR-037:** Queue retry, timeout, cancellation, poison-message, and partial-failure semantics are explicit.
- **FR-038:** Database records preserve rule, mapping, scanner, parser, and risk model versions for historical reproducibility.
- **FR-039:** Every read and mutation is tenant-scoped and authorized; sensitive operations generate audit records.
- **FR-040:** Upload storage is private, encrypted, access-limited, and subject to retention/deletion policy.

**Components / paths**

- `src/API/SecurityAuditor.API/`
- `src/Core/SecurityAuditor.Application/`
- `src/Core/SecurityAuditor.Infrastructure/`
- `src/Workers/ScanWorker/`
- PostgreSQL and RabbitMQ in `deploy/docker/` for local development.
- `tests/integration/`, `tests/security/`

**Exit criteria**

- An authorized user can submit an upload, follow progress, and retrieve complete findings and risk.
- Failed jobs cannot be mistaken for completed clean scans.
- Cross-tenant access attempts are denied and audited.

## Phase 8 — Angular dashboard and remediation workflow

**Milestones**

- **M8.1 — Scan experience:** Upload IaC, select baseline, submit scan, and monitor state.
- **M8.2 — Posture overview:** Score, trend, severity counts, top risks, and scan freshness.
- **M8.3 — Findings explorer:** Filter/search by severity, rule, resource, file, status, provider, and framework control.
- **M8.4 — Finding details:** Show evidence, source location, rationale, remediation, engine, rule version, and control links.
- **M8.5 — Workflow:** Suppress/accept risk with reason and expiry, track remediation, and compare scan runs.
- **M8.6 — Reports:** Export a scan snapshot to PDF/CSV as prioritized product requirements require.

**Functional requirements**

- **FR-041:** Display scan status and freshness prominently; do not show stale data as current.
- **FR-042:** Score views show scale, model version, and explanation of contributing findings.
- **FR-043:** Finding lists support filters, pagination, and deep links.
- **FR-044:** Suppression/acceptance actions require a reason, actor, timestamp, and optional expiry.
- **FR-045:** Compliance views distinguish assessed, failed, passed, not applicable, and unassessed controls.
- **FR-046:** UI labels AI-authored advice as advisory and offers no direct auto-apply action.
- **FR-047:** UI meets keyboard accessibility and provides readable severity distinctions beyond color alone.

**Components / paths**

- `src/Web/security-auditor-ui/`
- API/BFF endpoints from Phase 7
- `tests/integration/` and frontend component/e2e test areas to add when the UI is initialized.

**Exit criteria**

- A user can complete the upload-to-findings journey and understand what needs action.
- Dashboard summaries reconcile with the underlying scan and finding records.
- Suppression/remediation activity is visible in history.

**Implementation status:** The Angular dashboard now uploads local Terraform/CloudFormation files, submits synchronous scans, opens saved scan snapshots, summarizes risk and severities, filters/searches/paginates findings, shows evidence and rule guidance, records reasoned approve/reject reviews, tracks Open/In Progress/Resolved/Accepted Risk/Suppressed remediation states with actor/reason/optional expiry, and exports JSON/CSV snapshots. Remediation workflow state is persisted in SQLite. This is a working Phase 8 increment, not a phase closure: the current API is synchronous and demo-only; the UI has no tenant authentication, queued progress, framework-control view, scan-to-scan finding comparison, or PDF export. Expiry is recorded but not automatically enforced. The API currently supplies only the AWS baseline and its available finding mappings.

## Phase 9 — LangChain assistant and Security Rules MCP

**Implementation status:** Added a Python LangChain advisory service in `src/AI/security_assistant/`, wired the Phase 8 demo explanation endpoint to it, and added read-only Security Rules MCP tools over the versioned AWS/CIS catalogs. The assistant retrieves only reviewed rule/control material, redacts and bounds finding context, returns source/version citations and unavailable-context notices, and supports configured OpenAI or Ollama chat models. Remote MCP requests require an HS256 tenant bearer token; stdio is documented for trusted local hosts only. Human approve/reject decisions remain explicit in the demo and never apply IaC. Qdrant ingestion/vector retrieval, durable tool-call/review audit, and validation/security evaluation remain outstanding; Phase 9 exit criteria are not closed.

**Milestones**

- **M9.1 — MCP server:** Expose authenticated, tenant-scoped, read-only tools for rule search/detail, control retrieval, mappings, approved remediation guidance, and risk model explanation.
- **M9.2 — LangChain workflow:** Provide finding explanation, compliance context, scan summary, and remediation suggestions.
- **M9.3 — Knowledge retrieval:** Add approved documents/examples to Qdrant with source/version provenance.
- **M9.4 — Data minimization and evaluation:** Redact secrets, constrain model context, track prompt/model versions, and evaluate grounding/safety.
- **M9.5 — Human review:** Show suggestions for approval; validate suggested IaC through deterministic scanning before any separate change workflow.

**Functional requirements**

- **FR-048:** AI cannot create, suppress, reprioritize, or clear authoritative findings.
- **FR-049:** MCP exposes no arbitrary policy execution, rule mutation, or unrestricted repository access.
- **FR-050:** AI responses cite the finding/rule/control sources used and mark unavailable context clearly.
- **FR-051:** Secrets and unnecessary source content are removed before model calls.
- **FR-052:** The system supports configured model provider (OpenAI/Ollama) without changing verdict semantics.
- **FR-053:** Tool calls, prompt/model versions, and user-visible remediation decisions are auditable without logging secrets.
- **FR-054:** Model failure leaves scan results and core UI fully usable.

**Components / paths**

- `src/AI/ComplianceAgent/`
- `src/AI/RemediationAgent/`
- Python Security Rules MCP service (choose and document its exact package path before implementation)
- Qdrant, configured LLM provider, PostgreSQL rule/control data
- `tests/security/`, `tests/integration/`

**Exit criteria**

- AI explanations are grounded in stored finding/rule/control evidence.
- Prompt injection and sensitive-data handling have documented mitigations and security evaluations.
- MCP authorization prevents cross-tenant or disallowed access.
- Core scan results do not depend on AI availability.

## Phase 10 — GitHub and CI/CD integration

**Milestones**

- **M10.1 — GitHub connection:** OAuth/app installation, repository selection, and least-privilege permissions.
- **M10.2 — Branch/PR scan:** Scan changed IaC and provide a PR summary/check result.
- **M10.3 — CI policy gates:** Configure severity/control thresholds, baseline, and failure behavior.
- **M10.4 — Webhooks and resilience:** Validate signatures, deduplicate events, rate-limit, and retry safely.

**Functional requirements**

- **FR-055:** Repository access is limited to selected repositories and least-privilege scopes.
- **FR-056:** PR status identifies commit SHA, baseline version, scan status, and policy result.
- **FR-057:** CI gates fail only for completed scans that violate the configured deterministic policy; tool/system failures are separately surfaced.
- **FR-058:** Tokens/secrets are stored encrypted and revocable; webhook payloads are authenticated.
- **FR-059:** Users can configure whether all files or only changed IaC are scanned, without weakening required full-scan schedules.

**Components / paths**

- API, repository integration service, queue/worker, Angular repository settings
- GitHub app configuration and secrets management in deployment configuration
- `tests/integration/`, `tests/security/`

**Exit criteria**

- A PR can be scanned from a verified webhook and reports a result tied to the exact commit.
- Revoked or invalid credentials fail closed.
- CI policy behavior is repeatable and documented.

## Phase 11 — Enterprise deployment, security, and operations

**Milestones**

- **M11.1 — Deployment profile:** Select a first supported cloud-hosted or private deployment target and document prerequisites.
- **M11.2 — Identity and secrets:** Integrate enterprise identity, role mapping, secret manager, key rotation, and service identities.
- **M11.3 — Operations:** Add metrics, structured logs, traces, health/readiness, backups, restore, and disaster recovery.
- **M11.4 — Supply chain:** Pin dependencies/images, generate SBOMs, sign images, scan artifacts, and define patch cadence.
- **M11.5 — Security assurance:** Threat model, access review, tenant-isolation validation, penetration test, retention/deletion validation, and incident runbooks.
- **M11.6 — Installability:** Reproducible Docker deployment and documented upgrade/rollback process; add a private deployment package when selected.

**Functional requirements**

- **FR-060:** All service-to-service and client traffic uses authenticated encrypted transport.
- **FR-061:** Secrets are not committed to configuration, logs, source artifacts, or AI context.
- **FR-062:** Audit records are protected, time-synchronized, searchable, and retained under policy.
- **FR-063:** Operators can monitor queue age, scan duration/failures, worker health, API health, and storage capacity.
- **FR-064:** Backups and restoration procedures preserve tenant boundaries and versioned scan history.
- **FR-065:** Deployment supports least privilege, network isolation, and configurable retention.
- **FR-066:** Security updates and schema/baseline upgrades have tested rollback guidance.

**Components / paths**

- `deploy/docker/` and deployment-specific manifests/configuration
- All services, PostgreSQL, RabbitMQ, object storage, Qdrant, secrets manager, identity provider
- `tests/security/` and operational runbooks under `docs/`

**Exit criteria**

- A clean environment can be installed from documented steps and upgraded/rolled back.
- Backup restore, secret rotation, worker isolation, tenant boundaries, and incident response are exercised.
- Production monitoring and ownership/on-call expectations are defined.

## Phase 12 — Provider and framework expansion

**Milestones**

- **M12.1 — Provider onboarding contract:** Add provider resource schemas, parsing, identity, rule ownership, and test fixtures without changing canonical findings.
- **M12.2 — Azure baseline:** Add Azure rules and mappings when the provider-specific source/control versions are reviewed.
- **M12.3 — GCP baseline:** Add GCP rules and mappings on the same conditions.
- **M12.4 — Framework expansion:** Add or update compliance catalogs and mapping evidence independently from scanner code.
- **M12.5 — Cross-provider reporting:** Compare normalized posture while preserving provider-specific evidence and applicability.

**Functional requirements**

- **FR-067:** Provider-specific scanners implement the shared resource/finding contract.
- **FR-068:** Rules and controls are versioned and released independently per provider/framework.
- **FR-069:** Unsupported provider resources are marked unsupported/unknown, never treated as compliant.
- **FR-070:** Cross-provider score aggregation documents denominators and avoids misleading comparisons.

**Components / paths**

- `rules/azure/`, `rules/gcp/`
- Provider scanner adapters under `src/Scanner/`
- `compliance/` framework directories
- Provider-specific fixtures and security/integration coverage.

**Exit criteria**

- Each provider release has reviewed rules, mappings, test fixtures, deployment dependencies, and support documentation.
- Existing AWS scans remain reproducible and unchanged by new provider packages.

## Cross-cutting functional requirements

These requirements apply across phases and should be tracked from the beginning:

- **FR-X01 — Explainability:** Every finding can be traced to source location, evidence, rule version, scanner, and mapping version.
- **FR-X02 — Reproducibility:** The versions and inputs required to reproduce a scan result are captured.
- **FR-X03 — Tenant isolation:** Every tenant-owned entity and artifact is scoped and authorized at the data access boundary.
- **FR-X04 — Availability:** Scanner/AI outages do not corrupt data; retries and partial failure are explicit.
- **FR-X05 — Data lifecycle:** File retention, deletion, backups, and audit retention have explicit policies.
- **FR-X06 — Accessibility/usability:** Critical risk status is understandable without relying only on color or AI prose.
- **FR-X07 — Extensibility:** New rules, IaC types, providers, and frameworks can be added without changing the finding contract.

## Component inventory and ownership

| Component | Primary responsibility | Planned location |
| --- | --- | --- |
| Domain model | Canonical rules, resources, findings, controls, remediations, risk snapshots | `src/Core/SecurityAuditor.Domain/` |
| Application services | Use cases, validation, scan lifecycle, authorization policies | `src/Core/SecurityAuditor.Application/` |
| Infrastructure adapters | Database, queue, storage, external identity and repository integration | `src/Core/SecurityAuditor.Infrastructure/` |
| API/BFF | Authenticated product API and dashboard contracts | `src/API/SecurityAuditor.API/` |
| Terraform parser | HCL input to normalized resources and source locations | `src/Scanner/TerraformScanner/` |
| CloudFormation parser | YAML/JSON input to normalized resources and source locations | `src/Scanner/CloudFormationScanner/` |
| Checkov adapter | Invoke and normalize Checkov output | `src/Scanner/CheckovAdapter/` |
| Trivy adapter | Invoke and normalize Trivy output | `src/Scanner/TrivyAdapter/` |
| OPA adapter | Evaluate organization policies in Rego | `src/Scanner/OPAAdapter/` |
| Scan worker | Isolated async execution of parsers and scanners | `src/Workers/ScanWorker/` |
| Rule packages | Provider baseline, schema, metadata, ownership and versions | `rules/` |
| Compliance packages | Versioned frameworks, controls and rule mappings | `compliance/` |
| Compliance assistant | Explain authoritative findings and retrieve control context | `src/AI/ComplianceAgent/` |
| Remediation assistant | Propose advisory changes and explain secure patterns | `src/AI/RemediationAgent/` |
| Security Rules MCP | Read-only, authenticated access to rule/control knowledge | Python service; exact path to decide before implementation |
| Dashboard | Scan UX, posture, findings, controls and remediation workflow | `src/Web/security-auditor-ui/` |
| PostgreSQL | Structured source of truth and scan history | Deployment-managed service |
| RabbitMQ | Durable asynchronous scan jobs and retry/dead-letter flow | Deployment-managed service |
| Object storage | Private temporary or retained IaC artifacts and reports | Deployment-managed service |
| Qdrant | Optional vector retrieval store for approved knowledge | Introduced in Phase 9 |
| Delivery/runtime | Local/dev and selected production deployment configuration | `deploy/docker/` and future deployment directories |

## Suggested implementation order within each phase

1. Agree the contract and acceptance examples.
2. Add domain/schema and representative fixtures.
3. Implement the smallest component that consumes the contract.
4. Integrate through an explicit adapter/API boundary.
5. Add persistence or UI only after the underlying behavior is stable.
6. Record versioning, failure behavior, security boundaries, and operational visibility.
7. Close the milestone against its exit criteria before starting dependent milestones.

## Release planning gates

- **Architecture gate:** scope, deployment target, tenant/authentication model, and MVP feature boundary are agreed.
- **Baseline gate:** rule owners, schema, initial rules, and evidence are reviewed.
- **Scanning gate:** parsers and adapters fail safely and findings preserve provenance.
- **Product gate:** scan-to-dashboard flow and remediation tracking work end to end.
- **AI gate:** data minimization, authorization, grounding, and advisory-only behavior are reviewed.
- **Production gate:** security, support, deployment, recovery, and monitoring requirements are met.
