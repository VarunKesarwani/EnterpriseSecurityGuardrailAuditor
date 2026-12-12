# Base Architecture Design

**Status:** Initial baseline (Milestone 1)  
**Source:** [Plan AI Compliance Scanner – shared architecture conversation](https://chatgpt.com/share/6b1addf9-c7f4-83ec-b574-2c9725be6c02)

## Purpose

Build an enterprise infrastructure security and compliance platform that scans infrastructure-as-code (IaC), maps deterministic security findings to compliance controls, calculates a risk score, and helps teams remediate issues. The platform owns rule management, normalization, compliance mapping, risk scoring, and reporting while reusing established scanning engines.

The initial target is AWS infrastructure expressed as Terraform or CloudFormation. Users can upload files or connect GitHub repositories. The target architecture supports cloud-hosted and private/on-premises deployment; the MVP should validate one deployment environment first.

## Architecture decisions

| Concern | Baseline decision |
| --- | --- |
| Cloud coverage | AWS first; keep provider boundaries extensible |
| IaC inputs | Terraform and CloudFormation |
| Input channels | File upload and GitHub integration (GitHub can follow the initial upload workflow) |
| Scanner ownership | Hybrid: platform-owned rule repository, custom checks, normalization, mappings, risk, suppressions, and reporting; integrate Checkov and Trivy |
| Policy evaluation | Custom Python rules plus OPA/Rego for policy-as-code and organization policies |
| Main API | ASP.NET Core |
| Scan workers | Python, isolated from the API |
| AI orchestration | Python with LangChain; begin with one workflow and specialized chains/tools, not multiple autonomous agents |
| AI models / retrieval | OpenAI or Ollama; Qdrant for retrieval when the knowledge base is introduced |
| Rule access for AI | Python Security Rules MCP server; read-only tools/resources initially |
| Messaging | RabbitMQ for asynchronous scan jobs |
| Primary persistence | PostgreSQL for tenants, repositories, rules, controls, scans, findings, risk, and audit records |
| User interface | Angular dashboard |
| Deployment | Containerized components; preserve portability across deployment models |

## System context and component responsibilities

```mermaid
flowchart LR
  User[Security / DevSecOps user] --> UI[Angular dashboard]
  UI --> API[ASP.NET Core API / BFF]
  Source[Upload or GitHub repository] --> API
  API --> DB[(PostgreSQL)]
  API --> Queue[RabbitMQ]
  Queue --> Worker[Isolated Python scan worker]
  Worker --> Parse[IaC parsing and resource normalization]
  Parse --> Engines[Checkov / Trivy / OPA]
  Parse --> Custom[Platform custom rule engine]
  Engines --> Normalize[Finding normalization and deduplication]
  Custom --> Normalize
  Normalize --> Map[Compliance mapping]
  Map --> Risk[Deterministic risk scoring]
  Risk --> DB
  API --> UI
  AI[Python LangChain service] --> MCP[Security Rules MCP server]
  MCP --> DB
  AI --> Vector[(Qdrant, when RAG is enabled)]
  AI --> Model[OpenAI or Ollama]
  DB --> AI
```

- **Angular dashboard:** scan management, posture overview, findings explorer, compliance coverage, repository views, and remediation tracking.
- **ASP.NET Core API:** authentication/authorization boundary, upload and repository workflows, scan lifecycle APIs, reporting, and dashboard queries. It records a scan job and enqueues work rather than holding a request open for a scan.
- **Python scan worker:** processes queued jobs in disposable, resource-limited environments. Parses supported IaC, invokes scanner adapters and custom checks, normalizes/deduplicates results, maps controls, and calculates risk.
- **Scanner adapters:** integrate Checkov and Trivy for established IaC checks; OPA/Rego evaluates custom and organization policy. The platform maintains ownership metadata to avoid duplicate or conflicting checks.
- **Rule repository and engine:** versioned security rule definitions and deterministic evaluation. The scanner accesses the engine/library or internal API directly on its critical path.
- **Security Rules MCP server:** exposes authorized, read-only rule, control, mapping, remediation, and risk-policy knowledge to LangChain and approved external clients. MCP is an interoperability boundary, not the policy execution engine.
- **LangChain service:** explains authoritative findings, retrieves relevant context, summarizes compliance impact, and proposes remediation. It does not determine compliance or alter findings.
- **PostgreSQL:** source of truth for structured and historical application records. Keep the rule and scanner versions used by each scan so that old reports remain reproducible.
- **Qdrant:** optional retrieval index for approved baseline documentation and remediation knowledge; introduce after deterministic scanning is established.

## Scan lifecycle

1. A user uploads IaC files or requests a scan of a connected repository and selects the desired rule/baseline version.
2. The API validates the request, creates a scan execution record, stores permitted artifacts, and publishes a job to RabbitMQ.
3. A worker obtains the job in an isolated environment with CPU, memory, time, and filesystem limits. IaC is treated as untrusted input; the platform does not run Terraform apply or deploy CloudFormation.
4. Parsers and scanner adapters inspect Terraform and CloudFormation. Checkov, Trivy, OPA, and platform-owned rules run according to explicit rule ownership and configuration.
5. Adapter outputs are converted into the provider-independent resource and finding model. Findings are deduplicated using stable rule/resource/location identifiers while preserving source-engine references.
6. Deterministic platform logic attaches versioned compliance mappings and calculates risk. These records, along with rule/scanner versions and scan status, are persisted.
7. The API exposes scan progress and results to the dashboard. The UI presents severity counts, score, compliance coverage, finding details, and history.
8. When requested, LangChain retrieves relevant rule/control/remediation guidance through MCP and produces advisory explanations and proposed changes. Suggestions are labeled as AI-generated and remain subject to policy validation and human approval.

## Data and domain boundaries

The platform data falls into five groups:

1. **IaC inputs and provenance:** source file metadata, repository, branch, commit, and optional deployed-state context. Avoid retaining raw files longer than required by product policy.
2. **Security baseline:** versioned rules with provider/resource scope, detection condition, severity, category, rationale, remediation, references, and enabled state.
3. **Compliance catalog:** versioned frameworks and controls, with many-to-many rule-to-control mappings and mapping provenance.
4. **Scan history:** executions, files/resources examined, normalized findings, score snapshots, remediation state, and audit events.
5. **AI knowledge:** approved baseline documentation, control explanations, rule descriptions, secure IaC examples, and remediation guidance. Add retrieval/embeddings after core scanning works.

Core entities include Organization, Repository, ScanExecution, ScanFile, InfrastructureResource, SecurityRule, RuleVersion, ComplianceFramework, ComplianceControl, RuleComplianceMapping, SecurityFinding, FindingRemediation, RiskScore, and AuditLog. Findings reference immutable rule and scanner versions used at scan time. A technical rule may map to several controls, and controls may require multiple checks.

### Canonical resource and finding concepts

- **InfrastructureResource:** stable resource identity, provider, resource type, source location, normalized attributes, and source format.
- **SecurityRule:** stable rule ID, version, title, provider/resource scope, category, severity, deterministic condition, rationale, remediation guidance, references, engine ownership, and status.
- **SecurityFinding:** scan and resource references, rule ID/version, severity, evidence, source location, explanation template, compliance mappings, lifecycle status, and deduplication key.
- **RiskScore:** score value and scale, calculation/model version, contributing findings, and timestamp. Scores are snapshots and are reproducible from their recorded inputs.
- **Remediation:** proposed or approved action, origin (rule/AI/human), validation status, and lifecycle history.

The rule schema should remain declarative and versioned. Conditions evaluate normalized resource attributes with a bounded operator set; they must not execute arbitrary code. Source-text matching alone is insufficient for decisions that depend on IaC semantics.

## Security Rules MCP contract

Initial tools:

- `search_security_rules` — filter by provider, resource type, category, or query.
- `get_security_rule` — retrieve a complete rule version.
- `list_security_rules` — list rules with filters such as severity and status.
- `get_compliance_controls` — retrieve framework/control definitions.
- `get_rule_compliance_mapping` — return applicable controls and mapping versions.
- `get_remediation_guidance` — retrieve approved remediation guidance.
- `explain_risk_score` — explain the deterministic score policy and contributing factors.

Potential read-only resources include `security://rules/aws`, `security://rules/terraform`, `security://compliance/cis`, `security://compliance/nist`, and `security://risk/scoring-policy`. Use the Python MCP SDK/FastMCP with Streamable HTTP where supported, authentication and authorization, tenant scoping, and audit logging. Do not expose arbitrary policy execution, rule mutation, or unrestricted repository/file access. The scan worker calls the rule engine directly rather than routing every evaluation through MCP.

## Risk scoring and dashboard

The score is deterministic and versioned. The initial severity weights proposed in the source design are Critical = 10, High = 7, Medium = 4, Low = 1, Informational = 0. The aggregation formula and exposure denominator must be specified and validated before implementation; the score should not be presented as an objective probability. A later model can incorporate exposure, exploitability, business criticality, internet reachability, and compensating controls.

The dashboard should show the score with its scale and model version, trend over time, findings grouped by severity, top issues, compliance coverage, and repository-level posture. AI explanations can clarify results but never change the calculated score.

## Security and operational requirements

- Run scans in disposable, isolated workers with strict resource and execution-time limits.
- Treat uploaded files and repository content as untrusted; do not execute arbitrary code from IaC.
- Do not deploy or apply infrastructure changes during scanning.
- Enforce tenant isolation for repositories, artifacts, scans, findings, and MCP queries.
- Detect and redact secrets and sensitive values before sending any context to an LLM.
- Keep LLM access limited to the minimum finding/context needed; record AI model and prompt/workflow versions where appropriate.
- Require deterministic policy validation and human approval before applying any suggested remediation.
- Preserve audit history and the exact rule, mapping, scanner, and risk-model versions used by each scan.
- Pin and scan worker images and dependencies; apply least privilege to queues, databases, storage, and integrations.
- Keep MCP read-only initially; any future administrative operations require explicit authorization and audit events.

## Initial MVP boundary

- AWS, Terraform, and CloudFormation.
- Approximately 15–20 high-value rules, including public S3 access, unrestricted SSH/RDP, publicly accessible databases, unencrypted EBS/RDS, IAM wildcard permissions, missing CloudTrail, missing S3 encryption, overly broad security group rules, and insecure TLS.
- Upload-based scanning first; preserve the repository integration boundary for GitHub.
- Hybrid scanning, normalized findings, compliance mappings, deterministic score, and a basic dashboard.
- AI explanations and remediation suggestions are advisory. RAG and external GitHub/CI integrations can follow the core scan lifecycle.
- One validated deployment environment for the MVP; portable components and private deployment remain architectural goals.

## Delivery sequence

1. Freeze domain model, rule schema, compliance schema, and scan workflow.
2. Build the versioned security rule repository and deterministic custom rule engine.
3. Add the read-only Security Rules MCP server.
4. Integrate Terraform/CloudFormation parsing with Checkov and Trivy.
5. Add OPA/Rego and organization policy support; normalize and deduplicate findings.
6. Implement compliance mapping and deterministic risk scoring.
7. Deliver scan orchestration, persistence, and APIs with RabbitMQ and isolated Python workers.
8. Build the Angular risk, finding, compliance, and history views.
9. Add the LangChain explanation/remediation workflow and Qdrant retrieval.
10. Add GitHub pull request scanning, CI/CD gates, and enterprise deployment options.

## Related architecture artifacts

This document captures the base architecture from the shared planning chat. Detailed contracts should be maintained as they are designed:

- Security rule schema and domain model
- Compliance framework/control schema
- PostgreSQL schema
- Security Rules MCP specification
- Scan workflow and normalized finding contract

Phase 1 implementation artifacts are documented in [rules/README.md](../../rules/README.md), with the v1 JSON Schemas, AWS baseline manifest, and .NET domain records under `src/Core/SecurityAuditor.Domain/`.

The current Phase 1 artifacts include partial, sourced CIS AWS Foundations 5.0.0 mappings and a Terraform/CloudFormation attribute contract. See [compliance catalog policy](../../compliance/README.md) and [AWS normalization contract](../../rules/schema/aws-normalization-contract.v1.md). CIS 7.1.0 and NIST/PCI are recorded for later review; the rule pack does not claim mappings to them.

