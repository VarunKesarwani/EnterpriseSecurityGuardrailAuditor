# Security rules

Rules are versioned, declarative data evaluated against normalized infrastructure resources. The canonical v1 contract is [security-rule.schema.json](schema/security-rule.schema.json); the manifest contract is [baseline.schema.json](schema/baseline.schema.json). The initial AWS rules are in [baseline.v1.json](aws/baseline.v1.json). Their Terraform and CloudFormation field mapping is defined by the [AWS normalization contract](schema/aws-normalization-contract.v1.md).

## Contract and evaluation conventions

- Rule IDs are stable identifiers; `version` changes when detection semantics or remediation meaning changes. `schemaVersion` changes only when the document contract changes.
- Conditions use a bounded expression tree (`allOf`, `anyOf`, `not`) and comparisons against JSON Pointer paths in normalized `attributes`. Evaluators must reject unknown operators and never execute rule-provided code. For `exists`, `value: true` means the path is present and `value: false` means it is absent.
- Parsers/adapters normalize Terraform and CloudFormation resources into the same provider/resource/attribute shape before evaluating rules. A missing value is not implicitly equivalent to `false` or `null`.
- `metadata.owner` identifies the authoritative detector (`platform`, `checkov`, `trivy`, or `opa`) so overlapping scanner outputs can be attributed and deduplicated.
- Compliance mappings are versioned with the framework. Initial mappings target CIS AWS Foundations 5.0.0 and are marked partial. Other rules remain unmapped; do not interpret an empty mapping as compliance coverage. The catalog also records later framework versions as planned for review.
- Rule remediation is advisory and requires human approval. Rule evaluation produces evidence and a finding; it never applies infrastructure changes.
- The Phase 2 implementation is in `src/Core/SecurityAuditor.PolicyEngine/`. It loads checked-in baseline JSON, enforces the v1 document contract (including required fields, enums, identifier/version patterns, unique IDs, pointer and reference formats, and unknown-property rejection), rejects unsupported schema versions, selects active rules by baseline/provider/resource/IaC format, and evaluates conditions without executing rule content. `LoadDirectory` skips the schema folder, so it accepts the repository's `rules/` root.
- Evaluations return `match`, `noMatch`, or `indeterminate`. A missing attribute is indeterminate except for `exists`; explicit `null` is present and compares as JSON null. String comparison is ordinal, numeric comparison uses decimals, `in` checks array membership, and `contains` checks array membership or an ordinal string substring.
- JSON object equality ignores property order; array equality preserves order. A baseline release is identified by `baselineId` and semantic `version`. Released files are immutable: any content change, including a rule condition or mapping, requires a new baseline version. The loader computes a SHA-256 for the loaded bytes so callers can pin the exact pack content. Rule changes also require a new rule version.
- `aws/baseline.v1.0.1.json` updates the `AWS-S3-001` source reference to the bucket-level AWS Security Hub S3.8 control. `aws/baseline.v1.0.2.json` updates the same reference for `AWS-S3-002` through `AWS-S3-004`; `aws/baseline.v1.0.3.json` records the next approved mapping release; `aws/baseline.v1.0.4.json` records the completed AWS CIS review. Earlier releases remain unchanged.

## Initial baseline

`aws/baseline.v1.json` defines 20 high-value AWS checks for S3 Block Public Access settings, public ACLs/policies, explicit encryption and TLS, SSH/RDP exposure, storage/database encryption and exposure, IAM wildcards, CloudTrail integrity validation, KMS rotation, ECR image scanning, RDS deletion protection, and plaintext load balancer listeners.

The initial normalized attributes used by these rules include `/attributes/blockPublicAcls`, `/attributes/fromPort`, `/attributes/cidrRanges`, `/attributes/storageEncrypted`, and `/attributes/wildcardActions`. Terraform and CloudFormation adapters must emit equivalent normalized attributes for equivalent resources. `scope.resourceTypes` lists accepted native resource type names; nested CloudFormation ingress entries and IAM statements are split into rule-scoped records while preserving parent source location.

Compliance catalogs and the initial evidence-backed mappings live under [compliance](../compliance/README.md).
