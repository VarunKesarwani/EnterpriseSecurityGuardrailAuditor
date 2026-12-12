# Security rules

Rules are versioned, declarative data evaluated against normalized infrastructure resources. The canonical v1 contract is [security-rule.schema.json](schema/security-rule.schema.json); the manifest contract is [baseline.schema.json](schema/baseline.schema.json). The initial AWS rules are in [baseline.v1.json](aws/baseline.v1.json). Their Terraform and CloudFormation field mapping is defined by the [AWS normalization contract](schema/aws-normalization-contract.v1.md).

## Contract and evaluation conventions

- Rule IDs are stable identifiers; `version` changes when detection semantics or remediation meaning changes. `schemaVersion` changes only when the document contract changes.
- Conditions use a bounded expression tree (`allOf`, `anyOf`, `not`) and comparisons against JSON Pointer paths in normalized `attributes`. Evaluators must reject unknown operators and never execute rule-provided code. For `exists`, `value: true` means the path is present and `value: false` means it is absent.
- Parsers/adapters normalize Terraform and CloudFormation resources into the same provider/resource/attribute shape before evaluating rules. A missing value is not implicitly equivalent to `false` or `null`.
- `metadata.owner` identifies the authoritative detector (`platform`, `checkov`, `trivy`, or `opa`) so overlapping scanner outputs can be attributed and deduplicated.
- Compliance mappings are versioned with the framework. Initial mappings target CIS AWS Foundations 5.0.0 and are marked partial. Other rules remain unmapped; do not interpret an empty mapping as compliance coverage. The catalog also records later framework versions as planned for review.
- Rule remediation is advisory and requires human approval. Rule evaluation produces evidence and a finding; it never applies infrastructure changes.

## Initial baseline

`aws/baseline.v1.json` defines 20 high-value AWS checks for S3 Block Public Access settings, public ACLs/policies, explicit encryption and TLS, SSH/RDP exposure, storage/database encryption and exposure, IAM wildcards, CloudTrail integrity validation, KMS rotation, ECR image scanning, RDS deletion protection, and plaintext load balancer listeners.

The initial normalized attributes used by these rules include `/attributes/blockPublicAcls`, `/attributes/fromPort`, `/attributes/cidrRanges`, `/attributes/storageEncrypted`, and `/attributes/wildcardActions`. Terraform and CloudFormation adapters must emit equivalent normalized attributes for equivalent resources. `scope.resourceTypes` lists accepted native resource type names; nested CloudFormation ingress entries and IAM statements are split into rule-scoped records while preserving parent source location.

Compliance catalogs and the initial evidence-backed mappings live under [compliance](../compliance/README.md).
