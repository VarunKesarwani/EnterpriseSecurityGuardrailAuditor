# Infrastructure Security & Compliance Auditor

Initial project scaffold for a provider-independent infrastructure security and compliance auditor. AWS is the first implementation target; Terraform and CloudFormation are the initial input formats.

## Project structure

```text
InfrastructureSecurityAuditor/
├── src/
│   ├── API/SecurityAuditor.API/
│   ├── Core/
│   │   ├── SecurityAuditor.Domain/
│   │   ├── SecurityAuditor.Application/
│   │   └── SecurityAuditor.Infrastructure/
│   ├── Scanner/
│   │   ├── SecurityAuditor.Scanner.Common/
│   │   ├── TerraformScanner/
│   │   ├── CloudFormationScanner/
│   │   ├── CheckovAdapter/
│   │   ├── TrivyAdapter/
│   │   ├── OPAAdapter/
│   │   └── PlatformRuleAdapter/
│   ├── Workers/ScanWorker/
│   ├── AI/
│   │   ├── ComplianceAgent/
│   │   └── RemediationAgent/
│   └── Web/security-auditor-ui/
├── rules/{aws,azure,gcp}/
├── compliance/{cis,nist,pci}/
├── tests/{scanner,policies,integration,security}/
└── deploy/docker/
```

The folders are rooted directly in this repository; `InfrastructureSecurityAuditor/` is the logical project root, not an additional nested directory.

## Architecture direction

- Hybrid scanning: platform-owned rules, normalization, compliance mapping, risk scoring, and reporting, with Checkov, Trivy, and OPA integrations.
- AI orchestration uses LangChain. AI explains findings and proposes remediation; deterministic rules and policy evaluation determine compliance results.
- The project starts as a modular application with isolated scan workers.

The initial domain records, rule schemas, AWS baseline, and first static Terraform and CloudFormation scanner libraries are implemented. The APIs, workers, persistence, AI workflows, and dashboard are still to be built according to the [implementation roadmap](docs/architecture/IMPLEMENTATION_ROADMAP.md).

The Phase 4 scanner libraries accept a file or directory and return `InfrastructureResource` records plus diagnostics. See [scanner input limits](docs/architecture/PHASE4_SCANNER_LIMITS.md) for accepted inputs and the statically supported syntax.

The deterministic rule-pack loader, selector, and evaluator are in `src/Core/SecurityAuditor.PolicyEngine/`.

Phase 5 scanner adapters and restricted Docker execution are in `src/Scanner/`. Their fixture-driven tests are in `tests/scanner/SecurityAuditor.Scanner.Tests.csproj`; external scanner runs require locally available images pinned by SHA-256 digest.

The versioned compliance catalog loader and deterministic control assessment engine are in `src/Core/SecurityAuditor.Compliance/`.

See [architecture overview](docs/architecture/README.md) for the initial boundaries.
