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
- AI is advisory: deterministic rules produce findings; the LangChain assistant retrieves approved rule/control context, explains a finding, and proposes a remediation for human review.
- The project starts as a modular application with isolated scan workers.

The domain, AWS rules, Terraform and CloudFormation scanners, and deterministic evaluation libraries are implemented. An interview-demo path is being added: submit sample IaC to the API, display rule findings in a dashboard, request an AI explanation, and record an approve/reject decision for each remediation suggestion. It is a local demo slice; persistence, authentication, and production hardening remain roadmap work.

The Phase 4 scanner libraries accept a file or directory and return `InfrastructureResource` records plus diagnostics. See [scanner input limits](docs/architecture/PHASE4_SCANNER_LIMITS.md) for accepted inputs and the statically supported syntax.

The deterministic rule-pack loader, selector, and evaluator are in `src/Core/SecurityAuditor.PolicyEngine/`.

Phase 5 scanner adapters and restricted Docker execution are in `src/Scanner/`. Their fixture-driven tests are in `tests/scanner/SecurityAuditor.Scanner.Tests.csproj`; external scanner runs require locally available images pinned by SHA-256 digest.

The versioned compliance catalog loader and deterministic control assessment engine are in `src/Core/SecurityAuditor.Compliance/`.

See [architecture overview](docs/architecture/README.md) for the initial boundaries.

## Run the interview demo

From the repository root, configure an OpenAI or Ollama model for the LangChain assistant, then start the assistant service:

```powershell
Set-Location src/AI/security_assistant
python -m pip install -e .
$env:AI_ASSISTANT_TOKEN = "<local-service-token>"
$env:OPENAI_API_KEY = "<your-key>"
security-auditor-assistant
```

In another terminal, configure the .NET API with the same service token and start it from the repository root:

```powershell
$env:AI_ASSISTANT_URL = "http://127.0.0.1:8091"
$env:AI_ASSISTANT_TOKEN = "<local-service-token>"
dotnet run --project src/API/SecurityAuditor.API --urls http://localhost:5080
```

Open `http://localhost:5080`. The API serves a dependency-free dashboard preview. The Angular source is in `src/Web/security-auditor-ui`; after npm registry access is available, run `npm install`, then `npm run build` there to compile Angular into the API's `wwwroot`. For Ollama, set `AI_MODEL_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://localhost:11434`, and `AI_MODEL=<installed-model>` in the assistant process instead of configuring `OPENAI_API_KEY`.

The demo stores review decisions in memory and is intended for local interview use. It does not apply IaC changes. Do not expose the demo endpoints as a production service.
