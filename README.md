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

The selected interview challenge is Project 2, Enterprise Security Guardrail Auditor. The challenge runtime is Python-based and API-first, uses SQLite, scans Terraform and CloudFormation for risky AWS configuration, and serves a risk-score dashboard. Existing C# scanner libraries remain in the repository as earlier engineering work; the challenge demo runtime is the Python API in `src/API/security_auditor_api/`.

The Phase 4 scanner libraries accept a file or directory and return `InfrastructureResource` records plus diagnostics. See [scanner input limits](docs/architecture/PHASE4_SCANNER_LIMITS.md) for accepted inputs and the statically supported syntax.

The deterministic rule-pack loader, selector, and evaluator are in `src/Core/SecurityAuditor.PolicyEngine/`.

Phase 5 scanner adapters and restricted Docker execution are in `src/Scanner/`. Their fixture-driven tests are in `tests/scanner/SecurityAuditor.Scanner.Tests.csproj`; external scanner runs require locally available images pinned by SHA-256 digest.

The versioned compliance catalog loader and deterministic control assessment engine are in `src/Core/SecurityAuditor.Compliance/`.

See [architecture overview](docs/architecture/README.md) for the initial boundaries.

## Run the interview demo

Create one Python 3.11+ environment and install both local Python packages:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e src/API/security_auditor_api -e src/AI/security_assistant
```

Start the LangChain assistant in one terminal:

```powershell
$env:AI_ASSISTANT_HOST = "127.0.0.1"
$env:AI_ASSISTANT_PORT = "8091"
$env:AI_ASSISTANT_TOKEN = "<local-service-token>"
$env:AI_MODEL_PROVIDER = "openai"
$env:OPENAI_API_KEY = "<your-key>"
security-auditor-assistant
```

In another terminal, configure the Python API with the same service token and start it from its project directory:

```powershell
Set-Location <repository-root>
.\.venv\Scripts\Activate.ps1
$env:AI_ASSISTANT_URL = "http://127.0.0.1:8091"
$env:AI_ASSISTANT_TOKEN = "<local-service-token>"
Set-Location src/API/security_auditor_api
$env:SECURITY_AUDITOR_REPO_ROOT = (Resolve-Path ../../..).Path
security-auditor-api
```

Open `http://127.0.0.1:5080`. The Python API serves the dependency-free dashboard preview and persists scans and review decisions in SQLite. The Angular source is in `src/Web/security-auditor-ui`; after npm registry access is available, run `npm install`, then `npm run build` there to compile Angular into the dashboard folder. For Ollama, set `AI_MODEL_PROVIDER=ollama`, `OLLAMA_BASE_URL=http://localhost:11434`, and `AI_MODEL=<installed-model>` in the assistant process instead of configuring `OPENAI_API_KEY`.

The Python API persists scan summaries, findings, human review decisions, and remediation workflow history in SQLite. AI explanations are advisory and require the separately configured LangChain assistant; they never alter deterministic findings or apply IaC changes. The demo endpoints do not provide user authentication and are intended for local interview use only. Do not expose them as a production service.
