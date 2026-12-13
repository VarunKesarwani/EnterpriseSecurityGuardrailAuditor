# Phase 9 advisory assistant and Security Rules MCP

This Python package contains the LangChain advisory workflow and a read-only MCP server. The Python challenge API at `src/API/security_auditor_api/` calls the assistant at `POST /v1/explain`; deterministic scanning and SQLite-backed finding/review state remain in that API. AI output cannot alter scan results.

## Run locally

From this directory, install with `python -m pip install -e .`. Set `SECURITY_AUDITOR_REPO_ROOT` to the repository root when running outside the checkout. Start the HTTP assistant with `security-auditor-assistant` and configure the Python API with `AI_ASSISTANT_URL=http://127.0.0.1:8091` and `AI_ASSISTANT_TOKEN` set to the same private service token.

Choose `AI_MODEL_PROVIDER=openai` with `OPENAI_API_KEY` and optional `AI_MODEL` (default `gpt-4o-mini`), or `AI_MODEL_PROVIDER=ollama` with `OLLAMA_BASE_URL` and `AI_MODEL` (default `qwen2.5:7b`). The service token is for the API-to-assistant boundary; the model credential is only read by the assistant process. Do not expose the assistant port publicly.

Run the MCP service over local stdio with `security-rules-mcp`. For remote Streamable HTTP, set `MCP_TRANSPORT=streamable-http`, `MCP_JWT_SECRET` (at least 32 characters), `MCP_JWT_ISSUER`, and `MCP_JWT_AUDIENCE`. Every HTTP request must carry an HS256 bearer token with `sub`, `tenant_id`, `iss`, `aud`, `iat`, and `exp`. The default listener is loopback; set `MCP_HOST` to a private container interface only when running behind the platform's TLS and token-issuance boundary. Stdio is intended only for a trusted local MCP host. The MCP tools read shared approved rule/control data and never accept tenant-selected file paths or finding state.

## Data and safety boundaries

- Catalog reads are pinned to checked-in AWS baseline `1.0.4`, partial CIS AWS Foundations `5.0.0`, and mapping set `1.0.4`; the response includes source IDs and version pins. BM25 retrieval runs over those checked-in rule/control/mapping documents through LangChain. Unreviewed mappings are excluded.
- The assistant accepts a bounded finding object, then allowlists the needed fields, caps values, and redacts common cloud keys, tokens, private keys, URL credentials, and secret-like fields before model context is built. Repository source files are never sent. Prompt and retrieved text are treated as untrusted content; retrieved evidence is capped.
- OpenAI and Ollama use the same prompt, retrieval, structured response, and advisory semantics. Provider errors return an unavailable response; callers retain deterministic findings.
- Assistant logs record request ID, model, prompt version, and source count, never finding contents or credentials. Durable MCP tool-call audit and review history still need production persistence. There is no arbitrary code/policy execution, rule mutation, repository access, or remediation application.
- AI advice must be reviewed by a human. The challenge API records an explicit approve/reject decision and reason in SQLite. Approval does not apply IaC. A later change workflow must re-scan proposed IaC deterministically before application.

## Tools

`search_rules`, `get_rule`, `get_control`, `get_approved_mappings`, and `get_risk_model` expose bounded, read-only catalog access. These tools operate on versioned shared catalogs; tenant authentication on remote HTTP is an access gate, not a partition over shared security knowledge. Finding-level authorization remains the responsibility of the authenticated application API.
