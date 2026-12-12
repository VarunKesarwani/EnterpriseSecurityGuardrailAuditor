# Initial Architecture Boundaries

The project-wide baseline is documented in [Base Architecture Design](ARCHITECTURE.md), based on the [shared architecture conversation](https://chatgpt.com/share/6b1addf9-c7f4-83ec-b574-2c9725be6c02).

This scaffold follows the agreed modular layout:

- `src/API`: application API boundary.
- `src/Core`: domain, application workflows, and infrastructure concerns.
- `src/Scanner`: Terraform and CloudFormation scanning boundaries plus Checkov, Trivy, and OPA adapters.
- `src/Workers`: asynchronous scan execution.
- `src/AI`: LangChain-based compliance explanation and remediation assistance.
- `src/Web`: dashboard UI.
- `rules`: provider-specific rule definitions, with AWS as the initial target.
- `compliance`: framework definitions and control mappings.
- `tests`: scanner, policy, integration, and security test areas.
- `deploy`: deployment assets.

The canonical security rule schema and initial domain model are implemented in the rules and core areas. Scanner outputs normalize into a provider-independent finding model. AI output remains advisory; deterministic policy evaluation owns pass/fail decisions.

See [Base Architecture Design](ARCHITECTURE.md) and the implemented [rule schema and AWS baseline](../../rules/README.md).

See the [Implementation Roadmap](IMPLEMENTATION_ROADMAP.md) for sequenced phases, milestones, functional requirements, component ownership, and exit criteria.

The Security Rules MCP server is a read-only interoperability boundary for rule/control knowledge. The scanner evaluates rules through its local engine or internal API, and MCP does not execute policies or own compliance decisions.
