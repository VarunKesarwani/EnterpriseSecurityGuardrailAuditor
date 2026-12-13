# Phase 5 deterministic adapter fixtures

Each adapter directory contains a `scenarios.json` manifest and deterministic JSON output for clean, finding, and malformed-output cases. The timeout and tool-failure cases describe the simulated container-runner response. `SecurityAuditor.Scanner.Tests` uses a fake runner to replay these scenarios without requiring Docker, network access, or scanner images. The same exact tool-version probe is supplied before each scenario.

The `input/` directory is the minimal read-only IaC input. The OPA bundle fixture is copied into a bounded staging directory before the adapter invokes the runner.
