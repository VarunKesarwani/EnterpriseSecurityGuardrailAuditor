# Phase 6 finding and risk contract

This contract defines deterministic Phase 6 behavior before persistence is introduced in Phase 7.

`ScanAssessmentPipeline.EvaluateCompletedScan` is the orchestration boundary: it requires successful adapter results, normalizes their findings, merges those findings with the full rule-check set, evaluates reviewed compliance mappings, calculates a risk snapshot, and returns the combined completed-scan assessment. The returned assessment retains the merged rule checks and their outcomes; together with the compliance catalog/baseline versions and hashes in the report, these are the inputs required to replay control evaluation. It rejects failed, timed-out, incomplete adapters and malformed normalized observations so partial or silently discarded scanner results cannot be reported as a completed assessment.

## Canonical findings

`FindingNormalizer` converts scanner adapter observations into `SecurityFinding` records.

- Required observation data is a known engine, engine rule ID, severity, non-null JSON evidence, and either a resource ID or source path. Malformed observations are skipped with a diagnostic.
- Rule IDs are preserved by default. Supply the optional engine/rule alias resolver only for reviewed aliases that identify the same canonical rule across engines.
- Rule version is the observation's rule version, or `unversioned` when the engine does not report one.
- Source paths use forward slashes, repeated separators are collapsed, resource IDs are trimmed, and evidence object properties are recursively sorted. Array order is retained; decimal-compatible JSON numbers use normalized decimal formatting.
- The deduplication key is SHA-256 over canonical rule ID, resource ID, normalized path and line, and canonical evidence. Engine identity is excluded so reviewed equivalent engine findings can merge. Different evidence remains distinct.
- A merge keeps all original engine observations and the union of rule compliance mappings. The representative severity is the highest observed severity (Critical, High, Medium, Low, Informational). Finding IDs are deterministic UUIDs derived from the deduplication key.
- `FindingStatus` tracks workflow disposition. It does not remove a finding from scan history; persistence and audit history are implemented in Phase 7.

Illustrative normalization outcomes:

| Input observations | Result |
| --- | --- |
| Same canonical rule, resource, path, line, and evidence; reported by Checkov and OPA | One finding with both observations |
| Same rule/resource/location but different evidence | Two findings |
| Missing severity, null evidence, or no resource and no path | Observation skipped with a warning diagnostic |

## Compliance outcomes

`ComplianceEvaluator` remains the authority for control status and uses the loaded, versioned catalogs and reviewed mappings. `ComplianceFindingAdapter.Merge` adds canonical findings as `Match` observations to a complete set of rule evaluation checks. Callers must provide clean and not-evaluated rule checks too; findings alone cannot establish passing controls.

Finding workflow status does not rewrite policy outcome. Suppressed, accepted-risk, resolved, and false-positive findings remain `Match` compliance evidence until a later scan produces a different policy result. Pending or rejected mappings cannot establish a pass; missing checks, pending mappings, and indeterminate evaluations remain indeterminate/not assessed according to the existing evaluator.

## Risk model v1

Model version: `risk-v1`.

| Severity | Weight |
| --- | ---: |
| Critical | 10 |
| High | 7 |
| Medium | 4 |
| Low | 1 |
| Informational | 0 |

Only `Open` findings contribute points. `AcceptedRisk`, `Suppressed`, `Resolved`, and `FalsePositive` are excluded from active points and reported in excluded counts. Findings must already be deduplicated and belong to the supplied scan execution.

Let `P` be the sum of active finding weights and `R` the number of assessed resources:

```text
maximumRiskPoints = 10 * R
score = 0, when maximumRiskPoints = 0
score = round-to-2-decimals(min(100, 100 * P / maximumRiskPoints)), otherwise
```

The score is a normalized severity index on a 0–100 scale, not breach probability. The cap prevents multiple findings on a small resource set from exceeding 100. The snapshot records the full severity-weight table, each finding's severity/status/applied weight and inclusion flag, raw points, denominator, resource count, active severity counts, excluded status counts, contributing deduplication keys, model version, and calculation time. `RiskScoreCalculator.Recalculate` can calculate a new model directly from those stored inputs; each calculation receives a new snapshot ID and leaves the earlier snapshot intact.

Worked examples:

| Assessed resources | Active findings | Raw points / max points | Score |
| ---: | --- | ---: | ---: |
| 1 | 1 Critical | 10 / 10 | 100 |
| 2 | 1 High, 1 Medium | 11 / 20 | 55 |
| 1 | 1 Low | 1 / 10 | 10 |
| 4 | No findings | 0 / 40 | 0 |
| 1 | 1 Critical, 1 High | 17 / 10 (capped) | 100 |
| 2 | 1 suppressed Critical | 0 / 20 | 0 |

The `RiskScoreCalculator` uses the `risk-v1` model by default and accepts a complete versioned model plus optional timestamp so callers can reproduce calculations. A zero-resource scan produces a zero score and zero denominator. Invalid, duplicate, or cross-scan findings are rejected instead of silently changing the score.
