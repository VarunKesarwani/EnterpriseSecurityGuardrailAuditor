# Phase 6 golden examples

`risk-v1.golden.json` contains versioned inputs and expected score/denominator outputs consumed by `Phase6GoldenTests`.

The executable golden cases also cover:

- Cross-engine alias merging, canonical JSON property ordering, path separator normalization, provenance retention, and stable finding IDs.
- Distinct evidence remaining distinct; malformed severity, missing resource identity, and null evidence producing warning diagnostics.
- Reviewed `supports` mappings yielding pass/fail/indeterminate outcomes and preserving policy failures after workflow dispositions.
- End-to-end Phase 6 aggregation of scanner results, normalized findings, compliance results, and versioned risk inputs.
- Risk model version changes generating separate snapshots with their applicable weights captured in the input records.

The synthetic single-rule compliance catalog in these tests changes one mapping to `supports` only to exercise the evaluator's pass path. The checked-in CIS mapping set remains approved as `partiallySupports`; the tests do not change that policy or assert full framework compliance.
