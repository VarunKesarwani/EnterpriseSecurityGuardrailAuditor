# Compliance catalogs

The catalog schema is [framework-catalog.schema.json](schema/framework-catalog.schema.json); individual versioned control catalogs use [control-catalog.schema.json](schema/control-catalog.schema.json). The top-level [catalog.v1.json](catalog.v1.json) records framework versions and their planning status.

## Initial mapping policy

- **Active mapping target:** CIS AWS Foundations Benchmark 5.0.0. The first control mappings are explicitly partial and reference the public AWS Security Hub control-to-CIS crosswalk. See [CIS AWS controls](cis/aws-foundations-5.0.0.json).
- **Planned:** CIS AWS Foundations Benchmark 7.1.0, NIST SP 800-53 Rev. 5 Release 5.2.0, and PCI DSS 4.0.1. These are recorded for planning; rule-to-control mappings are not asserted yet.
- Compliance mappings are technical relationships, not a certification or an assertion that a system is compliant with an entire framework.
- A rule with no reviewed mapping has an empty mapping list. The product must display that as unmapped/unassessed, never as passing coverage.
- A rule mapping marked `partiallySupports` contributes evidence toward a control; it cannot establish that the entire control passes.
- Framework entries, control catalogs, and mapping catalogs may carry `effectiveFrom`/`effectiveTo` dates. Unknown dates are omitted rather than inferred. Control hierarchy parent IDs must resolve within the pinned control catalog and may not contain cycles.
- Rule-to-control mapping review metadata is stored in versioned CIS mapping catalogs under `mappings/`, separate from rule detection semantics. Every row pins the exact rule version, control, mapping type, rationale, and source. Mapping catalog `1.0.0` is the original pending-review release; `1.0.1` records the first decision; `1.0.2` records seven approved mappings; `1.0.3` records eleven approved mappings, including both EC2 rules; `1.0.4` records the completed review of all fifteen mappings. Approved or rejected rows carry the reviewer's name and timestamp. Changes to rule references are released in a new baseline version as well.

## Deterministic control assessment

`src/Core/SecurityAuditor.Compliance/` loads the framework, control, mapping, and rule-pack versions together and rejects broken or mismatched references. Each assessment records the scan ID, framework/control versions, hashes for the framework, control, mapping, and baseline files, mapping-set version, and evidence paths/resources/source locations.

- `NotAssessed`: no mapping exists, every mapping was rejected, or no rule checks were supplied for a fully reviewed mapping set.
- `NotApplicable`: all approved mapped checks were explicitly marked not applicable.
- `Fail`: any approved mapped rule matched a violation.
- `Pass`: every applicable mapping was approved, uses `supports`, and all observations were `noMatch`.
- `PartiallyAssessed`: the applicable checks produced no violation, but at least one approved mapping is `partiallySupports` or `tests`.
- `Indeterminate`: a check is missing, not evaluated, indeterminate, or tied to a mapping still awaiting review. If the mapping set itself is pending review and no check is supplied, the result is indeterminate pending that review.

Only `Pass`, `Fail`, and `PartiallyAssessed` count toward coverage. `NotAssessed`, `NotApplicable`, and `Indeterminate` remain distinct and are excluded from that coverage denominator. Since the current mappings are pending human review, they cannot produce a passing result until approved.

The CIS v5.0.0 mapping target is selected because AWS publishes a control-to-requirement crosswalk for that exact version. The CIS November 2026 update reports a newer v7.1.0 release; it remains planned until its requirement mappings are reviewed for this product.
