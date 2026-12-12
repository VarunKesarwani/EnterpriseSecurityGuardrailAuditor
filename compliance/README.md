# Compliance catalogs

The catalog schema is [framework-catalog.schema.json](schema/framework-catalog.schema.json); individual versioned control catalogs use [control-catalog.schema.json](schema/control-catalog.schema.json). The top-level [catalog.v1.json](catalog.v1.json) records framework versions and their planning status.

## Initial mapping policy

- **Active mapping target:** CIS AWS Foundations Benchmark 5.0.0. The first control mappings are explicitly partial and reference the public AWS Security Hub control-to-CIS crosswalk. See [CIS AWS controls](cis/aws-foundations-5.0.0.json).
- **Planned:** CIS AWS Foundations Benchmark 7.1.0, NIST SP 800-53 Rev. 5 Release 5.2.0, and PCI DSS 4.0.1. These are recorded for planning; rule-to-control mappings are not asserted yet.
- Compliance mappings are technical relationships, not a certification or an assertion that a system is compliant with an entire framework.
- A rule with no reviewed mapping has an empty mapping list. The product must display that as unmapped/unassessed, never as passing coverage.
- A rule mapping marked `partiallySupports` contributes evidence toward a control; it cannot establish that the entire control passes.

The CIS v5.0.0 mapping target is selected because AWS publishes a control-to-requirement crosswalk for that exact version. The CIS November 2026 update reports a newer v7.1.0 release; it remains planned until its requirement mappings are reviewed for this product.
