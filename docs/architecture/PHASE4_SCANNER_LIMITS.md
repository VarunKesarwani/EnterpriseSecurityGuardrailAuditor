# Phase 4 scanner input and parser limits

The first scanner increment is static and offline. It never runs Terraform, resolves providers, expands remote modules, deploys CloudFormation, or contacts AWS.

## Intake defaults

- Accept `.tf`, `.tfvars`, `.yaml`, `.yml`, and `.json` files.
- Reject archive files; callers must extract an archive before scanning.
- Limit a scan to 500 accepted files, 2,000,000 bytes per file, 20,000,000 bytes total, and 10,000 parsed resources. Callers can lower or raise these limits through `ScanOptions`.
- Ignore `.git`, `.terraform`, `node_modules`, and `vendor` directories.
- Reject ZIP archives and symbolic links/reparse points. Limit nested Terraform/YAML structures to 128 levels and expanded YAML documents to 100,000 nodes.
- Any malformed input or intake limit violation returns no resources and `IsComplete = false`.

## Terraform subset

The parser reads static `resource`, `variable`, and local `module` blocks, literal strings/numbers/booleans, lists, objects, nested blocks, literal heredocs, simple `var.name` references backed by root `.tfvars` or a literal variable default, and literal module input values. Nested ingress and egress blocks in `aws_security_group` also produce individual normalized security-group-rule resources. Local module source paths must remain under the selected scan root. It does not fetch remote modules, expand dynamic module instances (`count`/`for_each`), evaluate functions, interpolation beyond a simple whole-string variable reference, conditionals, loops, dynamic resource blocks, or provider state. Unresolved variables and unsupported expressions are `null` attributes with warning diagnostics and make the result incomplete. Cycles, nesting over 16 modules, and local paths outside the scan root are reported and not expanded.

## CloudFormation subset

The parser reads one YAML or JSON template per file and static AWS resource `Type` values. It retains ordinary property values, converts YAML short-form intrinsic tags to explicit intrinsic objects, and represents unresolved intrinsic-valued properties as `null` with a warning. It resolves a static listener `!Ref`/`Ref` to a load balancer in the same template to establish `internetFacing`; other intrinsic functions are not evaluated. Non-AWS resource types are skipped with a warning; malformed template structure invalidates the scan result.

## Normalized coverage and indeterminate semantics

The scanner normalizes the public-access-block booleans (including false defaults when no bucket-level configuration exists), encryption-configuration presence, security-group protocol/ports/CIDRs, EBS and RDS booleans, CloudTrail and KMS booleans, ECR scan-on-push, static IAM policy statement wildcards, and static load-balancer/listener fields. IAM statements are emitted as individual resources. Effective S3 ACL/policy access and TLS policy remain indeterminate because they require complete cross-resource policy analysis; scans emit null attributes and a warning rather than asserting a result. A Terraform listener also remains indeterminate if its load-balancer reference cannot be statically resolved.

Source paths are relative to the scan root. Resource addresses and resource type are retained; line numbers identify the resource declaration where available. YAML source lines are currently located by declaration token, so repeated token names can yield an approximate line.
