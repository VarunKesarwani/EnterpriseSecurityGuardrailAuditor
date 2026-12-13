# Phase 4 scanner fixtures

These inputs are standalone fixtures for scanner coverage; scan each directory independently.

- `terraform/` and `cloudformation/` contain representative equivalent AWS resources, including S3 public-access settings, network rules, storage and database settings, IAM wildcard policy statements, and an HTTP listener with a local load-balancer reference.
- `cloudformation-json/` covers JSON template intake and nested S3 normalization.
- `terraform-unsupported/` covers remote module rejection and dynamic resource expressions.
- `cloudformation-intrinsic/` covers unresolved short-form CloudFormation intrinsic handling.
- `malformed/` contains malformed YAML and JSON inputs that must fail without returning resources.

The fixture inputs do not imply that the scanners support remote modules, dynamic expressions, or effective S3 ACL/policy analysis. Those cases must remain incomplete with diagnostics.
