# AWS Normalization Contract v1

This contract describes the resource and attribute values that Terraform and CloudFormation adapters must emit before evaluating `rules/aws/baseline.v1.json`. Rule paths are JSON Pointers rooted at `/attributes`. Native nested resources are flattened or attached to their owning canonical bucket/resource as described below. The `scope.resourceTypes` entries are accepted Terraform/AWS CloudFormation resource type names; they are not expression paths.

## Shared evaluator semantics

- Emit JSON booleans, integers, and strings with their real types. Do not stringify booleans or port numbers.
- Preserve source format, native resource address/type, source file, and line range in `InfrastructureResource`/`SourceLocation`.
- A property known to be absent in the IaC is distinct from a property the parser cannot determine. Emit explicit `false` only when absence has a defined false meaning in this contract. Use JSON `null` or an explicit indeterminate parse result when the value cannot be established.
- An unresolved reference, dynamic expression, conditional template, unsupported intrinsic, or incomplete cross-resource analysis must not be converted into a passing result. Report it as indeterminate for the affected check.
- For array-valued `cidrRanges`, preserve all IPv4 and IPv6 CIDRs. Evaluators apply `contains` to array members.
- Split nested CloudFormation security-group ingress entries and IAM policy statements into individual evaluation resources while retaining the parent resource address and property line location.

## Rule-to-source attribute contract

| Rule IDs | Terraform source and fields | CloudFormation source and fields | Normalized attributes used |
| --- | --- | --- | --- |
| AWS-S3-001–004 | `aws_s3_bucket_public_access_block`: `block_public_acls`, `block_public_policy`, `ignore_public_acls`, `restrict_public_buckets` | `AWS::S3::Bucket.Properties.PublicAccessBlockConfiguration`: `BlockPublicAcls`, `BlockPublicPolicy`, `IgnorePublicAcls`, `RestrictPublicBuckets` | Same-named camelCase booleans under `/attributes/` |
| AWS-S3-005 | `aws_s3_bucket_server_side_encryption_configuration` or bucket `server_side_encryption_configuration` | `AWS::S3::Bucket.Properties.BucketEncryption.ServerSideEncryptionConfiguration` | `/attributes/encryptionConfigurationConfigured`: true when explicit default encryption is configured; false when definitively absent |
| AWS-S3-006 | `aws_s3_bucket.acl` and applicable ACL resources | `AWS::S3::Bucket.Properties.AccessControl` and related ACL configuration | `/attributes/publicAclGrantsPublicAccess`: true only when a public grant is effective; false when proven absent or blocked; otherwise indeterminate |
| AWS-S3-007 | `aws_s3_bucket_policy.policy` and attached bucket ACL/public-access configuration | `AWS::S3::BucketPolicy.Properties.PolicyDocument` associated with its bucket | `/attributes/publicPolicyGrantsPublicAccess`: true only when a public grant is effective; false when proven absent or blocked; otherwise indeterminate |
| AWS-S3-008 | `aws_s3_bucket_policy.policy` | `AWS::S3::BucketPolicy.Properties.PolicyDocument` associated with its bucket | `/attributes/requireTls`: true when a complete applicable deny policy requires `aws:SecureTransport`; false when a known policy does not; otherwise indeterminate |
| AWS-EC2-001–002 | `aws_security_group_rule`: `type`, `protocol`, `from_port`, `to_port`, `cidr_blocks`, `ipv6_cidr_blocks`; also flattened `aws_security_group.ingress` blocks | Each `AWS::EC2::SecurityGroup.Properties.SecurityGroupIngress[]` entry: `IpProtocol`, `FromPort`, `ToPort`, `CidrIp`, `CidrIpv6` | `/attributes/direction`, `/attributes/protocol`, `/attributes/fromPort`, `/attributes/toPort`, `/attributes/cidrRanges` |
| AWS-EC2-004 | `aws_ebs_volume.encrypted` | `AWS::EC2::Volume.Properties.Encrypted` | `/attributes/encrypted` boolean; unknown account-level defaults remain indeterminate |
| AWS-RDS-001–003 | `aws_db_instance.publicly_accessible`, `storage_encrypted`, `deletion_protection` | `AWS::RDS::DBInstance.Properties.PubliclyAccessible`, `StorageEncrypted`, `DeletionProtection` | `/attributes/publiclyAccessible`, `/attributes/storageEncrypted`, `/attributes/deletionProtection` |
| AWS-IAM-001–002 | `aws_iam_policy.policy`, `aws_iam_role.inline_policy`, `aws_iam_role_policy.policy`, and supported policy attachments | `AWS::IAM::Policy.Properties.PolicyDocument` and `AWS::IAM::Role.Properties.Policies[].PolicyDocument`; exclude trust/assume-role policies | One normalized resource per permission statement. `/attributes/wildcardActions` and `/attributes/wildcardResources` are arrays containing `*` when present |
| AWS-CT-001 | `aws_cloudtrail.enable_log_file_validation` | `AWS::CloudTrail::Trail.Properties.EnableLogFileValidation` | `/attributes/enableLogFileValidation` boolean |
| AWS-KMS-001 | `aws_kms_key.enable_key_rotation` | `AWS::KMS::Key.Properties.EnableKeyRotation` | `/attributes/enableKeyRotation` boolean; apply only to eligible customer-managed symmetric keys |
| AWS-ECR-001 | `aws_ecr_repository.image_scanning_configuration.scan_on_push` | `AWS::ECR::Repository.Properties.ImageScanningConfiguration.ScanOnPush` | `/attributes/scanOnPush` boolean |
| AWS-ELB-001 | `aws_lb` scheme and `aws_lb_listener.protocol`/`default_action.type` | `AWS::ElasticLoadBalancingV2::LoadBalancer.Scheme` and `AWS::ElasticLoadBalancingV2::Listener.Properties.Protocol`/`DefaultActions[].Type` | Listener resource `/attributes/protocol`, `/attributes/internetFacing`, `/attributes/defaultActionType` |

## Rule-specific notes

- The four S3 Block Public Access rules are separate checks of one four-setting control. They produce **partial** compliance mappings individually. A single setting passing does not mean the bucket passes the whole control.
- Public ACL and bucket-policy analysis requires effective-access reasoning across the bucket policy/ACL and explicit bucket-level public-access configuration. If the IaC does not contain enough information to establish effective access, return indeterminate and include the missing context.
- `requireTls` is a derived semantic value, not a search for the string `aws:SecureTransport`. The parser must check policy effect, condition operator/value, action/resource coverage, and whether the relevant bucket policy is fully known.
- For EC2.001/002 checks, protocol `-1` means all protocols and must match the open-network branch even if `fromPort`/`toPort` are absent. For TCP rules, compare the configured port interval to 22 or 3389. Both `0.0.0.0/0` and `::/0` count as unrestricted sources.
- Wildcard IAM attributes are extracted from each permission statement's `Action` and `Resource`. Do not inspect a role's `AssumeRolePolicyDocument` as an identity permission policy.
- Static IaC scanning cannot prove account-level AWS settings, imported values, runtime policy attachments, or external organization controls unless those are provided as separately versioned context. Mark these cases indeterminate rather than asserting they are absent.

## Canonical comparison examples

Equivalent Terraform and CloudFormation inputs for an SSH rule should both normalize to:

```json
{
  "resourceType": "aws_security_group_rule",
  "attributes": {
    "direction": "ingress",
    "protocol": "tcp",
    "fromPort": 22,
    "toPort": 22,
    "cidrRanges": ["0.0.0.0/0"]
  }
}
```

Equivalent S3 bucket public-access-block inputs should normalize the four settings to the same camelCase boolean names regardless of source format. Tests added in Phase 4 should assert these conversions and preserve the originating file/resource location.
