from __future__ import annotations

import json
import re
import uuid
from pathlib import Path
from typing import Any

import hcl2
import yaml


class CfnLoader(yaml.SafeLoader):
    pass


def _cfn_tag(loader: CfnLoader, tag_suffix: str, node: yaml.Node) -> Any:
    if isinstance(node, yaml.ScalarNode):
        return loader.construct_scalar(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_mapping(node)


CfnLoader.add_multi_constructor("!", _cfn_tag)


class GuardrailScanner:
    def __init__(self, repository_root: Path):
        self.repository_root = repository_root
        baseline_path = repository_root / "rules" / "aws" / "baseline.v1.0.4.json"
        baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        self.baseline_version = baseline["version"]
        self.rules = {rule["ruleId"]: rule for rule in baseline["rules"]}

    def scan(self, source_format: str, source: str) -> dict[str, Any]:
        if not isinstance(source, str) or not source.strip() or len(source) > 100_000:
            raise ValueError("Source must contain 1 to 100,000 characters.")
        if source_format == "terraform":
            resources, diagnostics = self._terraform(source)
            file_path = "main.tf"
        elif source_format == "cloudformation":
            resources, diagnostics = self._cloudformation(source)
            file_path = "template.yaml"
        else:
            raise ValueError("Format must be terraform or cloudformation.")
        if not resources:
            diagnostics.append({"severity": "Warning", "code": "NoResourcesFound",
                                "message": "No supported infrastructure resources were found; this result is not a complete clean assessment."})

        scan_id = str(uuid.uuid4())
        findings: list[dict[str, Any]] = []
        for resource in resources:
            self._evaluate_resource(resource, source, file_path, findings)
        weights = {"Critical": 25, "High": 16, "Medium": 9, "Low": 4, "Informational": 1}
        risk_score = min(100, sum(weights.get(f["severity"], 1) for f in findings))
        return {
            "scanId": scan_id,
            "baselineVersion": self.baseline_version,
            "riskModel": "weighted-findings-v1",
            "resourceCount": len(resources),
            "findingCount": len(findings),
            "riskScore": risk_score,
            "isComplete": not diagnostics,
            "findings": findings,
            "diagnostics": diagnostics,
        }

    def _terraform(self, source: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        try:
            parsed = hcl2.loads(source)
        except Exception as exc:
            raise ValueError(f"Terraform parse failed: {exc}") from exc
        resources: list[dict[str, Any]] = []
        blocks = parsed.get("resource", [])
        if isinstance(blocks, dict):
            blocks = [blocks]
        for block in blocks:
            if not isinstance(block, dict):
                continue
            for resource_type, named in block.items():
                if not isinstance(named, dict):
                    continue
                for name, attributes in named.items():
                    resources.append({
                        "type": resource_type,
                        "id": f"{resource_type}.{name}",
                        "attributes": attributes if isinstance(attributes, dict) else {},
                    })
        diagnostics = []
        if re.search(r"\b(?:var|local|data)\.[A-Za-z_]", source) or "${" in source:
            diagnostics.append({"severity": "Warning", "code": "DynamicValueNotEvaluated",
                                "message": "Terraform variables, data sources, and interpolated expressions are not resolved by this interview MVP."})
        return resources, diagnostics

    def _cloudformation(self, source: str) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        try:
            document = yaml.load(source, Loader=CfnLoader) or {}
        except yaml.YAMLError as exc:
            raise ValueError(f"CloudFormation parse failed: {exc}") from exc
        if not isinstance(document, dict):
            raise ValueError("CloudFormation document root must be a mapping.")
        resources = []
        cfn_resources = document.get("Resources") or {}
        if not isinstance(cfn_resources, dict):
            raise ValueError("CloudFormation Resources must be a mapping.")
        for name, item in cfn_resources.items():
            if not isinstance(item, dict):
                continue
            properties = item.get("Properties") or {}
            resources.append({"type": item.get("Type", ""), "id": str(name), "attributes": properties})
        diagnostics = []
        if re.search(r"!Ref|!Sub|!GetAtt|\bFn::", source):
            diagnostics.append({"severity": "Warning", "code": "IntrinsicNotEvaluated",
                                "message": "CloudFormation intrinsic functions are not evaluated by this interview MVP."})
        return resources, diagnostics

    def _evaluate_resource(self, resource: dict[str, Any], source: str, file_path: str, findings: list[dict[str, Any]]) -> None:
        resource_type = resource["type"]
        attrs = resource["attributes"]
        resource_id = resource["id"]
        line = self._line_for(source, resource_id.split(".")[-1])
        if resource_type == "aws_s3_bucket":
            acl_value = str(attrs.get("acl", ""))
            acl = re.sub(r"[-_\s]", "", acl_value).lower()
            if acl in {"publicread", "publicreadwrite", "authenticatedread"}:
                self._add(findings, "AWS-S3-006", resource_id, file_path, line, {"acl": acl_value})
            if attrs.get("server_side_encryption_configuration") is None and attrs.get("bucket_encryption") is None:
                self._add(findings, "AWS-S3-005", resource_id, file_path, line, {"encryptionConfigured": False})
        elif resource_type == "aws_s3_bucket_public_access_block":
            for field, rule_id in (("block_public_acls", "AWS-S3-001"), ("block_public_policy", "AWS-S3-002"),
                                   ("ignore_public_acls", "AWS-S3-003"), ("restrict_public_buckets", "AWS-S3-004")):
                if attrs.get(field) is False:
                    self._add(findings, rule_id, resource_id, file_path, line, {field: False})
        elif resource_type == "aws_s3_bucket_server_side_encryption_configuration":
            return
        elif resource_type == "AWS::S3::Bucket":
            acl_value = str(attrs.get("AccessControl", ""))
            acl = re.sub(r"[-_\s]", "", acl_value).lower()
            public_acl = acl in {"publicread", "publicreadwrite", "authenticatedread"}
            if public_acl:
                self._add(findings, "AWS-S3-006", resource_id, file_path, line, {"AccessControl": attrs.get("AccessControl")})
            pab = attrs.get("PublicAccessBlockConfiguration") or {}
            if not isinstance(pab, dict):
                pab = {}
            for field, rule_id in (("BlockPublicAcls", "AWS-S3-001"), ("BlockPublicPolicy", "AWS-S3-002"),
                                   ("IgnorePublicAcls", "AWS-S3-003"), ("RestrictPublicBuckets", "AWS-S3-004")):
                if pab.get(field) is False:
                    self._add(findings, rule_id, resource_id, file_path, line, {field: False})
            if not attrs.get("BucketEncryption"):
                self._add(findings, "AWS-S3-005", resource_id, file_path, line, {"BucketEncryption": None})
        elif resource_type in {"aws_security_group", "aws_security_group_rule", "aws_vpc_security_group_ingress_rule"}:
            ingress = attrs.get("ingress") or attrs.get("ingress_rule") or []
            if isinstance(ingress, dict):
                ingress = [ingress]
            for rule in ingress if isinstance(ingress, list) else []:
                if isinstance(rule, dict):
                    self._check_ingress(rule, resource_id, file_path, line, findings)
            if resource_type != "aws_security_group":
                self._check_ingress(attrs, resource_id, file_path, line, findings)
        elif resource_type == "AWS::EC2::SecurityGroup":
            ingress = attrs.get("SecurityGroupIngress") or []
            if isinstance(ingress, dict):
                ingress = [ingress]
            for rule in ingress if isinstance(ingress, list) else []:
                if isinstance(rule, dict):
                    self._check_ingress(rule, resource_id, file_path, line, findings, cfn=True)

    def _check_ingress(self, rule: dict[str, Any], resource_id: str, file_path: str, line: int | None,
                       findings: list[dict[str, Any]], cfn: bool = False) -> None:
        get = (lambda snake, pascal: rule.get(pascal, rule.get(snake))) if cfn else (lambda snake, pascal: rule.get(snake, rule.get(pascal)))
        direction = str(get("type", "Type") or get("direction", "Direction") or "ingress").lower()
        if direction == "egress":
            return
        protocol = str(get("protocol", "IpProtocol") or "tcp").lower()
        start = self._integer(get("from_port", "FromPort"))
        end = self._integer(get("to_port", "ToPort"))
        cidrs = get("cidr_blocks", "CidrIp") or (rule.get("cidr_ipv4") if not cfn else []) or []
        ipv6 = get("ipv6_cidr_blocks", "CidrIpv6") or (rule.get("cidr_ipv6") if not cfn else []) or []
        cidrs = cidrs if isinstance(cidrs, list) else [cidrs]
        ipv6 = ipv6 if isinstance(ipv6, list) else [ipv6]
        public = any(str(cidr).strip() in {"0.0.0.0/0", "::/0"} for cidr in [*cidrs, *ipv6])
        if not public:
            return
        ports = [(22, "AWS-EC2-001"), (3389, "AWS-EC2-002")]
        for port, rule_id in ports:
            if protocol == "-1" or protocol == "all" or (protocol in {"tcp", "6"} and start is not None and end is not None and start <= port <= end):
                self._add(findings, rule_id, resource_id, file_path, line,
                          {"protocol": protocol, "fromPort": start, "toPort": end, "publicCidrs": [*cidrs, *ipv6]})

    @staticmethod
    def _integer(value: Any) -> int | None:
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _line_for(source: str, label: str) -> int | None:
        if not label:
            return None
        for number, line in enumerate(source.splitlines(), start=1):
            if re.search(rf"\b{re.escape(label)}\b", line):
                return number
        return None

    def _add(self, findings: list[dict[str, Any]], rule_id: str, resource_id: str, file_path: str,
             line: int | None, evidence: dict[str, Any]) -> None:
        rule = self.rules[rule_id]
        metadata = rule["metadata"]
        findings.append({
            "id": str(uuid.uuid4()), "ruleId": rule_id, "ruleVersion": rule["version"],
            "title": metadata["name"], "severity": metadata["severity"].title(),
            "description": metadata["description"], "rationale": metadata["rationale"],
            "remediation": rule["remediation"]["guidance"], "filePath": file_path, "line": line,
            "resourceId": resource_id, "evidence": json.dumps(evidence, sort_keys=True),
            "reviewStatus": "Pending", "complianceMappings": rule.get("complianceMappings", []),
        })
