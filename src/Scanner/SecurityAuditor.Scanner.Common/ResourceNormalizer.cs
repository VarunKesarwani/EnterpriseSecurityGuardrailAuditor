using System.Text.Json;
using System.Text.Json.Nodes;
using SecurityAuditor.Domain;

namespace SecurityAuditor.Scanner.Common;

public static class ResourceNormalizer
{
    public static JsonObject Normalize(string nativeType, JsonObject input)
    {
        var result = (JsonObject)input.DeepClone();
        var type = nativeType;
        if (type == "aws_s3_bucket_public_access_block" || type == "AWS::S3::Bucket")
        {
            if (result["PublicAccessBlockConfiguration"] is JsonObject block)
                foreach (var (source, target) in new[] { ("BlockPublicAcls", "blockPublicAcls"), ("BlockPublicPolicy", "blockPublicPolicy"), ("IgnorePublicAcls", "ignorePublicAcls"), ("RestrictPublicBuckets", "restrictPublicBuckets") })
                    if (result[target] is null && block[source] is JsonNode nestedValue) result[target] = nestedValue.DeepClone();
            CopyAlias(result, "block_public_acls", "blockPublicAcls", "BlockPublicAcls");
            CopyAlias(result, "block_public_policy", "blockPublicPolicy", "BlockPublicPolicy");
            CopyAlias(result, "ignore_public_acls", "ignorePublicAcls", "IgnorePublicAcls");
            CopyAlias(result, "restrict_public_buckets", "restrictPublicBuckets", "RestrictPublicBuckets");
            if (type == "AWS::S3::Bucket")
            {
                var blockNode = input["PublicAccessBlockConfiguration"];
                foreach (var (source, target) in new[] { ("BlockPublicAcls", "blockPublicAcls"), ("BlockPublicPolicy", "blockPublicPolicy"), ("IgnorePublicAcls", "ignorePublicAcls"), ("RestrictPublicBuckets", "restrictPublicBuckets") })
                    if (blockNode is null) result[target] = input.ContainsKey("PublicAccessBlockConfiguration") ? null : false;
                    else if (blockNode is JsonObject blockObject && !blockObject.ContainsKey(source) && result[target] is null) result[target] = false;
                var configurations = (result["BucketEncryption"] as JsonObject)?["ServerSideEncryptionConfiguration"] as JsonArray;
                result["encryptionConfigurationConfigured"] = result["BucketEncryption"] is null && input.ContainsKey("BucketEncryption")
                    || input.ContainsKey("BucketEncryption") && (input["BucketEncryption"] as JsonObject)?.ContainsKey("ServerSideEncryptionConfiguration") == true && configurations is null
                    ? null : configurations is { Count: > 0 };
            }
        }
        foreach (var key in result.Select(p => p.Key).ToArray())
        {
            if (key.Length > 1 && char.IsUpper(key[0]))
            {
                var camel = char.ToLowerInvariant(key[0]) + key[1..];
                if (result[camel] is null) result[camel] = result[key]?.DeepClone();
            }
        }
        if (type is "aws_security_group_rule" or "aws_security_group" or "AWS::EC2::SecurityGroupIngress" or "AWS::EC2::SecurityGroupEgress" or "AWS::EC2::SecurityGroup")
        {
            if (type == "AWS::EC2::SecurityGroupIngress" && result["direction"] is null) result["direction"] = "ingress";
            if (type == "AWS::EC2::SecurityGroupEgress" && result["direction"] is null) result["direction"] = "egress";
            CopyAlias(result, "type", "direction");
            CopyAlias(result, "IpProtocol", "protocol");
            CopyAlias(result, "from_port", "fromPort"); CopyAlias(result, "FromPort", "fromPort");
            CopyAlias(result, "to_port", "toPort"); CopyAlias(result, "ToPort", "toPort");
            NormalizeCidrRanges(result);
        }
        if (type == "AWS::EC2::SecurityGroupEgress" && result["direction"] is null) result["direction"] = "egress";
        if (type is "aws_s3_bucket_server_side_encryption_configuration" && result["encryptionConfigurationConfigured"] is null)
            result["encryptionConfigurationConfigured"] = true;
        if (type == "aws_kms_key" && result["enableKeyRotation"] is null && !result.ContainsKey("enable_key_rotation"))
            result["enableKeyRotation"] = false;
        if (type == "AWS::KMS::Key" && result["EnableKeyRotation"] is null && !result.ContainsKey("enableKeyRotation"))
            result["enableKeyRotation"] = false;
        if (type is "aws_s3_bucket" && result["server_side_encryption_configuration"] is JsonNode encryption)
            result["encryptionConfigurationConfigured"] = encryption is JsonArray encryptionBlocks ? encryptionBlocks.Count > 0 : true;
        if (type is "aws_ecr_repository" or "AWS::ECR::Repository")
        {
            var scanning = result["ImageScanningConfiguration"] as JsonObject ?? result["image_scanning_configuration"] as JsonObject;
            if (result["scanOnPush"] is null && scanning is not null)
                result["scanOnPush"] = (scanning["ScanOnPush"] ?? scanning["scan_on_push"])?.DeepClone();
        }
        if (type is "aws_lb" or "AWS::ElasticLoadBalancingV2::LoadBalancer")
        {
            var scheme = result["scheme"] ?? result["Scheme"];
            if (scheme is JsonValue schemeValue && schemeValue.TryGetValue<string>(out var schemeText))
                result["internetFacing"] = string.Equals(schemeText, "internet-facing", StringComparison.OrdinalIgnoreCase);
            else if (type == "aws_lb" && result["internal"] is JsonValue internalValue && internalValue.TryGetValue<bool>(out var internalFlag))
                result["internetFacing"] = !internalFlag;
        }
        if (type is "aws_lb_listener" or "AWS::ElasticLoadBalancingV2::Listener")
        {
            var actions = result["DefaultActions"] as JsonArray ?? result["defaultActions"] as JsonArray ?? result["default_action"] as JsonArray;
            if (result["defaultActionType"] is null && actions is { Count: > 0 } && actions[0] is JsonObject action)
                result["defaultActionType"] = (action["Type"] ?? action["type"])?.DeepClone();
            if (result["defaultActionType"] is null && result["default_action"] is JsonObject defaultAction)
                result["defaultActionType"] = (defaultAction["type"] ?? defaultAction["Type"])?.DeepClone();
        }
        CopySnakeCaseAliases(result);
        return result;
    }

    public static InfrastructureResource Create(CloudProvider provider, IaCFormat format, string resourceId, string type,
        JsonObject attributes, string filePath, int? line, int? endLine = null, string? address = null)
    {
        var normalized = Normalize(type, attributes);
        using var document = JsonDocument.Parse(normalized.ToJsonString());
        return new InfrastructureResource
        {
            ResourceId = resourceId, Provider = provider, ResourceType = type, SourceFormat = format,
            Location = new SourceLocation { FilePath = filePath, StartLine = line, EndLine = endLine, ResourceAddress = address ?? resourceId },
            Attributes = document.RootElement.Clone()
        };
    }

    private static void CopyAlias(JsonObject obj, string source, string target, string? alternate = null)
    {
        if (obj[target] is not null) return;
        if (obj[source] is JsonNode value) obj[target] = value.DeepClone();
        else if (alternate is not null && obj[alternate] is JsonNode alt) obj[target] = alt.DeepClone();
    }

    private static void CopySnakeCaseAliases(JsonObject obj)
    {
        foreach (var key in obj.Select(p => p.Key).ToArray())
        {
            if (!key.Contains('_')) continue;
            var camel = System.Text.RegularExpressions.Regex.Replace(key, "_([a-z])", m => m.Groups[1].Value.ToUpperInvariant());
            if (obj[camel] is null) obj[camel] = obj[key]?.DeepClone();
        }
    }

    private static void NormalizeCidrRanges(JsonObject attributes)
    {
        if (attributes["cidrRanges"] is JsonNode canonical)
        {
            attributes["cidrRanges"] = FlattenCidrs(canonical);
            return;
        }
        var keys = new[] { "CidrIp", "CidrIpv6", "cidr_blocks", "ipv6_cidr_blocks" };
        var present = keys.Where(attributes.ContainsKey).ToArray();
        if (present.Length == 0) return;
        if (present.Any(key => attributes[key] is null)) { attributes["cidrRanges"] = null; return; }
        var result = new JsonArray();
        foreach (var key in present)
        {
            var values = FlattenCidrs(attributes[key]!);
            foreach (var value in values) result.Add(value?.DeepClone());
        }
        attributes["cidrRanges"] = result;
    }

    private static JsonArray FlattenCidrs(JsonNode node)
    {
        var result = new JsonArray();
        if (node is JsonArray array)
        {
            foreach (var item in array)
                if (item is JsonArray nested) foreach (var nestedItem in nested) result.Add(nestedItem?.DeepClone());
                else result.Add(item?.DeepClone());
        }
        else result.Add(node.DeepClone());
        return result;
    }
}
