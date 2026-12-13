using System.Text.Json;
using System.Text.Json.Nodes;
using SecurityAuditor.Domain;
using SecurityAuditor.Scanner.Common;
using YamlDotNet.Core;
using YamlDotNet.RepresentationModel;

namespace SecurityAuditor.Scanner.CloudFormation;

public sealed class CloudFormationScanner : IIacScanner
{
    public async Task<ScanResult> ScanAsync(string inputPath, ScanOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new ScanOptions();
        var (files, intakeErrors) = await InputCollector.CollectAsync(inputPath, options, cancellationToken);
        if (intakeErrors.Count > 0) return new([], intakeErrors, false);
        var candidates = files.Where(f => new[] { ".yaml", ".yml", ".json" }.Contains(Path.GetExtension(f.FullPath), StringComparer.OrdinalIgnoreCase)).ToArray();
        if (candidates.Length == 0) return ScanResult.Failed(new ScanDiagnostic(ScanDiagnosticSeverity.Error, "NoCloudFormationFiles", "No YAML or JSON files were found."));

        var resources = new List<InfrastructureResource>();
        var diagnostics = new List<ScanDiagnostic>();
        foreach (var file in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                var root = Path.GetExtension(file.FullPath).Equals(".json", StringComparison.OrdinalIgnoreCase)
                    ? JsonNode.Parse(file.Content) : ParseYaml(file.Content);
                var templateResources = root?["Resources"] as JsonObject;
                if (templateResources is null) throw new FormatException("Template must contain a Resources object.");
                foreach (var pair in templateResources)
                {
                    if (pair.Value is not JsonObject resource || resource["Type"]?.GetValue<string>() is not string type)
                        throw new FormatException($"Resource '{pair.Key}' must be an object with a static Type.");
                    if (type.StartsWith("AWS::", StringComparison.Ordinal))
                    {
                        if (type == "AWS::S3::Bucket")
                            AddResource(resources, diagnostics, file, pair.Key, type, Properties(resource), FindLine(file.Content, pair.Key));
                        else if (type == "AWS::EC2::SecurityGroup")
                        {
                            var props = Properties(resource);
                            AddResource(resources, diagnostics, file, pair.Key, type, props, FindLine(file.Content, pair.Key));
                            if (props["SecurityGroupIngress"] is JsonArray ingress)
                                for (var i = 0; i < ingress.Count; i++)
                                    if (ingress[i] is JsonObject rule) AddResource(resources, diagnostics, file, $"{pair.Key}.ingress[{i}]", "AWS::EC2::SecurityGroupIngress", rule, FindLine(file.Content, "SecurityGroupIngress"));
                            if (props["SecurityGroupEgress"] is JsonArray egress)
                                for (var i = 0; i < egress.Count; i++)
                                    if (egress[i] is JsonObject rule) AddResource(resources, diagnostics, file, $"{pair.Key}.egress[{i}]", "AWS::EC2::SecurityGroupEgress", rule, FindLine(file.Content, "SecurityGroupEgress"));
                        }
                        else
                        {
                            var props = Properties(resource);
                            AddResource(resources, diagnostics, file, pair.Key, type, props, FindLine(file.Content, pair.Key));
                            AddIamStatements(resources, diagnostics, file, pair.Key, type, props, FindLine(file.Content, pair.Key));
                        }
                    }
                    else diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedResourceType", $"CloudFormation resource type '{type}' is outside the AWS scanner scope.", file.RelativePath, FindLine(file.Content, pair.Key)));
                }
                ResolveListenerContexts(resources, templateResources, diagnostics, file);
            }
            catch (Exception ex) when (ex is JsonException or YamlException or FormatException or InvalidOperationException)
            {
                diagnostics.Add(new(ScanDiagnosticSeverity.Error, "MalformedTemplate", ex.Message, file.RelativePath));
            }
        }
        if (diagnostics.Any(d => d.Severity == ScanDiagnosticSeverity.Error)) return new([], diagnostics, false);
        if (resources.Count > options.MaximumResources)
            return ScanResult.Failed(new ScanDiagnostic(ScanDiagnosticSeverity.Error, "TooManyResources", $"Template contains more than the {options.MaximumResources}-resource limit."));
        return new(resources, diagnostics, !diagnostics.Any(d => d.Severity == ScanDiagnosticSeverity.Warning));
    }

    private static JsonObject Properties(JsonObject resource) => resource["Properties"] is JsonObject props ? (JsonObject)props.DeepClone() : new JsonObject();

    private static void AddResource(List<InfrastructureResource> output, List<ScanDiagnostic> diagnostics, InputFile file,
        string id, string type, JsonObject props, int? line)
    {
        var attrs = ConvertIntrinsicValues(props, diagnostics, file.RelativePath, line, type);
        MarkCrossResourceValuesIndeterminate(attrs, type, file.RelativePath, line, diagnostics);
        var evaluationType = type is "AWS::EC2::SecurityGroupIngress" or "AWS::EC2::SecurityGroupEgress" ? "AWS::EC2::SecurityGroup" : type;
        output.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Cloudformation, id, evaluationType, attrs, file.RelativePath, line, line, id));
    }

    private static void MarkCrossResourceValuesIndeterminate(JsonObject attributes, string resourceType, string filePath,
        int? line, List<ScanDiagnostic> diagnostics)
    {
        if (resourceType == "AWS::S3::Bucket")
        {
            attributes["publicAclGrantsPublicAccess"] = null;
            attributes["publicPolicyGrantsPublicAccess"] = null;
            attributes["requireTls"] = null;
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IncompleteS3AccessAnalysis", "Effective bucket ACL, policy access, and TLS policy require cross-resource analysis that is not available in this static scanner.", filePath, line));
        }
        if (resourceType == "AWS::S3::BucketPolicy")
        {
            attributes["publicPolicyGrantsPublicAccess"] = null;
            attributes["requireTls"] = null;
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IncompleteS3AccessAnalysis", "Effective bucket policy access and TLS enforcement require complete policy and bucket-context analysis.", filePath, line));
        }
        if (resourceType == "AWS::KMS::Key" && attributes.ContainsKey("KeySpec"))
        {
            var spec = GetStaticString(attributes["KeySpec"]);
            if (spec is null || !string.Equals(spec, "SYMMETRIC_DEFAULT", StringComparison.OrdinalIgnoreCase))
            {
                attributes["EnableKeyRotation"] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IneligibleKmsKeyRotationCheck", "Key rotation applicability could not be established for this KMS key specification.", filePath, line));
            }
        }
        if (resourceType == "AWS::ElasticLoadBalancingV2::Listener")
            attributes["internetFacing"] = null;
    }

    private static void AddIamStatements(List<InfrastructureResource> output, List<ScanDiagnostic> diagnostics, InputFile file,
        string id, string type, JsonObject properties, int? line)
    {
        var policies = new List<JsonNode?>();
        if (type == "AWS::IAM::Policy") policies.Add(properties["PolicyDocument"]);
        if (type == "AWS::IAM::Role")
        {
            if (properties["Policies"] is JsonArray entries)
                policies.AddRange(entries.OfType<JsonObject>().Select(policy => policy["PolicyDocument"]));
            if (properties["ManagedPolicyArns"] is JsonArray { Count: > 0 })
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ExternalIamPolicyAttachmentUnknown", "Attached managed IAM policy contents are not available to this static scan.", file.RelativePath, line));
        }
        var index = 0;
        foreach (var policy in policies)
            foreach (var statement in IamPolicyNormalizer.Expand(policy, diagnostics, file.RelativePath, line))
            {
                var address = $"{id}.statement[{index++}]";
                output.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Cloudformation, address, type,
                    statement, file.RelativePath, line, line, address));
            }
    }

    private static JsonObject ConvertIntrinsicValues(JsonObject source, List<ScanDiagnostic> diagnostics, string file, int? line, string resourceType, bool root = true)
    {
        var copy = (JsonObject)source.DeepClone();
        foreach (var key in copy.Select(p => p.Key).ToArray())
        {
            if (copy[key] is JsonObject obj && obj.Any(p => p.Key.StartsWith("Fn::", StringComparison.Ordinal) || p.Key == "Ref"))
            {
                if (resourceType == "AWS::ElasticLoadBalancingV2::Listener" && root && key == "LoadBalancerArn" && GetResourceReference(obj) is not null)
                    copy[key] = null;
                else
                {
                    diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedIntrinsic", $"CloudFormation intrinsic at '{key}' was preserved as indeterminate.", file, line));
                    var unresolved = copy["_unresolvedIntrinsics"] as JsonObject ?? new JsonObject();
                    unresolved[key] = obj.DeepClone();
                    copy["_unresolvedIntrinsics"] = unresolved;
                }
                copy[key] = null;
            }
            else if (copy[key] is JsonObject nested) copy[key] = ConvertIntrinsicValues(nested, diagnostics, file, line, resourceType, false);
            else if (copy[key] is JsonArray array)
                for (var i = 0; i < array.Count; i++) if (array[i] is JsonObject item) array[i] = ConvertIntrinsicValues(item, diagnostics, file, line, resourceType, false);
        }
        return copy;
    }

    private static void ResolveListenerContexts(List<InfrastructureResource> output, JsonObject templateResources,
        List<ScanDiagnostic> diagnostics, InputFile file)
    {
        foreach (var pair in templateResources)
        {
            if (pair.Value is not JsonObject resource || resource["Type"]?.GetValue<string>() != "AWS::ElasticLoadBalancingV2::Listener") continue;
            var properties = resource["Properties"] as JsonObject;
            var reference = properties?["LoadBalancerArn"];
            var targetId = reference is JsonObject referenceObject ? GetResourceReference(referenceObject) : GetStaticString(reference);
            var target = targetId is not null ? templateResources[targetId] as JsonObject : null;
            var scheme = GetStaticString((target?["Properties"] as JsonObject)?["Scheme"]);
            var listenerIndex = output.FindIndex(item => item.Location.FilePath == file.RelativePath && item.ResourceId == pair.Key);
            if (listenerIndex < 0) continue;
            var listener = output[listenerIndex];
            var attributes = JsonNode.Parse(listener.Attributes.GetRawText()) as JsonObject ?? new JsonObject();
            if (scheme is "internet-facing" or "internal")
                attributes["internetFacing"] = scheme == "internet-facing";
            else
            {
                attributes["internetFacing"] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedLoadBalancerContext", "Listener internet-facing state depends on a statically resolvable load balancer scheme.", file.RelativePath, FindLine(file.Content, pair.Key)));
            }
            using var json = JsonDocument.Parse(attributes.ToJsonString());
            output[listenerIndex] = listener with { Attributes = json.RootElement.Clone() };
        }
    }

    private static string? GetResourceReference(JsonObject expression)
    {
        var value = expression["Ref"] ?? expression["Fn::Ref"];
        return value is JsonValue scalar && scalar.TryGetValue<string>(out var reference) ? reference : null;
    }

    private static string? GetStaticString(JsonNode? node) => node is JsonValue value && value.TryGetValue<string>(out var text) ? text : null;

    private static JsonNode? ParseYaml(string text)
    {
        var stream = new YamlStream(); stream.Load(new StringReader(text));
        if (stream.Documents.Count != 1) throw new FormatException("Exactly one YAML document is supported per file.");
        return ConvertYaml(stream.Documents[0].RootNode, 0, new YamlConversionBudget());
    }

    private static JsonNode? ConvertYaml(YamlNode node, int depth, YamlConversionBudget budget)
    {
        if (depth > 128) throw new FormatException("YAML nesting exceeds the 128-level parser limit.");
        budget.TakeNode();
        var tag = node.Tag.ToString();
        if (tag.StartsWith("!", StringComparison.Ordinal) && tag != "!" && tag != "?")
            return new JsonObject { ["Fn::" + tag.TrimStart('!')] = ConvertYamlValue(node, depth + 1, budget) };
        return ConvertYamlValue(node, depth, budget);
    }

    private static JsonNode? ConvertYamlValue(YamlNode node, int depth, YamlConversionBudget budget)
    {
        return node switch
        {
            YamlScalarNode scalar => ConvertScalar(scalar),
            YamlSequenceNode sequence => new JsonArray(sequence.Children.Select(child => ConvertYaml(child, depth + 1, budget)).ToArray()),
            YamlMappingNode mapping => ConvertMapping(mapping, depth, budget),
            _ => null
        };
    }

    private static JsonObject ConvertMapping(YamlMappingNode mapping, int depth, YamlConversionBudget budget)
    {
        var result = new JsonObject();
        foreach (var pair in mapping.Children)
        {
            if (pair.Key is not YamlScalarNode key || key.Value is null) throw new FormatException("YAML mapping keys must be strings.");
            var name = key.Value.StartsWith('!') ? "Fn::" + key.Value.TrimStart('!') : key.Value;
            result[name] = ConvertYaml(pair.Value, depth + 1, budget);
        }
        return result;
    }

    private static JsonNode? ConvertScalar(YamlScalarNode scalar)
    {
        if (scalar.Value is null) return null;
        if (scalar.Value is "true" or "True" or "TRUE") return JsonValue.Create(true);
        if (scalar.Value is "false" or "False" or "FALSE") return JsonValue.Create(false);
        if (long.TryParse(scalar.Value, out var integer)) return JsonValue.Create(integer);
        if (decimal.TryParse(scalar.Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var number)) return JsonValue.Create(number);
        return JsonValue.Create(scalar.Value);
    }

    private static int? FindLine(string text, string token)
    {
        var line = 1;
        foreach (var value in text.Split('\n')) { if (value.Contains(token, StringComparison.Ordinal)) return line; line++; }
        return null;
    }

    private sealed class YamlConversionBudget
    {
        private int _nodes;
        public void TakeNode()
        {
            if (++_nodes > 100_000) throw new FormatException("YAML expansion exceeds the 100,000-node parser limit.");
        }
    }
}
