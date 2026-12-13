using System.Text.Json.Nodes;
using SecurityAuditor.Domain;
using SecurityAuditor.Scanner.Common;

namespace SecurityAuditor.Scanner.Terraform;

public sealed class TerraformScanner : IIacScanner
{
    public async Task<ScanResult> ScanAsync(string inputPath, ScanOptions? options = null, CancellationToken cancellationToken = default)
    {
        options ??= new ScanOptions();
        var (files, intakeErrors) = await InputCollector.CollectAsync(inputPath, options, cancellationToken);
        if (intakeErrors.Count > 0) return new([], intakeErrors, false);
        var terraformFiles = files.Where(f => Path.GetExtension(f.FullPath).Equals(".tf", StringComparison.OrdinalIgnoreCase)).ToArray();
        if (terraformFiles.Length == 0) return ScanResult.Failed(new ScanDiagnostic(ScanDiagnosticSeverity.Error, "NoTerraformFiles", "No .tf files were found."));
        var diagnostics = new List<ScanDiagnostic>();
        var resources = new List<InfrastructureResource>();
        var rootPath = File.Exists(inputPath) ? Path.GetDirectoryName(Path.GetFullPath(inputPath))! : Path.GetFullPath(inputPath);
        var rootVariables = new Dictionary<string, JsonNode?>(StringComparer.Ordinal);
        foreach (var file in files.Where(f => Path.GetExtension(f.FullPath).Equals(".tfvars", StringComparison.OrdinalIgnoreCase)
            && Path.GetDirectoryName(f.FullPath) == rootPath))
            ParseVariableAssignments(file, rootVariables, diagnostics);
        ProcessDirectory(rootPath, "", rootPath, terraformFiles, rootVariables, new HashSet<string>(StringComparer.OrdinalIgnoreCase),
            resources, diagnostics, options, cancellationToken, 0);
        if (diagnostics.Any(d => d.Severity == ScanDiagnosticSeverity.Error)) return new([], diagnostics, false);
        if (resources.Count > options.MaximumResources)
            return ScanResult.Failed(new ScanDiagnostic(ScanDiagnosticSeverity.Error, "TooManyResources", $"Input contains more than the {options.MaximumResources}-resource limit."));
        ExpandS3EncryptionConfigurations(resources, diagnostics);
        ExpandS3PublicAccessBlocks(resources, diagnostics);
        if (resources.Count > options.MaximumResources)
            return ScanResult.Failed(new ScanDiagnostic(ScanDiagnosticSeverity.Error, "TooManyResources", $"Expanded input exceeds the {options.MaximumResources}-resource limit."));
        ResolveLoadBalancerContexts(resources, diagnostics);
        return new(resources, diagnostics, !diagnostics.Any(d => d.Severity == ScanDiagnosticSeverity.Warning));
    }

    private static void ProcessDirectory(string directory, string moduleAddress, string rootPath, IReadOnlyList<InputFile> allTerraformFiles,
        IReadOnlyDictionary<string, JsonNode?> overrides, HashSet<string> activeDirectories, List<InfrastructureResource> resources,
        List<ScanDiagnostic> diagnostics, ScanOptions options, CancellationToken cancellationToken, int depth)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (depth > 16)
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ModuleDepthExceeded", "Terraform module nesting exceeds the 16-level expansion limit.", Path.GetRelativePath(rootPath, directory)));
            return;
        }
        if (!activeDirectories.Add(directory))
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ModuleCycle", "A local Terraform module cycle was detected and not expanded.", Path.GetRelativePath(rootPath, directory)));
            return;
        }
        try
        {
            var directFiles = allTerraformFiles.Where(file => string.Equals(Path.GetDirectoryName(file.FullPath), directory, StringComparison.OrdinalIgnoreCase)).ToArray();
            if (directFiles.Length == 0)
            {
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ModuleSourceMissing", "The local module contains no directly located .tf files.", Path.GetRelativePath(rootPath, directory)));
                return;
            }
            var parsedFiles = new List<(InputFile File, IReadOnlyList<HclBlock> Blocks)>();
            foreach (var file in directFiles)
            {
                try { parsedFiles.Add((file, new HclSubsetParser(file.Content).Parse())); }
                catch (FormatException ex) { diagnostics.Add(new(ScanDiagnosticSeverity.Error, "MalformedTerraform", ex.Message, file.RelativePath)); }
            }
            var variables = new Dictionary<string, JsonNode?>(overrides, StringComparer.Ordinal);
            foreach (var (_, blocks) in parsedFiles)
                foreach (var block in blocks)
                    if (block.Name == "variable" && block.Labels.Count == 1 && block.Body["default"] is JsonNode defaultValue)
                        variables.TryAdd(block.Labels[0], defaultValue.DeepClone());

            foreach (var (file, blocks) in parsedFiles)
                foreach (var block in blocks)
                {
                    if (resources.Count >= options.MaximumResources)
                    {
                        diagnostics.Add(new(ScanDiagnosticSeverity.Error, "TooManyResources", $"Input exceeds the {options.MaximumResources}-resource limit.", file.RelativePath, block.Line));
                        return;
                    }
                    if (block.Name == "module")
                    {
                        ExpandModule(block, file, moduleAddress, rootPath, allTerraformFiles, variables, activeDirectories,
                            resources, diagnostics, options, cancellationToken, depth);
                        continue;
                    }
                    if (block.Name == "data")
                    {
                        diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "DataSourceNotEvaluated", "Terraform data sources are never read from providers; references to their values remain indeterminate.", file.RelativePath, block.Line));
                        continue;
                    }
                    if (block.Name != "resource")
                    {
                        if (block.Name is not ("variable" or "locals" or "provider" or "terraform" or "output"))
                            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedTerraformBlock", $"Terraform block '{block.Name}' is not interpreted by the scanner.", file.RelativePath, block.Line));
                        continue;
                    }
                    if (block.Labels.Count != 2)
                    {
                        diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedResourceBlock", "Terraform resource blocks must have a static type and name label.", file.RelativePath, block.Line));
                        continue;
                    }
                    AddTerraformResource(block, file, moduleAddress, variables, resources, diagnostics);
                }
        }
        finally { activeDirectories.Remove(directory); }
    }

    private static void ExpandModule(HclBlock block, InputFile sourceFile, string moduleAddress, string rootPath,
        IReadOnlyList<InputFile> allTerraformFiles, IReadOnlyDictionary<string, JsonNode?> parentVariables,
        HashSet<string> activeDirectories, List<InfrastructureResource> resources, List<ScanDiagnostic> diagnostics,
        ScanOptions options, CancellationToken cancellationToken, int depth)
    {
        if (block.Labels.Count != 1) return;
        if (block.Body.ContainsKey("count") || block.Body.ContainsKey("for_each"))
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "DynamicModuleInstances", "Modules using count or for_each are not expanded because their instance set is not statically resolved.", sourceFile.RelativePath, block.Line));
            return;
        }
        var evaluated = ResolveVariables(block.Body, parentVariables, diagnostics, sourceFile.RelativePath, block.Line);
        var source = evaluated["source"] is JsonValue sourceValue && sourceValue.TryGetValue<string>(out var sourceText) ? sourceText : null;
        if (source is null || !(source.StartsWith("./", StringComparison.Ordinal) || source.StartsWith("../", StringComparison.Ordinal)))
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedModuleSource", "Only static local Terraform module sources are expanded; remote and dynamic sources are not fetched.", sourceFile.RelativePath, block.Line));
            return;
        }
        var currentDirectory = Path.GetDirectoryName(sourceFile.FullPath)!;
        var moduleDirectory = Path.GetFullPath(Path.Combine(currentDirectory, source));
        var relative = Path.GetRelativePath(rootPath, moduleDirectory);
        if (relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) || Path.IsPathRooted(relative))
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ModulePathOutsideInput", "A local module source resolves outside the selected scan root and was not expanded.", sourceFile.RelativePath, block.Line));
            return;
        }
        var moduleVariables = evaluated.Where(pair => pair.Key is not ("source" or "version" or "providers"))
            .ToDictionary(pair => pair.Key, pair => pair.Value?.DeepClone(), StringComparer.Ordinal);
        var address = string.IsNullOrEmpty(moduleAddress) ? $"module.{block.Labels[0]}" : $"{moduleAddress}.module.{block.Labels[0]}";
        if (block.Body.ContainsKey("providers"))
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ModuleProviderAliasesUnsupported", "Explicit provider alias mappings in module blocks are not evaluated.", sourceFile.RelativePath, block.Line));
        ProcessDirectory(moduleDirectory, address, rootPath, allTerraformFiles, moduleVariables, activeDirectories,
            resources, diagnostics, options, cancellationToken, depth + 1);
    }

    private static void AddTerraformResource(HclBlock block, InputFile file, string moduleAddress,
        IReadOnlyDictionary<string, JsonNode?> variables, List<InfrastructureResource> resources, List<ScanDiagnostic> diagnostics)
    {
        var resourceType = block.Labels[0]; var name = block.Labels[1];
        if (!resourceType.StartsWith("aws_", StringComparison.Ordinal))
        {
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedProviderResource", $"Terraform resource type '{resourceType}' is outside the AWS scanner scope.", file.RelativePath, block.Line));
            return;
        }
        IReadOnlySet<string>? referenceFields = resourceType switch
        {
            "aws_lb_listener" => new HashSet<string>(["load_balancer_arn"], StringComparer.Ordinal),
            "aws_s3_bucket_server_side_encryption_configuration" or "aws_s3_bucket_public_access_block" => new HashSet<string>(["bucket"], StringComparer.Ordinal),
            _ => null
        };
        var attrs = ResolveVariables(block.Body, variables, diagnostics, file.RelativePath, block.Line, referenceFields);
        MarkCrossResourceValuesIndeterminate(attrs, resourceType, file.RelativePath, block.Line, diagnostics);
        var address = string.IsNullOrEmpty(moduleAddress) ? $"{resourceType}.{name}" : $"{moduleAddress}.{resourceType}.{name}";
        resources.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Terraform, address, resourceType, attrs,
            file.RelativePath, block.Line, block.EndLine, address));
        AddIamStatements(resources, attrs, resourceType, address, file.RelativePath, block.Line, diagnostics);
        if (resourceType == "aws_security_group")
        {
            var ingress = attrs["ingress"] switch { JsonObject one => new[] { one }, JsonArray many => many.OfType<JsonObject>().ToArray(), _ => [] };
            var egress = attrs["egress"] switch { JsonObject one => new[] { one }, JsonArray many => many.OfType<JsonObject>().ToArray(), _ => [] };
            AddSecurityGroupRules(resources, ingress, "ingress", file, address, block);
            AddSecurityGroupRules(resources, egress, "egress", file, address, block);
        }
    }

    private static JsonObject ResolveVariables(JsonObject source, IReadOnlyDictionary<string, JsonNode?> variables,
        List<ScanDiagnostic> diagnostics, string file, int? line, IReadOnlySet<string>? allowedReferenceKeys = null)
    {
        var result = (JsonObject)source.DeepClone();
        foreach (var key in result.Select(p => p.Key).ToArray())
        {
            if (result[key] is JsonValue value && value.TryGetValue<string>(out var text) && text == "$unknown")
            {
                result[key] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedExpression", $"Attribute '{key}' uses an expression outside the statically supported subset.", file, line));
            }
            else if (result[key] is JsonValue referenceValue && referenceValue.TryGetValue<string>(out var referenceText) && referenceText.StartsWith("$ref:", StringComparison.Ordinal) && allowedReferenceKeys?.Contains(key) != true)
            {
                result[key] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedResourceReference", $"Attribute '{key}' depends on another resource and is not resolved by this scanner.", file, line));
            }
            else if (result[key] is JsonValue variableValue && variableValue.TryGetValue<string>(out var variableText) && variableText.StartsWith("$var:", StringComparison.Ordinal))
            {
                var name = variableText[5..];
                if (variables.TryGetValue(name, out var replacement))
                {
                    if (replacement is JsonValue unresolved && unresolved.TryGetValue<string>(out var unresolvedText) && unresolvedText == "$unknown")
                    { result[key] = null; diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedExpression", $"Variable '{name}' is defined by an unsupported expression.", file, line)); }
                    else result[key] = replacement?.DeepClone();
                }
                else { result[key] = null; diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedVariable", $"Variable '{name}' has no static value; attribute '{key}' is indeterminate.", file, line)); }
            }
            else if (result[key] is JsonObject nested) result[key] = ResolveVariables(nested, variables, diagnostics, file, line, allowedReferenceKeys);
            else if (result[key] is JsonArray array)
                for (var i = 0; i < array.Count; i++)
                    if (array[i] is JsonObject obj) array[i] = ResolveVariables(obj, variables, diagnostics, file, line, allowedReferenceKeys);
                    else if (array[i] is JsonValue item && item.TryGetValue<string>(out var itemText) && itemText == "$unknown")
                    {
                        array[i] = null;
                        diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedExpression", "An array value uses an expression outside the statically supported subset.", file, line));
                    }
                    else if (array[i] is JsonValue referenceItem && referenceItem.TryGetValue<string>(out var arrayReferenceText) && arrayReferenceText.StartsWith("$ref:", StringComparison.Ordinal) && allowedReferenceKeys?.Contains(key) != true)
                    {
                        array[i] = null;
                        diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedResourceReference", "An array value depends on another resource and is not resolved by this scanner.", file, line));
                    }
                    else if (array[i] is JsonValue variableItem && variableItem.TryGetValue<string>(out var itemTextValue) && itemTextValue.StartsWith("$var:", StringComparison.Ordinal))
                    {
                        var name = itemTextValue[5..];
                        if (variables.TryGetValue(name, out var replacement))
                        {
                            if (replacement is JsonValue unresolved && unresolved.TryGetValue<string>(out var unresolvedText) && unresolvedText == "$unknown")
                            { array[i] = null; diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnsupportedExpression", $"Variable '{name}' is defined by an unsupported expression.", file, line)); }
                            else array[i] = replacement?.DeepClone();
                        }
                        else { array[i] = null; diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedVariable", $"Variable '{name}' has no static value; an array value is indeterminate.", file, line)); }
                    }
        }
        return result;
    }

    private static void ParseVariableAssignments(InputFile file, Dictionary<string, JsonNode?> variables, List<ScanDiagnostic> diagnostics)
    {
        try
        {
            foreach (var (key, value) in new HclSubsetParser(file.Content).ParseAssignments()) variables[key] = value;
        }
        catch (FormatException ex) { diagnostics.Add(new(ScanDiagnosticSeverity.Error, "MalformedTfvars", ex.Message, file.RelativePath)); }
    }

    private static void AddSecurityGroupRules(List<InfrastructureResource> resources, IEnumerable<JsonObject> rules,
        string direction, InputFile file, string parentAddress, HclBlock block)
    {
        var index = 0;
        foreach (var original in rules)
        {
            var attributes = (JsonObject)original.DeepClone();
            attributes["type"] = direction;
            var id = $"{parentAddress}.{direction}[{index++}]";
            resources.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Terraform, id, "aws_security_group_rule",
                attributes, file.RelativePath, block.Line, block.EndLine, id));
        }
    }

    private static void AddIamStatements(List<InfrastructureResource> resources, JsonObject attributes, string resourceType,
        string resourceId, string filePath, int? line, List<ScanDiagnostic> diagnostics)
    {
        var policies = new List<JsonNode?>();
        if (resourceType is "aws_iam_policy" or "aws_iam_role_policy") policies.Add(attributes["policy"]);
        if (resourceType == "aws_iam_role" && attributes["inline_policy"] is JsonNode inline)
        {
            var entries = inline is JsonArray list ? list.OfType<JsonObject>() : inline is JsonObject one ? [one] : [];
            policies.AddRange(entries.Select(entry => entry["policy"]));
        }
        var statementIndex = 0;
        foreach (var policy in policies)
            foreach (var statement in IamPolicyNormalizer.Expand(policy, diagnostics, filePath, line))
            {
                var id = $"{resourceId}.statement[{statementIndex++}]";
                var normalizedType = resourceType == "aws_iam_role_policy" ? "aws_iam_policy" : resourceType;
                resources.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Terraform, id, normalizedType,
                    statement, filePath, line, line, id));
            }
    }

    private static void ExpandS3EncryptionConfigurations(List<InfrastructureResource> resources, List<ScanDiagnostic> diagnostics)
    {
        var buckets = resources.Where(resource => resource.ResourceType == "aws_s3_bucket").ToArray();
        var configurations = resources.Where(resource => resource.ResourceType == "aws_s3_bucket_server_side_encryption_configuration").ToArray();
        var bucketIds = buckets.Select(resource => resource.ResourceId).ToHashSet(StringComparer.Ordinal);
        var hasUnresolvedAssociation = configurations.Any(resource =>
        {
            var attributes = JsonNode.Parse(resource.Attributes.GetRawText()) as JsonObject;
            if (attributes is null || !attributes.ContainsKey("bucket") || attributes["bucket"] is null) return true;
            if (attributes["bucket"] is not JsonValue value || !value.TryGetValue<string>(out var bucket)) return true;
            return bucket.StartsWith("$ref:", StringComparison.Ordinal) && !bucketIds.Contains(bucket[5..]);
        });
        foreach (var bucket in buckets)
        {
            var attributes = JsonNode.Parse(bucket.Attributes.GetRawText()) as JsonObject ?? new JsonObject();
            if (attributes.ContainsKey("server_side_encryption_configuration") && attributes["server_side_encryption_configuration"] is null)
                continue;
            var bucketName = attributes["bucket"] is JsonValue value && value.TryGetValue<string>(out var name) ? name : null;
            var paired = configurations.Any(configuration =>
            {
                var configurationAttributes = JsonNode.Parse(configuration.Attributes.GetRawText()) as JsonObject;
                var reference = configurationAttributes?["bucket"];
                return reference is JsonValue refValue && refValue.TryGetValue<string>(out var referenceText)
                    && (referenceText == $"$ref:{bucket.ResourceId}" || bucketName is not null && referenceText == bucketName);
            });
            if (paired || hasUnresolvedAssociation) continue;
            var configured = attributes["server_side_encryption_configuration"] is JsonObject || attributes["server_side_encryption_configuration"] is JsonArray blocks && blocks.Count > 0;
            var id = $"{bucket.ResourceId}.encryption_configuration";
            var payload = new JsonObject { ["encryptionConfigurationConfigured"] = configured };
            resources.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Terraform, id,
                "aws_s3_bucket_server_side_encryption_configuration", payload, bucket.Location.FilePath,
                bucket.Location.StartLine, bucket.Location.EndLine, $"{bucket.Location.ResourceAddress}.encryption_configuration"));
        }
    }

    private static void ExpandS3PublicAccessBlocks(List<InfrastructureResource> resources, List<ScanDiagnostic> diagnostics)
    {
        var buckets = resources.Where(resource => resource.ResourceType == "aws_s3_bucket").ToArray();
        var blocks = resources.Where(resource => resource.ResourceType == "aws_s3_bucket_public_access_block").ToArray();
        var bucketIds = buckets.Select(resource => resource.ResourceId).ToHashSet(StringComparer.Ordinal);
        var unresolvedAssociation = blocks.Any(resource =>
        {
            var attributes = JsonNode.Parse(resource.Attributes.GetRawText()) as JsonObject;
            if (attributes is null || !attributes.ContainsKey("bucket") || attributes["bucket"] is null) return true;
            if (attributes["bucket"] is not JsonValue scalar || !scalar.TryGetValue<string>(out var bucket)) return true;
            return bucket.StartsWith("$ref:", StringComparison.Ordinal) && !bucketIds.Contains(bucket[5..]);
        });
        foreach (var bucket in buckets)
        {
            var attributes = JsonNode.Parse(bucket.Attributes.GetRawText()) as JsonObject ?? new JsonObject();
            var bucketName = attributes["bucket"] is JsonValue value && value.TryGetValue<string>(out var name) ? name : null;
            var paired = blocks.Any(block =>
            {
                var blockAttributes = JsonNode.Parse(block.Attributes.GetRawText()) as JsonObject;
                var bucketValue = blockAttributes?["bucket"];
                return bucketValue is JsonValue bucketScalar && bucketScalar.TryGetValue<string>(out var text)
                    && (text == $"$ref:{bucket.ResourceId}" || bucketName is not null && text == bucketName);
            });
            if (paired || unresolvedAssociation) continue;
            var id = $"{bucket.ResourceId}.public_access_block";
            var values = new JsonObject
            {
                ["blockPublicAcls"] = false,
                ["blockPublicPolicy"] = false,
                ["ignorePublicAcls"] = false,
                ["restrictPublicBuckets"] = false
            };
            resources.Add(ResourceNormalizer.Create(CloudProvider.Aws, IaCFormat.Terraform, id,
                "aws_s3_bucket_public_access_block", values, bucket.Location.FilePath,
                bucket.Location.StartLine, bucket.Location.EndLine, $"{bucket.Location.ResourceAddress}.public_access_block"));
        }
    }

    private static void MarkCrossResourceValuesIndeterminate(JsonObject attributes, string resourceType, string filePath,
        int? line, List<ScanDiagnostic> diagnostics)
    {
        if (resourceType == "aws_s3_bucket")
        {
            attributes["publicAclGrantsPublicAccess"] = null;
            attributes["publicPolicyGrantsPublicAccess"] = null;
            attributes["requireTls"] = null;
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IncompleteS3AccessAnalysis", "Effective bucket ACL, policy access, and TLS policy require cross-resource analysis that is not available in this static scanner.", filePath, line));
        }
        if (resourceType == "aws_s3_bucket_policy")
        {
            attributes["publicPolicyGrantsPublicAccess"] = null;
            attributes["requireTls"] = null;
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IncompleteS3AccessAnalysis", "Effective bucket policy access and TLS enforcement require complete policy and bucket-context analysis.", filePath, line));
        }
        if (resourceType == "aws_s3_bucket_public_access_block" && attributes["bucket"] is null)
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedBucketAssociation", "Public-access-block configuration could not be associated with a static bucket.", filePath, line));
        if (resourceType is "aws_iam_role_policy_attachment" or "aws_iam_policy_attachment")
            diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "ExternalIamPolicyAttachmentUnknown", "Attached managed IAM policy contents are not available to this static scan.", filePath, line));
        if (resourceType == "aws_kms_key" && attributes.ContainsKey("customer_master_key_spec"))
        {
            var spec = attributes["customer_master_key_spec"] is JsonValue specValue && specValue.TryGetValue<string>(out var specText) ? specText : null;
            if (spec is null || !string.Equals(spec, "SYMMETRIC_DEFAULT", StringComparison.OrdinalIgnoreCase))
            {
                attributes["enable_key_rotation"] = null;
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "IneligibleKmsKeyRotationCheck", "Key rotation applicability could not be established for this KMS key specification.", filePath, line));
            }
        }
        if (resourceType == "aws_lb_listener")
        {
            attributes["internetFacing"] = null;
            var reference = attributes["load_balancer_arn"];
            if (reference is not JsonValue value || !value.TryGetValue<string>(out var expression) || !expression.StartsWith("$ref:", StringComparison.Ordinal))
                diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedLoadBalancerContext", "Listener internet-facing state depends on its load balancer resource and could not be established.", filePath, line));
        }
    }

    private static void ResolveLoadBalancerContexts(List<InfrastructureResource> resources, List<ScanDiagnostic> diagnostics)
    {
        var loadBalancers = resources.Where(resource => resource.ResourceType == "aws_lb")
            .ToDictionary(resource => resource.ResourceId, resource => JsonNode.Parse(resource.Attributes.GetRawText()) as JsonObject ?? new JsonObject(), StringComparer.Ordinal);
        for (var i = 0; i < resources.Count; i++)
        {
            var listener = resources[i];
            if (listener.ResourceType != "aws_lb_listener") continue;
            var attributes = JsonNode.Parse(listener.Attributes.GetRawText()) as JsonObject ?? new JsonObject();
            var reference = attributes["loadBalancerArn"];
            var resourceId = reference is JsonValue value && value.TryGetValue<string>(out var text) && text.StartsWith("$ref:", StringComparison.Ordinal)
                ? text[5..] : null;
            var target = resourceId is not null && loadBalancers.TryGetValue(resourceId, out var lb) ? lb : null;
            var isFacing = target?["internetFacing"];
            if (isFacing is JsonValue facing && facing.TryGetValue<bool>(out var result)) attributes["internetFacing"] = result;
            else diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "UnresolvedLoadBalancerContext", "Listener internet-facing state depends on a statically resolvable load balancer scheme.", listener.Location.FilePath, listener.Location.StartLine));
            using var json = System.Text.Json.JsonDocument.Parse(attributes.ToJsonString());
            resources[i] = listener with { Attributes = json.RootElement.Clone() };
        }
    }
}

internal sealed record HclBlock(string Name, IReadOnlyList<string> Labels, JsonObject Body, int Line, int EndLine);

/// <summary>Static HCL subset parser. Expressions outside literals and variable references become explicit unknown values.</summary>
internal sealed class HclSubsetParser
{
    private readonly List<Token> _tokens;
    private int _position;
    public HclSubsetParser(string text) => _tokens = Tokenize(text);

    public IReadOnlyList<HclBlock> Parse()
    {
        var blocks = new List<HclBlock>();
        while (Current.Kind != TokenKind.End)
        {
            SkipSeparators(); if (Current.Kind == TokenKind.End) break;
            var name = Require(TokenKind.Word, "Expected a block or attribute name.");
            if (Take(TokenKind.Equals)) throw new FormatException($"Top-level assignment '{name.Value}' is invalid; expected a block at line {name.Line}.");
            var labels = new List<string>();
            while (Current.Kind == TokenKind.String || Current.Kind == TokenKind.Word && Peek(1).Kind != TokenKind.Equals && Peek(1).Kind != TokenKind.LeftBrace)
            {
                labels.Add(Current.Value); _position++;
            }
            Require(TokenKind.LeftBrace, $"Expected '{{' after block '{name.Value}'.");
            var line = name.Line;
            var body = ParseBody(out var endLine);
            blocks.Add(new(name.Value, labels, body, line, endLine));
        }
        return blocks;
    }

    public IReadOnlyDictionary<string, JsonNode?> ParseAssignments()
    {
        var result = new Dictionary<string, JsonNode?>();
        while (Current.Kind != TokenKind.End)
        {
            SkipSeparators(); if (Current.Kind == TokenKind.End) break;
            var key = Require(TokenKind.Word, "Expected variable name."); Require(TokenKind.Equals, "Expected '=' after variable name.");
            result[key.Value] = ParseValue(0); SkipLine();
        }
        return result;
    }

    private JsonObject ParseBody(out int endLine) => ParseBody(0, out endLine);

    private JsonObject ParseBody(int depth, out int endLine)
    {
        if (depth > 128) throw new FormatException("Terraform nesting exceeds the 128-level parser limit.");
        var body = new JsonObject();
        endLine = Current.Line;
        while (Current.Kind is not (TokenKind.RightBrace or TokenKind.End))
        {
            SkipSeparators(); if (Current.Kind is TokenKind.RightBrace or TokenKind.End) break;
            var key = Require(TokenKind.Word, "Expected an attribute or nested block name.");
            if (Take(TokenKind.Equals))
            {
                body[key.Value] = ParseValue(0); SkipLine(); continue;
            }
            Require(TokenKind.LeftBrace, $"Expected '=' or '{{' after '{key.Value}'.");
            var nested = ParseBody(depth + 1, out endLine);
            if (body[key.Value] is JsonArray existing) existing.Add(nested);
            else if (body[key.Value] is JsonObject previous) body[key.Value] = new JsonArray(previous, nested);
            else body[key.Value] = nested;
        }
        if (Current.Kind == TokenKind.End) throw new FormatException("Unclosed block at end of file.");
        endLine = Current.Line; _position++;
        return body;
    }

    private JsonNode? ParseValue(int depth)
    {
        if (depth > 128) throw new FormatException("Terraform value nesting exceeds the 128-level parser limit.");
        if (Current.Kind is TokenKind.NewLine or TokenKind.End or TokenKind.RightBrace) return null;
        if (Take(TokenKind.LeftBracket))
        {
            var array = new JsonArray();
            while (Current.Kind is not (TokenKind.RightBracket or TokenKind.End))
            {
                SkipSeparators(); if (Current.Kind == TokenKind.RightBracket) break;
                array.Add(ParseValue(depth + 1)); Take(TokenKind.Comma); SkipNewLines();
            }
            Require(TokenKind.RightBracket, "Unclosed list expression."); return array;
        }
        if (Take(TokenKind.LeftBrace))
        {
            var obj = new JsonObject();
            while (Current.Kind is not (TokenKind.RightBrace or TokenKind.End))
            {
                SkipSeparators(); if (Current.Kind == TokenKind.RightBrace) break;
                var key = Current;
                if (key.Kind is not (TokenKind.Word or TokenKind.String)) throw new FormatException($"Invalid object key at line {key.Line}.");
                _position++; Require(TokenKind.Equals, $"Expected '=' after object key at line {key.Line}.");
                obj[key.Value] = ParseValue(depth + 1); Take(TokenKind.Comma); SkipNewLines();
            }
            Require(TokenKind.RightBrace, "Unclosed object expression."); return obj;
        }
        var token = Current; _position++;
        if (token.Kind == TokenKind.String)
        {
            if (token.Value.StartsWith("${var.", StringComparison.Ordinal) && token.Value.EndsWith('}'))
                return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create("$var:" + token.Value[6..^1]);
            if (token.Value.Contains("${", StringComparison.Ordinal)) return UnsupportedExpression();
            return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create(token.Value);
        }
        if (token.Kind != TokenKind.Word) return Unknown();
        if (token.Value == "true") return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create(true);
        if (token.Value == "false") return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create(false);
        if (token.Value == "null") return HasSameLineTail() ? UnsupportedExpression() : null;
        if (long.TryParse(token.Value, out var integer)) return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create(integer);
        if (decimal.TryParse(token.Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var number)) return HasSameLineTail() ? UnsupportedExpression() : JsonValue.Create(number);
        if (token.Value == "var" && Take(TokenKind.Dot) && Current.Kind == TokenKind.Word)
        {
            var variable = Current.Value; _position++;
            if (Current.Kind is TokenKind.Dot or TokenKind.LeftBracket or TokenKind.LeftParen || Current.Kind is not (TokenKind.NewLine or TokenKind.End or TokenKind.RightBrace or TokenKind.Comma))
            { SkipValue(); return JsonValue.Create("$unknown"); }
            return JsonValue.Create("$var:" + variable);
        }
        if (token.Value.StartsWith("aws_", StringComparison.Ordinal) && Take(TokenKind.Dot) && Current.Kind == TokenKind.Word)
        {
            var resourceName = Current.Value; _position++;
            if (Take(TokenKind.Dot) && Current.Kind == TokenKind.Word)
            {
                _position++;
                if (HasSameLineTail()) return UnsupportedExpression();
                return JsonValue.Create($"$ref:{token.Value}.{resourceName}");
            }
            return UnsupportedExpression();
        }
        if (Current.Kind is TokenKind.Dot or TokenKind.LeftParen or TokenKind.Operator)
        {
            SkipValue(); return JsonValue.Create("$unknown");
        }
        return UnsupportedExpression();
    }

    private JsonNode UnsupportedExpression() { SkipValue(); return JsonValue.Create("$unknown"); }
    private JsonNode? Unknown() => UnsupportedExpression();
    private bool HasSameLineTail() => Current.Kind is not (TokenKind.NewLine or TokenKind.End or TokenKind.RightBrace or TokenKind.RightBracket or TokenKind.Comma);
    private void SkipValue()
    {
        var depth = 0;
        while (Current.Kind != TokenKind.End)
        {
            if (depth == 0 && Current.Kind is TokenKind.NewLine or TokenKind.RightBrace or TokenKind.RightBracket or TokenKind.Comma) break;
            if (Current.Kind is TokenKind.LeftParen or TokenKind.LeftBracket or TokenKind.LeftBrace) depth++;
            else if (Current.Kind is TokenKind.RightParen or TokenKind.RightBracket or TokenKind.RightBrace)
            {
                if (depth == 0) break;
                depth--;
            }
            _position++;
        }
    }
    private void SkipLine() { while (Current.Kind is not (TokenKind.NewLine or TokenKind.End or TokenKind.RightBrace)) _position++; if (Current.Kind == TokenKind.NewLine) _position++; }
    private void SkipSeparators() { while (Current.Kind is TokenKind.NewLine or TokenKind.Comma) _position++; }
    private void SkipNewLines() { while (Current.Kind == TokenKind.NewLine) _position++; }
    private bool Take(TokenKind kind) { if (Current.Kind != kind) return false; _position++; return true; }
    private Token Require(TokenKind kind, string message) { if (Current.Kind != kind) throw new FormatException($"{message} (line {Current.Line})."); return _tokens[_position++]; }
    private Token Current => _tokens[Math.Min(_position, _tokens.Count - 1)];
    private Token Peek(int offset) => _tokens[Math.Min(_position + offset, _tokens.Count - 1)];

    private static List<Token> Tokenize(string text)
    {
        var tokens = new List<Token>(); var i = 0; var line = 1;
        while (i < text.Length)
        {
            var ch = text[i];
            if (ch is ' ' or '\t' or '\r') { i++; continue; }
            if (ch == '\n') { tokens.Add(new(TokenKind.NewLine, "", line++)); i++; continue; }
            if (ch == '#' || (ch == '/' && i + 1 < text.Length && text[i + 1] == '/')) { while (i < text.Length && text[i] != '\n') i++; continue; }
            if (ch == '/' && i + 1 < text.Length && text[i + 1] == '*') { i += 2; while (i + 1 < text.Length && !(text[i] == '*' && text[i + 1] == '/')) { if (text[i++] == '\n') line++; } i += 2; continue; }
            if (ch == '<' && i + 1 < text.Length && text[i + 1] == '<')
            {
                var startLine = line; i += 2; var stripIndent = i < text.Length && text[i] == '-';
                if (stripIndent) i++;
                var delimiterStart = i;
                while (i < text.Length && text[i] is not ('\n' or '\r' or ' ' or '\t')) i++;
                var delimiter = text[delimiterStart..i];
                if (delimiter.Length == 0) throw new FormatException($"Terraform heredoc delimiter is missing at line {startLine}.");
                while (i < text.Length && text[i] != '\n') i++;
                if (i < text.Length) { i++; line++; }
                var contentStart = i; var contentEnd = -1;
                while (i <= text.Length)
                {
                    var lineStart = i;
                    while (i < text.Length && text[i] != '\n') i++;
                    var lineText = text[lineStart..i].TrimEnd('\r');
                    if ((stripIndent ? lineText.Trim() : lineText) == delimiter) { contentEnd = lineStart; if (i < text.Length) { i++; line++; } break; }
                    if (i >= text.Length) break;
                    i++; line++;
                }
                if (contentEnd < 0) throw new FormatException($"Terraform heredoc '{delimiter}' is not terminated (line {startLine}).");
                tokens.Add(new(TokenKind.String, text[contentStart..contentEnd].TrimEnd('\r', '\n'), startLine));
                continue;
            }
            if (ch == '"')
            {
                var startLine = line; i++; var value = new System.Text.StringBuilder();
                while (i < text.Length && text[i] != '"')
                {
                    if (text[i] == '\\' && i + 1 < text.Length) { i++; value.Append(text[i++]); }
                    else { if (text[i] == '\n') line++; value.Append(text[i++]); }
                }
                if (i >= text.Length) throw new FormatException($"Unterminated string at line {startLine}.");
                i++; tokens.Add(new(TokenKind.String, value.ToString(), startLine)); continue;
            }
            var kind = ch switch { '{' => TokenKind.LeftBrace, '}' => TokenKind.RightBrace, '[' => TokenKind.LeftBracket, ']' => TokenKind.RightBracket, '=' => TokenKind.Equals, ',' => TokenKind.Comma, '.' => TokenKind.Dot, '(' => TokenKind.LeftParen, ')' => TokenKind.RightParen, _ => TokenKind.Word };
            if (kind != TokenKind.Word) { tokens.Add(new(kind, ch.ToString(), line)); i++; continue; }
            var begin = i;
            while (i < text.Length && !char.IsWhiteSpace(text[i]) && "{}[]=,.()".IndexOf(text[i]) < 0) i++;
            tokens.Add(new(TokenKind.Word, text[begin..i], line));
        }
        tokens.Add(new(TokenKind.End, "", line)); return tokens;
    }

    private enum TokenKind { Word, String, LeftBrace, RightBrace, LeftBracket, RightBracket, Equals, Comma, Dot, LeftParen, RightParen, Operator, NewLine, End }
    private sealed record Token(TokenKind Kind, string Value, int Line);
}
