using System.Security.Cryptography;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SecurityAuditor.Domain;

namespace SecurityAuditor.PolicyEngine;

public sealed record LoadedRulePack(SecurityRuleBaseline Baseline, string Sha256)
{
    public string BaselineId => Baseline.BaselineId;
    public string BaselineVersion => Baseline.Version;
}

/// <summary>Loads immutable, checked-in v1 baseline documents and rejects invalid packs.</summary>
public sealed class RulePackRepository
{
    private static readonly JsonSerializerOptions JsonOptions = CreateOptions();
    private const string SupportedSchemaVersion = "1.0.0";

    public LoadedRulePack LoadFile(string path)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        var bytes = File.ReadAllBytes(path);
        SecurityRuleBaseline baseline;
        try
        {
            using var document = JsonDocument.Parse(bytes);
            RejectDuplicateProperties(document.RootElement, "$");
            ValidateOptionalJsonProperties(document.RootElement, path);
            baseline = JsonSerializer.Deserialize<SecurityRuleBaseline>(bytes, JsonOptions)
                ?? throw new RulePackValidationException("Baseline document cannot be null.");
        }
        catch (JsonException exception)
        {
            throw new RulePackValidationException($"Invalid baseline JSON in '{path}': {exception.Message}", exception);
        }

        Validate(baseline, path);
        return new LoadedRulePack(baseline, Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant());
    }

    public IReadOnlyList<LoadedRulePack> LoadDirectory(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (!Directory.Exists(directory)) throw new DirectoryNotFoundException(directory);
        var packs = Directory.EnumerateFiles(directory, "*.json", SearchOption.AllDirectories)
            .Where(file => !IsSchemaFile(directory, file))
            .OrderBy(file => file, StringComparer.Ordinal)
            .Select(LoadFile)
            .ToArray();
        if (packs.Length == 0) throw new RulePackValidationException($"No rule baseline JSON files were found under '{directory}'.");
        EnsureUniqueReleases(packs);
        return packs;
    }

    private static void Validate(SecurityRuleBaseline baseline, string source)
    {
        var errors = new List<string>();
        if (baseline.SchemaVersion != SupportedSchemaVersion) errors.Add($"unsupported baseline schemaVersion '{baseline.SchemaVersion}'");
        if (!IsSemVer(baseline.Version)) errors.Add("baseline version must be semantic major.minor.patch");
        if (baseline.BaselineId is null || !Regex.IsMatch(baseline.BaselineId, "^[A-Z0-9][A-Z0-9-]+$", RegexOptions.CultureInvariant)) errors.Add("baselineId does not match the v1 identifier pattern");
        if (string.IsNullOrWhiteSpace(baseline.Description)) errors.Add("description is required");
        if (baseline.RuleIds is null || baseline.Rules is null) errors.Add("ruleIds and rules are required");
        if (baseline.RuleIds is { Count: 0 }) errors.Add("ruleIds must not be empty");
        if (baseline.Rules is { Count: 0 }) errors.Add("rules must not be empty");
        if (baseline.RuleIds is not null && baseline.RuleIds.Any(id => id is null)) errors.Add("ruleIds cannot contain null values");
        if (baseline.RuleIds is not null && baseline.RuleIds.Distinct(StringComparer.Ordinal).Count() != baseline.RuleIds.Count)
            errors.Add("ruleIds contains duplicates");
        if (baseline.Rules is not null)
        {
            var ids = new HashSet<string>(StringComparer.Ordinal);
            foreach (var rule in baseline.Rules)
            {
                if (rule is null) { errors.Add("rules contains a null entry"); continue; }
                if (!ids.Add(rule.RuleId ?? "")) errors.Add($"duplicate ruleId '{rule.RuleId}'");
                ValidateRule(rule, baseline.Provider, errors);
            }
            if (baseline.RuleIds is not null && !ids.SetEquals(baseline.RuleIds))
                errors.Add("ruleIds must exactly match the unique rules in the baseline");
        }
        if (errors.Count > 0) throw new RulePackValidationException($"Invalid rule pack '{source}': {string.Join("; ", errors)}.");
    }

    private static void ValidateRule(SecurityRule rule, CloudProvider baselineProvider, List<string> errors)
    {
        var label = string.IsNullOrWhiteSpace(rule.RuleId) ? "<missing id>" : rule.RuleId;
        void Error(string message) => errors.Add($"{label}: {message}");
        if (rule.RuleId is null || !Regex.IsMatch(rule.RuleId, "^[A-Z][A-Z0-9]{1,15}-[A-Z0-9]{2,12}-[0-9]{3}$", RegexOptions.CultureInvariant)) Error("ruleId does not match the v1 identifier pattern");
        if (rule.SchemaVersion != SupportedSchemaVersion) Error($"unsupported schemaVersion '{rule.SchemaVersion}'");
        if (!IsSemVer(rule.Version)) Error("version must be semantic major.minor.patch");
        if (rule.Metadata is null || rule.Scope is null || rule.Detection is null || rule.Remediation is null || rule.References is null || rule.ComplianceMappings is null)
        { Error("required sections cannot be null"); return; }
        if (rule.Metadata.Provider != baselineProvider) Error("provider does not match baseline provider");
        var metadata = rule.Metadata;
        if (string.IsNullOrEmpty(metadata.Name) || string.IsNullOrEmpty(metadata.Description) || string.IsNullOrEmpty(metadata.Category) || string.IsNullOrEmpty(metadata.Rationale)) Error("metadata name, description, category, and rationale are required");
        if (metadata.Tags is null || metadata.Tags.Any(tag => tag is null)) Error("metadata.tags must be an array of strings");
        else if (metadata.Tags.Distinct(StringComparer.Ordinal).Count() != metadata.Tags.Count) Error("metadata.tags contains duplicates");
        var scope = rule.Scope;
        if (scope.ResourceTypes is null || scope.ResourceTypes.Count == 0 || scope.ResourceTypes.Any(string.IsNullOrWhiteSpace)) Error("scope.resourceTypes must contain non-empty values");
        else if (scope.ResourceTypes.Distinct(StringComparer.Ordinal).Count() != scope.ResourceTypes.Count) Error("scope.resourceTypes contains duplicates");
        if (scope.IaCFormats is null || scope.IaCFormats.Count == 0) Error("scope.iacFormats must contain values");
        else if (scope.IaCFormats.Distinct().Count() != scope.IaCFormats.Count) Error("scope.iacFormats contains duplicates");
        var detection = rule.Detection;
        if (detection.Condition is null || string.IsNullOrEmpty(detection.EvidencePath) || !IsValidPointer(detection.EvidencePath)) Error("detection condition and valid evidencePath are required");
        else ValidateCondition(detection.Condition, label, errors);
        if (string.IsNullOrWhiteSpace(rule.Remediation.Guidance)) Error("remediation guidance is required");
        foreach (var mapping in rule.ComplianceMappings)
        {
            if (mapping is null || string.IsNullOrEmpty(mapping.FrameworkId) || string.IsNullOrEmpty(mapping.FrameworkVersion) || string.IsNullOrEmpty(mapping.ControlId)) Error("compliance mappings require framework, version, and control identifiers");
        }
        foreach (var reference in rule.References)
        {
            if (reference is null || string.IsNullOrEmpty(reference.Title) || reference.Url is null || !reference.Url.IsAbsoluteUri) Error("references require a title and absolute URI");
        }
    }

    private static void ValidateCondition(RuleCondition condition, string ruleId, List<string> errors)
    {
        void Error(string message) => errors.Add($"{ruleId}: {message}");
        var children = condition.Conditions;
        if (condition.Operator is ConditionOperator.AllOf or ConditionOperator.AnyOf or ConditionOperator.Not)
        {
            var expected = condition.Operator == ConditionOperator.Not ? 1 : -1;
            if (children is null || children.Count == 0 || (expected == 1 && children.Count != 1))
                Error($"operator '{condition.Operator}' has an invalid conditions list");
            if (condition.Path is not null || condition.Value.HasValue) Error($"operator '{condition.Operator}' cannot have path or value");
            if (children is not null) foreach (var child in children) if (child is not null) ValidateCondition(child, ruleId, errors); else Error("condition cannot be null");
            return;
        }
        if (children is not null) Error($"operator '{condition.Operator}' cannot have conditions");
        if (string.IsNullOrEmpty(condition.Path) || !IsValidPointer(condition.Path)) Error($"invalid JSON Pointer '{condition.Path}'");
        if (!condition.Value.HasValue) Error($"operator '{condition.Operator}' requires value");
        if (condition.Operator is ConditionOperator.GreaterThan or ConditionOperator.GreaterThanOrEqual or ConditionOperator.LessThan or ConditionOperator.LessThanOrEqual
            && condition.Value is { ValueKind: not JsonValueKind.Number }) Error($"operator '{condition.Operator}' requires a numeric value");
        if (condition.Operator == ConditionOperator.In && condition.Value is { ValueKind: not JsonValueKind.Array }) Error("operator 'in' requires an array value");
        if (condition.Operator == ConditionOperator.Exists && condition.Value is { ValueKind: not JsonValueKind.True and not JsonValueKind.False }) Error("operator 'exists' requires a boolean value");
    }

    private static bool IsValidPointer(string pointer)
    {
        if (!pointer.StartsWith('/')) return false;
        foreach (var token in pointer[1..].Split('/'))
            for (var i = 0; i < token.Length; i++)
                if (token[i] == '~' && (i + 1 >= token.Length || token[++i] is not ('0' or '1'))) return false;
        return true;
    }

    private static bool IsSemVer(string? value) => value is not null && System.Text.RegularExpressions.Regex.IsMatch(value, @"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static bool IsSchemaFile(string root, string file)
    {
        var relative = Path.GetRelativePath(root, file);
        return relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                   .Any(segment => string.Equals(segment, "schema", StringComparison.OrdinalIgnoreCase))
               || string.Equals(Path.GetFileName(file), "baseline.schema.json", StringComparison.OrdinalIgnoreCase)
               || string.Equals(Path.GetFileName(file), "security-rule.schema.json", StringComparison.OrdinalIgnoreCase);
    }

    private static void ValidateOptionalJsonProperties(JsonElement root, string source)
    {
        if (root.ValueKind != JsonValueKind.Object || !root.TryGetProperty("rules", out var rules) || rules.ValueKind != JsonValueKind.Array) return;
        foreach (var rule in rules.EnumerateArray())
        {
            if (rule.ValueKind != JsonValueKind.Object) continue;
            if (rule.TryGetProperty("metadata", out var metadata) && metadata.ValueKind == JsonValueKind.Object)
            {
                ValidateDateTime(metadata, "createdAt", source);
                ValidateDateTime(metadata, "updatedAt", source);
            }
            if (rule.TryGetProperty("detection", out var detection) && detection.ValueKind == JsonValueKind.Object
                && detection.TryGetProperty("condition", out var condition))
                ValidateConditionJson(condition, source);
            if (rule.TryGetProperty("complianceMappings", out var mappings) && mappings.ValueKind == JsonValueKind.Array)
                foreach (var mapping in mappings.EnumerateArray())
                    RejectNullOptionalString(mapping, "rationale", source);
            if (rule.TryGetProperty("remediation", out var remediation))
                RejectNullOptionalString(remediation, "secureExample", source);
        }
    }

    private static void ValidateConditionJson(JsonElement condition, string source)
    {
        RejectNullOptionalString(condition, "path", source);
        if (condition.ValueKind != JsonValueKind.Object || !condition.TryGetProperty("conditions", out var children)) return;
        if (children.ValueKind != JsonValueKind.Array)
            throw new RulePackValidationException($"Invalid rule pack '{source}': condition 'conditions' must be an array when present.");
        foreach (var child in children.EnumerateArray()) ValidateConditionJson(child, source);
    }

    private static void RejectNullOptionalString(JsonElement parent, string propertyName, string source)
    {
        if (parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(propertyName, out var value) && value.ValueKind != JsonValueKind.String)
            throw new RulePackValidationException($"Invalid rule pack '{source}': '{propertyName}' must be a string when present.");
    }

    private static void ValidateDateTime(JsonElement parent, string propertyName, string source)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(propertyName, out var value)) return;
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } text
            || !Regex.IsMatch(text, "(?:Z|[+-][0-9]{2}:[0-9]{2})$", RegexOptions.CultureInvariant)
            || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new RulePackValidationException($"Invalid rule pack '{source}': metadata.{propertyName} must be a date-time with an explicit UTC offset.");
    }

    private static void EnsureUniqueReleases(IEnumerable<LoadedRulePack> packs)
    {
        var duplicate = packs.GroupBy(pack => (pack.BaselineId, pack.BaselineVersion)).FirstOrDefault(group => group.Count() > 1);
        if (duplicate is not null) throw new RulePackValidationException($"Duplicate baseline release '{duplicate.Key.BaselineId}@{duplicate.Key.BaselineVersion}'.");
    }

    private static void RejectDuplicateProperties(JsonElement element, string path)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!seen.Add(property.Name)) throw new RulePackValidationException($"Duplicate JSON property '{property.Name}' at {path}.");
                RejectDuplicateProperties(property.Value, $"{path}/{property.Name}");
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            var index = 0;
            foreach (var item in element.EnumerateArray()) RejectDuplicateProperties(item, $"{path}/{index++}");
        }
    }

    private static JsonSerializerOptions CreateOptions()
    {
        var options = new JsonSerializerOptions(JsonSerializerDefaults.Web)
        {
            PropertyNameCaseInsensitive = false,
            UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
        };
        options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.CamelCase, allowIntegerValues: false));
        return options;
    }
}

public sealed class RulePackValidationException(string message, Exception? innerException = null) : Exception(message, innerException);
