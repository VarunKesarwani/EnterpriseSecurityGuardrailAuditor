using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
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
            RejectDuplicateProperties(document.RootElement, "$" );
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
            .OrderBy(file => file, StringComparer.Ordinal)
            .Select(LoadFile)
            .ToArray();
        EnsureUniqueReleases(packs);
        return packs;
    }

    private static void Validate(SecurityRuleBaseline baseline, string source)
    {
        var errors = new List<string>();
        if (baseline.SchemaVersion != SupportedSchemaVersion) errors.Add($"unsupported baseline schemaVersion '{baseline.SchemaVersion}'");
        if (!IsSemVer(baseline.Version)) errors.Add("baseline version must be semantic major.minor.patch");
        if (string.IsNullOrWhiteSpace(baseline.BaselineId)) errors.Add("baselineId is required");
        if (string.IsNullOrWhiteSpace(baseline.Description)) errors.Add("description is required");
        if (baseline.RuleIds is null || baseline.Rules is null) errors.Add("ruleIds and rules are required");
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
        if (rule.SchemaVersion != SupportedSchemaVersion) Error($"unsupported schemaVersion '{rule.SchemaVersion}'");
        if (!IsSemVer(rule.Version)) Error("version must be semantic major.minor.patch");
        if (rule.Metadata is null || rule.Scope is null || rule.Detection is null || rule.Remediation is null || rule.References is null || rule.ComplianceMappings is null)
        { Error("required sections cannot be null"); return; }
        if (rule.Metadata.Provider != baselineProvider) Error("provider does not match baseline provider");
        if (string.IsNullOrWhiteSpace(rule.Metadata.Name) || string.IsNullOrWhiteSpace(rule.Metadata.Description) || string.IsNullOrWhiteSpace(rule.Metadata.Rationale)) Error("metadata name, description, and rationale are required");
        if (rule.Scope.ResourceTypes is null || rule.Scope.ResourceTypes.Count == 0 || rule.Scope.ResourceTypes.Any(string.IsNullOrWhiteSpace)) Error("scope.resourceTypes must contain non-empty values");
        if (rule.Scope.IaCFormats is null || rule.Scope.IaCFormats.Count == 0) Error("scope.iacFormats must contain values");
        if (rule.Detection.Condition is null || string.IsNullOrWhiteSpace(rule.Detection.EvidencePath)) Error("detection condition and evidencePath are required");
        else ValidateCondition(rule.Detection.Condition, label, errors);
        if (string.IsNullOrWhiteSpace(rule.Remediation.Guidance)) Error("remediation guidance is required");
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

    private static JsonSerializerOptions CreateOptions() => new(SecurityAuditorJson.Options)
    {
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false
    };
}

public sealed class RulePackValidationException(string message, Exception? innerException = null) : Exception(message, innerException);
