using System.Security.Cryptography;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;

namespace SecurityAuditor.Compliance;

public sealed record LoadedComplianceCatalog(
    ComplianceCatalog FrameworkCatalog,
    ComplianceControlCatalog ControlCatalog,
    ComplianceMappingCatalog MappingCatalog,
    LoadedRulePack RulePack,
    string FrameworkCatalogSha256,
    string ControlCatalogSha256,
    string MappingCatalogSha256);

/// <summary>Loads a pinned framework/control/mapping set and verifies every cross-file reference.</summary>
public sealed class ComplianceCatalogRepository
{
    private const string SchemaVersion = "1.0.0";
    private static readonly JsonSerializerOptions Options = CreateOptions();

    public LoadedComplianceCatalog Load(
        string frameworkCatalogPath,
        string controlCatalogPath,
        string mappingCatalogPath,
        LoadedRulePack rulePack)
    {
        ArgumentNullException.ThrowIfNull(rulePack);
        var frameworks = Read<ComplianceCatalog>(frameworkCatalogPath, out var frameworkBytes);
        var controls = Read<ComplianceControlCatalog>(controlCatalogPath, out var controlBytes);
        var mappingBytes = File.ReadAllBytes(mappingCatalogPath);
        using var mappingDocument = JsonDocument.Parse(mappingBytes);
        RejectDuplicateProperties(mappingDocument.RootElement, mappingCatalogPath);
        ValidateOptionalProperties(mappingDocument.RootElement, mappingCatalogPath);
        var mappings = Deserialize<ComplianceMappingCatalog>(mappingBytes, mappingCatalogPath);
        Validate(frameworks, controls, mappings, rulePack, frameworkCatalogPath, controlCatalogPath, mappingCatalogPath);
        return new LoadedComplianceCatalog(frameworks, controls, mappings, rulePack,
            Convert.ToHexString(SHA256.HashData(frameworkBytes)).ToLowerInvariant(),
            Convert.ToHexString(SHA256.HashData(controlBytes)).ToLowerInvariant(),
            Convert.ToHexString(SHA256.HashData(mappingBytes)).ToLowerInvariant());
    }

    private static T Read<T>(string path, out byte[] bytes)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        bytes = File.ReadAllBytes(path);
        using var document = JsonDocument.Parse(bytes);
        RejectDuplicateProperties(document.RootElement, path);
        ValidateOptionalProperties(document.RootElement, path);
        return Deserialize<T>(bytes, path);
    }

    private static T Deserialize<T>(byte[] bytes, string path)
    {
        try
        {
            return JsonSerializer.Deserialize<T>(bytes, Options)
                ?? throw new ComplianceCatalogValidationException($"Catalog '{path}' cannot be null.");
        }
        catch (JsonException exception)
        {
            throw new ComplianceCatalogValidationException($"Invalid catalog JSON in '{path}': {exception.Message}", exception);
        }
    }

    private static void Validate(ComplianceCatalog frameworks, ComplianceControlCatalog controls,
        ComplianceMappingCatalog mappings, LoadedRulePack rulePack, string frameworkPath, string controlPath, string mappingPath)
    {
        if (frameworks.Frameworks is null || controls.Controls is null || mappings.Mappings is null)
            throw new ComplianceCatalogValidationException($"Invalid compliance catalog set ('{frameworkPath}', '{controlPath}', '{mappingPath}'): required arrays cannot be null.");
        var errors = new List<string>();
        if (frameworks.SchemaVersion != SchemaVersion) errors.Add($"unsupported framework catalog schemaVersion '{frameworks.SchemaVersion}'");
        if (mappings.SchemaVersion != SchemaVersion) errors.Add($"unsupported mapping catalog schemaVersion '{mappings.SchemaVersion}'");
        if (frameworks.Frameworks.Any(item => item is null)) errors.Add("framework catalog cannot contain null entries");
        var frameworkKeys = frameworks.Frameworks.Where(item => item is not null).Select(item => (item.FrameworkId, item.Version)).ToArray();
        if (frameworkKeys.Distinct().Count() != frameworkKeys.Length) errors.Add("framework catalog contains duplicate framework/version entries");
        foreach (var framework in frameworks.Frameworks)
        {
            if (framework is null) continue;
            if (string.IsNullOrWhiteSpace(framework.FrameworkId) || string.IsNullOrWhiteSpace(framework.Name)
                || string.IsNullOrWhiteSpace(framework.Version) || string.IsNullOrWhiteSpace(framework.Publisher)
                || !IsAbsoluteUri(framework.SourceUri)) errors.Add($"invalid framework entry '{framework.FrameworkId}@{framework.Version}'");
            ValidateDateRange(framework.EffectiveFrom, framework.EffectiveTo, $"framework {framework.FrameworkId}@{framework.Version}", errors);
        }

        if (controls.FrameworkId != mappings.FrameworkId || controls.FrameworkVersion != mappings.FrameworkVersion)
            errors.Add("control catalog and mapping catalog framework versions differ");
        if (controls.Provider != mappings.Provider || controls.Provider != rulePack.Baseline.Provider)
            errors.Add("control catalog, mapping catalog, and rule-pack providers must match");
        if (!Enum.IsDefined(controls.CoverageScope)) errors.Add("control catalog coverageScope is invalid");
        if (!IsAbsoluteUri(controls.CatalogSource) || !IsAbsoluteUri(controls.CrosswalkSource)
            || !IsAbsoluteUri(mappings.CatalogSource) || !IsAbsoluteUri(mappings.CrosswalkSource)) errors.Add("catalog sources must be absolute URIs");
        if (controls.CatalogSource != mappings.CatalogSource || controls.CrosswalkSource != mappings.CrosswalkSource)
            errors.Add("mapping catalog source provenance differs from the control catalog");
        ValidateDateRange(controls.EffectiveFrom, controls.EffectiveTo, "control catalog", errors);

        var frameworkMatches = frameworks.Frameworks.Where(item => item.FrameworkId == mappings.FrameworkId && item.Version == mappings.FrameworkVersion).ToArray();
        if (frameworkMatches.Length == 0) errors.Add("mapping catalog framework/version is not present in the framework catalog");
        else if (frameworkMatches.Length > 1) errors.Add("mapping catalog framework/version is ambiguous in the framework catalog");
        else if (frameworkMatches[0].Status != ComplianceFrameworkStatus.Active) errors.Add("mapping catalog must reference an active framework version");

        var controlMap = new Dictionary<string, ComplianceControl>(StringComparer.Ordinal);
        foreach (var control in controls.Controls)
        {
            if (control is null) { errors.Add("control catalog cannot contain null entries"); continue; }
            if (control.FrameworkId != controls.FrameworkId || control.FrameworkVersion != controls.FrameworkVersion)
                errors.Add($"control '{control.ControlId}' references a different framework version");
            if (string.IsNullOrWhiteSpace(control.ControlId) || string.IsNullOrWhiteSpace(control.Title)
                || string.IsNullOrWhiteSpace(control.Description) || !IsAbsoluteUri(control.SourceUri))
                errors.Add($"control '{control.ControlId}' has incomplete content or source provenance");
            else if (!controlMap.TryAdd(control.ControlId, control)) errors.Add($"duplicate controlId '{control.ControlId}'");
            ValidateDateRange(control.EffectiveFrom, control.EffectiveTo, $"control {control.ControlId}", errors);
        }
        foreach (var control in controls.Controls)
            if (control is not null && control.ParentControlId is not null && !controlMap.ContainsKey(control.ParentControlId))
                errors.Add($"control '{control.ControlId}' has unresolved parent '{control.ParentControlId}'");
        ValidateHierarchyAcyclic(controls.Controls.Where(control => control is not null).ToArray(), errors);

        var sourceRules = rulePack.Baseline.Rules.ToDictionary(rule => (rule.RuleId, rule.Version));
        var mappingKeys = new HashSet<(string RuleId, string RuleVersion, string FrameworkId, string FrameworkVersion, string ControlId)>();
        foreach (var mapping in mappings.Mappings)
        {
            if (mapping is null) { errors.Add("mapping catalog cannot contain null entries"); continue; }
            var key = (mapping.RuleId, mapping.RuleVersion, mapping.FrameworkId, mapping.FrameworkVersion, mapping.ControlId);
            if (!mappingKeys.Add(key)) errors.Add($"duplicate mapping '{mapping.RuleId}' to control '{mapping.ControlId}'");
            if (mapping.FrameworkId != mappings.FrameworkId || mapping.FrameworkVersion != mappings.FrameworkVersion)
                errors.Add($"mapping for rule '{mapping.RuleId}' references a different framework version");
            if (string.IsNullOrWhiteSpace(mapping.RuleId) || string.IsNullOrWhiteSpace(mapping.RuleVersion)
                || string.IsNullOrWhiteSpace(mapping.FrameworkId) || string.IsNullOrWhiteSpace(mapping.FrameworkVersion)
                || string.IsNullOrWhiteSpace(mapping.ControlId))
                errors.Add("mapping entries require rule, rule version, framework, framework version, and control identifiers");
            else if (!controlMap.ContainsKey(mapping.ControlId)) errors.Add($"mapping for rule '{mapping.RuleId}' references unknown control '{mapping.ControlId}'");
            if (!IsAbsoluteUri(mapping.SourceUri) || string.IsNullOrWhiteSpace(mapping.Rationale))
                errors.Add($"mapping for rule '{mapping.RuleId}' is missing rationale or source provenance");
            if (mapping.ReviewStatus is ComplianceMappingReviewStatus.Approved or ComplianceMappingReviewStatus.Rejected)
            {
                if (string.IsNullOrWhiteSpace(mapping.ReviewedBy) || mapping.ReviewedAt is null)
                    errors.Add($"mapping '{mapping.RuleId}' marked {mapping.ReviewStatus} needs reviewer and timestamp provenance");
            }
            else if (mapping.ReviewedBy is not null || mapping.ReviewedAt is not null)
                errors.Add($"pending mapping '{mapping.RuleId}' cannot claim completed review provenance");

            if (!sourceRules.TryGetValue((mapping.RuleId, mapping.RuleVersion), out var rule))
            {
                errors.Add($"mapping references unknown rule version '{mapping.RuleId}@{mapping.RuleVersion}'");
                continue;
            }
            var sourceMappings = rule.ComplianceMappings.Where(item => item is not null && item.FrameworkId == mapping.FrameworkId
                && item.FrameworkVersion == mapping.FrameworkVersion && item.ControlId == mapping.ControlId).ToArray();
            if (sourceMappings.Length != 1 || sourceMappings[0].MappingType != mapping.MappingType || sourceMappings[0].Rationale != mapping.Rationale)
                errors.Add($"mapping provenance entry for '{mapping.RuleId}' differs from its rule definition");
        }

        var baselineMappings = rulePack.Baseline.Rules.SelectMany(rule => rule.ComplianceMappings.Select(mapping =>
            (RuleId: rule.RuleId, RuleVersion: rule.Version, Mapping: mapping)))
            .Where(item => item.Mapping is not null)
            .Select(item => (item.RuleId, item.RuleVersion, item.Mapping.FrameworkId, item.Mapping.FrameworkVersion, item.Mapping.ControlId))
            .Where(item => item.FrameworkId == mappings.FrameworkId && item.FrameworkVersion == mappings.FrameworkVersion).ToHashSet();
        if (!baselineMappings.SetEquals(mappingKeys)) errors.Add("mapping catalog entries do not exactly match the rule-pack mappings for this framework version");

        if (string.IsNullOrWhiteSpace(controls.FrameworkId) || string.IsNullOrWhiteSpace(controls.FrameworkVersion)
            || string.IsNullOrWhiteSpace(mappings.MappingSetId) || !IsSemVer(mappings.Version)) errors.Add("catalog and mapping-set identifiers/versions are invalid");
        if (errors.Count > 0)
            throw new ComplianceCatalogValidationException($"Invalid compliance catalog set ('{frameworkPath}', '{controlPath}', '{mappingPath}'): {string.Join("; ", errors)}.");
    }

    private static void ValidateHierarchyAcyclic(IReadOnlyList<ComplianceControl> controls, List<string> errors)
    {
        var parents = controls.Where(control => !string.IsNullOrWhiteSpace(control.ControlId))
            .GroupBy(control => control.ControlId, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First().ParentControlId, StringComparer.Ordinal);
        foreach (var id in parents.Keys)
        {
            var visited = new HashSet<string>(StringComparer.Ordinal);
            var current = id;
            while (parents.TryGetValue(current, out var parent) && parent is not null)
            {
                if (!visited.Add(current)) { errors.Add($"control hierarchy contains a cycle at '{current}'"); break; }
                current = parent;
            }
        }
    }

    private static void ValidateDateRange(DateOnly? from, DateOnly? to, string label, List<string> errors)
    {
        if (from.HasValue && to.HasValue && to.Value < from.Value) errors.Add($"{label} effectiveTo precedes effectiveFrom");
    }

    private static bool IsAbsoluteUri(string? value) => Uri.TryCreate(value, UriKind.Absolute, out _);

    private static void ValidateOptionalProperties(JsonElement root, string source)
    {
        if (root.ValueKind != JsonValueKind.Object) return;
        if (root.TryGetProperty("frameworks", out var frameworks) && frameworks.ValueKind == JsonValueKind.Array)
            foreach (var framework in frameworks.EnumerateArray()) ValidateOptionalDates(framework, source);
        RejectOptionalString(root, "note", source);
        ValidateOptionalDates(root, source);
        if (root.TryGetProperty("controls", out var controls) && controls.ValueKind == JsonValueKind.Array)
            foreach (var control in controls.EnumerateArray())
            {
                RejectOptionalString(control, "parentControlId", source);
                ValidateOptionalDates(control, source);
            }
        if (root.TryGetProperty("mappings", out var mappings) && mappings.ValueKind == JsonValueKind.Array)
            foreach (var mapping in mappings.EnumerateArray())
            {
                RejectOptionalString(mapping, "reviewedBy", source);
                if (mapping.ValueKind == JsonValueKind.Object && mapping.TryGetProperty("reviewedAt", out var reviewedAt))
                    ValidateDateTimeValue(reviewedAt, "reviewedAt", source);
            }
    }

    private static void ValidateOptionalDates(JsonElement parent, string source)
    {
        ValidateDateValue(parent, "effectiveFrom", source);
        ValidateDateValue(parent, "effectiveTo", source);
    }

    private static void ValidateDateValue(JsonElement parent, string property, string source)
    {
        if (parent.ValueKind != JsonValueKind.Object || !parent.TryGetProperty(property, out var value)) return;
        if (value.ValueKind != JsonValueKind.String || !DateOnly.TryParseExact(value.GetString(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new ComplianceCatalogValidationException($"Invalid catalog '{source}': '{property}' must be an ISO date when present.");
    }

    private static void ValidateDateTimeValue(JsonElement value, string property, string source)
    {
        if (value.ValueKind != JsonValueKind.String || value.GetString() is not { } text
            || !System.Text.RegularExpressions.Regex.IsMatch(text, "(?:Z|[+-][0-9]{2}:[0-9]{2})$", System.Text.RegularExpressions.RegexOptions.CultureInvariant)
            || !DateTimeOffset.TryParse(text, CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
            throw new ComplianceCatalogValidationException($"Invalid catalog '{source}': '{property}' must be a date-time with an explicit UTC offset.");
    }

    private static void RejectOptionalString(JsonElement parent, string property, string source)
    {
        if (parent.ValueKind == JsonValueKind.Object && parent.TryGetProperty(property, out var value) && value.ValueKind != JsonValueKind.String)
            throw new ComplianceCatalogValidationException($"Invalid catalog '{source}': '{property}' must be a string when present.");
    }

    private static bool IsSemVer(string? value) => value is not null && System.Text.RegularExpressions.Regex.IsMatch(value,
        @"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static void RejectDuplicateProperties(JsonElement element, string path)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject())
            {
                if (!names.Add(property.Name)) throw new ComplianceCatalogValidationException($"Duplicate JSON property '{property.Name}' in '{path}'.");
                RejectDuplicateProperties(property.Value, path);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (var item in element.EnumerateArray()) RejectDuplicateProperties(item, path);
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

public sealed class ComplianceCatalogValidationException(string message, Exception? innerException = null)
    : Exception(message, innerException);
