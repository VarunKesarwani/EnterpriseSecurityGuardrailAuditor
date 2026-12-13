using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SecurityAuditor.Domain;

namespace SecurityAuditor.Scanner.Common;

public sealed record FindingNormalizationResult(
    IReadOnlyList<SecurityFinding> Findings,
    IReadOnlyList<ScanDiagnostic> Diagnostics)
{
    public bool IsComplete => Diagnostics.Count == 0;
}

/// <summary>Converts adapter observations to stable, provenance-preserving canonical findings.</summary>
public static class FindingNormalizer
{
    private const string Unversioned = "unversioned";

    /// <param name="canonicalRuleId">Optional engine/rule alias resolver for known cross-engine rule equivalents.</param>
    public static FindingNormalizationResult Normalize(Guid scanExecutionId,
        IEnumerable<ScannerAdapterResult> adapterResults,
        Func<RuleEngine, string, string>? canonicalRuleId = null)
    {
        ArgumentNullException.ThrowIfNull(adapterResults);
        var diagnostics = new List<ScanDiagnostic>();
        var observations = new List<(string RuleId, string RuleVersion, string Key, FindingObservation Observation)>();

        foreach (var result in adapterResults)
        {
            if (result is null || result.Findings is null)
            {
                diagnostics.Add(new(ScanDiagnosticSeverity.Error, "MalformedAdapterResult", "Adapter result or findings collection is null."));
                continue;
            }

            foreach (var finding in result.Findings)
            {
                if (finding is null || !Enum.IsDefined(finding.Engine) || finding.Engine != result.Engine
                    || string.IsNullOrWhiteSpace(finding.EngineRuleId) || finding.Severity is null
                    || !Enum.IsDefined(finding.Severity.Value) || finding.Evidence is null
                    || finding.Evidence.Value.ValueKind is JsonValueKind.Undefined or JsonValueKind.Null)
                {
                    diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "MalformedFinding",
                        $"A finding from {result.Engine} was skipped because its engine, rule ID, severity, or evidence is invalid."));
                    continue;
                }

                var path = NormalizePath(finding.FilePath);
                var resourceId = NormalizeText(finding.ResourceId);
                if (resourceId is null && path is not null)
                    resourceId = $"file:{path}" + (finding.Line is > 0 ? $":{finding.Line.Value}" : "");
                if (resourceId is null)
                {
                    diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "FindingIdentityMissing",
                        $"Finding '{finding.EngineRuleId}' from {result.Engine} was skipped because it has no resource or source location."));
                    continue;
                }

                var line = finding.Line is > 0 ? finding.Line : null;
                var location = new SourceLocation { FilePath = path ?? string.Empty, StartLine = line };
                var ruleId = NormalizeText(canonicalRuleId?.Invoke(finding.Engine, finding.EngineRuleId)) ?? finding.EngineRuleId.Trim();
                var ruleVersion = NormalizeText(finding.RuleVersion) ?? Unversioned;
                var normalizedEvidence = Canonicalize(finding.Evidence.Value);
                var identity = JsonSerializer.Serialize(new
                {
                    ruleId,
                    resourceId,
                    filePath = location.FilePath,
                    line = location.StartLine,
                    evidence = normalizedEvidence
                });
                var key = "sha256:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(identity))).ToLowerInvariant();
                var observation = new FindingObservation
                {
                    Engine = finding.Engine,
                    EngineRuleId = finding.EngineRuleId.Trim(),
                    EngineVersion = result.EngineVersion,
                    RuleVersion = finding.RuleVersion,
                    ResourceId = finding.ResourceId,
                    Title = finding.Title,
                    Description = finding.Description,
                    Severity = finding.Severity,
                    Location = location,
                    Evidence = normalizedEvidence,
                    ComplianceMappings = finding.ComplianceMappings ?? []
                };
                observations.Add((ruleId, ruleVersion, key, observation));
            }
        }

        var findings = observations.GroupBy(item => item.Key, StringComparer.Ordinal)
            .Select(group => BuildFinding(scanExecutionId, group.Key, group.ToArray()))
            .OrderBy(finding => finding.RuleId, StringComparer.Ordinal)
            .ThenBy(finding => finding.ResourceId, StringComparer.Ordinal)
            .ThenBy(finding => finding.Location.FilePath, StringComparer.Ordinal)
            .ThenBy(finding => finding.Location.StartLine)
            .ThenBy(finding => finding.DeduplicationKey, StringComparer.Ordinal)
            .ToArray();

        return new(findings, diagnostics);
    }

    private static SecurityFinding BuildFinding(Guid scanExecutionId, string key,
        IReadOnlyList<(string RuleId, string RuleVersion, string Key, FindingObservation Observation)> group)
    {
        var first = group.Select(item => item.Observation)
            .OrderBy(item => item.Engine).ThenBy(item => item.EngineRuleId, StringComparer.Ordinal).First();
        var selected = group.OrderBy(item => item.RuleVersion, StringComparer.Ordinal).First();
        var severity = group.Select(item => item.Observation.Severity!.Value)
            .OrderByDescending(SeverityWeight).First();
        var mappings = group.SelectMany(item => item.Observation.ComplianceMappings)
            .DistinctBy(mapping => (mapping.FrameworkId, mapping.FrameworkVersion, mapping.ControlId, mapping.MappingType))
            .OrderBy(mapping => mapping.FrameworkId, StringComparer.Ordinal)
            .ThenBy(mapping => mapping.FrameworkVersion, StringComparer.Ordinal)
            .ThenBy(mapping => mapping.ControlId, StringComparer.Ordinal).ToArray();
        return new SecurityFinding
        {
            FindingId = StableGuid(key),
            ScanExecutionId = scanExecutionId,
            ResourceId = first.ResourceId ?? $"file:{first.Location.FilePath}",
            RuleId = selected.RuleId,
            RuleVersion = selected.RuleVersion,
            Severity = severity,
            Title = group.Select(item => item.Observation.Title).Where(value => !string.IsNullOrWhiteSpace(value))
                .Order(StringComparer.Ordinal).FirstOrDefault() ?? selected.RuleId,
            Description = group.Select(item => item.Observation.Description).Where(value => !string.IsNullOrWhiteSpace(value))
                .Order(StringComparer.Ordinal).FirstOrDefault() ?? string.Empty,
            Evidence = first.Evidence,
            Location = first.Location,
            ComplianceMappings = mappings,
            Observations = group.Select(item => item.Observation).OrderBy(item => item.Engine)
                .ThenBy(item => item.EngineRuleId, StringComparer.Ordinal).ToArray(),
            DeduplicationKey = key
        };
    }

    private static Guid StableGuid(string key)
    {
        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(key))[..16];
        bytes[6] = (byte)((bytes[6] & 0x0f) | 0x50);
        bytes[8] = (byte)((bytes[8] & 0x3f) | 0x80);
        return new Guid(bytes, bigEndian: true);
    }

    private static string? NormalizeText(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static int SeverityWeight(Severity severity) => severity switch
    {
        Severity.Critical => 10, Severity.High => 7, Severity.Medium => 4,
        Severity.Low => 1, Severity.Informational => 0, _ => 0
    };

    private static string? NormalizePath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var parts = value.Trim().Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        return string.Join('/', parts);
    }

    private static JsonElement Canonicalize(JsonElement element)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream)) WriteCanonical(writer, element);
        using var document = JsonDocument.Parse(stream.ToArray());
        return document.RootElement.Clone();
    }

    private static void WriteCanonical(Utf8JsonWriter writer, JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var property in element.EnumerateObject().OrderBy(property => property.Name, StringComparer.Ordinal))
                { writer.WritePropertyName(property.Name); WriteCanonical(writer, property.Value); }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var item in element.EnumerateArray()) WriteCanonical(writer, item);
                writer.WriteEndArray();
                break;
            case JsonValueKind.Number:
                if (element.TryGetDecimal(out var number)) writer.WriteNumberValue(number);
                else writer.WriteRawValue(element.GetRawText());
                break;
            default:
                element.WriteTo(writer);
                break;
        }
    }
}
