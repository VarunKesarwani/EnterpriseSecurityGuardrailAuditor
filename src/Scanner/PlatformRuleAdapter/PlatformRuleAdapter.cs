using System.Text.Json;
using System.Globalization;
using SecurityAuditor.Domain;
using SecurityAuditor.PolicyEngine;
using SecurityAuditor.Scanner.Common;

namespace SecurityAuditor.Scanner.Platform;

/// <summary>Executes active Phase 2 platform-owned rules against Phase 4 normalized resources.</summary>
public sealed class PlatformRuleAdapter : IScannerAdapter
{
    private readonly LoadedRulePack _baseline;

    public PlatformRuleAdapter(LoadedRulePack baseline) => _baseline = baseline ?? throw new ArgumentNullException(nameof(baseline));

    public RuleEngine Engine => RuleEngine.Platform;

    public Task<ScannerAdapterResult> RunAsync(ScannerAdapterRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        cancellationToken.ThrowIfCancellationRequested();
        var configuration = request.Configuration.ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal);
        configuration["baselineId"] = _baseline.BaselineId;
        configuration["baselineVersion"] = _baseline.BaselineVersion;
        configuration["baselineSha256"] = _baseline.Sha256;
        configuration["selection"] = "active-rules-matching-provider-resource-type-and-iac-format";
        if (!string.Equals(request.ExpectedVersion, _baseline.BaselineVersion, StringComparison.Ordinal))
            return Task.FromResult(AdapterOutput.Failure(Engine, _baseline.BaselineVersion, configuration, "BaselineVersionMismatch",
                $"Expected baseline version '{request.ExpectedVersion}', loaded '{_baseline.BaselineVersion}'."));
        if (request.Configuration.Count > 0)
            return Task.FromResult(AdapterOutput.Failure(Engine, _baseline.BaselineVersion, configuration, "UnsupportedConfiguration",
                "Platform rule evaluation uses the loaded immutable baseline and does not accept overrides."));

        foreach (var rule in _baseline.Baseline.Rules.Where(rule => rule.Status == RuleStatus.Active))
        {
            if (!request.RuleOwners.TryGetValue(rule.RuleId, out var owner))
                return Task.FromResult(AdapterOutput.Failure(Engine, _baseline.BaselineVersion, configuration, "RuleOwnerMissing",
                    $"No authoritative engine owner is declared for rule '{rule.RuleId}'."));
            if (owner != rule.Metadata.Owner)
                return Task.FromResult(AdapterOutput.Failure(Engine, _baseline.BaselineVersion, configuration, "RuleOwnerConflict",
                    $"Rule '{rule.RuleId}' declares owner {rule.Metadata.Owner} in the loaded baseline but {owner} in the ownership map."));
        }

        var findings = new List<AdapterFinding>();
        var diagnostics = new List<ScanDiagnostic>();
        foreach (var resource in request.Resources
                     .OrderBy(resource => resource.Provider)
                     .ThenBy(resource => resource.ResourceType, StringComparer.Ordinal)
                     .ThenBy(resource => resource.ResourceId, StringComparer.Ordinal)
                     .ThenBy(resource => resource.Location.FilePath, StringComparer.Ordinal)
                     .ThenBy(resource => resource.Location.StartLine))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var applicable = RuleSelector.Select(_baseline, new RuleSelection(_baseline.BaselineVersion,
                    resource.Provider, resource.ResourceType, resource.SourceFormat))
                .Where(rule => rule.Metadata.Owner == RuleEngine.Platform)
                .OrderBy(rule => rule.RuleId, StringComparer.Ordinal)
                .ThenBy(rule => rule.Version, StringComparer.Ordinal);

            foreach (var rule in applicable)
            {
                var evaluation = RuleEvaluator.Evaluate(rule, resource);
                if (evaluation.Outcome == EvaluationOutcome.NoMatch) continue;
                if (evaluation.Outcome == EvaluationOutcome.Indeterminate)
                {
                    diagnostics.Add(new(ScanDiagnosticSeverity.Warning, "RuleIndeterminate",
                        $"Platform rule '{rule.RuleId}' could not be evaluated: {evaluation.Error ?? "input attributes are indeterminate."}",
                        resource.Location.FilePath, resource.Location.StartLine));
                    continue;
                }

                using var evidenceDocument = JsonDocument.Parse($"{{\"path\":{JsonSerializer.Serialize(rule.Detection.EvidencePath)},\"value\":{ReadEvidence(resource, rule.Detection.EvidencePath)}}}");
                findings.Add(new()
                {
                    Engine = RuleEngine.Platform,
                    EngineRuleId = rule.RuleId,
                    RuleVersion = rule.Version,
                    ResourceId = resource.ResourceId,
                    Title = rule.Metadata.Name,
                    Description = rule.Metadata.Description,
                    Severity = rule.Metadata.Severity,
                    FilePath = resource.Location.FilePath,
                    Line = resource.Location.StartLine,
                    Evidence = evidenceDocument.RootElement.Clone(),
                    ComplianceMappings = rule.ComplianceMappings
                });
            }
        }

        var hasIndeterminateRules = diagnostics.Count > 0;
        var exitState = hasIndeterminateRules ? AdapterExitState.Incomplete
            : findings.Count > 0 ? AdapterExitState.Findings : AdapterExitState.Clean;
        return Task.FromResult(new ScannerAdapterResult
        {
            Engine = Engine,
            EngineVersion = _baseline.BaselineVersion,
            Configuration = configuration,
            ExitState = exitState,
            Findings = findings,
            Diagnostics = diagnostics
        });
    }

    private static string ReadEvidence(InfrastructureResource resource, string pointer)
    {
        using var root = JsonDocument.Parse($"{{\"attributes\":{resource.Attributes.GetRawText()}}}");
        var current = root.RootElement;
        foreach (var raw in pointer[1..].Split('/'))
        {
            var token = raw.Replace("~1", "/", StringComparison.Ordinal).Replace("~0", "~", StringComparison.Ordinal);
            if (current.ValueKind == JsonValueKind.Object)
            {
                if (!current.TryGetProperty(token, out current)) return "null";
            }
            else if (current.ValueKind == JsonValueKind.Array)
            {
                if (token.Length == 0 || (token.Length > 1 && token[0] == '0')
                    || !int.TryParse(token, NumberStyles.None, CultureInfo.InvariantCulture, out var index)
                    || index < 0 || index >= current.GetArrayLength()) return "null";
                current = current[index];
            }
            else return "null";
        }
        return current.GetRawText();
    }
}
